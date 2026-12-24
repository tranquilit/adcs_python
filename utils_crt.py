#!/usr/bin/env python3
# -*- coding: utf-8 -*-

import base64
import os
import ipaddress
import glob
import tempfile
import sys
import stat
import uuid
import shutil
from typing import Tuple, Iterable, List, Optional, Dict, Any, Set
from datetime import datetime, timezone, timedelta

from cryptography import x509 as cx509
from cryptography.exceptions import UnsupportedAlgorithm
from cryptography.x509.oid import NameOID, ObjectIdentifier
from cryptography.hazmat.primitives import hashes, serialization
from asn1crypto import core as a_core
from cryptography.hazmat.primitives.asymmetric import (
    rsa,
    ec,
    ed25519,
    ed448,
    dsa,
)
try:
    from cryptography.hazmat.primitives.asymmetric import mldsa
except ImportError:  # cryptography < 47 or backend without ML-DSA
    mldsa = None


# -----------------------------------------------------------------------------
# CRL helpers and persistent CRLNumber sidecar
# -----------------------------------------------------------------------------

def _load_existing_crl(path: str):
    """Load an existing CRL (PEM or DER). Returns None if missing."""
    try:
        with open(path, "rb") as f:
            data = f.read()
        try:
            return cx509.load_pem_x509_crl(data)
        except Exception:
            return cx509.load_der_x509_crl(data)
    except FileNotFoundError:
        return None


def _iter_revoked(crl) -> List[cx509.RevokedCertificate]:
    """Iterate revoked entries across cryptography versions."""
    if not crl:
        return []
    try:
        return list(crl)
    except Exception:
        rc = getattr(crl, "revoked_certificates", None)
        return list(rc) if rc else []


def _read_crl_number_from_obj(crl) -> Optional[int]:
    """Try to read CRLNumber from a CRL object."""
    if not crl:
        return None
    try:
        ext = crl.extensions.get_extension_for_oid(cx509.ExtensionOID.CRL_NUMBER).value
        return int(ext.crl_number)
    except Exception:
        pass
    try:
        for ext in crl.extensions:
            if getattr(ext, "oid", None) == cx509.ExtensionOID.CRL_NUMBER:
                try:
                    return int(ext.value.crl_number)
                except Exception:
                    pass
    except Exception:
        pass
    return None


def _crlnum_sidecar_path(crl_path: str) -> str:
    return crl_path + ".num"


def _read_sidecar_num(path: str) -> Optional[int]:
    try:
        with open(path, "rt", encoding="utf-8") as f:
            return int(f.read().strip(), 10)
    except Exception:
        return None


def _write_sidecar_num(path: str, num: int) -> None:
    _atomic_write(path, str(int(num)).encode("ascii"), mode=0o644)


def _next_crl_number_persistent(crl_path: str, crl, bump: bool = True) -> int:
    """
    Compute the next CRLNumber using a sidecar file (persistent across restarts).
    If bump=False, return the current value without incrementing.
    """
    sidecar = _crlnum_sidecar_path(crl_path)
    sc = _read_sidecar_num(sidecar)
    cur = _read_crl_number_from_obj(crl)

    if not bump:
        return sc if sc is not None else (cur if cur is not None else 1)

    if sc is not None:
        nxt = sc + 1
    elif cur is not None:
        nxt = cur + 1
    else:
        nxt = 1
    _write_sidecar_num(sidecar, nxt)
    return nxt


def _serial_to_int(serial) -> int:
    """Parse a serial that may be hex-string ('0x...') or decimal-string."""
    if isinstance(serial, str):
        s = serial.strip().lower()
        if s.startswith("0x"):
            return int(s, 16)
        try:
            return int(s, 16)
        except ValueError:
            return int(s, 10)
    return int(serial)


def _add_aki_if_absent(builder, ca_key):
    """Add AKI from issuer public key if not already present."""
    try:
        builder.extensions.get_extension_for_class(cx509.AuthorityKeyIdentifier)
    except Exception:
        try:
            aki = cx509.AuthorityKeyIdentifier.from_issuer_public_key(ca_key.public_key())
            builder = builder.add_extension(aki, critical=False)
        except Exception:
            pass
    return builder


def _select_algo(hash_name: str):
    """Select a HashAlgorithm object by name, defaulting to SHA-256."""
    algo = {
        "sha256": hashes.SHA256,
        "sha384": hashes.SHA384,
        "sha512": hashes.SHA512,
        "sha1":   hashes.SHA1,
    }.get(hash_name.lower(), hashes.SHA256)
    return algo()


def _write_crl_file(crl_path: str, pem_bytes: bytes) -> None:
    """Write a PEM CRL to disk safely (create dirs, fsync, replace)."""
    dirn = os.path.dirname(crl_path) or "."
    os.makedirs(dirn, exist_ok=True)
    _atomic_write(crl_path, pem_bytes, mode=0o644)


# -----------------------------------------------------------------------------
# CRL operations: revoke / unrevoke / resign
# -----------------------------------------------------------------------------

def revoke(ca_key, ca_cert: cx509.Certificate, serial, crl_path: str, next_update_hours: int = 8) -> None:
    """Revoke one or more serials and write the CRL once."""
    serials = serial if isinstance(serial, (list, tuple, set)) else [serial]
    serial_ints = {_serial_to_int(s) for s in serials}
    if not serial_ints:
        return

    now = datetime.now(timezone.utc)
    next_update = now + timedelta(hours=int(next_update_hours))

    old_crl = _load_existing_crl(crl_path)
    crl_number = _next_crl_number_persistent(crl_path, old_crl, bump=True)

    builder = (
        cx509.CertificateRevocationListBuilder()
        .issuer_name(ca_cert.subject)
        .last_update(now)
        .next_update(next_update)
    )

    # Reuse extensions (except CRL_NUMBER) from the previous CRL if present
    if old_crl is not None:
        for ext in old_crl.extensions:
            if ext.oid == cx509.ExtensionOID.CRL_NUMBER:
                continue
            try:
                builder = builder.add_extension(ext.value, ext.critical)
            except Exception:
                pass

    builder = builder.add_extension(cx509.CRLNumber(crl_number), critical=False)

    # Reinstate previous revoked certs except those being (re)added
    for rc in _iter_revoked(old_crl):
        if rc.serial_number in serial_ints:
            continue
        builder = builder.add_revoked_certificate(rc)

    for serial_int in sorted(serial_ints):
        rcb = (
            cx509.RevokedCertificateBuilder()
            .serial_number(serial_int)
            .revocation_date(now)
            .add_extension(cx509.CRLReason(cx509.ReasonFlags.unspecified), critical=False)
        ).build()
        builder = builder.add_revoked_certificate(rcb)

    builder = _add_aki_if_absent(builder, ca_key)

    new_crl = builder.sign(private_key=ca_key, algorithm=_x509_signature_hash_for_key(ca_key))
    pem_bytes = new_crl.public_bytes(encoding=serialization.Encoding.PEM)
    _write_crl_file(crl_path, pem_bytes)


def unrevoke(ca_key, ca_cert: cx509.Certificate, serial, crl_path: str, next_update_hours: int = 8) -> None:
    """Unrevoke one or more serials and write the CRL once."""
    serials = serial if isinstance(serial, (list, tuple, set)) else [serial]
    serial_ints = {_serial_to_int(s) for s in serials}
    if not serial_ints:
        return

    now = datetime.now(timezone.utc)
    next_update = now + timedelta(hours=int(next_update_hours))

    old_crl = _load_existing_crl(crl_path)
    if not old_crl:
        raise FileNotFoundError(f"CRL not found at '{crl_path}' — nothing to remove.")

    crl_number = _next_crl_number_persistent(crl_path, old_crl, bump=True)

    builder = (
        cx509.CertificateRevocationListBuilder()
        .issuer_name(ca_cert.subject)
        .last_update(now)
        .next_update(next_update)
    )

    if old_crl is not None:
        for ext in old_crl.extensions:
            if ext.oid == cx509.ExtensionOID.CRL_NUMBER:
                continue
            try:
                builder = builder.add_extension(ext.value, ext.critical)
            except Exception:
                pass

    builder = builder.add_extension(cx509.CRLNumber(crl_number), critical=False)

    # Reinstate all previous revoked certs except those being removed
    for rc in _iter_revoked(old_crl):
        if rc.serial_number in serial_ints:
            continue
        builder = builder.add_revoked_certificate(rc)

    builder = _add_aki_if_absent(builder, ca_key)

    new_crl = builder.sign(private_key=ca_key, algorithm=_x509_signature_hash_for_key(ca_key))
    pem_bytes = new_crl.public_bytes(encoding=serialization.Encoding.PEM)
    _write_crl_file(crl_path, pem_bytes)


def resign_crl(
    ca_key,
    ca_cert: cx509.Certificate,
    crl_path: str,
    *,
    next_update_hours: int = 8,
    bump_number: bool = True,
    hash_name: str = "sha256",
) -> int:
    """
    Re-sign the CRL even if nothing changed (bump CRLNumber and refresh dates).
    Returns the new CRLNumber.
    """
    now = datetime.now(timezone.utc)
    next_update = now + timedelta(hours=int(next_update_hours))

    old_crl = _load_existing_crl(crl_path)
    revoked_list = _iter_revoked(old_crl)  # may be empty and that's OK

    new_num = _next_crl_number_persistent(crl_path, old_crl, bump=bump_number)

    builder = (
        cx509.CertificateRevocationListBuilder()
        .issuer_name(ca_cert.subject)
        .last_update(now)
        .next_update(next_update)
    )

    if old_crl is not None:
        for ext in old_crl.extensions:
            if ext.oid == cx509.ExtensionOID.CRL_NUMBER:
                continue
            try:
                builder = builder.add_extension(ext.value, ext.critical)
            except Exception:
                pass  # be tolerant across versions/values

    builder = builder.add_extension(cx509.CRLNumber(int(new_num)), critical=False)

    for rc in revoked_list:
        try:
            builder = builder.add_revoked_certificate(rc)
        except Exception:
            try:
                minimal = (
                    cx509.RevokedCertificateBuilder()
                    .serial_number(rc.serial_number)
                    .revocation_date(rc.revocation_date)
                    .build()
                )
                builder = builder.add_revoked_certificate(minimal)
            except Exception:
                pass

    builder = _add_aki_if_absent(builder, ca_key)

    algo = _x509_signature_hash_for_key(ca_key, hash_name=hash_name)
    new_crl = builder.sign(private_key=ca_key, algorithm=algo)
    pem_bytes = new_crl.public_bytes(encoding=serialization.Encoding.PEM)
    _write_crl_file(crl_path, pem_bytes)

    # Optional sanity check
    try:
        written = _load_existing_crl(crl_path)
        ext = written.extensions.get_extension_for_oid(cx509.ExtensionOID.CRL_NUMBER).value
        assert int(ext.crl_number) == int(new_num)
    except Exception:
        pass

    return int(new_num)


# -----------------------------------------------------------------------------
# Certificate issuance (new keypair + end-entity certificate)
# -----------------------------------------------------------------------------

def _coerce_san(s: str) -> cx509.GeneralName:
    s = (s or "").strip()
    if not s:
        raise ValueError("Empty SAN")
    try:
        return cx509.IPAddress(ipaddress.ip_address(s))
    except ValueError:
        return cx509.DNSName(s)


def _dedup_sans(strings: Iterable[str]) -> List[cx509.GeneralName]:
    out: List[cx509.GeneralName] = []
    seen = set()
    for s in strings or []:
        try:
            gn = _coerce_san(s)
        except ValueError:
            continue
        key = ("IP", str(gn.value)) if isinstance(gn, cx509.IPAddress) else ("DNS", gn.value.lower())
        if key not in seen:
            out.append(gn)
            seen.add(key)
    return out


def issue_cert_with_new_key(
    *,
    ca: Dict[str, Any],
    common_name: str,
    subject_sans: Iterable[str] = (),
    validity_seconds: int = 365 * 24 * 3600,
    backdate_seconds: int = 300,
    key_type: str = "rsa",
    rsa_key_size: int = 2048,
    ec_curve: str = "secp256r1",
    mldsa_variant: str = "mldsa65",
    key_export_password: Optional[bytes] = None,
) -> Tuple[cx509.Certificate, Any, bytes, bytes]:
    """Generate a new keypair, issue an end-entity certificate, and return (cert_obj, privkey_obj, cert_pem, key_pem)."""

    priv = _generate_private_key_for_type(
        key_type=key_type, rsa_key_size=rsa_key_size,
        ec_curve=ec_curve, mldsa_variant=mldsa_variant,
    )

    pub = priv.public_key()

    ca_cert = cx509.load_der_x509_certificate(ca["__certificate_der"])
    ca_key = ca["__key_obj"]

    now = datetime.now(timezone.utc)
    not_before = now - timedelta(seconds=int(backdate_seconds))
    not_after = not_before + timedelta(seconds=int(validity_seconds))

    builder = (
        cx509.CertificateBuilder()
        .subject_name(cx509.Name([cx509.NameAttribute(cx509.oid.NameOID.COMMON_NAME, common_name)]))
        .issuer_name(ca_cert.subject)
        .public_key(pub)
        .serial_number(cx509.random_serial_number())
        .not_valid_before(not_before)
        .not_valid_after(not_after)
        .add_extension(cx509.SubjectKeyIdentifier.from_public_key(pub), critical=False)
    )

    try:
        builder = builder.add_extension(
            cx509.AuthorityKeyIdentifier.from_issuer_public_key(ca_key.public_key()),
            critical=False,
        )
    except Exception:
        pass

    urls = ca.get("urls", {}) or {}
    aia = []

    if urls.get("ca_issuers_http"):
        aia.append(cx509.AccessDescription(
            cx509.oid.AuthorityInformationAccessOID.CA_ISSUERS,
            cx509.UniformResourceIdentifier(urls["ca_issuers_http"])
        ))

    if urls.get("ocsp_http"):
        aia.append(cx509.AccessDescription(
            cx509.oid.AuthorityInformationAccessOID.OCSP,
            cx509.UniformResourceIdentifier(urls["ocsp_http"])
        ))

    if aia:
        builder = builder.add_extension(
            cx509.AuthorityInformationAccess(aia),
            critical=False
        )
    if urls.get("crl_http"):
        builder = builder.add_extension(
            cx509.CRLDistributionPoints([
                cx509.DistributionPoint(
                    full_name=[cx509.UniformResourceIdentifier(urls["crl_http"])],
                    relative_name=None, reasons=None, crl_issuer=None
                )
            ]),
            critical=False,
        )

    if subject_sans:
        sans = _dedup_sans(subject_sans)
        if sans:
            builder = builder.add_extension(cx509.SubjectAlternativeName(sans), critical=False)

    cert = builder.sign(private_key=ca_key, algorithm=_x509_signature_hash_for_key(ca_key))

    cert_pem = cert.public_bytes(encoding=serialization.Encoding.PEM)

    if key_export_password:
        encryption = serialization.BestAvailableEncryption(key_export_password)
    else:
        encryption = serialization.NoEncryption()

    key_pem = priv.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=encryption,
    )

    return cert, priv, cert_pem, key_pem


# -----------------------------------------------------------------------------
# Microsoft AD CS / Active Directory certificate OIDs
# -----------------------------------------------------------------------------

OID_MS_CERT_TEMPLATE_NAME = "1.3.6.1.4.1.311.20.2"
OID_MS_CERT_TEMPLATE_INFO = "1.3.6.1.4.1.311.21.7"
OID_MS_NTDS_CA_SECURITY = "1.3.6.1.4.1.311.25.2"
OID_MS_NTDS_OBJECT_SID = "1.3.6.1.4.1.311.25.2.1"
OID_MS_UPN = "1.3.6.1.4.1.311.20.2.3"
OID_MS_AD_GUID = "1.3.6.1.4.1.311.25.1"
OID_MS_APPLICATION_POLICIES = "1.3.6.1.4.1.311.21.10"

# RFC 9935, section 3. Display only, not enrollment or signature algorithms.
OID_MLKEM_512 = "2.16.840.1.101.3.4.4.1"
OID_MLKEM_768 = "2.16.840.1.101.3.4.4.2"
OID_MLKEM_1024 = "2.16.840.1.101.3.4.4.3"

ML_KEM_PUBLIC_KEY_OIDS = {
    OID_MLKEM_512: "ML-KEM-512",
    OID_MLKEM_768: "ML-KEM-768",
    OID_MLKEM_1024: "ML-KEM-1024",
}

_KNOWN_OID_NAMES = {
    **ML_KEM_PUBLIC_KEY_OIDS,
    OID_MS_CERT_TEMPLATE_NAME: "Microsoft Certificate Template Name",
    OID_MS_CERT_TEMPLATE_INFO: "Microsoft Certificate Template Information",
    OID_MS_NTDS_CA_SECURITY: "Microsoft NTDS CA Security Extension",
    OID_MS_NTDS_OBJECT_SID: "Microsoft NTDS Object SID",
    OID_MS_UPN: "Microsoft User Principal Name",
    OID_MS_AD_GUID: "Microsoft AD Object GUID",
    OID_MS_APPLICATION_POLICIES: "Microsoft Application Policies",
    "1.3.6.1.4.1.311.20.2.2": "Microsoft Smart Card Logon",
    "1.3.6.1.4.1.311.10.3.4": "Microsoft Encrypting File System",
}


class _MsCertificateTemplateInfo(a_core.Sequence):
    _fields = [
        ("template_id", a_core.ObjectIdentifier),
        ("major_version", a_core.Integer, {"optional": True}),
        ("minor_version", a_core.Integer, {"optional": True}),
    ]


class _ExplicitOctetString0(a_core.Sequence):
    class_ = 2
    tag = 0
    _fields = [("value", a_core.OctetString)]


class _NtdsOtherName(a_core.Sequence):
    class_ = 2
    tag = 0
    _fields = [
        ("type_id", a_core.ObjectIdentifier),
        ("value", _ExplicitOctetString0),
    ]


class _NtdsCASecurityExt(a_core.Sequence):
    _fields = [("other_name", _NtdsOtherName)]


class _ApplicationPolicyInfo(a_core.Sequence):
    _fields = [
        ("policy_identifier", a_core.ObjectIdentifier),
        ("policy_qualifiers", a_core.Any, {"optional": True}),
    ]


class _ApplicationPolicyInfos(a_core.SequenceOf):
    _child_spec = _ApplicationPolicyInfo


# -----------------------------------------------------------------------------
# Certificate file helpers (parsing and discovery)
# -----------------------------------------------------------------------------

_PEM_BEGIN = b"-----BEGIN CERTIFICATE-----"
_PEM_END = b"-----END CERTIFICATE-----"
_CERT_EXTS = {".crt", ".pem", ".cer"}

def is_pem_blob(data: bytes) -> bool:
    return _PEM_BEGIN in data and _PEM_END in data

def load_certificate_file(path: str) -> cx509.Certificate:
    """Load a certificate from a file (PEM, DER, or raw base64 DER)."""
    with open(path, "rb") as f:
        data = f.read()
    if not is_pem_blob(data):
        try:
            return cx509.load_der_x509_certificate(data)
        except Exception:
            try:
                der = base64.b64decode(data)
                return cx509.load_der_x509_certificate(der)
            except Exception as e:
                raise ValueError(f"File not recognized as X.509 certificate: {os.path.basename(path)}: {e}")
    return cx509.load_pem_x509_certificate(data)

ML_DSA_PUBLIC_KEY_OIDS = {
    "2.16.840.1.101.3.4.3.17": "ML-DSA-44",
    "2.16.840.1.101.3.4.3.18": "ML-DSA-65",
    "2.16.840.1.101.3.4.3.19": "ML-DSA-87",
}


def _der_read_len(data: bytes, offset: int) -> Tuple[int, int]:
    if offset >= len(data):
        raise ValueError("Invalid DER: missing length")

    first = data[offset]
    offset += 1

    if first < 0x80:
        return first, offset

    n = first & 0x7F
    if n == 0:
        raise ValueError("Invalid DER: indefinite length is not allowed")
    if offset + n > len(data):
        raise ValueError("Invalid DER: truncated length")

    length = int.from_bytes(data[offset:offset + n], "big")
    offset += n
    return length, offset


def _der_read_tlv(data: bytes, offset: int = 0) -> Tuple[int, int, int, int]:
    if offset >= len(data):
        raise ValueError("Invalid DER: offset out of range")

    start = offset
    tag = data[offset]
    offset += 1

    # High-tag-number form. It is not expected for X.509 structures here,
    # but accepting it keeps the DER scanner generic.
    if (tag & 0x1F) == 0x1F:
        while True:
            if offset >= len(data):
                raise ValueError("Invalid DER: truncated high tag")
            b = data[offset]
            offset += 1
            if not (b & 0x80):
                break

    length, content_start = _der_read_len(data, offset)
    end = content_start + length
    if end > len(data):
        raise ValueError("Invalid DER: truncated value")

    return tag, start, content_start, end


def _der_children(data: bytes, seq_start: int = 0) -> List[Tuple[int, int, int, int]]:
    tag, _start, content_start, end = _der_read_tlv(data, seq_start)
    if tag != 0x30:
        raise ValueError(f"Invalid DER: expected SEQUENCE, got tag 0x{tag:02x}")

    children: List[Tuple[int, int, int, int]] = []
    offset = content_start

    while offset < end:
        child = _der_read_tlv(data, offset)
        children.append(child)
        offset = child[3]

    if offset != end:
        raise ValueError("Invalid DER: sequence boundary mismatch")

    return children


def _decode_der_oid_value(content: bytes) -> str:
    if not content:
        raise ValueError("Invalid DER OID: empty value")

    first = content[0]
    parts = [first // 40, first % 40]

    value = 0
    for b in content[1:]:
        value = (value << 7) | (b & 0x7F)
        if not (b & 0x80):
            parts.append(value)
            value = 0

    if value != 0:
        raise ValueError("Invalid DER OID: truncated base-128 integer")

    return ".".join(str(x) for x in parts)


def _cert_subject_public_key_oid(cert: cx509.Certificate) -> Optional[str]:
    """
    Read the certificate SubjectPublicKeyInfo algorithm OID directly from DER.

    This avoids cert.public_key(), which fails for algorithms unsupported by the
    installed cryptography version, such as ML-DSA.
    """
    cert_der = cert.public_bytes(serialization.Encoding.DER)

    # Certificate ::= SEQUENCE {
    #   tbsCertificate       TBSCertificate,
    #   signatureAlgorithm   AlgorithmIdentifier,
    #   signatureValue       BIT STRING
    # }
    cert_children = _der_children(cert_der, 0)
    if len(cert_children) < 1:
        return None

    _tag, tbs_start, _tbs_content_start, tbs_end = cert_children[0]
    tbs_der = cert_der[tbs_start:tbs_end]
    tbs_children = _der_children(tbs_der, 0)

    # TBSCertificate ::= SEQUENCE {
    #   version         [0] EXPLICIT Version DEFAULT v1,
    #   serialNumber     CertificateSerialNumber,
    #   signature        AlgorithmIdentifier,
    #   issuer           Name,
    #   validity         Validity,
    #   subject          Name,
    #   subjectPublicKeyInfo SubjectPublicKeyInfo,
    #   ...
    # }
    has_explicit_version = bool(tbs_children and tbs_children[0][0] == 0xA0)
    spki_index = 6 if has_explicit_version else 5
    if len(tbs_children) <= spki_index:
        return None

    _spki_tag, spki_start, _spki_content_start, spki_end = tbs_children[spki_index]
    spki_der = tbs_der[spki_start:spki_end]

    # SubjectPublicKeyInfo ::= SEQUENCE {
    #   algorithm         AlgorithmIdentifier,
    #   subjectPublicKey  BIT STRING
    # }
    spki_children = _der_children(spki_der, 0)
    if len(spki_children) < 1:
        return None

    _alg_tag, alg_start, _alg_content_start, alg_end = spki_children[0]
    alg_der = spki_der[alg_start:alg_end]
    alg_children = _der_children(alg_der, 0)
    if len(alg_children) < 1:
        return None

    oid_tag, oid_start, oid_content_start, oid_end = alg_children[0]
    if oid_tag != 0x06:
        return None

    return _decode_der_oid_value(alg_der[oid_content_start:oid_end])


def get_public_key_info(cert: cx509.Certificate) -> Tuple[str, Optional[int]]:
    """Return the public key algorithm label and key size when applicable."""
    oid = getattr(getattr(cert, "public_key_algorithm_oid", None), "dotted_string", None)
    if oid in ML_KEM_PUBLIC_KEY_OIDS:
        return (ML_KEM_PUBLIC_KEY_OIDS[oid], None)
    try:
        pk = cert.public_key()
    except (ValueError, UnsupportedAlgorithm):
        oid = oid or _cert_subject_public_key_oid(cert)
        if oid in ML_KEM_PUBLIC_KEY_OIDS:
            return (ML_KEM_PUBLIC_KEY_OIDS[oid], None)
        if oid in ML_DSA_PUBLIC_KEY_OIDS:
            return (ML_DSA_PUBLIC_KEY_OIDS[oid], None)
        if oid:
            return (f"OID({oid})", None)
        return ("Unknown", None)

    if isinstance(pk, rsa.RSAPublicKey):
        return ("RSA", pk.key_size)
    if isinstance(pk, ec.EllipticCurvePublicKey):
        try:
            name = pk.curve.name
        except Exception:
            name = pk.curve.__class__.__name__
        return (f"EC({name})", None)
    if isinstance(pk, dsa.DSAPublicKey):
        return ("DSA", pk.key_size)
    if isinstance(pk, ed25519.Ed25519PublicKey):
        return ("Ed25519", None)
    if isinstance(pk, ed448.Ed448PublicKey):
        return ("Ed448", None)
    return (pk.__class__.__name__, None)



def oid_display(oid: Any) -> str:
    """Return a readable OID label while preserving the dotted value."""
    dotted = getattr(oid, "dotted_string", None) or str(oid)
    friendly = _KNOWN_OID_NAMES.get(dotted)
    if friendly:
        return f"{friendly} ({dotted})"
    name = getattr(oid, "_name", None)
    if not name and isinstance(oid, str):
        try:
            name = getattr(ObjectIdentifier(oid), "_name", None)
        except Exception:
            name = None
    if name and name != "Unknown OID":
        return f"{name} ({dotted})"
    return dotted


def get_raw_extension_value(cert: cx509.Certificate, oid: str) -> Optional[bytes]:
    """Return an extension's DER payload, including Microsoft/private OIDs."""
    try:
        value = cert.extensions.get_extension_for_oid(ObjectIdentifier(oid)).value
    except Exception:
        return None

    raw = getattr(value, "value", None)
    if isinstance(raw, (bytes, bytearray)):
        return bytes(raw)

    public_bytes = getattr(value, "public_bytes", None)
    if callable(public_bytes):
        try:
            return bytes(public_bytes())
        except Exception:
            pass
    return None


def decode_asn1_text(data: bytes) -> Optional[str]:
    """Decode a DER string used by Microsoft template/OtherName extensions."""
    try:
        native = a_core.Asn1Value.load(data).native
        if isinstance(native, str):
            return native
        if isinstance(native, (bytes, bytearray)):
            data = bytes(native)
    except Exception:
        pass

    for encoding in ("utf-8", "utf-16-be", "utf-16-le", "ascii"):
        try:
            text = data.decode(encoding).strip("\x00")
            if text:
                return text
        except Exception:
            continue
    return None


def get_certificate_template_info(cert: cx509.Certificate) -> Dict[str, Any]:
    """Return Microsoft certificate template name, OID and major/minor version."""
    result: Dict[str, Any] = {
        "name": None,
        "oid": None,
        "major": None,
        "minor": None,
    }

    raw_name = get_raw_extension_value(cert, OID_MS_CERT_TEMPLATE_NAME)
    if raw_name:
        result["name"] = decode_asn1_text(raw_name)

    raw_info = get_raw_extension_value(cert, OID_MS_CERT_TEMPLATE_INFO)
    if not raw_info:
        return result

    try:
        info = _MsCertificateTemplateInfo.load(raw_info)
        result["oid"] = info["template_id"].dotted
        major = info["major_version"].native
        minor = info["minor_version"].native
        result["major"] = int(major) if major is not None else None
        result["minor"] = int(minor) if minor is not None else None
        return result
    except Exception:
        pass

    # Be tolerant of non-canonical encoders / omitted version fields.
    try:
        seq = a_core.Sequence.load(raw_info)
        if len(seq) > 0:
            first = seq[0].native
            result["oid"] = str(first) if first is not None else None
        if len(seq) > 1 and seq[1].native is not None:
            result["major"] = int(seq[1].native)
        if len(seq) > 2 and seq[2].native is not None:
            result["minor"] = int(seq[2].native)
    except Exception:
        pass
    return result



def get_certificate_object_sid(cert: cx509.Certificate) -> Optional[str]:
    """Return the Object SID from the Microsoft NTDS CA Security extension."""
    raw = get_raw_extension_value(cert, OID_MS_NTDS_CA_SECURITY)
    if not raw:
        return None
    try:
        ntds = _NtdsCASecurityExt.load(raw)
        other_name = ntds["other_name"]
        if other_name["type_id"].dotted != OID_MS_NTDS_OBJECT_SID:
            return None
        sid_value = other_name["value"]["value"].native
        if isinstance(sid_value, str):
            return sid_value
        if isinstance(sid_value, (bytes, bytearray)):
            return bytes(sid_value).decode("ascii", "replace")
    except Exception:
        return None
    return None


def get_certificate_san_entries(cert: cx509.Certificate) -> List[Dict[str, Any]]:
    """Return structured SAN entries, decoding Microsoft UPN and AD objectGUID."""
    try:
        san = cert.extensions.get_extension_for_class(cx509.SubjectAlternativeName).value
    except Exception:
        return []

    result: List[Dict[str, Any]] = []
    for name in san:
        item: Dict[str, Any] = {"type": None, "value": None, "oid": None, "display": None}
        if isinstance(name, cx509.DNSName):
            item.update(type="DNS", value=name.value, display=f"DNS={name.value}")
        elif isinstance(name, cx509.RFC822Name):
            item.update(type="Email", value=name.value, display=f"Email={name.value}")
        elif isinstance(name, cx509.UniformResourceIdentifier):
            item.update(type="URI", value=name.value, display=f"URI={name.value}")
        elif isinstance(name, cx509.IPAddress):
            value = str(name.value)
            item.update(type="IP", value=value, display=f"IP={value}")
        elif isinstance(name, cx509.RegisteredID):
            value = name.value.dotted_string
            item.update(type="RID", value=value, oid=value, display=f"RID={value}")
        elif isinstance(name, cx509.DirectoryName):
            value = name.value.rfc4514_string()
            item.update(type="DirectoryName", value=value, display=f"DirectoryName={value}")
        elif isinstance(name, cx509.OtherName):
            oid = name.type_id.dotted_string
            item["oid"] = oid
            if oid == OID_MS_UPN:
                value = decode_asn1_text(name.value) or name.value.hex()
                item.update(type="UPN", value=value, display=f"UPN={value}")
            elif oid == OID_MS_AD_GUID:
                value = None
                try:
                    raw_guid = a_core.OctetString.load(name.value).native
                    if isinstance(raw_guid, (bytes, bytearray)) and len(raw_guid) == 16:
                        value = str(uuid.UUID(bytes_le=bytes(raw_guid)))
                except Exception:
                    pass
                value = value or name.value.hex()
                item.update(type="AD-GUID", value=value, display=f"AD-GUID={value}")
            else:
                value = decode_asn1_text(name.value) or name.value.hex()
                item.update(
                    type="OtherName",
                    value=value,
                    display=f"OtherName[{oid}]={value}",
                )
        else:
            value = str(getattr(name, "value", name))
            item.update(type=name.__class__.__name__, value=value, display=value)
        result.append(item)
    return result


def get_certificate_san_details(cert: cx509.Certificate) -> List[str]:
    """Return display-ready SAN entries; use get_certificate_san_entries for structure."""
    return [str(item["display"]) for item in get_certificate_san_entries(cert)]


def get_certificate_application_policies(cert: cx509.Certificate) -> List[Dict[str, str]]:
    """Decode Microsoft Application Policies (1.3.6.1.4.1.311.21.10)."""
    raw = get_raw_extension_value(cert, OID_MS_APPLICATION_POLICIES)
    if not raw:
        return []
    try:
        infos = _ApplicationPolicyInfos.load(raw)
    except Exception:
        return []

    result: List[Dict[str, str]] = []
    for info in infos:
        try:
            dotted = info["policy_identifier"].dotted
        except Exception:
            continue
        result.append({"oid": dotted, "display": oid_display(dotted)})
    return result


def get_certificate_key_usage(cert: cx509.Certificate) -> List[str]:
    """Return enabled KeyUsage flags with X.509 spelling."""
    try:
        ku = cert.extensions.get_extension_for_class(cx509.KeyUsage).value
    except Exception:
        return []

    values: List[str] = []
    for attr, label in (
        ("digital_signature", "digitalSignature"),
        ("content_commitment", "contentCommitment"),
        ("key_encipherment", "keyEncipherment"),
        ("data_encipherment", "dataEncipherment"),
        ("key_agreement", "keyAgreement"),
        ("key_cert_sign", "keyCertSign"),
        ("crl_sign", "cRLSign"),
    ):
        if getattr(ku, attr):
            values.append(label)
    if ku.key_agreement:
        if ku.encipher_only:
            values.append("encipherOnly")
        if ku.decipher_only:
            values.append("decipherOnly")
    return values


def get_certificate_extended_key_usage(cert: cx509.Certificate) -> List[Dict[str, str]]:
    """Return EKUs as structured OID/display entries."""
    try:
        eku = cert.extensions.get_extension_for_class(cx509.ExtendedKeyUsage).value
    except Exception:
        return []
    return [
        {"oid": oid.dotted_string, "display": oid_display(oid)}
        for oid in eku
    ]


def get_certificate_policies(cert: cx509.Certificate) -> List[Dict[str, str]]:
    """Return standard X.509 Certificate Policies."""
    try:
        policies = cert.extensions.get_extension_for_class(cx509.CertificatePolicies).value
    except Exception:
        return []
    result: List[Dict[str, str]] = []
    for policy in policies:
        oid = policy.policy_identifier
        result.append({"oid": oid.dotted_string, "display": oid_display(oid)})
    return result


def get_certificate_aia(cert: cx509.Certificate) -> List[Dict[str, str]]:
    """Return Authority Information Access entries."""
    try:
        aia = cert.extensions.get_extension_for_class(cx509.AuthorityInformationAccess).value
    except Exception:
        return []
    result: List[Dict[str, str]] = []
    for desc in aia:
        location = str(getattr(desc.access_location, "value", desc.access_location))
        result.append({
            "method_oid": desc.access_method.dotted_string,
            "method": oid_display(desc.access_method),
            "location": location,
        })
    return result


def get_certificate_crl_distribution_points(cert: cx509.Certificate) -> List[str]:
    """Return all full-name CRL distribution point values."""
    try:
        cdp = cert.extensions.get_extension_for_class(cx509.CRLDistributionPoints).value
    except Exception:
        return []
    result: List[str] = []
    for point in cdp:
        for general_name in point.full_name or []:
            result.append(str(getattr(general_name, "value", general_name)))
    return result


def get_certificate_extension_summaries(cert: cx509.Certificate) -> List[Dict[str, Any]]:
    """Return a generic inventory of every X.509 extension present in the certificate."""
    result: List[Dict[str, Any]] = []
    for ext in cert.extensions:
        result.append({
            "oid": ext.oid.dotted_string,
            "name": oid_display(ext.oid),
            "critical": bool(ext.critical),
            "value_type": ext.value.__class__.__name__,
        })
    return result


def parse_certificate_details(
    cert: cx509.Certificate,
) -> Dict[str, Any]:
    """Parse a certificate into reusable structured details.

    In addition to generic X.509 metadata, this decodes the Microsoft AD CS
    extensions carried by the certificate itself: template information, NTDS
    Object SID, UPN/AD objectGUID SAN OtherNames, and Application Policies.
    No AD CS configuration or callback metadata is consulted.
    """
    try:
        basic_constraints = cert.extensions.get_extension_for_class(cx509.BasicConstraints).value
        is_ca = bool(basic_constraints.ca)
        path_length = basic_constraints.path_length
    except Exception:
        is_ca = False
        path_length = None

    try:
        sig_hash = cert.signature_hash_algorithm.name
    except Exception:
        sig_hash = None

    try:
        ski = cert.extensions.get_extension_for_class(cx509.SubjectKeyIdentifier).value.digest.hex()
    except Exception:
        ski = None

    try:
        aki_value = cert.extensions.get_extension_for_class(cx509.AuthorityKeyIdentifier).value
        aki = aki_value.key_identifier.hex() if aki_value.key_identifier else None
    except Exception:
        aki = None

    pk_type, pk_bits = get_public_key_info(cert)
    template = get_certificate_template_info(cert)
    app_policies = get_certificate_application_policies(cert)
    eku = get_certificate_extended_key_usage(cert)
    aia = get_certificate_aia(cert)

    not_before = getattr(cert, "not_valid_before_utc", None) or cert.not_valid_before
    not_after = getattr(cert, "not_valid_after_utc", None) or cert.not_valid_after

    return {
        "subject": cert.subject.rfc4514_string(),
        "issuer": cert.issuer.rfc4514_string(),
        "serial_number": cert.serial_number,
        "serial_hex": format(cert.serial_number, "x"),
        "version": getattr(cert.version, "name", str(cert.version)),
        "not_valid_before": not_before,
        "not_valid_after": not_after,
        "basic_constraints": {
            "is_ca": is_ca,
            "path_length": path_length,
        },
        "signature": {
            "oid": cert.signature_algorithm_oid.dotted_string,
            "display": oid_display(cert.signature_algorithm_oid),
            "hash": sig_hash,
        },
        "public_key": {
            "type": pk_type,
            "bits": pk_bits,
        },
        "fingerprints": {
            "sha256": cert.fingerprint(hashes.SHA256()).hex(),
        },
        "subject_key_identifier": ski,
        "authority_key_identifier": aki,
        "microsoft": {
            "template": template,
            "object_sid": get_certificate_object_sid(cert),
            "application_policies": app_policies,
        },
        "san": get_certificate_san_entries(cert),
        "key_usage": get_certificate_key_usage(cert),
        "extended_key_usage": eku,
        "certificate_policies": get_certificate_policies(cert),
        "aia": aia,
        "crl_distribution_points": get_certificate_crl_distribution_points(cert),
        "extensions": get_certificate_extension_summaries(cert),
    }


def parse_certificate_file(
    path: str,
) -> Dict[str, Any]:
    """Load and parse a PEM/DER/base64 certificate file in one call."""
    details = parse_certificate_details(load_certificate_file(path))
    details["file"] = path
    return details


def scan_cert_paths(cert_dir: str) -> List[str]:
    return [
        os.path.join(root, name)
        for root, _, files in os.walk(cert_dir)
        for name in files
        if os.path.splitext(name)[1].lower() in _CERT_EXTS
    ]


def revoked_serials_set(crl_path: Optional[str]) -> Set[int]:
    """Return the set of revoked serial numbers (as ints) from the CRL at `crl_path`."""
    if not crl_path:
        return set()
    crl = _load_existing_crl(crl_path)
    if not crl:
        return set()
    return {rc.serial_number for rc in _iter_revoked(crl)}


def is_certificate_revoked_by_crl(
    cert: Optional[cx509.Certificate],
    crl_path: Optional[str],
    issuer_cert: Optional[cx509.Certificate] = None,
) -> bool:
    """Return True when the certificate must be treated as revoked.

    This helper is intentionally fail-closed for authentication flows: a missing,
    unreadable, stale, not-yet-valid, wrongly issued, or badly signed CRL is
    treated exactly like a revoked certificate.
    """
    if cert is None or not crl_path or issuer_cert is None:
        return True

    try:
        crl = _load_existing_crl(crl_path)
        if crl is None:
            return True

        if crl.issuer != issuer_cert.subject:
            return True

        if not crl.is_signature_valid(issuer_cert.public_key()):
            return True

        now = datetime.now(timezone.utc)

        try:
            last_update = crl.last_update_utc
        except AttributeError:
            last_update = crl.last_update
            if last_update.tzinfo is None:
                last_update = last_update.replace(tzinfo=timezone.utc)

        try:
            next_update = crl.next_update_utc
        except AttributeError:
            next_update = crl.next_update
            if next_update is not None and next_update.tzinfo is None:
                next_update = next_update.replace(tzinfo=timezone.utc)

        if last_update is None or next_update is None:
            return True

        if now < last_update or now >= next_update:
            return True

        return any(
            revoked.serial_number == cert.serial_number
            for revoked in _iter_revoked(crl)
        )
    except Exception:
        return True

def _extract_cn_and_sans(cert: cx509.Certificate) -> tuple[str, list[str]]:
    try:
        cn_attr = cert.subject.get_attributes_for_oid(cx509.NameOID.COMMON_NAME)
        cn = cn_attr[0].value if cn_attr else ""
    except Exception:
        cn = ""

    sans_list: list[str] = []
    try:
        san_ext = cert.extensions.get_extension_for_class(cx509.SubjectAlternativeName).value
        for n in san_ext:
            v = getattr(n, "value", None)
            if v is None:
                v = str(n)
            sans_list.append(str(v))
    except Exception:
        pass

    return cn, sans_list


def _pick_key_params_from_existing(cert: cx509.Certificate) -> dict[str, Any]:
    pk = cert.public_key()
    params: dict[str, Any] = {}

    try:
        from cryptography.hazmat.primitives.asymmetric import rsa, ec, ed25519, ed448
        if hasattr(pk, "key_size") and pk.__class__.__name__.lower().startswith("rs"):
            params["key_type"] = "rsa"
            params["rsa_key_size"] = getattr(pk, "key_size", 2048) or 2048
            return params
        if hasattr(pk, "curve") and isinstance(getattr(pk, "curve", None), ec.EllipticCurve):
            params["key_type"] = "ec"
            curve = pk.curve
            curve_name = getattr(curve, "name", None)
            params["ec_curve"] = str(curve_name or "secp256r1")
            return params
        if isinstance(pk, ed25519.Ed25519PublicKey):
            params["key_type"] = "ed25519"
            return params
        if isinstance(pk, ed448.Ed448PublicKey):
            params["key_type"] = "ed448"
            return params
        if mldsa is not None:
            for variant, cls in (
                ("mldsa44", mldsa.MLDSA44PublicKey),
                ("mldsa65", mldsa.MLDSA65PublicKey),
                ("mldsa87", mldsa.MLDSA87PublicKey),
            ):
                if isinstance(pk, cls):
                    params["key_type"] = variant
                    return params
    except Exception:
        pass

    params["key_type"] = "rsa"
    params["rsa_key_size"] = 2048
    return params


def _atomic_write(path: str, data: bytes, mode=None) -> None:
    dirn = os.path.dirname(os.path.abspath(path)) or "."
    with tempfile.NamedTemporaryFile(dir=dirn, delete=False) as tmp:
        tmp.write(data)
        tmp.flush()
        os.fsync(tmp.fileno())
        tmp_path = tmp.name
    try:
        os.replace(tmp_path, path)
    finally:
        try:
            os.unlink(tmp_path)
        except Exception:
            pass
    if mode is not None:
        try:
            os.chmod(path, mode)
        except Exception:
            pass


def _write_deployed_file(path: str, data: bytes, mode: int) -> None:
    """Keep the existing inode; apply mode only when creating the file."""
    path = os.path.realpath(path)
    flags = os.O_WRONLY | os.O_NONBLOCK
    try:
        fd = os.open(path, flags | os.O_CREAT | os.O_EXCL, 0o600)
        created = True
    except FileExistsError:
        fd = os.open(path, flags)
        created = False
    with os.fdopen(fd, "wb") as f:
        if not stat.S_ISREG(os.fstat(f.fileno()).st_mode):
            raise ValueError(f"Not a regular file: {path}")
        f.write(data)
        f.flush()
        f.truncate()
        if created:
            os.fchmod(f.fileno(), mode)
        os.fsync(f.fileno())


def _copy_if_different(src: str, dst: Optional[str], mode: Optional[int] = None) -> None:
    if not dst:
        return

    src_abs = os.path.abspath(src)
    dst_abs = os.path.abspath(dst)

    if src_abs == dst_abs:
        return

    dirn = os.path.dirname(dst_abs) or "."
    os.makedirs(dirn, exist_ok=True)
    shutil.copy2(src_abs, dst_abs)

    if mode is not None:
        try:
            os.chmod(dst_abs, mode)
        except Exception:
            pass


def _resolve_storage_paths_from_ca(ca: Dict[str, Any]) -> Tuple[str, str]:
    storage = ca.get("storage_paths", {}) or {}

    certs_dir = (
        storage.get("cert_dir")
        or storage.get("certs_dir")
        or ca.get("__path_cert")
    )
    private_dir = (
        storage.get("private_dir")
        or ca.get("__path_private")
        or os.path.dirname(ca.get("__path_key") or "")
    )

    if not certs_dir:
        raise KeyError(f"Missing storage_paths.cert_dir/certs_dir for CA '{ca.get('id')}'")
    if not private_dir:
        raise KeyError(f"Missing storage_paths.private_dir for CA '{ca.get('id')}'")

    return certs_dir, private_dir


def _cmd_rotate_if_expiring(
    ca_id: str,
    crt_path: str,
    key_path: str,
    threshold_days: int,
    conf,
    write_fullchain_to_crt: bool = True,
    valid_days=365
) -> Dict[str, Any]:

    ca = _cli_find_ca_by_id(conf, ca_id)
    if not ca:
        raise LookupError(f"CA '{ca_id}' not found in adcs.yaml")

    if not os.path.isfile(crt_path):
        raise FileNotFoundError(f"crt file not found: {crt_path}")

    try:
        cert = load_certificate_file(crt_path)
    except Exception as e:
        raise ValueError(f"cannot parse certificate '{crt_path}': {e}") from e

    now = datetime.now(timezone.utc)
    not_after = cert.not_valid_after_utc
    days_left = (not_after - now).days
    if days_left > threshold_days:
        return {'ca_id': ca_id, 'rotated': False, 'days_left': days_left,
                'threshold_days': threshold_days, 'certificate_path': crt_path,
                'key_path': key_path}

    cn, sans = _extract_cn_and_sans(cert)
    request_id = uuid.uuid4().int
    total_valid_seconds = int((cert.not_valid_after_utc - cert.not_valid_before_utc).total_seconds())
    total_valid_seconds = int(valid_days * 24 * 3600)

    key_params = _pick_key_params_from_existing(cert)

    cert_obj, key_obj, cert_pem, key_pem = issue_cert_with_new_key(
        ca=ca,
        common_name=cn or "",
        subject_sans=sans,
        key_type=key_params.get("key_type", "rsa"),
        rsa_key_size=key_params.get("rsa_key_size", 2048),
        ec_curve=key_params.get("ec_curve", "secp256r1"),
        validity_seconds=total_valid_seconds,
        key_export_password=None,
    )

    cert_storage_dir = (
        ca.get('storage_paths', {}).get('cert_dir')
        or ca.get('storage_paths', {}).get('certs_dir')
        or ca.get('__path_cert')
        or os.path.dirname(crt_path)
    )
    private_storage_dir = (
        ca.get('storage_paths', {}).get('private_dir')
        or os.path.dirname(key_path)
    )

    _atomic_write(os.path.join(cert_storage_dir, f"{request_id}.pem"), cert_pem, mode=0o644)

    fullchain = _compose_fullchain_pem(
        cert_pem,
        conf=conf,
        ca=ca
    )

    if write_fullchain_to_crt:
        _write_deployed_file(crt_path, fullchain, mode=0o644)
    else:
        _write_deployed_file(crt_path, cert_pem, mode=0o644)

    _atomic_write(os.path.join(private_storage_dir, f"{request_id}.key.pem"), key_pem, mode=stat.S_IRUSR | stat.S_IWUSR)
    _write_deployed_file(key_path, key_pem, mode=0o600)

    return {'ca_id': ca_id, 'rotated': True, 'days_left': days_left,
            'threshold_days': threshold_days, 'certificate_path': crt_path,
            'key_path': key_path}


def _cli_find_ca_by_id(conf: Dict[str, Any], ca_id: str) -> Optional[Dict[str, Any]]:
    for ca in (conf.get("cas_list") or []):
        if str(ca.get("id")) == ca_id or str(ca.get("display_name")) == ca_id:
            return ca
    return None


def _guess_ca_common_name(crt_path: str, key_path: str, crl_path: str, parent_ca_id: Optional[str] = None) -> str:
    """Guess a reasonable CN for a new CA from the output file paths."""
    candidates = []
    for path in (crt_path, key_path, crl_path):
        if not path:
            continue
        name = os.path.basename(path)
        for suffix in ('.crt.pem', '.key.pem', '.crl.pem', '.pem', '.crt', '.key', '.crl', '.cer'):
            if name.endswith(suffix):
                name = name[:-len(suffix)]
                break
        if name:
            candidates.append(name)
    if candidates:
        first = candidates[0]
        if all(c == first for c in candidates):
            return first
        common = os.path.commonprefix(candidates).strip('._-')
        if common:
            return common
        return first
    return parent_ca_id or 'ca'


def _is_mldsa_private_key(key) -> bool:
    return (
        mldsa is not None
        and isinstance(key, (
            mldsa.MLDSA44PrivateKey,
            mldsa.MLDSA65PrivateKey,
            mldsa.MLDSA87PrivateKey,
        ))
    )

def _generate_private_key_for_type(
    *, key_type: str = "rsa", rsa_key_size: int = 2048,
    ec_curve: str = "secp256r1", mldsa_variant: str = "mldsa65",
):
    """Generate an RSA, ECC, EdDSA or ML-DSA key for local certificates."""
    kind = (key_type or "rsa").strip().lower().replace("_", "-")
    if kind == "rsa":
        if int(rsa_key_size) not in (2048, 3072, 4096):
            raise ValueError("--rsa-bits must be one of: 2048, 3072, 4096.")
        return rsa.generate_private_key(public_exponent=65537, key_size=int(rsa_key_size))
    if kind in ("ec", "ecc", "ecdsa"):
        curves = {
            "secp256r1": ec.SECP256R1, "prime256v1": ec.SECP256R1,
            "p-256": ec.SECP256R1, "secp384r1": ec.SECP384R1,
            "p-384": ec.SECP384R1, "secp521r1": ec.SECP521R1,
            "p-521": ec.SECP521R1, "secp256k1": ec.SECP256K1,
        }
        curve_name = (ec_curve or "secp256r1").strip().lower()
        curve_class = curves.get(curve_name)
        if curve_class is None:
            raise ValueError("--ec-curve must be one of: secp256r1, secp384r1, secp521r1 (aliases: prime256v1, p-256, p-384, p-521).")
        return ec.generate_private_key(curve_class())
    if kind == "ed25519":
        return ed25519.Ed25519PrivateKey.generate()
    if kind == "ed448":
        return ed448.Ed448PrivateKey.generate()
    if kind in ("mldsa", "ml-dsa", "mldsa44", "ml-dsa-44", "mldsa65", "ml-dsa-65", "mldsa87", "ml-dsa-87"):
        if mldsa is None:
            raise ValueError("ML-DSA requires a version of cryptography that supports ML-DSA keys and X.509 certificates (>= 49.0.0).")
        variant = (mldsa_variant or "mldsa65").strip().lower().replace("_", "-")
        if kind in ("mldsa44", "ml-dsa-44", "mldsa65", "ml-dsa-65", "mldsa87", "ml-dsa-87"):
            variant = kind
        variants = {
            "mldsa44": mldsa.MLDSA44PrivateKey, "ml-dsa-44": mldsa.MLDSA44PrivateKey, "44": mldsa.MLDSA44PrivateKey,
            "mldsa65": mldsa.MLDSA65PrivateKey, "ml-dsa-65": mldsa.MLDSA65PrivateKey, "65": mldsa.MLDSA65PrivateKey,
            "mldsa87": mldsa.MLDSA87PrivateKey, "ml-dsa-87": mldsa.MLDSA87PrivateKey, "87": mldsa.MLDSA87PrivateKey,
        }
        cls = variants.get(variant)
        if cls is None:
            raise ValueError("--mldsa-variant must be one of: mldsa44, mldsa65, mldsa87 (aliases: ml-dsa-44, ml-dsa-65, ml-dsa-87, 44, 65, 87).")
        return cls.generate()
    raise ValueError(f"Unsupported --key-type: {key_type}")


def _x509_signature_hash_for_key(key, hash_name: str = "sha256"):
    # Only RSA, ECDSA and DSA take an external hash algorithm.
    # Ed25519, Ed448 and ML-DSA sign with algorithm=None.
    if isinstance(key, (rsa.RSAPrivateKey, ec.EllipticCurvePrivateKey)):
        return _select_algo(hash_name)
    return None

def _private_key_pem_format_for_key(key):
    # OpenSSL's traditional private key format is not available for modern
    # algorithms such as ML-DSA. PKCS#8 is the portable format here.
    if _is_mldsa_private_key(key):
        return serialization.PrivateFormat.PKCS8
    return serialization.PrivateFormat.TraditionalOpenSSL

def _load_csr_public_key(csr_path: str):
    with open(csr_path, "rb") as f:
        data = f.read()
    try:
        csr = cx509.load_pem_x509_csr(data)
    except ValueError:
        csr = cx509.load_der_x509_csr(data)
    return csr.public_key()


def create_ca(
    crt_path: str,
    key_path: str,
    crl_path: str,
    valid_days: int = 3650,
    parent_ca: Optional[Dict[str, Any]] = None,
    common_name: Optional[str] = None,
    rsa_key_size: int = 4096,
    key_type: str = "rsa",
    ec_curve: str = "secp256r1",
    mldsa_variant: str = "mldsa65",
    csr_path: Optional[str] = None,
):
    """Create a new CA certificate/key and initialize an empty CRL.

    If parent_ca is None, the CA is self-signed. Otherwise the new CA is issued by parent_ca.
    Returns a small metadata dict describing what was created.
    """
    cn = (common_name or _guess_ca_common_name(
        crt_path, key_path, crl_path, parent_ca.get('id') if parent_ca else None
    )).strip()
    if not cn:
        raise ValueError('Could not determine Common Name for the new CA.')
    if int(valid_days) <= 0:
        raise ValueError('--valid-days must be a positive integer.')
    csr_public_key = None
    key = None
    key_type_l = (key_type or "rsa").lower()

    if csr_path:
        if parent_ca is None:
            raise ValueError('--csr-path with --create-ca requires --ca-id/--signer-ca-id; a CSR only contains a public key, so the new CA cannot self-sign.')
        csr_public_key = _load_csr_public_key(csr_path)
        key_type_l = "csr"
    elif key_type_l in ("ec", "ecc", "ecdsa"):
        curve_map = {
            "secp256r1": ec.SECP256R1(),
            "prime256v1": ec.SECP256R1(),
            "p-256": ec.SECP256R1(),
            "secp384r1": ec.SECP384R1(),
            "p-384": ec.SECP384R1(),
            "secp521r1": ec.SECP521R1(),
            "p-521": ec.SECP521R1(),
        }
        curve_name = (ec_curve or "secp256r1").lower()
        curve = curve_map.get(curve_name)
        if curve is None:
            raise ValueError('--ec-curve must be one of: secp256r1, secp384r1, secp521r1 (aliases: prime256v1, p-256, p-384, p-521).')
        key = ec.generate_private_key(curve)
    elif key_type_l in ("mldsa", "ml-dsa", "ml_dsa", "mldsa44", "ml-dsa-44", "mldsa65", "ml-dsa-65", "mldsa87", "ml-dsa-87"):
        if mldsa is None:
            raise ValueError('ML-DSA key generation requires cryptography with ML-DSA support, for example cryptography >= 47 with a compatible backend.')
        variant_name = (mldsa_variant or key_type_l or "mldsa65").lower().replace("_", "-")
        if key_type_l in ("mldsa44", "ml-dsa-44"):
            variant_name = "mldsa44"
        elif key_type_l in ("mldsa65", "ml-dsa-65"):
            variant_name = "mldsa65"
        elif key_type_l in ("mldsa87", "ml-dsa-87"):
            variant_name = "mldsa87"
        variant_map = {
            "mldsa44": mldsa.MLDSA44PrivateKey,
            "ml-dsa-44": mldsa.MLDSA44PrivateKey,
            "44": mldsa.MLDSA44PrivateKey,
            "mldsa65": mldsa.MLDSA65PrivateKey,
            "ml-dsa-65": mldsa.MLDSA65PrivateKey,
            "65": mldsa.MLDSA65PrivateKey,
            "mldsa87": mldsa.MLDSA87PrivateKey,
            "ml-dsa-87": mldsa.MLDSA87PrivateKey,
            "87": mldsa.MLDSA87PrivateKey,
        }
        cls = variant_map.get(variant_name)
        if cls is None:
            raise ValueError('--mldsa-variant must be one of: mldsa44, mldsa65, mldsa87 (aliases: ml-dsa-44, ml-dsa-65, ml-dsa-87, 44, 65, 87).')
        key = cls.generate()
        key_type_l = variant_name.replace("ml-dsa-", "mldsa")
    elif key_type_l == "rsa":
        if int(rsa_key_size) not in (2048, 3072, 4096):
            raise ValueError('--rsa-bits must be one of: 2048, 3072, 4096.')
        key = rsa.generate_private_key(public_exponent=65537, key_size=int(rsa_key_size))
    else:
        raise ValueError('--key-type must be one of: rsa, ec, mldsa.')

    public_key = csr_public_key if csr_public_key is not None else key.public_key()
    subject = cx509.Name([
        cx509.NameAttribute(cx509.NameOID.COMMON_NAME, cn),
    ])

    now = datetime.now(timezone.utc)
    issuer_name = subject
    signer_key = key
    issuer_cert = None
    is_self_signed = parent_ca is None

    if parent_ca is not None:
        issuer_name = cx509.load_der_x509_certificate(parent_ca['__certificate_der']).subject
        issuer_cert = cx509.load_der_x509_certificate(parent_ca['__certificate_der'])
        signer_key = parent_ca['__key_obj']

    builder = (
        cx509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(issuer_name)
        .public_key(public_key)
        .serial_number(cx509.random_serial_number())
        .not_valid_before(now - timedelta(minutes=5))
        .not_valid_after(now + timedelta(days=int(valid_days)))
        .add_extension(cx509.BasicConstraints(ca=True, path_length=None), critical=True)
        .add_extension(cx509.KeyUsage(
            digital_signature=False,
            content_commitment=False,
            key_encipherment=False,
            data_encipherment=False,
            key_agreement=False,
            key_cert_sign=True,
            crl_sign=True,
            encipher_only=False,
            decipher_only=False,
        ), critical=True)
        .add_extension(cx509.SubjectKeyIdentifier.from_public_key(public_key), critical=False)
    )

    if is_self_signed:
        builder = builder.add_extension(
            cx509.AuthorityKeyIdentifier.from_issuer_public_key(public_key), critical=False
        )
    else:
        try:
            builder = builder.add_extension(
                cx509.AuthorityKeyIdentifier.from_issuer_public_key(issuer_cert.public_key()), critical=False
            )
        except Exception:
            pass
        urls = (parent_ca.get('urls') or {}) if parent_ca else {}
        crl_http = urls.get('crl_http')
        if crl_http:
            builder = builder.add_extension(
                cx509.CRLDistributionPoints([
                    cx509.DistributionPoint(
                        full_name=[cx509.UniformResourceIdentifier(str(crl_http))],
                        relative_name=None,
                        reasons=None,
                        crl_issuer=None,
                    )
                ]),
                critical=False,
            )
        aia = []

        if urls.get("ca_issuers_http"):
            aia.append(cx509.AccessDescription(
                cx509.oid.AuthorityInformationAccessOID.CA_ISSUERS,
                cx509.UniformResourceIdentifier(str(urls["ca_issuers_http"]))
            ))

        if urls.get("ocsp_http"):
            aia.append(cx509.AccessDescription(
                cx509.oid.AuthorityInformationAccessOID.OCSP,
                cx509.UniformResourceIdentifier(str(urls["ocsp_http"]))
            ))

        if aia:
            builder = builder.add_extension(
                cx509.AuthorityInformationAccess(aia),
                critical=False
            )

    cert = builder.sign(private_key=signer_key, algorithm=_x509_signature_hash_for_key(signer_key))

    cert_pem = cert.public_bytes(serialization.Encoding.PEM)

    paths_to_create = [crt_path]
    if key is not None:
        paths_to_create.append(key_path)
    if key is not None:
        paths_to_create.append(crl_path)
    for path in paths_to_create:
        dirn = os.path.dirname(path) or '.'
        os.makedirs(dirn, exist_ok=True)

    _atomic_write(crt_path, cert_pem, mode=0o644)

    if key is not None:
        key_pem = key.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=_private_key_pem_format_for_key(key),
            encryption_algorithm=serialization.NoEncryption(),
        )
        _atomic_write(key_path, key_pem, mode=0o640)

        crl_builder = (
            cx509.CertificateRevocationListBuilder()
            .issuer_name(cert.subject)
            .last_update(now)
            .next_update(now + timedelta(days=7))
            .add_extension(cx509.CRLNumber(1), critical=False)
        )
        try:
            crl_builder = crl_builder.add_extension(
                cx509.AuthorityKeyIdentifier.from_issuer_public_key(public_key), critical=False
            )
        except Exception:
            pass
        crl = crl_builder.sign(private_key=key, algorithm=_x509_signature_hash_for_key(key))
        _write_crl_file(crl_path, crl.public_bytes(encoding=serialization.Encoding.PEM))
        _write_sidecar_num(_crlnum_sidecar_path(crl_path), 1)

    return {
        'common_name': cn,
        'self_signed': is_self_signed,
        'crt_path': crt_path,
        'key_path': key_path if key is not None else None,
        'crl_path': crl_path,
        'issuer': cn if is_self_signed else str(parent_ca.get('id') or parent_ca.get('display_name')),
        'key_type': key_type_l,
        'ec_curve': getattr(key.curve, 'name', None) if key is not None and isinstance(key, ec.EllipticCurvePrivateKey) else None,
        'mldsa_variant': key_type_l if key is not None and _is_mldsa_private_key(key) else None,
        'rsa_key_size': getattr(key, 'key_size', None) if key is not None and isinstance(key, rsa.RSAPrivateKey) else None,
        'csr_path': csr_path,
    }


def _cmd_create_ca(
    ca_id: Optional[str],
    crt_path: str,
    key_path: str,
    crl_path: str,
    aia_crl_base_url: str,
    valid_days: int = 3650,
    rsa_key_size: int = 4096,
    key_type: str = "rsa",
    ec_curve: str = "secp256r1",
    mldsa_variant: str = "mldsa65",
    conf=None,
    cn=None,
    csr_path: Optional[str] = None,
) -> Dict[str, Any]:
    parent_ca = None
    effective_crt_path = crt_path
    effective_key_path = key_path
    user_crt_path = crt_path
    user_key_path = key_path

    if ca_id:
        if conf is None:
            raise ValueError('Configuration is required when --ca-id is used.')
        parent_ca = _cli_find_ca_by_id(conf, ca_id)
        if not parent_ca:
            raise LookupError(f"parent CA '{ca_id}' not found in adcs.yaml")

        certs_dir, private_dir = _resolve_storage_paths_from_ca(parent_ca)
        os.makedirs(certs_dir, exist_ok=True)
        os.makedirs(private_dir, exist_ok=True)

        request_id = uuid.uuid4().int
        effective_crt_path = os.path.join(certs_dir, f"{request_id}.pem")
        effective_key_path = os.path.join(private_dir, f"{request_id}.key.pem")

    result = create_ca(
        crt_path=effective_crt_path,
        key_path=effective_key_path,
        crl_path=crl_path,
        valid_days=valid_days,
        parent_ca=parent_ca,
        rsa_key_size=rsa_key_size,
        key_type=key_type,
        ec_curve=ec_curve,
        mldsa_variant=mldsa_variant,
        common_name=cn,
        csr_path=csr_path,
    )

    if ca_id:
        _copy_if_different(
            effective_crt_path,
            user_crt_path,
            mode=None,
        )
        if result.get('key_path'):
            _copy_if_different(
                effective_key_path,
                user_key_path,
                mode=0o640,
            )


    slug = cn.lower().replace(' ', '_')
    display_name = cn.strip()
    aia_crl_base_url = aia_crl_base_url.rstrip('/')
    return {
        'id': slug,
        **({'issuer_ca_id': ca_id} if ca_id else {}),
        'display_name': display_name,
        'urls': {
            'crl_http': f'{aia_crl_base_url}/crl/{slug}/{os.path.basename(crl_path)}',
            'ca_issuers_http': f'{aia_crl_base_url}/certs/{slug}/{os.path.basename(crt_path)}',
        },
        'pem': {
            'certificate_path_pem': crt_path,
            'key_path_pem': key_path if result.get('key_path') else
                            f'/var/lib/adcs/pki/private/{slug}/{slug}.key.pem',
            'key_passphrase': None,
        },
        'crl': {'path_crl': crl_path},
        'storage_paths': {
            'cert_dir': f'/var/lib/adcs/pki/newcerts/{slug}/',
            'csr_dir': f'/var/lib/adcs/pki/csr/{slug}/',
            'private_dir': f'/var/lib/adcs/pki/private/{slug}/',
        },
    }



def _cmd_resign_crl(ca_id: str, next_update_hours: int = 8, bump_number: bool = True, conf=None) -> Dict[str, Any]:
    ca = _cli_find_ca_by_id(conf, ca_id)
    if not ca:
        raise LookupError(f"CA '{ca_id}' not found in adcs.yaml")

    ca_key = ca["__key_obj"]
    ca_cert_der = ca["__certificate_der"]
    crl_path = (ca.get("crl") or {}).get("path_crl")
    if not crl_path:
        raise KeyError("Missing crl.path_crl in CA config.")
    ca_cert = cx509.load_der_x509_certificate(ca_cert_der)

    new_num = resign_crl(
        ca_key=ca_key,
        ca_cert=ca_cert,
        crl_path=crl_path,
        bump_number=bump_number,
        next_update_hours=next_update_hours,
    )
    return {'ca_id': ca_id, 'crl_number': new_num, 'crl_path': crl_path}




def _der_len(n: int) -> bytes:
    if n < 0x80:
        return bytes([n])
    s = n.to_bytes((n.bit_length() + 7) // 8, "big")
    return bytes([0x80 | len(s)]) + s


def _der_tlv(tag: int, content: bytes) -> bytes:
    return bytes([tag]) + _der_len(len(content)) + content


def _der_sequence(*items: bytes) -> bytes:
    return _der_tlv(0x30, b"".join(items))


def _der_utf8_string(value: str) -> bytes:
    return _der_tlv(0x0C, value.encode("utf-8"))


def _der_oid(oid: str) -> bytes:
    parts = [int(x) for x in oid.split(".")]
    if len(parts) < 2:
        raise ValueError(f"Invalid OID: {oid}")

    first = 40 * parts[0] + parts[1]
    encoded = [first]

    for part in parts[2:]:
        if part == 0:
            encoded.append(0)
            continue
        tmp = []
        while part:
            tmp.append(part & 0x7F)
            part >>= 7
        for i in range(len(tmp) - 1, -1, -1):
            b = tmp[i]
            if i != 0:
                b |= 0x80
            encoded.append(b)

    return _der_tlv(0x06, bytes(encoded))


def _build_ket_application_policies_ext() -> cx509.UnrecognizedExtension:
    """Build Microsoft Application Policies extension containing CAExchange OID."""
    oid = ObjectIdentifier("1.3.6.1.4.1.311.21.10")
    value = _der_sequence(
        _der_sequence(
            _der_oid("1.3.6.1.4.1.311.21.5")
        )
    )
    return cx509.UnrecognizedExtension(oid, value)


def _build_ket_template_name_ext(template_name: str = "CAExchange") -> cx509.UnrecognizedExtension:
    """Build Microsoft Certificate Template Name extension."""
    oid = ObjectIdentifier("1.3.6.1.4.1.311.20.2")
    value = _der_sequence(_der_utf8_string(template_name))
    return cx509.UnrecognizedExtension(oid, value)


def create_ket_cert(
    *,
    ca: Dict[str, Any],
    common_name: str,
    valid_days: int = 7,
    rsa_key_size: int = 2048,
) -> Tuple[cx509.Certificate, Any, bytes, bytes]:
    """Generate a Microsoft KET/CAExchange-style certificate signed by the given CA."""
    if not common_name or not common_name.strip():
        raise ValueError("common_name is required")
    if int(valid_days) <= 0:
        raise ValueError("--valid-days must be a positive integer.")
    if int(rsa_key_size) not in (2048, 3072, 4096):
        raise ValueError("--rsa-bits must be one of: 2048, 3072, 4096.")

    priv = rsa.generate_private_key(public_exponent=65537, key_size=int(rsa_key_size))
    pub = priv.public_key()

    ca_cert = cx509.load_der_x509_certificate(ca["__certificate_der"])
    ca_key = ca["__key_obj"]

    name_attrs = [cx509.NameAttribute(NameOID.COMMON_NAME, common_name.strip())]

    now = datetime.now(timezone.utc)
    not_before = now - timedelta(minutes=5)
    not_after = now + timedelta(days=int(valid_days))

    builder = (
        cx509.CertificateBuilder()
        .subject_name(cx509.Name(name_attrs))
        .issuer_name(ca_cert.subject)
        .public_key(pub)
        .serial_number(cx509.random_serial_number())
        .not_valid_before(not_before)
        .not_valid_after(not_after)
        .add_extension(cx509.BasicConstraints(ca=False, path_length=None), critical=False)
        .add_extension(
            cx509.KeyUsage(
                digital_signature=False,
                content_commitment=False,
                key_encipherment=True,
                data_encipherment=False,
                key_agreement=False,
                key_cert_sign=False,
                crl_sign=False,
                encipher_only=False,
                decipher_only=False,
            ),
            critical=True,
        )
        .add_extension(
            cx509.ExtendedKeyUsage([ObjectIdentifier("1.3.6.1.4.1.311.21.5")]),
            critical=False,
        )
        .add_extension(cx509.SubjectKeyIdentifier.from_public_key(pub), critical=False)
        .add_extension(
            cx509.AuthorityKeyIdentifier.from_issuer_public_key(ca_key.public_key()),
            critical=False,
        )
        .add_extension(_build_ket_template_name_ext("CAExchange"), critical=False)
        .add_extension(_build_ket_application_policies_ext(), critical=False)
    )

    cert = builder.sign(private_key=ca_key, algorithm=_x509_signature_hash_for_key(ca_key))

    cert_pem = cert.public_bytes(encoding=serialization.Encoding.PEM)
    key_pem = priv.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    )
    return cert, priv, cert_pem, key_pem


def create_ocsp_cert(*, ca, common_name, valid_days=30, rsa_key_size=2048):
    """Issue a dedicated, short-lived OCSP signing certificate."""
    from cryptography.x509 import ocsp
    if not hasattr(ocsp.OCSPResponseBuilder, 'add_response_by_hash'):
        raise ValueError("OCSP requires cryptography >= 45")
    if not common_name.strip() or valid_days <= 0 or rsa_key_size not in (2048, 3072, 4096):
        raise ValueError("Invalid OCSP certificate name, validity or RSA key size")
    issuer = cx509.load_der_x509_certificate(ca["__certificate_der"])
    ca_key = ca["__key_obj"]
    now = datetime.now(timezone.utc)
    if not issuer.not_valid_before_utc <= now < issuer.not_valid_after_utc:
        raise ValueError("CA certificate is not currently valid")
    key = rsa.generate_private_key(public_exponent=65537, key_size=rsa_key_size)
    cert = (
        cx509.CertificateBuilder()
        .subject_name(cx509.Name([cx509.NameAttribute(NameOID.COMMON_NAME, common_name.strip())]))
        .issuer_name(issuer.subject)
        .public_key(key.public_key())
        .serial_number(cx509.random_serial_number())
        .not_valid_before(max(now - timedelta(minutes=5), issuer.not_valid_before_utc))
        .not_valid_after(min(now + timedelta(days=valid_days), issuer.not_valid_after_utc))
        .add_extension(cx509.BasicConstraints(ca=False, path_length=None), critical=True)
        .add_extension(cx509.KeyUsage(True, False, False, False, False, False, False, False, False), critical=True)
        .add_extension(cx509.ExtendedKeyUsage([cx509.oid.ExtendedKeyUsageOID.OCSP_SIGNING]), critical=False)
        .add_extension(cx509.OCSPNoCheck(), critical=False)
        .add_extension(cx509.SubjectKeyIdentifier.from_public_key(key.public_key()), critical=False)
        .add_extension(cx509.AuthorityKeyIdentifier.from_issuer_public_key(issuer.public_key()), critical=False)
        .sign(ca_key, _x509_signature_hash_for_key(ca_key))
    )
    cert.verify_directly_issued_by(issuer)
    return cert, key, cert.public_bytes(serialization.Encoding.PEM), key.private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()
    )


def _cmd_create_service_cert(
    *,
    ca_id: str,
    common_name: str,
    conf: Dict[str, Any],
    crt_path: Optional[str] = None,
    key_path: Optional[str] = None,
    rsa_bits: int = 2048,
    valid_days: int = 7,
    purpose: str = "ket",
) -> Dict[str, str]:
    ca = _cli_find_ca_by_id(conf, ca_id)
    if not ca:
        raise LookupError(f"CA not found: {ca_id}")

    if not common_name.strip():
        raise ValueError("--cn must not be empty")
    if int(rsa_bits) not in (2048, 3072, 4096):
        raise ValueError("--rsa-bits must be one of: 2048, 3072, 4096")
    if int(valid_days) <= 0:
        raise ValueError("--valid-days must be > 0")

    certs_dir, private_dir = _resolve_storage_paths_from_ca(ca)
    os.makedirs(certs_dir, exist_ok=True)
    os.makedirs(private_dir, exist_ok=True)

    create = create_ocsp_cert if purpose == "ocsp" else create_ket_cert
    _cert_obj, _key_obj, cert_pem, key_pem = create(
        ca=ca,
        common_name=common_name.strip(),
        valid_days=int(valid_days),
        rsa_key_size=int(rsa_bits),
    )

    request_id = uuid.uuid4().int
    storage_crt_path = os.path.join(certs_dir, f"{request_id}.pem")
    storage_key_path = os.path.join(private_dir, f"{request_id}.key.pem")

    fullchain_pem = _compose_fullchain_pem(cert_pem, conf=conf, ca=ca)

    _atomic_write(storage_crt_path, fullchain_pem, mode=0o644)
    _atomic_write(storage_key_path, key_pem, mode=0o640)

    if crt_path:
        _copy_if_different(storage_crt_path, crt_path, mode=0o644)
    if key_path:
        _copy_if_different(storage_key_path, key_path, mode=0o640)
    return {f'{purpose}_cert_pem': storage_crt_path, f'{purpose}_key_pem': storage_key_path}


def _read_all_bytes(paths: list[str]) -> bytes:
    out = b""
    for p in paths:
        if not p:
            continue
        if not os.path.isfile(p):
            raise FileNotFoundError(f"chain file not found: {p}")
        with open(p, "rb") as f:
            out += f.read()
            if not out.endswith(b"\n"):
                out += b"\n"
    return out

def _build_ca_chain_pem(conf: Dict[str, Any], ca: Dict[str, Any]) -> bytes:
    """
    Return CA certificates as PEM bytes, starting with the current CA certificate,
    then its issuer, and so on up to the root.
    """
    if not conf or not ca:
        return b""

    out = b""
    seen_ids: Set[str] = set()
    current = ca

    while current:
        current_id = str(current.get("id"))
        if current_id in seen_ids:
            raise ValueError(
                f"issuer_ca_id loop detected while resolving chain for CA '{ca.get('id')}'"
            )
        seen_ids.add(current_id)

        current_pem = current.get("__certificate_pem")
        if current_pem is None:
            cert_path = ((current.get("pem") or {}).get("certificate_path_pem"))
            if not cert_path:
                raise ValueError(
                    f"Missing pem.certificate_path_pem for CA '{current_id}'"
                )
            with open(cert_path, "r", encoding="utf-8") as f:
                current_pem = f.read()

        current_pem_bytes = (
            current_pem.encode("utf-8") if isinstance(current_pem, str) else current_pem
        )
        out += current_pem_bytes
        if not out.endswith(b"\n"):
            out += b"\n"

        issuer_ca_id = current.get("issuer_ca_id")
        if not issuer_ca_id:
            break

        issuer_key = str(issuer_ca_id)
        issuer_ca = _cli_find_ca_by_id(conf, issuer_key)
        if not issuer_ca:
            raise ValueError(f"issuer CA '{issuer_key}' not found in configuration")

        current = issuer_ca

    return out

def _compose_fullchain_pem(
    cert_pem: bytes,
    conf: Optional[Dict[str, Any]] = None,
    ca: Optional[Dict[str, Any]] = None
) -> bytes:
    fullchain = cert_pem
    if fullchain and not fullchain.endswith(b"\n"):
        fullchain += b"\n"

    if conf and ca:
        fullchain += _build_ca_chain_pem(conf, ca)


    return fullchain
