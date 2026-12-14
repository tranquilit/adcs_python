#!/usr/bin/env python3
# -*- coding: utf-8 -*-

import base64
from ruamel.yaml import YAML
yaml = YAML(typ="safe")
import os
import inspect
from pathlib import Path
from typing import Tuple

from asn1crypto import x509 as a_x509, core as a_core
from cryptography import x509
from cryptography.hazmat.primitives import serialization

from callback_loader import load_func
from flags_catalog import FLAG_CATALOG  # canonical table alias -> bitmask


# ---------------- Helpers: encoders for "human" extensions (CEP) ----------------

class MsftCertTemplateInfo(a_core.Sequence):
    _fields = [
        ('templateID', a_core.ObjectIdentifier),
        ('templateMajorVersion', a_core.Integer),
        ('templateMinorVersion', a_core.Integer),
    ]


class PolicyInfo(a_core.Sequence):
    _fields = [('policyIdentifier', a_core.ObjectIdentifier)]


class PolicyInfos(a_core.SequenceOf):
    _child_spec = PolicyInfo


def _encode_eku(oids):
    """EKU (2.5.29.37) -> SEQUENCE OF KeyPurposeId."""
    seq = a_x509.ExtKeyUsageSyntax([str(oid) for oid in oids])
    return seq.dump()


def _encode_app_policies(oids):
    """Application Policies (1.3.6.1.4.1.311.21.10) -> SEQUENCE OF PolicyInfo."""
    infos = PolicyInfos([
        PolicyInfo({'policyIdentifier': a_core.ObjectIdentifier(oid)}) for oid in oids
    ])
    return infos.dump()


def _encode_key_usage(bits_map: dict) -> bytes:
    """
    KeyUsage (2.5.29.15) -> DER BIT STRING (minimal).
    Order (i = bit index): 0..8 in the standard order.
    """
    order = [
        'digital_signature', 'content_commitment', 'key_encipherment',
        'data_encipherment', 'key_agreement', 'key_cert_sign',
        'crl_sign', 'encipher_only', 'decipher_only',
    ]
    max_i = -1
    for i, name in enumerate(order):
        if bits_map.get(name, False):
            max_i = i
    if max_i < 0:
        return b"\x03\x01\x00"

    num_bits = max_i + 1
    num_bytes = (num_bits + 7) // 8
    unused_bits = (num_bytes * 8) - num_bits

    data = bytearray(num_bytes)
    for i, name in enumerate(order):
        if bits_map.get(name, False):
            byte_idx = i // 8
            bit_pos = 7 - (i % 8)
            data[byte_idx] |= (1 << bit_pos)

    content = bytes([unused_bits]) + bytes(data)
    return b"\x03" + bytes([len(content)]) + content


def _encode_template_info(oid: str, major: int, minor: int):
    """Certificate Template Information (1.3.6.1.4.1.311.21.7)."""
    seq = MsftCertTemplateInfo({
        'templateID': a_core.ObjectIdentifier(oid),
        'templateMajorVersion': a_core.Integer(int(major)),
        'templateMinorVersion': a_core.Integer(int(minor)),
    })
    return seq.dump()


def _materialize_required_extensions_static_in_place(tpl: dict):
    """
    For each “human” extension of the template, compute DER + base64 if it is static,
    and mark dynamic ones (ntds_security/dynamic) without materializing them.
    """
    items = tpl.get("required_extensions", []) or []
    for ext in items:
        oid = ext.get("oid")
        if not oid:
            raise ValueError("required_extensions item without 'oid'")

        # Dynamic extensions are not materialized for CEP
        if "ntds_security" in ext or "dynamic" in ext:
            ext["__dynamic"] = True
            ext["__der"] = None
            ext["value_b64"] = None
            continue

        # Encoders for static ones
        if "eku_oids" in ext:
            oids = ext.get("eku_oids") or []
            if not isinstance(oids, list) or not oids:
                raise ValueError(f"EKU requires non-empty list 'eku_oids' for OID {oid}")
            der = _encode_eku(oids)

        elif "key_usage" in ext:
            ku = ext.get("key_usage") or {}
            if not isinstance(ku, dict):
                raise ValueError(f"KeyUsage requires mapping 'key_usage' for OID {oid}")
            der = _encode_key_usage(ku)

        elif "template_info" in ext:
            ti = ext.get("template_info") or {}
            t_oid = ti.get("oid")
            maj = ti.get("major_version")
            minv = ti.get("minor_version")
            if not t_oid or maj is None or minv is None:
                raise ValueError(f"template_info requires 'oid', 'major_version', 'minor_version' for OID {oid}")
            der = _encode_template_info(t_oid, maj, minv)

        elif "app_policies" in ext:
            aps = ext.get("app_policies") or []
            if not isinstance(aps, list) or not aps:
                raise ValueError(f"Application Policies requires non-empty list 'app_policies' for OID {oid}")
            der = _encode_app_policies(aps)

        else:
            raise ValueError(
                f"Extension {oid} has no recognized block. "
                f"Expected: eku_oids, key_usage, template_info, app_policies, or ntds_security/dynamic."
            )

        ext["__der"] = der
        ext["value_b64"] = base64.b64encode(der).decode('ascii')

    # For CEP: keep only static ones in required_extensions
    tpl["__all_required_extensions"] = list(items)
    tpl["required_extensions"] = [e for e in items if e.get("value_b64")]


def _ensure_cep_fields(tpl: dict):
    """
    Normalize fields expected by the CEP Jinja template to avoid UndefinedError.
    """
    tpl.setdefault("policy_schema", 2)
    tpl.setdefault("revision", {"major": 1, "minor": 0})
    tpl.setdefault("validity", {"validity_seconds": 31536000, "renewal_seconds": 0})
    tpl.setdefault("permissions", {"enroll": True, "auto_enroll": False})
    tpl.setdefault("private_key_attributes", {
        "minimal_key_length": 2048,
        "key_spec": 1,
        "algorithm_oid_reference": None,
        "crypto_providers": [
            "Microsoft Enhanced Cryptographic Provider v1.0",
            "Microsoft Base Cryptographic Provider v1.0",
        ],
    })
    tpl.setdefault("flags", {
        "private_key_flags": {},
        "subject_name_flags": {},
        "enrollment_flags": {},
        "general_flags": {},
    })
    tpl.setdefault("required_extensions", [])
    tpl.setdefault("ca_references", [])


# ---------------- Flags: compile booleans -> integer masks -------------------

def _compile_flags_value_bool_first(val, table: dict, *, field_name: str) -> int:
    """
    Compile a flag field into an integer.
    - dict[str,bool] -> OR of enabled aliases (via canonical table)
    - {'__raw__': int|str} -> raw escape hatch (hex/dec)
    - int -> unchanged (compat)
    - None -> 0
    """
    if val is None:
        return 0
    if isinstance(val, int):
        return val
    if isinstance(val, dict):
        if "__raw__" in val:  # optional escape hatch
            raw = val["__raw__"]
            return int(raw, 0) if isinstance(raw, str) else int(raw)
        out = 0
        for name, enabled in val.items():
            if not enabled:
                continue
            if name not in table:
                raise ValueError(f"Unknown flag '{name}' in {field_name}")
            bit = table[name]
            out |= int(bit, 0) if isinstance(bit, str) else int(bit)
        return out
    raise TypeError(
        f"{field_name} must be a mapping alias->bool, integer, or {{'__raw__': value}}; got {type(val).__name__}"
    )


SERVER_MASK = 0x000F0000
CLIENT_MASK = 0x0F000000
SERVER_SHIFT = 16
CLIENT_SHIFT = 24

def _set_nibble(mask: int, *, value: int, shift: int, field_mask: int) -> int:
    if value is None:
        return mask
    v = int(value)
    if not (0 <= v <= 15):
        raise ValueError(f"compat nibble must be 0..15, got {value}")
    mask &= ~field_mask
    mask |= (v & 0xF) << shift
    return mask


def _compile_flags_block(flags, aliases_root: dict) -> dict:
    """
    Compile the 4 flag families to integers, using the canonical table.
    Also inject privateKeyFlags compatibility nibbles (server/client) if provided.
    """
    flags = dict(flags or {})

    # Compile bool flags -> int
    for key in ("private_key_flags", "subject_name_flags", "enrollment_flags", "general_flags"):
        table = aliases_root.get(key, {})
        flags[key] = _compile_flags_value_bool_first(flags.get(key), table, field_name=key)

    # Optional: inject compatibility bitfields into private_key_flags
    compat = flags.get("private_key_compat") or {}
    if compat:
        pk = int(flags.get("private_key_flags", 0))
        pk = _set_nibble(pk, value=compat.get("min_ca", 0), shift=SERVER_SHIFT, field_mask=SERVER_MASK)
        pk = _set_nibble(pk, value=compat.get("min_client", 0), shift=CLIENT_SHIFT, field_mask=CLIENT_MASK)
        flags["private_key_flags"] = pk

    return flags

# ---------------- YAML loading & runtime context ----------------

def _pem_to_inner_b64(pem_text: str) -> str:
    parts = pem_text.split('-----')
    if len(parts) < 3:
        raise ValueError("Invalid PEM (missing headers)")
    return "".join(parts[2].strip().splitlines())


# --- CA keys: PEM or HSM (no environment variables) ---------------------------

def _load_ca_key(ca: dict):
    """
    Load the CA private key as either:
      - PEM mode (legacy) if ca['pem'] contains key_path_pem
      - HSM mode if ca['hsm'] is present

    HSM block schema (no environment variables used):
      hsm.pkcs11_lib    : path to PKCS#11 library (.so/.dll)
      hsm.pkcs11_uri    : token pkcs11_uri
      hsm.key_id        : CKA_ID as hex "a1b2c3..."
      hsm.user_pin      : PIN as plain text (dev)
      hsm.user_pin_file : path to a file whose first line contains the PIN (recommended)
    """
    from cryptography.hazmat.primitives import serialization

    pem = ca.get("pem", {}) or {}
    hsm = ca.get("hsm", {}) or {}

    has_pem_key = bool(pem.get("key_path_pem"))
    has_hsm     = bool(hsm)

    if has_pem_key and has_hsm:
        raise ValueError(f"CA '{ca.get('id','?')}': specify either 'pem.key_path_pem' or 'hsm', not both.")

    if not has_pem_key and not has_hsm:
        return

    # --- PEM mode (as before)
    if has_pem_key:
        key_path = pem.get("key_path_pem")
        key_pass = pem.get("key_passphrase")
        with open(key_path, "rb") as f:
            key_bytes = f.read()
        return serialization.load_pem_private_key(
            key_bytes, password=key_pass.encode() if key_pass else None
        )

    # --- HSM mode (PKCS#11)
    pkcs11_lib    = hsm.get("pkcs11_lib")
    pkcs11_uri   = hsm.get("pkcs11_uri")
    key_id        = hsm.get("key_id")  # bytes or hex str (normalized by myhsm)
    user_pin      = hsm.get("user_pin")  # string or null
    user_pin_file = hsm.get("user_pin_file")  # path to PIN file

    if not pkcs11_lib or not pkcs11_uri:
        raise ValueError(f"CA '{ca.get('id','?')}': hsm.pkcs11_lib and hsm.pkcs11_uri are required.")

    if not key_id :
        raise ValueError(f"CA '{ca.get('id','?')}': specify hsm.key_id (hex) ")

    # Resolve PIN: the file takes precedence if provided
    if user_pin_file:
        try:
            with open(user_pin_file, "r", encoding="utf-8") as f:
                first_line = f.readline()
            user_pin = (first_line or "").strip()
        except Exception as e:
            raise ValueError(f"Could not read hsm.user_pin_file='{user_pin_file}': {e}") from e

    # user_pin may remain empty if the token does not require a PIN (rare)
    if user_pin is None:
        user_pin = ""

    try:
        from myhsm import HSMRSAPrivateKey
    except Exception as e:
        raise RuntimeError("Module 'myhsm' not found. Place 'myhsm.py' next to 'adcs_config.py'.") from e

    return HSMRSAPrivateKey(
        lib_path=pkcs11_lib,
        pkcs11_uri=pkcs11_uri,
        user_pin=user_pin,
        key_id=key_id,
        rw=True,
        login_on_init=True,
    )


def load_yaml_conf(path="adcs.yaml", bypass_read_only=False, *, load_kerberos_cbt=True):
    """
    Load adcs.yaml, read global config and CAs, and record
    ONLY template declarations (callbacks) without building them.
    Templates will be built on demand (CEP/CES) via
    build_templates_for_policy_response(...).

    Local administration tools can set load_kerberos_cbt=False to skip
    reading the nginx certificate before initial provisioning. Server
    startup must keep the default True.
    """
    #from cryptography.hazmat.primitives import serialization

    with open(path, "r", encoding="utf-8") as f:
        cfg = yaml.load(f)

    conf = {}
    gbl = cfg.get("global", {})
    
    policy_provider = gbl.get("policy_provider", {})
    storage_paths_global = gbl.get("storage_paths", {}) or {}
    logging_cfg = gbl.get("logging", {}) or {}
    conf["path_list_request_id"] = gbl.get("path_list_request_id", "/var/lib/adcs/list_request_id")
    conf["next_update_hours_crl"] = gbl.get("next_update_hours_crl", 8)
    conf["tpm_pending_dir"] = gbl.get("tpm_pending_dir", "/var/lib/adcs/tpm-pending")
    conf["tpm_pending_challenge_max_age_seconds"] = int(gbl.get("tpm_pending_challenge_max_age_seconds",300,))

    # The application owns log verbosity and serialization only. Routing,
    # persistence and rotation are delegated to systemd/journald/rsyslog.
    log_format = str(logging_cfg.get("format", "json")).strip().lower()
    if log_format not in {"json", "text"}:
        raise ValueError("global.logging.format must be 'json' or 'text'")
    include_stack_trace = logging_cfg.get("include_stack_trace", True)
    if not isinstance(include_stack_trace, bool):
        raise ValueError("global.logging.include_stack_trace must be true or false")
    conf["logging"] = {
        "level": str(logging_cfg.get("level", "INFO")).upper(),
        "format": log_format,
        "include_stack_trace": include_stack_trace,
    }

    conf["policyid"] = policy_provider.get("policy_id")
    conf["policyfriendlyname"] = policy_provider.get("policyfriendlyname","CEP policy")
    conf["next_update_hours"] = policy_provider.get("next_update_hours", 8)

    conf["auth_callbacks"] = []

    # Authentication methods enabled at the reverse-proxy / SOAP layer.
    # Kerberos keeps the historical default. TLS client cert and
    # username/password are opt-in so they can be explicitly disabled.
    conf['auth_kerberos'] = True
    conf['auth_tls'] = False
    conf['auth_username_password'] = False
    conf['kerberos_hostname'] = None
    conf['kerberos_cbt_mode'] = 'enforce'  # off | monitor | enforce
    conf['kerberos_cbt_cert_path'] = "/etc/nginx/crt.pem"

    for adecl in (cfg.get("auth") or []):

        if adecl.get("kerberos") is not None:
            conf['auth_kerberos'] = bool(adecl["kerberos"])

        if adecl.get("tls") is not None:
            conf['auth_tls'] = bool(adecl["tls"])

        if adecl.get("username_password") is not None:
            conf['auth_username_password'] = bool(adecl["username_password"])

        if 'kerberos_hostname' in adecl:
            hostname = adecl['kerberos_hostname']
            if not isinstance(hostname, str) or not hostname.strip():
                raise ValueError("auth.kerberos_hostname must be a non-empty DNS name")
            hostname = hostname.strip().lower()
            if any(c in hostname for c in ('/', ':', '@', ' ', '\t', '\n')):
                raise ValueError("auth.kerberos_hostname must be a hostname (no scheme, port, or realm)")
            conf['kerberos_hostname'] = hostname

        if 'kerberos_cbt_mode' in adecl:
            mode = adecl['kerberos_cbt_mode']
            if not isinstance(mode, str) or mode.strip().lower() not in {'off', 'monitor', 'enforce'}:
                raise ValueError("auth.kerberos_cbt_mode must be off, monitor, or enforce")
            conf['kerberos_cbt_mode'] = mode.strip().lower()

        if 'kerberos_cbt_cert_path' in adecl:
            conf['kerberos_cbt_cert_path'] = adecl['kerberos_cbt_cert_path']

        cb = adecl.get("callback") or {}
        cb_path = cb.get("path")
        if not cb_path :
            continue
        cb_func = cb.get("func",'check_auth')
        conf["auth_callbacks"] = {"path": cb_path, "func": cb_func}

    # Fail startup if the configured TLS endpoint cannot be bound reliably.
    # Never derive CBT values from HTTP headers; they are client controlled.
    if conf['kerberos_cbt_mode'] != 'off':
        if not conf['auth_kerberos']:
            raise ValueError("Kerberos CBT enabled but Kerberos authentication disabled")
        cert_path = conf['kerberos_cbt_cert_path']
        if not isinstance(cert_path, str) or not os.path.isabs(cert_path):
            raise ValueError("auth.kerberos_cbt_cert_path must be an absolute certificate path")
        if load_kerberos_cbt:
            from kerberos_cbt import tls_server_end_point_application_data
            conf['kerberos_cbt_app_data'] = tls_server_end_point_application_data(cert_path)

    # Global fallbacks for storage
    conf["path_cert_fallback"] = storage_paths_global.get("cert_dir", "/tmp/certs")
    conf["path_csr_fallback"]  = storage_paths_global.get("csr_dir",  "/tmp/csr")

    # ---- CAs
    conf["cas_list"] = []
    conf["cas_by_refid"] = {}
    conf["cas_by_id"] = {}
    conf["cas_by_display_name"] = {}
    default_ca = None
    next_ca_refid = 0
    seen_ca_ids = set()
    seen_ca_display_names = set()

    for ca in cfg.get("cas", []) or []:
        ca_id = ca.get("id")
        if not ca_id:
            raise ValueError("Each CA must define a unique id")

        if ca_id in seen_ca_ids:
            raise ValueError(f"Duplicate CA id '{ca_id}'")

        if ca_id in seen_ca_display_names:
            raise ValueError(
                f"CA id '{ca_id}' conflicts with another CA display_name"
            )

        display_name = ca.get("display_name")
        if display_name:
            if display_name in seen_ca_display_names:
                raise ValueError(f"Duplicate CA display_name '{display_name}'")

            if display_name in seen_ca_ids:
                raise ValueError(
                    f"CA display_name '{display_name}' conflicts with another CA id"
                )

        seen_ca_ids.add(ca_id)
        if display_name:
            seen_ca_display_names.add(display_name)

        pem = ca.get("pem", {}) or {}
        if "certificate_inline_pem" in pem:
            raise ValueError("Inline PEM not allowed. Use pem.certificate_path_pem.")

        cert_path = pem.get("certificate_path_pem")
        if not cert_path:
            raise ValueError("Each CA must define pem.certificate_path_pem (public certificate path)")

        # Read the CA public certificate (unchanged)
        with open(cert_path, "r", encoding="utf-8") as f:
            cert_pem = f.read()
        cert_b64 = _pem_to_inner_b64(cert_pem)
        ca["__certificate_pem"] = cert_pem
        ca["__certificate_b64"] = cert_b64
        ca["__certificate_der"] = base64.b64decode(cert_b64)

        # CA private key: PEM (legacy) or HSM (new)
        try:
            ca["__key_obj"] = _load_ca_key(ca)
        except Exception:
            if not bypass_read_only:
                raise
            ca["__key_obj"] = None

        ces_path = (ca.get("urls") or {}).get("ces_path")
        if not ces_path:
            ca["__ces_path"] = f"/CES/{ca['id']}"
        else:
            ca["__ces_path"] = ces_path

        sp = ca.get("storage_paths", {}) or {}
        ca["__path_cert"] = sp.get("cert_dir") or sp.get("certs_dir") or conf["path_cert_fallback"]
        ca["__path_csr"]  = sp.get("csr_dir",  conf["path_csr_fallback"])
        # Inherit an explicitly configured global private directory only when
        # the CA does not override it, as also reported by `adcs-tool ca show`.
        ca["__path_private"] = sp.get("private_dir") or storage_paths_global.get("private_dir")

        refid = next_ca_refid
        next_ca_refid += 1
        ca["__refid"] = refid

        conf["cas_list"].append(ca)
        conf["cas_by_refid"][refid] = ca
        if ca.get("id"):
            conf["cas_by_id"][ca["id"]] = ca
        if ca.get("display_name"):
            conf["cas_by_display_name"][ca["display_name"]] = ca
        if ca.get("default"):
            default_ca = ca

        try:
            if ca.get('ket_cert_pem'):
                ket_cert_path = ca.get('ket_cert_pem')
                if not os.path.isfile(ket_cert_path):
                    raise ValueError(f"KET certificate file not found: {ket_cert_path}")
                with open(ket_cert_path, "r", encoding="utf-8") as f:
                    ket_cert_pem = f.read()
                cert_b64 = _pem_to_inner_b64(ket_cert_pem)
                ca["__ket_certificate_pem"] = ket_cert_pem
                ca["__ket_certificate_b64"] = cert_b64

            if ca.get('ket_key_pem'):
                ket_key_path = ca.get('ket_key_pem')
                if not os.path.isfile(ket_key_path):
                    raise ValueError(f"KET private key file not found: {ket_key_path}")
                with open(ket_key_path, "r", encoding="utf-8") as f:
                    ket_key_pem = f.read()
                ca["__ket_key_pem"] = ket_key_pem
        except Exception:
            if not bypass_read_only:
                raise

        # OCSP signing credentials are loaded once with the CA configuration.
        if ca.get('ocsp_cert_pem') or ca.get('ocsp_key_pem'):
            try:
                if not ca.get('ocsp_cert_pem') or not ca.get('ocsp_key_pem'):
                    raise ValueError(f"CA '{ca_id}' must define both ocsp_cert_pem and ocsp_key_pem")
                ca['__ocsp_issuer'] = x509.load_der_x509_certificate(ca['__certificate_der'])
                cert = x509.load_pem_x509_certificate(Path(ca['ocsp_cert_pem']).read_bytes())
                key = serialization.load_pem_private_key(Path(ca['ocsp_key_pem']).read_bytes(), password=None)
                if (key.public_key().public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
                        != cert.public_key().public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)):
                    raise ValueError('OCSP signing key does not match certificate')
                ca['__ocsp_cert_obj'], ca['__ocsp_key_obj'] = cert, key
            except Exception:
                if not bypass_read_only:
                    raise

    if conf["cas_list"]:
        conf["default_ca"] = default_ca or conf["cas_list"][0]

    # ---- Only remember template callbacks (no build here)
    conf["__template_decls__"] = []
    for tdecl in cfg.get("templates", []) or []:
        cb = (tdecl.get("callback") or {})
        cb_path   = cb.get("path")
        cb_define = cb.get("define",'define_template')
        cb_issue  = cb.get("issue",'emit_certificate')
        if not (cb_path and cb_define and cb_issue):
            raise ValueError("Each template must define callback.path / callback.define / callback.issue")

        cb_auth_methods = cb.get("auth_methods")
        if cb_auth_methods is None:
            cb_auth_methods = ["kerberos", "username_password", "tls"]
        elif not isinstance(cb_auth_methods, list) or not all(
            isinstance(method, str) and method.strip()
            for method in cb_auth_methods
        ):
            raise ValueError("callback.auth_methods must be a list of non-empty strings")
        else:
            cb_auth_methods = [method.strip() for method in cb_auth_methods]

        conf["__template_decls__"].append({
            "path": cb_path,
            "define": cb_define,
            "issue": cb_issue,
            "params": cb.get("params"),
            "auth_methods": cb_auth_methods,
        })
    return conf




def _callback_accepts_kwarg(func, name: str) -> bool:
    """Return True if a callback can receive the named keyword argument."""
    try:
        sig = inspect.signature(func)
    except (TypeError, ValueError):
        return False
    return (
        name in sig.parameters
        or any(p.kind == inspect.Parameter.VAR_KEYWORD for p in sig.parameters.values())
    )


def _callback_accepts_params(func) -> bool:
    """Backward-compatible helper for callers checking the optional `params` kwarg."""
    return _callback_accepts_kwarg(func, "params")


def _ignore_legacy_tls_template(func, request, auth_method) -> bool:
    """Return True when a legacy callback must not expose its template over TLS.

    Older callbacks do not know about ``auth_method`` and therefore cannot
    apply the TLS-specific filtering introduced with that argument. Preserve
    their historical behavior, but do not expose such a template when nginx
    has not explicitly confirmed the client certificate.
    """
    if auth_method != "tls" or _callback_accepts_kwarg(func, "auth_method"):
        return False

    headers = getattr(request, "headers", None)
    return headers is None or headers.get("X-Ssl-Authenticated") != "SUCCESS"


def _call_callback_with_params(func, *, params=None, **kwargs):
    """Call a callback while preserving compatibility with older signatures.

    `params` is only added when supported. `auth_method` is likewise removed
    when present in the call but absent from the callback signature. Callbacks
    accepting ``**kwargs`` continue to receive both optional values.
    """
    if _callback_accepts_params(func):
        kwargs["params"] = params

    if "auth_method" in kwargs and not _callback_accepts_kwarg(func, "auth_method"):
        kwargs.pop("auth_method")

    return func(**kwargs)

# ---------------- Per-request build (CEP/CES): templates + OIDs (stateless) -----

def build_templates_for_policy_response(
    conf: dict,
    *,
    username=None,
    request,
    auth_method=None,
    **kwargs
) -> Tuple[list[dict], list[dict]]:
    """
    Build **per-request** templates and a **per-request** OIDs registry.
    Does **not** mutate the global conf (no writes into conf["templates_*"] nor conf["oids_*"]).
    Returns: (templates_list, oids_list)
    """

    # Local OIDs registry (not global)
    oids_by_value: dict[str, int] = {}
    oids_by_refid: dict[int, dict] = {}
    oids_list: list[dict] = []
    next_oid_refid = 1

    def register_oid(value: str, group: int = 6, default_name=None) -> int:
        nonlocal next_oid_refid
        if not value:
            raise ValueError("register_oid: empty value")
        if value in oids_by_value:
            return oids_by_value[value]
        refid = next_oid_refid
        next_oid_refid += 1
        entry = {
            "value": value,
            "group": group,
            "default_name": default_name or f"OID {value}",
            "__refid": refid,
        }
        oids_list.append(entry)
        oids_by_refid[refid] = entry
        oids_by_value[value] = refid
        return refid

    templates_list: list[dict] = []

    # Prevent silent template routing collisions.
    # Same OID or same common_name must never map to two different callbacks.
    seen_template_oids: dict[str, str] = {}
    seen_template_names: dict[str, str] = {}

    # Build each template via its "define" callback
    for cb in conf.get("__template_decls__") or []:

        if auth_method not in (None, "cli") and auth_method not in cb.get("auth_methods", ["kerberos", "username_password", "tls"]):
            continue

        if cb["path"].startswith('/'):
            cb_path = cb["path"]
        else:
            cb_path = os.path.join(
                os.path.dirname(os.path.realpath(__file__)),
                cb["path"]
            )

        define_template = load_func(cb_path, cb["define"])

        # Backward compatibility: callbacks predating `auth_method` cannot
        # distinguish a valid TLS client-certificate request themselves. If
        # nginx did not mark the certificate as SUCCESS, ignore this template.
        if _ignore_legacy_tls_template(define_template, request, auth_method):
            continue

        tpl = _call_callback_with_params(
            define_template,
            params=cb.get("params"),
            app_conf=conf,                 # conf remains read-only
            username=username,
            request=request,
            auth_method=auth_method,
            **kwargs
        )
        if not tpl:
            continue
        if not isinstance(tpl, dict):
            raise TypeError(f"{cb['path']}:{cb['define']} must return a dict")

        # Normalize for CEP Jinja
        _ensure_cep_fields(tpl)

        # Compile flag booleans -> integers
        tpl["flags"] = _compile_flags_block(tpl.get("flags"), FLAG_CATALOG)

        # Resolve CAs into __ca_refids (read-only in conf)
        resolved = []
        raw = tpl.get("ca_references") or []

        if not isinstance(raw, list):
            raise TypeError(
                f"Template '{tpl.get('common_name','?')}' ca_references must be a list"
            )

        for item in raw:
            cand = None
            if isinstance(item, int):
                cand = conf["cas_by_refid"].get(item)
            elif isinstance(item, str):
                cand = conf["cas_by_id"].get(item) or conf["cas_by_display_name"].get(item)
            if cand is None:
                raise ValueError(f"Template '{tpl.get('common_name','?')}' references unknown CA '{item}'")

            resolved.append(cand["__refid"])

        tpl["__ca_refids"] = resolved

        # Register the template OID in the **local** registry
        t_oid = (tpl.get("template_oid") or {}).get("value")
        if not t_oid:
            raise ValueError("define_template must set template_oid.value")

        t_name = tpl.get("common_name")
        if not t_name:
            raise ValueError("define_template must set common_name")

        src = f"{cb['path']}:{cb['define']}"

        if t_oid in seen_template_oids:
            raise ValueError(
                f"Duplicate template OID {t_oid}: "
                f"{seen_template_oids[t_oid]} and {src}"
            )

        if t_name in seen_template_names:
            raise ValueError(
                f"Duplicate template name {t_name}: "
                f"{seen_template_names[t_name]} and {src}"
            )

        seen_template_oids[t_oid] = src
        seen_template_names[t_name] = src

        policy_refid = register_oid(
            t_oid, group=9, default_name=(tpl.get("template_oid") or {}).get("name")
        )
        tpl["__policy_oid_reference"] = policy_refid

        # Register extension OIDs (local) and materialize statics
        for ext in tpl.get("required_extensions", []) or []:
            dotted = ext.get("oid")
            if not dotted:
                raise ValueError("Each required_extension must have an 'oid'")
            ext_refid = register_oid(dotted, group=6)
            ext["__oid_reference"] = ext_refid

        _materialize_required_extensions_static_in_place(tpl)

        # Remember emission callback (for CES)
        tpl["__callback"] = {"path": cb["path"], "issue": cb["issue"], "params": cb.get("params")}

        templates_list.append(tpl)

    return templates_list, oids_list
