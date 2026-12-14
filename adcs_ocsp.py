"""CRL-backed OCSP responses using dedicated signing credentials."""
import logging
from datetime import datetime, timedelta, timezone
from pathlib import Path

from asn1crypto import ocsp as asn1_ocsp
from cryptography import x509
from cryptography.exceptions import UnsupportedAlgorithm
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.x509 import ocsp
from cryptography.x509.oid import ExtendedKeyUsageOID, ExtensionOID, CRLEntryExtensionOID

from utils_crt import _load_existing_crl, _x509_signature_hash_for_key

logger = logging.getLogger(__name__)


def error_response(status):
    return ocsp.OCSPResponseBuilder.build_unsuccessful(status).public_bytes(serialization.Encoding.DER)


def _find_issuer(req, cas):
    """Use the native OCSP builder to calculate both issuer hashes."""
    for ca in cas:
        if not ca.get('ocsp_cert_pem') or not ca.get('ocsp_key_pem'):
            continue
        issuer = x509.load_der_x509_certificate(ca['__certificate_der'])
        # Avoid opening unrelated signing certificates.
        digest = hashes.Hash(req.hash_algorithm)
        digest.update(issuer.subject.public_bytes())
        if digest.finalize() != req.issuer_name_hash:
            continue
        cert = x509.load_pem_x509_certificate(Path(ca['ocsp_cert_pem']).read_bytes())
        ref = ocsp.OCSPRequestBuilder().add_certificate(cert, issuer, req.hash_algorithm).build()
        if (ref.issuer_name_hash, ref.issuer_key_hash) == (req.issuer_name_hash, req.issuer_key_hash):
            return ca, issuer, cert
    return None


def ocsp_response(data, cas):
    """Return a DER response, never report GOOD from an unavailable or invalid CRL."""
    try:
        req = ocsp.load_der_ocsp_request(data)
        # Accessing the hash algorithm also rejects unsupported CertID algorithms.
        req.hash_algorithm
        for ext in req.extensions:
            if isinstance(ext.value, x509.OCSPNonce):
                # RFC 9654: reject empty nonces and nonces longer than 128 octets.
                if not 1 <= len(ext.value.nonce) <= 128:
                    raise ValueError('Invalid OCSP nonce length')
            elif ext.critical:
                raise ValueError('Unsupported critical OCSP request extension')
        # cryptography does not expose singleRequestExtensions. No critical
        # extension at this level is supported by this responder.
        requests = asn1_ocsp.OCSPRequest.load(data, strict=True)['tbs_request']['request_list']
        if len(requests) != 1:
            raise ValueError('Only one certificate per OCSP request is supported')
        for ext in requests[0]['single_request_extensions']:
            if ext['critical'].native:
                raise ValueError('Unsupported critical OCSP single request extension')
    except (ValueError, UnsupportedAlgorithm, x509.DuplicateExtension, NotImplementedError):
        return error_response(ocsp.OCSPResponseStatus.MALFORMED_REQUEST)

    try:
        match = _find_issuer(req, cas)
        if match is None:
            return error_response(ocsp.OCSPResponseStatus.UNAUTHORIZED)
        ca, issuer, cert = match
        if not hasattr(ocsp.OCSPResponseBuilder, 'add_response_by_hash'):
            raise ValueError('OCSP requires cryptography >= 45')
        now = datetime.now(timezone.utc)
        cert.verify_directly_issued_by(issuer)
        if not all(c.not_valid_before_utc <= now < c.not_valid_after_utc for c in (cert, issuer)):
            raise ValueError('OCSP signing certificate or issuer is not currently valid')
        if ExtendedKeyUsageOID.OCSP_SIGNING not in cert.extensions.get_extension_for_class(x509.ExtendedKeyUsage).value:
            raise ValueError('Missing OCSPSigning EKU')
        if not cert.extensions.get_extension_for_class(x509.KeyUsage).value.digital_signature:
            raise ValueError('Missing digitalSignature key usage')
        key = serialization.load_pem_private_key(Path(ca['ocsp_key_pem']).read_bytes(), password=None)
        crl = _load_existing_crl(ca['crl']['path_crl'])
        if (crl is None or crl.issuer != issuer.subject or not crl.is_signature_valid(issuer.public_key())
                or crl.next_update_utc is None or not crl.last_update_utc <= now < crl.next_update_utc):
            raise ValueError('Missing, invalid or expired CRL')
        # Only complete, direct, unpartitioned CRLs are supported.
        for ext in crl.extensions:
            if (ext.oid in (ExtensionOID.DELTA_CRL_INDICATOR, ExtensionOID.ISSUING_DISTRIBUTION_POINT,
                            ExtensionOID.FRESHEST_CRL)
                    or (ext.critical and ext.oid not in (ExtensionOID.AUTHORITY_KEY_IDENTIFIER, ExtensionOID.CRL_NUMBER))):
                raise ValueError('Unsupported CRL scope or critical extension')
        revoked = crl.get_revoked_certificate_by_serial_number(req.serial_number)
        reason = None
        if revoked is not None:
            for ext in revoked.extensions:
                if (ext.oid == CRLEntryExtensionOID.CERTIFICATE_ISSUER
                        or (ext.critical and not isinstance(ext.value, (x509.CRLReason, x509.InvalidityDate)))):
                    raise ValueError('Unsupported CRL entry extension')
                if isinstance(ext.value, x509.CRLReason):
                    reason = ext.value.reason
            if reason == x509.ReasonFlags.remove_from_crl:
                raise ValueError('Unexpected removeFromCRL entry in a complete CRL')
        response = (
            ocsp.OCSPResponseBuilder()
            .add_response_by_hash(
                issuer_name_hash=req.issuer_name_hash,
                issuer_key_hash=req.issuer_key_hash,
                serial_number=req.serial_number,
                algorithm=req.hash_algorithm,
                cert_status=ocsp.OCSPCertStatus.REVOKED if revoked is not None else ocsp.OCSPCertStatus.GOOD,
                this_update=crl.last_update_utc,
                next_update=min(crl.next_update_utc, now + timedelta(minutes=5),
                                cert.not_valid_after_utc, issuer.not_valid_after_utc),
                revocation_time=revoked.revocation_date_utc if revoked is not None else None,
                revocation_reason=reason,
            )
            .responder_id(ocsp.OCSPResponderEncoding.HASH, cert)
            .certificates([cert])
        )
        for ext in req.extensions:
            if isinstance(ext.value, x509.OCSPNonce):
                response = response.add_extension(ext.value, critical=False)
        return response.sign(key, _x509_signature_hash_for_key(key)).public_bytes(serialization.Encoding.DER)
    except Exception:
        # A local signing or CRL failure must not result in a signed GOOD response.
        logger.exception('Unable to generate OCSP response')
        return error_response(ocsp.OCSPResponseStatus.TRY_LATER)
