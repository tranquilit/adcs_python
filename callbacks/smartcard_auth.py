from utils import ldap_text, ldap_sid
import re
from datetime import datetime, timedelta
from typing import Optional, Dict, Any
from asn1crypto import core as a_core
from cryptography import x509 as cx509
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import rsa, ec, dsa
from cryptography.x509.oid import (
    ExtensionOID,
    NameOID,
    AuthorityInformationAccessOID,
    ObjectIdentifier as CObjectIdentifier,
)

from cryptography.x509.extensions import ExtensionNotFound

# As before
from flask import g
from utils import NtdsCASecurityExt,search_user_ldap3,validate_csr
from utils import _apply_static_extensions, is_client_certificate_valid_for_ca_reference
import hashlib


# ============================================================
# 1) Template definition for CEP (dynamic per user)
# ============================================================

template_oid           = "1.3.6.1.4.1.311.21.8.942.1"
template_name          = "adcswebuser_smartcard"
template_major_version = 100
template_minor_version = 3
auto_enroll            = True

def define_template(*, app_conf, username=None, request=None, params=None, auth_method=None):
    validity_seconds = 31536000       # 1 year
    renewal_seconds = 3628800         # 42 days
    auto_enroll = True

    # if ssl auth
    XSslClientSha1 = request.headers.get('X-Ssl-Client-Sha1', None)
    XSslAuthenticated = request.headers.get('X-Ssl-Authenticated', None)
    XSslClientDn = request.headers.get('X-Ssl-Client-Dn', None)
    XSslClientCert = request.headers.get('X-Ssl-Client-Cert', None)

    if auth_method == "tls":
        if not is_client_certificate_valid_for_ca_reference(
            XSslClientCert,
            (params or {}).get("ca_references", []),
            template_oid=template_oid,
        ):
            return None
        username = XSslClientDn.split('=', 1)[1]

    pac = g.get("pac_info", {})
    flags = pac.get("account_flags")
    # 0x0010 = ACB_NORMAL: regular user account
    # 0x0180 = workstation (0x80) or domain controller (0x100) account
    if flags is not None:
        is_user = bool(flags & 0x10) and not (flags & 0x180)
        if not is_user:
            return None
    elif not search_user_ldap3(
        userauth=username,
        ldap_filter=(
            "(!(userAccountControl:1.2.840.113556.1.4.803:=4096))"
            "(!(userAccountControl:1.2.840.113556.1.4.803:=8192))"
        ),
    ):
        # Query LDAP only when PAC flags are unavailable.
        return None

    return {
    # MS-XCEP Attributes/commonName: friendly/unique name of a CertificateEnrollmentPolicy within a GetPoliciesResponse
    # https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-xcep/cd22d3a0-f469-4a44-95ed-d10ce4dc2063
    "common_name": template_name,

    "template_oid": {
        # MS-CRTD msPKI-Cert-Template-OID: the certificate template OID
        # https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-crtd/4849b1d6-b6bf-405c-8e9c-28ede1874efa
        "value": template_oid,

        # MS-CRTD overview (template structures): template name/display name you expose in policy
        # https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-crtd/4c6950e4-1dc2-4ae3-98c3-b8919bb73822
        "name": template_name,

        # MS-CRTD msPKI-Template-Schema-Version: template schema version
        # https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-crtd/bf5bd40c-0d4d-44bd-870e-8a6bdea3ca88
        "major_version": template_major_version,

        # MS-CRTD msPKI-Template-Minor-Revision: template minor revision
        # https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-crtd/3c315531-7cb0-44de-afb9-5c6f9a8aea49
        "minor_version": template_minor_version,
    },

    # MS-XCEP CAReferenceCollection: references to issuing CAs returned by the policy response
    # https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-xcep/95baab3d-2f0b-42ad-897a-26565c5f723f
    "ca_references": params['ca_references'],

    # MS-XCEP Attributes/policySchema: schema version for the policy object
    # https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-xcep/cd22d3a0-f469-4a44-95ed-d10ce4dc2063
    "policy_schema": 2,

    "revision": {
        # MS-XCEP Revision/majorRevision: major revision of the policy item
        # https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-xcep/fc1bb552-591f-45bc-9b18-67e1fb20b394
        "major": template_major_version,

        # MS-XCEP Revision/minorRevision: minor revision of the policy item
        # https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-xcep/fc1bb552-591f-45bc-9b18-67e1fb20b394
        "minor": template_minor_version,
    },

    "validity": {
        # MS-XCEP CertificateValidity/validityPeriodSeconds: requested certificate validity (seconds)
        # https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-xcep/97bc077a-8f4b-4ab4-b78e-6b312a7642f9
        "validity_seconds": validity_seconds,

        # MS-XCEP CertificateValidity/renewalPeriodSeconds: renewal window (seconds)
        # https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-xcep/97bc077a-8f4b-4ab4-b78e-6b312a7642f9
        "renewal_seconds": renewal_seconds,
    },

    "permissions": {
        # MS-XCEP EnrollmentPermission/enroll: whether the principal can enroll
        # https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-xcep/cc5a0298-fd6b-41f1-a700-dad9f8e95842
        "enroll": True,

        # MS-XCEP EnrollmentPermission/autoEnroll: whether the principal can auto-enroll
        # https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-xcep/cc5a0298-fd6b-41f1-a700-dad9f8e95842
        "auto_enroll": auto_enroll,
    },

    "flags": {
        "hash_algorithm": "sha256",
        "private_key_flags": {
            # MS-XCEP privateKeyFlags: private key behavior flags (bitmask)
            # https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-xcep/cd22d3a0-f469-4a44-95ed-d10ce4dc2063
            #
            # AD CS equivalent: MS-CRTD msPKI-Private-Key-Flag (CT_FLAG_EXPORTABLE_KEY = 0x00000010)
            # https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-crtd/f6122d87-b999-4b92-bff8-f465e8949667
            "exportable_key": False,  # disallow exporting the private key

            # Added missing flags (all False => no behavior/mask change)
            "archive_private_key": False,                   # Archive the private key (KRA)
            "protect_private_key": False,                   # Strong private key protection
            "require_alternate_signature_algorithm": False, # Require alternate signature algorithm
            "require_same_key_renewal": False,              # Require same key on renewal
            "use_legacy_provider": False,                   # Use legacy provider (CSP)

            # TPM Key Attestation (AD CS)
            "attest_preferred": False,                      # Prefer key attestation if client can
            "attest_required": False,                       # Require key attestation
            "attestation_without_policy": False,            # Attest but do not add issuance policy

            # EK trust model (AD CS)
            "ek_trust_on_use": False,                       # EK trust on first use / credentials
            "ek_validate_cert": False,                      # Validate EK certificate (EKCert)
            "ek_validate_key": False,                       # Validate EK public key (allowlist)

            # Windows Hello
            "hello_logon_key": False,                       # Windows Hello for Business logon key
        },

        "subject_name_flags": {
            # MS-XCEP subjectNameFlags: Subject/SAN population rules (bitmask)
            # https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-xcep/cd22d3a0-f469-4a44-95ed-d10ce4dc2063
            #
            # AD CS equivalent list: MS-CRTD msPKI-Certificate-Name-Flag (CT_FLAG_*)
            # https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-crtd/1192823c-d839-4bc3-9b6b-fa8c53507ae1
            #
            # CA-side semantics: MS-WCCE msPKI-Certificate-Name-Flag
            # https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-wcce/a1f27ffb-7f74-4fa1-8841-7cde4ba0bcfe
            "add_dns_to_san": True,               # require/add DNS in SAN (directory-sourced)
            "add_upn_to_san": True,               # require/add UPN in SAN (directory-sourced)
            "add_email_to_san": True,             # require/add email in SAN (directory-sourced)

            "subject_require_directory_path": True,  # require directory path in Subject
            "subject_require_email": True,           # require email in Subject

            "subject_require_common_name": False,    # require CN in Subject (disabled)
            "subject_dns_as_cn": False,              # use DNS as Subject CN (disabled)

            "enrollee_supplies_subject": False,      # enrollee supplies Subject in CSR (disabled)
            "enrollee_supplies_san": False,          # enrollee supplies SAN in CSR (disabled)
            "old_cert_supplies_subject_and_alt_name": False,  # renewal reuses old Subject+SAN (disabled)

            "add_domain_dns_to_san": False,          # require/add root domain DNS in SAN (disabled)
            "add_spn_to_san": False,                 # require/add SPN in SAN (disabled)
            "add_directory_guid_to_san": False,      # require/add directory GUID in SAN (disabled)
        },

        "enrollment_flags": {
            # MS-XCEP enrollmentFlags: enrollment behavior flags (bitmask)
            # https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-xcep/cd22d3a0-f469-4a44-95ed-d10ce4dc2063
            #
            # AD CS equivalent list: MS-CRTD msPKI-Enrollment-Flag (CT_FLAG_*)
            # https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-crtd/ec71fd43-61c2-407b-83c9-b52272dec8a1
            "include_symmetric_algorithms": True,     # include symmetric algorithms (S/MIME-related)
            "publish_to_ds": True,                    # publish issued cert to directory
            "auto_enrollment": auto_enroll,           # allow auto-enrollment

            # AD CS: CT_FLAG_USER_INTERACTION_REQUIRED -> user consent/prompt required during enrollment
            # https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-crtd/ec71fd43-61c2-407b-83c9-b52272dec8a1
            "user_interaction_required": True,

            "pend_all_requests": False,               # all requests go pending (manager approval)
            "publish_to_kra_container": False,        # publish to KRA container
            "auto_enrollment_check_user_ds_certificate": False,  # block auto-enroll if valid cert exists
            "previous_approval_validate_reenrollment": False,    # reenrollment validation behavior
            "add_ocsp_nocheck": False,                # add id-pkix-ocsp-nocheck
            "enable_key_reuse_on_nt_token_keyset_storage_full": False,  # allow key reuse if token storage full
            "no_revocation_info_in_issued_certs": False,         # omit revocation info
            "include_basic_constraints_for_ee_certs": False,     # include basic constraints for EE certs
            "allow_enroll_on_behalf_of": False,       # allow enroll-on-behalf-of
            "allow_previous_approval_keybasedrenewal_validate_reenroll": False,  # key-based renewal behavior
            "issuance_policies_from_request": False,   # take issuance policies from CSR
            "skip_auto_renewal": False,               # disable auto-renewal
            "remove_invalid_certificate_from_personal_store": False,  # cleanup invalid certs from personal store

            # Added missing flags (all False => no behavior/mask change)
            "no_security_extension": False,           # Do not include security extension
            "do_not_include_sid_extension": False,    # Alias of no_security_extension (same bit)
        },

        "general_flags": {
            # MS-XCEP generalFlags: general template flags (machine/CA/cross-CA)
            # https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-xcep/cd22d3a0-f469-4a44-95ed-d10ce4dc2063
            #
            # Client processing semantics: MS-WCCE Certificate.Template.flags
            # https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-wcce/c07fc301-a7c1-4a61-ba91-142b751ad114
            "machine_type": False,  # not a machine template
            "ca_type": False,       # not a CA request template
            "cross_ca": False,      # not a cross-cert template

            # Added missing flags (all False => no behavior/mask change)
            "is_ca": False,                        # Alias for ca_type
            "auto_enrollment": False,              # General auto-enrollment flag
            "add_template_name": False,            # Add template name extension
            "do_not_persist_in_db": False,         # Do not persist in CA DB
            "is_default": False,                   # Template marked default
            "is_modified": False,                  # Template marked modified

            # Reserved/MUST ignore (kept for completeness/decoding)
            "add_email_reserved_ignore": False,
            "publish_to_ds_reserved_ignore": False,
            "exportable_key_reserved_ignore": False,
        },
    },

    "private_key_attributes": {
        # MS-XCEP PrivateKeyAttributes: private key generation requirements advertised by the policy
        # https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-xcep/cf7610a9-26cb-4172-a4c5-895066acf191
        "minimal_key_length": 3072,  # minimalKeyLength (bits)

        # MS-CRTD pKIDefaultKeySpec: default key spec (AT_KEYEXCHANGE/AT_SIGNATURE)
        # https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-crtd/ee5d75a7-8416-4a92-b708-ee8f6e8baffb
        "key_spec": 1,  # 1 = AT_KEYEXCHANGE

        # MS-XCEP PrivateKeyAttributes/algorithmOIDReference: optional reference into the XCEP OID table
        # https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-xcep/cf7610a9-26cb-4172-a4c5-895066acf191
        "algorithm_oid_reference": None,

        # Smart card providers (CSP/KSP) advertised to the client
        # MS-XCEP CryptoProviders
        # https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-xcep/808caee4-e016-4f9e-ad0a-076ce83c86c7
        "crypto_providers": [
            "Microsoft Smart Card Key Storage Provider",
            "Microsoft Base Smart Card Crypto Provider",
        ],
    },

    # IMPORTANT: no NTDS here (dynamic on issuance side)
    "required_extensions": [
        {  # Certificate Template Information
            # MS-WCCE szOID_CERTIFICATE_TEMPLATE: OID 1.3.6.1.4.1.311.21.7
            # https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-wcce/9da866e5-9ce9-4a83-9064-0d20af8b2ccf
            "oid": "1.3.6.1.4.1.311.21.7",
            "critical": False,
            "template_info": {
                # Template OID carried in the extension (maps to msPKI-Cert-Template-OID)
                # https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-crtd/4849b1d6-b6bf-405c-8e9c-28ede1874efa
                "oid": template_oid,

                # Version fields carried in the extension
                # https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-wcce/9da866e5-9ce9-4a83-9064-0d20af8b2ccf
                "major_version": template_major_version,
                "minor_version": template_minor_version,
            },
        },
        {  # EKU: ClientAuth + Smartcard Logon
            # MS-WCCE pKIExtendedKeyUsage: server MUST add EKU(s) specified by the template
            # https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-wcce/1c1d7aaa-281b-48f2-babc-1bc42dd3ed37
            "oid": "2.5.29.37",
            "critical": False,
            "eku_oids": [
                "1.3.6.1.5.5.7.3.2",        # id-kp-clientAuth
                "1.3.6.1.4.1.311.20.2.2",   # Microsoft Smartcard Logon (msSmartcardLogin)
            ],
        },
        {  # KeyUsage
            # MS-WCCE pKIKeyUsage: server SHOULD build Key Usage from template attributes
            # https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-wcce/98626a7c-31eb-46f4-9c44-3cfb29e6c823
            "oid": "2.5.29.15",
            "critical": True,
            "key_usage": {
                "digital_signature": True,     # digitalSignature
                "content_commitment": True,    # nonRepudiation/contentCommitment
                "key_encipherment": True,      # keyEncipherment
                "data_encipherment": False,    # dataEncipherment
                "key_agreement": False,        # keyAgreement
                "key_cert_sign": False,        # keyCertSign
                "crl_sign": False,             # cRLSign
                "encipher_only": False,        # encipherOnly
                "decipher_only": False,        # decipherOnly
            },
        },
        {  # Aligned Application Policies (ClientAuth + Smartcard Logon)
            # MS-WCCE: Certificate Application Policy Extension (OID 1.3.6.1.4.1.311.21.10)
            # https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-wcce/160b96b1-c431-457a-8eed-27c11873f378
            "oid": "1.3.6.1.4.1.311.21.10",
            "critical": False,
            "app_policies": [
                "1.3.6.1.5.5.7.3.2",        # id-kp-clientAuth
                "1.3.6.1.4.1.311.20.2.2",   # msSmartcardLogin
            ],
        },
    ],
}


# =======================================
# 2) Certificate issuance (CES callback)
# =======================================
def emit_certificate(
    *,
    csr_der: Optional[bytes],
    request_id: Optional[int],
    username: str,
    ca: dict,
    template: Optional[dict],
    info: dict,
    app_conf: dict,
    CAID,
    request,
    body_part_id,
    p7_der=None,
    tpm_result=None,
    auth_method=None,
    params=None
) -> Dict[str, Any]:

    # if ssl auth
    XSslClientSha1 = request.headers.get('X-Ssl-Client-Sha1', None)
    XSslAuthenticated = request.headers.get('X-Ssl-Authenticated', None)
    XSslClientDn = request.headers.get('X-Ssl-Client-Dn', None)
    XSslClientCert = request.headers.get('X-Ssl-Client-Cert', None)

    if auth_method == "tls":
        if not is_client_certificate_valid_for_ca_reference(
            XSslClientCert,
            (params or {}).get("ca_references", []),
            template_oid=template_oid,
        ):
            return {
                "status": "denied",
                "status_text": "denied",
            }


        username = XSslClientDn.split('=', 1)[1]

    pac = g.get("pac_info", {})
    flags = pac.get("account_flags")
    if flags is not None:
        # Samba flags: 0x10 = user, 0x80 = machine, 0x100 = DC.
        # Reject non-user accounts
        if not (flags & 0x10) or flags & 0x180:
            return {"status": "denied", "status_text": "denied"}
        cn, sid_str, upn = pac.get("sam_name"), pac.get("sid"), pac.get("upn")
        # A constructed UPN is not an explicit AD userPrincipalName.
        if not cn or not sid_str or not upn or pac.get("upn_constructed") is not False:
            return {"status": "denied", "status_text": "denied"}
    else:
        # PAC account flags are missing: validate and resolve through LDAP.
        r = search_user_ldap3(userauth=username, ldap_filter="(!(userAccountControl:1.2.840.113556.1.4.803:=4096))(!(userAccountControl:1.2.840.113556.1.4.803:=8192))")
        if not r:
            return {"status": "denied", "status_text": "denied"}
        cn = ldap_text(r, "sAMAccountName")
        sid_str = ldap_sid(r)
        upn = ldap_text(r, "userPrincipalName")
        if not cn or not sid_str:
            return {"status": "denied", "status_text": "denied"}

    denied = False
    must_pending = False

    if denied:
        return {
            "status": "denied",
            "status_text": "denied",
        }
    

    if must_pending:
        return {
            "status": "pending",
            "status_text": "Awaiting manual validation",
        }

    csr = cx509.load_der_x509_csr(csr_der)
    validate_csr(csr)
    ca_cert = cx509.load_der_x509_certificate(ca["__certificate_der"])
    now = datetime.utcnow() - timedelta(minutes=5)

    UPN_OID = CObjectIdentifier("1.3.6.1.4.1.311.20.2.3")
    try:
        san = csr.extensions.get_extension_for_oid(
            ExtensionOID.SUBJECT_ALTERNATIVE_NAME
        ).value
    except ExtensionNotFound :
        san = []
    
    list_upn_in_csr = []
    for name in san:
        if isinstance(name, cx509.OtherName) and name.type_id == UPN_OID:
            data = name.value
            if data[0] != 0x0c:
                raise ValueError("bad ASN.1 type")
            length = data[1]
            list_upn_in_csr.append(data[2:2 + length].decode("utf-8"))


    
    # CN = sAMAccountName
    validity_seconds = (template or {}).get("validity", {}).get("validity_seconds") or 31536000


    # --------- Construction du certificat ----------
    builder = (
        cx509.CertificateBuilder()
        .subject_name(cx509.Name([cx509.NameAttribute(NameOID.COMMON_NAME, cn)]))
        .issuer_name(ca_cert.subject)
        .public_key(csr.public_key())
        .serial_number(cx509.random_serial_number())
        .not_valid_before(now)
        .not_valid_after(now + timedelta(seconds=int(validity_seconds)))
        .add_extension(cx509.SubjectKeyIdentifier.from_public_key(csr.public_key()), critical=False)
    )

    try:
        issuer_ski = ca_cert.extensions.get_extension_for_oid(ExtensionOID.SUBJECT_KEY_IDENTIFIER).value
        aki = cx509.AuthorityKeyIdentifier.from_issuer_subject_key_identifier(issuer_ski)
    except cx509.ExtensionNotFound:
        aki = cx509.AuthorityKeyIdentifier.from_issuer_public_key(ca_cert.public_key())
    builder = builder.add_extension(aki, critical=False)

    # --------- Subject Alternative Name : UPN (OtherName) ----------
    san_entries = []

    # UPN comme OtherName (1.3.6.1.4.1.311.20.2.3)
    if upn:
        upn_asn1 = a_core.UTF8String(upn).dump()
        san_entries.append(
            cx509.OtherName(
                CObjectIdentifier("1.3.6.1.4.1.311.20.2.3"),
                upn_asn1,
            )
        )


    if san_entries:
        builder = builder.add_extension(
            cx509.SubjectAlternativeName(san_entries),
            critical=False,
        )

    # AIA/CDP from CA
    urls = ca.get("urls", {}) or {}
    aia = []

    if urls.get("ca_issuers_http"):
        aia.append(cx509.AccessDescription(
            AuthorityInformationAccessOID.CA_ISSUERS,
            cx509.UniformResourceIdentifier(urls["ca_issuers_http"])
        ))

    if urls.get("ocsp_http"):
        aia.append(cx509.AccessDescription(
            AuthorityInformationAccessOID.OCSP,
            cx509.UniformResourceIdentifier(urls["ocsp_http"])
        ))

    if aia:
        builder = builder.add_extension(
            cx509.AuthorityInformationAccess(aia),
            critical=False
        )
    if urls.get("crl_http"):
        cdp = cx509.CRLDistributionPoints([
            cx509.DistributionPoint(
                full_name=[cx509.UniformResourceIdentifier(urls["crl_http"])],
                relative_name=None, reasons=None, crl_issuer=None
            )
        ])
        builder = builder.add_extension(cdp, critical=False)

    # ✅ Apply static template extensions (EKU/KU/AppPolicies/TemplateInfo)
    builder = _apply_static_extensions(builder, template)

    sid_bytes = sid_str.encode("ascii")
    
    ntds_der = NtdsCASecurityExt({
        "other_name": {
            "type_id": "1.3.6.1.4.1.311.25.2.1",
            "value": {"value": sid_bytes}, 
        }
    }).dump()

    builder = builder.add_extension(
        cx509.UnrecognizedExtension(CObjectIdentifier("1.3.6.1.4.1.311.25.2"), ntds_der),
        critical=False
    )
    
    # (2) sign according to CA key type
    priv = ca["__key_obj"]
    if isinstance(priv, (rsa.RSAPrivateKey, ec.EllipticCurvePrivateKey, dsa.DSAPrivateKey)):
        cert = builder.sign(private_key=priv, algorithm=hashes.SHA256())
    else:
        cert = builder.sign(private_key=priv, algorithm=None)


    return {
        "status": "issued",
        "cert": cert,
    }

