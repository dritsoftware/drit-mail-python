"""CMS SignedData and EnvelopedData (RFC 5652) for S/MIME (RFC 8551).

Reading is tolerant (BER, both signer identifier forms, several digest and signature
algorithms, 3DES/AES content encryption, RSA PKCS#1 v1.5 and OAEP key transport), the
messages written use the forms that every S/MIME program reads: SHA-2 digests,
``rsaEncryption`` as the signature algorithm (RFC 5754), UTCTime signing time,
issuerAndSerialNumber identifiers and AES-CBC with RSA PKCS#1 v1.5 or OAEP key transport.
"""

from __future__ import annotations

import hashlib
import os
from collections.abc import Iterable, Sequence
from dataclasses import dataclass
from datetime import UTC, datetime

from cryptography import x509
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.x509.oid import ExtendedKeyUsageOID

from drit_mail._crypto.asn1 import (
    DerError,
    DerReader,
    Tlv,
    context,
    decode_integer,
    decode_oid,
    encode_length,
    integer,
    null,
    octet_string,
    octets_of,
    oid,
    sequence,
    set_of,
    tlv,
)
from drit_mail._crypto.keys import CryptoError, X509CertificateInfo, load_certificate
from drit_mail.errors import DritMailError

try:  # cryptography >= 43 moved the legacy ciphers
    from cryptography.hazmat.decrepit.ciphers.algorithms import TripleDES
except ImportError:  # pragma: no cover - older cryptography
    TripleDES = algorithms.TripleDES  # type: ignore[assignment,misc,unused-ignore]


class CmsError(DritMailError, ValueError):
    """Raised for unsupported or malformed CMS."""


OID_DATA = "1.2.840.113549.1.7.1"
OID_SIGNED_DATA = "1.2.840.113549.1.7.2"
OID_ENVELOPED_DATA = "1.2.840.113549.1.7.3"
OID_CONTENT_TYPE = "1.2.840.113549.1.9.3"
OID_MESSAGE_DIGEST = "1.2.840.113549.1.9.4"
OID_SIGNING_TIME = "1.2.840.113549.1.9.5"
OID_RSA_ENCRYPTION = "1.2.840.113549.1.1.1"
OID_RSA_OAEP = "1.2.840.113549.1.1.7"
OID_MGF1 = "1.2.840.113549.1.1.8"
OID_P_SPECIFIED = "1.2.840.113549.1.1.9"
OID_RSA_PSS = "1.2.840.113549.1.1.10"
OID_SHA1_RSA = "1.2.840.113549.1.1.5"
OID_SHA224_RSA = "1.2.840.113549.1.1.14"
OID_SHA256_RSA = "1.2.840.113549.1.1.11"
OID_SHA384_RSA = "1.2.840.113549.1.1.12"
OID_SHA512_RSA = "1.2.840.113549.1.1.13"
OID_SHA1 = "1.3.14.3.2.26"
OID_SHA224 = "2.16.840.1.101.3.4.2.4"
OID_SHA256 = "2.16.840.1.101.3.4.2.1"
OID_SHA384 = "2.16.840.1.101.3.4.2.2"
OID_SHA512 = "2.16.840.1.101.3.4.2.3"
OID_AES128_CBC = "2.16.840.1.101.3.4.1.2"
OID_AES192_CBC = "2.16.840.1.101.3.4.1.22"
OID_AES256_CBC = "2.16.840.1.101.3.4.1.42"
OID_DES_EDE3_CBC = "1.2.840.113549.3.7"

_HASHES: dict[str, hashes.HashAlgorithm] = {
    "sha1": hashes.SHA1(),  # noqa: S303 - read only: old messages are signed with SHA-1
    "sha224": hashes.SHA224(),
    "sha256": hashes.SHA256(),
    "sha384": hashes.SHA384(),
    "sha512": hashes.SHA512(),
}
_DIGEST_OIDS = {
    "sha1": OID_SHA1,
    "sha224": OID_SHA224,
    "sha256": OID_SHA256,
    "sha384": OID_SHA384,
    "sha512": OID_SHA512,
}
_HASH_BY_OID = {value: name for name, value in _DIGEST_OIDS.items()}
#: The digests that are used to *write* signatures.
_SIGNING_DIGESTS = ("sha256", "sha384", "sha512")
#: Signature algorithm OIDs a SignerInfo may carry, with the digest they imply (None: from digestAlgorithm).
_RSA_SIGNATURES: dict[str, str | None] = {
    OID_RSA_ENCRYPTION: None,
    OID_SHA1_RSA: "sha1",
    OID_SHA224_RSA: "sha224",
    OID_SHA256_RSA: "sha256",
    OID_SHA384_RSA: "sha384",
    OID_SHA512_RSA: "sha512",
}
_AES = {OID_AES128_CBC: 16, OID_AES192_CBC: 24, OID_AES256_CBC: 32}
_CONTENT_CIPHERS = {**_AES, OID_DES_EDE3_CBC: 24}


# ------------------------------------------------------------------------ DER helpers
def _alg(algorithm_oid: str, parameters: bytes | None = None, *, with_null: bool = True) -> bytes:
    if parameters is None and with_null:
        parameters = null()
    return sequence(oid(algorithm_oid), parameters or b"")


def _read_alg(encoded: bytes) -> tuple[str, bytes | None]:
    reader = DerReader(encoded, strict=False)
    inner = DerReader(reader.read(0x30).value, strict=False)
    algorithm = decode_oid(inner.read(0x06).encoded)
    params = inner.read().encoded if inner.remaining else None
    return algorithm, params


def _certificate_parts(cert_der: bytes) -> tuple[bytes, int]:
    """The DER issuer name and the serial number of a certificate."""
    try:
        outer = DerReader(cert_der, strict=False).read(0x30)
        tbs = DerReader(outer.value, strict=False).read(0x30)
        r = DerReader(tbs.value, strict=False)
        if r.peek_tag() == 0xA0:
            r.read(0xA0)
        serial = decode_integer(r.read(0x02).encoded, signed=True, strict=False)
        r.read(0x30)  # signature algorithm
        issuer = r.read(0x30).encoded
        return issuer, serial
    except (DerError, ValueError, IndexError) as exc:
        raise CmsError("malformed X.509 certificate") from exc


def _der(cert: x509.Certificate | X509CertificateInfo | bytes) -> bytes:
    if isinstance(cert, X509CertificateInfo):
        return cert.raw_data
    if isinstance(cert, x509.Certificate):
        return cert.public_bytes(serialization.Encoding.DER)
    return bytes(cert)


def _issuer_serial(cert: x509.Certificate | X509CertificateInfo | bytes) -> tuple[bytes, int]:
    return _certificate_parts(_der(cert))


def _subject_key_identifier(cert: x509.Certificate) -> bytes:
    try:
        return cert.extensions.get_extension_for_class(x509.SubjectKeyIdentifier).value.digest
    except x509.ExtensionNotFound:
        return x509.SubjectKeyIdentifier.from_public_key(cert.public_key()).digest


def _signature_input(attrs_der: bytes) -> bytes:
    # SignedAttributes are encoded [0] IMPLICIT in SignerInfo but signed as SET OF.
    return bytes([0x31]) + attrs_der[1:]


def _attribute(attribute_oid: str, value_der: bytes) -> bytes:
    return sequence(oid(attribute_oid), set_of(value_der))


def _time(value: datetime) -> bytes:
    """UTCTime for 1950-2049, GeneralizedTime outside (RFC 5280 4.1.2.5)."""
    value = value.astimezone(UTC)
    if 1950 <= value.year <= 2049:
        return tlv(0x17, value.strftime("%y%m%d%H%M%SZ").encode("ascii"))
    return tlv(0x18, value.strftime("%Y%m%d%H%M%SZ").encode("ascii"))


def _parse_time(encoded: bytes) -> datetime | None:
    try:
        item = DerReader(encoded, strict=False).read()
        text = item.value.decode("ascii")
        if item.tag == 0x17:
            return (
                datetime.strptime(text, "%y%m%d%H%M%SZ").replace(tzinfo=UTC)
                if len(text) == 13
                else datetime.strptime(text, "%y%m%d%H%MZ").replace(tzinfo=UTC)
            )
        if item.tag == 0x18:
            return datetime.strptime(text, "%Y%m%d%H%M%SZ").replace(tzinfo=UTC)
    except (DerError, ValueError, UnicodeDecodeError):
        return None
    return None


def _parse_attrs(content: bytes) -> dict[str, bytes]:
    result: dict[str, bytes] = {}
    reader = DerReader(content, strict=False)
    while reader.remaining:
        attr = DerReader(reader.read(0x30).value, strict=False)
        name = decode_oid(attr.read(0x06).encoded)
        values = DerReader(attr.read(0x31).value, strict=False)
        if values.remaining:
            result.setdefault(name, values.read().encoded)
    return result


# ------------------------------------------------------------------------ data classes
@dataclass(frozen=True)
class CmsSignature:
    digest_algorithm: str
    signature: bytes
    certificate: x509.Certificate | None
    signed_attributes: bytes | None
    issuer: bytes | None
    serial_number: int | None
    signature_algorithm: str = OID_RSA_ENCRYPTION
    signature_parameters: bytes | None = None
    subject_key_identifier: bytes | None = None
    signing_time: datetime | None = None


@dataclass(frozen=True)
class ParsedSignedData:
    content: bytes | None
    signatures: tuple[CmsSignature, ...]
    certificates: tuple[x509.Certificate, ...]


@dataclass(frozen=True)
class CmsRecipient:
    issuer: bytes | None
    serial_number: int | None
    encrypted_key: bytes
    certificate: x509.Certificate | None
    subject_key_identifier: bytes | None = None
    key_encryption_algorithm: str = OID_RSA_ENCRYPTION
    key_encryption_parameters: bytes | None = None


@dataclass(frozen=True)
class ParsedEnvelopedData:
    recipients: tuple[CmsRecipient, ...]
    content_type: str
    encryption_algorithm: str
    iv: bytes
    encrypted_content: bytes


#: Result for one signer: ``status`` is one of the ``SIGNER_*`` constants.
SIGNER_VALID = "valid"
SIGNER_INVALID = "invalid"
SIGNER_EXPIRED = "certificate_expired"
SIGNER_NOT_YET_VALID = "certificate_not_yet_valid"
SIGNER_CERTIFICATE_MISSING = "certificate_missing"
SIGNER_CERTIFICATE_NOT_FOR_EMAIL = "certificate_not_allowed"
SIGNER_UNSUPPORTED = "unsupported"


@dataclass(frozen=True)
class SignerCheck:
    signature: CmsSignature
    status: str
    error: str | None = None


# ------------------------------------------------------------------------ ContentInfo
def build_content_info(content_type: str, content_der: bytes) -> bytes:
    return sequence(oid(content_type), context(0, content_der))


def parse_content_info(data: bytes) -> tuple[str, bytes]:
    try:
        r = DerReader(data, strict=False)
        body = DerReader(r.read(0x30).value, strict=False)
        content_type = decode_oid(body.read(0x06).encoded)
        wrapper = DerReader(body.read(0xA0).value, strict=False)
        inner = wrapper.read()
        return content_type, inner.encoded
    except (DerError, IndexError) as exc:
        raise CmsError("malformed CMS ContentInfo") from exc


# ------------------------------------------------------------------------ certificates
def check_certificate_usage(cert: x509.Certificate, *, purpose: str) -> str | None:
    """``None`` if the certificate may be used for ``purpose`` (``"sign"`` or ``"encrypt"``).

    A certificate without a key usage or extended key usage extension has no restriction
    (RFC 8550 4.4.4). With the extensions present, the key usage must allow the use and
    the extended key usage must be email protection (or any).
    """
    try:
        usage = cert.extensions.get_extension_for_class(x509.KeyUsage).value
    except x509.ExtensionNotFound:
        usage = None
    if usage is not None:
        if purpose == "sign" and not (usage.digital_signature or usage.content_commitment):
            return "certificate key usage does not allow signing"
        if purpose == "encrypt" and not usage.key_encipherment:
            return "certificate key usage does not allow key encipherment"
    try:
        eku = cert.extensions.get_extension_for_class(x509.ExtendedKeyUsage).value
    except x509.ExtensionNotFound:
        return None
    if ExtendedKeyUsageOID.EMAIL_PROTECTION not in eku and ExtendedKeyUsageOID.ANY_EXTENDED_KEY_USAGE not in eku:
        return "certificate extended key usage does not allow email protection"
    return None


# ------------------------------------------------------------------------ SignedData
def build_signed_data(
    content: bytes | None,
    certificate: x509.Certificate,
    private_key: rsa.RSAPrivateKey,
    digest_algorithm: str = "sha256",
    include_signing_time: bool = True,
    detached_content: bytes | None = None,
    extra_certificates: Iterable[x509.Certificate] = (),
    additional_signers: Iterable[tuple[x509.Certificate, rsa.RSAPrivateKey]] = (),
) -> bytes:
    """A ``ContentInfo`` with SignedData. ``additional_signers`` are co-signers: they sign the same content with the same digest."""
    if digest_algorithm not in _SIGNING_DIGESTS:
        raise CmsError(f"unsupported digest algorithm: {digest_algorithm}")
    if not isinstance(private_key, rsa.RSAPrivateKey):
        raise CmsError("RSA private key required")
    digest_oid = _DIGEST_OIDS[digest_algorithm]
    hash_algorithm = _HASHES[digest_algorithm]
    content_bytes = content if content is not None else detached_content or b""
    signers = [(certificate, private_key), *additional_signers]
    if not all(isinstance(key, rsa.RSAPrivateKey) for _, key in signers):
        raise CmsError("RSA private key required")

    def signer_info_of(signer_certificate: x509.Certificate, signer_key: rsa.RSAPrivateKey) -> bytes:
        attrs = [
            _attribute(OID_CONTENT_TYPE, oid(OID_DATA)),
            _attribute(OID_MESSAGE_DIGEST, octet_string(hashlib.new(digest_algorithm, content_bytes).digest())),
        ]
        if include_signing_time:
            attrs.append(_attribute(OID_SIGNING_TIME, _time(datetime.now(UTC))))
        attrs_der = set_of(*attrs)
        signature = signer_key.sign(_signature_input(attrs_der), padding.PKCS1v15(), hash_algorithm)
        issuer, serial = _issuer_serial(signer_certificate)
        return sequence(
            integer(1),
            sequence(issuer, integer(serial, signed=True)),
            _alg(digest_oid),
            context(0, DerReader(attrs_der).read(0x31).value),
            _alg(OID_RSA_ENCRYPTION),
            octet_string(signature),
        )

    signer_infos = [signer_info_of(signer_certificate, signer_key) for signer_certificate, signer_key in signers]
    encap = (
        sequence(oid(OID_DATA), context(0, octet_string(content_bytes)))
        if content is not None
        else sequence(oid(OID_DATA))
    )
    chain = [signer_certificate for signer_certificate, _ in signers] + list(extra_certificates)
    seen: set[bytes] = set()
    certificate_bytes = b""
    for item in chain:
        der = item.public_bytes(serialization.Encoding.DER)
        if der not in seen:
            seen.add(der)
            certificate_bytes += der
    signed = sequence(
        integer(1),
        set_of(_alg(digest_oid)),
        encap,
        context(0, certificate_bytes),
        set_of(*signer_infos),
    )
    return build_content_info(OID_SIGNED_DATA, signed)


def parse_signed_data(data: bytes) -> ParsedSignedData:
    try:
        content_type, signed_der = parse_content_info(data)
        if content_type != OID_SIGNED_DATA:
            raise CmsError("CMS content is not SignedData")
        r = DerReader(DerReader(signed_der, strict=False).read(0x30).value, strict=False)
        r.read(0x02)  # version
        r.read(0x31)  # digestAlgorithms
        encap = DerReader(r.read(0x30).value, strict=False)
        decode_oid(encap.read(0x06).encoded)  # eContentType: id-data for S/MIME
        embedded: bytes | None = None
        if encap.remaining:
            wrapper = DerReader(encap.read(0xA0).value, strict=False)
            embedded = octets_of(wrapper.read())
        certificates: list[x509.Certificate] = []
        if r.peek_tag() == 0xA0:
            cert_reader = DerReader(r.read(0xA0).value, strict=False)
            while cert_reader.remaining:
                item = cert_reader.read()
                if item.tag != 0x30:  # attribute certificates and other choices are not used
                    continue
                try:
                    certificates.append(load_certificate(item.encoded))
                except CryptoError:
                    continue  # a certificate this library cannot read is not a reason to refuse the message
        if r.peek_tag() == 0xA1:
            r.read(0xA1)  # CRLs
        signer_set = DerReader(r.read(0x31).value, strict=False)
        signatures: list[CmsSignature] = []
        while signer_set.remaining:
            signatures.append(_parse_signer_info(signer_set.read(0x30).value))
        return ParsedSignedData(embedded, tuple(signatures), tuple(certificates))
    except CmsError:
        raise
    except (DerError, ValueError, IndexError) as exc:
        raise CmsError("malformed SignedData") from exc


def _parse_signer_info(value: bytes) -> CmsSignature:
    signer = DerReader(value, strict=False)
    signer.read(0x02)  # version
    sid = signer.read()
    issuer: bytes | None = None
    serial: int | None = None
    key_id: bytes | None = None
    if sid.tag == 0x30:
        sid_reader = DerReader(sid.value, strict=False)
        issuer = sid_reader.read(0x30).encoded
        serial = decode_integer(sid_reader.read(0x02).encoded, signed=True, strict=False)
    elif sid.tag in (0x80, 0xA0):
        key_id = octets_of(sid, 0x80)
    else:
        raise CmsError("unsupported signer identifier")
    digest_oid, _ = _read_alg(signer.read(0x30).encoded)
    digest_name = _HASH_BY_OID.get(digest_oid)
    if digest_name is None:
        raise CmsError(f"unsupported digest OID: {digest_oid}")
    attrs: bytes | None = None
    signing_time: datetime | None = None
    if signer.peek_tag() == 0xA0:
        attrs_item = signer.read(0xA0)
        attrs = bytes([0xA0]) + encode_length(len(attrs_item.value)) + attrs_item.value
        time_value = _parse_attrs(attrs_item.value).get(OID_SIGNING_TIME)
        signing_time = _parse_time(time_value) if time_value else None
    signature_oid, signature_params = _read_alg(signer.read(0x30).encoded)
    if signature_oid not in _RSA_SIGNATURES and signature_oid != OID_RSA_PSS:
        raise CmsError(f"unsupported signature algorithm OID: {signature_oid}")
    signature = DerReader(signer.read().encoded, strict=False).read_octets()
    return CmsSignature(
        digest_name,
        signature,
        None,
        attrs,
        issuer,
        serial,
        signature_oid,
        signature_params,
        key_id,
        signing_time,
    )


def _pss_padding(params: bytes | None, digest_name: str) -> tuple[padding.PSS, hashes.HashAlgorithm]:
    """The RSASSA-PSS padding that ``params`` (RFC 4055) describe."""
    hash_name, mgf_hash_name, salt = "sha1", "sha1", 20
    if params:
        reader = DerReader(DerReader(params, strict=False).read(0x30).value, strict=False)
        while reader.remaining:
            item = reader.read()
            inner = DerReader(item.value, strict=False)
            if item.tag == 0xA0:
                hash_name = _HASH_BY_OID.get(_read_alg(inner.read().encoded)[0], "")
            elif item.tag == 0xA1:
                _, mgf_params = _read_alg(inner.read().encoded)
                if mgf_params is not None:
                    mgf_hash_name = _HASH_BY_OID.get(_read_alg(mgf_params)[0], "")
            elif item.tag == 0xA2:
                salt = decode_integer(inner.read(0x02).encoded, strict=False)
    if hash_name not in _HASHES or mgf_hash_name not in _HASHES:
        raise CmsError("unsupported RSASSA-PSS parameters")
    return (
        padding.PSS(mgf=padding.MGF1(_HASHES[mgf_hash_name]), salt_length=salt),
        _HASHES[hash_name],
    )


def _find_certificate(item: CmsSignature, certificates: Sequence[x509.Certificate]) -> x509.Certificate | None:
    for cert in certificates:
        if item.subject_key_identifier is not None:
            if _subject_key_identifier(cert) == item.subject_key_identifier:
                return cert
        elif _issuer_serial(cert) == (item.issuer, item.serial_number):
            return cert
    return None


def _check_signer(
    item: CmsSignature,
    content: bytes,
    certificates: Sequence[x509.Certificate],
    now: datetime,
    check_certificate: bool,
) -> SignerCheck:
    cert = _find_certificate(item, certificates)
    if cert is None:
        return SignerCheck(item, SIGNER_CERTIFICATE_MISSING, "signer certificate not found")
    found = CmsSignature(
        item.digest_algorithm,
        item.signature,
        cert,
        item.signed_attributes,
        item.issuer,
        item.serial_number,
        item.signature_algorithm,
        item.signature_parameters,
        item.subject_key_identifier,
        item.signing_time,
    )
    if check_certificate:
        info = X509CertificateInfo(cert)
        if now > info.not_after:
            return SignerCheck(found, SIGNER_EXPIRED, "signer certificate expired")
        if now < info.not_before:
            return SignerCheck(found, SIGNER_NOT_YET_VALID, "signer certificate is not yet valid")
        problem = check_certificate_usage(cert, purpose="sign")
        if problem:
            return SignerCheck(found, SIGNER_CERTIFICATE_NOT_FOR_EMAIL, problem)
    digest_name = item.digest_algorithm
    hash_algorithm = _HASHES[digest_name]
    try:
        if item.signed_attributes is None:
            signed_input = content
        else:
            attrs = _parse_attrs(DerReader(item.signed_attributes, strict=False).read(0xA0).value)
            digest = attrs.get(OID_MESSAGE_DIGEST)
            if digest is None:
                return SignerCheck(found, SIGNER_INVALID, "CMS signed attributes have no message digest")
            expected = DerReader(digest, strict=False).read_octets()
            if expected != hashlib.new(digest_name, content).digest():
                return SignerCheck(found, SIGNER_INVALID, "CMS message digest does not match content")
            signed_input = _signature_input(item.signed_attributes)
    except (DerError, IndexError) as exc:
        return SignerCheck(found, SIGNER_INVALID, f"malformed signed attributes: {exc}")
    public_key = cert.public_key()
    if not isinstance(public_key, rsa.RSAPublicKey):
        return SignerCheck(found, SIGNER_UNSUPPORTED, "signer certificate does not contain an RSA key")
    try:
        if item.signature_algorithm == OID_RSA_PSS:
            pss, pss_hash = _pss_padding(item.signature_parameters, digest_name)
            public_key.verify(item.signature, signed_input, pss, pss_hash)
        else:
            implied = _RSA_SIGNATURES[item.signature_algorithm]
            algorithm = _HASHES[implied] if implied else hash_algorithm
            public_key.verify(item.signature, signed_input, padding.PKCS1v15(), algorithm)
    except InvalidSignature:
        return SignerCheck(found, SIGNER_INVALID, "invalid CMS signature")
    except CmsError as exc:
        return SignerCheck(found, SIGNER_UNSUPPORTED, str(exc))
    return SignerCheck(found, SIGNER_VALID)


def verify_signers(
    data: bytes,
    detached_content: bytes | None = None,
    *,
    certificates: Iterable[x509.Certificate] = (),
    now: datetime | None = None,
    check_certificate: bool = True,
) -> tuple[ParsedSignedData, list[SignerCheck]]:
    """Check every signer of a SignedData and report each one.

    The signature, the digest of the content and (``check_certificate``) the validity period
    and key usage of the signer certificate are checked. Trust in the certificate chain is
    *not* decided here: whether the signer is somebody the caller trusts is the caller's.
    """
    parsed = parse_signed_data(data)
    content = parsed.content if parsed.content is not None else detached_content
    if content is None:
        raise CmsError("detached SignedData requires content")
    if not parsed.signatures:
        raise CmsError("SignedData has no signer")
    pool = [*parsed.certificates, *certificates]
    moment = now or datetime.now(UTC)
    checks = [_check_signer(item, content, pool, moment, check_certificate) for item in parsed.signatures]
    return ParsedSignedData(content, tuple(check.signature for check in checks), parsed.certificates), checks


def verify_signed_data(
    data: bytes,
    detached_content: bytes | None = None,
    *,
    certificates: Iterable[x509.Certificate] = (),
) -> ParsedSignedData:
    """Verify every signer; the first one that does not verify is raised as ``CmsError``."""
    parsed, checks = verify_signers(data, detached_content, certificates=certificates)
    for check in checks:
        if check.status != SIGNER_VALID:
            raise CmsError(check.error or check.status)
    return parsed


# ------------------------------------------------------------------------ EnvelopedData
def _pkcs7_pad(data: bytes, block_size: int = 16) -> bytes:
    count = block_size - len(data) % block_size
    return data + bytes([count]) * count


def _pkcs7_unpad(data: bytes, block_size: int = 16) -> bytes:
    if not data or len(data) % block_size:
        raise CmsError("invalid padding")
    count = data[-1]
    if count == 0 or count > block_size or data[-count:] != bytes([count]) * count:
        raise CmsError("invalid padding")
    return data[:-count]


def _oaep_params(hash_name: str) -> bytes:
    hash_alg = _alg(_DIGEST_OIDS[hash_name])
    return sequence(
        context(0, hash_alg),
        context(1, _alg(OID_MGF1, hash_alg, with_null=False)),
    )


def _oaep_padding(params: bytes | None) -> padding.OAEP:
    hash_name, mgf_hash_name = "sha1", "sha1"
    if params:
        reader = DerReader(DerReader(params, strict=False).read(0x30).value, strict=False)
        while reader.remaining:
            item = reader.read()
            inner = DerReader(item.value, strict=False)
            if item.tag == 0xA0:
                hash_name = _HASH_BY_OID.get(_read_alg(inner.read().encoded)[0], "")
            elif item.tag == 0xA1:
                _, mgf_params = _read_alg(inner.read().encoded)
                if mgf_params is not None:
                    mgf_hash_name = _HASH_BY_OID.get(_read_alg(mgf_params)[0], "")
            elif item.tag == 0xA2:
                source_oid, source_params = _read_alg(inner.read().encoded)
                if source_oid != OID_P_SPECIFIED or (
                    source_params is not None and DerReader(source_params, strict=False).read_octets()
                ):
                    raise CmsError("RSAES-OAEP with a label is not supported")
    if hash_name not in _HASHES or mgf_hash_name not in _HASHES:
        raise CmsError("unsupported RSAES-OAEP parameters")
    return padding.OAEP(mgf=padding.MGF1(_HASHES[mgf_hash_name]), algorithm=_HASHES[hash_name], label=None)


def build_enveloped_data(
    content: bytes,
    recipients: list[x509.Certificate],
    aes_oid: str = OID_AES256_CBC,
    key_transport: str = "rsa",
) -> bytes:
    """EnvelopedData for ``recipients``; ``key_transport`` is ``"rsa"`` (PKCS#1 v1.5, read by
    every S/MIME program) or ``"rsa-oaep"`` (RSAES-OAEP with SHA-256, RFC 8551)."""
    if aes_oid not in _AES:
        raise CmsError(f"unsupported encryption algorithm: {aes_oid}")
    if key_transport not in ("rsa", "rsa-oaep"):
        raise CmsError(f"unsupported key transport: {key_transport}")
    if not recipients:
        raise CmsError("at least one recipient is required")
    key = os.urandom(_AES[aes_oid])
    iv = os.urandom(16)
    encryptor = Cipher(algorithms.AES(key), modes.CBC(iv)).encryptor()
    encrypted = encryptor.update(_pkcs7_pad(content)) + encryptor.finalize()
    recipient_infos = []
    for cert in recipients:
        issuer, serial = _issuer_serial(cert)
        public_key = cert.public_key()
        if not isinstance(public_key, rsa.RSAPublicKey):
            raise CmsError("recipient certificate does not contain an RSA key")
        if key_transport == "rsa-oaep":
            wrapped = public_key.encrypt(
                key, padding.OAEP(mgf=padding.MGF1(hashes.SHA256()), algorithm=hashes.SHA256(), label=None)
            )
            key_algorithm = _alg(OID_RSA_OAEP, _oaep_params("sha256"))
        else:
            wrapped = public_key.encrypt(key, padding.PKCS1v15())
            key_algorithm = _alg(OID_RSA_ENCRYPTION)
        recipient_infos.append(
            sequence(integer(0), sequence(issuer, integer(serial, signed=True)), key_algorithm, octet_string(wrapped))
        )
    encrypted_info = sequence(oid(OID_DATA), _alg(aes_oid, octet_string(iv)), context(0, encrypted, constructed=False))
    enveloped = sequence(integer(0), set_of(*recipient_infos), encrypted_info)
    return build_content_info(OID_ENVELOPED_DATA, enveloped)


def parse_enveloped_data(data: bytes) -> ParsedEnvelopedData:
    try:
        content_type, der = parse_content_info(data)
        if content_type != OID_ENVELOPED_DATA:
            raise CmsError("CMS content is not EnvelopedData")
        body = DerReader(DerReader(der, strict=False).read(0x30).value, strict=False)
        body.read(0x02)  # version
        if body.peek_tag() == 0xA0:
            body.read(0xA0)  # originatorInfo
        recipient_set = DerReader(body.read(0x31).value, strict=False)
        recipients: list[CmsRecipient] = []
        while recipient_set.remaining:
            item = recipient_set.read()
            if item.tag != 0x30:  # key agreement, KEK, password and other recipients are not read
                continue
            ri = DerReader(item.value, strict=False)
            ri.read(0x02)  # version
            rid = ri.read()
            issuer: bytes | None = None
            serial: int | None = None
            key_id: bytes | None = None
            if rid.tag == 0x30:
                rid_reader = DerReader(rid.value, strict=False)
                issuer = rid_reader.read(0x30).encoded
                serial = decode_integer(rid_reader.read(0x02).encoded, signed=True, strict=False)
            elif rid.tag in (0x80, 0xA0):
                key_id = octets_of(rid, 0x80)
            else:
                continue
            key_oid, key_params = _read_alg(ri.read(0x30).encoded)
            if key_oid not in (OID_RSA_ENCRYPTION, OID_RSA_OAEP):
                continue
            wrapped = DerReader(ri.read().encoded, strict=False).read_octets()
            recipients.append(CmsRecipient(issuer, serial, wrapped, None, key_id, key_oid, key_params))
        info = DerReader(body.read(0x30).value, strict=False)
        content_oid = decode_oid(info.read(0x06).encoded)
        algorithm, params = _read_alg(info.read(0x30).encoded)
        if algorithm not in _CONTENT_CIPHERS or params is None:
            raise CmsError("unsupported content encryption algorithm")
        iv = DerReader(params, strict=False).read_octets()
        encrypted = octets_of(info.read(), 0x80) if info.remaining else b""
        return ParsedEnvelopedData(tuple(recipients), content_oid, algorithm, iv, encrypted)
    except CmsError:
        raise
    except (DerError, ValueError, IndexError) as exc:
        raise CmsError("malformed EnvelopedData") from exc


class CmsReader:
    """The module functions grouped on a class."""

    read_content_info = staticmethod(parse_content_info)
    read_signed_data = staticmethod(parse_signed_data)
    read_enveloped_data = staticmethod(parse_enveloped_data)


class CmsWriter:
    """The module functions grouped on a class."""

    write_content_info = staticmethod(build_content_info)
    write_signed_data = staticmethod(build_signed_data)
    write_enveloped_data = staticmethod(build_enveloped_data)


def _unwrap_key(recipient: CmsRecipient, private_key: rsa.RSAPrivateKey, key_length: int) -> bytes:
    try:
        if recipient.key_encryption_algorithm == OID_RSA_OAEP:
            return private_key.decrypt(recipient.encrypted_key, _oaep_padding(recipient.key_encryption_parameters))
        return private_key.decrypt(recipient.encrypted_key, padding.PKCS1v15())
    except CmsError:
        raise
    except ValueError:
        # Do not tell the sender of a forged message whether the key unwrapping or the
        # padding of the content failed (RFC 3218): continue with a random key.
        return os.urandom(key_length)


def decrypt_enveloped_data(
    data: bytes,
    private_key: rsa.RSAPrivateKey,
    certificate: x509.Certificate | None = None,
) -> bytes:
    """Decrypt EnvelopedData with the key of one recipient.

    ``certificate`` selects the RecipientInfo (by issuer and serial number or by subject
    key identifier); without it every RSA RecipientInfo is tried with the key.
    """
    parsed = parse_enveloped_data(data)
    candidates: list[CmsRecipient]
    if certificate is not None:
        issuer, serial = _issuer_serial(certificate)
        key_id = _subject_key_identifier(certificate)
        candidates = [
            r
            for r in parsed.recipients
            if (r.issuer == issuer and r.serial_number == serial) or (r.subject_key_identifier == key_id)
        ]
    else:
        candidates = list(parsed.recipients)
    if not candidates:
        raise CmsError("recipient certificate does not match CMS RecipientInfo")
    key_length = _CONTENT_CIPHERS[parsed.encryption_algorithm]
    last_error: Exception | None = None
    for recipient in candidates:
        key = _unwrap_key(recipient, private_key, key_length)
        try:
            if len(key) != key_length:
                raise CmsError("wrong content encryption key length")
            if parsed.encryption_algorithm == OID_DES_EDE3_CBC:
                cipher = Cipher(TripleDES(key), modes.CBC(parsed.iv))
                block = 8
            else:
                cipher = Cipher(algorithms.AES(key), modes.CBC(parsed.iv))
                block = 16
            decryptor = cipher.decryptor()
            padded = decryptor.update(parsed.encrypted_content) + decryptor.finalize()
            return _pkcs7_unpad(padded, block)
        except (ValueError, CmsError) as exc:
            last_error = exc
    raise CmsError("unable to decrypt CMS content") from last_error


__all__ = [
    "SIGNER_CERTIFICATE_MISSING",
    "SIGNER_CERTIFICATE_NOT_FOR_EMAIL",
    "SIGNER_EXPIRED",
    "SIGNER_INVALID",
    "SIGNER_NOT_YET_VALID",
    "SIGNER_UNSUPPORTED",
    "SIGNER_VALID",
    "CmsError",
    "CmsReader",
    "CmsRecipient",
    "CmsSignature",
    "CmsWriter",
    "ParsedEnvelopedData",
    "ParsedSignedData",
    "SignerCheck",
    "Tlv",
    "build_content_info",
    "build_enveloped_data",
    "build_signed_data",
    "check_certificate_usage",
    "decrypt_enveloped_data",
    "parse_content_info",
    "parse_enveloped_data",
    "parse_signed_data",
    "verify_signed_data",
    "verify_signers",
]
