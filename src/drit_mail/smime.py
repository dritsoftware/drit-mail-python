"""S/MIME (RFC 8551) messages built on the local CMS implementation.

The functions work on serialised MIME entities as ``bytes``. The entity that is signed or
encrypted is the one the caller passes (headers, blank line, body); the caller builds it.
A message that is *sent* needs 7-bit content to be signed safely (RFC 8551 3.1.1: a mail
transport may change 8-bit text), so apply ``quoted-printable`` or ``base64`` to such a
body before signing. ``headers`` puts the envelope fields (``From``, ``To``, ``Subject``)
on the outer message.

Verifying a signature checks the signature, the digest of the content and the validity
period and key usage of the signer certificate. Whether the signer is somebody to trust
(a certificate chain to a trusted root) is not decided here.
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import re
from collections.abc import Iterable
from dataclasses import dataclass, field
from datetime import datetime
from email.header import Header
from email.message import Message
from email.parser import BytesHeaderParser
from enum import StrEnum

from cryptography import x509
from cryptography.hazmat.primitives.asymmetric import rsa

from drit_mail._crypto.cms import (
    OID_AES128_CBC,
    OID_AES192_CBC,
    OID_AES256_CBC,
    OID_ENVELOPED_DATA,
    OID_SIGNED_DATA,
    SIGNER_CERTIFICATE_MISSING,
    SIGNER_CERTIFICATE_NOT_FOR_EMAIL,
    SIGNER_EXPIRED,
    SIGNER_INVALID,
    SIGNER_NOT_YET_VALID,
    SIGNER_UNSUPPORTED,
    SIGNER_VALID,
    CmsError,
    build_enveloped_data,
    build_signed_data,
    check_certificate_usage,
    decrypt_enveloped_data,
    parse_content_info,
    verify_signers,
)
from drit_mail._crypto.keys import CryptoError, X509CertificateInfo, load_certificate, load_private_key
from drit_mail.errors import DritMailError


class SMimeError(DritMailError, ValueError):
    """Raised for invalid S/MIME inputs or unsupported algorithms."""


class SignatureStatus(StrEnum):
    VALID = "valid"
    INVALID = "invalid"
    MALFORMED = "malformed"
    CERTIFICATE_EXPIRED = "certificate_expired"
    CERTIFICATE_NOT_YET_VALID = "certificate_not_yet_valid"
    CERTIFICATE_MISSING = "certificate_missing"
    CERTIFICATE_NOT_ALLOWED = "certificate_not_allowed"
    UNSUPPORTED = "unsupported"


_STATUS = {
    SIGNER_VALID: SignatureStatus.VALID,
    SIGNER_INVALID: SignatureStatus.INVALID,
    SIGNER_EXPIRED: SignatureStatus.CERTIFICATE_EXPIRED,
    SIGNER_NOT_YET_VALID: SignatureStatus.CERTIFICATE_NOT_YET_VALID,
    SIGNER_CERTIFICATE_MISSING: SignatureStatus.CERTIFICATE_MISSING,
    SIGNER_CERTIFICATE_NOT_FOR_EMAIL: SignatureStatus.CERTIFICATE_NOT_ALLOWED,
    SIGNER_UNSUPPORTED: SignatureStatus.UNSUPPORTED,
}

# The names of the digest in the ``micalg`` parameter of multipart/signed (RFC 8551 3.4.3.2).
_MICALG = {"sha256": "sha-256", "sha384": "sha-384", "sha512": "sha-512", "sha1": "sha-1"}
_SIGNATURE_TYPES = {"application/pkcs7-signature", "application/x-pkcs7-signature"}
_PKCS7_MIME_TYPES = {"application/pkcs7-mime", "application/x-pkcs7-mime"}


@dataclass(frozen=True)
class SMimeSignerOptions:
    signer_certificate: x509.Certificate | X509CertificateInfo | bytes
    private_key: rsa.RSAPrivateKey | bytes | str
    digest_algorithm: str = "sha256"
    include_signing_time: bool = True
    #: Certificates of the chain (intermediates) that are sent along with the signer certificate.
    additional_certificates: tuple[x509.Certificate, ...] = field(default_factory=tuple)

    def certificate(self) -> x509.Certificate:
        return _certificate(self.signer_certificate)

    def key(self) -> rsa.RSAPrivateKey:
        return (
            self.private_key if isinstance(self.private_key, rsa.RSAPrivateKey) else load_private_key(self.private_key)
        )


@dataclass(frozen=True)
class SMimeEncryptionOptions:
    algorithm: str = "aes256-cbc"
    #: ``"rsa"`` (PKCS#1 v1.5, read by every S/MIME program) or ``"rsa-oaep"`` (RSAES-OAEP with SHA-256).
    key_transport: str = "rsa"

    def oid(self) -> str:
        values = {"aes128-cbc": OID_AES128_CBC, "aes192-cbc": OID_AES192_CBC, "aes256-cbc": OID_AES256_CBC}
        try:
            return values[self.algorithm.lower()]
        except KeyError as exc:
            raise SMimeError(f"unsupported encryption algorithm: {self.algorithm}") from exc


@dataclass(frozen=True)
class SMimeSignatureInfo:
    status: SignatureStatus
    digest_algorithm: str | None = None
    subject: str | None = None
    error: str | None = None
    #: The e-mail address of the signer certificate (``rfc822Name`` or the subject's e-mail attribute).
    email: str | None = None
    signing_time: datetime | None = None


@dataclass(frozen=True)
class SMimeVerificationResult:
    is_signed: bool
    signatures: tuple[SMimeSignatureInfo, ...] = ()
    content: bytes | None = None

    @property
    def has_valid_signature(self) -> bool:
        return bool(self.signatures) and all(item.status is SignatureStatus.VALID for item in self.signatures)


# ---------------------------------------------------------------------------- MIME helpers
def _certificate(value: x509.Certificate | X509CertificateInfo | bytes | str) -> x509.Certificate:
    if isinstance(value, X509CertificateInfo):
        return value.certificate
    if isinstance(value, x509.Certificate):
        return value
    return load_certificate(value)


def _split_entity(data: bytes) -> tuple[Message, bytes]:
    """The header fields and the body of an entity (the body is not decoded)."""
    if data.startswith((b"\r\n", b"\n")):
        head, body = b"", data[2:] if data.startswith(b"\r\n") else data[1:]
    else:
        match = re.search(rb"\r?\n\r?\n", data)
        if match is None:
            head, body = data, b""
        else:
            head, body = data[: match.start()], data[match.end() :]
    return BytesHeaderParser().parsebytes(head), body


def _crlf(data: bytes) -> bytes:
    """Canonical line ends (RFC 8551 3.1.1)."""
    return re.sub(rb"\r?\n", b"\r\n", data)


def _crlf_collapsing_cr(data: bytes) -> bytes:
    """Canonical line ends where any run of CRs before an LF counts as one (a text-mode write
    on Windows doubles the CR of every CRLF)."""
    return re.sub(rb"\r*\n", b"\r\n", data)


def _b64(data: bytes) -> bytes:
    return base64.encodebytes(data).replace(b"\n", b"\r\n")


def _decode_transfer(body: bytes, encoding: str | None) -> bytes:
    kind = (encoding or "").strip().lower()
    if kind in {"binary", "8bit", "7bit"}:
        return body
    try:
        return base64.b64decode(b"".join(body.split()), validate=True)
    except (binascii.Error, ValueError) as exc:
        if not kind and body[:1] == b"\x30":  # an unlabelled body that already is DER
            return body
        raise SMimeError("the S/MIME body is not valid base64") from exc


def _outer_headers(headers: Iterable[tuple[str, str]] | None) -> bytes:
    lines = []
    for name, value in headers or ():
        if not re.fullmatch(r"[\x21-\x39\x3b-\x7e]+", name):
            raise SMimeError(f"invalid header field name: {name!r}")
        if "\r" in value or "\n" in value:
            raise SMimeError(f"header field {name} contains a line break")
        text = value if value.isascii() else Header(value, "utf-8").encode()
        lines.append(f"{name}: {text}\r\n")
    return "".join(lines).encode("ascii")


def _multipart_signed(content: bytes, cms: bytes, digest_algorithm: str, headers: bytes) -> bytes:
    token = hashlib.sha256(content + cms).hexdigest()[:24]
    boundary = f"----=_drit_mail_{token}"
    counter = 0
    while f"--{boundary}".encode() in content:  # the boundary must not occur in the content
        counter += 1
        boundary = f"----=_drit_mail_{token}_{counter}"
    delimiter = b"--" + boundary.encode("ascii")
    micalg = _MICALG.get(digest_algorithm, digest_algorithm)
    return (
        headers
        + b"MIME-Version: 1.0\r\n"
        + f'Content-Type: multipart/signed; protocol="application/pkcs7-signature"; micalg={micalg}; boundary="{boundary}"\r\n\r\n'.encode(
            "ascii"
        )
        + b"This is an S/MIME signed message\r\n\r\n"
        + delimiter
        + b"\r\n"
        + content
        + b"\r\n"
        + delimiter
        + b'\r\nContent-Type: application/pkcs7-signature; name="smime.p7s"\r\n'
        + b"Content-Transfer-Encoding: base64\r\n"
        + b'Content-Disposition: attachment; filename="smime.p7s"\r\n\r\n'
        + _b64(cms)
        + delimiter
        + b"--\r\n"
    )


def _pkcs7_mime(cms: bytes, smime_type: str, headers: bytes) -> bytes:
    return (
        headers
        + b"MIME-Version: 1.0\r\n"
        + f'Content-Type: application/pkcs7-mime; smime-type={smime_type}; name="smime.p7m"\r\n'.encode("ascii")
        + b"Content-Transfer-Encoding: base64\r\n"
        + b'Content-Disposition: attachment; filename="smime.p7m"\r\n\r\n'
        + _b64(cms)
    )


def _split_multipart(body: bytes, boundary: str) -> list[bytes]:
    """The raw bytes of the parts: from after a delimiter line to before the line end of the next one."""
    delimiter = re.compile(
        rb"(?:\A|\r?\n)--" + re.escape(boundary.encode("ascii", "replace")) + rb"(--)?[ \t]*(?=\r?\n|\Z)"
    )
    found = list(delimiter.finditer(body))
    parts: list[bytes] = []
    for index, match in enumerate(found):
        if match.group(1):  # the closing delimiter
            break
        start = match.end()
        if body.startswith(b"\r\n", start):
            start += 2
        elif body.startswith(b"\n", start):
            start += 1
        end = found[index + 1].start() if index + 1 < len(found) else len(body)
        parts.append(body[start:end])
    return parts


def _detached_content_and_signature(message: bytes) -> tuple[bytes, bytes]:
    headers, body = _split_entity(message)
    boundary = headers.get_param("boundary")
    if headers.get_content_type() != "multipart/signed" or not isinstance(boundary, str):
        raise SMimeError("message is not multipart/signed")
    parts = _split_multipart(body, boundary)
    if len(parts) < 2:
        raise SMimeError("malformed multipart/signed message")
    signature_headers, signature_body = _split_entity(parts[1])
    if signature_headers.get_content_type() not in _SIGNATURE_TYPES:
        raise SMimeError("missing application/pkcs7-signature part")
    return parts[0], _decode_transfer(signature_body, signature_headers.get("Content-Transfer-Encoding"))


def _pkcs7_mime_body(headers: Message, body: bytes) -> tuple[str, bytes] | None:
    """``(smime-type, CMS bytes)`` for an ``application/pkcs7-mime`` entity, else ``None``."""
    media = headers.get_content_type()
    name = str(headers.get_param("name") or headers.get_filename() or "").lower()
    if media not in _PKCS7_MIME_TYPES and not (media == "application/octet-stream" and name.endswith(".p7m")):
        return None
    cms = _decode_transfer(body, headers.get("Content-Transfer-Encoding"))
    smime_type = str(headers.get_param("smime-type") or "").lower()
    if not smime_type:  # a sender that left the parameter out: the CMS says what it is
        try:
            content_type, _ = parse_content_info(cms)
        except CmsError:
            return None
        smime_type = {OID_SIGNED_DATA: "signed-data", OID_ENVELOPED_DATA: "enveloped-data"}.get(content_type, "")
    return smime_type, cms


def _certificate_email(cert: x509.Certificate) -> str | None:
    try:
        names = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
        emails = names.get_values_for_type(x509.RFC822Name)
        if emails:
            return emails[0]
    except x509.ExtensionNotFound:
        pass
    attributes = cert.subject.get_attributes_for_oid(x509.NameOID.EMAIL_ADDRESS)
    return str(attributes[0].value) if attributes else None


def _signature_infos(checks: list) -> tuple[SMimeSignatureInfo, ...]:  # type: ignore[type-arg]
    infos = []
    for check in checks:
        cert = check.signature.certificate
        infos.append(
            SMimeSignatureInfo(
                _STATUS.get(check.status, SignatureStatus.INVALID),
                check.signature.digest_algorithm,
                cert.subject.rfc4514_string() if cert else None,
                check.error,
                _certificate_email(cert) if cert else None,
                check.signature.signing_time,
            )
        )
    return tuple(infos)


# ---------------------------------------------------------------------------- signing
class SMimeSigner:
    def __init__(self, options: SMimeSignerOptions):
        if options is None:
            raise SMimeError("signer options are required")
        if options.signer_certificate is None:
            raise SMimeError("the signer certificate is required")
        if options.private_key is None:
            raise SMimeError("the signer private key is required")
        self.options = options
        try:
            self.certificate = options.certificate()
            self.private_key = options.key()
        except (CryptoError, ValueError) as exc:
            raise SMimeError("invalid signer credentials") from exc

    def _cms(self, content: bytes, *, detached: bool) -> bytes:
        try:
            return build_signed_data(
                None if detached else content,
                self.certificate,
                self.private_key,
                self.options.digest_algorithm,
                self.options.include_signing_time,
                detached_content=content if detached else None,
                extra_certificates=self.options.additional_certificates,
            )
        except CmsError as exc:
            raise SMimeError(str(exc)) from exc

    def sign_detached(self, message: bytes, headers: Iterable[tuple[str, str]] | None = None) -> bytes:
        """``multipart/signed``: the message stays readable, the signature is a second part."""
        if not isinstance(message, bytes):
            raise TypeError("message must be bytes")
        content = _crlf(message)
        return _multipart_signed(
            content, self._cms(content, detached=True), self.options.digest_algorithm, _outer_headers(headers)
        )

    def sign_opaque(self, message: bytes, headers: Iterable[tuple[str, str]] | None = None) -> bytes:
        """``application/pkcs7-mime; smime-type=signed-data``: the message is inside the signature."""
        if not isinstance(message, bytes):
            raise TypeError("message must be bytes")
        return _pkcs7_mime(self._cms(_crlf(message), detached=False), "signed-data", _outer_headers(headers))


class SMimeVerifier:
    def __init__(self, certificates: Iterable[x509.Certificate | bytes] = ()):
        #: Certificates that are used when the message does not carry the signer certificate.
        self.certificates = tuple(_certificate(item) for item in certificates)

    def verify(self, message: bytes) -> SMimeVerificationResult:
        try:
            headers, body = _split_entity(message)
            media = headers.get_content_type()
            protocol = str(headers.get_param("protocol") or "").lower()
            if media == "multipart/signed" and (not protocol or protocol in _SIGNATURE_TYPES):
                content, cms = _detached_content_and_signature(message)
                # The signature covers the bytes between the delimiters. A message that went
                # through a system that changed the line ends (or doubled the CRs, as a text-mode write on
                # Windows does) is read with canonical CRLF too.
                candidates = [content]
                for variant in (_crlf(content), _crlf_collapsing_cr(content)):
                    if variant not in candidates:
                        candidates.append(variant)
                outcome = None
                for candidate in candidates:
                    _, checks = verify_signers(cms, candidate, certificates=self.certificates)
                    outcome = outcome or (candidate, checks)
                    if all(check.status == SIGNER_VALID for check in checks):
                        outcome = (candidate, checks)
                        break
                assert outcome is not None
                return SMimeVerificationResult(True, _signature_infos(outcome[1]), outcome[0])
            pkcs7 = _pkcs7_mime_body(headers, body)
            if pkcs7 is not None and pkcs7[0] == "signed-data":
                parsed, checks = verify_signers(pkcs7[1], certificates=self.certificates)
                return SMimeVerificationResult(True, _signature_infos(checks), parsed.content)
            return SMimeVerificationResult(False)
        except CmsError as exc:
            return SMimeVerificationResult(True, (SMimeSignatureInfo(SignatureStatus.MALFORMED, error=str(exc)),))
        except (SMimeError, ValueError, re.error) as exc:
            return SMimeVerificationResult(True, (SMimeSignatureInfo(SignatureStatus.MALFORMED, error=str(exc)),))


# ---------------------------------------------------------------------------- encryption
class SMimeEncryptor:
    def __init__(self, options: SMimeEncryptionOptions | None = None):
        self.options = options or SMimeEncryptionOptions()

    def encrypt(
        self,
        message: bytes,
        *recipients: x509.Certificate | X509CertificateInfo | bytes,
        headers: Iterable[tuple[str, str]] | None = None,
    ) -> bytes:
        if not recipients:
            raise SMimeError("at least one recipient is required")
        certs = [_certificate(item) for item in recipients]
        for cert in certs:
            problem = check_certificate_usage(cert, purpose="encrypt")
            if problem:
                raise SMimeError(f"{problem}: {cert.subject.rfc4514_string()}")
        try:
            cms = build_enveloped_data(_crlf(message), certs, self.options.oid(), self.options.key_transport)
        except CmsError as exc:
            raise SMimeError(str(exc)) from exc
        return _pkcs7_mime(cms, "enveloped-data", _outer_headers(headers))


class SMimeDecryptor:
    def decrypt(
        self,
        message: bytes,
        private_key: rsa.RSAPrivateKey | bytes | str,
        recipient_certificate: x509.Certificate | X509CertificateInfo | bytes | None = None,
    ) -> bytes:
        """Decrypt with one recipient's key. Without the certificate every RecipientInfo is tried."""
        headers, body = _split_entity(message)
        pkcs7 = _pkcs7_mime_body(headers, body)
        if pkcs7 is None or pkcs7[0] != "enveloped-data":
            raise SMimeError("message is not encrypted S/MIME")
        key = private_key if isinstance(private_key, rsa.RSAPrivateKey) else load_private_key(private_key)
        cert = _certificate(recipient_certificate) if recipient_certificate is not None else None
        try:
            return decrypt_enveloped_data(pkcs7[1], key, cert)
        except CmsError as exc:
            raise SMimeError(str(exc)) from exc


# Short functions for the common cases.
def sign_detached(
    message: bytes,
    certificate: x509.Certificate | bytes,
    private_key: rsa.RSAPrivateKey | bytes | str,
    digest_algorithm: str = "sha256",
) -> bytes:
    return SMimeSigner(SMimeSignerOptions(certificate, private_key, digest_algorithm)).sign_detached(message)


def sign_opaque(
    message: bytes,
    certificate: x509.Certificate | bytes,
    private_key: rsa.RSAPrivateKey | bytes | str,
    digest_algorithm: str = "sha256",
) -> bytes:
    return SMimeSigner(SMimeSignerOptions(certificate, private_key, digest_algorithm)).sign_opaque(message)


def verify(message: bytes, certificates: Iterable[x509.Certificate | bytes] = ()) -> SMimeVerificationResult:
    """Check the signatures of a signed message; ``certificates`` are the trusted signer certificates."""
    return SMimeVerifier(certificates).verify(message)


def encrypt(message: bytes, recipients: Iterable[x509.Certificate | bytes], algorithm: str = "aes256-cbc") -> bytes:
    return SMimeEncryptor(SMimeEncryptionOptions(algorithm)).encrypt(message, *tuple(recipients))


def decrypt(
    message: bytes,
    private_key: rsa.RSAPrivateKey | bytes | str,
    recipient_certificate: x509.Certificate | bytes | None = None,
) -> bytes:
    return SMimeDecryptor().decrypt(message, private_key, recipient_certificate)


__all__ = [
    "SMimeDecryptor",
    "SMimeEncryptionOptions",
    "SMimeEncryptor",
    "SMimeError",
    "SMimeSignatureInfo",
    "SMimeSigner",
    "SMimeSignerOptions",
    "SMimeVerificationResult",
    "SMimeVerifier",
    "SignatureStatus",
    "decrypt",
    "encrypt",
    "sign_detached",
    "sign_opaque",
    "verify",
]
