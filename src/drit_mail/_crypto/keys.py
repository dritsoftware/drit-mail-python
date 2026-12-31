"""PEM, RSA and X.509 helpers backed by ``cryptography``."""

from __future__ import annotations

import base64
import binascii
import re
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import TypeAlias

from cryptography import x509
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID

from drit_mail._crypto.asn1 import DerError, DerReader
from drit_mail.errors import DritMailError


class CryptoError(DritMailError, ValueError):
    """Base error for malformed keys/certificates."""


@dataclass(frozen=True)
class PemBlock:
    label: str
    der_data: bytes


_PEM_BLOCK = re.compile(r"-----BEGIN ([A-Z0-9 ]+)-----(.*?)-----END \1-----", re.DOTALL)


def pem_encode(label: str, der_data: bytes) -> str:
    """A PEM block: the base64 of ``der_data`` in lines of 64 characters between the BEGIN and END lines."""
    encoded = base64.b64encode(der_data).decode("ascii")
    lines = [encoded[i : i + 64] for i in range(0, len(encoded), 64)]
    return "\n".join([f"-----BEGIN {label}-----", *lines, f"-----END {label}-----"]) + "\n"


def pem_decode_all(text: str | bytes) -> list[PemBlock]:
    """Every PEM block of ``text``: text between the blocks is skipped and white space inside the base64 is ignored."""
    if isinstance(text, bytes):
        text = text.decode("ascii", "replace")
    blocks: list[PemBlock] = []
    for match in _PEM_BLOCK.finditer(text):
        try:
            blocks.append(PemBlock(match.group(1), base64.b64decode(re.sub(r"\s+", "", match.group(2)), validate=True)))
        except (binascii.Error, ValueError) as exc:
            raise CryptoError(f"the PEM block {match.group(1)} is not valid base64") from exc
    return blocks


def pem_decode_first(text: str | bytes) -> PemBlock | None:
    """The first PEM block of ``text``, or ``None`` when there is none."""
    blocks = pem_decode_all(text)
    return blocks[0] if blocks else None


PrivateKey: TypeAlias = rsa.RSAPrivateKey
PublicKey: TypeAlias = rsa.RSAPublicKey


def load_private_key(data: bytes | str, password: bytes | None = None) -> PrivateKey:
    raw = data.encode("ascii") if isinstance(data, str) else data
    try:
        key = serialization.load_pem_private_key(raw, password=password)
    except (ValueError, TypeError):
        try:
            key = serialization.load_der_private_key(raw, password=password)
        except (ValueError, TypeError) as der_exc:
            raise CryptoError("invalid private key") from der_exc
    if not isinstance(key, rsa.RSAPrivateKey):
        raise CryptoError("only RSA private keys are supported")
    return key


def load_public_key(data: bytes | str) -> PublicKey:
    raw = data.encode("ascii") if isinstance(data, str) else data
    try:
        key = serialization.load_pem_public_key(raw)
    except ValueError:
        try:
            key = serialization.load_der_public_key(raw)
        except ValueError as exc:
            raise CryptoError("invalid public key") from exc
    if not isinstance(key, rsa.RSAPublicKey):
        raise CryptoError("only RSA public keys are supported")
    return key


def load_certificate(data: bytes | str) -> x509.Certificate:
    raw = data.encode("ascii") if isinstance(data, str) else data
    try:
        if b"-----BEGIN" in raw:
            return x509.load_pem_x509_certificate(raw)
        return x509.load_der_x509_certificate(raw)
    except ValueError as exc:
        raise CryptoError("invalid X.509 certificate") from exc


def private_key_pem(key: PrivateKey) -> bytes:
    return key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    )


def public_key_pem(key: PublicKey) -> bytes:
    return key.public_bytes(
        serialization.Encoding.PEM,
        serialization.PublicFormat.SubjectPublicKeyInfo,
    )


def certificate_pem(cert: x509.Certificate) -> bytes:
    return cert.public_bytes(serialization.Encoding.PEM)


# The keyword the e-mail address of a name gets (the form .NET writes); every other name is the standard keyword of RFC 4514.
_NAME_KEYWORDS = {NameOID.EMAIL_ADDRESS: "E"}


class X509NameOids:
    COMMON_NAME = "2.5.4.3"
    SURNAME = "2.5.4.4"
    SERIAL_NUMBER = "2.5.4.5"
    COUNTRY = "2.5.4.6"
    LOCALITY = "2.5.4.7"
    STATE = "2.5.4.8"
    ORGANIZATION = "2.5.4.10"
    ORGANIZATIONAL_UNIT = "2.5.4.11"
    TITLE = "2.5.4.12"
    EMAIL_ADDRESS = "1.2.840.113549.1.9.1"
    DOMAIN_COMPONENT = "0.9.2342.19200300.100.1.25"
    USER_ID = "0.9.2342.19200300.100.1.1"


_KEYWORDS = {
    X509NameOids.COMMON_NAME: "CN",
    X509NameOids.SURNAME: "SN",
    X509NameOids.SERIAL_NUMBER: "SERIALNUMBER",
    X509NameOids.COUNTRY: "C",
    X509NameOids.LOCALITY: "L",
    X509NameOids.STATE: "ST",
    X509NameOids.ORGANIZATION: "O",
    X509NameOids.ORGANIZATIONAL_UNIT: "OU",
    X509NameOids.TITLE: "T",
    X509NameOids.EMAIL_ADDRESS: "E",
    X509NameOids.DOMAIN_COMPONENT: "DC",
    X509NameOids.USER_ID: "UID",
}


@dataclass(frozen=True)
class X509Rdn:
    """One attribute of a name: its object identifier and its text."""

    oid: str
    value: str


@dataclass(frozen=True)
class X509Name:
    """A distinguished name as it is encoded (``raw_data``) with its attributes in the order they have in the encoding."""

    raw_data: bytes
    rdns: tuple[X509Rdn, ...]

    @property
    def rfc4514_string(self) -> str:
        """RFC 4514: the most significant attribute first, so the reverse of the encoding order."""
        return ",".join(
            f"{_KEYWORDS.get(rdn.oid, rdn.oid)}={_escape_rdn_value(rdn.value)}" for rdn in reversed(self.rdns)
        )

    def __str__(self) -> str:
        return self.rfc4514_string


def _escape_rdn_value(value: str) -> str:
    out: list[str] = []
    for index, char in enumerate(value):
        if (index == 0 and char in " #") or (index == len(value) - 1 and char == " ") or char in ',+"\\<>;':
            out.append("\\" + char)
        elif ord(char) < 0x20 or ord(char) == 0x7F:
            out.append(f"\\{ord(char):02X}")
        else:
            out.append(char)
    return "".join(out)


_STRING_ENCODINGS = {0x0C: "utf-8", 0x13: "ascii", 0x16: "ascii", 0x14: "latin-1", 0x1E: "utf-16-be", 0x1C: "utf-32-be"}


def read_name(data: bytes) -> X509Name:
    """Read a ``Name`` (RDNSequence) from its DER encoding."""
    try:
        reader = DerReader(data)
        raw = reader.read_raw_tlv()
        rdns: list[X509Rdn] = []
        for rdn_set in DerReader(raw).read_sequence_items(0x31):
            for attribute in rdn_set:
                oid = attribute.read_oid()
                item = attribute.read()
                encoding = _STRING_ENCODINGS.get(item.tag)
                try:
                    value = item.value.decode(encoding) if encoding else item.value.decode("utf-8")
                except UnicodeDecodeError:
                    value = item.value.decode("latin-1")
                rdns.append(X509Rdn(oid, value))
        reader.require_end()
    except DerError as exc:
        raise CryptoError(f"invalid X.509 name: {exc}") from exc
    return X509Name(raw, tuple(rdns))


@dataclass(frozen=True)
class X509CertificateInfo:
    """The fields of an X.509 certificate as plain values."""

    certificate: x509.Certificate

    @classmethod
    def load(cls, data: bytes | str | x509.Certificate) -> X509CertificateInfo:
        return cls(data if isinstance(data, x509.Certificate) else load_certificate(data))

    @property
    def raw_data(self) -> bytes:
        return self.certificate.public_bytes(serialization.Encoding.DER)

    @property
    def serial_number(self) -> int:
        return self.certificate.serial_number

    @property
    def version(self) -> int:
        """The version number as people write it: 3 for a v3 certificate."""
        return self.certificate.version.value + 1

    @property
    def issuer(self) -> str:
        return self.certificate.issuer.rfc4514_string(_NAME_KEYWORDS)

    @property
    def subject(self) -> str:
        return self.certificate.subject.rfc4514_string(_NAME_KEYWORDS)

    @property
    def signature_algorithm_oid(self) -> str:
        return self.certificate.signature_algorithm_oid.dotted_string

    @property
    def tbs_raw_data(self) -> bytes:
        """The ``tbsCertificate``: the part of the certificate that the signature covers."""
        return self.certificate.tbs_certificate_bytes

    @property
    def not_before(self) -> datetime:
        value = (
            self.certificate.not_valid_before_utc
            if hasattr(self.certificate, "not_valid_before_utc")
            else self.certificate.not_valid_before
        )
        return value if value.tzinfo else value.replace(tzinfo=UTC)

    @property
    def not_after(self) -> datetime:
        value = (
            self.certificate.not_valid_after_utc
            if hasattr(self.certificate, "not_valid_after_utc")
            else self.certificate.not_valid_after
        )
        return value if value.tzinfo else value.replace(tzinfo=UTC)

    @property
    def is_valid_now(self) -> bool:
        now = datetime.now(UTC)
        return self.not_before <= now <= self.not_after

    @property
    def public_key(self) -> PublicKey:
        key = self.certificate.public_key()
        if not isinstance(key, rsa.RSAPublicKey):
            raise CryptoError("certificate does not contain an RSA key")
        return key

    @property
    def subject_public_key_info(self) -> bytes:
        return self.public_key.public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)


def certificate_info(data: bytes | str | x509.Certificate) -> X509CertificateInfo:
    return X509CertificateInfo.load(data)


class RsaKeyReader:
    """The module functions grouped on a class."""

    @staticmethod
    def read_private_key(data: bytes | str, password: bytes | None = None) -> PrivateKey:
        return load_private_key(data, password)

    @staticmethod
    def read_public_key(data: bytes | str) -> PublicKey:
        return load_public_key(data)


class X509CertificateReader:
    """The module functions grouped on a class."""

    @staticmethod
    def read(data: bytes | str | x509.Certificate) -> X509CertificateInfo:
        return certificate_info(data)

    @staticmethod
    def read_name(data: bytes) -> X509Name:
        return read_name(data)
