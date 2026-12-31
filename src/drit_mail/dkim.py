"""DKIM (RFC 6376): canonicalization, signing and verification.

Signatures are RSA-SHA256 (RFC 8301: RSA-SHA1 is no longer accepted when verifying). The
message is handled as bytes and is never changed: ``DkimSigner.sign`` puts the
``DKIM-Signature`` field in front of the original bytes.
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import re
import time
from collections.abc import Callable, Iterable
from dataclasses import dataclass, field
from enum import StrEnum
from typing import Any

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa

from drit_mail._crypto.keys import CryptoError, load_private_key
from drit_mail._dns import DnsError
from drit_mail.errors import DritMailError

_ERRORS = "surrogateescape"
_WSP = b" \t"
#: The fields that are signed when ``headers`` is not given (those that the message has).
DEFAULT_SIGNED_HEADERS = (
    "from",
    "to",
    "cc",
    "reply-to",
    "subject",
    "date",
    "message-id",
    "in-reply-to",
    "references",
    "mime-version",
    "content-type",
    "content-transfer-encoding",
)


class DkimError(DritMailError, ValueError):
    pass


# ------------------------------------------------------------------ canonicalization
def _as_bytes(value: str | bytes) -> bytes:
    return value.encode("utf-8", _ERRORS) if isinstance(value, str) else bytes(value)


def canonicalize_body(body: str | bytes, mode: str = "simple", body_length: int | None = None) -> bytes:
    """The canonical body (RFC 6376 3.4.3 and 3.4.4) as bytes; ``body_length`` is the ``l=`` limit."""
    if mode not in ("simple", "relaxed"):
        raise DkimError("unsupported body canonicalization")
    raw = re.sub(rb"\r?\n", b"\r\n", _as_bytes(body))
    lines = raw.split(b"\r\n")
    if lines and lines[-1] == b"":
        lines.pop()  # the line end of the last line is not an (empty) line of its own
    if mode == "relaxed":
        lines = [re.sub(rb"[ \t]+", b" ", line).rstrip(_WSP) for line in lines]
    while lines and lines[-1] == b"":
        lines.pop()
    if not lines:
        # An empty body is CRLF when simple, and nothing when relaxed (RFC 6376 3.4.3, 3.4.4).
        result = b"\r\n" if mode == "simple" else b""
    else:
        result = b"\r\n".join(lines) + b"\r\n"
    return result if body_length is None else result[:body_length]


def canonicalize_header(name: str, value: str, mode: str = "simple") -> str:
    """One header field, with its line end (RFC 6376 3.4.1 and 3.4.2).

    ``value`` is the text after the colon as it is in the message (leading blank and folds
    included), which is what ``DkimMessageParser.parse`` returns.
    """
    text = value.rstrip("\r\n")
    if mode == "simple":
        return f"{name}:{text}\r\n"
    if mode != "relaxed":
        raise DkimError("unsupported header canonicalization")
    unfolded = re.sub(r"\r?\n(?=[ \t])", "", text)
    compact = re.sub(r"[ \t]+", " ", unfolded).strip(" ")
    return f"{name.strip().lower()}:{compact}\r\n"


def _split_message(message: bytes) -> tuple[bytes, bytes]:
    """The header block and the body: the first empty line ends the header."""
    if message.startswith((b"\r\n", b"\n")):
        return b"", message[2 if message.startswith(b"\r\n") else 1 :]
    match = re.search(rb"\r?\n\r?\n", message)
    if match is None:
        return message, b""
    return message[: match.start()], message[match.end() :]


class DkimMessageParser:
    @staticmethod
    def parse(message: bytes | str) -> tuple[list[tuple[str, str]], bytes]:
        """``(headers, body)``: ``(name, text after the colon)`` as the message has them (folds as CRLF)."""
        head, body = _split_message(_as_bytes(message))
        headers: list[tuple[str, str]] = []
        for line in re.split(rb"\r?\n", head):
            text = line.decode("utf-8", _ERRORS)
            if line[:1] in (b" ", b"\t") and headers:
                headers[-1] = (headers[-1][0], headers[-1][1] + "\r\n" + text)
            elif ":" in text:
                name, value = text.split(":", 1)
                headers.append((name, value))
        return headers, body


# ---------------------------------------------------------------------- records
def _tags(text: str) -> dict[str, str]:
    values: dict[str, str] = {}
    for part in text.split(";"):
        if "=" in part:
            key, value = part.split("=", 1)
            key = key.strip().lower()
            if key and key not in values:
                values[key] = value.strip()
    return values


@dataclass(frozen=True)
class DkimKeyRecord:
    version: str = "DKIM1"
    key_type: str = "rsa"
    public_key: str = ""
    flags: tuple[str, ...] = ()
    no_subdomains: bool = False
    testing: bool = False
    services: tuple[str, ...] = ("*",)
    #: The ``n=`` tag: notes for people, not used by a verifier.
    notes: str = ""
    #: The ``h=`` tag: the digests the key may be used with (empty: any).
    hash_algorithms: tuple[str, ...] = ()

    @property
    def revoked(self) -> bool:
        """An empty ``p=`` means that the key has been revoked (RFC 6376 3.6.1)."""
        return not self.public_key

    @classmethod
    def parse(cls, record: str) -> DkimKeyRecord:
        values = _tags(record)
        version = values.get("v", "DKIM1")
        if version != "DKIM1":
            raise DkimError("unsupported DKIM key version")
        flags = tuple(item.strip() for item in values.get("t", "").split(":") if item.strip())
        services = tuple(item.strip() for item in values.get("s", "*").split(":") if item.strip())
        return cls(
            version,
            values.get("k", "rsa").lower(),
            re.sub(r"\s+", "", values.get("p", "")),
            flags,
            "s" in flags,
            "y" in flags,
            services or ("*",),
            values.get("n", ""),
            tuple(item.strip().lower() for item in values.get("h", "").split(":") if item.strip()),
        )

    def load_public_key(self) -> rsa.RSAPublicKey:
        if self.key_type != "rsa":
            raise DkimError(f"unsupported key type: {self.key_type}")
        try:
            der = base64.b64decode(self.public_key, validate=True)
        except (binascii.Error, ValueError) as exc:
            raise DkimError("the p= tag is not valid base64") from exc
        for loader in (serialization.load_der_public_key, _load_pkcs1_public_key):
            try:
                key = loader(der)
            except (ValueError, TypeError):
                continue
            if isinstance(key, rsa.RSAPublicKey):
                return key
        raise DkimError("the p= tag does not hold an RSA public key")


def _load_pkcs1_public_key(der: bytes) -> Any:
    # Some publishers put an RSAPublicKey (PKCS#1) instead of a SubjectPublicKeyInfo.
    return serialization.load_der_public_key(
        b"\x30"
        + _der_length(len(der) + 15 + 2 + 2)
        + bytes.fromhex("300d06092a864886f70d0101010500")
        + b"\x03"
        + _der_length(len(der) + 1)
        + b"\x00"
        + der
    )


def _der_length(length: int) -> bytes:
    if length < 0x80:
        return bytes([length])
    raw = length.to_bytes((length.bit_length() + 7) // 8, "big")
    return bytes([0x80 | len(raw)]) + raw


_ALGORITHMS = ("rsa-sha256", "rsa-sha1")


@dataclass(frozen=True)
class DkimSignatureHeader:
    version: str
    algorithm: str
    domain: str
    selector: str
    signed_headers: tuple[str, ...]
    signature: str = ""
    body_hash: str = ""
    timestamp: int | None = None
    expiration: int | None = None
    canonicalization: str = "simple/simple"
    identity: str | None = None
    body_length: int | None = None
    query: str = "dns/txt"
    #: The ``z=`` tag: copies of the header fields as they were when the message was signed.
    copied_headers: tuple[str, ...] = ()

    @property
    def header_mode(self) -> str:
        return self.canonicalization.split("/")[0]

    @property
    def body_mode(self) -> str:
        parts = self.canonicalization.split("/")
        return parts[1] if len(parts) > 1 else "simple"

    @classmethod
    def parse(cls, value: str) -> DkimSignatureHeader:
        tags = _tags(value)
        if tags.get("v") != "1":
            raise DkimError("DKIM version must be 1")
        for required in ("a", "d", "s", "h"):
            if not tags.get(required):
                raise DkimError(f"missing DKIM tag {required}")
        for required in ("b", "bh"):  # the tags must be there; their value is checked when the signature is verified
            if required not in tags:
                raise DkimError(f"missing DKIM tag {required}")
        if tags["a"].lower() not in _ALGORITHMS:
            raise DkimError(f"unsupported DKIM algorithm: {tags['a']}")
        modes = tags.get("c", "simple/simple").lower().split("/")
        if len(modes) > 2 or any(mode not in ("simple", "relaxed") for mode in modes):
            raise DkimError(f"unsupported DKIM canonicalization: {tags['c']}")

        def number(name: str) -> int | None:
            if not tags.get(name):
                return None
            try:
                return int(tags[name])
            except ValueError as exc:
                raise DkimError(f"DKIM tag {name} is not a number") from exc

        return cls(
            tags["v"],
            tags["a"].lower(),
            tags["d"].lower(),
            tags["s"],
            tuple(x.strip().lower() for x in tags["h"].split(":") if x.strip()),
            re.sub(r"\s+", "", tags.get("b", "")),
            re.sub(r"\s+", "", tags.get("bh", "")),
            number("t"),
            number("x"),
            tags.get("c", "simple/simple").lower(),
            tags.get("i"),
            number("l"),
            tags.get("q", "dns/txt"),
            tuple(item.strip() for item in tags.get("z", "").split("|") if item.strip()),
        )

    def to_string(self, include_signature: bool = True) -> str:
        """The tag list of the field; without the signature ``b=`` is empty (the form that is hashed when signing)."""
        tags = [
            f"v={self.version}",
            f"a={self.algorithm}",
            f"c={self.canonicalization}",
            f"d={self.domain}",
            f"s={self.selector}",
        ]
        if self.identity:
            tags.append(f"i={self.identity}")
        if self.body_length is not None:
            tags.append(f"l={self.body_length}")
        tags.append(f"q={self.query}")
        if self.timestamp is not None:
            tags.append(f"t={self.timestamp}")
        if self.expiration is not None:
            tags.append(f"x={self.expiration}")
        tags.append(f"h={':'.join(self.signed_headers)}")
        if self.copied_headers:
            tags.append(f"z={'|'.join(self.copied_headers)}")
        tags.append(f"bh={self.body_hash}")
        tags.append(f"b={self.signature if include_signature else ''}")
        return "; ".join(tags)

    __str__ = to_string


# ---------------------------------------------------------------------- signing
def _select_headers(headers: list[tuple[str, str]], names: Iterable[str]) -> list[tuple[str, str]]:
    """The fields named by ``h=``: for a name that is repeated, the instances from the bottom up."""
    used: set[int] = set()
    selected: list[tuple[str, str]] = []
    for wanted in names:
        for index in range(len(headers) - 1, -1, -1):
            if index not in used and headers[index][0].strip().lower() == wanted.lower():
                used.add(index)
                selected.append(headers[index])
                break
    return selected


def _header_hash_input(selected: list[tuple[str, str]], signature_name: str, signature_value: str, mode: str) -> bytes:
    text = "".join(canonicalize_header(name, value, mode) for name, value in selected)
    # the DKIM-Signature field itself comes last, with an empty b= and without its line end
    text += canonicalize_header(signature_name, signature_value, mode).removesuffix("\r\n")
    return text.encode("utf-8", _ERRORS)


def _signature_prefix(tags: list[str]) -> str:
    """``DKIM-Signature:`` and the tags, folded below 76 columns, up to and including ``b=``."""
    lines: list[str] = []
    current = "DKIM-Signature:"
    for tag in tags:
        piece = f" {tag};"
        if len(current) + len(piece) > 76 and current != "DKIM-Signature:":
            lines.append(current)
            current = "\t" + tag + ";"
        else:
            current += piece
    lines.append(current)
    return "\r\n".join(lines) + "\r\n\tb="


def _fold_value(signature: str, width: int = 70) -> str:
    """The b= value, folded (RFC 6376 3.5: white space inside the value is ignored)."""
    return "\r\n\t".join(signature[i : i + width] for i in range(0, len(signature), width))


class DkimSigner:
    """Create an RSA-SHA256 ``DKIM-Signature`` field."""

    @staticmethod
    def sign(
        message: bytes | str,
        *,
        domain: str,
        selector: str,
        private_key: rsa.RSAPrivateKey | bytes | str,
        headers: Iterable[str] | None = None,
        canonicalization: str = "relaxed/relaxed",
        identity: str | None = None,
        timestamp: int | None = None,
        expires_in: int | None = None,
        oversign: bool = False,
        body_length: int | None = None,
    ) -> bytes:
        """The message with a ``DKIM-Signature`` field in front of it.

        ``body_length`` signs only that many bytes of the canonical body (the ``l=`` tag); text added after them is not detected,
        which is why it is off unless asked for (RFC 6376 8.2).

        ``headers`` are the fields to sign (default: ``DEFAULT_SIGNED_HEADERS`` that the
        message has); ``From`` must be one of them. ``oversign`` signs one more instance of
        every named field than the message has, so that none can be added later.
        """
        raw = _as_bytes(message)
        header_modes = canonicalization.lower().split("/")
        if len(header_modes) > 2 or header_modes[0] not in ("simple", "relaxed"):
            raise DkimError("unsupported header canonicalization")
        header_mode = header_modes[0]
        body_mode = header_modes[1] if len(header_modes) > 1 else "simple"
        if body_mode not in ("simple", "relaxed"):
            raise DkimError("unsupported body canonicalization")
        if not domain or not selector:
            raise DkimError("domain and selector are required")
        if body_length is not None and body_length < 0:
            raise DkimError("the body length must not be negative")
        key = private_key if isinstance(private_key, rsa.RSAPrivateKey) else _load_key(private_key)
        if key.key_size < 1024:
            raise DkimError("RSA keys shorter than 1024 bits are not accepted (RFC 8301)")

        parsed, body = DkimMessageParser.parse(raw)
        present = {name.strip().lower() for name, _ in parsed}
        names = (
            [h.lower() for h in headers] if headers is not None else [h for h in DEFAULT_SIGNED_HEADERS if h in present]
        )
        if "from" not in names:
            raise DkimError("the From field must be signed")
        if "from" not in present:
            raise DkimError("the message has no From field")
        if oversign:
            counts = {name: names.count(name) for name in set(names)}
            for name, count in counts.items():
                names.extend([name] * (sum(1 for n, _ in parsed if n.strip().lower() == name) + 1 - count))
        selected = _select_headers(parsed, names)

        body_hash = base64.b64encode(hashlib.sha256(canonicalize_body(body, body_mode, body_length)).digest()).decode(
            "ascii"
        )
        now = int(time.time()) if timestamp is None else timestamp
        tags = [
            "v=1",
            "a=rsa-sha256",
            f"c={header_mode}/{body_mode}",
            f"d={domain}",
            f"s={selector}",
            f"t={now}",
        ]
        if expires_in is not None:
            tags.append(f"x={now + expires_in}")
        if identity:
            tags.append(f"i={identity}")
        if body_length is not None:
            tags.append(f"l={body_length}")
        tags.append(f"h={':'.join(names)}")
        tags.append(f"bh={body_hash}")
        for tag in tags:
            if "\r" in tag or "\n" in tag or ";" in tag.split("=", 1)[1]:
                raise DkimError(f"invalid DKIM tag value: {tag.split('=', 1)[0]}")
        prefix = _signature_prefix(tags)
        signed_input = _header_hash_input(
            selected, "DKIM-Signature", prefix.removeprefix("DKIM-Signature:"), header_mode
        )
        signature = base64.b64encode(key.sign(signed_input, padding.PKCS1v15(), hashes.SHA256())).decode("ascii")
        field_text = (prefix + _fold_value(signature) + "\r\n").encode("utf-8", _ERRORS)
        eol = b"\r\n" if b"\r\n" in raw[:2000] or b"\n" not in raw[:2000] else b"\n"
        if eol == b"\n":
            field_text = field_text.replace(b"\r\n", b"\n")
        return field_text + raw


def _load_key(value: bytes | str) -> rsa.RSAPrivateKey:
    try:
        return load_private_key(value)
    except CryptoError as exc:
        raise DkimError("RSA private key is required") from exc


# ----------------------------------------------------------------- verification
class DkimVerificationStatus(StrEnum):
    PASSED = "passed"
    FAILED = "failed"
    TEMPERROR = "temperror"
    PERMERROR = "permerror"
    NONE = "none"
    #: The key says that the domain is testing DKIM (``t=y``): the message is treated as if it were not signed (RFC 6376 3.6.1).
    SKIPPED = "skipped"


@dataclass(frozen=True)
class DkimSignatureResult:
    status: DkimVerificationStatus
    failure_reason: str | None = None
    domain: str = ""
    selector: str = ""
    identity: str | None = None
    algorithm: str = ""
    signed_at: int | None = None
    expires_at: int | None = None
    signed_headers: tuple[str, ...] = ()


@dataclass(frozen=True)
class DkimVerificationResult:
    signatures: tuple[DkimSignatureResult, ...] = field(default_factory=tuple)

    @property
    def has_valid_signature(self) -> bool:
        return any(item.status is DkimVerificationStatus.PASSED for item in self.signatures)


KeyResolver = Callable[[str], "str | Iterable[str] | None"]


class DkimVerifier:
    """Verify the ``DKIM-Signature`` fields of a message.

    ``resolver`` finds the key record: an object with ``resolve_txt(name)`` (``DnsClient``)
    or a function that takes the name (``selector._domainkey.domain``) and returns the TXT
    text. Nothing is looked up for a message without a signature.
    """

    def __init__(
        self,
        resolver: Any,
        *,
        reject_partial_body: bool = False,
        clock: Callable[[], float] = time.time,
    ) -> None:
        self._resolver = resolver
        self.reject_partial_body = reject_partial_body
        self._clock = clock

    def _key_record(self, name: str) -> str | None:
        records: list[str]
        if hasattr(self._resolver, "resolve_txt"):
            records = [record.text for record in self._resolver.resolve_txt(name)]
        else:
            found = self._resolver(name)
            records = [] if found is None else [found] if isinstance(found, str) else list(found)
        # a TXT record may be split into strings: they are joined (RFC 6376 3.6.2.2)
        for record in records:
            if "p=" in record.replace(" ", "") or record.lower().startswith("v=dkim1"):
                return record
        return None

    def verify(self, message: bytes | str) -> DkimVerificationResult:
        headers, body = DkimMessageParser.parse(message)
        found = [(index, h) for index, h in enumerate(headers) if h[0].strip().lower() == "dkim-signature"]
        if not found:
            return DkimVerificationResult(
                (DkimSignatureResult(DkimVerificationStatus.NONE, "no DKIM-Signature field"),)
            )
        return DkimVerificationResult(tuple(self._verify_one(headers, body, index) for index, _ in found))

    def _verify_one(self, headers: list[tuple[str, str]], body: bytes, index: int) -> DkimSignatureResult:
        name, raw_value = headers[index]

        def result(
            status: DkimVerificationStatus, reason: str | None = None, sig: DkimSignatureHeader | None = None
        ) -> DkimSignatureResult:
            if sig is None:
                return DkimSignatureResult(status, reason)
            return DkimSignatureResult(
                status,
                reason,
                sig.domain,
                sig.selector,
                sig.identity,
                sig.algorithm,
                sig.timestamp,
                sig.expiration,
                sig.signed_headers,
            )

        try:
            sig = DkimSignatureHeader.parse(raw_value)
        except DkimError as exc:
            return result(DkimVerificationStatus.PERMERROR, str(exc))
        failed = DkimVerificationStatus.FAILED
        perm = DkimVerificationStatus.PERMERROR
        if sig.algorithm != "rsa-sha256":
            return result(failed, f"signature algorithm {sig.algorithm} is not accepted", sig)
        if sig.header_mode not in ("simple", "relaxed") or sig.body_mode not in ("simple", "relaxed"):
            return result(perm, "unsupported canonicalization", sig)
        if "from" not in sig.signed_headers:
            return result(failed, "the From field is not signed", sig)
        if sig.query.lower() != "dns/txt":
            return result(perm, "unsupported query method", sig)
        if sig.expiration is not None and sig.expiration < self._clock():
            return result(failed, "signature expired", sig)
        if sig.identity and not (
            sig.identity.rsplit("@", 1)[-1].lower() == sig.domain
            or sig.identity.rsplit("@", 1)[-1].lower().endswith("." + sig.domain)
        ):
            return result(perm, "the i= domain is not within the d= domain", sig)
        canonical_body = canonicalize_body(body, sig.body_mode)
        if sig.body_length is not None:
            if self.reject_partial_body and sig.body_length < len(canonical_body):
                return result(failed, "the signature covers only part of the body", sig)
            canonical_body = canonical_body[: sig.body_length]
        if base64.b64encode(hashlib.sha256(canonical_body).digest()).decode("ascii") != sig.body_hash:
            return result(failed, "body hash did not verify", sig)
        try:
            record_text = self._key_record(f"{sig.selector}._domainkey.{sig.domain}")
        except DnsError as exc:
            return result(DkimVerificationStatus.TEMPERROR, f"key lookup failed: {exc}", sig)
        if record_text is None:
            return result(perm, "no key record found", sig)
        try:
            record = DkimKeyRecord.parse(record_text)
            if record.revoked:
                return result(failed, "the key has been revoked", sig)
            if record.testing:
                return result(DkimVerificationStatus.SKIPPED, "the key is in testing mode (t=y)", sig)
            public_key = record.load_public_key()
        except DkimError as exc:
            return result(perm, str(exc), sig)
        if public_key.key_size < 1024:
            return result(failed, "the key is shorter than 1024 bits", sig)
        # the field is hashed with the value of b= deleted
        value_without_b = _delete_b_value(raw_value)
        selected = _select_headers(headers[:index] + headers[index + 1 :], sig.signed_headers)
        signed_input = _header_hash_input(selected, name, value_without_b, sig.header_mode)
        try:
            signature = base64.b64decode(sig.signature, validate=True)
            public_key.verify(signature, signed_input, padding.PKCS1v15(), hashes.SHA256())
        except (binascii.Error, ValueError, InvalidSignature):
            return result(failed, "signature did not verify", sig)
        return result(DkimVerificationStatus.PASSED, None, sig)


def _delete_b_value(value: str) -> str:
    """``value`` with the text of the ``b=`` tag after the equals sign removed (other tags kept as they are)."""
    parts = value.split(";")
    for position, part in enumerate(parts):
        name, separator, _ = part.partition("=")
        if separator and name.strip().lower() == "b":
            parts[position] = name + separator
            break
    return ";".join(parts)


class DkimCanonicalizer:
    canonicalize_body = staticmethod(canonicalize_body)
    canonicalize_header = staticmethod(canonicalize_header)


__all__ = [
    "DEFAULT_SIGNED_HEADERS",
    "DkimCanonicalizer",
    "DkimError",
    "DkimKeyRecord",
    "DkimMessageParser",
    "DkimSignatureHeader",
    "DkimSignatureResult",
    "DkimSigner",
    "DkimVerificationResult",
    "DkimVerificationStatus",
    "DkimVerifier",
    "canonicalize_body",
    "canonicalize_header",
]
