"""DKIM against an independent implementation (dkimpy) and the vectors of RFC 6376."""

from __future__ import annotations

import base64
import time

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa

from drit_mail._dns import DnsError
from drit_mail.dkim import (
    DkimError,
    DkimMessageParser,
    DkimSigner,
    DkimVerificationStatus,
    DkimVerifier,
    canonicalize_body,
    canonicalize_header,
)

dkim = pytest.importorskip("dkim")

KEY = rsa.generate_private_key(public_exponent=65537, key_size=2048)
PEM = KEY.private_bytes(
    serialization.Encoding.PEM, serialization.PrivateFormat.TraditionalOpenSSL, serialization.NoEncryption()
)
PUBLIC = base64.b64encode(
    KEY.public_key().public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
)
KEY_RECORD = b"v=DKIM1; k=rsa; p=" + PUBLIC
RECORD_NAME = b"sel._domainkey.example.com."

MESSAGE = (
    b"From: a@example.com\r\nTo: b@example.com\r\nSubject: Hello  world\r\n"
    b"Date: Mon, 1 Dec 2025 10:00:00 +0000\r\n\r\nHi there\r\n  spaced  \r\n\r\n"
)


def _dns(name: bytes, timeout: int = 5) -> bytes | None:
    return KEY_RECORD if name == RECORD_NAME else None


def _resolver(name: str) -> str | None:
    return KEY_RECORD.decode() if name == "sel._domainkey.example.com" else None


def _sign(message: bytes, **options: object) -> bytes:
    return DkimSigner.sign(message, domain="example.com", selector="sel", private_key=PEM, **options)  # type: ignore[arg-type]


# --------------------------------------------------------------- RFC 6376 section 3.4.5
def test_rfc_6376_body_canonicalization_examples() -> None:
    body = b" C \r\nD \t E\r\n\r\n\r\n"
    assert canonicalize_body(body, "relaxed") == b" C\r\nD E\r\n"
    assert canonicalize_body(body, "simple") == b" C \r\nD \t E\r\n"


def test_rfc_6376_header_canonicalization_examples() -> None:
    headers, body = DkimMessageParser.parse(b"A: X\r\nB : Y\t\r\n\tZ  \r\n\r\n C \r\nD \t E\r\n\r\n\r\n")
    assert "".join(canonicalize_header(n, v, "relaxed") for n, v in headers) == "a:X\r\nb:Y Z\r\n"
    assert "".join(canonicalize_header(n, v, "simple") for n, v in headers) == "A: X\r\nB : Y\t\r\n\tZ  \r\n"
    assert body == b" C \r\nD \t E\r\n\r\n\r\n"


@pytest.mark.parametrize(("mode", "expected"), [("simple", b"\r\n"), ("relaxed", b"")], ids=["simple", "relaxed"])
def test_empty_body_canonicalizes_as_the_rfc_says(mode: str, expected: bytes) -> None:
    assert canonicalize_body(b"", mode) == expected
    assert canonicalize_body(b"\r\n\r\n", mode) == expected


def test_body_with_bytes_that_are_not_utf8_is_canonicalized_without_error() -> None:
    assert canonicalize_body(b"caf\xe9  \r\n", "relaxed") == b"caf\xe9\r\n"


@pytest.mark.parametrize("body", [b"a  b \r\n\r\n\r\n", b"x", b"a\tb\r\n", b"  \r\n", b"a\r\n \r\nb\r\n"])
def test_relaxed_body_canonicalization_agrees_with_dkimpy(body: bytes) -> None:
    assert canonicalize_body(body, "relaxed") == dkim.canonicalization.Relaxed.canonicalize_body(body)


# ------------------------------------------------------------- our signature, dkimpy reads
@pytest.mark.parametrize("canonicalization", ["relaxed/relaxed", "simple/simple", "relaxed/simple", "simple/relaxed"])
def test_dkimpy_verifies_the_signature_written_here(canonicalization: str) -> None:
    signed = _sign(MESSAGE, canonicalization=canonicalization)
    assert dkim.verify(signed, dnsfunc=_dns)


@pytest.mark.parametrize(
    "message",
    [
        MESSAGE.replace(b"\r\n", b"\n"),
        b"Received: a\r\nReceived: b\r\n" + MESSAGE,
        b"From: a@example.com\r\nSubject: a very long subject that is\r\n folded onto the next line\r\n\r\nbody\r\n",
        b"From: a@example.com\r\nSubject: x\r\n\r\n",
        b"From: a@example.com\r\nSubject: x\r\n\r\nbody",
        "From: a@example.com\r\nSubject: x\r\n\r\nárvíztűrő\r\n".encode(),
        b"From: a@example.com\r\nSubject: x\r\n\r\ncaf\xe9\r\n",
    ],
    ids=["lf-only", "repeated-field", "folded-field", "empty-body", "no-final-crlf", "utf8-body", "latin1-body"],
)
def test_dkimpy_verifies_unusual_messages_signed_here(message: bytes) -> None:
    for canonicalization in ("relaxed/relaxed", "simple/simple"):
        assert dkim.verify(_sign(message, canonicalization=canonicalization), dnsfunc=_dns)


def test_repeated_field_is_signed_from_the_bottom_up_and_can_be_oversigned() -> None:
    message = b"Received: a\r\nReceived: b\r\n" + MESSAGE
    signed = _sign(message, headers=("received", "received", "from", "subject"))
    assert dkim.verify(signed, dnsfunc=_dns)
    oversigned = _sign(message, headers=("from", "subject", "reply-to"), oversign=True)
    assert dkim.verify(oversigned, dnsfunc=_dns)
    # a Reply-To field added after signing must break an oversigned signature
    assert not dkim.verify(b"Reply-To: evil@example.net\r\n" + oversigned, dnsfunc=_dns)


def test_signed_message_keeps_the_original_bytes_after_the_signature_field() -> None:
    signed = _sign(MESSAGE)
    assert signed.startswith(b"DKIM-Signature:")
    assert signed.endswith(MESSAGE)
    assert max(len(line) for line in signed.split(b"\r\n")[: signed.index(b"From:") // 80 + 4]) <= 78


def test_from_field_must_be_signed_and_present() -> None:
    with pytest.raises(DkimError):
        _sign(MESSAGE, headers=("to", "subject"))
    with pytest.raises(DkimError):
        _sign(b"Subject: x\r\n\r\nbody\r\n")


# ------------------------------------------------------------- dkimpy's signature, we read
@pytest.mark.parametrize(
    "canonicalization",
    [(b"relaxed", b"relaxed"), (b"simple", b"simple"), (b"relaxed", b"simple"), (b"simple", b"relaxed")],
)
def test_signature_written_by_dkimpy_verifies_here(canonicalization: tuple[bytes, bytes]) -> None:
    signature = dkim.sign(
        MESSAGE,
        b"sel",
        b"example.com",
        PEM,
        canonicalize=canonicalization,
        include_headers=[b"from", b"to", b"subject"],
    )
    result = DkimVerifier(_resolver).verify(signature + MESSAGE)
    assert result.has_valid_signature, [(s.status, s.failure_reason) for s in result.signatures]
    assert result.signatures[0].domain == "example.com"


# ------------------------------------------------------------------------ verification
def test_changed_body_or_signed_field_does_not_verify() -> None:
    signed = _sign(MESSAGE)
    verifier = DkimVerifier(_resolver)
    assert verifier.verify(signed).has_valid_signature
    body = verifier.verify(signed.replace(b"Hi there", b"Hi there!"))
    assert body.signatures[0].status is DkimVerificationStatus.FAILED
    assert "body hash" in (body.signatures[0].failure_reason or "")
    header = verifier.verify(signed.replace(b"Subject: Hello", b"Subject: Hullo"))
    assert header.signatures[0].status is DkimVerificationStatus.FAILED


def test_message_without_a_signature_has_status_none() -> None:
    assert DkimVerifier(_resolver).verify(MESSAGE).signatures[0].status is DkimVerificationStatus.NONE


def test_missing_key_is_a_permanent_error_and_dns_failure_a_temporary_one() -> None:
    signed = _sign(MESSAGE)
    assert DkimVerifier(lambda name: None).verify(signed).signatures[0].status is DkimVerificationStatus.PERMERROR

    def failing(name: str) -> str:
        raise DnsError("timeout")

    assert DkimVerifier(failing).verify(signed).signatures[0].status is DkimVerificationStatus.TEMPERROR


def test_revoked_key_does_not_verify() -> None:
    signed = _sign(MESSAGE)
    result = DkimVerifier(lambda name: "v=DKIM1; k=rsa; p=").verify(signed)
    assert result.signatures[0].status is DkimVerificationStatus.FAILED


def test_expired_signature_does_not_verify() -> None:
    signed = _sign(MESSAGE, timestamp=int(time.time()) - 7200, expires_in=3600)
    result = DkimVerifier(_resolver).verify(signed)
    assert result.signatures[0].status is DkimVerificationStatus.FAILED
    assert "expired" in (result.signatures[0].failure_reason or "")
    assert DkimVerifier(_resolver, clock=lambda: time.time() - 7200).verify(signed).has_valid_signature


def test_rsa_sha1_signature_is_not_accepted() -> None:
    signed = _sign(MESSAGE).replace(b"a=rsa-sha256", b"a=rsa-sha1")
    assert DkimVerifier(_resolver).verify(signed).signatures[0].status is DkimVerificationStatus.FAILED


def test_signature_that_does_not_cover_the_from_field_does_not_verify() -> None:
    signed = _sign(MESSAGE).replace(b"h=from:", b"h=x-other:", 1)
    assert DkimVerifier(_resolver).verify(signed).signatures[0].status is not DkimVerificationStatus.PASSED


def test_dns_client_can_be_the_resolver() -> None:
    from drit_mail._dns import DnsClient

    client = DnsClient(lambda name, kind, server: [KEY_RECORD.decode()] if name.startswith("sel.") else [])
    assert DkimVerifier(client).verify(_sign(MESSAGE)).has_valid_signature
