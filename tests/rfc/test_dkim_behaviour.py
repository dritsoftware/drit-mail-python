"""DKIM: canonicalisation, reading messages, key records and signature fields, signing and verifying (RFC 6376)."""

from __future__ import annotations

import base64
import hashlib
import time

import pytest
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa

from drit_mail._dns import DnsError
from drit_mail.dkim import (
    DkimCanonicalizer,
    DkimError,
    DkimKeyRecord,
    DkimMessageParser,
    DkimSignatureHeader,
    DkimSigner,
    DkimVerificationStatus,
    DkimVerifier,
    canonicalize_body,
)


def header_line(line: str, mode: str) -> str:
    """The canonical form of a header field given as it is in the message (``Name: value``)."""
    name, _, value = line.partition(":")
    return DkimCanonicalizer.canonicalize_header(name, value, mode)


# -- headers ------------------------------------------------------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("line", "expected"),
    [("A: X\r\n", "A: X\r\n"), ("A: X", "A: X\r\n"), ("A:  X  Y \r\n", "A:  X  Y \r\n")],
)
def test_the_simple_header_form_keeps_the_field_and_ends_with_crlf(line: str, expected: str) -> None:
    assert header_line(line, "simple") == expected


@pytest.mark.parametrize(
    ("line", "expected"),
    [
        ("A: X\r\n", "a:X\r\n"),  # RFC 6376 3.4.5 examples
        ("A: X \r\n", "a:X\r\n"),
        ("A : X\r\n", "a:X\r\n"),
        ("A:X \t Y\r\n", "a:X Y\r\n"),
        ("A: X\r\n\tY\r\n", "a:X Y\r\n"),
        ("SuBjEcT:   many   spaces   here  \r\n", "subject:many spaces here\r\n"),
    ],
)
def test_the_relaxed_header_form_lowercases_the_name_and_reduces_white_space(line: str, expected: str) -> None:
    assert header_line(line, "relaxed") == expected


def test_an_unknown_header_mode_is_refused() -> None:
    with pytest.raises(DkimError):
        DkimCanonicalizer.canonicalize_header("A", " X", "weird")


# -- bodies -------------------------------------------------------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("body", "mode", "expected"),
    [
        (b"\r\n\r\n\r\n", "simple", b"\r\n"),  # RFC 6376 3.4.3: an empty body is one CRLF
        (b"Line 1\r\n\r\n\r\n", "simple", b"Line 1\r\n"),
        (b"", "simple", b"\r\n"),
        (b"Line 1", "simple", b"Line 1\r\n"),
        (b"  Hello  World  \r\n", "simple", b"  Hello  World  \r\n"),
        (b"\r\n\r\n\r\n", "relaxed", b""),  # RFC 6376 3.4.4: an empty body stays empty
        (b"  Hello  World  \r\n", "relaxed", b" Hello World\r\n"),
        (b"Line 1 \r\n\r\n\r\n", "relaxed", b"Line 1\r\n"),
        (b"Line 1\r\nLine 2", "relaxed", b"Line 1\r\nLine 2\r\n"),
        (b"", "relaxed", b""),
        (b"a\tb \t c\r\n", "relaxed", b"a b c\r\n"),
        (b"a\nb\n", "relaxed", b"a\r\nb\r\n"),
    ],
)
def test_the_body_is_canonicalised(body: bytes, mode: str, expected: bytes) -> None:
    assert DkimCanonicalizer.canonicalize_body(body, mode) == expected


@pytest.mark.parametrize(
    ("body", "length", "expected"),
    [
        (b"Hello World\r\n", 5, b"Hello"),
        (b"Hello\r\n", 100, b"Hello\r\n"),
        (b"Hello\r\n\r\n", None, b"Hello\r\n"),
        (b"Hello\r\n", 0, b""),
    ],
)
def test_the_body_length_limits_the_canonical_body(body: bytes, length: int | None, expected: bytes) -> None:
    assert canonicalize_body(body, "simple", length) == expected


def test_an_unknown_body_mode_is_refused() -> None:
    with pytest.raises(DkimError):
        canonicalize_body(b"x", "weird")


# -- reading a message --------------------------------------------------------------------------------------------------------------


def test_the_headers_are_split_from_the_body() -> None:
    headers, body = DkimMessageParser.parse(b"From: a@b.com\r\nTo: c@d.com\r\nSubject: Test\r\n\r\nHello body\r\n")
    assert [name for name, _ in headers] == ["From", "To", "Subject"] and body == b"Hello body\r\n"


def test_a_header_is_kept_as_it_is_in_the_message() -> None:
    ((name, value),) = DkimMessageParser.parse(b"From: a@b.com\r\n\r\nbody")[0]
    assert f"{name}:{value}\r\n" == "From: a@b.com\r\n"


def test_a_folded_header_is_one_field_with_its_folds() -> None:
    headers, _ = DkimMessageParser.parse(b"Subject: Hello\r\n World\r\n\r\nbody")
    assert (
        len(headers) == 1
        and headers[0][0] == "Subject"
        and f"{headers[0][0]}:{headers[0][1]}\r\n" == "Subject: Hello\r\n World\r\n"
    )


def test_a_message_with_an_empty_body_has_an_empty_body() -> None:
    assert DkimMessageParser.parse(b"From: a@b.com\r\n\r\n")[1] == b""


def test_a_message_without_an_empty_line_is_all_headers() -> None:
    headers, body = DkimMessageParser.parse(b"From: a@b.com\r\nTo: b@c.com\r\n")
    assert len(headers) == 2 and body == b""


def test_an_empty_message_has_no_headers_and_no_body() -> None:
    assert DkimMessageParser.parse(b"") == ([], b"")


def test_the_space_before_the_colon_stays_in_the_name_for_hashing() -> None:
    headers, _ = DkimMessageParser.parse(b"From : a@b.com\r\n\r\nbody")
    assert headers[0][0].strip() == "From" and headers[0][0] == "From "


def test_all_the_headers_are_read_in_order() -> None:
    message = b"From: a@b.com\r\nTo: c@d.com\r\nSubject: Test\r\nDate: Fri, 19 Jul 2026 12:00:00 +0000\r\n\r\nBody line 1\r\nBody line 2\r\n"
    headers, body = DkimMessageParser.parse(message)
    assert [name for name, _ in headers] == [
        "From",
        "To",
        "Subject",
        "Date",
    ] and body == b"Body line 1\r\nBody line 2\r\n"


# -- the key record -----------------------------------------------------------------------------------------------------------------


def test_every_tag_of_a_full_record_is_read() -> None:
    key = DkimKeyRecord.parse(
        "v=DKIM1; k=rsa; p=MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEA...; s=email; t=s; h=sha256:sha1; n=notes here"
    )
    assert (key.version, key.key_type, key.services, key.notes) == ("DKIM1", "rsa", ("email",), "notes here")
    assert (
        key.public_key == "MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEA..."
        and key.hash_algorithms == ("sha256", "sha1")
        and key.flags == ("s",)
    )


def test_the_defaults_apply_for_tags_that_are_missing() -> None:
    key = DkimKeyRecord.parse("p=somekey")
    assert (key.version, key.key_type, key.services, key.public_key) == ("DKIM1", "rsa", ("*",), "somekey")
    assert key.hash_algorithms == () and key.notes == "" and not key.testing and not key.no_subdomains


@pytest.mark.parametrize("record", ["v=DKIM1; k=rsa; p=", "v=DKIM1; k=rsa", "", "   "])
def test_a_record_without_a_public_key_is_a_revoked_key(record: str) -> None:
    key = DkimKeyRecord.parse(record)
    assert key.revoked and key.key_type == "rsa"


@pytest.mark.parametrize(
    ("flags", "testing", "no_subdomains"),
    [("y", True, False), ("s", False, True), ("y:s", True, True), ("", False, False)],
)
def test_the_flags_of_a_key_are_recognised(flags: str, testing: bool, no_subdomains: bool) -> None:
    key = DkimKeyRecord.parse(f"v=DKIM1; k=rsa; p=key; t={flags}")
    assert (key.testing, key.no_subdomains) == (testing, no_subdomains)


def test_a_record_of_another_version_is_refused() -> None:
    with pytest.raises(DkimError):
        DkimKeyRecord.parse("v=NOTDKIM; k=rsa; p=key")


def test_white_space_around_the_tags_is_ignored() -> None:
    key = DkimKeyRecord.parse(" v=DKIM1 ; k=rsa ; p=key ")
    assert (key.version, key.key_type, key.public_key) == ("DKIM1", "rsa", "key")


def test_white_space_inside_the_public_key_is_ignored() -> None:
    assert DkimKeyRecord.parse("v=DKIM1; p=AAAA BBBB\r\n CCCC").public_key == "AAAABBBBCCCC"


# -- the signature field ------------------------------------------------------------------------------------------------------------


def test_a_field_with_the_required_tags_is_read() -> None:
    header = DkimSignatureHeader.parse(
        "v=1; a=rsa-sha256; c=relaxed/relaxed; d=example.com; s=selector1; h=from:to:subject; bh=abc123=; b=sign=="
    )
    assert (header.version, header.algorithm, header.header_mode, header.body_mode) == (
        "1",
        "rsa-sha256",
        "relaxed",
        "relaxed",
    )
    assert (header.domain, header.selector, header.signed_headers) == (
        "example.com",
        "selector1",
        ("from", "to", "subject"),
    )
    assert (header.body_hash, header.signature) == ("abc123=", "sign==")


def test_rsa_sha1_is_read() -> None:
    assert DkimSignatureHeader.parse("v=1; a=rsa-sha1; d=example.com; s=sel; h=from; bh=; b=").algorithm == "rsa-sha1"


def test_the_default_canonicalisation_is_simple_simple() -> None:
    header = DkimSignatureHeader.parse("v=1; a=rsa-sha256; d=example.com; s=sel; h=from; bh=; b=")
    assert (header.header_mode, header.body_mode) == ("simple", "simple")


def test_a_canonicalisation_with_only_the_header_form_has_a_simple_body() -> None:
    header = DkimSignatureHeader.parse("v=1; a=rsa-sha256; c=relaxed; d=example.com; s=sel; h=from; bh=; b=")
    assert (header.header_mode, header.body_mode) == ("relaxed", "simple")


def test_the_optional_tags_are_read() -> None:
    header = DkimSignatureHeader.parse(
        "v=1; a=rsa-sha256; c=simple/simple; d=example.com; s=sel; i=@example.com; l=123; q=dns/txt; t=1700000000; x=1700003600; "
        "h=from:to; z=From:foo|To:bar; bh=hash=; b=sig="
    )
    assert (header.identity, header.body_length, header.query, header.timestamp, header.expiration) == (
        "@example.com",
        123,
        "dns/txt",
        1700000000,
        1700003600,
    )
    assert header.copied_headers == ("From:foo", "To:bar")


def test_a_folded_field_is_read() -> None:
    header = DkimSignatureHeader.parse(
        "v=1; a=rsa-sha256; c=relaxed/relaxed;\r\n d=example.com;\r\n s=sel; h=from; bh=; b="
    )
    assert (header.domain, header.selector) == ("example.com", "sel")


def test_white_space_around_the_tags_is_tolerated() -> None:
    header = DkimSignatureHeader.parse("v = 1 ; a = rsa-sha256 ; d = example.com ; s = sel ; h = from ; bh = ; b = ")
    assert (header.version, header.domain) == ("1", "example.com")


@pytest.mark.parametrize(
    "value",
    [
        "a=rsa-sha256; d=example.com; s=sel; h=from; bh=; b=",  # no version
        "v=2; a=rsa-sha256; d=example.com; s=sel; h=from; bh=; b=",  # wrong version
        "v=1; a=rsa-sha256; s=sel; h=from; bh=; b=",  # no domain
        "v=1; a=rsa-sha256; d=example.com; h=from; bh=; b=",  # no selector
        "v=1; a=rsa-sha256; d=example.com; s=sel; bh=; b=",  # no signed headers
        "v=1; d=example.com; s=sel; h=from; bh=; b=",  # no algorithm
        "v=1; a=rsa-sha256; d=example.com; s=sel; h=from; b=",  # no body hash tag
        "v=1; a=ed25519-sha256; d=example.com; s=sel; h=from; bh=; b=",  # unsupported algorithm
        "v=1; a=rsa-sha256; c=weird/relaxed; d=example.com; s=sel; h=from; bh=; b=",  # unsupported canonicalisation
        "v=1; a=rsa-sha256; c=relaxed/relaxed/simple; d=example.com; s=sel; h=from; bh=; b=",
        "v=1; a=rsa-sha256; d=example.com; s=sel; h=from; t=notanumber; bh=; b=",
    ],
)
def test_a_field_that_cannot_be_used_is_refused(value: str) -> None:
    with pytest.raises(DkimError):
        DkimSignatureHeader.parse(value)


def test_a_field_written_out_is_read_back_with_the_same_tags() -> None:
    header = DkimSignatureHeader.parse(
        "v=1; a=rsa-sha256; c=relaxed/relaxed; d=example.com; s=selector1; q=dns/txt; h=from:to:subject; bh=abc123=; b=sign=="
    )
    again = DkimSignatureHeader.parse(header.to_string())
    assert again == header and str(header) == header.to_string()


def test_the_optional_tags_survive_writing_and_reading() -> None:
    header = DkimSignatureHeader.parse(
        "v=1; a=rsa-sha256; c=relaxed/simple; d=example.com; s=sel; i=@example.com; l=12; t=1700000000; x=1700003600; h=from; z=From:foo|To:bar; bh=h=; b=s="
    )
    assert DkimSignatureHeader.parse(header.to_string()) == header


def test_written_without_the_signature_the_value_of_b_is_empty() -> None:
    header = DkimSignatureHeader.parse(
        "v=1; a=rsa-sha256; c=relaxed/relaxed; d=example.com; s=selector1; h=from:to; bh=abc=; b=sign="
    )
    text = header.to_string(include_signature=False)
    assert text.endswith("; b=") and "sign=" not in text and DkimSignatureHeader.parse(text).signature == ""


# -- signing and verifying ----------------------------------------------------------------------------------------------------------


@pytest.fixture(scope="module")
def key() -> rsa.RSAPrivateKey:
    return rsa.generate_private_key(public_exponent=65537, key_size=2048)


@pytest.fixture(scope="module")
def other_key() -> rsa.RSAPrivateKey:
    return rsa.generate_private_key(public_exponent=65537, key_size=2048)


def make_message(*fields: tuple[str, str]) -> bytes:
    head = "".join(f"{name}: {value}\r\n" for name, value in fields)
    return (head + "\r\nThis is the body of the message.\r\nIt has two lines.\r\n").encode()


MESSAGE = make_message(
    ("from", "alice@example.com"),
    ("to", "bob@example.com"),
    ("subject", "Hello World"),
    ("date", "Fri, 19 Jul 2026 12:00:00 +0000"),
    ("message-id", "<test@example.com>"),
)
SHORT = make_message(("from", "alice@example.com"), ("subject", "Short"))


def key_record(private: rsa.RSAPrivateKey, *, revoked: bool = False, testing: bool = False, pkcs1: bool = False) -> str:
    form = serialization.PublicFormat.PKCS1 if pkcs1 else serialization.PublicFormat.SubjectPublicKeyInfo
    der = private.public_key().public_bytes(serialization.Encoding.DER, form)
    return f"v=DKIM1; k=rsa; p={'' if revoked else base64.b64encode(der).decode()}" + ("; t=y" if testing else "")


def resolving(private: rsa.RSAPrivateKey | None, **options):
    expected = "sel._domainkey.example.com"
    return lambda name: (
        key_record(private, **options)
        if private is not None and name in (expected, "selector1._domainkey.example.com")
        else None
    )


def sign(private, message: bytes = SHORT, **options) -> bytes:
    options.setdefault("selector", "sel")
    options.setdefault("headers", ["From", "Subject"])
    return DkimSigner.sign(message, domain="example.com", private_key=private, **options)


@pytest.mark.parametrize(
    ("canonicalization", "headers"),
    [
        ("relaxed/relaxed", ["From", "To", "Subject", "Date"]),
        ("simple/simple", ["From", "To", "Subject"]),
        ("relaxed/simple", ["From", "Subject"]),
        ("simple/relaxed", ["From", "Subject"]),
    ],
)
def test_a_signed_message_verifies_for_every_canonicalisation(key, canonicalization: str, headers: list[str]) -> None:
    signed = sign(key, MESSAGE, canonicalization=canonicalization, headers=headers, selector="selector1")
    result = DkimVerifier(resolving(key)).verify(signed)
    assert result.has_valid_signature and len(result.signatures) == 1
    assert (result.signatures[0].status, result.signatures[0].domain, result.signatures[0].selector) == (
        DkimVerificationStatus.PASSED,
        "example.com",
        "selector1",
    )


def test_the_key_may_be_published_in_the_pkcs1_form(key) -> None:
    assert DkimVerifier(resolving(key, pkcs1=True)).verify(sign(key)).has_valid_signature


def test_a_timestamp_and_an_expiration_are_in_the_result(key) -> None:
    result = DkimVerifier(resolving(key)).verify(sign(key, expires_in=3600))
    signature = result.signatures[0]
    assert (
        result.has_valid_signature
        and signature.signed_at is not None
        and signature.expires_at == signature.signed_at + 3600
    )


def test_a_signature_over_the_first_bytes_of_the_body_verifies(key) -> None:
    signed = sign(key, body_length=10)
    assert (
        b"l=10" in signed.split(b"\r\n\r\n", 1)[0] and DkimVerifier(resolving(key)).verify(signed).has_valid_signature
    )


def test_text_added_after_a_limited_body_does_not_break_the_signature(key) -> None:
    signed = sign(key, body_length=10)
    assert DkimVerifier(resolving(key)).verify(signed + b"Appended later.\r\n").has_valid_signature


def test_a_verifier_can_refuse_a_signature_that_covers_only_part_of_the_body(key) -> None:
    signed = sign(key, body_length=10)
    result = DkimVerifier(resolving(key), reject_partial_body=True).verify(signed)
    assert not result.has_valid_signature and result.signatures[0].status is DkimVerificationStatus.FAILED


def test_a_negative_body_length_is_refused(key) -> None:
    with pytest.raises(DkimError):
        sign(key, body_length=-1)


def test_a_message_without_a_signature_has_nothing_to_verify() -> None:
    result = DkimVerifier(lambda name: None).verify(SHORT)
    assert not result.has_valid_signature and [item.status for item in result.signatures] == [
        DkimVerificationStatus.NONE
    ]


def test_no_key_is_looked_up_for_a_message_without_a_signature() -> None:
    asked: list[str] = []
    DkimVerifier(lambda name: asked.append(name)).verify(SHORT)
    assert asked == []


def test_a_changed_body_fails_the_body_hash(key) -> None:
    signed = bytearray(sign(key))
    signed[signed.index(b"\r\n\r\n") + 4] = ord("X")
    result = DkimVerifier(resolving(key)).verify(bytes(signed))
    assert not result.has_valid_signature and result.signatures[0].status is DkimVerificationStatus.FAILED
    assert "body hash" in (result.signatures[0].failure_reason or "").lower()


def test_a_changed_signature_fails(key) -> None:
    signed = sign(key)
    at = signed.index(b"\r\n\tb=") + len(b"\r\n\tb=")
    tampered = signed[:at] + (b"B" if signed[at : at + 1] == b"A" else b"A") + signed[at + 1 :]
    result = DkimVerifier(resolving(key)).verify(tampered)
    assert not result.has_valid_signature and result.signatures[0].status is DkimVerificationStatus.FAILED


def test_a_changed_signed_header_fails(key) -> None:
    signed = sign(key)
    changed = signed.replace(b"subject: Short", b"subject: Other")
    assert changed != signed
    result = DkimVerifier(resolving(key)).verify(changed)
    assert result.signatures[0].status is DkimVerificationStatus.FAILED


def test_another_key_than_the_signing_key_fails(key, other_key) -> None:
    result = DkimVerifier(resolving(other_key)).verify(sign(key))
    assert not result.has_valid_signature and result.signatures[0].status is DkimVerificationStatus.FAILED


def test_a_revoked_key_fails_the_verification(key) -> None:
    result = DkimVerifier(resolving(key, revoked=True)).verify(sign(key))
    assert not result.has_valid_signature and result.signatures[0].status is DkimVerificationStatus.FAILED
    assert "revoked" in (result.signatures[0].failure_reason or "")


def test_a_key_in_testing_mode_is_skipped(key) -> None:
    result = DkimVerifier(resolving(key, testing=True)).verify(sign(key))
    assert not result.has_valid_signature and result.signatures[0].status is DkimVerificationStatus.SKIPPED


def test_a_failing_name_server_is_a_temporary_error(key) -> None:
    def failing(name: str):
        raise DnsError("DNS failure")

    assert DkimVerifier(failing).verify(sign(key)).signatures[0].status is DkimVerificationStatus.TEMPERROR


def test_a_key_that_is_not_found_is_a_permanent_error(key) -> None:
    assert DkimVerifier(resolving(None)).verify(sign(key)).signatures[0].status is DkimVerificationStatus.PERMERROR


def test_an_expired_signature_fails(key) -> None:
    signed = sign(key, timestamp=int(time.time()) - 7200, expires_in=3600)
    result = DkimVerifier(resolving(key)).verify(signed)
    assert result.signatures[0].status is DkimVerificationStatus.FAILED and "expired" in (
        result.signatures[0].failure_reason or ""
    )


def test_an_identity_outside_the_signing_domain_is_a_permanent_error(key) -> None:
    result = DkimVerifier(resolving(key)).verify(sign(key, identity="@other.com", headers=["From"]))
    assert result.signatures[0].status is DkimVerificationStatus.PERMERROR and "i=" in (
        result.signatures[0].failure_reason or ""
    )


def test_an_identity_in_a_subdomain_is_accepted(key) -> None:
    assert DkimVerifier(resolving(key)).verify(sign(key, identity="@mail.example.com")).has_valid_signature


def test_a_signature_with_rsa_sha1_is_not_accepted(key) -> None:
    # RFC 8301: rsa-sha1 must not be used for signing and a verifier must not accept it, so the signer cannot make one: the field is built here.
    from drit_mail.dkim import _header_hash_input

    headers, body = DkimMessageParser.parse(SHORT)
    body_hash = base64.b64encode(hashlib.sha1(canonicalize_body(body, "relaxed")).digest()).decode()
    value = f" v=1; a=rsa-sha1; c=relaxed/relaxed; d=example.com; s=sel; h=from:subject; bh={body_hash}; b="
    signature = key.sign(
        _header_hash_input(headers[::-1], "DKIM-Signature", value, "relaxed"), padding.PKCS1v15(), hashes.SHA1()
    )
    signed = f"DKIM-Signature:{value}{base64.b64encode(signature).decode()}\r\n".encode() + SHORT
    result = DkimVerifier(resolving(key)).verify(signed)
    assert not result.has_valid_signature and result.signatures[0].status is DkimVerificationStatus.FAILED
    assert "rsa-sha1" in (result.signatures[0].failure_reason or "")


def test_a_signature_that_does_not_cover_from_is_not_accepted(key) -> None:
    signed = DkimSigner.sign(SHORT, domain="example.com", selector="sel", private_key=key, headers=["From"])
    forged = signed.replace(b"h=from", b"h=subject")
    assert not DkimVerifier(resolving(key)).verify(forged).has_valid_signature


def test_the_signer_refuses_a_message_it_cannot_sign_safely(key) -> None:
    with pytest.raises(DkimError):
        sign(key, headers=["Subject"])  # From must be signed
    with pytest.raises(DkimError):
        sign(key, make_message(("subject", "no from")), headers=["From"])
    with pytest.raises(DkimError):
        sign(key, canonicalization="weird/simple")
    with pytest.raises(DkimError):
        DkimSigner.sign(SHORT, domain="", selector="sel", private_key=key)


def test_every_signature_of_a_message_is_verified(key, other_key) -> None:
    signed = sign(other_key, sign(key), selector="sel2")
    resolver = lambda name: (
        key_record(key)
        if name == "sel._domainkey.example.com"
        else (key_record(other_key) if name == "sel2._domainkey.example.com" else None)
    )  # noqa: E731
    result = DkimVerifier(resolver).verify(signed)
    assert len(result.signatures) == 2 and all(
        item.status is DkimVerificationStatus.PASSED for item in result.signatures
    )
