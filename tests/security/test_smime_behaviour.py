"""S/MIME signing, verification, encryption and decryption: the messages that come out, the round trips and what is refused."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID

from drit_mail.smime import (
    SignatureStatus,
    SMimeDecryptor,
    SMimeEncryptionOptions,
    SMimeEncryptor,
    SMimeError,
    SMimeSigner,
    SMimeSignerOptions,
    SMimeVerifier,
)


def create(subject_cn: str = "Test Signer", *, not_before: datetime | None = None, not_after: datetime | None = None):
    """A fresh 2048-bit key and a self-signed certificate for it (valid from yesterday for 30 days unless dates are given)."""
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, subject_cn)])
    now = datetime.now(UTC)
    certificate = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(not_before or now - timedelta(days=1))
        .not_valid_after(not_after or now + timedelta(days=30))
        .sign(key, hashes.SHA256())
    )
    return certificate, key


def simple_message(body: str = "Hello, S/MIME!", subject: str = "S/MIME test") -> bytes:
    return (
        f"From: sender@example.com\r\nTo: recipient@example.com\r\nSubject: {subject}\r\nMIME-Version: 1.0\r\n"
        f"Content-Type: text/plain; charset=utf-8\r\n\r\n{body}\r\n"
    ).encode()


def body_of(entity: bytes) -> str:
    return entity.split(b"\r\n\r\n", 1)[1].decode().strip()


def signer_for(certificate, key, **options) -> SMimeSigner:
    return SMimeSigner(SMimeSignerOptions(certificate, key, **options))


@pytest.fixture(scope="module")
def identity():
    return create()


# -- signing ------------------------------------------------------------------------------------------------------------------------


@pytest.mark.parametrize("digest", ["sha256", "sha384", "sha512"])
def test_a_detached_signature_verifies_for_every_digest_and_the_content_comes_back(identity, digest: str) -> None:
    certificate, key = identity
    message = simple_message()
    signed = signer_for(certificate, key, digest_algorithm=digest).sign_detached(message)
    result = SMimeVerifier().verify(signed)
    assert result.is_signed and result.has_valid_signature and len(result.signatures) == 1
    assert result.signatures[0].status is SignatureStatus.VALID
    assert result.signatures[0].digest_algorithm is not None and digest[3:] in result.signatures[
        0
    ].digest_algorithm.lower().replace("-", "")
    assert result.content is not None and body_of(result.content) == "Hello, S/MIME!"


def test_an_opaque_signature_verifies_and_the_content_comes_back(identity) -> None:
    certificate, key = identity
    signed = signer_for(certificate, key).sign_opaque(simple_message("Opaque body"))
    result = SMimeVerifier().verify(signed)
    assert result.is_signed and result.has_valid_signature and result.signatures[0].status is SignatureStatus.VALID
    assert result.content is not None and body_of(result.content) == "Opaque body"


def test_a_detached_signature_is_multipart_signed_with_a_pkcs7_signature_part(identity) -> None:
    from email import message_from_bytes

    certificate, key = identity
    parsed = message_from_bytes(signer_for(certificate, key).sign_detached(simple_message()))
    assert parsed.get_content_type() == "multipart/signed"
    parts = parsed.get_payload()
    assert len(parts) == 2 and parts[1].get_content_type() == "application/pkcs7-signature"
    assert parts[0].get_content_type() == "text/plain"


def test_an_opaque_signature_is_pkcs7_mime_with_the_signed_data_type(identity) -> None:
    from email import message_from_bytes

    certificate, key = identity
    parsed = message_from_bytes(signer_for(certificate, key).sign_opaque(simple_message()))
    assert parsed.get_content_type() == "application/pkcs7-mime" and parsed.get_param("smime-type") == "signed-data"


def test_the_outer_headers_are_on_the_signed_message(identity) -> None:
    from email import message_from_bytes

    certificate, key = identity
    signed = signer_for(certificate, key).sign_detached(
        simple_message(),
        headers=[("From", "sender@example.com"), ("To", "recipient@example.com"), ("Subject", "Outer")],
    )
    parsed = message_from_bytes(signed)
    assert (parsed["From"], parsed["To"], parsed["Subject"]) == ("sender@example.com", "recipient@example.com", "Outer")


def test_a_message_that_is_not_signed_is_reported_as_not_signed() -> None:
    result = SMimeVerifier().verify(simple_message())
    assert not result.is_signed and not result.has_valid_signature and result.signatures == ()


def test_changed_content_is_not_valid(identity) -> None:
    certificate, key = identity
    signed = signer_for(certificate, key).sign_detached(simple_message("Original content"))
    tampered = signed.replace(b"Original content", b"Tampered content")
    assert tampered != signed
    result = SMimeVerifier().verify(tampered)
    assert result.is_signed and not result.has_valid_signature
    assert result.signatures[0].status is not SignatureStatus.VALID


def test_an_expired_certificate_is_reported_as_expired() -> None:
    now = datetime.now(UTC)
    certificate, key = create(not_before=now - timedelta(days=10), not_after=now - timedelta(days=1))
    result = SMimeVerifier().verify(signer_for(certificate, key).sign_detached(simple_message()))
    assert not result.has_valid_signature and result.signatures[0].status is SignatureStatus.CERTIFICATE_EXPIRED


def test_a_certificate_that_is_not_yet_valid_is_reported_as_not_yet_valid() -> None:
    now = datetime.now(UTC)
    certificate, key = create(not_before=now + timedelta(days=1), not_after=now + timedelta(days=10))
    result = SMimeVerifier().verify(signer_for(certificate, key).sign_detached(simple_message()))
    assert not result.has_valid_signature and result.signatures[0].status is SignatureStatus.CERTIFICATE_NOT_YET_VALID


def test_the_signing_time_is_in_the_result_when_it_was_asked_for(identity) -> None:
    certificate, key = identity
    result = SMimeVerifier().verify(
        signer_for(certificate, key, include_signing_time=True).sign_detached(simple_message())
    )
    assert result.has_valid_signature and result.signatures[0].signing_time is not None
    assert abs(result.signatures[0].signing_time.astimezone(UTC) - datetime.now(UTC)) < timedelta(minutes=5)


def test_there_is_no_signing_time_when_it_was_not_asked_for(identity) -> None:
    certificate, key = identity
    result = SMimeVerifier().verify(
        signer_for(certificate, key, include_signing_time=False).sign_detached(simple_message())
    )
    assert result.has_valid_signature and result.signatures[0].signing_time is None


def test_the_subject_of_the_signer_is_in_the_result() -> None:
    certificate, key = create("Alice Signer")
    result = SMimeVerifier().verify(signer_for(certificate, key).sign_detached(simple_message()))
    assert result.has_valid_signature and "Alice Signer" in (result.signatures[0].subject or "")


def test_the_body_is_preserved_through_signing_and_verifying(identity) -> None:
    certificate, key = identity
    result = SMimeVerifier().verify(
        signer_for(certificate, key).sign_detached(simple_message("Body content to preserve."))
    )
    assert result.content is not None and body_of(result.content) == "Body content to preserve."


def test_a_signer_without_a_certificate_is_refused(identity) -> None:
    _, key = identity
    with pytest.raises(SMimeError):
        SMimeSigner(SMimeSignerOptions(None, key))  # type: ignore[arg-type]


def test_a_signer_without_a_private_key_is_refused(identity) -> None:
    certificate, _ = identity
    with pytest.raises(SMimeError):
        SMimeSigner(SMimeSignerOptions(certificate, None))  # type: ignore[arg-type]


def test_a_signer_without_options_is_refused() -> None:
    with pytest.raises(SMimeError):
        SMimeSigner(None)  # type: ignore[arg-type]


def test_only_bytes_are_signed(identity) -> None:
    certificate, key = identity
    with pytest.raises(TypeError):
        signer_for(certificate, key).sign_detached("not bytes")  # type: ignore[arg-type]


# -- encryption ---------------------------------------------------------------------------------------------------------------------


@pytest.mark.parametrize("algorithm", ["aes128-cbc", "aes192-cbc", "aes256-cbc"])
def test_a_message_encrypted_for_a_recipient_decrypts_with_the_key(identity, algorithm: str) -> None:
    certificate, key = identity
    encrypted = SMimeEncryptor(SMimeEncryptionOptions(algorithm)).encrypt(simple_message(), certificate)
    decrypted = SMimeDecryptor().decrypt(encrypted, key, certificate)
    assert body_of(decrypted) == "Hello, S/MIME!" and b"Subject: S/MIME test" in decrypted


def test_the_default_algorithm_is_aes256(identity) -> None:
    certificate, key = identity
    assert SMimeEncryptionOptions().algorithm == "aes256-cbc"
    assert (
        body_of(SMimeDecryptor().decrypt(SMimeEncryptor().encrypt(simple_message(), certificate), key, certificate))
        == "Hello, S/MIME!"
    )


def test_an_encrypted_message_is_pkcs7_mime_with_the_enveloped_data_type(identity) -> None:
    from email import message_from_bytes

    certificate, _ = identity
    parsed = message_from_bytes(SMimeEncryptor().encrypt(simple_message(), certificate))
    assert parsed.get_content_type() == "application/pkcs7-mime" and parsed.get_param("smime-type") == "enveloped-data"


def test_every_recipient_of_a_message_can_decrypt_it() -> None:
    first_cert, first_key = create("Recipient 1")
    second_cert, second_key = create("Recipient 2")
    encrypted = SMimeEncryptor().encrypt(simple_message(), first_cert, second_cert)
    assert body_of(SMimeDecryptor().decrypt(encrypted, first_key, first_cert)) == "Hello, S/MIME!"
    assert body_of(SMimeDecryptor().decrypt(encrypted, second_key, second_cert)) == "Hello, S/MIME!"


def test_a_key_that_belongs_to_no_recipient_cannot_decrypt() -> None:
    recipient_cert, _ = create("Recipient 1")
    other_cert, other_key = create("Recipient 2")
    encrypted = SMimeEncryptor().encrypt(simple_message(), recipient_cert)
    with pytest.raises(SMimeError):
        SMimeDecryptor().decrypt(encrypted, other_key, other_cert)


def test_a_message_that_is_not_encrypted_cannot_be_decrypted(identity) -> None:
    certificate, key = identity
    with pytest.raises(SMimeError):
        SMimeDecryptor().decrypt(simple_message(), key, certificate)


def test_encrypting_for_nobody_is_refused() -> None:
    with pytest.raises(SMimeError):
        SMimeEncryptor().encrypt(simple_message())


def test_an_unknown_algorithm_is_refused(identity) -> None:
    certificate, _ = identity
    with pytest.raises(SMimeError):
        SMimeEncryptor(SMimeEncryptionOptions("rot13")).encrypt(simple_message(), certificate)


def test_a_multi_line_body_is_preserved_through_encryption(identity) -> None:
    certificate, key = identity
    body = "Multi-line\r\nencrypted body\r\nwith ASCII content."
    decrypted = SMimeDecryptor().decrypt(SMimeEncryptor().encrypt(simple_message(body), certificate), key, certificate)
    assert body_of(decrypted) == body


def test_the_outer_headers_are_on_the_encrypted_message(identity) -> None:
    from email import message_from_bytes

    certificate, _ = identity
    encrypted = SMimeEncryptor().encrypt(
        simple_message(), certificate, headers=[("To", "recipient@example.com"), ("Subject", "Outer")]
    )
    parsed = message_from_bytes(encrypted)
    assert (parsed["To"], parsed["Subject"]) == ("recipient@example.com", "Outer")


# -- both ---------------------------------------------------------------------------------------------------------------------------


def test_signed_and_then_encrypted_a_message_is_decrypted_and_then_verified() -> None:
    signer_cert, signer_key = create("Signer")
    recipient_cert, recipient_key = create("Recipient")
    signed = signer_for(signer_cert, signer_key).sign_detached(simple_message("Sign then encrypt content."))
    encrypted = SMimeEncryptor().encrypt(signed, recipient_cert)
    from email import message_from_bytes

    outer = message_from_bytes(encrypted)
    assert outer.get_content_type() == "application/pkcs7-mime"  # the outside is encrypted, not signed
    decrypted = SMimeDecryptor().decrypt(encrypted, recipient_key, recipient_cert)
    result = SMimeVerifier().verify(decrypted)
    assert result.is_signed and result.has_valid_signature
    assert result.content is not None and body_of(result.content) == "Sign then encrypt content."


def test_an_opaque_signature_that_was_encrypted_is_decrypted_and_then_verified() -> None:
    signer_cert, signer_key = create("Signer")
    recipient_cert, recipient_key = create("Recipient")
    signed = signer_for(signer_cert, signer_key).sign_opaque(simple_message("Opaque sign then encrypt."))
    encrypted = SMimeEncryptor().encrypt(signed, recipient_cert)
    result = SMimeVerifier().verify(SMimeDecryptor().decrypt(encrypted, recipient_key, recipient_cert))
    assert (
        result.has_valid_signature
        and result.content is not None
        and body_of(result.content) == "Opaque sign then encrypt."
    )


def test_encrypted_and_then_signed_a_message_is_verified_and_then_decrypted() -> None:
    signer_cert, signer_key = create("Signer")
    recipient_cert, recipient_key = create("Recipient")
    encrypted = SMimeEncryptor().encrypt(simple_message("Encrypt then sign content."), recipient_cert)
    signed = signer_for(signer_cert, signer_key).sign_detached(encrypted)
    verified = SMimeVerifier().verify(signed)
    assert verified.has_valid_signature and verified.content is not None
    assert (
        body_of(SMimeDecryptor().decrypt(verified.content, recipient_key, recipient_cert))
        == "Encrypt then sign content."
    )
