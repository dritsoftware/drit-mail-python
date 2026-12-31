"""S/MIME against an independent implementation (the OpenSSL command line) and edge cases.

Messages written here are verified/decrypted by OpenSSL, and messages written by OpenSSL
are verified/decrypted here. The tests are skipped when no ``openssl`` is installed.
"""

from __future__ import annotations

import re
import shutil
import subprocess
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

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

_OPENSSL = shutil.which("openssl") or (
    r"C:\Program Files\Git\mingw64\bin\openssl.exe"
    if Path(r"C:\Program Files\Git\mingw64\bin\openssl.exe").exists()
    else None
)
needs_openssl = pytest.mark.skipif(_OPENSSL is None, reason="openssl command line not available")

MESSAGE = (
    b"From: alice@example.com\r\nTo: bob@example.com\r\nSubject: hi\r\n"
    b"MIME-Version: 1.0\r\nContent-Type: text/plain\r\n\r\nHello world\r\nline two\r\n"
)


def _make_certificate(
    common_name: str = "Alice",
    email: str = "alice@example.com",
    *,
    key_usage: x509.KeyUsage | None = None,
    extended_key_usage: x509.ExtendedKeyUsage | None = None,
    valid_days: int = 365,
) -> tuple[rsa.RSAPrivateKey, x509.Certificate]:
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, common_name)])
    now = datetime.now(UTC)
    builder = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(days=1))
        .not_valid_after(now + timedelta(days=valid_days))
        .add_extension(x509.SubjectAlternativeName([x509.RFC822Name(email)]), False)
        .add_extension(x509.BasicConstraints(ca=True, path_length=None), True)
        .add_extension(x509.SubjectKeyIdentifier.from_public_key(key.public_key()), False)
    )
    if key_usage is not None:
        builder = builder.add_extension(key_usage, True)
    if extended_key_usage is not None:
        builder = builder.add_extension(extended_key_usage, False)
    return key, builder.sign(key, hashes.SHA256())


@pytest.fixture(scope="module")
def identity() -> tuple[rsa.RSAPrivateKey, x509.Certificate]:
    return _make_certificate()


def _pem_files(directory: Path, key: rsa.RSAPrivateKey, cert: x509.Certificate) -> tuple[Path, Path]:
    key_path, cert_path = directory / "key.pem", directory / "cert.pem"
    key_path.write_bytes(
        key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption())
    )
    cert_path.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    return key_path, cert_path


def _openssl(*args: str | Path, data: bytes | None = None) -> subprocess.CompletedProcess[bytes]:
    assert _OPENSSL is not None
    return subprocess.run([_OPENSSL, *map(str, args)], input=data, capture_output=True, check=False)


def _same_text(left: bytes, right: bytes) -> bool:
    """Equal except for line ends (OpenSSL on Windows writes its output files in text mode)."""
    return re.sub(rb"\r*\n", b"\n", left) == re.sub(rb"\r*\n", b"\n", right)


def _signed_by_openssl(directory: Path, key: Path, cert: Path, *flags: str, command: str = "smime") -> bytes:
    source = directory / "message.txt"
    source.write_bytes(MESSAGE)
    out = directory / "signed.eml"
    result = _openssl(command, "-sign", "-in", source, "-signer", cert, "-inkey", key, *flags, "-out", out)
    assert result.returncode == 0, result.stderr
    return out.read_bytes()


# ------------------------------------------------------------- our messages, OpenSSL reads
@needs_openssl
@pytest.mark.parametrize("variant", ["detached", "opaque"])
def test_openssl_verifies_the_signature_written_here(
    identity: tuple[rsa.RSAPrivateKey, x509.Certificate], tmp_path: Path, variant: str
) -> None:
    key, cert = identity
    _, cert_path = _pem_files(tmp_path, key, cert)
    signer = SMimeSigner(SMimeSignerOptions(cert, key))
    signed = signer.sign_detached(MESSAGE) if variant == "detached" else signer.sign_opaque(MESSAGE)
    (tmp_path / "in.eml").write_bytes(signed)
    result = _openssl(
        "smime",
        "-verify",
        "-in",
        tmp_path / "in.eml",
        "-CAfile",
        cert_path,
        "-purpose",
        "any",
        "-out",
        tmp_path / "out.txt",
    )
    assert result.returncode == 0, result.stderr
    assert _same_text((tmp_path / "out.txt").read_bytes(), MESSAGE)


@needs_openssl
@pytest.mark.parametrize("key_transport", ["rsa", "rsa-oaep"])
def test_openssl_decrypts_the_message_encrypted_here(
    identity: tuple[rsa.RSAPrivateKey, x509.Certificate], tmp_path: Path, key_transport: str
) -> None:
    key, cert = identity
    key_path, cert_path = _pem_files(tmp_path, key, cert)
    encrypted = SMimeEncryptor(SMimeEncryptionOptions(key_transport=key_transport)).encrypt(MESSAGE, cert)
    (tmp_path / "in.eml").write_bytes(encrypted)
    result = _openssl(
        "cms",
        "-decrypt",
        "-in",
        tmp_path / "in.eml",
        "-inkey",
        key_path,
        "-recip",
        cert_path,
        "-out",
        tmp_path / "out.txt",
    )
    assert result.returncode == 0, result.stderr
    assert _same_text((tmp_path / "out.txt").read_bytes(), MESSAGE)


# ------------------------------------------------------------- OpenSSL's messages, we read
@needs_openssl
@pytest.mark.parametrize(
    ("command", "flags"),
    [
        ("smime", ["-md", "sha256"]),
        ("smime", ["-md", "sha1"]),
        ("smime", ["-md", "sha512"]),
        ("smime", ["-md", "sha256", "-nodetach"]),
        ("smime", ["-md", "sha256", "-noattr"]),
        ("cms", ["-md", "sha256", "-keyopt", "rsa_padding_mode:pss"]),
        ("smime", ["-md", "sha256", "-stream", "-nodetach"]),
    ],
    ids=["sha256", "sha1", "sha512", "opaque", "no-signed-attributes", "rsa-pss", "indefinite-length-ber"],
)
def test_signature_written_by_openssl_verifies_here(
    identity: tuple[rsa.RSAPrivateKey, x509.Certificate], tmp_path: Path, command: str, flags: list[str]
) -> None:
    key, cert = identity
    key_path, cert_path = _pem_files(tmp_path, key, cert)
    signed = _signed_by_openssl(tmp_path, key_path, cert_path, *flags, command=command)
    result = SMimeVerifier().verify(signed)
    assert result.is_signed
    assert result.has_valid_signature, [(s.status, s.error) for s in result.signatures]
    assert result.signatures[0].email == "alice@example.com"
    assert _same_text(result.content or b"", MESSAGE)


@needs_openssl
def test_signature_with_a_subject_key_identifier_signer_verifies_here(
    identity: tuple[rsa.RSAPrivateKey, x509.Certificate], tmp_path: Path
) -> None:
    key, cert = identity
    key_path, cert_path = _pem_files(tmp_path, key, cert)
    signed = _signed_by_openssl(tmp_path, key_path, cert_path, "-md", "sha256", "-keyid", "-nodetach", command="cms")
    assert SMimeVerifier().verify(signed).has_valid_signature


@needs_openssl
def test_detached_signature_still_verifies_when_the_line_ends_were_changed_to_lf(
    identity: tuple[rsa.RSAPrivateKey, x509.Certificate], tmp_path: Path
) -> None:
    key, cert = identity
    key_path, cert_path = _pem_files(tmp_path, key, cert)
    signed = _signed_by_openssl(tmp_path, key_path, cert_path, "-md", "sha256")
    assert SMimeVerifier().verify(signed.replace(b"\r\n", b"\n")).has_valid_signature


@needs_openssl
def test_changed_content_of_an_openssl_signed_message_is_reported_invalid(
    identity: tuple[rsa.RSAPrivateKey, x509.Certificate], tmp_path: Path
) -> None:
    key, cert = identity
    key_path, cert_path = _pem_files(tmp_path, key, cert)
    signed = _signed_by_openssl(tmp_path, key_path, cert_path, "-md", "sha256")
    result = SMimeVerifier().verify(signed.replace(b"Hello world", b"Hello w0rld"))
    assert result.signatures[0].status is SignatureStatus.INVALID


@needs_openssl
def test_signer_certificate_that_is_not_in_the_message_is_reported_and_can_be_supplied(
    identity: tuple[rsa.RSAPrivateKey, x509.Certificate], tmp_path: Path
) -> None:
    key, cert = identity
    key_path, cert_path = _pem_files(tmp_path, key, cert)
    signed = _signed_by_openssl(tmp_path, key_path, cert_path, "-md", "sha256", "-nocerts")
    assert SMimeVerifier().verify(signed).signatures[0].status is SignatureStatus.CERTIFICATE_MISSING
    assert SMimeVerifier([cert]).verify(signed).has_valid_signature


@needs_openssl
@pytest.mark.parametrize("cipher", ["-aes256", "-aes192", "-aes128", "-des3"])
def test_message_encrypted_by_openssl_decrypts_here(
    identity: tuple[rsa.RSAPrivateKey, x509.Certificate], tmp_path: Path, cipher: str
) -> None:
    key, cert = identity
    _, cert_path = _pem_files(tmp_path, key, cert)
    (tmp_path / "message.txt").write_bytes(MESSAGE)
    out = tmp_path / "enc.eml"
    result = _openssl("smime", "-encrypt", cipher, "-in", tmp_path / "message.txt", "-out", out, cert_path)
    assert result.returncode == 0, result.stderr
    assert _same_text(SMimeDecryptor().decrypt(out.read_bytes(), key, cert), MESSAGE)


@needs_openssl
def test_message_encrypted_with_rsa_oaep_by_openssl_decrypts_here(
    identity: tuple[rsa.RSAPrivateKey, x509.Certificate], tmp_path: Path
) -> None:
    key, cert = identity
    _, cert_path = _pem_files(tmp_path, key, cert)
    (tmp_path / "message.txt").write_bytes(MESSAGE)
    out = tmp_path / "enc.eml"
    result = _openssl(
        "cms",
        "-encrypt",
        "-aes256",
        "-recip",
        cert_path,
        "-keyopt",
        "rsa_padding_mode:oaep",
        "-in",
        tmp_path / "message.txt",
        "-out",
        out,
    )
    assert result.returncode == 0, result.stderr
    assert _same_text(SMimeDecryptor().decrypt(out.read_bytes(), key, cert), MESSAGE)


# ------------------------------------------------------------------------- the format
def test_detached_signature_declares_the_digest_in_the_standard_form_and_carries_the_outer_headers(
    identity: tuple[rsa.RSAPrivateKey, x509.Certificate],
) -> None:
    key, cert = identity
    signed = SMimeSigner(SMimeSignerOptions(cert, key)).sign_detached(
        MESSAGE, headers=[("From", "alice@example.com"), ("Subject", "hi")]
    )
    head = signed.split(b"\r\n\r\n", 1)[0]
    assert b"micalg=sha-256" in head
    assert b'protocol="application/pkcs7-signature"' in head
    assert head.startswith(b"From: alice@example.com\r\nSubject: hi\r\n")


def test_outer_header_with_a_line_break_is_refused() -> None:
    key, cert = _make_certificate()
    signer = SMimeSigner(SMimeSignerOptions(cert, key))
    with pytest.raises(SMimeError):
        signer.sign_detached(MESSAGE, headers=[("Subject", "x\r\nBcc: victim@example.com")])


def test_boundary_that_occurs_in_the_content_is_not_used() -> None:
    key, cert = _make_certificate()
    signer = SMimeSigner(SMimeSignerOptions(cert, key))
    first = signer.sign_detached(MESSAGE)
    boundary = re.search(rb'boundary="([^"]+)"', first)
    assert boundary is not None
    content = MESSAGE + b"--" + boundary.group(1) + b"\r\n"
    signed = signer.sign_detached(content)
    assert SMimeVerifier().verify(signed).has_valid_signature
    assert SMimeVerifier().verify(signed).content == content


def test_chain_certificates_are_sent_with_the_signature() -> None:
    key, cert = _make_certificate()
    _, other = _make_certificate("Intermediate", "ca@example.com")
    signed = SMimeSigner(SMimeSignerOptions(cert, key, additional_certificates=(other,))).sign_opaque(MESSAGE)
    assert SMimeVerifier().verify(signed).has_valid_signature
    cms = signed.split(b"\r\n\r\n", 1)[1]
    assert cms.count(b"MII") >= 1  # base64 DER


# ------------------------------------------------------------------ certificate rules
def test_certificate_for_tls_only_does_not_verify_as_an_email_signer() -> None:
    key, cert = _make_certificate(extended_key_usage=x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]))
    signed = SMimeSigner(SMimeSignerOptions(cert, key)).sign_detached(MESSAGE)
    assert SMimeVerifier().verify(signed).signatures[0].status is SignatureStatus.CERTIFICATE_NOT_ALLOWED


def test_certificate_with_email_protection_verifies_as_an_email_signer() -> None:
    key, cert = _make_certificate(
        key_usage=x509.KeyUsage(True, False, True, False, False, False, False, False, False),
        extended_key_usage=x509.ExtendedKeyUsage([ExtendedKeyUsageOID.EMAIL_PROTECTION]),
    )
    signed = SMimeSigner(SMimeSignerOptions(cert, key)).sign_opaque(MESSAGE)
    assert SMimeVerifier().verify(signed).has_valid_signature


def test_certificate_that_may_only_sign_is_refused_as_an_encryption_recipient() -> None:
    _, cert = _make_certificate(key_usage=x509.KeyUsage(True, False, False, False, False, False, False, False, False))
    with pytest.raises(SMimeError):
        SMimeEncryptor().encrypt(MESSAGE, cert)


def test_decryption_without_naming_the_recipient_certificate_finds_the_recipient_info() -> None:
    key_a, cert_a = _make_certificate("A", "a@example.com")
    key_b, cert_b = _make_certificate("B", "b@example.com")
    encrypted = SMimeEncryptor().encrypt(MESSAGE, cert_a, cert_b)
    assert SMimeDecryptor().decrypt(encrypted, key_b) == MESSAGE
    assert SMimeDecryptor().decrypt(encrypted, key_a, cert_a) == MESSAGE
    other_key, _ = _make_certificate("C", "c@example.com")
    with pytest.raises(SMimeError):
        SMimeDecryptor().decrypt(encrypted, other_key)


def test_signing_time_is_written_as_utctime_that_other_programs_read() -> None:
    key, cert = _make_certificate()
    signed = SMimeSigner(SMimeSignerOptions(cert, key)).sign_opaque(MESSAGE)
    result = SMimeVerifier().verify(signed)
    moment = result.signatures[0].signing_time
    assert moment is not None
    assert abs(datetime.now(UTC) - moment) < timedelta(minutes=5)
