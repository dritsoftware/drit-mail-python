from __future__ import annotations

from datetime import UTC, datetime

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID

from drit_mail._crypto.asn1 import (
    DerError,
    DerReader,
    decode_integer,
    decode_oid,
    integer,
    oid,
    sequence,
)
from drit_mail._crypto.cms import (
    OID_AES128_CBC,
    CmsError,
    build_enveloped_data,
    build_signed_data,
    decrypt_enveloped_data,
    parse_enveloped_data,
    parse_signed_data,
)
from drit_mail._crypto.keys import X509CertificateInfo, load_certificate, load_private_key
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
from tests.support.certificates import test_certificate_pem

_CERTIFICATE_PEM, _KEY_PEM = test_certificate_pem()
CERT = load_certificate(_CERTIFICATE_PEM)
KEY = load_private_key(_KEY_PEM)
MESSAGE = b"From: sender@example.test\r\nSubject: Certificate\r\n\r\nHello crypto.\r\n"


def test_der_vectors_and_rejects_non_der() -> None:
    assert integer(128) == b"\x02\x02\x00\x80"
    assert sequence(integer(1), oid("1.2.840.113549.1.7.1")) == bytes.fromhex("300e02010106092a864886f70d010701")
    assert decode_oid(oid("2.999.3")) == "2.999.3"
    assert DerReader(b"\x04\x80").remaining == 2
    with pytest.raises(DerError):
        DerReader(b"\x04\x80").read()
    with pytest.raises(DerError):
        decode_integer(b"\x02\x02\x00\x01")
    with pytest.raises(DerError):
        trailing = DerReader(b"\x04\x01x\x00")
        trailing.read()
        trailing.require_end()


def test_x509_metadata_and_rsa_key_round_trip() -> None:
    info = X509CertificateInfo(CERT)
    assert info.serial_number == 9
    assert "CN=Slice 9 Test" in info.subject
    assert info.is_valid_now
    assert info.public_key.public_numbers() == KEY.public_key().public_numbers()
    key_der = KEY.private_bytes(
        serialization.Encoding.DER, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()
    )
    assert load_private_key(key_der).private_numbers() == KEY.private_numbers()


def test_cms_signed_and_enveloped_round_trips() -> None:
    signed_der = build_signed_data(MESSAGE, CERT, KEY, "sha384")
    parsed = parse_signed_data(signed_der)
    assert parsed.content == MESSAGE
    assert parsed.signatures[0].digest_algorithm == "sha384"
    encrypted_der = build_enveloped_data(MESSAGE, [CERT], OID_AES128_CBC)
    enveloped = parse_enveloped_data(encrypted_der)
    assert enveloped.encryption_algorithm == OID_AES128_CBC
    assert decrypt_enveloped_data(encrypted_der, KEY, CERT) == MESSAGE


def test_smime_detached_and_opaque_sign_verify() -> None:
    signer = SMimeSigner(SMimeSignerOptions(CERT, KEY, digest_algorithm="sha512"))
    detached = signer.sign_detached(MESSAGE)
    detached_result = SMimeVerifier().verify(detached)
    assert detached_result.has_valid_signature
    assert detached_result.content == MESSAGE
    opaque = signer.sign_opaque(MESSAGE)
    opaque_result = SMimeVerifier().verify(opaque)
    assert opaque_result.has_valid_signature
    assert opaque_result.content == MESSAGE


def test_smime_verification_rejects_expired_certificate() -> None:
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "Expired")])
    expired = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(KEY.public_key())
        .serial_number(10)
        .not_valid_before(datetime(2020, 1, 1, tzinfo=UTC))
        .not_valid_after(datetime(2021, 1, 1, tzinfo=UTC))
        .sign(KEY, hashes.SHA256())
    )
    signed = SMimeSigner(SMimeSignerOptions(expired, KEY)).sign_opaque(MESSAGE)
    result = SMimeVerifier().verify(signed)
    assert result.signatures[0].status is SignatureStatus.CERTIFICATE_EXPIRED


def test_smime_encrypt_decrypt_and_bad_recipient() -> None:
    encrypted = SMimeEncryptor(SMimeEncryptionOptions("aes192-cbc")).encrypt(MESSAGE, CERT)
    assert SMimeDecryptor().decrypt(encrypted, KEY, CERT) == MESSAGE
    other_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    with pytest.raises(SMimeError):
        SMimeDecryptor().decrypt(encrypted, other_key, CERT)


def test_bad_signature_and_malformed_smime_are_reported() -> None:
    signed = SMimeSigner(SMimeSignerOptions(CERT, KEY)).sign_detached(MESSAGE)
    tampered = signed.replace(b"Hello crypto", b"Tampered crypto")
    result = SMimeVerifier().verify(tampered)
    assert result.is_signed
    assert result.signatures[0].status is SignatureStatus.INVALID
    malformed = b"Content-Type: multipart/signed; boundary=x\r\n\r\n--x\r\nnot complete"
    bad_result = SMimeVerifier().verify(malformed)
    assert bad_result.signatures[0].status is SignatureStatus.MALFORMED


def test_algorithm_errors_are_explicit() -> None:
    with pytest.raises(SMimeError):
        SMimeEncryptor(SMimeEncryptionOptions("chacha20")).encrypt(MESSAGE, CERT)
    with pytest.raises(CmsError):
        build_signed_data(MESSAGE, CERT, KEY, "md5")
    with pytest.raises(SMimeError):
        SMimeEncryptor().encrypt(MESSAGE)
    assert not SMimeVerifier().verify(MESSAGE).is_signed
