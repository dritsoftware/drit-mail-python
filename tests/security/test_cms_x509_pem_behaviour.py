"""CMS SignedData and EnvelopedData, X.509 certificates and names, PEM blocks and RSA keys.

The certificates and keys are written by hand with the ASN.1 writer, so the readers are checked against an independent encoder.
"""

from __future__ import annotations

import base64
from datetime import UTC, datetime, timedelta

import pytest
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding, rsa

from drit_mail._crypto import (
    CmsError,
    CryptoError,
    RsaKeyReader,
    X509CertificateInfo,
    X509CertificateReader,
    X509NameOids,
    asn1,
    build_content_info,
    build_enveloped_data,
    build_signed_data,
    decrypt_enveloped_data,
    load_certificate,
    parse_content_info,
    parse_enveloped_data,
    parse_signed_data,
    pem_decode_all,
    pem_decode_first,
    pem_encode,
)
from drit_mail._crypto.cms import (
    OID_AES256_CBC,
    OID_DATA,
    OID_ENVELOPED_DATA,
    OID_MESSAGE_DIGEST,
    OID_RSA_ENCRYPTION,
    OID_SHA256_RSA,
    OID_SIGNED_DATA,
    SIGNER_VALID,
    verify_signers,
)

RSA_OID = "1.2.840.113549.1.1.1"


def new_key() -> rsa.RSAPrivateKey:
    return rsa.generate_private_key(public_exponent=65537, key_size=2048)


@pytest.fixture(scope="module")
def key() -> rsa.RSAPrivateKey:
    return new_key()


# -- certificates written by hand ---------------------------------------------------------------------------------------------------


def name_der(cn: str, org: str | None = None) -> bytes:
    parts = [asn1.set_of(asn1.sequence(asn1.oid(X509NameOids.COMMON_NAME), asn1.utf8_string(cn)))]
    if org is not None:
        parts.append(asn1.set_of(asn1.sequence(asn1.oid(X509NameOids.ORGANIZATION), asn1.utf8_string(org))))
    return asn1.sequence(*parts)


def time_der(moment: datetime) -> bytes:
    return asn1.utc_time(moment) if moment.year < 2050 else asn1.generalized_time(moment)


def public_key_der(private: rsa.RSAPrivateKey) -> bytes:
    numbers = private.public_key().public_numbers()
    pkcs1 = asn1.sequence(asn1.integer(numbers.n), asn1.integer(numbers.e))
    return asn1.sequence(asn1.sequence(asn1.oid(RSA_OID), asn1.null()), asn1.bit_string(pkcs1))


def make_certificate(
    private: rsa.RSAPrivateKey,
    *,
    version: int = 3,
    serial: bytes = b"\x01",
    issuer_cn: str = "Test Issuer",
    subject_cn: str = "Test Subject",
    subject_org: str | None = None,
    not_before: datetime | None = None,
    not_after: datetime | None = None,
) -> bytes:
    not_before = not_before or datetime(2026, 1, 1, tzinfo=UTC)
    not_after = not_after or datetime(2027, 1, 1, tzinfo=UTC)
    algorithm = asn1.sequence(asn1.oid(OID_SHA256_RSA), asn1.null())
    tbs = asn1.sequence(
        *(
            [asn1.explicit(0, asn1.integer(version - 1))] if version > 1 else []
        ),  # DER leaves out the default, version 1
        asn1.integer(serial),
        algorithm,
        name_der(issuer_cn),
        asn1.sequence(time_der(not_before), time_der(not_after)),
        name_der(subject_cn, subject_org),
        public_key_der(private),
    )
    signature = private.sign(tbs, padding.PKCS1v15(), hashes.SHA256())
    return asn1.sequence(tbs, algorithm, asn1.bit_string(signature))


def certificate(private: rsa.RSAPrivateKey, **options):
    return load_certificate(make_certificate(private, **options))


# -- X.509 certificates -------------------------------------------------------------------------------------------------------------


def test_the_version_is_read_as_people_write_it(key) -> None:
    assert X509CertificateReader.read(make_certificate(key, version=3)).version == 3
    assert X509CertificateReader.read(make_certificate(key, version=1)).version == 1


def test_the_serial_number_is_read(key) -> None:
    assert X509CertificateReader.read(make_certificate(key, serial=b"\x01\x02\x03")).serial_number == 0x010203


def test_the_issuer_and_the_subject_are_read(key) -> None:
    info = X509CertificateReader.read(
        make_certificate(key, issuer_cn="Test CA", subject_cn="John Doe", subject_org="Example Inc")
    )
    assert info.issuer == "CN=Test CA" and info.subject == "O=Example Inc,CN=John Doe"


def test_the_validity_is_read(key) -> None:
    info = X509CertificateReader.read(
        make_certificate(key, not_before=datetime(2026, 1, 1, tzinfo=UTC), not_after=datetime(2027, 1, 1, tzinfo=UTC))
    )
    assert (info.not_before, info.not_after) == (datetime(2026, 1, 1, tzinfo=UTC), datetime(2027, 1, 1, tzinfo=UTC))


def test_a_validity_after_2049_is_read_from_generalized_time(key) -> None:
    info = X509CertificateReader.read(make_certificate(key, not_after=datetime(2055, 6, 1, tzinfo=UTC)))
    assert info.not_after == datetime(2055, 6, 1, tzinfo=UTC)


def test_the_public_key_is_read_with_its_algorithm(key) -> None:
    info = X509CertificateReader.read(make_certificate(key))
    assert info.public_key.public_numbers() == key.public_key().public_numbers()
    assert info.certificate.public_key_algorithm_oid.dotted_string == RSA_OID
    assert info.subject_public_key_info == public_key_der(key)


def test_the_signature_algorithm_is_read(key) -> None:
    assert X509CertificateReader.read(make_certificate(key)).signature_algorithm_oid == OID_SHA256_RSA


def test_the_raw_data_is_the_input(key) -> None:
    der = make_certificate(key)
    assert X509CertificateReader.read(der).raw_data == der


def test_the_signed_part_is_inside_the_certificate(key) -> None:
    info = X509CertificateReader.read(make_certificate(key))
    assert 0 < len(info.tbs_raw_data) < len(info.raw_data) and info.tbs_raw_data in info.raw_data


def test_the_signature_of_the_certificate_verifies_with_its_own_key(key) -> None:
    info = X509CertificateReader.read(make_certificate(key))
    key.public_key().verify(info.certificate.signature, info.tbs_raw_data, padding.PKCS1v15(), hashes.SHA256())


def test_a_certificate_is_valid_now_inside_its_period(key) -> None:
    now = datetime.now(UTC)
    assert X509CertificateReader.read(
        make_certificate(key, not_before=now - timedelta(days=1), not_after=now + timedelta(days=1))
    ).is_valid_now


def test_an_expired_certificate_is_not_valid_now(key) -> None:
    now = datetime.now(UTC)
    assert not X509CertificateReader.read(
        make_certificate(key, not_before=now - timedelta(days=10), not_after=now - timedelta(days=1))
    ).is_valid_now


def test_a_certificate_that_is_not_yet_valid_is_not_valid_now(key) -> None:
    now = datetime.now(UTC)
    assert not X509CertificateReader.read(
        make_certificate(key, not_before=now + timedelta(days=1), not_after=now + timedelta(days=10))
    ).is_valid_now


def test_the_certificate_is_read_from_pem_too(key) -> None:
    der = make_certificate(key)
    assert X509CertificateReader.read(pem_encode("CERTIFICATE", der)).raw_data == der


def test_bytes_that_are_not_a_certificate_are_refused() -> None:
    with pytest.raises(CryptoError):
        X509CertificateReader.read(b"\x30\x03\x02\x01\x01")


# -- X.509 names --------------------------------------------------------------------------------------------------------------------


def multi_name(*attributes: tuple[str, bytes]) -> bytes:
    return asn1.sequence(*(asn1.set_of(asn1.sequence(asn1.oid(oid), value)) for oid, value in attributes))


def test_a_name_with_a_common_name_only() -> None:
    assert X509CertificateReader.read_name(name_der("John Doe")).rfc4514_string == "CN=John Doe"


def test_the_attributes_are_written_most_significant_first() -> None:
    data = multi_name(
        (X509NameOids.COMMON_NAME, asn1.utf8_string("John Doe")),
        (X509NameOids.ORGANIZATION, asn1.utf8_string("Example Inc")),
        (X509NameOids.COUNTRY, asn1.printable_string("US")),
    )
    assert X509CertificateReader.read_name(data).rfc4514_string == "C=US,O=Example Inc,CN=John Doe"


def test_the_attributes_keep_the_order_of_the_encoding() -> None:
    parsed = X509CertificateReader.read_name(name_der("John Doe", "Example Inc"))
    assert [(rdn.oid, rdn.value) for rdn in parsed.rdns] == [
        (X509NameOids.COMMON_NAME, "John Doe"),
        (X509NameOids.ORGANIZATION, "Example Inc"),
    ]


def test_the_name_keeps_its_encoding() -> None:
    data = name_der("John Doe")
    assert X509CertificateReader.read_name(data).raw_data == data


@pytest.mark.parametrize(
    ("value", "text"),
    [
        ("Doe, John", "CN=Doe\\, John"),
        (" John", "CN=\\ John"),
        ("John ", "CN=John\\ "),
        ("#hash", "CN=\\#hash"),
        ("a+b;c<d>e", "CN=a\\+b\\;c\\<d\\>e"),
        ('say "x"', 'CN=say \\"x\\"'),
        ("a\\b", "CN=a\\\\b"),
        ("tab\there", "CN=tab\\09here"),
    ],
)
def test_special_characters_of_a_value_are_escaped(value: str, text: str) -> None:
    assert X509CertificateReader.read_name(name_der(value)).rfc4514_string == text


def test_a_name_converts_to_its_rfc_4514_string() -> None:
    parsed = X509CertificateReader.read_name(name_der("John Doe"))
    assert str(parsed) == parsed.rfc4514_string == "CN=John Doe"


def test_the_e_mail_address_of_a_name_has_the_keyword_e() -> None:
    data = multi_name(
        (X509NameOids.COMMON_NAME, asn1.utf8_string("John Doe")),
        (X509NameOids.EMAIL_ADDRESS, asn1.ia5_string("john@example.com")),
    )
    assert "E=john@example.com" in X509CertificateReader.read_name(data).rfc4514_string


def test_an_attribute_without_a_keyword_is_written_with_its_oid() -> None:
    data = multi_name(("1.2.3.4.5", asn1.utf8_string("x")))
    assert X509CertificateReader.read_name(data).rfc4514_string == "1.2.3.4.5=x"


def test_other_string_types_of_a_value_are_read() -> None:
    data = multi_name(
        (X509NameOids.COMMON_NAME, asn1.tlv(0x1E, "Ünï".encode("utf-16-be"))),
        (X509NameOids.ORGANIZATION, asn1.tlv(0x14, "Café".encode("latin-1"))),
    )
    assert [rdn.value for rdn in X509CertificateReader.read_name(data).rdns] == ["Ünï", "Café"]


def test_a_name_that_is_not_encoded_properly_is_refused() -> None:
    with pytest.raises(CryptoError):
        X509CertificateReader.read_name(b"\x30\x05\x31\x03\x02")
    with pytest.raises(CryptoError):
        X509CertificateReader.read_name(name_der("x") + b"\x00")


def test_the_subject_of_a_certificate_with_an_e_mail_address_has_the_keyword_e() -> None:
    from cryptography import x509
    from cryptography.x509.oid import NameOID

    private = new_key()
    built = (
        x509.CertificateBuilder()
        .subject_name(
            x509.Name(
                [
                    x509.NameAttribute(NameOID.COMMON_NAME, "John Doe"),
                    x509.NameAttribute(NameOID.EMAIL_ADDRESS, "john@example.com"),
                ]
            )
        )
        .issuer_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "CA")]))
        .public_key(private.public_key())
        .serial_number(7)
        .not_valid_before(datetime.now(UTC) - timedelta(days=1))
        .not_valid_after(datetime.now(UTC) + timedelta(days=1))
        .sign(private, hashes.SHA256())
    )
    assert "E=john@example.com" in X509CertificateInfo.load(built).subject


# -- PEM ----------------------------------------------------------------------------------------------------------------------------


def test_a_block_has_a_begin_line_and_an_end_line() -> None:
    text = pem_encode("TEST", bytes([1, 2, 3, 4]))
    assert (
        text.startswith("-----BEGIN TEST-----\n")
        and text.rstrip().endswith("-----END TEST-----")
        and "AQIDBA==" in text
    )


def test_the_base64_is_wrapped_at_64_characters() -> None:
    lines = pem_encode("TEST", bytes(range(100))).splitlines()
    body = [line for line in lines if not line.startswith("-----")]
    assert len(body) == 3 and all(len(line) <= 64 for line in body) and len(body[0]) == 64


def test_a_block_is_read_back() -> None:
    block = pem_decode_first(pem_encode("TEST", bytes([1, 2, 3, 4])))
    assert block is not None and (block.label, block.der_data) == ("TEST", bytes([1, 2, 3, 4]))


def test_text_without_a_block_has_no_first_block() -> None:
    assert pem_decode_first("no pem here") is None and pem_decode_all("no pem here") == []


def test_every_block_of_a_text_is_read() -> None:
    blocks = pem_decode_all(pem_encode("FIRST", b"\x01\x02") + pem_encode("SECOND", b"\x03\x04"))
    assert [(item.label, item.der_data) for item in blocks] == [("FIRST", b"\x01\x02"), ("SECOND", b"\x03\x04")]


def test_larger_data_survives_writing_and_reading() -> None:
    import random

    data = random.Random(42).randbytes(500)
    block = pem_decode_first(pem_encode("CERTIFICATE", data))
    assert block is not None and (block.label, block.der_data) == ("CERTIFICATE", data)


def test_text_before_the_block_is_ignored() -> None:
    block = pem_decode_first("Some leading text\n" + pem_encode("TEST", b"\x01\x02\x03"))
    assert block is not None and block.der_data == b"\x01\x02\x03"


def test_white_space_inside_the_base64_is_ignored() -> None:
    encoded = base64.b64encode(bytes([1, 2, 3, 4, 5])).decode()
    block = pem_decode_first(f"-----BEGIN TEST-----\n{encoded[:3]}\r\n{encoded[3:]}\n-----END TEST-----\n")
    assert block is not None and block.der_data == bytes([1, 2, 3, 4, 5])


@pytest.mark.parametrize("label", ["RSA PRIVATE KEY", "CERTIFICATE", "PRIVATE KEY", "PUBLIC KEY", "X509 CRL"])
def test_the_label_of_a_block_is_read(label: str) -> None:
    block = pem_decode_first(pem_encode(label, b"\x30\x02\x02\x00"))
    assert block is not None and block.label == label


def test_a_block_whose_end_line_has_another_label_is_not_a_block() -> None:
    assert pem_decode_first("-----BEGIN A-----\nAQID\n-----END B-----\n") is None


def test_a_block_that_is_not_base64_is_refused() -> None:
    with pytest.raises(CryptoError):
        pem_decode_first("-----BEGIN TEST-----\n!!!!\n-----END TEST-----\n")


def test_bytes_are_accepted_as_text() -> None:
    block = pem_decode_first(pem_encode("TEST", b"\x01").encode())
    assert block is not None and block.der_data == b"\x01"


# -- RSA keys -----------------------------------------------------------------------------------------------------------------------


def private_pkcs1(private: rsa.RSAPrivateKey) -> bytes:
    numbers = private.private_numbers()
    values = [
        0,
        numbers.public_numbers.n,
        numbers.public_numbers.e,
        numbers.d,
        numbers.p,
        numbers.q,
        numbers.dmp1,
        numbers.dmq1,
        numbers.iqmp,
    ]
    return asn1.sequence(*(asn1.integer(value) for value in values))


def public_pkcs1(private: rsa.RSAPrivateKey) -> bytes:
    numbers = private.public_key().public_numbers()
    return asn1.sequence(asn1.integer(numbers.n), asn1.integer(numbers.e))


def same_private(left: rsa.RSAPrivateKey, right: rsa.RSAPrivateKey) -> bool:
    return left.private_numbers() == right.private_numbers()


def test_a_pkcs1_private_key_is_read(key) -> None:
    read = RsaKeyReader.read_private_key(pem_encode("RSA PRIVATE KEY", private_pkcs1(key)))
    assert same_private(read, key)


def test_a_pkcs8_private_key_is_read(key) -> None:
    pkcs8 = asn1.sequence(
        asn1.integer(0), asn1.sequence(asn1.oid(RSA_OID), asn1.null()), asn1.octet_string(private_pkcs1(key))
    )
    assert same_private(RsaKeyReader.read_private_key(pem_encode("PRIVATE KEY", pkcs8)), key)


def test_a_pkcs1_public_key_is_read(key) -> None:
    read = RsaKeyReader.read_public_key(pem_encode("RSA PUBLIC KEY", public_pkcs1(key)))
    assert read.public_numbers() == key.public_key().public_numbers()


def test_a_subject_public_key_info_is_read(key) -> None:
    spki = asn1.sequence(asn1.sequence(asn1.oid(RSA_OID), asn1.null()), asn1.bit_string(public_pkcs1(key)))
    assert (
        RsaKeyReader.read_public_key(pem_encode("PUBLIC KEY", spki)).public_numbers()
        == key.public_key().public_numbers()
    )


def test_a_key_that_was_read_signs_and_verifies(key) -> None:
    read = RsaKeyReader.read_private_key(pem_encode("RSA PRIVATE KEY", private_pkcs1(key)))
    signature = read.sign(b"test data", padding.PKCS1v15(), hashes.SHA256())
    read.public_key().verify(signature, b"test data", padding.PKCS1v15(), hashes.SHA256())


def test_a_public_key_is_not_read_as_a_private_key(key) -> None:
    with pytest.raises(CryptoError):
        RsaKeyReader.read_private_key(pem_encode("RSA PUBLIC KEY", public_pkcs1(key)))


def test_a_private_key_is_not_read_as_a_public_key(key) -> None:
    with pytest.raises(CryptoError):
        RsaKeyReader.read_public_key(pem_encode("RSA PRIVATE KEY", private_pkcs1(key)))


def test_text_without_a_block_is_not_a_key() -> None:
    with pytest.raises(CryptoError):
        RsaKeyReader.read_private_key("no pem here")
    with pytest.raises(CryptoError):
        RsaKeyReader.read_public_key("no pem here")


def test_a_key_that_is_not_rsa_is_refused() -> None:
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric import ec

    private = ec.generate_private_key(ec.SECP256R1())
    pem = private.private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()
    )
    with pytest.raises(CryptoError):
        RsaKeyReader.read_private_key(pem)


# -- CMS SignedData -----------------------------------------------------------------------------------------------------------------


def signed_certificate(private: rsa.RSAPrivateKey, **options):
    return certificate(
        private,
        not_before=datetime.now(UTC) - timedelta(days=1),
        not_after=datetime.now(UTC) + timedelta(days=30),
        **options,
    )


def test_a_detached_signature_has_no_content_and_the_signer_certificate(key) -> None:
    cert = signed_certificate(key)
    parsed = parse_signed_data(build_signed_data(None, cert, key, detached_content=b"detached"))
    assert parsed.content is None and len(parsed.signatures) == 1 and len(parsed.certificates) == 1
    assert X509CertificateInfo.load(parsed.certificates[0]).subject == "CN=Test Subject"


def test_an_opaque_signature_carries_the_content(key) -> None:
    cms = build_signed_data(b"Hello, signed world!", signed_certificate(key), key)
    assert parse_signed_data(cms).content == b"Hello, signed world!"


def test_the_signer_is_identified_by_issuer_and_serial_number(key) -> None:
    cert = signed_certificate(key, serial=b"\x2a")
    (signature,) = parse_signed_data(build_signed_data(None, cert, key, detached_content=b"x")).signatures
    assert signature.issuer == cert.issuer.public_bytes() and signature.serial_number == 0x2A
    assert (
        signature.digest_algorithm == "sha256"
        and signature.signature_algorithm == OID_RSA_ENCRYPTION
        and len(signature.signature) == 256
    )


def test_the_signed_attributes_carry_the_digest_and_the_signing_time(key) -> None:
    (signature,) = parse_signed_data(
        build_signed_data(None, signed_certificate(key), key, detached_content=b"x")
    ).signatures
    assert signature.signed_attributes and asn1.oid(OID_MESSAGE_DIGEST)[2:] in signature.signed_attributes
    assert signature.signing_time is not None and abs(signature.signing_time - datetime.now(UTC)) < timedelta(minutes=5)


def test_a_signature_without_a_signing_time_has_none(key) -> None:
    (signature,) = parse_signed_data(
        build_signed_data(None, signed_certificate(key), key, detached_content=b"x", include_signing_time=False)
    ).signatures
    assert signature.signing_time is None


def test_every_signer_of_a_message_is_read_and_verifies() -> None:
    first_key, second_key = new_key(), new_key()
    first, second = (
        signed_certificate(first_key, subject_cn="Signer 1", serial=b"\x11"),
        signed_certificate(second_key, subject_cn="Signer 2", serial=b"\x12"),
    )
    cms = build_signed_data(
        None, first, first_key, detached_content=b"shared content", additional_signers=[(second, second_key)]
    )
    parsed, checks = verify_signers(cms, b"shared content")
    assert len(parsed.signatures) == 2 and len(parsed.certificates) == 2
    assert [check.status for check in checks] == [SIGNER_VALID, SIGNER_VALID]
    assert {parsed_signature.serial_number for parsed_signature in parsed.signatures} == {
        first.serial_number,
        second.serial_number,
    }


def test_the_certificates_of_the_chain_are_sent_once_each(key) -> None:
    cert = signed_certificate(key)
    cms = build_signed_data(
        b"x", cert, key, extra_certificates=[cert, signed_certificate(new_key(), subject_cn="Intermediate")]
    )
    assert len(parse_signed_data(cms).certificates) == 2


def test_a_content_info_wraps_the_signed_data(key) -> None:
    cms = build_signed_data(b"x", signed_certificate(key), key)
    content_type, content = parse_content_info(cms)
    assert content_type == OID_SIGNED_DATA and content[0] == 0x30
    assert build_content_info(content_type, content) == cms


def test_a_content_info_of_another_type_is_not_signed_data(key) -> None:
    cms = build_content_info(OID_DATA, asn1.octet_string(b"x"))
    with pytest.raises(CmsError):
        parse_signed_data(cms)


def test_a_signed_data_that_is_cut_off_is_refused(key) -> None:
    cms = build_signed_data(b"x", signed_certificate(key), key)
    with pytest.raises(CmsError):
        parse_signed_data(cms[: len(cms) // 2])


# -- CMS EnvelopedData --------------------------------------------------------------------------------------------------------------


def test_enveloped_data_has_its_recipient_its_algorithm_and_its_content(key) -> None:
    cert = signed_certificate(key, serial=b"\x07")
    cms = build_enveloped_data(b"secret content", [cert], OID_AES256_CBC)
    parsed = parse_enveloped_data(cms)
    assert parsed.content_type == OID_DATA and parsed.encryption_algorithm == OID_AES256_CBC and len(parsed.iv) == 16
    assert len(parsed.encrypted_content) == 16 and parsed.encrypted_content != b"secret content".ljust(16)
    (recipient,) = parsed.recipients
    assert (recipient.issuer, recipient.serial_number) == (
        cert.issuer.public_bytes(),
        7,
    ) and recipient.key_encryption_algorithm == OID_RSA_ENCRYPTION
    assert len(recipient.encrypted_key) == 256


def test_enveloped_data_is_decrypted_by_its_recipient(key) -> None:
    cert = signed_certificate(key)
    assert decrypt_enveloped_data(build_enveloped_data(b"secret content", [cert]), key, cert) == b"secret content"


def test_every_recipient_decrypts_the_same_content() -> None:
    first_key, second_key = new_key(), new_key()
    first, second = (
        signed_certificate(first_key, subject_cn="Recipient 1"),
        signed_certificate(second_key, subject_cn="Recipient 2"),
    )
    cms = build_enveloped_data(b"for both", [first, second])
    assert len(parse_enveloped_data(cms).recipients) == 2
    assert (
        decrypt_enveloped_data(cms, first_key, first) == b"for both"
        and decrypt_enveloped_data(cms, second_key, second) == b"for both"
    )


def test_the_content_info_of_enveloped_data_has_the_enveloped_data_type(key) -> None:
    cms = build_enveloped_data(b"x", [signed_certificate(key)])
    assert parse_content_info(cms)[0] == OID_ENVELOPED_DATA


def test_enveloped_data_is_not_read_as_signed_data(key) -> None:
    with pytest.raises(CmsError):
        parse_signed_data(build_enveloped_data(b"x", [signed_certificate(key)]))
    with pytest.raises(CmsError):
        parse_enveloped_data(build_signed_data(b"x", signed_certificate(key), key))


def test_a_key_of_nobody_in_the_message_cannot_decrypt() -> None:
    recipient_key, other_key = new_key(), new_key()
    cert, other_cert = signed_certificate(recipient_key), signed_certificate(other_key, subject_cn="Other")
    with pytest.raises(CmsError):
        decrypt_enveloped_data(build_enveloped_data(b"x", [cert]), other_key, other_cert)


def test_encrypting_for_nobody_is_refused() -> None:
    with pytest.raises(CmsError):
        build_enveloped_data(b"x", [])
