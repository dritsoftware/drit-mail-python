"""ASN.1 DER: writing, reading, lengths and object identifiers (known encodings from X.690 and RFC 5280)."""

from __future__ import annotations

from datetime import UTC, datetime

import pytest

from drit_mail._crypto import asn1
from drit_mail._crypto.asn1 import DerError, DerReader


def reader(*data: int) -> DerReader:
    return DerReader(bytes(data))


# -- writing ------------------------------------------------------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("value", "encoded"),
    [
        (5, "020105"),
        (0, "020100"),
        (-5, "0201fb"),
        (256, "02020100"),
        (127, "02017f"),
        (128, "02020080"),
        (-128, "020180"),
        (-129, "0202ff7f"),
    ],
)
def test_an_integer_is_written_in_the_shortest_twos_complement(value: int, encoded: str) -> None:
    assert asn1.integer(value, signed=True).hex() == encoded


@pytest.mark.parametrize(
    ("raw", "encoded"), [(b"\x01\x00", "02020100"), (b"\x80", "02020080"), (b"\x00\x00\x7f", "02017f"), (b"", "020100")]
)
def test_the_bytes_of_an_unsigned_integer_get_a_leading_zero_when_the_high_bit_is_set(raw: bytes, encoded: str) -> None:
    assert asn1.integer(raw).hex() == encoded


def test_a_negative_integer_needs_the_signed_switch() -> None:
    with pytest.raises(DerError):
        asn1.integer(-1)


def test_the_simple_types_are_written() -> None:
    assert (
        asn1.boolean(True) == b"\x01\x01\xff" and asn1.boolean(False) == b"\x01\x01\x00" and asn1.null() == b"\x05\x00"
    )
    assert asn1.octet_string(b"ABC") == b"\x04\x03ABC" and asn1.bit_string(b"AB") == b"\x03\x03\x00AB"
    assert (
        asn1.utf8_string("Hello") == b"\x0c\x05Hello"
        and asn1.printable_string("Hello") == b"\x13\x05Hello"
        and asn1.ia5_string("Hello") == b"\x16\x05Hello"
    )


def test_an_object_identifier_is_written() -> None:
    assert asn1.oid("1.2.840.113549.1.1.11").hex() == "06092a864886f70d01010b"


def test_times_are_written() -> None:
    assert asn1.utc_time(datetime(2026, 7, 19, 12, 5, 0, tzinfo=UTC)) == b"\x17\x0d260719120500Z"
    assert asn1.generalized_time(datetime(2050, 7, 19, 12, 5, 0, tzinfo=UTC)) == b"\x18\x0f20500719120500Z"


def test_a_time_with_an_offset_is_written_in_utc() -> None:
    from datetime import timedelta, timezone

    assert (
        asn1.utc_time(datetime(2026, 7, 19, 14, 5, 0, tzinfo=timezone(timedelta(hours=2)))) == b"\x17\x0d260719120500Z"
    )


def test_utc_time_holds_only_the_years_1950_to_2049() -> None:
    with pytest.raises(DerError):
        asn1.utc_time(datetime(2050, 1, 1, tzinfo=UTC))
    with pytest.raises(DerError):
        asn1.utc_time(datetime(1949, 12, 31, tzinfo=UTC))


def test_a_sequence_and_a_set_hold_their_elements() -> None:
    assert asn1.sequence(asn1.integer(1), asn1.integer(2)) == bytes.fromhex("3006020101020102")
    assert asn1.set_of(asn1.integer(1), asn1.integer(2)) == bytes.fromhex("3106020101020102")


def test_the_elements_of_a_set_are_in_der_order() -> None:
    assert asn1.set_of(asn1.integer(2), asn1.integer(1)) == asn1.set_of(asn1.integer(1), asn1.integer(2))


def test_explicit_and_implicit_tags() -> None:
    assert asn1.explicit(0, asn1.integer(5)) == bytes.fromhex("a003020105")
    assert asn1.implicit(0, b"AB") == b"\x80\x02AB"
    assert asn1.implicit(0, b"AB", constructed=True) == b"\xa0\x02AB"


def test_sequences_can_be_nested() -> None:
    assert asn1.sequence(asn1.sequence(asn1.integer(1)), asn1.integer(2)) == bytes.fromhex("30083003020101020102")


def test_a_bit_string_cannot_have_unused_bits_that_are_set() -> None:
    assert asn1.bit_string(b"\xf0", 4) == b"\x03\x02\x04\xf0"
    with pytest.raises(DerError):
        asn1.bit_string(b"\xff", 4)
    with pytest.raises(DerError):
        asn1.bit_string(b"\x00", 8)


@pytest.mark.parametrize("value", ["", "1", "3.1", "1.40", "1.a.3", "1..2"])
def test_an_object_identifier_that_is_not_valid_is_refused(value: str) -> None:
    with pytest.raises(DerError):
        asn1.oid(value)


# -- reading ------------------------------------------------------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("encoded", "value"),
    [
        ((0x02, 0x01, 0x05), 5),
        ((0x02, 0x01, 0x00), 0),
        ((0x02, 0x01, 0xFB), -5),
        ((0x02, 0x02, 0x01, 0x00), 256),
        ((0x02, 0x02, 0x00, 0x80), 128),
    ],
)
def test_an_integer_is_read_as_a_signed_number(encoded: tuple[int, ...], value: int) -> None:
    assert reader(*encoded).read_int() == value


def test_the_content_bytes_of_an_integer_are_read() -> None:
    assert reader(0x02, 0x02, 0x01, 0x00).read_integer() == b"\x01\x00"


def test_booleans_and_null_are_read() -> None:
    assert reader(0x01, 0x01, 0xFF).read_boolean() is True and reader(0x01, 0x01, 0x00).read_boolean() is False
    r = reader(0x05, 0x00)
    r.read_null()
    assert not r.has_data


def test_a_null_with_content_is_refused() -> None:
    with pytest.raises(DerError):
        reader(0x05, 0x01, 0x00).read_null()


def test_octet_strings_and_bit_strings_are_read() -> None:
    assert reader(0x04, 0x03, 0x41, 0x42, 0x43).read_octet_string() == b"ABC"
    assert reader(0x03, 0x03, 0x00, 0x41, 0x42).read_bit_string() == b"AB"


@pytest.mark.parametrize("encoded", [(0x03, 0x00), (0x03, 0x01, 0x03), (0x03, 0x02, 0x09, 0x41)])
def test_a_bit_string_with_a_wrong_count_of_unused_bits_is_refused(encoded: tuple[int, ...]) -> None:
    with pytest.raises(DerError):
        reader(*encoded).read_bit_string()


def test_an_object_identifier_is_read() -> None:
    assert (
        reader(0x06, 0x09, 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x0B).read_oid() == "1.2.840.113549.1.1.11"
    )


def test_strings_are_read() -> None:
    assert reader(0x0C, 0x05, *b"Hello").read_utf8_string() == "Hello"
    assert reader(0x13, 0x05, *b"Hello").read_printable_string() == "Hello"
    assert reader(0x16, 0x05, *b"Hello").read_ia5_string() == "Hello"


def test_a_utf8_string_that_is_not_utf8_is_refused() -> None:
    with pytest.raises(DerError):
        reader(0x0C, 0x02, 0xFF, 0xFE).read_utf8_string()


def test_a_utc_time_is_read_as_utc() -> None:
    value = reader(0x17, 0x0D, *b"260719120500Z").read_utc_time()
    assert value == datetime(2026, 7, 19, 12, 5, 0, tzinfo=UTC) and value.tzinfo is not None


@pytest.mark.parametrize(
    ("text", "year"),
    [("490101000000Z", 2049), ("500101000000Z", 1950), ("991231235959Z", 1999), ("000101000000Z", 2000)],
)
def test_the_two_digit_year_of_a_utc_time_follows_rfc_5280(text: str, year: int) -> None:
    assert reader(0x17, 0x0D, *text.encode()).read_utc_time().year == year


def test_a_generalized_time_is_read_as_utc() -> None:
    assert reader(0x18, 0x0F, *b"20500719120500Z").read_generalized_time() == datetime(
        2050, 7, 19, 12, 5, 0, tzinfo=UTC
    )


@pytest.mark.parametrize("text", ["2607191205Z", "260719120500", "26071912050xZ", "261319120500Z"])
def test_a_utc_time_that_is_not_valid_is_refused(text: str) -> None:
    with pytest.raises(DerError):
        reader(0x17, len(text), *text.encode()).read_utc_time()


def test_a_sequence_is_read_with_its_elements() -> None:
    sequence = reader(0x30, 0x06, 0x02, 0x01, 0x01, 0x02, 0x01, 0x02).read_sequence()
    assert (sequence.read_int(), sequence.read_int()) == (1, 2) and not sequence.has_data


def test_a_set_is_read_with_its_elements() -> None:
    members = reader(0x31, 0x06, 0x02, 0x01, 0x01, 0x02, 0x01, 0x02).read_set()
    assert (members.read_int(), members.read_int()) == (1, 2)


def test_an_explicit_element_is_read() -> None:
    assert reader(0xA0, 0x03, 0x02, 0x01, 0x05).read_explicit(0).read_int() == 5


def test_the_raw_encoding_of_an_element_is_read() -> None:
    data = bytes([0x30, 0x03, 0x02, 0x01, 0x05])
    assert DerReader(data).read_raw_tlv() == data


def test_peeking_at_the_tag_does_not_move() -> None:
    r = reader(0x02, 0x01, 0x05)
    assert r.peek_tag() == 0x02 and r.position == 0


def test_a_context_tag_is_recognised_by_its_number() -> None:
    assert reader(0xA0, 0x03, 0x02, 0x01, 0x05).is_context_tag(0)
    assert reader(0x80, 0x01, 0x05).is_context_tag(0)
    assert not reader(0xA0, 0x03, 0x02, 0x01, 0x05).is_context_tag(1)
    assert not reader(0x30, 0x03, 0x02, 0x01, 0x05).is_context_tag(0)
    assert not reader().is_context_tag(0)


def test_several_elements_are_read_one_after_the_other() -> None:
    r = reader(0x02, 0x01, 0x01, 0x02, 0x01, 0x02, 0x02, 0x01, 0x03)
    assert [r.read_int(), r.read_int(), r.read_int()] == [1, 2, 3] and not r.has_data


def test_a_nested_sequence_is_read() -> None:
    outer = reader(0x30, 0x08, 0x30, 0x03, 0x02, 0x01, 0x01, 0x02, 0x01, 0x02).read_sequence()
    inner = outer.read_sequence()
    assert inner.read_int() == 1 and outer.read_int() == 2


def test_content_that_is_cut_off_is_refused() -> None:
    with pytest.raises(DerError):
        reader(0x02, 0x02, 0x05).read_int()


def test_an_element_of_another_type_is_refused() -> None:
    with pytest.raises(DerError):
        reader(0x04, 0x01, 0x05).read_int()


def test_reading_past_the_end_is_refused() -> None:
    with pytest.raises(DerError):
        reader().read_int()


def test_a_length_that_is_not_the_shortest_is_refused_by_the_strict_reader_and_read_by_the_tolerant_one() -> None:
    data = bytes([0x04, 0x81, 0x01, 0x41])
    with pytest.raises(DerError):
        DerReader(data).read_octet_string()
    assert DerReader(data, strict=False).read_octet_string() == b"A"


def test_an_indefinite_length_is_only_read_by_the_tolerant_reader() -> None:
    data = bytes([0x30, 0x80, 0x02, 0x01, 0x05, 0x00, 0x00])
    with pytest.raises(DerError):
        DerReader(data).read_sequence()
    assert DerReader(data, strict=False).read_sequence().read_int() == 5


def test_nesting_that_is_too_deep_is_refused() -> None:
    data = bytes([0x30, 0x80] * 100) + bytes([0x00, 0x00] * 100)
    with pytest.raises(DerError):
        DerReader(data, strict=False).read()


# -- writing and reading again ------------------------------------------------------------------------------------------------------


@pytest.mark.parametrize(
    "value", [0, 1, -1, 127, -128, 128, 255, 256, -256, 32767, -32768, 2**31 - 1, -(2**31), 2**64, -(2**64)]
)
def test_an_integer_survives_writing_and_reading(value: int) -> None:
    assert DerReader(asn1.integer(value, signed=True)).read_int() == value


def test_a_boolean_survives_writing_and_reading() -> None:
    assert [DerReader(asn1.boolean(value)).read_boolean() for value in (True, False)] == [True, False]


@pytest.mark.parametrize("size", [0, 1, 3, 127, 128, 256, 70000])
def test_an_octet_string_survives_writing_and_reading(size: int) -> None:
    value = bytes(index % 251 for index in range(size))
    assert DerReader(asn1.octet_string(value)).read_octet_string() == value


@pytest.mark.parametrize("value", [b"", b"\xff", b"\x01\x02\x03"])
def test_a_bit_string_survives_writing_and_reading(value: bytes) -> None:
    assert DerReader(asn1.bit_string(value)).read_bit_string() == value


@pytest.mark.parametrize(
    "value",
    [
        "1.2.840.113549.1.1.1",
        "1.2.840.113549.1.1.11",
        "2.5.4.3",
        "2.16.840.1.101.3.4.2.1",
        "1.2.840.113549.1.7.2",
        "0.0",
        "2.999.3",
        "1.3.6.1.4.1.311.21.7",
    ],
)
def test_an_object_identifier_survives_writing_and_reading(value: str) -> None:
    assert DerReader(asn1.oid(value)).read_oid() == value


@pytest.mark.parametrize("value", ["", "Hello", "Héllo Wörld", "日本語テスト"])
def test_a_utf8_string_survives_writing_and_reading(value: str) -> None:
    assert DerReader(asn1.utf8_string(value)).read_utf8_string() == value


@pytest.mark.parametrize(
    "value",
    [
        datetime(2026, 7, 19, 12, 5, tzinfo=UTC),
        datetime(1999, 12, 31, 23, 59, 59, tzinfo=UTC),
        datetime(2049, 1, 1, tzinfo=UTC),
    ],
)
def test_a_utc_time_survives_writing_and_reading(value: datetime) -> None:
    assert DerReader(asn1.utc_time(value)).read_utc_time() == value


@pytest.mark.parametrize(
    "value",
    [
        datetime(2050, 1, 1, tzinfo=UTC),
        datetime(2100, 12, 31, 23, 59, 59, tzinfo=UTC),
        datetime(1980, 2, 29, 6, 7, 8, tzinfo=UTC),
    ],
)
def test_a_generalized_time_survives_writing_and_reading(value: datetime) -> None:
    assert DerReader(asn1.generalized_time(value)).read_generalized_time() == value


def test_a_sequence_with_several_types_survives_writing_and_reading() -> None:
    data = asn1.sequence(asn1.integer(42), asn1.oid("1.2.3"), asn1.utf8_string("test"))
    sequence = DerReader(data).read_sequence()
    assert (sequence.read_int(), sequence.read_oid(), sequence.read_utf8_string()) == (
        42,
        "1.2.3",
        "test",
    ) and not sequence.has_data


def test_an_explicit_element_survives_writing_and_reading() -> None:
    assert DerReader(asn1.explicit(0, asn1.integer(42))).read_explicit(0).read_int() == 42


def test_a_complex_structure_survives_writing_and_reading() -> None:
    data = asn1.sequence(
        asn1.integer(1),
        asn1.sequence(asn1.oid("1.2.840.113549.1.1.11"), asn1.null()),
        asn1.octet_string(bytes.fromhex("deadbeef")),
    )
    outer = DerReader(data).read_sequence()
    assert outer.read_int() == 1
    inner = outer.read_sequence()
    assert inner.read_oid() == "1.2.840.113549.1.1.11"
    inner.read_null()
    assert outer.read_octet_string() == bytes.fromhex("deadbeef") and not outer.has_data


# -- lengths ------------------------------------------------------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("length", "encoded"),
    [(0, "00"), (127, "7f"), (128, "8180"), (255, "81ff"), (256, "820100"), (65535, "82ffff"), (65536, "83010000")],
)
def test_a_length_is_written_in_the_short_or_the_long_form(length: int, encoded: str) -> None:
    assert asn1.encode_length(length).hex() == encoded


def test_a_negative_length_is_refused() -> None:
    with pytest.raises(DerError):
        asn1.encode_length(-1)


@pytest.mark.parametrize(
    ("data", "length", "consumed"),
    [
        (b"\x42\xff\xff", 0x42, 1),
        (b"\x81\x80\xff\xff", 128, 2),
        (b"\x82\x01\x00\xff", 256, 3),
        (b"\x83\x01\x00\x00", 65536, 4),
    ],
)
def test_a_length_is_read_with_the_bytes_it_took(data: bytes, length: int, consumed: int) -> None:
    assert asn1.decode_length(data, 0) == (length, consumed)


@pytest.mark.parametrize("length", [0, 1, 127, 128, 255, 256, 1000, 65535, 65536, 2**24, 2**31 - 1])
def test_a_length_survives_writing_and_reading(length: int) -> None:
    encoded = asn1.encode_length(length)
    assert asn1.decode_length(encoded) == (length, len(encoded))


def test_a_length_is_read_from_an_offset() -> None:
    assert asn1.decode_length(b"\xff\xff\x82\x01\x00", 2) == (256, 3)


@pytest.mark.parametrize(
    "data", [b"", b"\x81", b"\x82\x01", b"\x85\x01\x00\x00\x00\x00", b"\x80", b"\x81\x7f", b"\x82\x00\x80"]
)
def test_a_length_that_is_cut_off_too_long_indefinite_or_not_the_shortest_is_refused(data: bytes) -> None:
    with pytest.raises(DerError):
        asn1.decode_length(data)


def test_a_length_that_is_not_the_shortest_is_read_when_the_reader_is_tolerant() -> None:
    assert asn1.decode_length(b"\x81\x7f", strict=False) == (127, 2)


# -- object identifiers -------------------------------------------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("oid", "content"),
    [
        ("1.2.840.113549.1.1.11", "2a864886f70d01010b"),  # sha256WithRSAEncryption
        ("1.2.840.113549.1.1.1", "2a864886f70d010101"),  # rsaEncryption
        ("2.5.4.3", "550403"),  # commonName
        ("2.16.840.1.101.3.4.2.1", "608648016503040201"),  # sha-256
        ("2.16.840.1.101.3.4.1.2", "608648016503040102"),  # aes128-CBC
    ],
)
def test_an_object_identifier_has_the_known_content_bytes_in_both_directions(oid: str, content: str) -> None:
    encoded = asn1.oid(oid)
    assert encoded[2:].hex() == content and DerReader(encoded).read_oid() == oid
    assert asn1.decode_oid(bytes([0x06, len(content) // 2]) + bytes.fromhex(content)) == oid


@pytest.mark.parametrize(
    "oid",
    [
        "1.2.840.113549.1.1.1",
        "1.2.840.113549.1.1.11",
        "1.2.840.113549.1.1.12",
        "1.2.840.113549.1.1.13",
        "1.2.840.113549.1.7.1",
        "1.2.840.113549.1.7.2",
        "1.2.840.113549.1.7.3",
        "2.5.4.3",
        "2.5.4.6",
        "2.5.4.10",
        "2.5.4.11",
        "2.16.840.1.101.3.4.1.2",
        "2.16.840.1.101.3.4.1.22",
        "2.16.840.1.101.3.4.1.42",
        "2.16.840.1.101.3.4.2.1",
        "2.16.840.1.101.3.4.2.2",
        "2.16.840.1.101.3.4.2.3",
        "1.2.840.113549.1.9.1",
        "1.2.840.113549.1.9.3",
        "1.2.840.113549.1.9.4",
        "1.2.840.113549.1.9.5",
    ],
)
def test_the_object_identifiers_of_the_mail_formats_survive_encoding_and_decoding(oid: str) -> None:
    assert asn1.decode_oid(asn1.oid(oid)) == oid


@pytest.mark.parametrize("encoded", ["0600", "060280", "06032a8648"[:8] + "80", "06022a80"])
def test_an_encoded_object_identifier_that_is_cut_off_or_empty_is_refused(encoded: str) -> None:
    with pytest.raises(DerError):
        asn1.decode_oid(bytes.fromhex(encoded))
