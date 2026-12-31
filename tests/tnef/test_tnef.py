from __future__ import annotations

import struct
from datetime import datetime
from email import policy
from email.parser import BytesParser

import pytest

from drit_mail.mapi import MapiAttachment, PropertyType
from drit_mail.tnef import (
    TnefAttributeType,
    TnefChecksumError,
    TnefDataType,
    TnefParseError,
    TnefParser,
    TnefUnsupportedError,
    parse_tnef,
)


def _attribute(level: int, attr: int, data_type: int, payload: bytes) -> bytes:
    type_code = (data_type << 16) | attr
    return struct.pack("<BII", level, type_code, len(payload)) + payload + struct.pack("<H", sum(payload) & 0xFFFF)


def _string_value(value: str, *, utf16: bool = False) -> bytes:
    raw = value.encode("utf-16-le" if utf16 else "cp1252") + (b"\x00\x00" if utf16 else b"\x00")
    return struct.pack("<II", 1, len(raw)) + raw + b"\x00" * ((-len(raw)) % 4)


def _mapi_property(property_id: int, property_type: PropertyType, value: bytes) -> bytes:
    return struct.pack("<HH", int(property_type), property_id) + value


def _fixed_i32(value: int) -> bytes:
    return struct.pack("<i", value)


def _binary_value(value: bytes) -> bytes:
    return struct.pack("<II", 1, len(value)) + value + b"\x00" * ((-len(value)) % 4)


def _mapi_props(*properties: bytes) -> bytes:
    return struct.pack("<I", len(properties)) + b"".join(properties)


def _recipient_table() -> bytes:
    row = _mapi_props(
        _mapi_property(0x3001, PropertyType.STRING8, _string_value("To User")),
        _mapi_property(0x3002, PropertyType.STRING8, _string_value("SMTP")),
        _mapi_property(0x3003, PropertyType.STRING8, _string_value("to@example.test")),
        _mapi_property(0x0C15, PropertyType.INTEGER32, _fixed_i32(1)),
    )
    return struct.pack("<I", 1) + row


def _fixture() -> bytes:
    name = b"Sender\x00"
    address = b"sender@example.test\x00"
    sender = struct.pack("<4H", 0, 8 + len(name) + len(address), len(name), len(address)) + name + address
    html = b"<p>Hello <b>world</b></p>"
    message_props = _mapi_props(
        _mapi_property(0x001A, PropertyType.STRING, _string_value("IPM.Note", utf16=True)),
        _mapi_property(0x1013, PropertyType.BINARY, _binary_value(html)),
    )
    attachment_props = _mapi_props(
        _mapi_property(0x3705, PropertyType.INTEGER32, _fixed_i32(1)),
        _mapi_property(0x370E, PropertyType.STRING, _string_value("text/plain", utf16=True)),
    )
    date = struct.pack("<7H", 2026, 10, 26, 14, 20, 31, 1)
    parts = [
        _attribute(1, TnefAttributeType.TNEF_VERSION, TnefDataType.DWORD, struct.pack("<I", 0x00010002)),
        _attribute(1, TnefAttributeType.OEM_CODEPAGE, TnefDataType.BYTE, struct.pack("<I", 1252)),
        _attribute(1, TnefAttributeType.FROM, TnefDataType.TRIPLES, sender),
        _attribute(1, TnefAttributeType.SUBJECT, TnefDataType.STRING, b"Fixture subject"),
        _attribute(1, TnefAttributeType.BODY, TnefDataType.STRING, b"Plain body"),
        _attribute(1, TnefAttributeType.DATE_SENT, TnefDataType.DATE, date),
        _attribute(1, TnefAttributeType.MAPI_PROPS, TnefDataType.TRIPLES, message_props),
        _attribute(1, TnefAttributeType.RECIP_TABLE, TnefDataType.TRIPLES, _recipient_table()),
        _attribute(2, TnefAttributeType.ATTACH_REND_DATA, TnefDataType.TRIPLES, b"\x00" * 14),
        _attribute(2, TnefAttributeType.ATTACH_TITLE, TnefDataType.STRING, b"fixture.txt"),
        _attribute(2, TnefAttributeType.ATTACHMENT, TnefDataType.TRIPLES, attachment_props),
        _attribute(2, TnefAttributeType.ATTACH_DATA, TnefDataType.BYTE, b"attachment\x00data"),
        _attribute(1, 0x7FFF, TnefDataType.SHORT, struct.pack("<h", -7)),
        _attribute(1, TnefAttributeType.DATE_START, TnefDataType.DATE, date),
    ]
    return struct.pack("<IH", 0x223E9F78, 0x4242) + b"".join(parts)


def test_generated_fixture_parses_headers_typed_values_and_checksum() -> None:
    parsed = parse_tnef(_fixture())

    assert parsed.key == 0x4242
    assert parsed.tnef_version == 0x00010002
    assert parsed.encoding == "cp1252"
    assert len(parsed.attributes) == 14
    assert all(attribute.checksum_valid for attribute in parsed.attributes)
    unknown = parsed.attributes[-2]
    assert unknown.attribute_type == 0x7FFF
    assert unknown.value == -7
    assert parsed.message.subject == "Fixture subject"
    assert parsed.message.body == "Plain body"
    assert parsed.message.html_body == "<p>Hello <b>world</b></p>"
    assert parsed.message.message_class == "IPM.Note"
    assert parsed.message.get_property("SenderName") == "Sender"
    assert parsed.message.get_property("SenderEmailAddress") == "sender@example.test"
    assert parsed.message.get_property("ClientSubmitTime") == datetime(2026, 10, 26, 14, 20, 31)
    assert parsed.message.get_property("DateStart") == datetime(2026, 10, 26, 14, 20, 31)

    assert len(parsed.recipients) == 1
    assert parsed.recipients[0].display_name == "To User"
    assert parsed.recipients[0].email_address == "to@example.test"
    assert parsed.recipients[0].recipient_type == 1

    assert len(parsed.attachments) == 1
    attachment = parsed.attachments[0]
    assert attachment.attach_long_filename == "fixture.txt"
    assert attachment.data == b"attachment\x00data"
    assert attachment.mime_tag == "text/plain"


def test_model_adapters_produce_msg_pst_and_mime() -> None:
    parsed = parse_tnef(_fixture())
    msg = parsed.to_msg()
    pst = parsed.to_pst()
    mime = parsed.to_mime()

    assert msg.subject == "Fixture subject"
    assert pst.subject == "Fixture subject"
    round_tripped = BytesParser(policy=policy.default).parsebytes(mime.as_bytes())
    assert round_tripped["Subject"] == "Fixture subject"
    assert round_tripped["From"] == "Sender <sender@example.test>"
    assert round_tripped.get_body(preferencelist=("plain",)).get_content() == "Plain body\n"
    assert len(list(round_tripped.iter_attachments())) == 1


def test_malformed_signature_header_checksum_size_and_level_are_rejected() -> None:
    fixture = _fixture()
    with pytest.raises(TnefParseError, match="signature"):
        parse_tnef(b"BAD!" + fixture[4:])
    with pytest.raises(TnefParseError, match="attribute header"):
        parse_tnef(fixture[:10])
    corrupted = bytearray(fixture)
    corrupted[15] ^= 0x01
    with pytest.raises(TnefChecksumError):
        parse_tnef(corrupted)
    with pytest.raises(TnefParseError, match="exceeds"):
        TnefParser(max_attribute_size=2).parse(fixture)
    bad_level = bytearray(fixture)
    bad_level[6] = 3
    with pytest.raises(TnefUnsupportedError, match="level"):
        parse_tnef(bad_level)


def test_malformed_dates_and_unsupported_mapi_properties_are_explicit() -> None:
    bad_date = struct.pack("<IH", 0x223E9F78, 1) + _attribute(
        1, TnefAttributeType.DATE_START, TnefDataType.DATE, b"\x00" * 13
    )
    with pytest.raises(TnefParseError, match="date"):
        parse_tnef(bad_date)

    unsupported = _mapi_props(struct.pack("<HH", 0x00FD, 0x1000))
    data = struct.pack("<IH", 0x223E9F78, 1) + _attribute(
        1, TnefAttributeType.MAPI_PROPS, TnefDataType.TRIPLES, unsupported
    )
    with pytest.raises(TnefUnsupportedError, match="MAPI property type"):
        parse_tnef(data)


def test_attachment_data_without_render_attribute_is_still_preserved() -> None:
    data = struct.pack("<IH", 0x223E9F78, 1) + _attribute(2, TnefAttributeType.ATTACH_DATA, TnefDataType.BYTE, b"raw")
    parsed = parse_tnef(data)
    assert len(parsed.attachments) == 1
    assert parsed.attachments[0].data == b"raw"
    assert isinstance(parsed.attachments[0], MapiAttachment)
