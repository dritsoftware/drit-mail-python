from __future__ import annotations

import io
import struct
import uuid
from pathlib import Path

import pytest

from drit_mail import MailFile
from drit_mail.mapi import MapiAttachment, MapiRecipient, NamedProperty, PropertyType
from drit_mail.msg import (
    MsgFile,
    MsgMapiMessage,
    MsgNamePropertyLookupMap,
    MsgParseError,
    StreamName,
    parse_property_stream,
    parse_property_stream_name,
    property_stream_name,
)


def test_create_save_load_unicode_binary_and_deterministic() -> None:
    message = MsgMapiMessage()
    message.subject = "Prüfbericht — 東京"
    message.body = "Line one\nLine two"
    message.set_property("X-Custom", "custom value")
    message.set_property(
        NamedProperty.by_name(uuid.UUID("12345678-1234-5678-1234-567812345678"), "BinaryTag", PropertyType.BINARY),
        b"\x00\xff\x01",
    )

    first = MsgFile.create(message).to_bytes()
    second = MsgFile.create(message).to_bytes()
    loaded = MsgFile.load(first).message

    assert first == second
    assert loaded.subject == message.subject
    assert loaded.body == message.body
    assert loaded.get_property("X-Custom") == "custom value"
    assert any(value == b"\x00\xff\x01" for value in loaded.properties.values())
    assert first == MsgFile.create(loaded).to_bytes()


def test_recipients_attachments_and_embedded_messages() -> None:
    message = MsgMapiMessage()
    message.add_recipient(MapiRecipient("to@example.test", "To", 1))
    message.add_recipient(MapiRecipient("cc@example.test", "Cc", 2))
    attachment = MapiAttachment()
    attachment.attach_long_filename = "data.bin"
    attachment.data = b"binary\x00data"
    message.add_attachment(attachment)
    embedded = MsgMapiMessage()
    embedded.subject = "Nested"
    nested_attachment = MapiAttachment()
    nested_attachment.data = b"nested"
    embedded.add_attachment(nested_attachment)
    embedded_attachment = MapiAttachment()
    embedded_attachment.attach_method = 5
    embedded_attachment.embedded_message = embedded
    message.add_attachment(embedded_attachment)

    loaded = MsgFile.load(message.to_bytes()).message
    assert [item.email_address for item in loaded.recipients] == ["to@example.test", "cc@example.test"]
    assert loaded.attachments[0].data == b"binary\x00data"
    assert loaded.attachments[1].embedded_message.subject == "Nested"
    assert loaded.attachments[1].embedded_message.attachments[0].data == b"nested"


def test_oft_and_mailfile_dispatch(tmp_path: Path) -> None:
    message = MsgMapiMessage()
    message.subject = "Template"
    path = tmp_path / "template.oft"
    MsgFile.create(message).save(path)
    assert MailFile.load(path).subject == "Template"
    assert MailFile.save(message, format="oft") is not None


def test_property_stream_and_name_helpers_are_strict() -> None:
    assert property_stream_name(0x0037, PropertyType.STRING) == "__substg1.0_0037001F"
    assert parse_property_stream_name("__substg1.0_0037001F") == (0x0037, PropertyType.STRING)
    assert StreamName.parse("__substg1.0_0037001F")[0] == 0x0037
    with pytest.raises(MsgParseError):
        parse_property_stream_name("__substg1.0_0037001F-extra")

    header = struct.pack("<Q", 0) + struct.pack("<II", 0x0037001F, 0) + b"\0" * 8
    parsed, entries = parse_property_stream(header)
    assert parsed.entry_count == 1
    assert entries[0].property_id == 0x0037


def test_malformed_truncated_duplicate_and_named_boundaries() -> None:
    with pytest.raises(MsgParseError):
        MsgFile.load(b"not a compound file")
    with pytest.raises(MsgParseError):
        parse_property_stream(b"\0" * 31, top_level=True)
    duplicate = struct.pack("<Q", 0) + b"".join(struct.pack("<II", 0x0037001F, 0) + b"\0" * 8 for _ in range(2))
    with pytest.raises(MsgParseError):
        parse_property_stream(duplicate)
    with pytest.raises(MsgParseError):
        MsgNamePropertyLookupMap.from_streams(uuid.uuid4().bytes_le, struct.pack("<II", 0x80000004, 0), b"x\0")


def test_stream_load_accepts_binary_file() -> None:
    message = MsgMapiMessage()
    message.subject = "stream"
    stream = io.BytesIO(message.to_bytes())
    assert MsgMapiMessage.load(stream).subject == "stream"
