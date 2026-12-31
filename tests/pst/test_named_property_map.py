from __future__ import annotations

import struct
import uuid

import pytest

from drit_mail.mapi import NamedProperty, PropertyType
from drit_mail.msg import MsgFile, MsgMapiMessage, MsgNamePropertyLookupMap, MsgParseError
from drit_mail.pst import PstFile, PstMessage, PstParseError
from drit_mail.pst._format import FormatError, NamedPropertyMap, NameId
from drit_mail.pst._format import NamedProperty as PstNamedProperty

CUSTOM_SET = uuid.UUID("12345678-1234-5678-1234-567812345678")


def test_msg_nameid_streams_use_nameid_wire_layout_and_reuse_ids() -> None:
    lookup = MsgNamePropertyLookupMap()
    numeric = NamedProperty.by_id(CUSTOM_SET, 0x1234, PropertyType.INTEGER32)
    string = NamedProperty.by_name(uuid.UUID("87654321-4321-8765-4321-876543218765"), "X-Test")
    assert lookup.add(numeric) == 0x8000
    assert lookup.add(NamedProperty.by_id(CUSTOM_SET, 0x1234, PropertyType.BINARY)) == 0x8000
    assert lookup.add(string) == 0x8001

    guid_stream, entry_stream, string_stream = lookup.to_streams()
    assert len(guid_stream) == 32
    assert len(entry_stream) == 16
    assert struct.unpack_from("<IHH", entry_stream, 0)[2] == 0
    restored = MsgNamePropertyLookupMap.from_streams(guid_stream, entry_stream, string_stream)
    assert restored.property_id(numeric) == 0x8000
    assert restored.property_id(string) == 0x8001


def test_msg_named_guid_and_string_properties_round_trip() -> None:
    message = MsgMapiMessage()
    message.set_property(NamedProperty.by_id(CUSTOM_SET, 0x42, PropertyType.INTEGER32), 7)
    message.set_property(
        NamedProperty.by_name(uuid.UUID("87654321-4321-8765-4321-876543218765"), "X-Header"),
        "value",
    )
    restored = MsgFile.load(message.to_bytes()).message
    assert restored.get_property(NamedProperty.by_id(CUSTOM_SET, 0x42)) == 7
    assert (
        restored.get_property(NamedProperty.by_name(uuid.UUID("87654321-4321-8765-4321-876543218765"), "X-Header"))
        == "value"
    )


def test_msg_nameid_malformed_streams_are_rejected() -> None:
    with pytest.raises(MsgParseError):
        MsgNamePropertyLookupMap.from_streams(b"\0" * 16, struct.pack("<IHH", 0, 0, 0), b"")
    with pytest.raises(MsgParseError):
        MsgNamePropertyLookupMap.from_streams(b"", struct.pack("<IHH", 0, 5, 0), b"")
    with pytest.raises(MsgParseError):
        MsgNamePropertyLookupMap.from_streams(b"", struct.pack("<IHH", 0, 5, 0), b"\x04\0\0\0")


def test_pst_named_property_map_round_trip_in_unicode_and_ansi() -> None:
    key = NamedProperty.by_name(CUSTOM_SET, "X-Name", PropertyType.STRING)
    for variant in ("unicode", "ansi"):
        pst = PstFile(format=variant)
        message = PstMessage("subject", "body")
        message.set_property(key, "café")
        pst.add_message(message)
        raw = pst.to_bytes()
        restored = PstFile.load(raw)
        loaded = restored.messages[0]
        assert loaded.get_property(NamedProperty.by_name(CUSTOM_SET, "X-Name")) == "café"
        assert (
            restored._real_store.named_property_map.get(  # type: ignore[attr-defined]
                PstNamedProperty(str(CUSTOM_SET), "X-Name", True, "test")
            )
            == 0x8002
        )


def test_pst_rejects_arbitrary_outlook_named_schema() -> None:
    pst = PstFile()
    message = PstMessage("subject", "body")
    message.set_property(NamedProperty(uuid.UUID(int=1), "Unsupported"), "value")
    pst.add_message(message)
    with pytest.raises(PstParseError, match="named properties"):
        pst.to_bytes()


def test_pst_nameid_stream_round_trip_and_malformed_records() -> None:
    entry = PstNamedProperty(str(CUSTOM_SET), "X-Name", True, "test")
    mapping = NamedPropertyMap([entry])
    restored = NamedPropertyMap.from_streams(mapping.guid_stream(), mapping.entry_stream(), mapping.string_stream())
    assert restored.get(entry) == 0x8000
    with pytest.raises(FormatError):
        NamedPropertyMap.from_streams(mapping.guid_stream(), mapping.entry_stream()[:-1], mapping.string_stream())
    bad = bytearray(mapping.entry_stream())
    struct.pack_into("<H", bad, 4, 0x7FFF << 1 | 1)
    with pytest.raises(FormatError):
        NamedPropertyMap.from_streams(mapping.guid_stream(), bytes(bad), mapping.string_stream())


def test_nameid_mapping_stream_ids_match_dotnet_formula() -> None:
    name_id = NameId(28, True, 5, 4)
    assert MsgNamePropertyLookupMap.get_string_stream_id(name_id) == 0x1017
    assert MsgNamePropertyLookupMap.get_stream_name(name_id) == "__substg1.0_10170102"
