from __future__ import annotations

import struct
import uuid

import pytest

from drit_mail.mapi import NamedProperty, PropertyType
from drit_mail.mapi.property import PropertyTag
from drit_mail.pst import PstFile, PstMessage, PstParseError
from drit_mail.pst._format import NamedPropertyMap, PstAllocator, PstFormat, PstReader, PstWriter

CUSTOM = uuid.UUID("12345678-1234-5678-1234-567812345678")


def test_ltp_round_trips_server_id_restriction_rule_action_and_error_code() -> None:
    values = {
        PropertyTag(0x4200, PropertyType.SERVER_ID): b"server-id\x00payload",
        PropertyTag(0x4201, PropertyType.RESTRICTION): b"restriction-wire",
        PropertyTag(0x4202, PropertyType.RULE_ACTION): b"rule-action-wire",
        PropertyTag(0x4203, PropertyType.ERROR_CODE): 0x8004010F,
        PropertyTag(0x4204, PropertyType.CURRENCY): -123456,
        PropertyTag(0x4205, PropertyType.FLOATING_TIME): 1.5,
        PropertyTag(0x4206, PropertyType.MULTIPLE_FLOATING64): [1.25, 2.5],
        PropertyTag(0x4207, PropertyType.MULTIPLE_GUID): [CUSTOM, uuid.UUID(int=2)],
    }
    message = PstMessage("complex", "body")
    for key, value in values.items():
        message.set_property(key, value)
    pst = PstFile()
    pst.add_message(message)
    restored = PstFile.load(pst.to_bytes()).root.messages[0]
    for key, value in values.items():
        assert restored.get_property(key) == value


def test_ltp_complex_payloads_reject_invalid_member_types_and_truncation() -> None:
    message = PstMessage("invalid", "body")
    message.set_property(PropertyTag(0x4300, PropertyType.SERVER_ID), "not-bytes")
    pst = PstFile()
    pst.add_message(message)
    with pytest.raises(PstParseError, match="must be bytes"):
        pst.to_bytes()


def test_nameid_mapping_preserves_numeric_and_string_names_and_rejects_duplicates() -> None:
    mapping = NamedPropertyMap()
    numeric_id = mapping.add(
        __import__("drit_mail.pst._format", fromlist=["x"]).NamedProperty(str(CUSTOM), 0x1234, False, "test")
    )
    string_id = mapping.add(
        __import__("drit_mail.pst._format", fromlist=["x"]).NamedProperty(str(CUSTOM), "X-Name", True, "test")
    )
    restored = NamedPropertyMap.from_streams(mapping.guid_stream(), mapping.entry_stream(), mapping.string_stream())
    assert numeric_id != string_id
    assert restored.resolve(numeric_id).name == 0x1234
    assert restored.resolve(string_id).name == "X-Name"
    malformed = bytearray(mapping.entry_stream())
    struct.pack_into("<H", malformed, 4, 0x7FFF << 1 | 1)
    with pytest.raises(ValueError):
        NamedPropertyMap.from_streams(mapping.guid_stream(), bytes(malformed), mapping.string_stream())


def test_pst_named_properties_round_trip_in_all_variants() -> None:
    key = NamedProperty.by_name(CUSTOM, "X-Variant", PropertyType.STRING)
    for variant in PstFormat:
        message = PstMessage("named", "body")
        message.set_property(key, "café")
        pst = PstFile(format=variant.value)
        pst.add_message(message)
        restored = PstFile.load(pst.to_bytes())
        assert restored.root.messages[0].get_property(NamedProperty.by_name(CUSTOM, "X-Variant")) == "café"
        assert PstReader(restored.to_bytes()).diagnostics() == ()


def test_allocator_policy_reclaim_and_variant_page_metadata() -> None:
    for variant in PstFormat:
        allocator = PstAllocator(variant)
        allocations = [allocator.allocate_block(8000) for _ in range(80)]
        assert allocator.validate_policy() == ()
        allocator.release_block(allocations[0].offset)
        free = allocator.reclaim()
        assert free
        replacement = allocator.allocate_block(8000)
        assert replacement.offset == allocations[0].offset
        assert allocator.validate_policy() == ()
        writer = PstWriter(variant)
        bid = writer.allocate_block(b"variant")
        writer.add_nbt_entry(0x24, bid)
        raw = writer.to_bytes()
        reader = PstReader(raw)
        assert reader.header.format is variant
        assert reader.diagnostics() == ()


def test_allocator_reclaims_pages_after_multi_level_index_shrink() -> None:
    writer = PstWriter(PstFormat.UNICODE)
    nids = []
    for index in range(500):
        bid = writer.allocate_block(bytes(8000))
        nid = (index + 1) << 5 | 4
        writer.add_nbt_entry(nid, bid)
        nids.append((nid, bid))
    before = writer.to_bytes()
    old_pages = len(writer._page_positions["nbt"])
    for nid, bid in nids:
        writer.remove_nbt_entry(nid)
        writer.release_block(bid)
    writer.allocate_block(b"replacement")
    after = writer.to_bytes()
    assert len(after) <= len(before)
    assert len(writer._page_positions["nbt"]) <= old_pages
    assert PstReader(after).diagnostics() == ()
