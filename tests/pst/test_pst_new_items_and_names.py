"""A new store, new items in it, the name-to-id map and multiple values."""

from __future__ import annotations

import pytest

from drit_mail.mapi import Importance, Priority, Sensitivity
from drit_mail.pst import PstAppointment, PstContact, PstFile, PstTask
from drit_mail.pst._format import NamedProperty, NamedPropertyMap, PstFormat, PstReader, crc32
from drit_mail.pst.real import PstMessageStoreWriter, _decode_external_multi_payload
from drit_mail.pst.spec_store import encode_value

ADDRESS = "00062004-0000-0000-c000-000000000046"
APPOINTMENT = "00062002-0000-0000-c000-000000000046"
PUBLIC_STRINGS = "00020329-0000-0000-c000-000000000046"

COUNTRY_CODE = NamedProperty(ADDRESS, 0x80DB, False, "test")
KEYWORDS = NamedProperty(PUBLIC_STRINGS, "Keywords", True, "test")
COLOR = NamedProperty(APPOINTMENT, 0x8214, False, "test")


def written_map() -> NamedPropertyMap:
    return NamedPropertyMap([COUNTRY_CODE, KEYWORDS, COLOR])


def read(guids: bytes, entries: bytes, strings: bytes) -> NamedPropertyMap:
    return NamedPropertyMap.from_streams(guids, entries, strings, strict=False)


def test_the_name_map_streams_give_the_same_ids_when_read() -> None:
    written = written_map()
    actual = read(written.guid_stream(), written.entry_stream(), written.string_stream())
    assert [actual.get(entry) for entry in (COUNTRY_CODE, KEYWORDS, COLOR)] == [0x8000, 0x8001, 0x8002]


def test_entries_stored_twice_are_read_once() -> None:
    written = written_map()
    actual = read(written.guid_stream(), written.entry_stream() * 2, written.string_stream())
    assert actual.get(KEYWORDS) == 0x8001
    assert actual.get(COLOR) == 0x8002
    assert actual.add(NamedProperty(PUBLIC_STRINGS, "Another name", True, "test")) == 0x8003


def test_an_entry_of_an_unknown_property_set_is_left_out() -> None:
    written = written_map()
    entries = bytearray(written.entry_stream())
    entries[4:6] = b"\xc0\x00"
    actual = read(written.guid_stream(), bytes(entries), written.string_stream())
    assert actual.get(COUNTRY_CODE) is None
    assert actual.get(KEYWORDS) == 0x8001


def test_a_name_beyond_the_end_of_the_string_stream_is_left_out() -> None:
    written = written_map()
    strings = written.string_stream()
    actual = read(written.guid_stream(), written.entry_stream(), strings[: len(strings) // 2])
    assert actual.get(KEYWORDS) is None
    assert actual.get(COLOR) == 0x8002


def test_names_added_to_a_new_store_follow_its_own_and_are_kept() -> None:
    writer = PstMessageStoreWriter.create()
    assert [writer.named_properties.add(entry) for entry in (COUNTRY_CODE, KEYWORDS, COLOR)] == [0x8002, 0x8003, 0x8004]
    loaded = PstMessageStoreWriter.from_bytes(writer.to_bytes())
    assert [loaded.named_properties.get(entry) for entry in (COUNTRY_CODE, KEYWORDS, COLOR)] == [0x8002, 0x8003, 0x8004]


@pytest.mark.parametrize("fmt", [PstFormat.ANSI, PstFormat.UNICODE, PstFormat.UNICODE_4K])
def test_several_binary_values_survive_encoding_and_decoding(fmt: PstFormat) -> None:
    values = [bytes([1, 2, 3, 4, 5]), bytes([11, 12, 13, 14]), bytes([21, 22, 23])]
    payload = encode_value(0x1102, values, fmt)
    assert _decode_external_multi_payload(0x1102, payload, fmt) == values


def test_a_new_store_has_four_folders_checksums_and_the_table_templates() -> None:
    data = PstFile.create().to_bytes()
    reader = PstReader(data)
    assert reader.header.crc_full == crc32(data[8 : 8 + 516])
    assert reader.header.common.crc_partial == crc32(data[8 : 8 + 471])
    assert reader.header.root["file_eof"] == len(data)
    templates = {0x12D, 0x12E, 0x12F, 0x610, 0x671, 0x692}
    assert templates <= {entry.nid for entry in reader.nbt_entries()}
    loaded = PstFile.load(data)
    assert sorted(folder.name for folder in loaded.root.walk() if folder is not loaded.root) == [
        "Deleted Items",
        "Search Root",
        "Top of Personal Folders",
    ]
    assert len(list(loaded.root.walk())) == 4


def test_every_block_and_page_of_a_new_store_is_marked_allocated() -> None:
    reader = PstReader(PstFile.create().to_bytes())
    maps = reader.read_amap_pages()
    assert maps

    def allocated(position: int, size: int) -> bool:
        page = maps[0]
        first = (position - page.base_offset) // 64
        return all(page.is_allocated(slot) for slot in range(first, first + (size + 63) // 64))

    for entry in reader.bbt_entries():
        assert allocated(entry.reference.position, entry.aligned_size)
    for kind in ("bbt", "nbt"):
        for position in reader.btree_pages(kind):
            assert allocated(position, 512)
    assert reader.header.root["amap_free"] == sum(page.free_count * 64 for page in maps)


@pytest.mark.parametrize(
    ("kind", "message_class"),
    [(PstContact, "IPM.Contact"), (PstAppointment, "IPM.Appointment"), (PstTask, "IPM.Task")],
)
def test_a_new_item_of_a_kind_is_stored_and_read_as_that_kind(kind, message_class: str) -> None:
    pst = PstFile()
    folder = pst.add_folder("Items")
    item = kind()
    item.subject = "A new item"
    folder.messages.append(item)
    loaded = PstFile.load(pst.to_bytes())
    actual = loaded.root.subfolders[0].messages[0]
    assert isinstance(actual, kind)
    assert actual.message_class == message_class
    assert actual.subject == "A new item"


def test_a_new_contact_starts_with_the_default_values() -> None:
    contact = PstContact.create_new()
    assert contact.importance == Importance.NORMAL
    assert contact.sensitivity == Sensitivity.NORMAL
    assert contact.priority == Priority.NORMAL
    assert contact.alternate_recipient_allowed is True
    assert contact.originator_delivery_report_requested is False
    assert contact.read_receipt_requested is False
    assert contact.client_submit_time is not None
