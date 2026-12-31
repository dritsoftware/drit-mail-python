"""The 4K format (4096-byte pages, 512-byte allocation slots) is written by the same writer as the other formats."""

from __future__ import annotations

import struct

import pytest

from drit_mail.mapi import MapiAttachment, MapiRecipient
from drit_mail.pst import ContentRestriction, PstFile, PstFormat, PstMessage, SearchFolder
from drit_mail.pst._format import HeapId, HeapOnNode, PstFormat, PstReader
from drit_mail.pst._format.ltp_spec import HeapBuilder, make_hid

FIRST_AMAP = 0x22000
AMAP_COVERAGE = 4072 * 8 * 512  # 4072 bytes of bits, one bit per 512-byte slot


def _attachment(name: str, size: int) -> MapiAttachment:
    item = MapiAttachment()
    item.attach_long_filename = name
    item.attach_method = 1
    item.attach_data_binary = bytes((index * 7) % 253 for index in range(size))
    return item


def _store(messages: int = 1) -> bytes:
    store = PstFile(format=PstFormat.UNICODE_4K)
    inbox = store.add_folder("Inbox")
    for index in range(messages):
        message = inbox.add_message(PstMessage(f"Message {index}", f"Body {index}"))
    message.add_recipient(MapiRecipient("to@example.test", "To", 1))
    message.add_attachment(_attachment("payload.bin", 5000))
    return store.to_bytes()


def _page_trailer(raw: bytes, position: int) -> tuple[int, int, int, int]:
    """``(page type, repeated type, bid, last eight bytes)`` of the 4096-byte page at ``position``."""
    page_type, repeated = raw[position + 4072], raw[position + 4073]
    bid, flag = struct.unpack_from("<QQ", raw, position + 4080)
    return page_type, repeated, bid, flag


def test_a_4k_file_has_its_first_allocation_map_page_at_0x22000_and_no_page_map() -> None:
    raw = _store()
    reader = PstReader(raw)

    assert reader.header.format is PstFormat.UNICODE_4K
    assert _page_trailer(raw, FIRST_AMAP)[:3] == (0x84, 0x84, FIRST_AMAP)
    assert reader.header.root["amap_last"] == FIRST_AMAP
    assert reader.header.root["pmap_free"] == 0
    # the first block follows the map page; there is no page map between them
    assert min(entry.reference.position for entry in reader.bbt_entries()) == FIRST_AMAP + 0x1000
    assert all(
        _page_trailer(raw, position)[0] != 0x83 for position in range(0x1000, min(len(raw), 0x40000) - 0xFFF, 0x1000)
    )


def test_every_page_of_a_4k_file_carries_the_flag_that_outlook_writes_in_the_trailer() -> None:
    raw = _store()
    reader = PstReader(raw)
    root = reader.header.root

    for position in (FIRST_AMAP, root["bbt_position"], root["nbt_position"]):
        assert _page_trailer(raw, position)[3] == 1


def test_the_block_table_entries_of_a_4k_file_say_how_large_the_data_is_after_inflating() -> None:
    raw = _store()
    reader = PstReader(raw)

    entries = reader.bbt_entries()
    assert entries
    for entry in entries:
        assert entry.inflated_size == entry.size
        assert 1 <= entry.reference_count <= 3
    # BREF (16), cb, cbInflated, cRef, flags: read the first leaf entry by hand
    page = reader.read_page(reader.header.root["bbt_position"])
    while page.level:
        (child,) = struct.unpack_from("<Q", page.data, 16)
        page = reader.read_page(child)
    bid, position, size, inflated, count, flags = struct.unpack_from("<QQHHHH", page.data, 0)
    assert (inflated, flags) == (size, 0) and count >= 1 and bid and position


def test_the_allocation_map_of_a_4k_file_covers_4072_bytes_of_bits_and_the_next_one_follows() -> None:
    store = PstFile(format=PstFormat.UNICODE_4K)
    message = store.add_folder("Inbox").add_message(PstMessage("Big", "body"))
    message.add_attachment(_attachment("big.bin", 17_500_000))
    raw = store.to_bytes()
    reader = PstReader(raw)

    pages = reader.read_amap_pages()
    assert len(pages) == 2
    assert len(pages[0].bits) == 4072
    assert _page_trailer(raw, FIRST_AMAP + AMAP_COVERAGE)[:3] == (0x84, 0x84, FIRST_AMAP + AMAP_COVERAGE)
    loaded = PstFile.load(raw).root.subfolders[0].messages[0]
    assert len(loaded.attachments[0].data) == 17_500_000


def test_a_4k_file_round_trips_messages_recipients_and_attachments() -> None:
    raw = _store(messages=3)
    inbox = PstFile.load(raw).root.subfolders[0]

    assert [message.subject for message in inbox.messages] == ["Message 0", "Message 1", "Message 2"]
    last = inbox.messages[-1]
    assert [recipient.email_address for recipient in last.recipients] == ["to@example.test"]
    assert last.attachments[0].data == _attachment("payload.bin", 5000).attach_data_binary


def test_a_4k_folder_with_more_messages_than_one_heap_block_holds_keeps_them_all() -> None:
    store = PstFile(format=PstFormat.UNICODE_4K)
    inbox = store.add_folder("Inbox")
    for index in range(1300):
        inbox.add_message(PstMessage(f"Message {index}", "b"))
    raw = store.to_bytes()

    loaded = PstFile.load(raw).root.subfolders[0]
    assert [message.subject for message in loaded.messages] == [f"Message {index}" for index in range(1300)]


def test_a_4k_heap_id_has_14_bits_for_the_allocation_and_13_for_the_block() -> None:
    # not what [MS-PST] says of the other formats: Outlook's repair tool, libpff and XstReader read 4K files so
    assert make_hid(2, 3, wide=True) == (2 << 19) | (3 << 5)
    assert HeapId((2 << 19) | (3 << 5)).split(wide=True) == (2, 3)
    assert make_hid(2, 3) == (2 << 16) | (3 << 5)
    assert HeapId((2 << 16) | (3 << 5)).split() == (2, 3)

    heap = HeapBuilder(0xBC, 65512)
    hids = [heap.allocate(b"x") for _ in range(0x3FFF + 1)]
    # the allocation index runs from 1 to 16383: the next allocation starts a second block
    assert hids[0x3FFE] == 0x3FFF << 5
    assert hids[0x3FFF] == (1 << 19) | (1 << 5)


def test_a_4k_heap_of_several_blocks_is_read_back() -> None:
    heap = HeapBuilder(0xBC, 65512)
    hids = [heap.allocate(bytes([index % 251 + 1])) for index in range(40_000)]
    parsed = HeapOnNode.parse_blocks(heap.build(), wide_hid=True)

    assert len(parsed.page_maps) == 3
    assert all(parsed.allocation_for_hid(HeapId(hid)) == bytes([index % 251 + 1]) for index, hid in enumerate(hids))


def test_a_4k_file_with_a_search_folder_keeps_restriction_sources_and_results() -> None:
    store = PstFile(format=PstFormat.UNICODE_4K)
    inbox = store.add_folder("Inbox")
    inbox.add_message(PstMessage("match", "needle"))
    inbox.add_message(PstMessage("miss", "other"))
    store.root.add_folder(
        SearchFolder("Matches", restriction=ContentRestriction("Body", "needle"), source_folders=[inbox])
    )

    loaded = PstFile.load(store.to_bytes())
    search = next(folder for folder in loaded.root.walk() if isinstance(folder, SearchFolder))
    assert [message.subject for message in search.search_results] == ["match"]
    assert [folder.name for folder in search.source_folders] == ["Inbox"]


@pytest.mark.parametrize("variant", [PstFormat.UNICODE, PstFormat.UNICODE_4K])
def test_the_unicode_formats_hold_the_same_content(variant: PstFormat) -> None:
    store = PstFile(format=variant)
    folder = store.add_folder("Inbox")
    message = folder.add_message(PstMessage("Árvíztűrő 日本語", "Törzs"))
    message.add_attachment(_attachment("a.bin", 300))
    loaded = PstFile.load(store.to_bytes()).root.subfolders[0].messages[0]

    assert loaded.subject == "Árvíztűrő 日本語"
    assert loaded.attachments[0].data == _attachment("a.bin", 300).attach_data_binary
