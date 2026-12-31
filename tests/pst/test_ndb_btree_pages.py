"""The block and node B-tree pages of the three file formats: what is written to a page is what is read from it."""

from __future__ import annotations

import pytest

from drit_mail.pst._format import (
    BbtEntry,
    BlockReference,
    NbtEntry,
    NidType,
    NodeId,
    PstFormat,
    PstReader,
    PstWriter,
    block_signature,
    crc32,
)

FORMATS = [PstFormat.ANSI, PstFormat.UNICODE, PstFormat.UNICODE_4K]
# (entry size, entries that fit one page) of the leaf pages
BBT_SHAPE = {PstFormat.ANSI: (12, 41), PstFormat.UNICODE: (24, 20), PstFormat.UNICODE_4K: (24, 169)}
NBT_SHAPE = {PstFormat.ANSI: (16, 31), PstFormat.UNICODE: (32, 15), PstFormat.UNICODE_4K: (32, 126)}
PAGE_BBT, PAGE_NBT = 0x80, 0x81


def assert_trailer(reader: PstReader, page, page_type: int) -> None:
    assert page.trailer.page_type == page_type
    assert page.trailer.page_type_repeat == page_type
    assert page.trailer.signature == block_signature(page.trailer.block_id, page.offset)
    assert page.trailer.crc == crc32(reader.data[page.offset : page.offset + reader.config.trailer_offset])


@pytest.mark.parametrize("fmt", FORMATS)
def test_a_block_page_gives_back_the_entries_that_were_written(fmt: PstFormat) -> None:
    writer = PstWriter.create(fmt)
    writer.allocate_block(size=156, block_id=4, reference_count=5)
    writer.allocate_block(size=276, block_id=8, reference_count=6)
    reader = PstReader(writer.to_bytes())
    page, entries = reader.read_bbt_page(reader.header.root["bbt_position"])
    assert_trailer(reader, page, PAGE_BBT)
    entry_size, maximum = BBT_SHAPE[fmt]
    assert (page.entry_count, page.max_entries, page.entry_size, page.level) == (2, maximum, entry_size, 0)
    by_id = {entry.reference.block_id: entry for entry in entries}
    assert (by_id[4].size, by_id[4].reference_count) == (156, 5)
    assert (by_id[8].size, by_id[8].reference_count) == (276, 6)
    written = {entry.reference.block_id: entry.reference.position for entry in writer.bbt_entries}
    assert {bid: entry.reference.position for bid, entry in by_id.items()} == written


@pytest.mark.parametrize("fmt", FORMATS)
def test_a_node_page_gives_back_the_entries_that_were_written(fmt: PstFormat) -> None:
    writer = PstWriter.create(fmt)
    writer.allocate_block(b"first", block_id=0xAC)
    writer.allocate_block(b"second", block_id=0xE0)
    writer.add_nbt_entry(0x21, 0xAC)
    writer.add_nbt_entry(0x61, 0xE0)
    reader = PstReader(writer.to_bytes())
    page, entries = reader.read_nbt_page(reader.header.root["nbt_position"])
    assert_trailer(reader, page, PAGE_NBT)
    entry_size, maximum = NBT_SHAPE[fmt]
    assert (page.entry_count, page.max_entries, page.entry_size, page.level) == (2, maximum, entry_size, 0)
    assert [(e.nid, e.block_id, e.subnode_block_id, e.parent_nid) for e in entries] == [
        (0x21, 0xAC, 0, 0),
        (0x61, 0xE0, 0, 0),
    ]


@pytest.mark.parametrize("fmt", FORMATS)
def test_more_blocks_than_a_page_holds_are_indexed_by_a_higher_page(fmt: PstFormat) -> None:
    writer = PstWriter.create(fmt)
    count = BBT_SHAPE[fmt][1] * 2 + 3
    block_ids = [writer.allocate_block(b"x") for _ in range(count)]
    reader = PstReader(writer.to_bytes())
    root, children = reader.read_bbt_intermediate_page(reader.header.root["bbt_position"])
    assert_trailer(reader, root, PAGE_BBT)
    assert root.level == 1
    assert root.entry_count == len(children) == 3
    assert root.entry_size == (12 if fmt is PstFormat.ANSI else 24)
    for child in children:
        leaf, entries = reader.read_bbt_page(child.child_position)
        assert leaf.level == 0
        assert leaf.trailer.block_id == child.child_bid
        assert entries[0].reference.block_id == child.key
    assert [entry.reference.block_id for entry in reader.bbt_entries()] == sorted(block_ids)


@pytest.mark.parametrize("fmt", FORMATS)
def test_blocks_and_nodes_survive_writing_and_reading_the_file(fmt: PstFormat) -> None:
    value = bytes(range(1, 9))
    writer = PstWriter.create(fmt)
    first, second = writer.allocate_block(value), writer.allocate_block(value)
    third = writer.allocate_block(value)
    writer.add_nbt_entry(int(NodeId.create(NidType.INTERNAL, 0x400)), first)
    writer.add_nbt_entry(int(NodeId.create(NidType.INTERNAL, 0x401)), second)
    writer.add_nbt_entry(int(NodeId.create(NidType.NORMAL_FOLDER, 0x400)), third)
    data = writer.to_bytes()
    loaded = PstWriter.from_bytes(data)
    assert len(loaded.bbt_entries) == len(writer.bbt_entries)
    assert len(loaded.nbt_entries) == len(writer.nbt_entries)
    reader = PstReader(data)
    entries = {entry.reference.block_id: entry for entry in reader.bbt_entries()}
    assert reader.read_block(entries[first]) == value


def test_a_node_entry_names_its_node_and_kind() -> None:
    entry = NbtEntry(nid=0x122, block_id=0x64, subnode_block_id=0, parent_nid=0x122)
    assert str(entry) == "NID: 0x122 (NID_TYPE_NORMAL_FOLDER)"


def test_a_block_entry_names_its_block_and_position() -> None:
    assert str(BbtEntry(BlockReference(0x4, 18944, 8), 156, 0)) == "Page BID: 0x4, IB: 18944"


def test_the_signature_of_a_block_comes_from_its_id_and_position() -> None:
    assert block_signature(0x4, 19456) == 0x4C04


@pytest.mark.parametrize("size", [128, 156])
def test_a_block_with_its_trailer_is_rounded_up_to_64_bytes(size: int) -> None:
    assert BbtEntry(BlockReference(0x4, 0, 8), size, 0).aligned_size == 192
