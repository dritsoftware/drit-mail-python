from __future__ import annotations

import pytest

from drit_mail.pst._format import (
    DensityListPageEntry,
    FormatError,
    NidType,
    NodeId,
    PMapPage,
    PstFormat,
    PstReader,
    PstWriter,
)


@pytest.mark.parametrize("format", list(PstFormat))
def test_large_store_allocates_multiple_amap_pages_and_metadata(format: PstFormat) -> None:
    writer = PstWriter(format)
    for _ in range(50):
        writer.allocate_block(bytes(8000))
    raw = writer.to_bytes()
    reader = PstReader(raw)

    if format is PstFormat.UNICODE_4K:
        assert len(writer.allocator.amap_pages) == 1
    else:
        assert len(writer.allocator.amap_pages) >= 2
    assert len(reader.read_amap_pages()) == len(writer.allocator.amap_pages)
    assert writer.allocator.density_list.count == len(writer.allocator.amap_pages)
    assert writer.allocator.fmap_pages
    assert writer.header.root["amap_last"] == writer.allocator.amap_pages[-1].base_offset


def test_density_and_pmap_wire_values_are_bounded_and_reversible() -> None:
    entry = DensityListPageEntry(123, 456)
    assert DensityListPageEntry.from_value(entry.value) == entry
    page = PMapPage()
    start, count = page.allocate(3)
    assert (start, count) == (0, 3)
    page.release(start + 1)
    assert page.free_count == page.slot_count - 2
    assert PMapPage.from_bytes(page.to_bytes()).bits == page.bits


@pytest.mark.parametrize("format", list(PstFormat))
def test_intermediate_bbt_and_nbt_pages_are_readable(format: PstFormat) -> None:
    writer = PstWriter(format)
    for index in range(500):
        bid = writer.allocate_block(b"x")
        writer.add_nbt_entry(NodeId.create(NidType.NORMAL_MESSAGE, index + 1).value, bid)
    reader = PstReader(writer.to_bytes())

    for kind in ("bbt", "nbt"):
        pages = reader.btree_pages(kind)
        assert any(reader.read_page(position).level > 0 for position in pages)
        for position in pages:
            page, children = reader.read_intermediate_page(position, kind=kind)
            if page.level:
                assert children
                assert all(child.child_position % reader.config.page_size == 0 for child in children)


def test_page_reclamation_and_block_reuse_after_mutation() -> None:
    writer = PstWriter(PstFormat.UNICODE)
    records: list[tuple[int, int]] = []
    for index in range(50):
        bid = writer.allocate_block(bytes(8000))
        nid = NodeId.create(NidType.NORMAL_MESSAGE, index + 1).value
        writer.add_nbt_entry(nid, bid)
        records.append((nid, bid))
    first = writer.to_bytes()
    old_pages = tuple(writer._page_positions["bbt"])
    old_offset = writer.blocks[records[0][1]].position
    for nid, bid in records:
        writer.remove_nbt_entry(nid)
        writer.release_block(bid)
    replacement = writer.allocate_block(bytes(8000))
    assert writer.blocks[replacement].position == old_offset
    second = writer.to_bytes()
    assert len(second) <= len(first)
    assert len(writer._page_positions["bbt"]) <= len(old_pages)
    assert PstReader(second).bbt_entries()


def test_malformed_allocator_state_is_rejected_before_serialization() -> None:
    writer = PstWriter(PstFormat.UNICODE)
    bid = writer.allocate_block(b"payload")
    writer.blocks[bid].position += 1
    with pytest.raises(FormatError, match="aligned|allocator"):
        writer.to_bytes()


def test_repeated_serialization_is_byte_deterministic() -> None:
    writer = PstWriter(PstFormat.UNICODE)
    for index in range(30):
        bid = writer.allocate_block(f"value-{index}".encode())
        writer.add_nbt_entry(NodeId.create(NidType.NORMAL_MESSAGE, index + 1).value, bid)
    first = writer.to_bytes()
    assert writer.to_bytes() == first
