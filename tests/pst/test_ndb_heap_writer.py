import struct

import pytest

from drit_mail.pst._format import (
    FormatError,
    LtpProperty,
    MultiBlockPropertyContext,
    NdbHeapWriter,
    NidType,
    NodeId,
    PstFormat,
    PstReader,
    PstWriter,
)


def make_context(count: int) -> MultiBlockPropertyContext:
    return MultiBlockPropertyContext(LtpProperty(index, 3, bytes([index & 0xFF]) * 6) for index in range(1, count + 1))


def test_ndb_heap_allocation_reference_round_trip_and_trailers():
    writer = PstWriter(PstFormat.UNICODE)
    nid = NodeId.create(NidType.NORMAL_MESSAGE, 17)
    reference = NdbHeapWriter(writer).write(nid, make_context(5))

    raw = writer.to_bytes()
    reader = PstReader(raw)
    nbt = next(entry for entry in reader.nbt_entries() if entry.nid == int(nid))
    bbt = {entry.reference.block_id: entry for entry in reader.bbt_entries()}
    assert nbt.block_id == reference.data_bid
    assert reference.data_bid in bbt
    assert all(bid in bbt for bid in reference.data_bids + reference.index_bids)
    assert reader.read_block_trailer(bbt[reference.data_bid]).block_id == reference.data_bid
    assert reader.diagnostics() == ()

    restored = PstWriter.from_bytes(raw)
    restored_context = NdbHeapWriter(restored).read(nid)
    assert restored_context.values() == make_context(5).values()


def test_ndb_heap_read_modify_write_reuses_hn_bids():
    writer = PstWriter()
    heap = NdbHeapWriter(writer)
    nid = NodeId.create(NidType.NORMAL_MESSAGE, 18)
    first = heap.write(nid, make_context(5))
    offsets = {bid: writer.blocks[bid].position for bid in first.data_bids}

    changed = make_context(5)
    changed.set(LtpProperty(5, 3, b"change"))
    second = heap.write(nid, changed)

    assert second.data_bids == first.data_bids
    assert second.index_bids == first.index_bids
    assert {bid: writer.blocks[bid].position for bid in second.data_bids} == offsets
    assert heap.read(nid).get(5, 3) == LtpProperty(5, 3, b"change")
    assert PstReader(writer.to_bytes()).diagnostics() == ()


def test_ndb_heap_reuses_released_physical_range_when_context_grows_again():
    writer = PstWriter()
    heap = NdbHeapWriter(writer)
    nid = NodeId.create(NidType.NORMAL_MESSAGE, 19)
    first = heap.write(nid, make_context(5))
    released_position = writer.blocks[first.data_bids[-1]].position
    heap.write(nid, make_context(1))
    grown = heap.write(nid, make_context(5))

    assert writer.blocks[grown.data_bids[-1]].position == released_position
    assert PstReader(writer.to_bytes()).diagnostics() == ()


def test_ndb_heap_emits_xxblock_for_large_hn_context():
    writer = PstWriter(PstFormat.UNICODE)
    nid = NodeId.create(NidType.NORMAL_MESSAGE, 20)
    reference = NdbHeapWriter(writer).write(nid, make_context(2044))

    assert reference.level == 2
    assert len(reference.index_bids) == 3
    assert len(reference.data_bids) == 1022
    raw = writer.to_bytes()
    restored = PstWriter.from_bytes(raw)
    assert NdbHeapWriter(restored).read(nid).values() == make_context(2044).values()
    assert PstReader(raw).diagnostics() == ()


def test_ndb_heap_writes_si_sl_subnode_references():
    writer = PstWriter()
    heap = NdbHeapWriter(writer)
    parent = NodeId.create(NidType.NORMAL_MESSAGE, 23)
    children = {NodeId.create(NidType.LTP, index): make_context(1) for index in range(1, 342)}
    refs = heap.write_subnodes(parent, children)
    parent_entry = next(entry for entry in writer.nbt_entries if entry.nid == int(parent))
    assert parent_entry.subnode_block_id
    assert writer.blocks[parent_entry.subnode_block_id].data[1] == 1
    child = next(iter(refs))
    assert heap.read_subnode(parent, child).values() == make_context(1).values()
    assert PstReader(writer.to_bytes()).diagnostics() == ()


def test_ndb_heap_rejects_missing_data_bid_and_index_cycle():
    writer = PstWriter()
    heap = NdbHeapWriter(writer)
    nid = NodeId.create(NidType.NORMAL_MESSAGE, 21)
    reference = heap.write(nid, make_context(5))
    index = writer.blocks[reference.data_bid].data
    struct.pack_into("<Q", index, 8, 0x1000000000000000)
    with pytest.raises(FormatError, match="missing from the BBT"):
        heap.read(nid)

    large_writer = PstWriter()
    large_heap = NdbHeapWriter(large_writer)
    large_nid = NodeId.create(NidType.NORMAL_MESSAGE, 22)
    large_reference = large_heap.write(large_nid, make_context(2044))
    struct.pack_into("<Q", large_writer.blocks[large_reference.data_bid].data, 8, large_reference.data_bid)
    with pytest.raises(FormatError, match="type or level|cycle|itself"):
        large_heap.read(large_nid)
