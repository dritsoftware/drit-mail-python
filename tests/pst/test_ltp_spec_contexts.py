"""Heap-on-node, property context and table context as [MS-PST] 2.3 lays them out."""

from __future__ import annotations

import struct

import pytest

from drit_mail.pst._format.core import HeapId, HeapOnNode, TableContextInfo
from drit_mail.pst._format.ltp_spec import (
    CLIENT_PROPERTY,
    CLIENT_TABLE,
    MAX_ALLOCATION,
    HeapBuilder,
    PcProperty,
    SubnodeSink,
    TcColumn,
    build_property_context,
    build_table_context,
    read_bth_records,
)

CAPACITY = 8176  # a 8192-byte block less its 16-byte trailer
INT32, STRING, BINARY = 0x0003, 0x001F, 0x0102


def test_heap_allocations_get_hids_that_name_their_block_and_index() -> None:
    heap = HeapBuilder(CLIENT_PROPERTY, CAPACITY)
    first = heap.allocate(b"abc")
    second = heap.allocate(b"defgh")
    blocks = heap.build()
    parsed = HeapOnNode.parse_blocks(blocks)

    assert (first, second) == (0x20, 0x40)
    assert blocks[0][2] == 0xEC and blocks[0][3] == CLIENT_PROPERTY
    # an allocation is stored exactly as given (no padding byte), the page map is aligned to two bytes
    assert parsed.allocation_for_hid(HeapId(first)) == b"abc"
    assert parsed.allocation_for_hid(HeapId(second)) == b"defgh"


def test_a_heap_that_outgrows_one_block_continues_in_the_next_block() -> None:
    heap = HeapBuilder(CLIENT_PROPERTY, 1024)
    hids = [heap.allocate(bytes([index]) * 500) for index in range(5)]
    blocks = heap.build()
    parsed = HeapOnNode.parse_blocks(blocks)

    assert len(blocks) > 1
    assert len({hid >> 16 for hid in hids}) == len(blocks)
    for index, hid in enumerate(hids):
        assert parsed.allocation_for_hid(HeapId(hid)) == bytes([index]) * 500
    assert all(len(block) <= 1024 for block in blocks)


def test_an_allocation_over_the_heap_limit_is_refused() -> None:
    heap = HeapBuilder(CLIENT_PROPERTY, CAPACITY)

    heap.allocate(bytes(MAX_ALLOCATION))
    with pytest.raises(ValueError):
        heap.allocate(bytes(MAX_ALLOCATION + 1))


def test_property_context_stores_small_values_inline_and_large_ones_in_subnodes() -> None:
    sink = SubnodeSink()
    big = b"B" * 5000
    blocks = build_property_context(
        [
            PcProperty(0x0E07, INT32, struct.pack("<i", 7)),
            PcProperty(0x0037, STRING, "Subject".encode("utf-16-le")),
            PcProperty(0x1013, BINARY, big),
        ],
        CAPACITY,
        sink,
    )
    parsed = HeapOnNode.parse_blocks(blocks)
    records = {
        struct.unpack("<H", key)[0]: struct.unpack("<HI", value) for key, value in read_bth_records(parsed, 0x20)
    }

    # sorted by id; the integer is the value itself, the string an allocation, the big binary a subnode
    assert list(records) == [0x0037, 0x0E07, 0x1013]
    assert records[0x0E07] == (INT32, 7)
    assert parsed.allocation_for_hid(HeapId(records[0x0037][1])) == "Subject".encode("utf-16-le")
    subnode_nid = records[0x1013][1]
    assert subnode_nid & 0x1F == 0x1F and subnode_nid >> 5 >= 0x100
    assert sink.payloads[subnode_nid] == big


def test_a_property_in_a_property_context_twice_is_refused() -> None:
    with pytest.raises(ValueError):
        build_property_context(
            [PcProperty(0x0E07, INT32, bytes(4)), PcProperty(0x0E07, INT32, bytes(4))],
            CAPACITY,
            SubnodeSink(),
        )


def test_table_context_rows_are_found_by_row_id_and_keep_their_existence_bits() -> None:
    columns = [
        TcColumn(0x67F2, INT32),
        TcColumn(0x67F3, INT32),
        TcColumn(0x0E07, INT32),
        TcColumn(0x0037, STRING),
        TcColumn(0x3004, 0x000B),
    ]
    rows = [
        (
            0x200024,
            {0x67F2: struct.pack("<I", 0x200024), 0x67F3: bytes(4), 0x0E07: struct.pack("<i", 1), 0x0037: b"s\x00"},
        ),
        (0x200044, {0x67F2: struct.pack("<I", 0x200044), 0x67F3: bytes(4), 0x3004: b"\x01"}),
    ]
    blocks = build_table_context(columns, rows, CAPACITY, SubnodeSink())
    parsed = HeapOnNode.parse_blocks(blocks)
    info = TableContextInfo.parse(parsed.allocation_for_hid(parsed.header.user_root))

    assert blocks[0][3] == CLIENT_TABLE
    tags = [(column.property_id << 16) | column.property_type for column in info.columns]
    assert tags == sorted(tags)  # the column descriptors are sorted by property tag
    assert {0x67F2, 0x67F3} <= {column.property_id for column in info.columns}
    index = {
        struct.unpack("<I", key)[0]: struct.unpack("<I", value)[0]
        for key, value in read_bth_records(parsed, info.row_index.value)
    }
    assert sorted(index) == [0x200024, 0x200044]
    matrix = parsed.allocation_for_hid(HeapId(info.rows.value))
    assert len(matrix) == 2 * info.row_size

    def exists(row_number: int, property_id: int) -> bool:
        column = next(item for item in info.columns if item.property_id == property_id)
        ceb = matrix[(row_number + 1) * info.row_size - info.cell_existence_bytes : (row_number + 1) * info.row_size]
        return bool(ceb[column.existence_bit // 8] & (0x80 >> (column.existence_bit % 8)))

    assert exists(0, 0x0E07) and exists(0, 0x0037) and not exists(0, 0x3004)
    assert exists(1, 0x3004) and not exists(1, 0x0E07)


def test_table_rows_that_do_not_fit_the_heap_go_into_a_subnode_in_whole_rows_and_the_row_index_gets_levels() -> None:
    columns = [TcColumn(0x67F2, INT32), TcColumn(0x67F3, INT32), TcColumn(0x0E07, INT32)]
    rows = [
        (
            0x20024 + index * 0x20,
            {0x67F2: struct.pack("<I", 0x20024 + index * 0x20), 0x67F3: bytes(4), 0x0E07: struct.pack("<i", index)},
        )
        for index in range(900)
    ]
    sink = SubnodeSink()
    blocks = build_table_context(columns, rows, CAPACITY, sink)
    parsed = HeapOnNode.parse_blocks(blocks)
    info = TableContextInfo.parse(parsed.allocation_for_hid(parsed.header.user_root))

    # the matrix is a subnode: its HNID is a node id (type 0x1F), not a heap id
    assert info.rows.value & 0x1F == 0x1F
    payload = sink.payloads[info.rows.value]
    # whole rows per block: the first block is padded to the block size instead of splitting a row
    per_block = CAPACITY // info.row_size
    assert len(payload) == CAPACITY + (900 - per_block) * info.row_size
    # 900 index records are more than one heap allocation holds: the row index has an intermediate level
    header = parsed.allocation_for_hid(HeapId(info.row_index.value))
    assert header[3] >= 1
    records = read_bth_records(parsed, info.row_index.value)
    assert [struct.unpack("<I", key)[0] for key, _ in records] == [row_id for row_id, _ in rows]
