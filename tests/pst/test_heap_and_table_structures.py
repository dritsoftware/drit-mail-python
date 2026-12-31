"""The small structures of a heap-on-node and a table context: what is written is what is read."""

from __future__ import annotations

import struct

from drit_mail.pst._format import HeapOnNode, TableColumnDescriptor, TableContextInfo, TableRow
from drit_mail.pst._format.core import HeapId, HeapNodeId
from drit_mail.pst._format.ltp_spec import HeapBuilder
from tests.support.pst_tables import HIERARCHY_COLUMNS


def hierarchy_info() -> TableContextInfo:
    columns = tuple(TableColumnDescriptor(*column) for column in HIERARCHY_COLUMNS)
    return TableContextInfo(len(columns), (52, 52, 53, 55), HeapId(32), HeapNodeId(128), HeapId(20), columns, 0x7C)


def test_the_page_map_of_a_heap_block_gives_the_offsets_of_its_allocations() -> None:
    builder = HeapBuilder(0xBC, 8176)
    sizes = (8, 88, 16, 16, 24, 24, 24, 24)
    hids = [builder.allocate(bytes([number + 1]) * size) for number, size in enumerate(sizes)]
    builder.user_root = hids[0]
    heap = HeapOnNode.parse(builder.build()[0])
    page_map = heap.page_maps[0]
    assert (page_map.allocation_count, page_map.free_count) == (8, 0)
    assert page_map.allocations == (12, 20, 108, 124, 140, 164, 188, 212, 236)
    assert heap.header.heap_page_map_offset == 0xEC
    for number, (hid, size) in enumerate(zip(hids, sizes)):
        assert heap.allocation_for_hid(HeapId(hid)) == bytes([number + 1]) * size


def test_a_further_heap_block_starts_with_the_offset_of_its_page_map() -> None:
    builder = HeapBuilder(0xBC, 8176)
    hids = [builder.allocate(bytes([number]) * 3000) for number in range(1, 4)]
    builder.user_root = hids[0]
    blocks = builder.build()
    assert len(blocks) == 2
    assert struct.unpack_from("<H", blocks[1])[0] == 2 + 3000
    heap = HeapOnNode.parse_blocks(blocks)
    assert heap.page_map_offsets[1] == 2 + 3000
    assert heap.allocation_for_hid(HeapId(hids[2])) == bytes([3]) * 3000


def test_a_column_descriptor_survives_writing_and_reading() -> None:
    column = TableColumnDescriptor(0x0E30, 0x0102, 20, 4, 6)
    data = column.to_bytes()
    assert len(data) == 8
    assert TableColumnDescriptor.parse(data) == column


def test_a_table_description_survives_writing_and_reading() -> None:
    info = hierarchy_info()
    actual = TableContextInfo.parse(info.to_bytes())
    assert actual == info
    assert (actual.signature, actual.column_count) == (0x7C, 13)
    assert (actual.index.value, actual.row_index.value, actual.rows.value) == (20, 32, 128)
    assert actual.row_offsets == (52, 52, 53, 55)


def test_a_new_table_row_has_only_its_row_id_and_version() -> None:
    row = TableRow(hierarchy_info())
    assert len(row.existence) == 2
    assert [column for column, *_ in HIERARCHY_COLUMNS if row.cell_exists(column)] == [0x67F2, 0x67F3]
    row.set_cell_exists(0x3001)
    assert row.cell_exists(0x3001)
    row.set_cell_exists(0x3001, False)
    assert not row.cell_exists(0x3001)
