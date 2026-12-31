"""The sample structures printed in the MS-PST specification, read by this library.

The dumps in ``tests/fixtures/pst_samples`` are the sample dumps of MS-PST (offset, sixteen bytes, text).
"""

from __future__ import annotations

import struct
from pathlib import Path

from drit_mail.pst._format import (
    HeapOnNode,
    NidType,
    NodeId,
    PstFormat,
    PstHeader,
    PstWriter,
    TableContextInfo,
    block_signature,
    crc32,
)
from drit_mail.pst._format.ltp_writer import NdbHeapWriter
from drit_mail.pst.real import _read_spec_table
from tests.support.pst_tables import HIERARCHY_COLUMNS

SAMPLES = Path(__file__).resolve().parents[1] / "fixtures" / "pst_samples"


def dump(name: str) -> tuple[int, bytes]:
    """``(file offset of the first byte, bytes)`` of a hex dump."""
    lines = [line for line in (SAMPLES / f"{name}.txt").read_text(encoding="utf-8-sig").splitlines() if line.strip()]
    data = b"".join(bytes.fromhex(line[16 : line.index("*")].replace("-", " ")) for line in lines)
    return int(lines[0][:16], 16), data


def block_of(name: str) -> tuple[int, int, bytes]:
    """The block of a dump that ends with a Unicode block trailer: ``(block id, position, data)``; the trailer is checked."""
    position, raw = dump(name)
    size, signature, crc, block_id = struct.unpack_from("<HHIQ", raw, len(raw) - 16)
    data = raw[:size]
    assert signature == block_signature(block_id, position)
    assert crc == crc32(data)
    return block_id, position, data


def heap_writer_holding(block_id: int, data: bytes) -> NdbHeapWriter:
    writer = PstWriter.create(PstFormat.UNICODE)
    writer.allocate_block(data, block_id=block_id)
    return NdbHeapWriter(writer)


# -------------------------------------------------------------------- header
PADDED_HEADER = 568  # the dump ends after dwCRCFull (528 bytes); what follows is reserved


def test_the_sample_header_is_read() -> None:
    _, raw = dump("SampleHeader")
    header = PstHeader.parse(raw.ljust(PADDED_HEADER, b"\0"))
    assert header.format is PstFormat.UNICODE
    assert header.common.client_signature == "SM"
    assert header.bid_next_p == 596
    assert header.bid_next_b == 5172
    assert header.unique == 69
    assert header.crc_full == 533890006
    assert header.crc_full == crc32(raw[8 : 8 + 516])
    assert header.common.crc_partial == crc32(raw[8 : 8 + 471])
    assert len(header.nid_counters) == 32
    assert [NodeId(header.nid_counters[i]).nid_type for i in (0, 2, 4)] == [
        NidType.HID,
        NidType.NORMAL_MESSAGE,
        NidType.NORMAL_FOLDER,
    ]
    expected_root = {
        "orphans": 0,
        "file_eof": 10429440,
        "amap_last": 10175488,
        "amap_free": 1241664,
        "pmap_free": 0,
        "nbt_bid": 587,
        "nbt_position": 9458176,
        "bbt_bid": 595,
        "bbt_position": 9439744,
        "amap_valid": 2,
    }
    for key, value in expected_root.items():
        assert header.root[key] == value, key
    assert raw[512] == 0x80  # bSentinel
    assert header.crypt_method == 1


def test_the_sample_header_is_written_back_byte_for_byte() -> None:
    _, raw = dump("SampleHeader")
    header = PstHeader.parse(raw.ljust(PADDED_HEADER, b"\0"))
    assert header.to_bytes()[:528] == raw


# ------------------------------------------------------------- table context
def sample_table() -> tuple[HeapOnNode, TableContextInfo]:
    _, raw = dump("SampleTC")
    heap = HeapOnNode.parse(raw)
    return heap, TableContextInfo.parse(heap.allocation_for_hid(heap.header.user_root))


def test_the_heap_of_the_sample_table_is_read() -> None:
    heap, _ = sample_table()
    assert heap.header.signature == 0xEC
    assert heap.header.client_signature == 0x7C
    assert heap.header.user_root.value == 0x40
    assert heap.header.heap_page_map_offset == 444
    assert (heap.page_maps[0].allocation_count, heap.page_maps[0].free_count) == (7, 0)


def test_the_columns_of_the_sample_table_are_read() -> None:
    _, info = sample_table()
    assert (info.signature, info.column_count) == (0x7C, 13)
    assert (info.row_index.value, info.rows.value, info.index.value) == (32, 128, 0)
    assert info.row_offsets == (52, 52, 53, 55)
    found = {
        column.property_id: (
            column.property_id,
            column.property_type,
            column.data_offset,
            column.data_size,
            column.existence_bit,
        )
        for column in info.columns
    }
    assert found == {column[0]: column for column in HIERARCHY_COLUMNS}


def test_the_rows_of_the_sample_table_are_read() -> None:
    _, raw = dump("SampleTC")
    table = _read_spec_table((raw,), {}, PstFormat.UNICODE, None)
    rows = {row.row_id: row for row in table.rows}
    assert sorted(rows) == [0x2223, 0x8022, 0x8042]
    # row 0, 1 and 2 of the row matrix
    ordered = [rows[0x8022], rows[0x8042], rows[0x2223]]

    def value(row, property_id):
        for key, item in row.properties.items():
            tag = getattr(key, "property_id", None)
            if tag == property_id or key == {
                0x3001: "DisplayName",
                0x3602: "ContentCount",
                0x3603: "ContentUnreadCount",
                0x360A: "Subfolders",
                0x3613: "ContainerClass",
            }.get(property_id):
                return item
        return None

    assert [value(row, 0x3602) for row in ordered] == [0, 0, 0]
    assert [value(row, 0x3603) for row in ordered] == [0, 0, 0]
    assert [bool(value(row, 0x360A)) for row in ordered] == [True, False, False]
    assert value(ordered[0], 0x3613) is None
    names = [value(row, 0x3001) for row in ordered]
    assert all(isinstance(name, str) and name for name in names)
    assert ordered[0].existence == b"\xfc\x00"


# ----------------------------------------------------- data and subnode trees
def test_the_sample_subnode_block_lists_its_subnode() -> None:
    block_id, _, data = block_of("SampleSLBLOCK")
    assert len(data) == 32
    references = heap_writer_holding(block_id, data)._parse_subnode_references(block_id)
    assert references == ((0x817F, 0x1380, 0),)


def test_the_sample_data_tree_lists_its_data_blocks() -> None:
    block_id, _, data = block_of("SampleDataTree")
    assert (data[0], data[1]) == (1, 1)  # XBLOCK
    block_ids, total = heap_writer_holding(block_id, data)._parse_index(block_id & ~1, 1)
    assert len(block_ids) == 53
    assert total == 0x69C49
    assert block_ids[:3] == (0x15C, 0x164, 0x168)


def test_a_changed_header_is_written_with_new_checksums() -> None:
    _, raw = dump("SampleHeader")
    header = PstHeader.parse(raw.ljust(PADDED_HEADER, b"\0"))
    header.root["file_eof"] += 512
    written = header.to_bytes()
    actual = PstHeader.parse(written)
    assert actual.root["file_eof"] == 10429440 + 512
    assert actual.crc_full == crc32(written[8 : 8 + 516]) != 533890006
    assert actual.common.crc_partial == crc32(written[8 : 8 + 471])
