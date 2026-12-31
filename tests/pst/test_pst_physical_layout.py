import struct

import pytest

from drit_mail.pst._format import (
    AllocationMapPage,
    BlockTrailer,
    BthHeader,
    FormatError,
    HeapId,
    HeapOnNode,
    NamedProperty,
    NamedPropertyMap,
    NameId,
    NdbConfiguration,
    NidType,
    NodeId,
    PageTrailer,
    PstAllocationError,
    PstAllocator,
    PstFormat,
    PstHeader,
    PstReader,
    PstWriter,
    TableColumnDescriptor,
    TableContextInfo,
    TableRow,
    block_signature,
    crc32,
)


def make_header(fmt: PstFormat) -> bytes:
    size = 512 if fmt is PstFormat.ANSI else 568
    raw = bytearray(size)
    struct.pack_into(
        "<IIHHHBBII",
        raw,
        0,
        0x4E444221,
        0,
        0x4D53,
        {PstFormat.ANSI: 0x0F, PstFormat.UNICODE: 0x17, PstFormat.UNICODE_4K: 0x24}[fmt],
        19,
        1,
        1,
        0,
        0,
    )
    if fmt is PstFormat.ANSI:
        struct.pack_into("<I", raw, 24, 0x1234)
    else:
        struct.pack_into("<Q", raw, 516, 0x1234)
    parsed = PstHeader.parse(bytes(raw))
    return parsed.to_bytes()


def test_all_physical_variants_and_header_crc_round_trip():
    for fmt in PstFormat:
        encoded = make_header(fmt)
        parsed = PstHeader.parse(encoded)
        assert parsed.format is fmt
        assert parsed.client_signature == "SM"
        assert parsed.to_bytes() == encoded
        assert parsed.common.crc_partial == crc32(encoded, 8, 471)
        if fmt is not PstFormat.ANSI:
            assert parsed.crc_full == crc32(encoded, 8, 516)


def test_allocation_map_tracks_64_byte_slots_from_the_most_significant_bit():
    # the first slot of a byte is its top bit: ANSI and Unicode files alike
    for fmt, start in ((PstFormat.ANSI, 4), (PstFormat.UNICODE, 0)):
        page = bytearray(512)
        page[start] = 0b10100000
        amap = AllocationMapPage.from_page(bytes(page), fmt)
        assert amap.is_allocated(0) and not amap.is_allocated(1) and amap.is_allocated(2)
        assert amap.byte_range(0, 2) == (0, 191)
        assert amap.to_page_data()[start] == 0b10100000


def test_variant_constants_match_dotnet_ndb_configuration():
    assert NdbConfiguration.for_format(PstFormat.ANSI).page_size == 512
    assert NdbConfiguration.for_format(PstFormat.UNICODE).bbt_entry_size == 24
    assert NdbConfiguration.for_format(PstFormat.UNICODE_4K).page_size == 4096
    assert NdbConfiguration.for_format(PstFormat.UNICODE_4K).block_trailer_size == 24


def test_node_and_heap_bit_fields_are_wire_compatible():
    node = NodeId.create(4, 17)
    assert node.nid_type == 4 and node.nid_index == 17
    hid = HeapId.create(index=7, block_index=3)
    assert hid.index == 7 and hid.block_index == 3 and hid.type == 0
    assert block_signature(0x100000004, 0x200) == block_signature(4, 0x200)


def test_nameid_bucket_and_named_property_identity_are_stable():
    name_id = NameId(0x20, True, 2, 9)
    assert NameId.parse(name_id.to_bytes()) == name_id
    assert name_id.bucket == ((0x20 ^ ((2 << 1) | 1)) % 251)
    first = NamedProperty("00020328-0000-0000-c000-000000000046", "X-Test", True, "fixture:message-1")
    second = NamedProperty("00020328-0000-0000-c000-000000000046", "X-Test", True, "fixture:message-2")
    mapping = NamedPropertyMap()
    assert mapping.add(first) == mapping.add(first)
    assert mapping.add(first) == mapping.add(second)
    name_id = mapping.name_id(first)
    restored = NamedPropertyMap.from_streams(mapping.guid_stream(), mapping.entry_stream(), mapping.string_stream())
    assert restored.get(first) == name_id.property_id
    assert name_id.guid_index == 1


def test_nameid_uses_n_bit_zero_and_guid_bits_one_through_fifteen():
    encoded = NameId(0x12345678, True, 7, 3).to_bytes()
    assert encoded[4:6] == struct.pack("<H", (7 << 1) | 1)
    assert NameId.parse(encoded).guid_index == 7
    assert NameId.parse(encoded).is_string


def test_unicode_root_is_written_at_the_unicode_header_offset():
    raw = bytearray(make_header(PstFormat.UNICODE))
    struct.pack_into("<Q", raw, 32, 0x100000004)
    struct.pack_into("<I", raw, 40, 0xAABBCCDD)
    struct.pack_into("<Q", raw, 180 + 4, 0x123456789)
    struct.pack_into("<I", raw, 44 + 5 * 4, 0xCAFEBABE)
    parsed = PstHeader.parse(bytes(raw))
    assert parsed.root["file_eof"] == 0x123456789
    round_trip = PstHeader.parse(parsed.to_bytes())
    assert round_trip.root["file_eof"] == 0x123456789
    assert round_trip.bid_next_p == 0x100000004
    assert round_trip.unique == 0xAABBCCDD
    assert round_trip.nid_counters[5] == 0xCAFEBABE


def test_header_only_reader_has_no_structural_diagnostics():
    from drit_mail.pst._format import PstReader

    reader = PstReader(make_header(PstFormat.UNICODE))
    assert reader.bbt_entries() == ()
    assert reader.nbt_entries() == ()
    assert reader.diagnostics() == ()


def test_bth_and_heap_page_map_parse():
    # HN header, one allocation containing a BTH header and one record.
    data = bytearray(64)
    struct.pack_into("<HBBII", data, 0, 44, 0xEC, 0xBC, 0, 0x11110000)
    struct.pack_into("<BBBBI", data, 12, 0xB5, 2, 6, 0, 0x11110000)
    struct.pack_into("<HHHH", data, 44, 1, 0, 12, 28)
    data[20:28] = b"\x01\x00value!"
    heap = HeapOnNode.parse(bytes(data))
    assert heap.header.signature == 0xEC
    assert heap.page_maps[0].allocation_count == 1
    assert heap.bth().key_size == 2
    assert BthHeader.parse(data[12:20]).record_size == 8


def test_table_context_columns_and_cell_existence_bits():
    data = bytearray(30)
    struct.pack_into("<BBHHHHIII", data, 0, 0x7C, 1, 3, 3, 3, 4, 0, 0, 0)
    data[22:30] = TableColumnDescriptor(0x1001, 0x0003, 0, 2, 0).to_bytes()
    info = TableContextInfo.parse(bytes(data))
    row = TableRow(info)
    row.set_cell_exists(0x1001)
    assert row.cell_exists(0x1001)
    assert info.cell_existence_bytes == 1


def test_allocator_reuses_released_ranges_and_resizes_in_place():
    allocator = PstAllocator(PstFormat.UNICODE)
    page = allocator.allocate_page()
    allocator.release_page(page.offset)
    assert allocator.allocate_page().offset == page.offset
    first = allocator.allocate_block(100)
    second = allocator.allocate_block(100)
    allocator.release(first.offset)
    reused = allocator.allocate_block(100)
    assert reused.offset == first.offset
    resized = allocator.resize(second.offset, 200)
    assert resized.offset == second.offset
    assert resized.aligned_size >= 200
    assert all(value.offset != first.offset for value in allocator.allocated_pages)


def test_writer_is_deterministic_and_updates_header_bbt_and_nbt():
    writer = PstWriter(PstFormat.UNICODE)
    bid = writer.allocate_block(b"message")
    writer.add_nbt_entry(NodeId.create(NidType.NORMAL_MESSAGE, 1).value, bid)
    first = writer.to_bytes()
    second = writer.to_bytes()
    assert first == second
    reader = PstReader(first)
    assert reader.header.root["file_eof"] == len(first)
    assert reader.bbt_entries()[0].reference.block_id == bid
    assert reader.nbt_entries()[0].block_id == bid
    assert reader.diagnostics() == ()


def test_trailers_round_trip_for_all_formats():
    for fmt in PstFormat:
        writer = PstWriter(fmt)
        bid = writer.allocate_block(b"payload")
        raw = writer.to_bytes()
        reader = PstReader(raw)
        entry = reader.bbt_entries()[0]
        block_trailer = reader.read_block_trailer(entry)
        assert (
            BlockTrailer.from_bytes(
                block_trailer.to_bytes(), width=block_trailer.width, trailer_size=block_trailer.size
            )
            == block_trailer
        )
        page = reader.read_page(reader.header.root["bbt_position"])
        assert (
            PageTrailer.from_bytes(
                page.trailer.to_bytes(), width=page.trailer.width, trailer_size=page.trailer.trailer_size
            )
            == page.trailer
        )
        assert entry.reference.block_id == bid
        assert reader.diagnostics() == ()


def test_writer_rejects_malformed_mutation_state():
    writer = PstWriter(PstFormat.ANSI)
    bid = writer.allocate_block(b"payload")
    writer.add_nbt_entry(NodeId.create(NidType.NORMAL_MESSAGE, 1).value, bid)
    writer.blocks[bid].position += 1
    with pytest.raises(FormatError):
        writer.to_bytes()
    with pytest.raises(PstAllocationError):
        writer.release_block(bid)
