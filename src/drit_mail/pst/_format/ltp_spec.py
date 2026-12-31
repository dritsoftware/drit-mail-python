"""MS-PST heap-on-node, BTree-on-heap, property context and table context writers.

This module builds the byte layout that Outlook (and other readers such as libpff) expect:

* a heap-on-node (HN) is a sequence of NDB data blocks; the first has an ``HNHDR``, the others a page
  header, block 8 and every 128th block after it a bitmap header; every block ends with a page map,
* a BTree-on-heap (BTH) is a header allocation and one or more levels of allocations,
* a property context (PC) is a BTH of ``(property id, type, value or HNID)``,
* a table context (TC) is a ``TCINFO`` allocation, a row index BTH and a row matrix.

Values that do not fit an allocation (more than 3580 bytes) are handed to a :class:`SubnodeSink`; the
caller stores them as subnodes of the node that carries the heap.
"""

from __future__ import annotations

import struct
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from .core import HeapOnNode

MAX_ALLOCATION = 3580
#: the index of an allocation is 11 bits of a HID and starts at 1; a block that is full in this sense starts the next one
MAX_ALLOCATIONS_PER_BLOCK = 0x7FF
#: the 4K format has 14 bits for the allocation and 13 for the block (see ``HeapId.split``)
MAX_ALLOCATIONS_PER_WIDE_BLOCK = 0x3FFF
#: only the 4K format has blocks that are larger than this
_LARGEST_512_BYTE_PAGE_BLOCK = 0x2000
HN_SIGNATURE = 0xEC
CLIENT_TABLE = 0x7C
CLIENT_BTREE = 0xB5
CLIENT_PROPERTY = 0xBC

_LTP_NID_TYPE = 0x1F

#: Property types whose value is stored in the four bytes of the HNID itself (PC) or the row (TC).
_INLINE_PC = {0x0002: 2, 0x0003: 4, 0x0004: 4, 0x000A: 4, 0x000B: 1}
#: Fixed-size types and the number of bytes that a table row reserves for them.
_FIXED_SIZE = {
    0x0002: 2,
    0x0003: 4,
    0x0004: 4,
    0x0005: 8,
    0x0006: 8,
    0x0007: 8,
    0x000A: 4,
    0x000B: 1,
    0x0014: 8,
    0x0040: 8,
}


def is_fixed_size(property_type: int) -> bool:
    return property_type in _FIXED_SIZE


def _align2(value: int) -> int:
    return value + (value & 1)


def fill_level(free_bytes: int) -> int:
    """The 4-bit fill level of a heap block (MS-PST 2.3.1.2)."""
    limits = (3584, 2560, 2048, 1792, 1536, 1280, 1024, 768, 512, 256, 128, 64, 32, 16, 8)
    for level, limit in enumerate(limits):
        if free_bytes > limit:
            return level
    return 15


def make_hid(block_index: int, index: int, wide: bool = False) -> int:
    """A HID: 5 bits of type, then the allocation (from 1) and the block - 11 and 16 bits, in the 4K format 14 and 13."""
    shift = 19 if wide else 16
    if block_index >= 1 << (32 - shift):
        raise ValueError("a heap has too many blocks for its heap ids")
    return (block_index << shift) | (index << 5)


class SubnodeSink:
    """Collects the values that are stored as subnodes of a node, and gives them NIDs."""

    def __init__(self, first_index: int = 0x100) -> None:
        self._next = first_index
        self.payloads: dict[int, bytes] = {}

    def add(self, payload: bytes) -> int:
        nid = (self._next << 5) | _LTP_NID_TYPE
        self._next += 1
        self.payloads[nid] = payload
        return nid


@dataclass
class _Block:
    allocations: list[bytes] = field(default_factory=list)

    def used(self, header: int) -> int:
        end = header + sum(len(item) for item in self.allocations)
        return _align2(end) + 4 + 2 * (len(self.allocations) + 1)


class HeapBuilder:
    """Places allocations into heap blocks and serialises them."""

    def __init__(self, client_signature: int, capacity: int) -> None:
        self.client_signature = client_signature
        self.capacity = capacity
        self.wide = capacity > _LARGEST_512_BYTE_PAGE_BLOCK
        self.max_allocations = MAX_ALLOCATIONS_PER_WIDE_BLOCK if self.wide else MAX_ALLOCATIONS_PER_BLOCK
        self._blocks: list[_Block] = [_Block()]
        self.user_root = 0

    @staticmethod
    def _header_size(block_index: int) -> int:
        if block_index == 0:
            return 12
        if block_index >= 8 and (block_index - 8) % 128 == 0:
            return 66
        return 2

    def allocate(self, data: bytes) -> int:
        if not data or len(data) > MAX_ALLOCATION:
            raise ValueError("a heap allocation holds 1 to 3580 bytes")
        block = self._blocks[-1]
        index = len(self._blocks) - 1
        trial = _Block([*block.allocations, data])
        if trial.used(self._header_size(index)) > self.capacity or len(block.allocations) >= self.max_allocations:
            block = _Block()
            self._blocks.append(block)
            index += 1
            if _Block([data]).used(self._header_size(index)) > self.capacity:
                raise ValueError("allocation does not fit a heap block")
        block.allocations.append(data)
        return make_hid(index, len(block.allocations), self.wide)

    def replace(self, hid: int, data: bytes) -> None:
        """Replace an allocation by one of the same size (used to fill in a reserved header)."""
        shift = 19 if self.wide else 16
        block_index, index = hid >> shift, (hid >> 5) & self.max_allocations
        current = self._blocks[block_index].allocations[index - 1]
        if len(current) != len(data):
            raise ValueError("a replacement keeps the size of the allocation")
        self._blocks[block_index].allocations[index - 1] = data

    def _serialise_block(self, index: int, block: _Block) -> tuple[bytes, int]:
        header = self._header_size(index)
        raw = bytearray(header)
        offsets = []
        for item in block.allocations:
            offsets.append(len(raw))
            raw.extend(item)
        offsets.append(len(raw))
        while len(raw) % 2:
            raw.append(0)
        page_map = len(raw)
        raw.extend(struct.pack("<HH", len(block.allocations), 0))
        for offset in offsets:
            raw.extend(struct.pack("<H", offset))
        free = self.capacity - len(raw)
        return bytes(raw), page_map * 65536 + fill_level(free)

    def build(self) -> list[bytes]:
        blocks: list[bytearray] = []
        levels: list[int] = []
        for index, block in enumerate(self._blocks):
            raw, packed = self._serialise_block(index, block)
            blocks.append(bytearray(raw))
            levels.append(packed & 0xFFFF)
            struct.pack_into("<H", blocks[-1], 0, packed >> 16)
        first_levels = 0
        for index in range(min(8, len(levels))):
            first_levels |= levels[index] << (4 * index)
        blocks[0][2] = HN_SIGNATURE
        blocks[0][3] = self.client_signature
        struct.pack_into("<II", blocks[0], 4, self.user_root, first_levels)
        for index in range(8, len(blocks), 128):
            for relative in range(min(128, len(blocks) - index)):
                position = 2 + (relative // 2)
                nibble = levels[index + relative]
                if relative % 2:
                    blocks[index][position] |= nibble << 4
                else:
                    blocks[index][position] |= nibble
        return [bytes(block) for block in blocks]


def _build_bth(
    heap: HeapBuilder,
    key_size: int,
    entry_size: int,
    records: Sequence[tuple[bytes, bytes]],
    header_hid: int | None = None,
) -> int:
    """Write a BTH into ``heap`` and return the HID of its header (the header is allocated first when not given)."""
    if header_hid is None:
        header_hid = heap.allocate(bytes(8))
    root = 0
    levels = 0
    if records:
        record_size = key_size + entry_size
        per_leaf = max(1, MAX_ALLOCATION // record_size)
        leaves = [records[i : i + per_leaf] for i in range(0, len(records), per_leaf)]
        children = [(leaf[0][0], heap.allocate(b"".join(key + data for key, data in leaf))) for leaf in leaves]
        per_index = max(1, MAX_ALLOCATION // (key_size + 4))
        while len(children) > 1:
            levels += 1
            groups = [children[i : i + per_index] for i in range(0, len(children), per_index)]
            children = [
                (group[0][0], heap.allocate(b"".join(key + struct.pack("<I", hid) for key, hid in group)))
                for group in groups
            ]
        root = children[0][1]
    heap.replace(header_hid, struct.pack("<BBBBI", CLIENT_BTREE, key_size, entry_size, levels, root))
    return header_hid


@dataclass(frozen=True)
class PcProperty:
    property_id: int
    property_type: int
    data: bytes


def _hnid_for(heap: HeapBuilder, sink: SubnodeSink, data: bytes) -> int:
    if not data:
        return 0
    if len(data) <= MAX_ALLOCATION:
        return heap.allocate(data)
    return sink.add(data)


def build_property_context(properties: Sequence[PcProperty], capacity: int, sink: SubnodeSink) -> list[bytes]:
    """The data blocks of a property context for ``properties`` (sorted by property id)."""
    heap = HeapBuilder(CLIENT_PROPERTY, capacity)
    header_hid = heap.allocate(bytes(8))  # the BTH header is the first allocation, as in Outlook's files
    seen: set[int] = set()
    records: list[tuple[bytes, bytes]] = []
    for item in sorted(properties, key=lambda value: value.property_id):
        if item.property_id in seen:
            raise ValueError(f"property 0x{item.property_id:04X} is in the context twice")
        seen.add(item.property_id)
        size = _INLINE_PC.get(item.property_type)
        if size is not None:
            if len(item.data) != size:
                raise ValueError(f"property 0x{item.property_id:04X} has the wrong size for its type")
            hnid = int.from_bytes(item.data.ljust(4, b"\0"), "little")
        else:
            hnid = _hnid_for(heap, sink, item.data)
        records.append((struct.pack("<H", item.property_id), struct.pack("<HI", item.property_type, hnid)))
    heap.user_root = _build_bth(heap, 2, 6, records, header_hid)
    return heap.build()


@dataclass(frozen=True)
class TcColumn:
    property_id: int
    property_type: int


def _column_size(property_type: int) -> int:
    return _FIXED_SIZE.get(property_type, 4)


def _place_columns(
    columns: Sequence[TcColumn], positions: Mapping[int, tuple[int, int]]
) -> tuple[dict[int, int], dict[int, int], int, int, int]:
    """Offsets and existence bits of the columns, and where the groups of 8/4, 2 and 1 byte values end.

    A row holds the values of 8 and 4 bytes first, then those of 2 and of 1 byte ([MS-PST] 2.3.4.4).
    """
    sizes = {column.property_id: _column_size(column.property_type) for column in columns}
    offsets = {pid: positions[pid][0] for pid, size in sizes.items() if size >= 4 and pid in positions}
    position = max((offset + sizes[pid] for pid, offset in offsets.items()), default=0)
    for size in (8, 4):
        for column in columns:
            if sizes[column.property_id] == size and column.property_id not in offsets:
                offsets[column.property_id] = position
                position += size
    ends = [position]
    for size in (2, 1):
        # the small columns of a template stay in its order; they move when wider columns are added
        group = sorted(
            (column.property_id for column in columns if sizes[column.property_id] == size),
            key=lambda pid: (pid not in positions, positions.get(pid, (0, 0))[0], pid),
        )
        for pid in group:
            offsets[pid] = position
            position += size
        ends.append(position)
    bits = {pid: positions[pid][1] for pid in sizes if pid in positions}
    free = (bit for bit in range(len(sizes) + len(positions)) if bit not in bits.values())
    for column in columns:
        if column.property_id not in bits:
            bits[column.property_id] = next(free)
    return offsets, bits, ends[0], ends[1], ends[2]


# A contents table of a 4K store keeps the values of two columns in heaps of their own: subnodes of the table, with
# the client signature 0xA5. A cell of such a column is a HID in that heap, not in the heap of the table. [MS-PST]
# does not describe the 4K format; this is what Outlook writes.
CLIENT_COLUMN_VALUES = 0xA5
SIDE_HEAP_COLUMNS_4K = {0x3013: 0x521, 0x0042: 0x541}  # column property id -> subnode of the table


def build_table_context(
    columns: Sequence[TcColumn],
    rows: Sequence[tuple[int, Mapping[int, bytes]]],
    capacity: int,
    sink: SubnodeSink,
    *,
    ansi: bool = False,
    positions: Mapping[int, tuple[int, int]] | None = None,
    ansi_row_index_size: int = 2,
    column_heaps: Mapping[int, HeapBuilder] | None = None,
) -> list[bytes]:
    """The data blocks of a table context.

    ``columns`` must contain ``0x67F2`` (row id) and ``0x67F3`` (row version) as ``PtypInteger32``;
    ``rows`` is ``(row id, {property id: encoded value})``: a column without a value is not present in
    that row.  The rows are written in row id order.

    ``positions`` gives ``(offset, existence bit)`` for the columns of a table template; they keep them and
    the other columns follow. ``ansi_row_index_size`` is the size of the row number in the row index of an
    ANSI file: 2, but 4 in the two tombstone tables. ``column_heaps`` names columns whose values go into a heap
    of their own (see :data:`SIDE_HEAP_COLUMNS_4K`); the caller stores those heaps as subnodes of the table.
    """
    ordered = sorted(columns, key=lambda column: (column.property_id, column.property_type))
    by_id = {column.property_id: column for column in ordered}
    if 0x67F2 not in by_id or 0x67F3 not in by_id:
        raise ValueError("a table needs the row id and row version columns")
    offsets, bits, end_4b, end_2b, end_1b = _place_columns(ordered, positions or {0x67F2: (0, 0), 0x67F3: (4, 1)})
    ceb_size = (max(bits.values()) + 8) // 8
    row_size = end_1b + ceb_size

    heap = HeapBuilder(CLIENT_TABLE, capacity)
    sorted_rows = sorted(rows, key=lambda row: row[0])
    row_bytes: list[bytes] = []
    for row_id, values in sorted_rows:
        raw = bytearray(row_size)
        ceb = bytearray(ceb_size)
        struct.pack_into("<I", raw, 0, row_id)
        ceb[bits[0x67F2] // 8] |= 0x80 >> (bits[0x67F2] % 8)
        for column in ordered:
            if column.property_id == 0x67F2:
                continue
            data = values.get(column.property_id)
            if column.property_id == 0x67F3 and data is None:
                data = struct.pack("<i", 0)
            if data is None:
                continue
            offset = offsets[column.property_id]
            size = _column_size(column.property_type)
            if column.property_type in _FIXED_SIZE:
                if len(data) != size:
                    raise ValueError(f"cell 0x{column.property_id:04X} has the wrong size")
                raw[offset : offset + size] = data
            else:
                side = (column_heaps or {}).get(column.property_id)
                if side is not None and 0 < len(data) <= MAX_ALLOCATION:
                    struct.pack_into("<I", raw, offset, side.allocate(data))
                else:
                    struct.pack_into("<I", raw, offset, _hnid_for(heap, sink, data))
            bit = bits[column.property_id]
            ceb[bit // 8] |= 0x80 >> (bit % 8)
        raw[end_1b : end_1b + ceb_size] = ceb
        row_bytes.append(bytes(raw))

    index_entry = ansi_row_index_size if ansi else 4
    index_records = [
        (struct.pack("<I", row_id), struct.pack("<H" if index_entry == 2 else "<I", position))
        for position, (row_id, _values) in enumerate(sorted_rows)
    ]
    index_hid = _build_bth(heap, 4, index_entry, index_records)

    rows_hnid = 0
    if row_bytes:
        flat = b"".join(row_bytes)
        if len(flat) <= MAX_ALLOCATION:
            rows_hnid = heap.allocate(flat)
        else:
            per_block = max(1, capacity // row_size)
            parts = []
            for start in range(0, len(row_bytes), per_block):
                chunk = b"".join(row_bytes[start : start + per_block])
                parts.append(chunk if start + per_block >= len(row_bytes) else chunk.ljust(capacity, b"\0"))
            rows_hnid = sink.add(b"".join(parts))

    info = bytearray(
        struct.pack(
            "<BBHHHHIII",
            CLIENT_TABLE,
            len(ordered),
            end_4b,
            end_2b,
            end_1b,
            row_size,
            index_hid,
            rows_hnid,
            0,
        )
    )
    for column in ordered:
        info.extend(
            struct.pack(
                "<HHHBB",
                column.property_type,
                column.property_id,
                offsets[column.property_id],
                _column_size(column.property_type),
                bits[column.property_id],
            )
        )
    heap.user_root = heap.allocate(bytes(info))
    return heap.build()


def read_bth_records(heap: HeapOnNode, header_hid: int) -> list[tuple[bytes, bytes]]:
    """Every ``(key, data)`` record of the BTH whose header is the allocation ``header_hid``."""
    from .core import FormatError, HeapId

    header = heap.allocation_for_hid(HeapId(header_hid))
    if len(header) < 8:
        raise FormatError("BTH header is truncated")
    kind, key_size, entry_size, levels, root = struct.unpack_from("<BBBBI", header)
    if kind != CLIENT_BTREE:
        raise FormatError(f"invalid BTH signature 0x{kind:02X}")
    if key_size == 0 or entry_size == 0:
        raise FormatError("BTH has an empty key or entry size")
    result: list[tuple[bytes, bytes]] = []

    def walk(hid: int, level: int) -> None:
        data = heap.allocation_for_hid(HeapId(hid))
        if level == 0:
            record = key_size + entry_size
            if len(data) % record:
                raise FormatError("BTH leaf holds a partial record")
            for offset in range(0, len(data), record):
                result.append((data[offset : offset + key_size], data[offset + key_size : offset + record]))
            return
        record = key_size + 4
        if len(data) % record:
            raise FormatError("BTH index node holds a partial record")
        for offset in range(0, len(data), record):
            walk(struct.unpack_from("<I", data, offset + key_size)[0], level - 1)

    if root:
        walk(root, levels)
    return result
