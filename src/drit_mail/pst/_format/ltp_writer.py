"""Real HN/LTP property-context serialization and NDB persistence helpers.

The property-context primitives emit HN/BTH layouts.  ``NdbHeapWriter`` connects
multi-block HN values to the Stage A allocator/writer using real data BIDs,
XBLOCK/XXBLOCK index blocks, and NBT entries without claiming full mailbox
persistence.
"""

from __future__ import annotations

import struct
from collections.abc import Iterable, Mapping
from dataclasses import dataclass

from .core import (
    BlockId,
    BthHeader,
    FormatError,
    HeapClientSignature,
    HeapId,
    HeapOnNode,
    HeapOnNodeHeader,
    HeapPageMap,
    NbtEntry,
    NodeId,
    PropertyRecord,
    PstAllocationError,
    PstFormat,
    PstWriter,
)


@dataclass(frozen=True)
class LtpProperty:
    property_id: int
    property_type: int
    value_or_hnid: bytes

    def to_record(self) -> PropertyRecord:
        if not 0 <= self.property_id <= 0xFFFF:
            raise ValueError("property_id must fit in uint16")
        if not 0 <= self.property_type <= 0xFFFF:
            raise ValueError("property_type must fit in uint16")
        if len(self.value_or_hnid) != 6:
            raise ValueError("single-block property records require six value bytes")
        return PropertyRecord(self.property_id, self.property_type, self.value_or_hnid)


class SingleBlockPropertyContext:
    """Mutable single-block HN property context with real wire serialization."""

    HN_SIZE = 64
    HN_PAGE_MAP_OFFSET = 44
    HN_DATA_OFFSET = 12
    HN_DATA_LIMIT = 44

    def __init__(self, properties: Iterable[LtpProperty] = (), *, real_layout: bool = False) -> None:
        self._properties: dict[tuple[int, int], LtpProperty] = {}
        self.real_layout = real_layout
        for property_value in properties:
            self.set(property_value)

    def set(self, value: LtpProperty) -> None:
        value.to_record()
        self._properties[(value.property_id, value.property_type)] = value

    def remove(self, property_id: int, property_type: int) -> bool:
        return self._properties.pop((property_id, property_type), None) is not None

    def get(self, property_id: int, property_type: int) -> LtpProperty | None:
        return self._properties.get((property_id, property_type))

    def values(self) -> tuple[LtpProperty, ...]:
        return tuple(self._properties[key] for key in sorted(self._properties))

    def _to_bytes(self, block_index: int) -> bytes:
        values = self.values()
        key_size = 2 if self.real_layout else 4
        record_size = 8 if self.real_layout else 10
        data_end = self.HN_DATA_OFFSET + BthHeader.SIZE + len(values) * record_size
        if data_end > self.HN_DATA_LIMIT:
            raise FormatError("property context requires multi-block HN serialization")
        raw = bytearray(self.HN_SIZE)
        root = HeapId.create(index=1, block_index=block_index).value
        struct.pack_into(
            "<HBBII",
            raw,
            0,
            self.HN_PAGE_MAP_OFFSET,
            HeapOnNodeHeader.SIGNATURE,
            HeapClientSignature.PROPERTY_CONTEXT,
            root,
            0,
        )
        struct.pack_into(
            "<BBBBI",
            raw,
            self.HN_DATA_OFFSET,
            HeapClientSignature.BTREE,
            key_size,
            6,
            0,
            root,
        )
        position = self.HN_DATA_OFFSET + BthHeader.SIZE
        for value in values:
            record = value.to_record()
            if self.real_layout:
                struct.pack_into("<HH", raw, position, record.property_id, record.property_type)
                raw[position + 4 : position + 8] = record.value_or_hnid[:4]
            else:
                struct.pack_into("<HH", raw, position, record.property_id, record.property_type)
                raw[position + 4 : position + 10] = record.value_or_hnid
            position += record_size
        struct.pack_into("<HHHH", raw, self.HN_PAGE_MAP_OFFSET, 1, 0, self.HN_DATA_OFFSET, data_end)
        return bytes(raw)

    def to_bytes(self) -> bytes:
        return self._to_bytes(0)

    @classmethod
    def from_bytes(cls, data: bytes) -> SingleBlockPropertyContext:
        if len(data) != cls.HN_SIZE:
            raise FormatError("single-block property context must be exactly 64 bytes")
        heap = HeapOnNode.parse(data)
        if heap.header.client_signature != HeapClientSignature.PROPERTY_CONTEXT:
            raise FormatError("HN client signature is not a property context")
        real_layout = heap.bth().key_size == 2 and heap.bth().entry_size == 6
        context = cls(real_layout=real_layout)
        for record in heap.property_records():
            context.set(LtpProperty(record.property_id, record.property_type, record.value_or_hnid))
        return context

    def to_property_records(self) -> tuple[PropertyRecord, ...]:
        return tuple(value.to_record() for value in self.values())


class MultiBlockPropertyContext(SingleBlockPropertyContext):
    """Split a property context across real HN-sized blocks.

    Each block carries its own HN header/page map and uses the block index in its
    root HID. The resulting block tuple is suitable for NDB block allocation; it
    intentionally does not concatenate blocks into a fake single node stream.
    """

    RECORD_CAPACITY = 2

    def to_blocks(self) -> tuple[bytes, ...]:
        values = self.values()
        if not values:
            return (self._to_bytes(0),)
        blocks: list[bytes] = []
        capacity = 3 if self.real_layout else self.RECORD_CAPACITY
        for block_index in range(0, len(values), capacity):
            block = SingleBlockPropertyContext(
                values[block_index : block_index + capacity], real_layout=self.real_layout
            )
            blocks.append(block._to_bytes(len(blocks)))
        return tuple(blocks)

    @classmethod
    def from_blocks(cls, blocks: Iterable[bytes]) -> MultiBlockPropertyContext:
        materialized = tuple(blocks)
        if not materialized:
            raise FormatError("multi-block property context requires at least one block")
        result = cls(real_layout=HeapOnNode.parse(materialized[0]).bth().key_size == 2)
        for index, data in enumerate(materialized):
            context = SingleBlockPropertyContext.from_bytes(data)
            for value in context.values():
                result.set(value)
            expected = HeapId.create(index=1, block_index=index).value
            if HeapOnNode.parse(data).header.user_root.value != expected:
                raise FormatError("HN block root HID does not match its block index")
        return result


@dataclass(frozen=True)
class NdbHeapReference:
    """The physical NDB references for one serialized HN property context.

    ``data_bids`` are normal data BIDs containing the individual 64-byte HN
    blocks.  ``index_bids`` are internal BIDs for the XBLOCK (level 1) or the
    XXBLOCK and its XBLOCK children (level 2).  ``data_bid`` is the BID stored
    in the owning NBT entry.
    """

    nid: int
    data_bid: int
    data_bids: tuple[int, ...]
    index_bids: tuple[int, ...]
    level: int
    total_bytes: int
    parent_nid: int = 0
    subnode_bid: int = 0

    @property
    def block_ids(self) -> tuple[int, ...]:
        return self.data_bids + self.index_bids


class NdbHeapWriter:
    """Persist :class:`MultiBlockPropertyContext` through the real NDB writer.

    The class intentionally implements only the HN data path: HN blocks are
    allocated by :class:`PstAllocator` through :class:`PstWriter`, and a real
    XBLOCK or XXBLOCK indexes those data BIDs.  It does not attempt to create a
    complete Outlook mailbox or table hierarchy.
    """

    _XBLOCK_TYPE = 0x01
    _XBLOCK_LEVEL = 0x01
    _XXBLOCK_LEVEL = 0x02

    def __init__(self, writer: PstWriter) -> None:
        self.writer = writer
        self.config = writer.config
        self._width = 4 if writer.format.value == "ansi" else 8
        self._max_index_entries = (self.config.max_block_size - self.config.block_trailer_size - 8) // self._width
        if self._max_index_entries < 1:
            raise FormatError("NDB configuration cannot encode an XBLOCK")

    @staticmethod
    def _nid_value(nid: int | NodeId) -> int:
        value = int(nid) if isinstance(nid, NodeId) else nid
        if not isinstance(value, int) or not 0 <= value <= 0xFFFFFFFF:
            raise ValueError("NID must fit an unsigned 32-bit field")
        return value

    def _bid_bytes(self, bid: int) -> bytes:
        if not isinstance(bid, int) or bid < 0 or bid >= (1 << (8 * self._width)):
            raise FormatError("BID is outside the selected NDB width")
        return bid.to_bytes(self._width, "little")

    def _new_internal_block(self, payload: bytes) -> int:
        bid = self.writer._new_bid(internal=True)
        self.writer.allocate_block(payload, block_id=bid)
        self.writer.blocks[bid].reference_count = 1
        return bid

    def _serialize_index(self, level: int, bids: Iterable[int], total_bytes: int) -> bytes:
        values = tuple(bids)
        if not values or len(values) > 0xFFFF:
            raise FormatError("XBLOCK/XXBLOCK entry count is outside uint16 range")
        if len(values) > self._max_index_entries:
            raise FormatError("XBLOCK/XXBLOCK entry count exceeds NDB capacity")
        if not 0 <= total_bytes <= 0xFFFFFFFF:
            raise FormatError("XBLOCK total byte count is outside uint32 range")
        raw = bytearray(struct.pack("<BBHI", self._XBLOCK_TYPE, level, len(values), total_bytes))
        for bid in values:
            raw.extend(self._bid_bytes(bid))
        if len(raw) > self.config.max_block_size:
            raise FormatError("XBLOCK/XXBLOCK payload exceeds NDB maximum block size")
        return bytes(raw)

    def _parse_index(self, bid: int, expected_level: int) -> tuple[tuple[int, ...], int]:
        if bid not in self.writer.blocks:
            raise FormatError(f"index BID 0x{bid:X} is missing from the BBT")
        if not BlockId(bid, self._width).is_internal:
            raise FormatError(f"index BID 0x{bid:X} is not an internal BID")
        payload = bytes(self.writer.blocks[bid].data)
        if len(payload) < 8:
            raise FormatError("truncated XBLOCK/XXBLOCK header")
        block_type, level, count, total = struct.unpack_from("<BBHI", payload)
        if block_type != self._XBLOCK_TYPE or level != expected_level:
            raise FormatError("invalid XBLOCK/XXBLOCK type or level")
        if count == 0 or count > self._max_index_entries:
            raise FormatError("XBLOCK/XXBLOCK count is outside the NDB range")
        end = 8 + count * self._width
        if end != len(payload):
            raise FormatError("XBLOCK/XXBLOCK payload has an invalid BID array length")
        values = tuple(
            int.from_bytes(payload[offset : offset + self._width], "little") & ~1
            for offset in range(8, end, self._width)
        )
        if len(set(values)) != len(values):
            raise FormatError("XBLOCK/XXBLOCK contains duplicate BIDs")
        return values, total

    def _parse_x_chain(self, root_bid: int) -> tuple[tuple[int, ...], tuple[int, ...], int, int]:
        """Parse a property-context HN chain (whose leaves are 64-byte HN blocks)."""
        data_bids, index_bids, level, total = self._parse_x_chain_any(root_bid)
        for bid in data_bids:
            if len(self.writer.blocks[bid].data) != SingleBlockPropertyContext.HN_SIZE:
                raise FormatError("HN data BID has an invalid size")
        return data_bids, index_bids, level, total

    def _parse_x_chain_any(self, root_bid: int) -> tuple[tuple[int, ...], tuple[int, ...], int, int]:
        """Parse an XBLOCK/XXBLOCK chain without assuming a leaf size.

        Property values stored in a subnode are ordinary NDB payloads, not HN
        pages.  The old reader only accepted 64-byte leaves, which made valid
        binary/string/object values impossible to read back.
        """
        root_bid &= ~1
        if root_bid not in self.writer.blocks:
            raise FormatError(f"NDB root BID 0x{root_bid:X} is missing from the BBT")
        root = self.writer.blocks[root_bid]
        if not BlockId(root_bid, self._width).is_internal:
            return (root_bid,), (), 0, len(root.data)

        payload = bytes(root.data)
        if len(payload) < 2 or payload[0] != self._XBLOCK_TYPE:
            raise FormatError("invalid XBLOCK/XXBLOCK root type")
        root_level = payload[1]
        if root_level not in (self._XBLOCK_LEVEL, self._XXBLOCK_LEVEL):
            raise FormatError("invalid XBLOCK/XXBLOCK root level")
        first, first_total = self._parse_index(root_bid, root_level)
        if root_level == self._XBLOCK_LEVEL:
            return self._validate_data_bids(first, (root_bid,), first_total, expected_size=None)

        x_bids = first
        data_bids: list[int] = []
        index_bids = [root_bid]
        total = 0
        seen_x: set[int] = set()
        for x_bid in x_bids:
            if x_bid in seen_x:
                raise FormatError("cycle or duplicate XBLOCK in XXBLOCK chain")
            seen_x.add(x_bid)
            x_values, x_total = self._parse_index(x_bid, self._XBLOCK_LEVEL)
            if x_bid == root_bid:
                raise FormatError("XXBLOCK cannot reference itself as an XBLOCK")
            index_bids.append(x_bid)
            values, _, _, checked_total = self._validate_data_bids(
                x_values, (root_bid, *x_bids), x_total, expected_size=None
            )
            data_bids.extend(values)
            total += checked_total
        if total != first_total:
            raise FormatError("XXBLOCK total byte count does not match its XBLOCKs")
        return tuple(data_bids), tuple(index_bids), 2, total

    def _validate_data_bids(
        self,
        bids: Iterable[int],
        index_bids: Iterable[int],
        declared_total: int,
        *,
        expected_size: int | None = SingleBlockPropertyContext.HN_SIZE,
    ) -> tuple[tuple[int, ...], tuple[int, ...], int, int]:
        values = tuple(bids)
        total = 0
        index_set = set(index_bids)
        for bid in values:
            if bid in index_set:
                raise FormatError("XBLOCK chain contains an index-block cycle")
            if bid not in self.writer.blocks:
                raise FormatError(f"data BID 0x{bid:X} is missing from the BBT")
            if BlockId(bid, self._width).is_internal:
                raise FormatError(f"data BID 0x{bid:X} unexpectedly has the internal flag")
            payload_size = len(self.writer.blocks[bid].data)
            if expected_size is not None and payload_size != expected_size:
                raise FormatError("data BID has an invalid range or payload size")
            total += payload_size
        if total != declared_total:
            # Some programs write a total that ends inside the last block (padding after the data): the
            # data is the declared number of bytes. A total that is outside the blocks is damage.
            last = len(self.writer.blocks[values[-1]].data) if values else 0
            tolerated = (
                getattr(self.writer, "_external_input", False)
                and expected_size is None
                and values
                and total - last < declared_total < total
            )
            if not tolerated:
                raise FormatError("XBLOCK total byte count does not match HN data")
            total = declared_total
        return values, tuple(index_bids), 1, total

    def _reference_from_nbt(self, entry: NbtEntry) -> NdbHeapReference:
        block = self.writer.blocks.get(entry.block_id)
        if block is not None and block.data[2:4] == b"\xec\xbc":
            return NdbHeapReference(
                entry.nid,
                entry.block_id,
                (entry.block_id,),
                (),
                0,
                len(block.data),
                entry.parent_nid,
            )
        if getattr(self.writer, "_external_input", False):
            data_bids, index_bids, level, total = self._parse_x_chain_any(entry.block_id)
            return NdbHeapReference(entry.nid, entry.block_id, data_bids, index_bids, level, total, entry.parent_nid)
        data_bids, index_bids, level, total = self._parse_x_chain(entry.block_id)
        return NdbHeapReference(entry.nid, entry.block_id, data_bids, index_bids, level, total, entry.parent_nid)

    def reference(self, nid: int | NodeId) -> NdbHeapReference:
        value = self._nid_value(nid)
        try:
            entry = next(item for item in self.writer.nbt_entries if item.nid == value)
        except StopIteration as exc:
            raise PstAllocationError(f"unknown NID 0x{value:X}") from exc
        return self._reference_from_nbt(entry)

    def _context_from_external_block(self, data: bytes) -> MultiBlockPropertyContext:
        heap = HeapOnNode.parse(data)
        if heap.header.client_signature != HeapClientSignature.PROPERTY_CONTEXT:
            raise FormatError("external HN block is not a property context")
        result = MultiBlockPropertyContext(real_layout=heap.bth().key_size == 2)
        for record in heap.property_records():
            result.set(LtpProperty(record.property_id, record.property_type, record.value_or_hnid))
        return result

    @staticmethod
    def _external_page_allocations(
        blocks: tuple[bytes, ...],
    ) -> tuple[tuple[bytes, ...], ...]:
        if not blocks:
            raise FormatError("external HN requires at least one data block")
        header = HeapOnNodeHeader.parse(blocks[0])
        if header.signature != HeapOnNodeHeader.SIGNATURE:
            raise FormatError("external HN has an invalid header signature")
        pages: list[tuple[bytes, ...]] = []
        for block_index, data in enumerate(blocks):
            page_map_offset = header.heap_page_map_offset if block_index == 0 else struct.unpack_from("<H", data, 0)[0]
            if page_map_offset < (HeapOnNodeHeader.SIZE if block_index == 0 else 2):
                raise FormatError("external HN page-map offset precedes its header")
            page_map = HeapPageMap.parse(data, page_map_offset)
            pages.append(tuple(page_map.allocation(index, data) for index in range(page_map.allocation_count)))
        return tuple(pages)

    def _context_from_external_blocks(self, blocks: tuple[bytes, ...]) -> MultiBlockPropertyContext:
        header = HeapOnNodeHeader.parse(blocks[0])
        if header.client_signature != HeapClientSignature.PROPERTY_CONTEXT:
            raise FormatError("external HN blocks are not a property context")
        pages = self._external_page_allocations(blocks)
        if not pages or not pages[0]:
            raise FormatError("external HN has no BTH header allocation")
        bth = BthHeader.parse(pages[0][0])
        if bth.index_levels != 0:
            raise FormatError("external multi-block property BTH levels are unsupported")
        root_block, root_index = bth.root.split(self.config.format is PstFormat.UNICODE_4K)
        if root_block >= len(pages) or root_index == 0 or root_index > len(pages[root_block]):
            raise FormatError("external HN BTH root points outside its data blocks")
        root = pages[root_block][root_index - 1]
        record_size = bth.record_size
        if len(root) % record_size:
            raise FormatError("external HN BTH root has a partial record")
        result = MultiBlockPropertyContext(real_layout=bth.key_size == 2 and bth.entry_size == 6)
        for offset in range(0, len(root), record_size):
            key = root[offset : offset + bth.key_size]
            value = root[offset + bth.key_size : offset + record_size]
            if bth.key_size == 2 and bth.entry_size == 6:
                property_id = struct.unpack("<H", key)[0]
                property_type = struct.unpack("<H", value[:2])[0]
                payload = value[2:6] + b"\0\0"
            elif bth.key_size == 4 and bth.entry_size == 6:
                property_id, property_type = struct.unpack("<HH", key)
                payload = value
            else:
                raise FormatError("external property BTH has unsupported record layout")
            result.set(LtpProperty(property_id, property_type, payload))
        return result

    def read(self, nid: int | NodeId) -> MultiBlockPropertyContext:
        reference = self.reference(nid)
        blocks = tuple(bytes(self.writer.blocks[bid].data) for bid in reference.data_bids)
        if getattr(self.writer, "_external_input", False) and blocks:
            try:
                return self._context_from_external_blocks(blocks)
            except FormatError:
                try:
                    result = self._context_from_external_block(blocks[0])
                    for data in blocks[1:]:
                        if len(data) >= 4 and data[2:4] == b"\xec\xbc":
                            extra = self._context_from_external_block(data)
                            for value in extra.values():
                                result.set(value)
                    return result
                except FormatError:
                    pass
        if len(blocks) == 1 and len(blocks[0]) != SingleBlockPropertyContext.HN_SIZE:
            return self._context_from_external_block(blocks[0])
        return MultiBlockPropertyContext.from_blocks(blocks)

    def _allocate_data(self, blocks: tuple[bytes, ...], old: NdbHeapReference | None) -> tuple[int, ...]:
        old_bids = old.data_bids if old is not None else ()
        result: list[int] = []
        for index, payload in enumerate(blocks):
            if index < len(old_bids):
                bid = old_bids[index]
                self.writer.write_block(bid, payload)
            else:
                bid = self.writer.allocate_block(payload)
            self.writer.blocks[bid].reference_count = 1
            result.append(bid)
        return tuple(result)

    def _allocate_indexes(
        self, data_bids: tuple[int, ...], old: NdbHeapReference | None
    ) -> tuple[int, tuple[int, ...], int, int]:
        x_groups = tuple(
            data_bids[index : index + self._max_index_entries]
            for index in range(0, len(data_bids), self._max_index_entries)
        )
        level = 1 if len(x_groups) == 1 else 2
        old_indexes = old.index_bids if old is not None else ()
        if level == 1:
            payload = self._serialize_index(1, x_groups[0], len(data_bids) * SingleBlockPropertyContext.HN_SIZE)
            reused = old is not None and old.level == 1 and bool(old_indexes)
            root = old_indexes[0] if reused else self._new_internal_block(payload)
            if reused:
                if root not in self.writer.blocks or not BlockId(root, self._width).is_internal:
                    raise FormatError("cannot reuse an invalid XBLOCK BID")
                self.writer.write_block(root, payload)
            return root, (root,), 1, len(data_bids) * SingleBlockPropertyContext.HN_SIZE

        x_bids: list[int] = []
        for index, group in enumerate(x_groups):
            payload = self._serialize_index(1, group, len(group) * SingleBlockPropertyContext.HN_SIZE)
            if old is not None and old.level == 2 and index + 1 < len(old_indexes):
                x_bid = old_indexes[index + 1]
                self.writer.write_block(x_bid, payload)
            else:
                x_bid = self._new_internal_block(payload)
            x_bids.append(x_bid)
        total = len(data_bids) * SingleBlockPropertyContext.HN_SIZE
        payload = self._serialize_index(2, x_bids, total)
        if old is not None and old.level == 2:
            root = old_indexes[0]
            self.writer.write_block(root, payload)
        else:
            root = self._new_internal_block(payload)
        return root, (root, *x_bids), 2, total

    def write(
        self,
        nid: int | NodeId,
        context: MultiBlockPropertyContext,
        *,
        parent_nid: int | NodeId | None = None,
    ) -> NdbHeapReference:
        value = self._nid_value(nid)
        if not isinstance(context, MultiBlockPropertyContext):
            raise TypeError("context must be a MultiBlockPropertyContext")
        old: NdbHeapReference | None
        previous_entry = next((entry for entry in self.writer.nbt_entries if entry.nid == value), None)
        if previous_entry is not None and previous_entry.block_id == 0:
            old = None
        else:
            try:
                old = self.reference(value)
            except PstAllocationError:
                old = None
        blocks = context.to_blocks()
        data_bids = self._allocate_data(blocks, old)
        root, index_bids, level, total = self._allocate_indexes(data_bids, old)
        previous = next((entry for entry in self.writer.nbt_entries if entry.nid == value), None)
        parent = (
            self._nid_value(parent_nid)
            if parent_nid is not None
            else (previous.parent_nid if previous is not None else 0)
        )
        subnode_bid = previous.subnode_block_id if previous is not None else 0
        self.writer.add_nbt_entry(value, root, parent_nid=parent, subnode_block_id=subnode_bid)

        old_bids = set(old.block_ids) if old is not None else set()
        keep = set(data_bids) | set(index_bids)
        for bid in sorted(old_bids - keep):
            if bid in self.writer.blocks:
                self.writer.release_block(bid)
        return NdbHeapReference(value, root, data_bids, index_bids, level, total, parent)

    def _serialize_sl(self, entries: tuple[tuple[int, int, int], ...]) -> bytes:
        entry_size = 12 if self._width == 4 else 24
        header_size = 4 if self._width == 4 else 8
        capacity = (self.config.max_block_size - self.config.block_trailer_size - header_size) // entry_size
        if not entries or len(entries) > capacity:
            raise FormatError("SLBLOCK entry count exceeds NDB capacity")
        raw = bytearray(struct.pack("<BBH", 2, 0, len(entries)) + bytes(header_size - 4))
        for nid, data_bid, subnode_bid in entries:
            self.writer.note_nid(nid)
            if self._width == 4:
                raw.extend(struct.pack("<III", nid, data_bid, subnode_bid))
            else:
                raw.extend(struct.pack("<IIQQ", nid, 0, data_bid, subnode_bid))
        return bytes(raw)

    def _serialize_si(self, entries: tuple[tuple[int, int], ...]) -> bytes:
        entry_size = 8 if self._width == 4 else 16
        header_size = 4 if self._width == 4 else 8
        capacity = (self.config.max_block_size - self.config.block_trailer_size - header_size) // entry_size
        if not entries or len(entries) > capacity:
            raise FormatError("SIBLOCK entry count exceeds NDB capacity")
        raw = bytearray(struct.pack("<BBH", 2, 1, len(entries)) + bytes(header_size - 4))
        for nid, sl_bid in entries:
            if self._width == 4:
                raw.extend(struct.pack("<II", nid, sl_bid))
            else:
                raw.extend(struct.pack("<QQ", nid, sl_bid))
        return bytes(raw)

    def _parse_sl(self, bid: int) -> tuple[tuple[int, int, int], ...]:
        bid &= ~1
        if bid not in self.writer.blocks or not BlockId(bid, self._width).is_internal:
            raise FormatError("SLBLOCK BID is missing or not internal")
        payload = bytes(self.writer.blocks[bid].data)
        if len(payload) < 8:
            raise FormatError("truncated SLBLOCK")
        block_type, level, count, padding = struct.unpack_from("<BBHI", payload)
        del padding
        entry_size = 12 if self._width == 4 else 24
        if block_type != 2 or level != 0 or count == 0:
            raise FormatError("invalid SLBLOCK header")
        end = 8 + count * entry_size
        start = 8
        if end != len(payload) and self._width == 4 and 4 + count * entry_size == len(payload):
            start = 4
            end = start + count * entry_size
        if end != len(payload):
            raise FormatError("SLBLOCK entry array has an invalid range")
        result: list[tuple[int, int, int]] = []
        for offset in range(start, end, entry_size):
            if self._width == 4:
                nid, data_bid, subnode_bid = struct.unpack_from("<III", payload, offset)
            else:
                nid, _, data_bid, subnode_bid = struct.unpack_from("<IIQQ", payload, offset)
            result.append((nid, data_bid & ~1, subnode_bid & ~1))
        if len({entry[0] for entry in result}) != len(result):
            raise FormatError("SLBLOCK contains duplicate NIDs")
        return tuple(result)

    def _parse_subnode_references(self, root_bid: int) -> tuple[tuple[int, int, int], ...]:
        root_bid &= ~1
        if root_bid not in self.writer.blocks or not BlockId(root_bid, self._width).is_internal:
            raise FormatError("subnode index BID is missing or not internal")
        payload = bytes(self.writer.blocks[root_bid].data)
        if len(payload) < 8:
            raise FormatError("truncated SI/SL block")
        block_type, level, count, padding = struct.unpack_from("<BBHI", payload)
        del count, padding
        if block_type != 2 or level not in (0, 1):
            raise FormatError("invalid SI/SL block header")
        if level == 0:
            return self._parse_sl(root_bid)
        entry_size = 8 if self._width == 4 else 16
        count = struct.unpack_from("<H", payload, 2)[0]
        start = 8
        if self._width == 4 and 4 + count * entry_size == len(payload):
            start = 4
        end = start + count * entry_size
        if count == 0 or end != len(payload):
            raise FormatError("SIBLOCK entry array has an invalid range")
        result: list[tuple[int, int, int]] = []
        seen_sl: set[int] = set()
        for offset in range(start, end, entry_size):
            if self._width == 4:
                key, sl_bid = struct.unpack_from("<II", payload, offset)
            else:
                key, sl_bid = struct.unpack_from("<QQ", payload, offset)
            sl_bid &= ~1
            if sl_bid in seen_sl:
                raise FormatError("cycle or duplicate SLBLOCK in SIBLOCK chain")
            seen_sl.add(sl_bid)
            children = self._parse_sl(sl_bid)
            # the key of an SIBLOCK entry is the smallest NID of the SLBLOCK it points to
            if children and key > children[0][0]:
                raise FormatError("SIBLOCK key is outside the SLBLOCK range")
            if result and children and children[0][0] <= result[-1][0]:
                raise FormatError("SLBLOCKs of an SIBLOCK are not in NID order")
            result.extend(children)
        return tuple(result)

    def _allocate_raw_indexes(self, data_bids: tuple[int, ...], total_bytes: int) -> tuple[int, tuple[int, ...], int]:
        """Allocate an XBLOCK/XXBLOCK chain for arbitrary-sized data leaves."""
        if not data_bids:
            raise FormatError("a payload chain requires at least one data BID")
        groups = tuple(
            data_bids[index : index + self._max_index_entries]
            for index in range(0, len(data_bids), self._max_index_entries)
        )
        if len(groups) == 1:
            payload = self._serialize_index(1, groups[0], total_bytes)
            root = self._new_internal_block(payload)
            return root, (root,), 1
        x_bids: list[int] = []
        for group in groups:
            group_total = sum(len(self.writer.blocks[bid].data) for bid in group)
            x_bids.append(self._new_internal_block(self._serialize_index(1, group, group_total)))
        root = self._new_internal_block(self._serialize_index(2, x_bids, total_bytes))
        return root, (root, *x_bids), 2

    def _allocate_raw_data(self, payload: bytes) -> tuple[int, ...]:
        if not payload:
            return ()
        chunk_size = min(self.config.max_block_size, 0xFFFF)
        return tuple(
            self.writer.allocate_block(payload[offset : offset + chunk_size])
            for offset in range(0, len(payload), chunk_size)
        )

    def write_subnodes_mixed(
        self,
        parent_nid: int | NodeId,
        values: Mapping[int, MultiBlockPropertyContext | bytes],
    ) -> dict[int, NdbHeapReference]:
        """Write HN property-context and raw payload subnodes together."""
        parent = self._nid_value(parent_nid)
        if not values:
            raise ValueError("values must contain at least one subnode")
        refs: dict[int, NdbHeapReference] = {}
        entries: list[tuple[int, int, int]] = []
        for child_nid, value in sorted(
            ((self._nid_value(key), item) for key, item in values.items()),
            key=lambda item: item[0],
        ):
            if child_nid in refs:
                raise FormatError("duplicate subnode NID")
            if isinstance(value, MultiBlockPropertyContext):
                blocks = value.to_blocks()
                data_bids = self._allocate_data(blocks, None)
                root, index_bids, level, total = self._allocate_indexes(data_bids, None)
            elif isinstance(value, (bytes, bytearray, memoryview)):
                payload = bytes(value)
                if not payload:
                    raise FormatError("empty payloads must use a zero HNID")
                data_bids = self._allocate_raw_data(payload)
                root, index_bids, level = self._allocate_raw_indexes(data_bids, len(payload))
                total = len(payload)
            else:
                raise TypeError("subnode values must be HN contexts or bytes")
            refs[child_nid] = NdbHeapReference(child_nid, root, data_bids, index_bids, level, total, parent)
            entries.append((child_nid, root, 0))
        self._write_subnode_index(parent, entries)
        return refs

    def write_subnode_payloads(
        self,
        parent_nid: int | NodeId,
        payloads: Mapping[int | NodeId, bytes],
    ) -> dict[int, NdbHeapReference]:
        """Write raw variable-property payloads as SI/XBLOCK-backed subnodes."""
        parent = self._nid_value(parent_nid)
        if not payloads:
            raise ValueError("payloads must contain at least one subnode")
        refs: dict[int, NdbHeapReference] = {}
        entries: list[tuple[int, int, int]] = []
        for child_nid, payload in sorted(
            ((self._nid_value(key), bytes(value)) for key, value in payloads.items()),
            key=lambda item: item[0],
        ):
            if child_nid in refs:
                raise FormatError("duplicate subnode NID")
            if not payload:
                raise FormatError("empty payloads must use a zero HNID")
            data_bids = self._allocate_raw_data(payload)
            root, index_bids, level = self._allocate_raw_indexes(data_bids, len(payload))
            refs[child_nid] = NdbHeapReference(child_nid, root, data_bids, index_bids, level, len(payload), parent)
            entries.append((child_nid, root, 0))
        self._write_subnode_index(parent, entries)
        return refs

    def _write_subnode_index(self, parent: int, entries: list[tuple[int, int, int]]) -> int:
        sl_entry_size = 12 if self._width == 4 else 24
        sl_capacity = (self.config.max_block_size - self.config.block_trailer_size - 8) // sl_entry_size
        sl_blocks: list[tuple[int, int]] = []
        for start in range(0, len(entries), sl_capacity):
            sl_entries = tuple(entries[start : start + sl_capacity])
            sl_bid = self._new_internal_block(self._serialize_sl(sl_entries))
            sl_blocks.append((sl_entries[0][0], sl_bid))  # the key is the smallest NID of the SLBLOCK
        if len(sl_blocks) == 1:
            subnode_bid = sl_blocks[0][1]
        else:
            subnode_bid = self._new_internal_block(self._serialize_si(tuple(sl_blocks)))
        existing = next((entry for entry in self.writer.nbt_entries if entry.nid == parent), None)
        data_bid = existing.block_id if existing is not None else 0
        parent_value = existing.parent_nid if existing is not None else 0
        self.writer.add_nbt_entry(parent, data_bid, parent_nid=parent_value, subnode_block_id=subnode_bid)
        return subnode_bid

    def write_subnodes(
        self,
        parent_nid: int | NodeId,
        contexts: Mapping[int | NodeId, MultiBlockPropertyContext],
    ) -> dict[int, NdbHeapReference]:
        """Write HN contexts as SL/SI-backed subnodes of an NBT node."""
        parent = self._nid_value(parent_nid)
        if not contexts:
            raise ValueError("contexts must contain at least one subnode")
        child_refs: dict[int, NdbHeapReference] = {}
        entries: list[tuple[int, int, int]] = []
        for child_nid, context in sorted(
            ((self._nid_value(key), value) for key, value in contexts.items()),
            key=lambda item: item[0],
        ):
            if child_nid in child_refs:
                raise FormatError("duplicate subnode NID")
            if not isinstance(context, MultiBlockPropertyContext):
                raise TypeError("subnode contexts must be MultiBlockPropertyContext values")
            data_bids = self._allocate_data(context.to_blocks(), None)
            root, index_bids, level, total = self._allocate_indexes(data_bids, None)
            child_refs[child_nid] = NdbHeapReference(child_nid, root, data_bids, index_bids, level, total, parent)
            entries.append((child_nid, root, 0))

        sl_entry_size = 12 if self._width == 4 else 24
        sl_capacity = (self.config.max_block_size - self.config.block_trailer_size - 8) // sl_entry_size
        sl_blocks: list[tuple[int, int]] = []
        for start in range(0, len(entries), sl_capacity):
            sl_entries = tuple(entries[start : start + sl_capacity])
            sl_bid = self._new_internal_block(self._serialize_sl(sl_entries))
            sl_blocks.append((sl_entries[0][0], sl_bid))  # the key is the smallest NID of the SLBLOCK
        if len(sl_blocks) == 1:
            subnode_bid = sl_blocks[0][1]
        else:
            si_entries = tuple(sl_blocks)
            subnode_bid = self._new_internal_block(self._serialize_si(si_entries))
        existing = next((entry for entry in self.writer.nbt_entries if entry.nid == parent), None)
        data_bid = existing.block_id if existing is not None else 0
        parent_value = existing.parent_nid if existing is not None else 0
        self.writer.add_nbt_entry(parent, data_bid, parent_nid=parent_value, subnode_block_id=subnode_bid)
        return child_refs

    def subnode_references_any(self, parent_nid: int | NodeId) -> tuple[NdbHeapReference, ...]:
        """Return validated references for HN and raw-payload subnodes."""
        parent = self._nid_value(parent_nid)
        entry = next((item for item in self.writer.nbt_entries if item.nid == parent), None)
        if entry is None or not entry.subnode_block_id:
            return ()
        result: list[NdbHeapReference] = []
        for child_nid, data_bid, subnode_bid in self._parse_subnode_references(entry.subnode_block_id):
            block = self.writer.blocks.get(data_bid)
            if block is not None and block.data[:2] == b"\xec\xbc":
                result.append(
                    NdbHeapReference(
                        child_nid,
                        data_bid,
                        (data_bid,),
                        (),
                        0,
                        len(block.data),
                        parent,
                        subnode_bid,
                    )
                )
                continue
            data_bids, index_bids, level, total = self._parse_x_chain_any(data_bid)
            result.append(
                NdbHeapReference(child_nid, data_bid, data_bids, index_bids, level, total, parent, subnode_bid)
            )
        return tuple(result)

    def subnode_references(self, parent_nid: int | NodeId) -> tuple[NdbHeapReference, ...]:
        """Return validated HN references for all subnodes of an NBT node."""
        parent = self._nid_value(parent_nid)
        entry = next((item for item in self.writer.nbt_entries if item.nid == parent), None)
        if entry is None or not entry.subnode_block_id:
            return ()
        result: list[NdbHeapReference] = []
        for child_nid, data_bid, subnode_bid in self._parse_subnode_references(entry.subnode_block_id):
            data_bids, index_bids, level, total = self._parse_x_chain(data_bid)
            result.append(
                NdbHeapReference(child_nid, data_bid, data_bids, index_bids, level, total, parent, subnode_bid)
            )
        return tuple(result)

    def read_subnode_payload(self, parent_nid: int | NodeId, child_nid: int | NodeId) -> bytes:
        """Read and validate a raw payload subnode through its BID chain."""
        parent = self._nid_value(parent_nid)
        child = self._nid_value(child_nid)
        entry = next((item for item in self.writer.nbt_entries if item.nid == parent), None)
        if entry is None or not entry.subnode_block_id:
            raise PstAllocationError(f"NID 0x{parent:X} has no subnode index")
        matches = [item for item in self._parse_subnode_references(entry.subnode_block_id) if item[0] == child]
        if len(matches) != 1:
            raise PstAllocationError(f"unknown subnode NID 0x{child:X}")
        data_bids, _, _, total = self._parse_x_chain_any(matches[0][1])
        payload = b"".join(bytes(self.writer.blocks[bid].data) for bid in data_bids)
        if len(payload) > total and getattr(self.writer, "_external_input", False):
            payload = payload[:total]
        if len(payload) != total:
            raise FormatError("payload chain length differs from its XBLOCK total")
        return payload

    def read_subnode(self, parent_nid: int | NodeId, child_nid: int | NodeId) -> MultiBlockPropertyContext:
        parent = self._nid_value(parent_nid)
        child = self._nid_value(child_nid)
        entry = next((item for item in self.writer.nbt_entries if item.nid == parent), None)
        if entry is None or not entry.subnode_block_id:
            raise PstAllocationError(f"NID 0x{parent:X} has no subnode index")
        matches = [item for item in self._parse_subnode_references(entry.subnode_block_id) if item[0] == child]
        if len(matches) != 1:
            raise PstAllocationError(f"unknown subnode NID 0x{child:X}")
        raw_block = self.writer.blocks.get(matches[0][1])
        if raw_block is not None and raw_block.data[:2] == b"\xec\xbc":
            return self._context_from_external_block(bytes(raw_block.data))
        data_bids, _, _, _ = self._parse_x_chain(matches[0][1])
        if len(data_bids) == 1 and len(self.writer.blocks[data_bids[0]].data) != SingleBlockPropertyContext.HN_SIZE:
            return self._context_from_external_block(bytes(self.writer.blocks[data_bids[0]].data))
        return MultiBlockPropertyContext.from_blocks(tuple(bytes(self.writer.blocks[bid].data) for bid in data_bids))

    write_context = write
    write_property_context = write
    write_hn = write
    update = write
    read_property_context = read
    read_hn = read


__all__ = [
    "LtpProperty",
    "SingleBlockPropertyContext",
    "MultiBlockPropertyContext",
    "NdbHeapReference",
    "NdbHeapWriter",
]
