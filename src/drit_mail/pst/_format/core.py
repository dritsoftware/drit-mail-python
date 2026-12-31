"""PST physical format primitives (MS-PST): headers, pages, blocks and allocation maps.

Unknown bytes are kept where possible, so that reading and writing a header does not lose them.
"""

from __future__ import annotations

import binascii
import bisect
import struct
import uuid
from collections.abc import Iterable, Iterator, Mapping, Sequence
from dataclasses import dataclass, field
from enum import IntEnum, StrEnum
from pathlib import Path
from typing import BinaryIO, cast

from drit_mail.errors import DritMailError


class FormatError(DritMailError, ValueError):
    """Raised when a PST structure is truncated or internally inconsistent."""


class PstFormat(StrEnum):
    ANSI = "ansi"
    UNICODE = "unicode"
    UNICODE_4K = "unicode-4k"


class NidType(IntEnum):
    HID = 0x00
    INTERNAL = 0x01
    NORMAL_FOLDER = 0x02
    SEARCH_FOLDER = 0x03
    NORMAL_MESSAGE = 0x04
    ATTACHMENT = 0x05
    SEARCH_UPDATE_QUEUE = 0x06
    SEARCH_CRITERIA_OBJECT = 0x07
    ASSOC_MESSAGE = 0x08
    STORAGE = 0x09
    CONTENTS_TABLE_INDEX = 0x0A
    RECEIVE_FOLDER_TABLE = 0x0B
    OUTGOING_QUEUE_TABLE = 0x0C
    HIERARCHY_TABLE = 0x0D
    CONTENTS_TABLE = 0x0E
    ASSOC_CONTENTS_TABLE = 0x0F
    SEARCH_CONTENTS_TABLE = 0x10
    ATTACHMENT_TABLE = 0x11
    RECIPIENT_TABLE = 0x12
    SEARCH_TABLE_INDEX = 0x13
    CONTENTS_SMP = 0x14
    ASSOCIATED_CONTENTS_SMP = 0x15
    CHANGE_HISTORY_TABLE = 0x16
    TOMBSTONE_TABLE = 0x17
    TOMBSTONE_DATE_TABLE = 0x18
    LREP_DUPS_TABLE = 0x19
    FOLDER_PATH_TOMBSTONE_TABLE = 0x1A
    LTP = 0x1F
    MAX = 0x20


@dataclass(frozen=True)
class NodeId:
    value: int

    TYPE_MASK = 0x1F
    INDEX_MASK = (1 << 27) - 1

    @classmethod
    def create(cls, nid_type: NidType | int, nid_index: int) -> NodeId:
        if not 0 <= int(nid_type) <= 0x1F:
            raise ValueError("NID type must fit five bits")
        if not 0 <= nid_index <= cls.INDEX_MASK:
            raise ValueError("NID index must fit 27 bits")
        return cls((nid_index << 5) | int(nid_type))

    @property
    def nid_type(self) -> NidType | int:
        value = self.value & self.TYPE_MASK
        try:
            return NidType(value)
        except ValueError:
            return value

    @property
    def nid_index(self) -> int:
        return (self.value >> 5) & self.INDEX_MASK

    @property
    def is_table(self) -> bool:
        value = self.nid_type
        return isinstance(value, NidType) and value.name.endswith("TABLE")

    @staticmethod
    def get_nid_type(value: int) -> NidType | int:
        return NodeId(value).nid_type

    @staticmethod
    def get_nid_index(value: int) -> int:
        return NodeId(value).nid_index

    @staticmethod
    def set_nid_type(value: int, nid_type: NidType | int) -> int:
        return (value & ~NodeId.TYPE_MASK) | (int(nid_type) & NodeId.TYPE_MASK)

    @staticmethod
    def set_nid_index(value: int, nid_index: int) -> int:
        if not 0 <= nid_index <= NodeId.INDEX_MASK:
            raise ValueError("NID index must fit 27 bits")
        return (value & NodeId.TYPE_MASK) | ((nid_index & NodeId.INDEX_MASK) << 5)

    def __int__(self) -> int:
        return self.value


@dataclass(frozen=True)
class NdbConfiguration:
    format: PstFormat
    page_size: int
    block_trailer_size: int
    page_trailer_size: int
    page_data_size: int
    bbt_entry_size: int
    nbt_entry_size: int
    max_block_size: int
    bt_page_c_level_offset: int
    block_allocation_unit: int = 64

    @classmethod
    def for_format(cls, value: PstFormat | str) -> NdbConfiguration:
        fmt = PstFormat(value)
        if fmt is PstFormat.ANSI:
            return cls(fmt, 512, 12, 12, 496, 12, 16, 8192, 3, 64)
        if fmt is PstFormat.UNICODE:
            return cls(fmt, 512, 16, 16, 488, 24, 32, 8192, 3, 64)
        return cls(fmt, 4096, 24, 24, 4056, 24, 32, 65536, 5, 512)

    @classmethod
    def create_ansi_ndb_configuration(cls) -> NdbConfiguration:
        return cls.for_format(PstFormat.ANSI)

    @classmethod
    def create_unicode_ndb_configuration(cls) -> NdbConfiguration:
        return cls.for_format(PstFormat.UNICODE)

    @classmethod
    def create_unicode4k_ndb_configuration(cls) -> NdbConfiguration:
        return cls.for_format(PstFormat.UNICODE_4K)

    @property
    def trailer_offset(self) -> int:
        return self.page_size - self.page_trailer_size

    @property
    def max_bbt_entries(self) -> int:
        return self.page_data_size // self.bbt_entry_size

    @property
    def max_nbt_entries(self) -> int:
        return self.page_data_size // self.nbt_entry_size

    @property
    def header_size(self) -> int:
        return 512 if self.format is PstFormat.ANSI else 568

    @property
    def amap_data_size(self) -> int:
        """Number of bitmap bytes in one allocation-map page."""
        return (
            496
            if self.format is not PstFormat.UNICODE_4K
            else 4072  # the page without its trailer; Outlook's header counts the free space of 4072 bytes of bits
        )

    @property
    def amap_slot_count(self) -> int:
        return self.amap_data_size * 8

    @property
    def amap_byte_coverage(self) -> int:
        return self.amap_slot_count * self.block_allocation_unit

    @property
    def first_information_page_position(self) -> int:
        # The classic stores place the first FMap at the end of the first 128
        # AMap coverage windows.  Unicode-4k uses the same relative policy.
        return (
            self.header_size
            + self.page_size
            - (self.header_size + self.page_size) % self.page_size
            + self.amap_byte_coverage * 128
            + self.page_size
        )

    @property
    def information_page_coverage(self) -> int:
        return self.page_size * self.amap_byte_coverage // 64


def detect_format(data: bytes | bytearray | memoryview) -> PstFormat:
    if len(data) < 12:
        raise FormatError("PST header is shorter than the common header")
    (magic,) = struct.unpack_from("<I", data, 0)
    if magic != 0x4E444221:
        raise FormatError(f"invalid PST magic 0x{magic:08X}")
    (version,) = struct.unpack_from("<H", data, 10)
    try:
        return {
            0x0E: PstFormat.ANSI,
            0x0F: PstFormat.ANSI,
            0x15: PstFormat.UNICODE,
            0x17: PstFormat.UNICODE,
            0x24: PstFormat.UNICODE_4K,
        }[version]
    except KeyError as exc:
        raise FormatError(f"unsupported PST version 0x{version:04X}") from exc


def _check(data: bytes | bytearray | memoryview, offset: int, size: int, label: str) -> None:
    if offset < 0 or size < 0 or offset + size > len(data):
        raise FormatError(f"truncated {label}: offset={offset}, size={size}, length={len(data)}")


def _u(data: bytes, offset: int, fmt: str) -> int:
    size = struct.calcsize(fmt)
    _check(data, offset, size, fmt)
    return int(struct.unpack_from(fmt, data, offset)[0])


def _put(buf: bytearray, offset: int, fmt: str, value: int) -> None:
    struct.pack_into(fmt, buf, offset, value)


def align64(size: int) -> int:
    return (size + 63) & ~63


@dataclass(frozen=True)
class BlockAllocation:
    size: int
    allocation_unit: int = 64

    BLOCK_ALLOCATION_BYTES = 64

    @property
    def aligned_size(self) -> int:
        if self.allocation_unit <= 0 or self.allocation_unit & (self.allocation_unit - 1):
            raise ValueError("allocation unit must be a positive power of two")
        return (self.size + self.allocation_unit - 1) & ~(self.allocation_unit - 1)

    @property
    def block_count(self) -> int:
        return self.aligned_size // self.allocation_unit

    @staticmethod
    def calculate_block_size(size: int, allocation_unit: int = 64) -> int:
        if allocation_unit <= 0 or allocation_unit & (allocation_unit - 1):
            raise ValueError("allocation unit must be a positive power of two")
        return (size + allocation_unit - 1) & ~(allocation_unit - 1)


@dataclass
class AllocationMapPage:
    format: PstFormat
    page_index: int
    bits: bytearray
    allocation_bytes: int = 64
    base_offset: int = 0

    @classmethod
    def from_page(cls, data: bytes, format: PstFormat | str, page_index: int = 0) -> AllocationMapPage:
        fmt = PstFormat(format)
        config = NdbConfiguration.for_format(fmt)
        if len(data) < config.page_size:
            raise FormatError("AMAP page is truncated")
        start = 4 if fmt is PstFormat.ANSI else 0
        bitmap = bytearray(data[start : start + config.amap_data_size])
        # the first slot of a byte is its most significant bit (in ANSI files too)
        bitmap[:] = bytes(int(f"{byte:08b}"[::-1], 2) for byte in bitmap)
        return cls(fmt, page_index, bitmap)

    @property
    def slot_count(self) -> int:
        return len(self.bits) * 8

    def is_allocated(self, slot: int) -> bool:
        if slot < 0 or slot >= self.slot_count:
            raise IndexError(slot)
        return bool(self.bits[slot // 8] & (1 << (slot % 8)))

    def set_allocated(self, slot: int, value: bool = True) -> None:
        if slot < 0 or slot >= self.slot_count:
            raise IndexError(slot)
        mask = 1 << (slot % 8)
        if value:
            self.bits[slot // 8] |= mask
        else:
            self.bits[slot // 8] &= ~mask

    def set_range(self, first: int, last: int) -> None:
        """Mark the slots ``first`` up to (not including) ``last`` as allocated."""
        if first < 0 or last > self.slot_count:
            raise IndexError((first, last))
        bits = self.bits
        while first < last and first % 8:
            bits[first // 8] |= 1 << (first % 8)
            first += 1
        whole = (last - first) // 8
        if whole:
            start = first // 8
            bits[start : start + whole] = b"\xff" * whole
            first += whole * 8
        while first < last:
            bits[first // 8] |= 1 << (first % 8)
            first += 1

    def allocated_slots(self) -> tuple[int, ...]:
        return tuple(index for index in range(self.slot_count) if self.is_allocated(index))

    @property
    def free_count(self) -> int:
        return self.slot_count - sum(value.bit_count() for value in self.bits)

    @property
    def free_ranges(self) -> tuple[tuple[int, int], ...]:
        result: list[tuple[int, int]] = []
        start: int | None = None
        for byte_index, value in enumerate(self.bits):
            if value == 0xFF:
                if start is not None:
                    result.append((start, byte_index * 8))
                    start = None
                continue
            if value == 0:
                if start is None:
                    start = byte_index * 8
                continue
            for bit in range(8):
                index = byte_index * 8 + bit
                if value & (1 << bit):
                    if start is not None:
                        result.append((start, index))
                        start = None
                elif start is None:
                    start = index
        if start is not None:
            result.append((start, self.slot_count))
        return tuple(result)

    def byte_range(self, start_slot: int, end_slot: int) -> tuple[int, int]:
        if end_slot < start_slot:
            raise ValueError("end slot precedes start slot")
        if not self.is_allocated(start_slot) or not self.is_allocated(end_slot):
            raise ValueError("requested range includes an unallocated endpoint")
        start = self.base_offset + start_slot * self.allocation_bytes
        end = self.base_offset + (end_slot + 1) * self.allocation_bytes - 1
        return start, end

    def allocate(self, start_slot: int, count: int = 1) -> tuple[int, int]:
        if count <= 0:
            raise ValueError("count must be positive")
        if start_slot < 0 or start_slot + count > self.slot_count:
            raise FormatError("allocation is outside the allocation-map page")
        if any(self.is_allocated(index) for index in range(start_slot, start_slot + count)):
            raise FormatError("allocation overlaps an allocated slot")
        for index in range(start_slot, start_slot + count):
            self.set_allocated(index)
        return start_slot, count

    def release(self, start_slot: int, count: int = 1) -> None:
        if count <= 0:
            raise ValueError("count must be positive")
        if start_slot < 0 or start_slot + count > self.slot_count:
            raise FormatError("allocation is outside the allocation-map page")
        for index in range(start_slot, start_slot + count):
            self.set_allocated(index, False)

    def resize(self, start_slot: int, old_count: int, new_count: int) -> tuple[int, int]:
        if old_count <= 0 or new_count <= 0:
            raise ValueError("allocation counts must be positive")
        if start_slot < 0 or start_slot + old_count > self.slot_count:
            raise FormatError("allocation is outside the allocation-map page")
        if new_count > old_count:
            self.allocate(start_slot + old_count, new_count - old_count)
        elif new_count < old_count:
            self.release(start_slot + new_count, old_count - new_count)
        return start_slot, new_count

    def to_page_data(self) -> bytes:
        value = bytes(int(f"{byte:08b}"[::-1], 2) for byte in self.bits)
        config = NdbConfiguration.for_format(self.format)
        if self.format is PstFormat.ANSI:
            return bytes(4) + value[: config.amap_data_size]
        return value[: config.amap_data_size]


@dataclass
class DensityListPageEntry:
    """Packed density-list entry (AMap page ordinal and free-slot count)."""

    free_slots: int
    page_number: int

    def __post_init__(self) -> None:
        if not 0 <= self.page_number < (1 << 20):
            raise ValueError("density-list page number must fit 20 bits")
        if not 0 <= self.free_slots < (1 << 12):
            raise ValueError("density-list free-slot count must fit 12 bits")

    @property
    def value(self) -> int:
        return (self.page_number & 0xFFFFF) | ((self.free_slots & 0xFFF) << 20)

    @classmethod
    def from_value(cls, value: int) -> DensityListPageEntry:
        if not 0 <= value <= 0xFFFFFFFF:
            raise ValueError("density-list entry must fit 32 bits")
        return cls((value >> 20) & 0xFFF, value & 0xFFFFF)


@dataclass
class DensityList:
    """Deterministic ordering of AMap pages by available contiguous slots."""

    current_page: int = 0
    flags: int = 0
    entries: list[DensityListPageEntry] = field(default_factory=list)

    def rebuild(self, pages: Iterable[AllocationMapPage]) -> None:
        values = [DensityListPageEntry(min(page.free_count, 0xFFF), page.page_index) for page in pages]
        self.entries = sorted(values, key=lambda item: (-item.free_slots, item.page_number))
        self.current_page = self.entries[0].page_number if self.entries else 0

    @property
    def count(self) -> int:
        return len(self.entries)

    def to_bytes(self, *, size: int = 512) -> bytes:
        if size < 8 + len(self.entries) * 4:
            raise ValueError("density list does not fit the requested page")
        if len(self.entries) > 0xFF:
            raise ValueError("density list entry count exceeds the wire field")
        result = bytearray(size)
        struct.pack_into("<BBH", result, 0, self.flags & 0xFF, len(self.entries) & 0xFF, 0)
        struct.pack_into("<I", result, 4, self.current_page)
        for index, entry in enumerate(self.entries):
            struct.pack_into("<I", result, 8 + index * 4, entry.value)
        return bytes(result)

    @classmethod
    def from_bytes(cls, data: bytes) -> DensityList:
        if len(data) < 8:
            raise FormatError("density list is truncated")
        flags, count, _padding = struct.unpack_from("<BBH", data, 0)
        current = struct.unpack_from("<I", data, 4)[0]
        if 8 + count * 4 > len(data):
            raise FormatError("density list entries are truncated")
        entries = [DensityListPageEntry.from_value(struct.unpack_from("<I", data, 8 + i * 4)[0]) for i in range(count)]
        return cls(current, flags, entries)


@dataclass
class FMapPage:
    """FMap page; one byte stores the largest free run in an AMap page."""

    page_index: int = 0
    values: bytearray = field(default_factory=lambda: bytearray(496))

    def __post_init__(self) -> None:
        if len(self.values) != 496:
            raise ValueError("FMap pages contain exactly 496 data bytes")

    def get(self, index: int) -> int:
        if not 0 <= index < len(self.values):
            raise IndexError(index)
        return self.values[index]

    def set(self, index: int, value: int) -> None:
        if not 0 <= index < len(self.values) or not 0 <= value <= 0xFF:
            raise ValueError("invalid FMap value")
        self.values[index] = value

    def to_bytes(self) -> bytes:
        return bytes(self.values)

    @classmethod
    def from_bytes(cls, data: bytes, page_index: int = 0) -> FMapPage:
        if len(data) < 496:
            raise FormatError("FMap page is truncated")
        return cls(page_index, bytearray(data[:496]))


@dataclass
class PMapPage:
    """PMap page tracking allocation of 512-byte physical pages."""

    page_index: int = 0
    bits: bytearray = field(default_factory=lambda: bytearray(496))
    last_allocated_page: int = 0

    def __post_init__(self) -> None:
        if len(self.bits) != 496:
            raise ValueError("PMap pages contain exactly 496 data bytes")

    @property
    def slot_count(self) -> int:
        return len(self.bits) * 8

    def is_allocated(self, index: int) -> bool:
        if not 0 <= index < self.slot_count:
            raise IndexError(index)
        return bool(self.bits[index // 8] & (1 << (index % 8)))

    def set_allocated(self, index: int, value: bool = True) -> None:
        if not 0 <= index < self.slot_count:
            raise IndexError(index)
        mask = 1 << (index % 8)
        if value:
            self.bits[index // 8] |= mask
        else:
            self.bits[index // 8] &= ~mask
        if value:
            self.last_allocated_page = max(self.last_allocated_page, index)

    @property
    def free_count(self) -> int:
        return self.slot_count - sum(byte.bit_count() for byte in self.bits)

    def allocate(self, count: int = 1) -> tuple[int, int]:
        if count <= 0:
            raise ValueError("page count must be positive")
        run = 0
        start = 0
        for index in range(self.slot_count):
            if not self.is_allocated(index):
                start = index if run == 0 else start
                run += 1
                if run == count:
                    for slot in range(start, start + count):
                        self.set_allocated(slot)
                    return start, count
            else:
                run = 0
        raise PstAllocationError("PMap page has no contiguous free pages")

    def release(self, start: int, count: int = 1) -> None:
        if count <= 0 or start < 0 or start + count > self.slot_count:
            raise PstAllocationError("PMap release is outside the page")
        for index in range(start, start + count):
            self.set_allocated(index, False)

    def to_bytes(self) -> bytes:
        return bytes(self.bits)

    @classmethod
    def from_bytes(cls, data: bytes, page_index: int = 0) -> PMapPage:
        if len(data) < 496:
            raise FormatError("PMap page is truncated")
        return cls(page_index, bytearray(data[:496]))


@dataclass(frozen=True)
class InformationPageAllocation:
    position: int
    size: int
    page_type: int

    @property
    def range(self) -> tuple[int, int]:
        return self.position, self.position + self.size

    @property
    def absolute_position_range(self) -> tuple[int, int]:
        return self.range


class AMap:
    """Policy facade over an allocator's authoritative AMap pages."""

    def __init__(self, allocator: PstAllocator) -> None:
        self.allocator = allocator

    @property
    def pages(self) -> tuple[AllocationMapPage, ...]:
        return self.allocator.amap_pages

    def allocate(self, size: int) -> PhysicalAllocation:
        return self.allocator.allocate_block(size)

    def free(self, offset: int, size: int) -> None:
        del size
        self.allocator.release_block(offset)

    def get_allocated_offset_pairs(self) -> tuple[tuple[int, int], ...]:
        return tuple((item.offset, item.end - 1) for item in self.allocator.allocated_ranges)


class FMap:
    """Fast free-run index derived from AMap pages."""

    def __init__(self, allocator: PstAllocator) -> None:
        self.allocator = allocator

    @property
    def pages(self) -> tuple[FMapPage, ...]:
        return tuple(self.allocator.fmap_pages[index] for index in sorted(self.allocator.fmap_pages))

    def get_longest_number_of_free_slots(self, page_index: int) -> int:
        fmap_index, relative = divmod(page_index, 496)
        return self.allocator.fmap_pages[fmap_index].get(relative)

    def set_longest_number_of_free_slots(self, page_index: int, value: int) -> None:
        fmap_index, relative = divmod(page_index, 496)
        self.allocator.fmap_pages.setdefault(fmap_index, FMapPage(fmap_index)).set(relative, value)


class PMap:
    """Fast page-allocation index derived from page extents."""

    def __init__(self, allocator: PstAllocator) -> None:
        self.allocator = allocator

    @property
    def pages(self) -> tuple[PMapPage, ...]:
        return tuple(self.allocator.pmap_pages[index] for index in sorted(self.allocator.pmap_pages))

    def is_allocation_page(self, offset: int) -> bool:
        return any(page.offset == offset for page in self.allocator.allocated_pages)


def crc32(data: bytes | bytearray | memoryview, offset: int = 0, count: int | None = None) -> int:
    """MS-PST CRC: reflected IEEE polynomial, initial zero, no final XOR."""
    if count is None:
        count = len(data) - offset
    if offset < 0 or count < 0 or offset + count > len(data):
        raise ValueError("CRC slice is outside the input")
    # binascii.crc32 uses init/final XOR; xor both ends gives init=0/no-final-XOR.
    return (binascii.crc32(bytes(data[offset : offset + count]), 0xFFFFFFFF) ^ 0xFFFFFFFF) & 0xFFFFFFFF


def block_signature(block_id: int, position: int) -> int:
    value = (block_id ^ position) & 0xFFFFFFFFFFFFFFFF
    return ((value >> 16) ^ value) & 0xFFFF


@dataclass(frozen=True)
class BlockId:
    value: int
    width: int = 8

    @property
    def is_a(self) -> bool:
        return bool(self.value & 1) if self.width == 8 else False

    @property
    def is_internal(self) -> bool:
        return bool(self.value & 2)

    @property
    def bid_index(self) -> int:
        return self.value >> 2

    @classmethod
    def from_index(cls, index: int, *, internal: bool = False, is_a: bool = False, width: int = 8) -> BlockId:
        max_index_bits = 30 if width == 4 else 62
        if width not in (4, 8) or index < 0 or index >= (1 << max_index_bits):
            raise ValueError("BID index does not fit the selected wire width")
        value = (index << 2) | (2 if internal else 0) | (1 if is_a and width == 8 else 0)
        mask = 0xFFFFFFFF if width == 4 else 0xFFFFFFFFFFFFFFFF
        return cls(value & mask, width)


@dataclass(frozen=True)
class BlockReference:
    block_id: int
    position: int
    width: int = 8

    @property
    def is_internal(self) -> bool:
        return bool(self.block_id & 2)


@dataclass(frozen=True)
class BbtEntry:
    reference: BlockReference
    size: int
    reference_count: int
    allocation_unit: int = 64
    trailer_size: int | None = None
    # 4K format only: the size of the data after inflating (equal to ``size`` for a block that is not compressed)
    inflated_size: int = 0

    @property
    def aligned_size(self) -> int:
        trailer = self.trailer_size if self.trailer_size is not None else (12 if self.reference.width == 4 else 16)
        return BlockAllocation.calculate_block_size(self.size + trailer, self.allocation_unit)

    @property
    def unaligned_size(self) -> int:
        return self.size

    def __str__(self) -> str:
        return f"Page BID: 0x{self.reference.block_id:X}, IB: {self.reference.position}"


@dataclass(frozen=True)
class NbtEntry:
    nid: int
    block_id: int
    subnode_block_id: int
    parent_nid: int
    width: int = 8

    @property
    def nid_type(self) -> NidType | int:
        value = self.nid & 0x1F
        try:
            return NidType(value)
        except ValueError:
            return value

    @property
    def nid_index(self) -> int:
        return (self.nid >> 5) & ((1 << 27) - 1)

    def __str__(self) -> str:
        kind = self.nid_type
        name = f"NID_TYPE_{kind.name}" if isinstance(kind, NidType) else f"0x{kind:02X}"
        return f"NID: 0x{self.nid:X} ({name})"


@dataclass(frozen=True)
class PageTrailer:
    page_type: int
    page_type_repeat: int
    signature: int
    crc: int
    block_id: int
    width: int
    unknown: int = 0
    trailer_size: int | None = None

    @classmethod
    def from_bytes(
        cls, data: bytes | bytearray | memoryview, width: int, trailer_size: int | None = None
    ) -> PageTrailer:
        raw = bytes(data)
        size = trailer_size or (12 if width == 4 else 16)
        if width not in (4, 8) or size not in (12, 16, 24) or len(raw) < size:
            raise FormatError("invalid page-trailer size or block-id width")
        page_type, repeated, signature = struct.unpack_from("<BBH", raw, 0)
        if width == 4:
            block_id, crc = struct.unpack_from("<II", raw, 4)
        else:
            (crc,) = struct.unpack_from("<I", raw, 4)
            block_id = int.from_bytes(raw[8 : 8 + width], "little")
        unknown = int.from_bytes(raw[16:24], "little") if size == 24 else 0
        return cls(page_type, repeated, signature, crc, block_id, width, unknown, size)

    parse = from_bytes

    def to_bytes(self) -> bytes:
        size = self.trailer_size or (12 if self.width == 4 else 16)
        if self.width not in (4, 8) or size not in (12, 16, 24):
            raise FormatError("invalid page-trailer size or block-id width")
        if self.width == 4 and size != 12:
            raise FormatError("ANSI page trailers are 12 bytes")
        if self.width == 8 and size not in (16, 24):
            raise FormatError("Unicode page trailers are 16 or 24 bytes")
        head = struct.pack("<BBH", self.page_type & 0xFF, self.page_type_repeat & 0xFF, self.signature & 0xFFFF)
        crc = struct.pack("<I", self.crc & 0xFFFFFFFF)
        block_id = self.block_id.to_bytes(self.width, "little", signed=False)
        value = bytearray(head + (block_id + crc if self.width == 4 else crc + block_id))
        if size == 24:
            value.extend(self.unknown.to_bytes(8, "little", signed=False))
        return bytes(value)

    serialize = to_bytes


@dataclass(frozen=True)
class BlockTrailer:
    data_size: int
    signature: int
    crc: int
    block_id: int
    width: int
    unknown1: int = 0
    uncompressed_size: int = 0
    unknown2: int = 0
    trailer_size: int | None = None

    @property
    def size(self) -> int:
        if self.trailer_size is not None:
            return self.trailer_size
        return 12 if self.width == 4 else 16

    @classmethod
    def from_bytes(
        cls, data: bytes | bytearray | memoryview, width: int, trailer_size: int | None = None
    ) -> BlockTrailer:
        raw = bytes(data)
        size = trailer_size or (12 if width == 4 else 16)
        if width not in (4, 8) or size not in (12, 16, 24) or len(raw) < size:
            raise FormatError("invalid block-trailer size or block-id width")
        cb, signature = struct.unpack_from("<HH", raw, 0)
        if width == 4:
            block_id, crc = struct.unpack_from("<II", raw, 4)  # ANSI: the block id comes before the CRC
        else:
            (crc,) = struct.unpack_from("<I", raw, 4)
            block_id = int.from_bytes(raw[8 : 8 + width], "little")
        if size == 24:
            unknown1, uncompressed, unknown2 = struct.unpack_from("<HHI", raw, 16)
            return cls(cb, signature, crc, block_id, width, unknown1, uncompressed, unknown2, size)
        return cls(cb, signature, crc, block_id, width, trailer_size=size)

    parse = from_bytes

    def to_bytes(self) -> bytes:
        if self.width not in (4, 8) or self.size not in (12, 16, 24):
            raise FormatError("invalid block-trailer size or block-id width")
        if self.width == 4 and self.size != 12:
            raise FormatError("ANSI block trailers are 12 bytes")
        if self.width == 8 and self.size not in (16, 24):
            raise FormatError("Unicode block trailers are 16 or 24 bytes")
        head = struct.pack("<HH", self.data_size & 0xFFFF, self.signature & 0xFFFF)
        crc = struct.pack("<I", self.crc & 0xFFFFFFFF)
        block_id = self.block_id.to_bytes(self.width, "little", signed=False)
        value = bytearray(head + (block_id + crc if self.width == 4 else crc + block_id))
        if self.size == 24:
            value.extend(
                struct.pack(
                    "<HHI",
                    self.unknown1 & 0xFFFF,
                    self.uncompressed_size & 0xFFFF,
                    self.unknown2 & 0xFFFFFFFF,
                )
            )
        return bytes(value)

    serialize = to_bytes


@dataclass(frozen=True)
class Diagnostic:
    code: str
    message: str
    severity: DiagnosticSeverity = None  # type: ignore[assignment]
    offset: int | None = None


class DiagnosticSeverity(StrEnum):
    ERROR = "error"
    WARNING = "warning"
    INFO = "info"


@dataclass(frozen=True)
class CommonHeader:
    magic: int
    crc_partial: int
    client_magic: int
    version: int
    client_version: int
    platform_create: int
    platform_access: int
    open_dbid: int
    open_claim_id: int

    @classmethod
    def parse(cls, data: bytes) -> CommonHeader:
        _check(data, 0, 24, "common header")
        return cls(*struct.unpack_from("<IIHHHBBII", data, 0))

    @property
    def client_signature(self) -> str | None:
        return {0x4241: "AB", 0x4D53: "SM", 0x4F53: "SO"}.get(self.client_magic)


def _initial_nid_counters() -> list[int]:
    """The first node index of each node type ([MS-PST] 2.2.2.6, ``rgnid``)."""
    counters = [0x400] * 32
    counters[NidType.SEARCH_FOLDER] = 0x4000
    counters[NidType.NORMAL_MESSAGE] = 0x10000
    counters[NidType.ASSOC_MESSAGE] = 0x8000
    return counters


@dataclass
class PstHeader:
    format: PstFormat
    common: CommonHeader
    raw: bytes
    bid_next_b: int = 0
    bid_next_p: int = 0
    unique: int = 0
    nid_counters: list[int] = field(default_factory=list)
    root: dict[str, int] = field(default_factory=dict)
    crc_full: int = 0
    version_encoded: bytes = b"\0\0\0"
    lock_semaphore: int = 0

    @classmethod
    def parse(cls, data: bytes | bytearray | memoryview) -> PstHeader:
        source = bytes(data)
        fmt = detect_format(source)
        cfg = NdbConfiguration.for_format(fmt)
        _check(source, 0, cfg.header_size, "PST header")
        common = CommonHeader.parse(source)
        header = cls(fmt, common, source[: cfg.header_size])
        if fmt is PstFormat.ANSI:
            header.bid_next_b = _u(source, 24, "<I")
            header.bid_next_p = _u(source, 28, "<I")
            header.unique = _u(source, 32, "<I")
            header.nid_counters = [_u(source, 36 + i * 4, "<I") for i in range(32)]
            header.root = _parse_root(source, 164, 4)
            header.version_encoded = source[476:479]
            header.lock_semaphore = source[479]
        else:
            header.bid_next_p = _u(source, 32, "<Q")
            header.unique = _u(source, 40, "<I")
            header.nid_counters = [_u(source, 44 + i * 4, "<I") for i in range(32)]
            header.root = _parse_root(source, 180, 8)
            header.bid_next_b = _u(source, 516, "<Q")
            header.crc_full = _u(source, 524, "<I")
            header.version_encoded = source[528:531]
            header.lock_semaphore = source[531]
        return header

    @classmethod
    def from_bytes(cls, data: bytes | bytearray | memoryview) -> PstHeader:
        return cls.parse(data)

    @property
    def config(self) -> NdbConfiguration:
        return NdbConfiguration.for_format(self.format)

    @property
    def crypt_method(self) -> int:
        offset = 461 if self.format is PstFormat.ANSI else 513  # bCryptMethod, after the sentinel byte
        return self.raw[offset] if len(self.raw) > offset else 0

    @property
    def client_signature(self) -> str | None:
        return self.common.client_signature

    def fill_deprecated_maps(self) -> None:
        """The map copies that are no longer used are all ones, and the sentinel is 0x80 ([MS-PST] 2.2.2.6).

        Outlook's repair tool reports a header that leaves them zero.
        """
        maps = 204 if self.format is PstFormat.ANSI else 256  # rgbFM, rgbFP, bSentinel
        raw = bytearray(self.raw[: self.config.header_size].ljust(self.config.header_size, b"\0"))
        raw[maps : maps + 256] = b"\xff" * 256
        raw[maps + 256] = 0x80
        raw[maps + 257] = 0  # bCryptMethod: blocks are held and written in clear text, whatever the file was read with
        self.raw = bytes(raw)

    def to_bytes(self, *, recalculate_crc: bool = True) -> bytes:
        cfg = self.config
        buf = bytearray(self.raw[: cfg.header_size].ljust(cfg.header_size, b"\0"))
        if cfg.format is PstFormat.ANSI:
            _put(buf, 24, "<I", self.bid_next_b)
            _put(buf, 28, "<I", self.bid_next_p)
            _put(buf, 32, "<I", self.unique)
            for i, value in enumerate(self.nid_counters[:32]):
                _put(buf, 36 + i * 4, "<I", value)
            _write_root(buf, 164, self.root, 4)
            buf[476:479] = self.version_encoded[:3].ljust(3, b"\0")
            buf[479] = self.lock_semaphore & 0xFF
        else:
            _put(buf, 32, "<Q", self.bid_next_p)
            _put(buf, 40, "<I", self.unique)
            for i, value in enumerate(self.nid_counters[:32]):
                _put(buf, 44 + i * 4, "<I", value)
            _write_root(buf, 180, self.root, 8)
            _put(buf, 516, "<Q", self.bid_next_b)
            buf[528:531] = self.version_encoded[:3].ljust(3, b"\0")
            buf[531] = self.lock_semaphore & 0xFF
        if recalculate_crc:
            _put(buf, 4, "<I", crc32(buf, 8, 471))
            if cfg.format is not PstFormat.ANSI:
                _put(buf, 524, "<I", crc32(buf, 8, 516))
        return bytes(buf)


def _parse_root(data: bytes, offset: int, width: int) -> dict[str, int]:
    if width == 4:
        values = struct.unpack_from("<IIIII I I I I BBH", data, offset)
    else:
        values = struct.unpack_from("<IQQQQ Q Q Q Q BBH", data, offset)
    return {
        "orphans": values[0],
        "file_eof": values[1],
        "amap_last": values[2],
        "amap_free": values[3],
        "pmap_free": values[4],
        "nbt_bid": values[5],
        "nbt_position": values[6],
        "bbt_bid": values[7],
        "bbt_position": values[8],
        "amap_valid": values[9],
        "ar_vec": values[10],
        "ar_count": values[11],
    }


def _write_root(buf: bytearray, offset: int, root: Mapping[str, int], width: int) -> None:
    keys = (
        "orphans",
        "file_eof",
        "amap_last",
        "amap_free",
        "pmap_free",
        "nbt_bid",
        "nbt_position",
        "bbt_bid",
        "bbt_position",
    )
    vals = [int(root.get(key, 0)) for key in keys]
    if width == 4:
        struct.pack_into(
            "<IIIII I I I I BBH",
            buf,
            offset,
            *vals,
            int(root.get("amap_valid", 0)),
            int(root.get("ar_vec", 0)),
            int(root.get("ar_count", 0)),
        )
    else:
        struct.pack_into(
            "<IQQQQ Q Q Q Q BBH",
            buf,
            offset,
            *vals,
            int(root.get("amap_valid", 0)),
            int(root.get("ar_vec", 0)),
            int(root.get("ar_count", 0)),
        )


@dataclass(frozen=True)
class ParsedPage:
    offset: int
    trailer: PageTrailer
    entry_count: int
    max_entries: int
    entry_size: int
    level: int
    data: bytes


@dataclass(frozen=True)
class IntermediatePageEntry:
    key: int
    child_bid: int
    child_position: int


class PstReader:
    """Read physical/NDB structures while retaining the original file bytes."""

    def __init__(self, source: bytes | bytearray | memoryview | str | Path | BinaryIO) -> None:
        if hasattr(source, "read"):
            self.data = bytes(source.read())
        elif isinstance(source, (str, Path)):
            self.data = Path(source).read_bytes()
        else:
            self.data = bytes(source)
        self.header = PstHeader.parse(self.data)
        self.config = self.header.config

    @classmethod
    def open(cls, source: str | Path) -> PstReader:
        return cls(source)

    @classmethod
    def from_bytes(cls, data: bytes | bytearray | memoryview) -> PstReader:
        return cls(data)

    def _page_trailer(self, offset: int) -> PageTrailer:
        cfg = self.config
        pos = offset + cfg.trailer_offset
        _check(self.data, pos, cfg.page_trailer_size, "page trailer")
        page_type, repeated, signature = struct.unpack_from("<BBH", self.data, pos)
        if cfg.format is PstFormat.ANSI:
            # ANSI: the block id comes before the CRC
            block_id, crc = struct.unpack_from("<II", self.data, pos + 4)
            return PageTrailer(page_type, repeated, signature, crc, block_id, 4, trailer_size=cfg.page_trailer_size)
        (crc,) = struct.unpack_from("<I", self.data, pos + 4)
        block_id = _u(self.data, pos + 8, "<Q")
        unknown = _u(self.data, pos + 16, "<Q") if cfg.format is PstFormat.UNICODE_4K else 0
        return PageTrailer(page_type, repeated, signature, crc, block_id, 8, unknown, cfg.page_trailer_size)

    def read_amap_page(self, offset: int | None = None) -> AllocationMapPage:
        """Read an allocation-map page, defaulting to ROOT.ibAMapLast."""
        position = self.header.root.get("amap_last", 0) if offset is None else offset
        if position <= 0:
            raise FormatError("PST does not contain an allocation-map page reference")
        if position % self.config.page_size:
            raise FormatError(f"AMap offset {position} is not aligned to {self.config.page_size}")
        _check(self.data, position, self.config.page_size, "AMap page")
        return AllocationMapPage.from_page(
            self.data[position : position + self.config.page_size],
            self.header.format,
            position // self.config.page_size,
        )

    def read_amap_pages(self) -> tuple[AllocationMapPage, ...]:
        """Read the contiguous AMap chain emitted by :class:`PstWriter`."""
        first = first_amap_position(self.header.format)
        result: list[AllocationMapPage] = []
        index = 0
        while first + index * self.config.amap_byte_coverage + self.config.page_size <= len(self.data):
            position = first + index * self.config.amap_byte_coverage
            try:
                trailer = self._page_trailer(position)
            except FormatError:
                break
            if trailer.page_type != 0x84:
                break
            result.append(
                AllocationMapPage.from_page(
                    self.data[position : position + self.config.page_size],
                    self.header.format,
                    index,
                )
            )
            result[-1].base_offset = position
            index += 1
        return tuple(result)

    def read_page(self, offset: int) -> ParsedPage:
        cfg = self.config
        # a page is placed in the 64-byte (4K format: 512-byte) slots of the allocation map, not at multiples of its size
        if offset % cfg.block_allocation_unit:
            raise FormatError(f"page offset {offset} is not aligned to {cfg.block_allocation_unit}")
        _check(self.data, offset, cfg.page_size, "page")
        trailer = self._page_trailer(offset)
        meta = offset + cfg.page_data_size
        if cfg.format is PstFormat.UNICODE_4K:
            count, maximum, entry_size, level = struct.unpack_from("<HHBB", self.data, meta)
        else:
            count, maximum, entry_size, level = struct.unpack_from("<BBBB", self.data, meta)
        if count > maximum or entry_size == 0 and count:
            raise FormatError(f"page at {offset} has invalid entry metadata")
        if entry_size and count * entry_size > cfg.page_data_size:
            raise FormatError(f"page at {offset} entries exceed page data")
        return ParsedPage(
            offset,
            trailer,
            count,
            maximum,
            entry_size,
            level,
            self.data[offset : offset + cfg.page_data_size],
        )

    def read_bbt_page(self, offset: int) -> tuple[ParsedPage, tuple[BbtEntry, ...]]:
        page = self.read_page(offset)
        cfg = self.config
        size = cfg.bbt_entry_size
        if page.entry_size not in (0, size):
            raise FormatError(f"BBT page at {offset} has cbEnt={page.entry_size}, expected {size}")
        if page.level != 0:
            return page, ()
        entries: list[BbtEntry] = []
        for index in range(min(page.entry_count, len(page.data) // size)):
            pos = index * size
            if cfg.format is PstFormat.ANSI:
                bid, ib, cb, references = struct.unpack_from("<IIHH", page.data, pos)
                width = 4
            elif cfg.format is PstFormat.UNICODE_4K:
                # BREF, cb, cbInflated, cRef and 16 bits that Outlook sets on some full blocks
                bid, ib, cb, inflated, references, _flags = struct.unpack_from("<QQHHHH", page.data, pos)
                width = 8
            else:
                bid, ib, cb, references = struct.unpack_from("<QQHH", page.data, pos)
                inflated = 0
                width = 8
            if cfg.format is PstFormat.ANSI:
                inflated = 0
            entries.append(
                BbtEntry(
                    BlockReference(bid, ib, width),
                    cb,
                    references,
                    cfg.block_allocation_unit,
                    cfg.block_trailer_size,
                    inflated,
                )
            )
        return page, tuple(entries)

    def read_nbt_page(self, offset: int) -> tuple[ParsedPage, tuple[NbtEntry, ...]]:
        page = self.read_page(offset)
        cfg = self.config
        size = cfg.nbt_entry_size
        if page.entry_size not in (0, size):
            raise FormatError(f"NBT page at {offset} has cbEnt={page.entry_size}, expected {size}")
        if page.level != 0:
            return page, ()
        entries: list[NbtEntry] = []
        for index in range(min(page.entry_count, len(page.data) // size)):
            pos = index * size
            if cfg.format is PstFormat.ANSI:
                nid, bid, sub, parent = struct.unpack_from("<IIII", page.data, pos)
                width = 4
            else:
                nid, padding, bid, sub, parent, padding2 = struct.unpack_from("<IIQQII", page.data, pos)
                del padding, padding2
                width = 8
            entries.append(NbtEntry(nid, bid, sub, parent, width))
        return page, tuple(entries)

    def read_intermediate_page(self, offset: int, *, kind: str) -> tuple[ParsedPage, tuple[IntermediatePageEntry, ...]]:
        if kind not in {"bbt", "nbt"}:
            raise ValueError("kind must be 'bbt' or 'nbt'")
        page = self.read_page(offset)
        if page.level == 0:
            return page, ()
        width = 4 if self.config.format is PstFormat.ANSI else 8
        # an intermediate page holds BTENTRYs (a key and a BREF); a page of the first version of this writer
        # (and of the NBT leaf entry size) is still read
        sizes = {12 if width == 4 else 24}
        sizes.add(self.config.bbt_entry_size if kind == "bbt" else self.config.nbt_entry_size)
        if page.entry_size not in (0, *sizes):
            raise FormatError(f"{kind.upper()} page at {offset} has an invalid entry size")
        result: list[IntermediatePageEntry] = []
        for index in range(page.entry_count):
            start = index * page.entry_size
            if width == 4:
                key, bid, position = struct.unpack_from("<III", page.data, start)
            elif page.entry_size == 32:
                key, _padding, bid, position, _parent, _padding2 = struct.unpack_from("<IIQQII", page.data, start)
            else:
                key, bid, position = struct.unpack_from("<QQQ", page.data, start)
            result.append(IntermediatePageEntry(key, bid, position))
        return page, tuple(result)

    def btree_pages(self, kind: str) -> tuple[int, ...]:
        if kind not in {"bbt", "nbt"}:
            raise ValueError("kind must be 'bbt' or 'nbt'")
        root = self.header.root.get(f"{kind}_position", 0)
        if not root:
            return ()
        reader = self.read_bbt_page if kind == "bbt" else self.read_nbt_page
        return tuple(self._walk_pages(root, reader))

    def read_bbt_intermediate_page(self, offset: int) -> tuple[ParsedPage, tuple[IntermediatePageEntry, ...]]:
        return self.read_intermediate_page(offset, kind="bbt")

    def read_nbt_intermediate_page(self, offset: int) -> tuple[ParsedPage, tuple[IntermediatePageEntry, ...]]:
        return self.read_intermediate_page(offset, kind="nbt")

    def _walk_pages(self, root_position: int, read_page: object) -> Iterator[int]:
        seen: set[int] = set()
        pending = [root_position]
        while pending:
            position = pending.pop()
            if position in seen or position < 0:
                continue
            seen.add(position)
            try:
                page = self.read_page(position)
            except FormatError:
                continue
            yield position
            if page.level:
                width = 4 if self.config.format is PstFormat.ANSI else 8
                # Intermediate BT entries are (key, child BID, child offset).
                # The offset is the third integer, not the child BID.
                child_offset = width * 2
                for index in range(page.entry_count):
                    start = index * page.entry_size
                    if start + child_offset + width <= len(page.data):
                        child_position = int.from_bytes(
                            page.data[start + child_offset : start + child_offset + width], "little"
                        )
                        if child_position % self.config.block_allocation_unit == 0:
                            pending.append(child_position)

    def bbt_entries(self) -> tuple[BbtEntry, ...]:
        root = self.header.root.get("bbt_position", 0)
        if not root:
            return ()
        entries: list[BbtEntry] = []
        for position in self._walk_pages(root, self.read_bbt_page):
            try:
                _, page_entries = self.read_bbt_page(position)
            except FormatError:
                continue
            entries.extend(page_entries)
        return tuple(sorted(entries, key=lambda entry: entry.reference.block_id))

    def nbt_entries(self) -> tuple[NbtEntry, ...]:
        root = self.header.root.get("nbt_position", 0)
        if not root:
            return ()
        entries: list[NbtEntry] = []
        for position in self._walk_pages(root, self.read_nbt_page):
            try:
                _, page_entries = self.read_nbt_page(position)
            except FormatError:
                continue
            entries.extend(page_entries)
        return tuple(sorted(entries, key=lambda entry: entry.nid))

    def read_block_trailer(self, entry: BbtEntry) -> BlockTrailer:
        ref = entry.reference
        trailer_size = self.config.block_trailer_size
        end = ref.position + BlockAllocation.calculate_block_size(
            entry.size + trailer_size, self.config.block_allocation_unit
        )
        pos = end - trailer_size
        _check(self.data, pos, trailer_size, "block trailer")
        cb, signature = struct.unpack_from("<HH", self.data, pos)
        if ref.width == 4:
            bid, crc = struct.unpack_from("<II", self.data, pos + 4)  # ANSI: the block id comes first
            return BlockTrailer(cb, signature, crc, bid, 4, trailer_size=trailer_size)
        (crc,) = struct.unpack_from("<I", self.data, pos + 4)
        bid = _u(self.data, pos + 8, "<Q")
        if self.config.format is PstFormat.UNICODE_4K:
            unknown1, uncompressed, unknown2 = struct.unpack_from("<HHI", self.data, pos + 16)
            return BlockTrailer(cb, signature, crc, bid, 8, unknown1, uncompressed, unknown2, trailer_size)
        return BlockTrailer(cb, signature, crc, bid, 8, trailer_size=trailer_size)

    def read_block(self, entry: BbtEntry) -> bytes:
        _check(self.data, entry.reference.position, entry.size, "block data")
        payload = self.data[entry.reference.position : entry.reference.position + entry.size]
        method = self.header.crypt_method
        if entry.reference.block_id & 2:
            return payload
        if self.config.format is PstFormat.UNICODE_4K:
            # a data block of the 4K format may be stored deflated; its trailer then names the size of the data
            trailer = self.read_block_trailer(entry)
            if trailer.uncompressed_size > entry.size and payload[:1] == b"x":
                import zlib

                try:
                    inflated = zlib.decompress(payload)
                except zlib.error as exc:
                    raise FormatError(f"compressed block cannot be inflated: {exc}") from exc
                if len(inflated) != trailer.uncompressed_size:
                    raise FormatError("compressed block has an unexpected inflated size")
                payload = inflated
        if method == 1:
            # SL/SI subnode index blocks are structural and remain cleartext in
            # Outlook stores; HN/data blocks carry the configured transform.
            if payload[:2] == b"\x02\x00":
                return payload
            from .encryption import permute

            return permute(payload, decrypt=True)
        if method == 2:
            from .encryption import cyclic

            return cyclic(payload, entry.reference.block_id, decrypt=True)
        if method not in (0, 1, 2, 0xFF):
            raise FormatError(f"unsupported PST crypt method {method}")
        return payload

    def diagnostics(self) -> tuple[Diagnostic, ...]:
        return StructuralDiagnostics(self).run()

    def subnode_entries(self, block: bytes, *, width: int | None = None) -> tuple[SubnodeEntry, ...]:
        """Parse an SLBLOCK into direct-subnode references."""
        width = width or (4 if self.config.format is PstFormat.ANSI else 8)
        if len(block) < 8:
            return ()
        block_type, level, count = struct.unpack_from("<BBH", block, 0)
        if block_type != 2 or level != 0:
            return ()
        entry_size = 12 if width == 4 else 24
        start = 8
        result: list[SubnodeEntry] = []
        for index in range(count):
            pos = start + index * entry_size
            if pos + entry_size > len(block):
                break
            if width == 4:
                nid, data_bid, sub_bid = struct.unpack_from("<III", block, pos)
            else:
                nid = _u(block, pos, "<I")
                data_bid = _u(block, pos + 8, "<Q")
                sub_bid = _u(block, pos + 16, "<Q")
            result.append(SubnodeEntry(nid, data_bid, sub_bid))
        return tuple(result)


class HeapClientSignature(IntEnum):
    TABLE_CONTEXT = 0x7C
    BTREE = 0xB5
    PROPERTY_CONTEXT = 0xBC


@dataclass(frozen=True)
class HeapId:
    value: int

    @property
    def type(self) -> int:
        return self.value & 0x1F

    @property
    def index(self) -> int:
        return (self.value >> 5) & 0x7FF

    @property
    def block_index(self) -> int:
        return (self.value >> 16) & 0xFFFF

    def split(self, wide: bool = False) -> tuple[int, int]:
        """``(block index, allocation index)``.

        [MS-PST] gives 11 bits to the allocation and 16 to the block. The 4K format (version 36, not in the
        specification) gives 14 and 13, as libpff and XstReader read the files of Outlook; Outlook's repair
        tool accepts a store written so and rejects one with the layout of the specification.
        """
        if wide:
            return (self.value >> 19) & 0x1FFF, (self.value >> 5) & 0x3FFF
        return self.block_index, self.index

    @classmethod
    def create(cls, index: int, block_index: int, hid_type: int = 0) -> HeapId:
        if not 0 <= hid_type < 32 or not 0 <= index < 2048 or not 0 <= block_index < 65536:
            raise ValueError("HID components exceed their PST bit fields")
        return cls(hid_type | (index << 5) | (block_index << 16))


@dataclass(frozen=True)
class HeapNodeId:
    value: int

    @property
    def is_heap_id(self) -> bool:
        return (self.value & 0x1F) == NidType.HID

    @property
    def is_subnode_id(self) -> bool:
        return not self.is_heap_id

    @property
    def heap_id(self) -> HeapId | None:
        return HeapId(self.value) if self.is_heap_id else None


@dataclass(frozen=True)
class HeapOnNodeHeader:
    heap_page_map_offset: int
    signature: int
    client_signature: int
    user_root: HeapId
    fill_level_map: int

    SIZE = 12
    SIGNATURE = 0xEC

    @classmethod
    def parse(cls, data: bytes, offset: int = 0) -> HeapOnNodeHeader:
        _check(data, offset, cls.SIZE, "HN header")
        page_map, signature, client, root, fills = struct.unpack_from("<HBBII", data, offset)
        return cls(page_map, signature, client, HeapId(root), fills)

    def fill_level(self, block_index: int) -> int:
        if not 0 <= block_index < 8:
            raise ValueError("HN fill-level map has eight entries")
        return (self.fill_level_map >> (block_index * 4)) & 0xF


@dataclass(frozen=True)
class HeapPageMap:
    allocation_count: int
    free_count: int
    allocations: tuple[int, ...]

    @classmethod
    def parse(cls, data: bytes, offset: int) -> HeapPageMap:
        _check(data, offset, 4, "HN page map")
        count, free = struct.unpack_from("<HH", data, offset)
        _check(data, offset + 4, (count + 1) * 2, "HN allocation map")
        values = struct.unpack_from("<" + "H" * (count + 1), data, offset + 4)
        return cls(count, free, tuple(values))

    @property
    def size(self) -> int:
        return 4 + 2 * len(self.allocations)

    def allocation(self, index: int, data: bytes) -> bytes:
        """Return the zero-based allocation used by low-level page-map tests."""
        if index < 0 or index >= self.allocation_count:
            raise IndexError(index)
        start, end = self.allocations[index : index + 2]
        if end < start or end > len(data):
            raise FormatError("HN allocation points outside the node")
        return data[start:end]

    def allocation_for_hid(self, hid_index: int, data: bytes, heap_header: HeapOnNodeHeader) -> bytes:
        """Resolve the one-based HID index used by MS-PST HN allocations."""
        if hid_index <= 0 or hid_index > self.allocation_count:
            raise IndexError(hid_index)
        start = self.allocations[hid_index - 1]
        end = self.allocations[hid_index] if hid_index < len(self.allocations) else heap_header.heap_page_map_offset
        if end < start or end > len(data):
            raise FormatError("HN HID allocation points outside the node")
        return data[start:end]


@dataclass(frozen=True)
class BthHeader:
    kind: int
    key_size: int
    entry_size: int
    index_levels: int
    root: HeapId

    SIZE = 8

    @classmethod
    def parse(cls, data: bytes, offset: int = 0) -> BthHeader:
        _check(data, offset, cls.SIZE, "BTH header")
        kind, key_size, entry_size, levels, root = struct.unpack_from("<BBBBI", data, offset)
        if kind != HeapClientSignature.BTREE:
            raise FormatError(f"invalid BTH signature 0x{kind:02X}")
        if key_size not in (2, 4, 8, 16):
            raise FormatError(f"invalid BTH key size {key_size}")
        if not 0 < entry_size <= 32:
            raise FormatError(f"invalid BTH entry size {entry_size}")
        return cls(kind, key_size, entry_size, levels, HeapId(root))

    @property
    def record_size(self) -> int:
        return self.key_size + self.entry_size


@dataclass(frozen=True)
class PropertyRecord:
    property_id: int
    property_type: int
    value_or_hnid: bytes

    @property
    def value_hnid(self) -> int:
        if len(self.value_or_hnid) != 4:
            raise FormatError("property value is not an HNID")
        return cast(int, struct.unpack("<I", self.value_or_hnid)[0])


@dataclass(frozen=True)
class SubnodeEntry:
    nid: int
    data_bid: int
    subnode_bid: int


@dataclass(frozen=True)
class DirectSubnodePropertyContext:
    """Property records whose values are stored in a direct subnode HN."""

    records: tuple[PropertyRecord, ...]
    subnode: SubnodeEntry

    @classmethod
    def parse(cls, heap: HeapOnNode, subnode: SubnodeEntry) -> DirectSubnodePropertyContext:
        return cls(heap.property_records(), subnode)

    def get(self, property_id: int) -> PropertyRecord | None:
        return next((record for record in self.records if record.property_id == property_id), None)


@dataclass(frozen=True)
class TableColumnDescriptor:
    property_id: int
    property_type: int
    data_offset: int
    data_size: int
    existence_bit: int

    SIZE = 8

    @classmethod
    def parse(cls, data: bytes, offset: int = 0) -> TableColumnDescriptor:
        _check(data, offset, cls.SIZE, "TCOLDESC")
        property_type, property_id, data_offset, data_size, bit = struct.unpack_from("<HHHBB", data, offset)
        return cls(property_id, property_type, data_offset, data_size, bit)

    def to_bytes(self) -> bytes:
        return struct.pack(
            "<HHHBB",
            self.property_type,
            self.property_id,
            self.data_offset,
            self.data_size,
            self.existence_bit,
        )


@dataclass(frozen=True)
class TableContextInfo:
    column_count: int
    row_offsets: tuple[int, int, int, int]
    row_index: HeapId
    rows: HeapNodeId
    index: HeapId
    columns: tuple[TableColumnDescriptor, ...]
    signature: int

    @classmethod
    def parse(cls, data: bytes, offset: int = 0) -> TableContextInfo:
        _check(data, offset, 22, "TCINFO")
        signature, count, *values = struct.unpack_from("<BBHHHHIII", data, offset)
        row_offsets = tuple(values[:4])
        row_index, rows, index = (HeapId(values[4]), HeapNodeId(values[5]), HeapId(values[6]))
        columns = tuple(TableColumnDescriptor.parse(data, offset + 22 + i * 8) for i in range(count))
        return cls(count, row_offsets, row_index, rows, index, columns, signature)

    @property
    def cell_existence_bytes(self) -> int:
        return (self.column_count + 7) // 8

    @property
    def row_size(self) -> int:
        # rgib[3] is TCI_bm: the end of the cell-existence block.  The
        # first offset only ends the 4/8-byte value group.
        return self.row_offsets[3]

    def to_bytes(self) -> bytes:
        if not 0 <= self.signature <= 0xFF:
            raise ValueError("TCINFO signature must fit in one byte")
        if len(self.columns) != self.column_count:
            raise ValueError("TCINFO column count does not match descriptors")
        if len(self.row_offsets) != 4:
            raise ValueError("TCINFO requires four row offsets")
        raw = bytearray(
            struct.pack(
                "<BBHHHHIII",
                self.signature,
                self.column_count,
                *self.row_offsets,
                int(self.row_index.value),
                int(self.rows.value),
                int(self.index.value),
            )
        )
        for column in self.columns:
            raw.extend(column.to_bytes())
        return bytes(raw)

    def validate(self) -> None:
        if self.signature != int(HeapClientSignature.TABLE_CONTEXT):
            raise FormatError("invalid TCINFO signature")
        if len(self.columns) != self.column_count:
            raise FormatError("TCINFO column count does not match descriptors")
        if self.row_offsets != tuple(sorted(self.row_offsets)):
            raise FormatError("TCINFO row offsets are not monotonic")
        if self.row_size < self.cell_existence_bytes + 4:
            raise FormatError("TCINFO row size is too small")
        for column in self.columns:
            if column.data_size <= 0:
                raise FormatError("TCOLDESC data size must be positive")
            if column.data_offset + column.data_size > self.row_size - self.cell_existence_bytes:
                raise FormatError("TCOLDESC points outside the row matrix")
            if column.existence_bit >= self.column_count:
                raise FormatError("TCOLDESC existence bit is outside the CEB")


@dataclass(frozen=True)
class TableRowId:
    row_id: int
    row_index: int

    @classmethod
    def parse(cls, data: bytes, offset: int = 0, *, ansi: bool = False) -> TableRowId:
        width = 6 if ansi else 8
        _check(data, offset, width, "TCROWID")
        row_id = _u(data, offset, "<I")
        row_index = _u(data, offset + 4, "<H" if ansi else "<I")
        return cls(row_id, row_index)


@dataclass
class TableRow:
    info: TableContextInfo
    row_id: TableRowId | None = None
    existence: bytearray = field(default_factory=bytearray)
    values: dict[int, bytes] = field(default_factory=dict)

    def __post_init__(self) -> None:
        if not self.existence:
            # a new row: its existence bits are all clear except those of the row id and row version
            self.existence = bytearray(self.info.cell_existence_bytes)
            for column in self.info.columns:
                if column.property_id in (0x67F2, 0x67F3):
                    self.set_cell_exists(column.property_id)

    def cell_exists(self, property_id: int) -> bool:
        column = next(column for column in self.info.columns if column.property_id == property_id)
        byte_index, bit_index = divmod(column.existence_bit, 8)
        if byte_index >= len(self.existence):
            return False
        # PST stores the CEB byte in reverse bit order.
        return bool(self.existence[byte_index] & (0x80 >> bit_index))

    def set_cell_exists(self, property_id: int, value: bool = True) -> None:
        column = next(column for column in self.info.columns if column.property_id == property_id)
        byte_index, bit_index = divmod(column.existence_bit, 8)
        while len(self.existence) <= byte_index:
            self.existence.append(0)
        mask = 0x80 >> bit_index
        if value:
            self.existence[byte_index] |= mask
        else:
            self.existence[byte_index] &= ~mask


@dataclass(frozen=True)
class HeapOnNode:
    header: HeapOnNodeHeader
    page_maps: tuple[HeapPageMap, ...]
    allocations: tuple[bytes, ...]
    raw: bytes = b""
    raw_blocks: tuple[bytes, ...] = ()
    page_map_offsets: tuple[int, ...] = ()
    wide_hid: bool = False  # the HID layout of the 4K format

    @classmethod
    def parse(cls, data: bytes) -> HeapOnNode:
        header = HeapOnNodeHeader.parse(data)
        if header.signature != HeapOnNodeHeader.SIGNATURE:
            raise FormatError(f"invalid HN signature 0x{header.signature:02X}")
        # HNPAGEMAP offsets are relative to each HN block.  For the first block
        # this is directly usable; subsequent block headers are represented by
        # a two-byte offset and are handled conservatively below.
        page_map = HeapPageMap.parse(data, header.heap_page_map_offset)
        allocations = tuple(page_map.allocation(i, data) for i in range(page_map.allocation_count))
        return cls(header, (page_map,), allocations, data, (data,), (header.heap_page_map_offset,))

    @classmethod
    def parse_blocks(cls, blocks: Iterable[bytes], *, wide_hid: bool = False) -> HeapOnNode:
        materialized = tuple(bytes(block) for block in blocks)
        if not materialized:
            raise FormatError("HN requires at least one data block")
        header = HeapOnNodeHeader.parse(materialized[0])
        if header.signature != HeapOnNodeHeader.SIGNATURE:
            raise FormatError(f"invalid HN signature 0x{header.signature:02X}")
        page_maps: list[HeapPageMap] = []
        offsets: list[int] = []
        for index, data in enumerate(materialized):
            page_map_offset = header.heap_page_map_offset if index == 0 else struct.unpack_from("<H", data, 0)[0]
            minimum = HeapOnNodeHeader.SIZE if index == 0 else 2
            if page_map_offset < minimum:
                raise FormatError("HN page-map offset precedes its block header")
            page_map = HeapPageMap.parse(data, page_map_offset)
            page_maps.append(page_map)
            offsets.append(page_map_offset)
        allocations = tuple(page_maps[0].allocation(i, materialized[0]) for i in range(page_maps[0].allocation_count))
        return cls(
            header,
            tuple(page_maps),
            allocations,
            materialized[0],
            materialized,
            tuple(offsets),
            wide_hid,
        )

    def allocation_for_hid(self, hid: HeapId) -> bytes:
        block_index, index = hid.split(self.wide_hid)
        if block_index >= len(self.page_maps):
            raise FormatError("HN HID points outside the available data blocks")
        data = self.raw_blocks[block_index] if self.raw_blocks else self.raw
        page_map = self.page_maps[block_index]
        page_map_offset = (
            self.page_map_offsets[block_index] if self.page_map_offsets else self.header.heap_page_map_offset
        )
        if index <= 0 or index > page_map.allocation_count:
            raise IndexError(index)
        start = page_map.allocations[index - 1]
        end = page_map.allocations[index] if index < len(page_map.allocations) else page_map_offset
        if end < start or end > len(data):
            raise FormatError("HN HID allocation points outside the node")
        return data[start:end]

    def bth(self, allocation: bytes | None = None) -> BthHeader:
        value = self.allocations[0] if allocation is None else allocation
        return BthHeader.parse(value)

    def bth_records(self, allocation: bytes | None = None) -> tuple[tuple[bytes, bytes], ...]:
        bth = self.bth()
        if bth.root.value == 0:
            return ()
        if allocation is None and bth.root.index != self.header.user_root.index:
            value = self.allocation_for_hid(bth.root)
            start = 0
        else:
            value = self.allocations[0] if allocation is None else allocation
            start = BthHeader.SIZE
        records = []
        for pos in range(start, len(value) - bth.record_size + 1, bth.record_size):
            records.append((value[pos : pos + bth.key_size], value[pos + bth.key_size : pos + bth.record_size]))
        return tuple(records)

    def property_records(self) -> tuple[PropertyRecord, ...]:
        result: list[PropertyRecord] = []
        bth = self.bth()
        for key, value in self.bth_records():
            if bth.key_size == 2 and len(key) == 2 and len(value) == 6:
                prop_id = struct.unpack("<H", key)[0]
                prop_type = struct.unpack("<H", value[:2])[0]
                result.append(PropertyRecord(prop_id, prop_type, value[2:6] + b"\0\0"))
            elif bth.key_size == 4 and len(key) == 4 and len(value) == 6:
                prop_id, prop_type = struct.unpack("<HH", key)
                result.append(PropertyRecord(prop_id, prop_type, value))
        return tuple(result)


@dataclass(frozen=True)
class NameId:
    property_id_or_offset: int
    is_string: bool
    guid_index: int
    property_index: int

    SIZE = 8

    @property
    def property_id(self) -> int:
        return 0x8000 + self.property_index

    def to_bytes(self) -> bytes:
        # N occupies bit 0; wGuid occupies bits 1..15.
        guid = ((self.guid_index & 0x7FFF) << 1) | (1 if self.is_string else 0)
        return struct.pack("<IHH", self.property_id_or_offset, guid, self.property_index)

    @classmethod
    def parse(cls, data: bytes, offset: int = 0) -> NameId:
        _check(data, offset, cls.SIZE, "NAMEID")
        prop, guid, index = struct.unpack_from("<IHH", data, offset)
        return cls(prop, bool(guid & 1), (guid >> 1) & 0x7FFF, index)

    @property
    def bucket(self) -> int:
        first, second = struct.unpack("<II", self.to_bytes())
        return cast(int, (first ^ (second & 0xFFFF)) % 251)

    @staticmethod
    def calculate_bucket(value: bytes) -> int:
        if len(value) != 8:
            raise ValueError("NAMEID bucket input must be eight bytes")
        first, second = struct.unpack("<II", value)
        return cast(int, (first ^ (second & 0xFFFF)) % 251)


@dataclass(frozen=True)
class NamedProperty:
    property_set: str
    name: str | int
    is_string: bool
    source_identity: str


MAPI_PROPERTY_SET_GUID = uuid.UUID("00020328-0000-0000-c000-000000000046")
PUBLIC_STRINGS_PROPERTY_SET_GUID = uuid.UUID("00020329-0000-0000-c000-000000000046")


class NamedPropertyMap:
    """Outlook NAMEID map with GUID, entry, and string stream support.

    ``source_identity`` is retained as fixture provenance, but is not part of
    the Outlook identity: the same GUID/name pair always receives the same
    property ID.  Custom GUIDs are represented by ``wGuid = index + 3``;
    MAPI and Public Strings use the reserved values 1 and 2.
    """

    def __init__(self, entries: Iterable[NamedProperty] = (), *, guids: Iterable[uuid.UUID | str] = ()) -> None:
        self._entries: dict[tuple[str, str, bool], tuple[NamedProperty, int]] = {}
        self._by_id: dict[int, NamedProperty] = {}
        self._next_index = 0x8000
        self._guids: list[uuid.UUID] = []
        self._guid_indices: dict[uuid.UUID, int] = {}
        self._string_offsets: dict[str, int] = {}
        self._string_data = bytearray()
        for value in guids:
            self._register_guid(value)
        for entry in entries:
            self.add(entry)

    @staticmethod
    def _guid(value: str | uuid.UUID) -> uuid.UUID | None:
        try:
            return value if isinstance(value, uuid.UUID) else uuid.UUID(value.strip("{}"))
        except (ValueError, AttributeError):
            return None

    def _register_guid(self, value: str | uuid.UUID) -> int:
        guid = self._guid(value)
        if guid is None:
            raise ValueError(f"invalid property-set GUID: {value!r}")
        if guid in (MAPI_PROPERTY_SET_GUID, PUBLIC_STRINGS_PROPERTY_SET_GUID):
            return -1
        existing = self._guid_indices.get(guid)
        if existing is not None:
            return existing
        self._guid_indices[guid] = len(self._guids)
        self._guids.append(guid)
        return len(self._guids) - 1

    @staticmethod
    def _key(entry: NamedProperty) -> tuple[str, str, bool]:
        return (entry.property_set.strip("{}").lower(), str(entry.name), entry.is_string)

    def add(self, entry: NamedProperty) -> int:
        key = self._key(entry)
        existing = self._entries.get(key)
        if existing is not None:
            return existing[1]
        guid = self._guid(entry.property_set)
        if guid is not None and guid not in (
            MAPI_PROPERTY_SET_GUID,
            PUBLIC_STRINGS_PROPERTY_SET_GUID,
        ):
            self._register_guid(guid)
        if entry.is_string:
            self._string_offset(str(entry.name))
        value = self._next_index
        if value > 0xFFFE:
            raise FormatError("NAMEID property ID space is exhausted")
        self._entries[key] = (entry, value)
        self._by_id[value] = entry
        self._next_index += 1
        return value

    def _add_with_id(self, entry: NamedProperty, property_id: int) -> None:
        if not 0x8000 <= property_id <= 0xFFFE:
            raise FormatError("NAMEID property ID is outside the valid lookup range")
        key = self._key(entry)
        existing = self._entries.get(key)
        if existing is not None and existing[1] != property_id:
            self._by_id[property_id] = entry
            self._next_index = max(self._next_index, property_id + 1)
            guid = self._guid(entry.property_set)
            if guid is not None and guid not in (
                MAPI_PROPERTY_SET_GUID,
                PUBLIC_STRINGS_PROPERTY_SET_GUID,
            ):
                self._register_guid(guid)
            if entry.is_string:
                self._string_offset(str(entry.name))
            return
        for other, other_id in self._entries.values():
            if other_id == property_id and self._key(other) != key:
                raise FormatError("NAMEID property ID is assigned to multiple names")
        self._entries[key] = (entry, property_id)
        self._by_id[property_id] = entry
        self._next_index = max(self._next_index, property_id + 1)
        guid = self._guid(entry.property_set)
        if guid is not None and guid not in (
            MAPI_PROPERTY_SET_GUID,
            PUBLIC_STRINGS_PROPERTY_SET_GUID,
        ):
            self._register_guid(guid)
        if entry.is_string:
            self._string_offset(str(entry.name))

    def get(self, entry: NamedProperty) -> int | None:
        value = self._entries.get(self._key(entry))
        return None if value is None else value[1]

    def resolve(self, property_id: int) -> NamedProperty | None:
        return self._by_id.get(property_id)

    def items(self) -> tuple[tuple[NamedProperty, int], ...]:
        return tuple(self._entries.values())

    def _guid_wire_index(self, property_set: str) -> int:
        guid = self._guid(property_set)
        if guid == MAPI_PROPERTY_SET_GUID:
            return 1
        if guid == PUBLIC_STRINGS_PROPERTY_SET_GUID:
            return 2
        if guid is None:
            # Preserve non-GUID fixture identities without pretending they are
            # Outlook GUIDs; callers can still inspect their stable NAMEID.
            return 0
        return self._register_guid(guid) + 3

    def _string_offset(self, value: str) -> int:
        existing = self._string_offsets.get(value)
        if existing is not None:
            return existing
        encoded = value.encode("utf-16le")
        offset = len(self._string_data)
        record = struct.pack("<I", len(encoded)) + encoded
        self._string_data.extend(record)
        self._string_data.extend(b"\0" * ((-len(record)) % 4))
        self._string_offsets[value] = offset
        return offset

    def name_id(self, entry: NamedProperty) -> NameId:
        property_id = self.add(entry)
        name_value = self._string_offset(str(entry.name)) if entry.is_string else int(entry.name)
        return NameId(
            name_value,
            entry.is_string,
            self._guid_wire_index(entry.property_set),
            property_id - 0x8000,
        )

    def guid_stream(self) -> bytes:
        return b"".join(value.bytes_le for value in self._guids)

    def string_stream(self) -> bytes:
        return bytes(self._string_data)

    def entry_stream(self) -> bytes:
        records = sorted((self.name_id(entry) for entry, _ in self.items()), key=lambda item: item.property_index)
        return b"".join(record.to_bytes() for record in records)

    @classmethod
    def from_streams(
        cls, guid_stream: bytes, entry_stream: bytes, string_stream: bytes = b"", *, strict: bool = True
    ) -> NamedPropertyMap:
        """Read the three NAMEID streams. With ``strict=False`` an entry whose name or property set cannot be read is
        left out (its property id stays taken) instead of failing the whole map."""
        if len(guid_stream) % 16:
            raise FormatError("NAMEID GUID stream is not a multiple of 16 bytes")
        guids = [uuid.UUID(bytes_le=guid_stream[index : index + 16]) for index in range(0, len(guid_stream), 16)]
        result = cls(guids=guids)
        if len(entry_stream) % NameId.SIZE:
            raise FormatError("NAMEID entry stream is not a multiple of 8 bytes")
        for offset in range(0, len(entry_stream), NameId.SIZE):
            name_id = NameId.parse(entry_stream, offset)
            try:
                if name_id.is_string:
                    if name_id.property_id_or_offset + 4 > len(string_stream):
                        raise FormatError("NAMEID string offset is outside the string stream")
                    length = _u(string_stream, name_id.property_id_or_offset, "<I")
                    start = name_id.property_id_or_offset + 4
                    raw = string_stream[start : start + length]
                    if len(raw) != length or length % 2:
                        raise FormatError("NAMEID string record is truncated or not UTF-16")
                    name: str | int = raw.decode("utf-16le")
                else:
                    name = name_id.property_id_or_offset
                if name_id.guid_index == 1:
                    property_set = str(MAPI_PROPERTY_SET_GUID)
                elif name_id.guid_index == 2:
                    property_set = str(PUBLIC_STRINGS_PROPERTY_SET_GUID)
                elif name_id.guid_index >= 3 and name_id.guid_index - 3 < len(guids):
                    property_set = str(guids[name_id.guid_index - 3])
                else:
                    raise FormatError(f"NAMEID wGuid {name_id.guid_index} is outside the GUID stream")
                entry = NamedProperty(property_set, name, name_id.is_string, "stream")
                result._add_with_id(entry, name_id.property_id)
            except FormatError:
                if strict:
                    raise
                result._next_index = max(result._next_index, name_id.property_id + 1)
        return result


@dataclass(frozen=True)
class PhysicalAllocation:
    """A contiguous physical allocation, expressed as a half-open range."""

    offset: int
    size: int
    aligned_size: int

    @property
    def end(self) -> int:
        return self.offset + self.aligned_size

    @property
    def range(self) -> tuple[int, int]:
        return self.offset, self.end


class PstAllocationError(FormatError):
    """Raised when an allocation would make the physical model inconsistent."""


class _RangeAllocator:
    """First-fit allocation of byte ranges.

    The ranges never overlap. Their offsets are kept sorted, and the free space between two of them (or before the
    first) is kept as a gap, so that an allocation looks at the gaps only and not at every range of a large file.
    """

    def __init__(self, start: int, alignment: int) -> None:
        if start < 0 or alignment <= 0:
            raise ValueError("invalid allocator start or alignment")
        self.start = start
        self.alignment = alignment
        self._ranges: dict[int, int] = {}
        self._offsets: list[int] = []
        self._gap_starts: list[int] = []
        self._gap_ends: dict[int, int] = {}

    @staticmethod
    def _align(value: int, alignment: int) -> int:
        return (value + alignment - 1) // alignment * alignment

    def _overlaps(self, offset: int, size: int, *, ignore: int | None = None) -> bool:
        end = offset + size
        index = bisect.bisect_right(self._offsets, offset)
        if index:
            previous = self._offsets[index - 1]
            if previous == ignore and index > 1:
                previous = self._offsets[index - 2]
            if previous != ignore and offset < previous + self._ranges[previous]:
                return True
        while index < len(self._offsets) and self._offsets[index] < end:
            if self._offsets[index] != ignore:
                return True
            index += 1
        return False

    def _neighbours(self, index: int) -> tuple[int, int | None]:
        """The end of the range before ``index`` and the offset of the range at ``index``."""
        before = self.start
        if index:
            previous = self._offsets[index - 1]
            before = previous + self._ranges[previous]
        return before, self._offsets[index] if index < len(self._offsets) else None

    def _add_gap(self, start: int, end: int | None) -> None:
        if end is not None and end > start:
            bisect.insort(self._gap_starts, start)
            self._gap_ends[start] = end

    def _remove_gap(self, start: int) -> None:
        if self._gap_ends.pop(start, None) is not None:
            del self._gap_starts[bisect.bisect_left(self._gap_starts, start)]

    def _insert(self, offset: int, size: int) -> None:
        index = bisect.bisect_left(self._offsets, offset)
        before, after = self._neighbours(index)
        self._remove_gap(before)
        self._offsets.insert(index, offset)
        self._ranges[offset] = size
        self._add_gap(before, offset)
        self._add_gap(offset + size, after)

    def _remove(self, offset: int) -> int:
        size = self._ranges[offset]
        index = bisect.bisect_left(self._offsets, offset)
        self._remove_gap(offset + size)
        del self._offsets[index]
        del self._ranges[offset]
        before, after = self._neighbours(index)
        self._remove_gap(before)
        self._add_gap(before, after)
        return size

    def reserve(self, offset: int, size: int) -> PhysicalAllocation:
        if offset < self.start or size <= 0 or offset % self.alignment:
            raise PstAllocationError("allocation is not aligned or is before the allocator")
        if self._overlaps(offset, size):
            raise PstAllocationError("allocation overlaps an existing range")
        self._insert(offset, size)
        return PhysicalAllocation(offset, size, size)

    def allocate(self, size: int, *, alignment: int | None = None) -> PhysicalAllocation:
        if size <= 0:
            raise ValueError("allocation size must be positive")
        unit = alignment or self.alignment
        if unit <= 0:
            raise ValueError("alignment must be positive")
        for gap in self._gap_starts:
            candidate = self._align(gap, unit)
            if candidate + size <= self._gap_ends[gap]:
                break
        else:
            last = self._offsets[-1] + self._ranges[self._offsets[-1]] if self._offsets else self.start
            candidate = self._align(last, unit)
        self._insert(candidate, size)
        return PhysicalAllocation(candidate, size, size)

    def release(self, offset: int) -> int:
        if offset not in self._ranges:
            raise PstAllocationError(f"unknown allocation at offset {offset}")
        return self._remove(offset)

    def resize(self, offset: int, size: int, *, alignment: int | None = None) -> PhysicalAllocation:
        if size <= 0:
            raise ValueError("allocation size must be positive")
        old = self._ranges.get(offset)
        if old is None:
            raise PstAllocationError(f"unknown allocation at offset {offset}")
        in_place = offset % (alignment or self.alignment) == 0 and (
            size <= old or not self._overlaps(offset, size, ignore=offset)
        )
        self._remove(offset)
        if in_place:
            self._insert(offset, size)
            return PhysicalAllocation(offset, size, size)
        try:
            return self.allocate(size, alignment=alignment)
        except Exception:
            self._insert(offset, old)
            raise

    @property
    def ranges(self) -> tuple[PhysicalAllocation, ...]:
        return tuple(PhysicalAllocation(offset, self._ranges[offset], self._ranges[offset]) for offset in self._offsets)

    def contains(self, offset: int) -> bool:
        return offset in self._ranges


FIRST_AMAP_POSITION = 0x4400  # [MS-PST] 2.6.1.1: the first AMap page, then one every 0x3E000 bytes
FIRST_PMAP_POSITION = 0x4600  # the first PMap page: every page below it is allocated
# the 4K format has the same layout at eight times the scale (4096-byte pages, 512-byte slots) and no page map:
# the density list sits at 0x21000, the first AMap page at 0x22000 and the first block at 0x23000
FIRST_AMAP_POSITION_4K = 0x22000


def first_amap_position(format: PstFormat) -> int:
    return FIRST_AMAP_POSITION_4K if format is PstFormat.UNICODE_4K else FIRST_AMAP_POSITION


class PstAllocator:
    """Deterministic NDB allocator with AMap/FMap/PMap policy metadata.

    AMap pages are created on demand at their coverage boundaries.  A candidate
    extent that would consume an AMap boundary is rejected, the metadata page is
    reserved, and allocation resumes after it.  This keeps large stores
    reusable without pretending that a single bitmap covers the whole file.
    """

    def __init__(self, format: PstFormat | str = PstFormat.UNICODE, *, start: int | None = None) -> None:
        self.format = PstFormat(format)
        self.config = NdbConfiguration.for_format(self.format)
        # the layout of [MS-PST] 2.6.1.1 (first AMap page at a fixed position, page map behind it) is the one of a file
        # of this library; an allocator that is given its start is a building block for tests
        self._fixed_layout = start is None and self.format is not PstFormat.UNICODE_4K
        self._anchored = start is None
        initial = start if start is not None else first_amap_position(self.format)
        if initial % self.config.page_size:
            raise ValueError("allocator start must be page aligned")
        self._ranges = _RangeAllocator(initial, self.config.block_allocation_unit)
        self._blocks: dict[int, PhysicalAllocation] = {}
        self._pages: dict[int, PhysicalAllocation] = {}
        self._amap_start = initial
        self._amap_pages: dict[int, AllocationMapPage] = {}
        self.density_list = DensityList()
        self.fmap_pages: dict[int, FMapPage] = {}
        self.pmap_pages: dict[int, PMapPage] = {}
        self.information_page_allocations: list[InformationPageAllocation] = [
            InformationPageAllocation(self.fmap_position(0), self.config.page_size, 0x82)
        ]
        self._reserve_amap_page(0)
        self.amap = AMap(self)
        self.fmap = FMap(self)
        self.pmap = PMap(self)

    @property
    def amap_pages(self) -> tuple[AllocationMapPage, ...]:
        return tuple(self._amap_pages[index] for index in sorted(self._amap_pages))

    @property
    def first_amap_position(self) -> int:
        return self._amap_start

    @property
    def amap_page_coverage(self) -> int:
        return self.config.amap_byte_coverage

    def amap_page_index(self, offset: int) -> int:
        if offset < self._amap_start:
            raise PstAllocationError("offset precedes the first AMap page")
        return (offset - self._amap_start) // self.amap_page_coverage

    def amap_page_for_offset(self, offset: int) -> AllocationMapPage:
        index = self.amap_page_index(offset)
        self._ensure_amap_page(index)
        return self._amap_pages[index]

    def _reserve_amap_page(self, index: int) -> AllocationMapPage:
        position = self._amap_start + index * self.amap_page_coverage
        existing = self._amap_pages.get(index)
        if existing is not None:
            return existing
        self._ranges.reserve(position, self.config.page_size)
        page = AllocationMapPage(
            self.format,
            index,
            bytearray(self.config.amap_data_size),
            self.config.block_allocation_unit,
            position,
        )
        self._amap_pages[index] = page
        self._pages[position] = PhysicalAllocation(position, self.config.page_size, self.config.page_size)
        for information in self.section_information_pages(index):
            self._ranges.reserve(information, self.config.page_size)
            self._pages[information] = PhysicalAllocation(information, self.config.page_size, self.config.page_size)
        return page

    def section_information_pages(self, index: int) -> tuple[int, ...]:
        """The pages behind AMap page ``index`` that are not data ([MS-PST] 2.6.1.1): a PMap page behind every
        eighth AMap page, and behind that an FMap page for every 496 AMap pages from the 129th on."""
        if not self._fixed_layout:
            return ()
        position = self._amap_start + index * self.amap_page_coverage
        result: list[int] = []
        if index % 8 == 0:
            result.append(position + self.config.page_size)
        if index >= 128 and (index - 128) % 496 == 0:
            result.append(position + 2 * self.config.page_size)
        return tuple(result)

    def fmap_position(self, number: int) -> int:
        """Where FMap page ``number`` (0 is the first) is; 32,524,288 for the first one of a 512-byte-page file."""
        if not self._fixed_layout:
            return self.config.first_information_page_position + number * self.amap_page_coverage * 496
        return self._amap_start + (128 + 496 * number) * self.amap_page_coverage + 2 * self.config.page_size

    def _ensure_amap_page(self, index: int) -> None:
        for value in range(index + 1):
            self._reserve_amap_page(value)

    def _boundary_positions(self, start: int, end: int) -> tuple[int, ...]:
        if end <= self._amap_start:
            return ()
        first = max(0, (start - self._amap_start) // self.amap_page_coverage)
        last = max(0, (end - 1 - self._amap_start) // self.amap_page_coverage)
        return tuple(self._amap_start + index * self.amap_page_coverage for index in range(first, last + 1))

    def _missing_sections(self, start: int, end: int) -> tuple[int, ...]:
        """The AMap pages that an extent reaches and that are not yet pages of the file."""
        indexes = (
            (position - self._amap_start) // self.amap_page_coverage
            for position in self._boundary_positions(start, end)
        )
        return tuple(index for index in indexes if index not in self._amap_pages)

    def _allocate_extent(self, size: int, *, alignment: int | None = None) -> PhysicalAllocation:
        aligned = BlockAllocation.calculate_block_size(size, self.config.block_allocation_unit)
        while True:
            value = self._ranges.allocate(aligned, alignment=alignment)
            missing = self._missing_sections(value.offset, value.offset + aligned)
            if not missing:
                return PhysicalAllocation(value.offset, size, aligned)
            # the extent reaches a new section: its own pages come first, then the allocation is tried again
            self._ranges.release(value.offset)
            for index in missing:
                self._ensure_amap_page(index)

    def allocate(self, size: int, *, alignment: int | None = None) -> int:
        return self.allocate_block(size, alignment=alignment).offset

    def allocate_block(self, size: int, *, alignment: int | None = None) -> PhysicalAllocation:
        if size <= 0:
            raise ValueError("allocation size must be positive")
        value = self._allocate_extent(size, alignment=alignment)
        self._blocks[value.offset] = value
        return value

    def allocate_page(self) -> PhysicalAllocation:
        value = self._allocate_extent(self.config.page_size, alignment=self.config.page_size)
        self._pages[value.offset] = value
        return value

    def reserve(self, offset: int, size: int, *, page: bool = False) -> PhysicalAllocation:
        if size <= 0:
            raise ValueError("allocation size must be positive")
        aligned = BlockAllocation.calculate_block_size(size, self.config.block_allocation_unit)
        if page and (offset % self.config.page_size or size != self.config.page_size):
            raise PstAllocationError("page allocation must be one aligned PST page")
        if offset < self._amap_start:
            raise PstAllocationError("allocation precedes the allocator")
        if page and offset == self._amap_start + self.amap_page_index(offset) * self.amap_page_coverage:
            index = self.amap_page_index(offset)
            self._ensure_amap_page(index)
            return self._pages[offset]
        for index in self._missing_sections(offset, offset + aligned):
            self._reserve_amap_page(index)
        self._ranges.reserve(offset, aligned)
        allocation = PhysicalAllocation(offset, size, aligned)
        (self._pages if page else self._blocks)[offset] = allocation
        return allocation

    def release(self, offset: int) -> None:
        if offset in {page.base_offset for page in self._amap_pages.values()}:
            raise PstAllocationError("AMap pages are allocator metadata and cannot be released")
        if offset not in self._blocks and offset not in self._pages:
            raise PstAllocationError(f"unknown allocation at offset {offset}")
        self._ranges.release(offset)
        self._blocks.pop(offset, None)
        self._pages.pop(offset, None)
        self._refresh_policy()

    def release_block(self, offset: int) -> None:
        if offset not in self._blocks:
            raise PstAllocationError("unknown block allocation")
        self.release(offset)

    def release_page(self, offset: int) -> None:
        if offset not in self._pages or offset in {page.base_offset for page in self._amap_pages.values()}:
            raise PstAllocationError("unknown or protected page allocation")
        self.release(offset)

    def resize_block(self, offset: int, size: int) -> PhysicalAllocation:
        if size <= 0:
            raise ValueError("allocation size must be positive")
        old = self._blocks.get(offset)
        if old is None:
            raise PstAllocationError("only block allocations can be resized")
        aligned = BlockAllocation.calculate_block_size(size, self.config.block_allocation_unit)
        old_range = self._ranges._ranges[offset]
        for index in self._missing_sections(offset, offset + aligned):
            self._reserve_amap_page(index)
        value = None
        try:
            value = self._ranges.resize(offset, aligned)
            if any(
                position > value.offset and self._ranges.contains(position) and position != offset
                for position in self._boundary_positions(value.offset, value.offset + aligned)
            ):
                raise PstAllocationError("resize would consume an AMap page")
        except Exception:
            current = offset if value is None else value.offset
            if self._ranges.contains(current):
                self._ranges.release(current)
            self._ranges.reserve(offset, old_range)
            raise
        result = PhysicalAllocation(value.offset, size, aligned)
        self._blocks.pop(offset)
        self._blocks[result.offset] = result
        self._refresh_policy()
        return result

    resize = resize_block

    def _refresh_policy(self) -> None:
        for page in self._amap_pages.values():
            page.bits[:] = bytes(len(page.bits))
        unit = self.config.block_allocation_unit
        coverage = self.amap_page_coverage
        for allocation in self._ranges.ranges:
            start, end = allocation.offset, allocation.end
            if end <= self._amap_start:
                continue
            first_page = max(0, (start - self._amap_start) // coverage)
            last_page = (end - 1 - self._amap_start) // coverage
            for index in range(first_page, last_page + 1):
                target = self._amap_pages.get(index)
                if target is None:
                    continue
                window_start = target.base_offset
                first = max(start, window_start)
                last = min(end, window_start + coverage)
                if first >= last:
                    continue
                first_slot = (first - window_start) // unit
                last_slot = (last - window_start + unit - 1) // unit
                target.set_range(first_slot, min(last_slot, target.slot_count))
        self.density_list.rebuild(self.amap_pages)
        self.fmap_pages.clear()
        for page in self.amap_pages:
            fmap_index, relative = divmod(page.page_index, 496)
            fmap = self.fmap_pages.setdefault(fmap_index, FMapPage(fmap_index))
            longest = max((end - start for start, end in page.free_ranges), default=0)
            fmap.set(relative, min(longest, 0xFF))
        self.pmap_pages.clear()
        if self.format is PstFormat.UNICODE_4K:
            return
        for allocation in self._pages.values():
            if allocation.offset in {page.base_offset for page in self._amap_pages.values()}:
                continue
            index = allocation.offset // self.config.page_size
            pmap_index, relative = divmod(index, 3968)
            pmap = self.pmap_pages.setdefault(pmap_index, PMapPage(pmap_index))
            pmap.set_allocated(relative)
        self.information_page_allocations = [
            InformationPageAllocation(self.fmap_position(number), self.config.page_size, 0x82)
            for number in range(1 + max(0, max(self._amap_pages) - 128) // 496)
        ]

    def ensure_information_pages(self, end: int) -> None:
        """Make the sections below ``end`` pages of the file, with their PMap and FMap pages."""
        if end > self._amap_start:
            self._ensure_amap_page((end - 1 - self._amap_start) // self.amap_page_coverage)
        self._refresh_policy()

    def validate_policy(self) -> tuple[str, ...]:
        """Validate AMap, density, FMap, PMap, and allocation ownership."""
        errors: list[str] = []
        try:
            self._refresh_policy()
        except (ValueError, PstAllocationError) as exc:
            return (str(exc),)
        owned = {allocation.offset for allocation in (*self._blocks.values(), *self._pages.values())}
        metadata = {page.base_offset for page in self._amap_pages.values()}
        for allocation in self._ranges.ranges:
            if allocation.offset not in owned and allocation.offset not in metadata:
                errors.append(f"unowned allocation at {allocation.offset}")
        for page in self._amap_pages.values():
            for allocation in (*self._blocks.values(), *self._pages.values()):
                start = max(allocation.offset, page.base_offset)
                end = min(allocation.end, page.base_offset + self.amap_page_coverage)
                if start >= end:
                    continue
                first = (start - page.base_offset) // self.config.block_allocation_unit
                last = (
                    end - page.base_offset + self.config.block_allocation_unit - 1
                ) // self.config.block_allocation_unit
                if not all(page.is_allocated(slot) for slot in range(first, min(last, page.slot_count))):
                    errors.append(f"AMap does not cover allocation at {allocation.offset}")
        return tuple(errors)

    def reclaim(self) -> tuple[PhysicalAllocation, ...]:
        """Return currently free ranges that can be reused by later allocations."""
        self._refresh_policy()
        return tuple(
            PhysicalAllocation(start, end - start, end - start)
            for page in self.amap_pages
            for start_slot, end_slot in page.free_ranges
            for start, end in (
                (
                    page.base_offset + start_slot * self.config.block_allocation_unit,
                    page.base_offset + end_slot * self.config.block_allocation_unit,
                ),
            )
            if end > start
        )

    @property
    def allocated_blocks(self) -> tuple[PhysicalAllocation, ...]:
        return tuple(self._blocks[offset] for offset in sorted(self._blocks))

    @property
    def allocated_pages(self) -> tuple[PhysicalAllocation, ...]:
        return tuple(self._pages[offset] for offset in sorted(self._pages))

    @property
    def allocated_ranges(self) -> tuple[PhysicalAllocation, ...]:
        return self._ranges.ranges

    @property
    def free_ranges(self) -> tuple[tuple[int, int], ...]:
        ranges = self._ranges.ranges
        result: list[tuple[int, int]] = []
        cursor = self._ranges.start
        for value in ranges:
            if cursor < value.offset:
                result.append((cursor, value.offset))
            cursor = max(cursor, value.end)
        return tuple(result)


@dataclass
class _MutableBlock:
    block_id: int
    position: int
    data: bytearray
    reference_count: int = 1


class PstWriter:
    """Minimal real MS-PST NDB writer.

    This deliberately writes the physical header, AMap, BBT/NBT pages, block
    trailers, page trailers, and CRCs defined by MS-PST.  It does not invent the
    package's older ``DRIT-PST-CANONICAL`` payload and is suitable for small
    structurally valid fixtures and deterministic allocator tests.
    """

    _PAGE_BBT = 0x80
    _PAGE_NBT = 0x81
    _PAGE_AMAP = 0x84
    _PAGE_TRAILER_4K_FLAG = 1  # the last eight bytes of a 4K page trailer: 1 in the pages of Outlook's files

    def __init__(self, format: PstFormat | str = PstFormat.UNICODE) -> None:
        self.format = PstFormat(format)
        self.config = NdbConfiguration.for_format(self.format)
        self.allocator = PstAllocator(self.format)
        self.blocks: dict[int, _MutableBlock] = {}
        self._nbt: dict[int, NbtEntry] = {}
        self._next_bid = 4
        self._next_page_bid = 0x400000
        self._page_bids: dict[str, list[int]] = {"bbt": [], "nbt": []}
        self._page_positions: dict[str, list[int]] = {"bbt": [], "nbt": []}
        self._external_input = False
        self._amap_bid = self._new_page_bid()
        self.header = self._new_header()
        self.header.root["amap_last"] = self.allocator._ranges.start

    @classmethod
    def create(cls, format: PstFormat | str = PstFormat.UNICODE) -> PstWriter:
        return cls(format)

    @classmethod
    def from_bytes(cls, data: bytes | bytearray | memoryview) -> PstWriter:
        reader = PstReader(data)
        result = cls(reader.header.format)
        result._external_input = reader.header.crypt_method in (1, 2)
        result.header = reader.header
        result.blocks.clear()
        result._nbt.clear()
        result.allocator = PstAllocator(reader.header.format)
        file_eof = reader.header.root.get("file_eof", len(reader.data))
        amap_start = result.allocator.first_amap_position
        for index in range(
            max(
                1,
                (max(file_eof, amap_start) - amap_start + result.config.amap_byte_coverage - 1)
                // result.config.amap_byte_coverage,
            )
        ):
            position = amap_start + index * result.config.amap_byte_coverage
            if position + result.config.page_size > len(reader.data):
                break
            try:
                trailer = reader._page_trailer(position)
            except FormatError:
                break
            if trailer.page_type != result._PAGE_AMAP:
                break
            result.allocator._ensure_amap_page(index)
            result.allocator._amap_pages[index] = AllocationMapPage.from_page(
                reader.data[position : position + result.config.page_size],
                result.format,
                index,
            )
            result.allocator._amap_pages[index].base_offset = position
            result._amap_bid = trailer.block_id
        for kind, root_key in (("bbt", "bbt_position"), ("nbt", "nbt_position")):
            root_position = reader.header.root.get(root_key, 0)
            if not root_position:
                continue
            read_page = reader.read_bbt_page if kind == "bbt" else reader.read_nbt_page
            positions = sorted(reader._walk_pages(root_position, read_page))
            result._page_positions[kind] = positions
            result._page_bids[kind] = [reader._page_trailer(pos).block_id for pos in positions]
            for position in positions:
                try:
                    result.allocator.reserve(position, result.config.page_size, page=True)
                except PstAllocationError:
                    # External PSTs may place data extents across metadata boundaries
                    # that the deterministic allocator intentionally reserves.
                    pass
        for bbt_entry in reader.bbt_entries():
            payload = reader.read_block(bbt_entry)
            result.blocks[bbt_entry.reference.block_id] = _MutableBlock(
                bbt_entry.reference.block_id,
                bbt_entry.reference.position,
                bytearray(payload),
                bbt_entry.reference_count,
            )
            try:
                result.allocator.reserve(
                    bbt_entry.reference.position,
                    bbt_entry.size + result.config.block_trailer_size,
                )
            except PstAllocationError:
                pass
        for nbt_entry in reader.nbt_entries():
            result._nbt[nbt_entry.nid] = nbt_entry
        nameid_entry = result._nbt.get(int(NodeId.create(NidType.INTERNAL, 3)))
        if (
            nameid_entry is not None
            and nameid_entry.block_id in result.blocks
            and not BlockId(nameid_entry.block_id, 4 if result.format is PstFormat.ANSI else 8).is_internal
        ):
            nameid_data = result.blocks[nameid_entry.block_id].data
            nameid_is_hn = len(nameid_data) >= 4 and nameid_data[2:4] == b"\xec\xbc"
            result._external_input = result._external_input or not nameid_is_hn
            if result._external_input and not nameid_is_hn:
                from .encryption import permute

                candidate = permute(bytes(nameid_data), decrypt=True)
                if len(candidate) >= 4 and candidate[2:4] == b"\xec\xbc":
                    for block in result.blocks.values():
                        if block.data[:2] == b"\x02\x00":
                            continue
                        block.data[:] = permute(bytes(block.data), decrypt=True)
        # both counters stay above everything that is in the file, and never go back
        result._next_bid = max(
            reader.header.bid_next_b & ~0x3, max((bid & ~0x3 for bid in result.blocks), default=0) + 4
        )
        result._next_page_bid = max(
            (reader.header.bid_next_p + 3) & ~0x3,
            max((bid & ~0x3 for bid in (*result._page_bids["bbt"], *result._page_bids["nbt"])), default=0) + 4,
        )
        result.allocator._refresh_policy()
        return result

    @classmethod
    def open(cls, source: str | Path) -> PstWriter:
        return cls.from_bytes(Path(source).read_bytes())

    def _new_header(self) -> PstHeader:
        version = {PstFormat.ANSI: 0x0F, PstFormat.UNICODE: 0x17, PstFormat.UNICODE_4K: 0x24}[self.format]
        raw = bytearray(self.config.header_size)
        struct.pack_into("<IIHHHBBII", raw, 0, 0x4E444221, 0, 0x4D53, version, 19, 1, 1, 0, 0)
        common = CommonHeader.parse(bytes(raw))
        return PstHeader(
            self.format,
            common,
            bytes(raw),
            bid_next_b=4,
            bid_next_p=4,
            unique=1,
            nid_counters=_initial_nid_counters(),
            root={"file_eof": self.allocator._ranges.start},
        )

    def _new_bid(self, *, internal: bool = False) -> int:
        """The id of a new block. Internal blocks (XBLOCK, SLBLOCK ...) have bit 1 set and share the counter of
        the data blocks: the header's ``bidNextB`` is above every block, or Outlook's repair tool gives up."""
        width = 0xFFFFFFFC if self.format is PstFormat.ANSI else 0xFFFFFFFFFFFFFFFC
        value = self._next_bid & width
        self._next_bid += 4
        return value | (2 if internal else 0)

    def _new_page_bid(self) -> int:
        """The id of a new B-tree page, from the counter that the header keeps as ``bidNextP``."""
        width = 0xFFFFFFFC if self.format is PstFormat.ANSI else 0xFFFFFFFFFFFFFFFC
        value = self._next_page_bid & width
        self._next_page_bid += 4
        return value | 2

    @property
    def bbt_entries(self) -> tuple[BbtEntry, ...]:
        return tuple(
            BbtEntry(
                BlockReference(block.block_id, block.position, 4 if self.format is PstFormat.ANSI else 8),
                len(block.data),
                block.reference_count,
                self.config.block_allocation_unit,
                self.config.block_trailer_size,
            )
            for block in sorted(self.blocks.values(), key=lambda item: item.block_id)
        )

    @property
    def nbt_entries(self) -> tuple[NbtEntry, ...]:
        return tuple(self._nbt[nid] for nid in sorted(self._nbt))

    def allocate_block(
        self,
        data: bytes = b"",
        *,
        size: int | None = None,
        block_id: int | None = None,
        reference_count: int = 1,
    ) -> int:
        payload = bytes(data)
        if size is not None:
            if size < len(payload):
                raise ValueError("size is smaller than the supplied block data")
            payload = payload.ljust(size, b"\0")
        if not payload:
            payload = b"\0"
        if len(payload) > min(self.config.max_block_size, 0xFFFF):
            raise PstAllocationError("block exceeds the NDB maximum encodable block size")
        if not 1 <= reference_count <= 0xFFFF:
            raise ValueError("reference_count must fit a positive 16-bit value")
        bid = self._new_bid() if block_id is None else int(block_id)
        if bid in self.blocks:
            raise PstAllocationError(f"duplicate BID 0x{bid:X}")
        allocation = self.allocator.allocate_block(len(payload) + self.config.block_trailer_size)
        self.blocks[bid] = _MutableBlock(bid, allocation.offset, bytearray(payload), reference_count)
        return bid

    def write_block(self, block_id: int, data: bytes) -> None:
        block = self._get_block(block_id)
        if len(data) != len(block.data):
            self.resize_block(block_id, len(data))
        block.data[:] = data

    def release_block(self, block_id: int) -> None:
        block = self._get_block(block_id)
        if any(entry.block_id == block_id or entry.subnode_block_id == block_id for entry in self._nbt.values()):
            raise PstAllocationError("cannot release a block referenced by an NBT entry")
        self.allocator.release(block.position)
        del self.blocks[block.block_id]

    def resize_block(self, block_id: int, size: int, data: bytes | None = None) -> int:
        block = self._get_block(block_id)
        if size <= 0 or size > min(self.config.max_block_size, 0xFFFF):
            raise ValueError("invalid block size")
        old_physical = BlockAllocation.calculate_block_size(
            len(block.data) + self.config.block_trailer_size, self.config.block_allocation_unit
        )
        allocation = self.allocator.resize(block.position, size + self.config.block_trailer_size)
        if allocation.offset != block.position:
            block.position = allocation.offset
        value = bytes(data if data is not None else block.data[:size])
        block.data = bytearray(value[:size].ljust(size, b"\0"))
        del old_physical
        return allocation.offset

    def add_nbt_entry(self, nid: int, block_id: int, *, parent_nid: int = 0, subnode_block_id: int = 0) -> NbtEntry:
        if nid < 0 or nid > 0xFFFFFFFF:
            raise ValueError("NID must fit 32 bits")
        if block_id and block_id not in self.blocks:
            raise PstAllocationError("NBT references an unknown data BID")
        if subnode_block_id and subnode_block_id not in self.blocks:
            raise PstAllocationError("NBT references an unknown subnode BID")
        entry = NbtEntry(nid, block_id, subnode_block_id, parent_nid, 4 if self.format is PstFormat.ANSI else 8)
        self._nbt[nid] = entry
        self.note_nid(nid)
        return entry

    def note_nid(self, nid: int) -> None:
        """Keep the header's per-type NID counter above every NID in use (nodes and subnodes)."""
        nid_type = nid & 0x1F
        nid_index = nid >> 5
        if nid_type < len(self.header.nid_counters):
            self.header.nid_counters[nid_type] = max(self.header.nid_counters[nid_type], nid_index + 1)

    def remove_nbt_entry(self, nid: int) -> None:
        try:
            del self._nbt[nid]
        except KeyError as exc:
            raise PstAllocationError(f"unknown NID 0x{nid:X}") from exc

    def _get_block(self, block_id: int) -> _MutableBlock:
        try:
            return self.blocks[int(block_id)]
        except KeyError as exc:
            raise PstAllocationError(f"unknown BID 0x{block_id:X}") from exc

    def _validate_state(self) -> None:
        positions: list[tuple[int, int, int]] = []
        for block in self.blocks.values():
            if block.position % self.config.block_allocation_unit:
                raise FormatError("block position is not allocation-unit aligned")
            if not block.data or len(block.data) > self.config.max_block_size:
                raise FormatError("block has an invalid payload size")
            end = block.position + BlockAllocation.calculate_block_size(
                len(block.data) + self.config.block_trailer_size, self.config.block_allocation_unit
            )
            positions.append((block.position, end, block.block_id))
        positions.sort()
        for previous, current in zip(positions, positions[1:], strict=False):
            if current[0] < previous[1]:
                raise FormatError("block allocations overlap")
        for block in self.blocks.values():
            allocation = self.allocator._blocks.get(block.position)
            if allocation is None or allocation.aligned_size != BlockAllocation.calculate_block_size(
                len(block.data) + self.config.block_trailer_size,
                self.config.block_allocation_unit,
            ):
                raise FormatError("block is missing a matching allocator allocation")
        owned = {block.position for block in self.blocks.values()}
        if any(position not in owned for position in self.allocator._blocks):
            raise FormatError("allocator contains an unowned block allocation")
        for entry in self._nbt.values():
            if entry.block_id and entry.block_id not in self.blocks:
                raise FormatError("NBT references a missing BBT entry")
            if entry.subnode_block_id and entry.subnode_block_id not in self.blocks:
                raise FormatError("NBT references a missing subnode BBT entry")
        if len({entry.nid for entry in self._nbt.values()}) != len(self._nbt):
            raise FormatError("NBT contains duplicate NIDs")

    def _page_capacity(self, entry_size: int) -> int:
        return self.config.page_data_size // entry_size

    def _page_entry(
        self,
        value: BbtEntry | NbtEntry,
        *,
        intermediate: bool = False,
        child_bid: int = 0,
        child_position: int = 0,
    ) -> bytes:
        width = 4 if self.format is PstFormat.ANSI else 8
        if isinstance(value, BbtEntry):
            if intermediate:
                if width == 4:
                    return struct.pack("<III", value.reference.block_id, child_bid, child_position)
                return struct.pack("<QQQ", value.reference.block_id, child_bid, child_position)
            if width == 4:
                return struct.pack(
                    "<IIHH",
                    value.reference.block_id,
                    value.reference.position,
                    value.size,
                    value.reference_count,
                )
            if self.format is PstFormat.UNICODE_4K:
                return struct.pack(
                    "<QQHHHH",
                    value.reference.block_id,
                    value.reference.position,
                    value.size,
                    value.inflated_size or value.size,
                    value.reference_count,
                    0,
                )
            return struct.pack(
                "<QQHHI",
                value.reference.block_id,
                value.reference.position,
                value.size,
                value.reference_count,
                0,
            )
        if intermediate:
            if width == 4:
                return struct.pack("<III", value.nid, child_bid, child_position)
            return struct.pack("<QQQ", value.nid, child_bid, child_position)
        if width == 4:
            return struct.pack("<IIII", value.nid, value.block_id, value.subnode_block_id, value.parent_nid)
        return struct.pack("<IIQQII", value.nid, 0, value.block_id, value.subnode_block_id, value.parent_nid, 0)

    def _build_index_pages(
        self, kind: str, entries: Sequence[BbtEntry] | Sequence[NbtEntry], cursor: int
    ) -> tuple[dict[int, bytes], int, int, int]:
        entry_size = self.config.bbt_entry_size if kind == "bbt" else self.config.nbt_entry_size
        capacity = self._page_capacity(entry_size)
        values = sorted(
            entries,
            key=lambda item: item.reference.block_id if isinstance(item, BbtEntry) else item.nid,
        )
        chunks = [values[index : index + capacity] for index in range(0, len(values), capacity)] or [[]]
        # an intermediate page holds BTENTRYs (key and BREF: 24 bytes, 12 in the ANSI format) whatever the leaves are
        index_size = 12 if self.format is PstFormat.ANSI else 24
        index_capacity = self._page_capacity(index_size)
        levels = [len(chunks)]
        while levels[-1] > 1:
            levels.append((levels[-1] + index_capacity - 1) // index_capacity)
        total_pages = sum(levels)
        positions = self._page_positions[kind]
        while len(positions) < total_pages:
            positions.append(self.allocator.allocate_page().offset)
        # Existing page extents are reused in leaf-to-root order.  Releasing
        # stale pages is essential after a large table is truncated.
        while len(positions) > total_pages:
            stale = positions.pop()
            self.allocator.release_page(stale)
        page_bids = self._page_bids[kind]
        page_data: dict[int, bytes] = {}
        bid_index = 0

        def next_bid() -> int:
            nonlocal bid_index
            if bid_index == len(page_bids):
                page_bids.append(self._new_page_bid())
            bid = page_bids[bid_index]
            bid_index += 1
            return bid

        children: list[tuple[object, int, int]] = []
        position_index = 0
        for chunk in chunks:
            position = positions[position_index]
            position_index += 1
            bid = next_bid()
            page_data[position] = self._serialize_index_page(kind, chunk, bid, position, entry_size, 0)
            if chunk:
                children.append((chunk[0], bid, position))

        if not children:
            return (
                page_data,
                positions[0],
                page_bids[0],
                max(cursor, positions[0] + self.config.page_size),
            )

        current_level = 1
        while len(children) > 1:
            next_children: list[tuple[object, int, int]] = []
            for start in range(0, len(children), index_capacity):
                group = children[start : start + index_capacity]
                position = positions[position_index]
                position_index += 1
                bid = next_bid()
                keys = [item[0] for item in group]
                page_data[position] = self._serialize_index_page(
                    kind, keys, bid, position, index_size, current_level, children=group
                )
                next_children.append((group[0][0], bid, position))
            children = next_children
            current_level += 1

        return (
            page_data,
            children[0][2],
            children[0][1],
            max(cursor, max(positions) + self.config.page_size),
        )

    def _serialize_index_page(
        self,
        kind: str,
        entries: Sequence[object],
        bid: int,
        position: int,
        entry_size: int,
        level: int,
        *,
        children: Sequence[tuple[object, int, int]] = (),
    ) -> bytes:
        payload = bytearray(self.config.page_data_size)
        if level:
            encoded = b"".join(
                self._page_entry(
                    cast(BbtEntry | NbtEntry, value),
                    intermediate=True,
                    child_bid=child_bid,
                    child_position=child_position,
                )
                for value, child_bid, child_position in children
            )
        else:
            encoded = b"".join(self._page_entry(cast(BbtEntry | NbtEntry, value)) for value in entries)
        if len(encoded) > len(payload):
            raise FormatError("index page entry count exceeds page capacity")
        payload[: len(encoded)] = encoded
        page = bytearray(self.config.page_size)
        page[: self.config.page_data_size] = payload
        meta = self.config.page_data_size
        count = len(entries)
        maximum = self._page_capacity(entry_size)
        if self.format is PstFormat.UNICODE_4K:
            struct.pack_into("<HHBB", page, meta, count, maximum, entry_size, level)
        else:
            if count > 255 or maximum > 255:
                raise FormatError("ANSI/Unicode page metadata exceeds one byte")
            struct.pack_into("<BBBB", page, meta, count, maximum, entry_size, level)
        trailer = PageTrailer(
            0x80 if kind == "bbt" else 0x81,
            0x80 if kind == "bbt" else 0x81,
            block_signature(bid, position),
            crc32(page[: self.config.trailer_offset]),
            bid,
            4 if self.format is PstFormat.ANSI else 8,
            trailer_size=self.config.page_trailer_size,
            unknown=self._PAGE_TRAILER_4K_FLAG if self.format is PstFormat.UNICODE_4K else 0,
        )
        page[self.config.trailer_offset :] = trailer.to_bytes()
        return bytes(page)

    def _serialize_amap(
        self, allocations: Sequence[tuple[int, int]] = (), position: int | None = None, eof: int = 0
    ) -> bytes:
        del allocations, eof
        if position is None:
            position = self.allocator.first_amap_position
        index = self.allocator.amap_page_index(position)
        self.allocator._ensure_amap_page(index)
        amap = self.allocator._amap_pages[index]
        page = bytearray(self.config.page_size)
        data = amap.to_page_data()
        page[: len(data)] = data
        page_bid = position if self.allocator._anchored else self._amap_bid
        trailer = PageTrailer(
            self._PAGE_AMAP,
            self._PAGE_AMAP,
            block_signature(page_bid, position),
            crc32(page[: self.config.trailer_offset]),
            page_bid,
            4 if self.format is PstFormat.ANSI else 8,
            trailer_size=self.config.page_trailer_size,
            unknown=self._PAGE_TRAILER_4K_FLAG if self.format is PstFormat.UNICODE_4K else 0,
        )
        page[self.config.trailer_offset :] = trailer.to_bytes()
        return bytes(page)

    def _serialize_pmap(self, position: int) -> bytes:
        """The PMap page of a Unicode / ANSI file: every page is allocated and the page is read-only."""
        page = bytearray(self.config.page_size)
        data_start = 4 if self.format is PstFormat.ANSI else 0
        page[data_start : data_start + self.config.amap_data_size] = b"\xff" * self.config.amap_data_size
        trailer = PageTrailer(
            0x83,
            0x83,
            block_signature(position, position),
            crc32(page[: self.config.trailer_offset]),
            position,
            4 if self.format is PstFormat.ANSI else 8,
            trailer_size=self.config.page_trailer_size,
        )
        page[self.config.trailer_offset :] = trailer.to_bytes()
        return bytes(page)

    def _serialize_fmap(self, position: int, number: int) -> bytes:
        """FMap page ``number``: for each of its 496 AMap pages the longest run of free slots (at most 255)."""
        first = 128 + 496 * number
        values = FMapPage(number)
        for amap in self.allocator.amap_pages[first : first + 496]:
            longest = max((end - start for start, end in amap.free_ranges), default=0)
            values.set(amap.page_index - first, min(longest, 0xFF))
        page = bytearray(self.config.page_size)
        data_start = 4 if self.format is PstFormat.ANSI else 0
        page[data_start : data_start + 496] = values.to_bytes()[:496]
        trailer = PageTrailer(
            0x82,
            0x82,
            block_signature(position, position),
            crc32(page[: self.config.trailer_offset]),
            position,
            4 if self.format is PstFormat.ANSI else 8,
            trailer_size=self.config.page_trailer_size,
        )
        page[self.config.trailer_offset :] = trailer.to_bytes()
        return bytes(page)

    def to_bytes(self) -> bytes:
        end, pieces = self._layout()
        result = bytearray(end)
        for offset, piece in pieces:
            result[offset : offset + len(piece)] = piece
        return bytes(result)

    def write_file(self, path: str | Path) -> None:
        """The bytes of :meth:`to_bytes` written to ``path`` piece by piece, so that no image of the file is built in memory."""
        end, pieces = self._layout()  # everything that can fail on the content does so before the file is touched
        ordered = sorted(pieces, key=lambda item: item[0])
        with open(path, "wb") as stream:
            at = 0
            for offset, piece in ordered:
                if offset > at:
                    stream.write(bytes(offset - at))
                elif offset < at:
                    stream.seek(offset)
                stream.write(piece)
                at = offset + len(piece)
            if at < end:
                stream.write(bytes(end - at))

    def _layout(self) -> tuple[int, Iterator[tuple[int, bytes | bytearray]]]:
        """The size of the file and what goes where in it (what is not named is zero)."""
        self._validate_state()
        page_size = self.config.page_size
        amap_position = self.allocator._ranges.start
        block_end = max(
            (
                block.position
                + BlockAllocation.calculate_block_size(
                    len(block.data) + self.config.block_trailer_size,
                    self.config.block_allocation_unit,
                )
                for block in self.blocks.values()
            ),
            default=amap_position,
        )
        cursor = ((max(block_end, amap_position + page_size) + page_size - 1) // page_size) * page_size
        pages: dict[int, bytes] = {}
        bbt_pages, bbt_position, bbt_bid, cursor = self._build_index_pages("bbt", self.bbt_entries, cursor)
        pages.update(bbt_pages)
        nbt_pages, nbt_position, nbt_bid, cursor = self._build_index_pages("nbt", self.nbt_entries, cursor)
        pages.update(nbt_pages)
        self.allocator.ensure_information_pages(cursor)
        self.allocator._refresh_policy()
        amap_pages = self.allocator.amap_pages
        for amap in amap_pages:
            pages[amap.base_offset] = self._serialize_amap(position=amap.base_offset)
        extents = sorted(
            (
                block.position,
                block.position
                + BlockAllocation.calculate_block_size(
                    len(block.data) + self.config.block_trailer_size, self.config.block_allocation_unit
                ),
            )
            for block in self.blocks.values()
        )
        starts = [start for start, _ in extents]

        def holds_data(position: int) -> bool:
            # a file read from elsewhere may have a block where this layout has an information page: keep the block
            index = bisect.bisect_left(starts, position + page_size) - 1
            return index >= 0 and extents[index][1] > position

        for index in range(len(amap_pages)):
            for position in self.allocator.section_information_pages(index):
                if holds_data(position):
                    continue
                if (position - amap_pages[index].base_offset) == page_size and index % 8 == 0:
                    pages[position] = self._serialize_pmap(position)
                else:
                    pages[position] = self._serialize_fmap(position, (index - 128) // 496)
        all_ranges = self.allocator.allocated_ranges
        eof = max(
            cursor,
            amap_pages[-1].base_offset + page_size,
            *(allocation.end for allocation in all_ranges),
        )
        if self.allocator._anchored:
            # a file holds the whole section of its last allocation map: its free space is counted in the header
            eof = max(eof, amap_pages[-1].base_offset + self.allocator.amap_page_coverage)
        self.header.root.update(
            {
                "file_eof": eof,
                "amap_last": amap_pages[-1].base_offset,
                "amap_free": sum(page.free_count for page in amap_pages) * self.config.block_allocation_unit,
                "pmap_free": 0
                if self.allocator._fixed_layout
                else sum(page.free_count for page in self.allocator.pmap_pages.values()) * page_size,
                "amap_valid": 2,
                "bbt_bid": bbt_bid,
                "bbt_position": bbt_position,
                "nbt_bid": nbt_bid,
                "nbt_position": nbt_position,
            }
        )
        self.header.bid_next_b = self._next_bid
        self.header.bid_next_p = self._next_page_bid
        self.header.fill_deprecated_maps()
        header = self.header.to_bytes()
        return eof, self._pieces(header, pages)

    def _pieces(self, header: bytes, pages: Mapping[int, bytes]) -> Iterator[tuple[int, bytes | bytearray]]:
        yield 0, header
        for block in self.blocks.values():
            physical = BlockAllocation.calculate_block_size(
                len(block.data) + self.config.block_trailer_size, self.config.block_allocation_unit
            )
            yield block.position, block.data
            trailer_position = block.position + physical - self.config.block_trailer_size
            trailer = BlockTrailer(
                len(block.data),
                block_signature(block.block_id, block.position),
                crc32(block.data),
                block.block_id,
                4 if self.format is PstFormat.ANSI else 8,
                unknown1=2 if self.format is PstFormat.UNICODE_4K else 0,
                uncompressed_size=len(block.data),
                trailer_size=self.config.block_trailer_size,
            )
            yield trailer_position, trailer.to_bytes()
        yield from pages.items()

    def write(self, target: str | Path | BinaryIO) -> bytes:
        value = self.to_bytes()
        if hasattr(target, "write"):
            target.write(value)
        else:
            Path(target).write_bytes(value)
        return value

    def reader(self) -> PstReader:
        return PstReader(self.to_bytes())


# Names used by earlier Stage A design notes.
PstModel = PstWriter
PhysicalLayout = PstAllocator
BlockAllocator = PstAllocator
PageAllocator = PstAllocator


class StructuralDiagnostics:
    """Cross-check physical, NDB, and LTP-adjacent invariants."""

    def __init__(self, reader: PstReader) -> None:
        self.reader = reader
        self.issues: list[Diagnostic] = []

    def add(
        self,
        code: str,
        message: str,
        severity: DiagnosticSeverity = DiagnosticSeverity.ERROR,
        offset: int | None = None,
    ) -> None:
        self.issues.append(Diagnostic(code, message, severity, offset))

    def run(self) -> tuple[Diagnostic, ...]:
        self.issues.clear()
        self._header()
        bbt = self._pages_and_bbt()
        nbt = self._pages_and_nbt()
        self._blocks(bbt)
        self._cross_references(bbt, nbt)
        return tuple(self.issues)

    def _header(self) -> None:
        reader = self.reader
        header = reader.header
        common = header.common
        if common.magic != 0x4E444221:
            self.add("HEADER_MAGIC", f"unexpected magic 0x{common.magic:08X}")
        if common.client_signature is None:
            self.add(
                "HEADER_CLIENT",
                f"unknown client signature 0x{common.client_magic:04X}",
                DiagnosticSeverity.WARNING,
            )
        if header.format is PstFormat.ANSI:
            expected = crc32(reader.data, 8, 471)
            if expected != common.crc_partial:
                self.add(
                    "HEADER_CRC_PARTIAL",
                    f"read 0x{common.crc_partial:08X}, computed 0x{expected:08X}",
                    offset=4,
                )
        else:
            expected_partial = crc32(reader.data, 8, 471)
            expected_full = crc32(reader.data, 8, 516)
            if expected_partial != common.crc_partial:
                self.add(
                    "HEADER_CRC_PARTIAL",
                    f"read 0x{common.crc_partial:08X}, computed 0x{expected_partial:08X}",
                    offset=4,
                )
            if expected_full != header.crc_full:
                self.add(
                    "HEADER_CRC_FULL",
                    f"read 0x{header.crc_full:08X}, computed 0x{expected_full:08X}",
                    offset=524,
                )
        eof = header.root.get("file_eof", 0)
        if eof and eof > len(reader.data):
            self.add(
                "HEADER_FILE_EOF",
                f"ibFileEof={eof} exceeds file length {len(reader.data)}",
                offset=0,
            )

    def _page(self, position: int, kind: str) -> ParsedPage | None:
        try:
            page = self.reader.read_page(position)
        except FormatError as exc:
            self.add(f"{kind}_PAGE", str(exc), offset=position)
            return None
        trailer = page.trailer
        if trailer.page_type != trailer.page_type_repeat:
            self.add(f"{kind}_TYPE_REPEAT", "page type and repeated page type differ", offset=position)
        page_bytes = self.reader.data[position : position + self.reader.config.trailer_offset]
        expected_crc = crc32(page_bytes)
        if expected_crc != trailer.crc:
            self.add(
                f"{kind}_PAGE_CRC",
                f"read 0x{trailer.crc:08X}, computed 0x{expected_crc:08X}",
                offset=position,
            )
        expected_sig = block_signature(trailer.block_id, position)
        if expected_sig != trailer.signature:
            self.add(
                f"{kind}_PAGE_SIGNATURE",
                f"read 0x{trailer.signature:04X}, computed 0x{expected_sig:04X}",
                offset=position,
            )
        if page.entry_size not in (
            self.reader.config.bbt_entry_size,
            self.reader.config.nbt_entry_size,
        ):
            self.add(f"{kind}_ENTRY_SIZE", f"unexpected cbEnt={page.entry_size}", offset=position)
        if page.entry_count > page.max_entries:
            self.add(
                f"{kind}_ENTRY_COUNT",
                f"cEnt={page.entry_count} exceeds cEntMax={page.max_entries}",
                offset=position,
            )
        return page

    def _pages_and_bbt(self) -> tuple[BbtEntry, ...]:
        root = self.reader.header.root.get("bbt_position", 0)
        if not root:
            return ()
        pages: list[BbtEntry] = []
        for position in self.reader._walk_pages(root, self.reader.read_bbt_page):
            page = self._page(position, "BBT")
            if page is None:
                continue
            try:
                _, entries = self.reader.read_bbt_page(position)
            except FormatError:
                continue
            pages.extend(entries)
        return tuple(pages)

    def _pages_and_nbt(self) -> tuple[NbtEntry, ...]:
        root = self.reader.header.root.get("nbt_position", 0)
        if not root:
            return ()
        pages: list[NbtEntry] = []
        for position in self.reader._walk_pages(root, self.reader.read_nbt_page):
            page = self._page(position, "NBT")
            if page is None:
                continue
            try:
                _, entries = self.reader.read_nbt_page(position)
            except FormatError:
                continue
            pages.extend(entries)
        return tuple(pages)

    def _blocks(self, entries: Sequence[BbtEntry]) -> None:
        for entry in entries:
            position = entry.reference.position
            try:
                trailer = self.reader.read_block_trailer(entry)
                data = self.reader.read_block(entry)
            except FormatError as exc:
                self.add("BLOCK_BOUNDS", str(exc), offset=position)
                continue
            if trailer.block_id != entry.reference.block_id:
                self.add(
                    "BLOCK_BID",
                    f"entry BID 0x{entry.reference.block_id:X} != trailer BID 0x{trailer.block_id:X}",
                    offset=position,
                )
            expected_crc = crc32(data)
            if expected_crc != trailer.crc:
                self.add(
                    "BLOCK_CRC",
                    f"read 0x{trailer.crc:08X}, computed 0x{expected_crc:08X}",
                    offset=position,
                )
            expected_sig = block_signature(entry.reference.block_id, position)
            if expected_sig != trailer.signature:
                self.add(
                    "BLOCK_SIGNATURE",
                    f"read 0x{trailer.signature:04X}, computed 0x{expected_sig:04X}",
                    offset=position,
                )
            if trailer.data_size > entry.size:
                self.add(
                    "BLOCK_SIZE",
                    f"trailer cb={trailer.data_size} exceeds BBT size={entry.size}",
                    offset=position,
                )
            if position % self.reader.config.block_allocation_unit:
                self.add(
                    "BLOCK_ALIGNMENT",
                    f"block position {position} is not allocation-aligned",
                    DiagnosticSeverity.WARNING,
                    position,
                )
            if self.reader.header.format is PstFormat.UNICODE_4K and trailer.unknown1 != 2:
                self.add(
                    "BLOCK_TRAILER_UNKNOWN1",
                    f"expected 2, read {trailer.unknown1}",
                    DiagnosticSeverity.WARNING,
                    position,
                )

    def _cross_references(self, bbt: Sequence[BbtEntry], nbt: Sequence[NbtEntry]) -> None:
        seen_blocks: set[int] = set()
        for bbt_entry in bbt:
            if bbt_entry.reference.block_id in seen_blocks:
                self.add(
                    "BBT_DUPLICATE_BID",
                    f"duplicate BID 0x{bbt_entry.reference.block_id:X}",
                    DiagnosticSeverity.WARNING,
                )
            seen_blocks.add(bbt_entry.reference.block_id)
        seen_nodes: set[int] = set()
        maxima = [0] * int(NidType.MAX)
        bbt_ids = seen_blocks
        for nbt_entry in nbt:
            if nbt_entry.nid in seen_nodes:
                self.add("NBT_DUPLICATE_NID", f"duplicate NID 0x{nbt_entry.nid:X}")
            seen_nodes.add(nbt_entry.nid)
            for block_id in (nbt_entry.block_id, nbt_entry.subnode_block_id):
                if block_id and block_id not in bbt_ids:
                    self.add(
                        "NBT_MISSING_BBT",
                        f"NID 0x{nbt_entry.nid:X} references BID 0x{block_id:X}",
                        DiagnosticSeverity.WARNING,
                    )
            nid_type = nbt_entry.nid & 0x1F
            if nid_type < len(maxima):
                maxima[nid_type] = max(maxima[nid_type], nbt_entry.nid_index)
        for index, maximum in enumerate(maxima):
            if index < len(self.reader.header.nid_counters) and self.reader.header.nid_counters[index] < maximum:
                self.add(
                    "NID_HIGH_WATER",
                    f"type={index}, header={self.reader.header.nid_counters[index]:X}, max={maximum:X}",
                )
