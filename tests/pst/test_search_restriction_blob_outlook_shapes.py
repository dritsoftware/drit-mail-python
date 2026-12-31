"""Outlook's own restriction blobs are re-created from the restriction they describe.

The six blobs below are the distinct shapes found in the search criteria objects of Outlook stores (one of each: 68, 80, 80,
176, 304 and 672 bytes). Each is decoded here into a restriction (the values are not in the blob, so they are made up), written
again and compared byte for byte - except for the fields that hold stale memory in Outlook's files.
"""

from __future__ import annotations

import struct

import pytest

from drit_mail.mapi.enums import PropertyType
from drit_mail.mapi.property import PropertyTag
from drit_mail.pst import (
    AndRestriction,
    BitmaskMatch,
    BitmaskRestriction,
    CommentRestriction,
    ContentMatch,
    ContentRestriction,
    ExistenceRestriction,
    NotRestriction,
    OrRestriction,
    PropertyRestriction,
)
from drit_mail.pst.search import RestrictionOperator
from drit_mail.pst.search_blob import restriction_blob, restriction_flags

COMMENT_OVER_AND = bytes.fromhex(
    "0a000000010000001400000010000000030001610000000002000000240000002844783f"
    "08000000c4557f0203002e0e10000000040000000500000003002e0e03002e0e"
)

OR_OF_PREFIXES = bytes.fromhex(
    "00000000020000001000000057436b6b01000000020000003000000020477b1e04000000"
    "050000000201090e0201090e03000000020001001f001a001f001a000300000002000100"
    "1f001a001f001a00"
)

OR_OF_PROPERTIES = bytes.fromhex(
    "0100000002000000100000007300000004000000040000000b0001800b00028000000000"
    "0200000030000000d8224b03080000006812e1030b00028050ed12000400000004000000"
    "0b0002800b000280"
)

BITMASK_AND_EXISTS = bytes.fromhex(
    "0000000002000000100000005b4b296c0000000006000000300000001874291700000000"
    "02000000900000001874291704000000050000000201090e0201090e0400000005000000"
    "0201090e0201090e04000000050000000201090e0201090e04000000050000000201090e"
    "0201090e04000000050000000201090e0201090e04000000050000000201090e0201090e"
    "08000000b429fc1602012c0e85c44bb206000000000000000300070e0c000000"
)

MIXED_304 = bytes.fromhex(
    "0000000002000000100000005b4b296c0000000006000000300000008804e71600000000"
    "03000000900000008804e71604000000050000000201090e0201090e0400000005000000"
    "0201090e0201090e04000000050000000201090e0201090e04000000050000000201090e"
    "0201090e04000000050000000201090e0201090e04000000050000000201090e0201090e"
    "0200000000000000c00000000000000006000000000000000300070e0400000001000000"
    "02000000f0000000040000000000000002000000d00000000000000008000000dcc6771a"
    "1f001a00966f416c03000000020000001f001a001f001a0004000000040000000b002280"
    "0b0022800000000002000000100100000b00228008000000415506010b00028019c4aeac"
    "04000000040000000b0002800b000280"
)

MIXED_672 = bytes.fromhex(
    "0000000002000000100000005b4b296c00000000030000003000000050feee1f00000000"
    "020000009000000050feee1f020000000000000060000000c8d5e6160200000000000000"
    "70000000c8d5e616020000000000000080000000c8d5e61603000000020001001f001a00"
    "1f001a0003000000020001001f001a001f001a0003000000020001001f001a001f001a00"
    "0000000006000000b0000000000000000100000004000000100100000000000004000000"
    "050000000201090e0201090e04000000050000000201090e0201090e0400000005000000"
    "0201090e0201090e04000000050000000201090e0201090e04000000050000000201090e"
    "0201090e04000000050000000201090e0201090e01000000020000005001000000000000"
    "0000000002000000f0010000000000000000000002000000100200000000000000000000"
    "020000003002000000000000000000000300000070010000000000000000000002000000"
    "d0010000000000000100000002000000a001000008dd8900080000000000000003009010"
    "00000000040000000400000003009010030090100200000000000000c0010000b5cf276c"
    "040000000400000003009510030095100800000000000000030095100000000004000000"
    "0400000003002a8003002a80080000000000000003002a800000000008000000b87ae416"
    "03002b0e26000800060000000100000003002b0e01000000080000000000000003009510"
    "90773b150400000002000000030095100300951002000000000000005002000000000000"
    "010000000200000080020000000000000000000002000000600200000000000004000000"
    "050000000b0029800b002980040000000400000003002880030028800300000002000100"
    "1f001a001f001a0003000000000001001f001a001f001a00"
)


_RELOPS = [
    RestrictionOperator.LESS_THAN,
    RestrictionOperator.LESS_THAN_OR_EQUAL,
    RestrictionOperator.GREATER_THAN,
    RestrictionOperator.GREATER_THAN_OR_EQUAL,
    RestrictionOperator.EQUAL,
    RestrictionOperator.NOT_EQUAL,
]
_MATCHES = {0: ContentMatch.FULL_STRING, 1: ContentMatch.SUBSTRING, 2: ContentMatch.PREFIX}
_DUMMY = {
    PropertyType.INTEGER32: 1,
    PropertyType.BOOLEAN: True,
    PropertyType.BINARY: b"",
    PropertyType.STRING: "x",
}


def _key(tag: int) -> PropertyTag:
    return PropertyTag(tag >> 16, PropertyType(tag & 0xFFFF))


def _decode(blob: bytes, at: int = 0, unused: set[int] | None = None):
    """The restriction of the node at ``at`` and, in ``unused``, the offsets of the fields that hold nothing."""
    kind, a, b, c = struct.unpack_from("<IIII", blob, at)
    if kind in (0, 1):
        if unused is not None:
            unused.add(at + 12)
        members = tuple(_decode(blob, b + 16 * index, unused) for index in range(a))
        return (AndRestriction if kind == 0 else OrRestriction)(members)
    if kind == 2:
        if unused is not None:
            unused.add(at + 12)
        return NotRestriction(_decode(blob, b, unused))
    if kind in (3, 4) and c != b and unused is not None:
        unused.add(at + 12)  # one of the 17 blobs has the tag of another value here: not a value of the restriction
    if kind == 3:
        return ContentRestriction(_key(b), "x", _MATCHES[a & 0xF], bool(a & 0x10000))
    if kind == 4:
        key = _key(b)
        return PropertyRestriction(key, _DUMMY[key.property_type], _RELOPS[a])
    if kind == 6:
        return BitmaskRestriction(_key(b), c, BitmaskMatch.ANY_SET if a else BitmaskMatch.ALL_CLEAR)
    if kind == 8:
        if unused is not None:
            unused.update((at + 4, at + 12))
        return ExistenceRestriction(_key(b))
    if kind == 10:
        tags = [struct.unpack_from("<I", blob, c + 4 * index)[0] for index in range(a)]
        return CommentRestriction(
            _decode(blob, b, unused), [(_key(tag), _DUMMY[_key(tag).property_type]) for tag in tags]
        )
    raise AssertionError(kind)


def _tag(key: PropertyTag, _value: object) -> int:
    return (key.property_id << 16) | int(key.property_type)


def _without_stale_memory(blob: bytes, unused: set[int]) -> bytes:
    result = bytearray(blob)
    for offset in unused:
        result[offset : offset + 4] = bytes(4)
    return bytes(result)


_BLOBS = {
    "comment over and": (COMMENT_OVER_AND, 0x80030000),
    "or of prefixes": (OR_OF_PREFIXES, 0x80040000),
    "or of properties": (OR_OF_PROPERTIES, 0x80030000),
    "bitmask and exists": (BITMASK_AND_EXISTS, 0x80070000),
    "mixed 304": (MIXED_304, 0x800A0000),
    "mixed 672": (MIXED_672, 0x80120000),
}


@pytest.mark.parametrize("name", list(_BLOBS))
def test_an_outlook_restriction_blob_is_written_again_byte_for_byte(name: str) -> None:
    blob, _flags = _BLOBS[name]
    unused: set[int] = set()
    restriction = _decode(blob, 0, unused)

    assert _without_stale_memory(restriction_blob(restriction, _tag), unused) == _without_stale_memory(blob, unused)


@pytest.mark.parametrize("name", list(_BLOBS))
def test_the_flags_of_an_outlook_search_follow_from_its_restriction(name: str) -> None:
    blob, flags = _BLOBS[name]

    assert restriction_flags(_decode(blob)) == flags


def test_a_bitmask_node_has_the_test_the_mask_and_the_tag() -> None:
    node = BitmaskRestriction(PropertyTag(0x0E07, PropertyType.INTEGER32), 0xC, BitmaskMatch.ALL_CLEAR)

    assert struct.unpack("<IIII", restriction_blob(node, _tag)) == (6, 0, 0x0E070003, 0xC)
    assert struct.unpack("<IIII", restriction_blob(BitmaskRestriction(node.property, 4), _tag)) == (
        6,
        1,
        0x0E070003,
        4,
    )


def test_a_comment_node_is_followed_by_its_tags_and_the_restriction_it_wraps() -> None:
    node = CommentRestriction(
        ExistenceRestriction(PropertyTag(0x0E2E, PropertyType.INTEGER32)),
        [
            (PropertyTag(0x6101, PropertyType.INTEGER32), 2),
            (PropertyTag(0x6102, PropertyType.INTEGER32), 3),
        ],
    )

    blob = restriction_blob(node, _tag)

    assert struct.unpack_from("<IIII", blob, 0) == (10, 2, 0x18, 0x10)
    assert struct.unpack_from("<II", blob, 0x10) == (0x61010003, 0x61020003)
    assert struct.unpack_from("<IIII", blob, 0x18) == (8, 0, 0x0E2E0003, 0)
    assert len(blob) == 0x28
    assert restriction_flags(node) == 0x80030000  # two values, plus one
