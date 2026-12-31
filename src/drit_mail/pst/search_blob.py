"""The restriction of a search folder as Outlook stores it in the search criteria object (property 0x6608).

Outlook keeps a copy of the MAPI restriction tree of a search in the criteria object of the folder. The blob is not
described in [MS-PST]; this layout was read from the 17 criteria blobs of the Outlook stores in the test corpus (5
distinct shapes: 68, 80, 80, 176, 304 and 672 bytes) and every one of them is re-created byte for byte by it (apart from the unused
fields; see ``tests/pst/test_search_restriction_blob_outlook_shapes.py``):

* the tree is a set of 16-byte nodes, 32-bit fields, offsets counted from the start of the blob;
* the root node is at 0; the children of AND, OR (an array) and NOT (one node) are written together at the next free
  place, before the children of any of them, then below the first child, and so on (depth first);
* AND, OR: ``type, count, offset of the children, (unused)``; NOT: ``2, 0, offset, (unused)``;
* CONTENT: ``3, fuzzy level, property tag, property tag``; PROPERTY: ``4, relational operator, property tag, property
  tag``; EXIST: ``8, (unused), property tag, (unused)``; BITMASK: ``6, 0 or 1, property tag, mask``;
  COMMENT: ``10, count, offset of the child, offset of the property tags`` (the tags, 4 bytes each, follow the node);
  SIZE: ``7, relational operator, property tag, size`` and COMPAREPROPS: ``5, relational operator, tag, tag`` - these two
  are *not* in the corpus; they are written in the shape of the other nodes without pointers (BITMASK, EXIST), which is also
  the shape of the MAPI structures they come from (``SSizeRestriction``, ``SComparePropsRestriction``);
  SUB: ``9, table tag (0x0E12000D recipients, 0x0E13000D attachments), offset of the child, (unused)`` - also not in the
  corpus; the shape of NOT, the other node with one child, and of ``SSubRestriction``;
* the value that a PROPERTY or CONTENT node compares with is not in the blob (the fourth field repeats the tag).

The "unused" fields hold whatever was in memory in Outlook's files; they are written as zero.

The criteria object has a second property, 0x660C, next to the blob: ``0x80000000 | (v + 1) << 16``, where v is the number of
values the restriction carries (one for every CONTENT and PROPERTY node, one for every property of a COMMENT) - the values that
the blob leaves out. In the 17 blobs of the corpus (6 distinct shapes with v = 3, 2, 17, 9, 6 and 2, high word 4, 3, 18, 10, 7
and 3) the formula is exact; it is the only one of the form ``a*content + b*property + c*comment + d`` (among about 10^5 other
candidates built from node counts, leaf counts, depth and tag counts) that fits. Six shapes are few: the reading "the number of
values, plus one" is a natural one, not a proven one.
"""

from __future__ import annotations

import struct
from collections.abc import Callable
from typing import Any

from .search import (
    AndRestriction,
    BitmaskMatch,
    BitmaskRestriction,
    CommentRestriction,
    ComparePropsRestriction,
    ContentMatch,
    ContentRestriction,
    ExistenceRestriction,
    FalseRestriction,
    NotRestriction,
    OrRestriction,
    PropertyRestriction,
    Restriction,
    RestrictionOperator,
    SizeRestriction,
    SubObject,
    SubRestriction,
    TrueRestriction,
)

(
    RES_AND,
    RES_OR,
    RES_NOT,
    RES_CONTENT,
    RES_PROPERTY,
    RES_COMPAREPROPS,
    RES_BITMASK,
    RES_SIZE,
    RES_EXIST,
    RES_SUBRESTRICTION,
    RES_COMMENT,
) = (0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10)

#: the tables a sub-restriction looks into: ``PR_MESSAGE_RECIPIENTS`` and ``PR_MESSAGE_ATTACHMENTS`` (type ``PtypObject``)
_SUB_OBJECT_TAG = {SubObject.RECIPIENTS: 0x0E12000D, SubObject.ATTACHMENTS: 0x0E13000D}

FL_FULLSTRING, FL_SUBSTRING, FL_PREFIX = 0x0, 0x1, 0x2
FL_IGNORECASE = 0x10000

_RELOP = {
    RestrictionOperator.LESS_THAN: 0,
    RestrictionOperator.LESS_THAN_OR_EQUAL: 1,
    RestrictionOperator.GREATER_THAN: 2,
    RestrictionOperator.GREATER_THAN_OR_EQUAL: 3,
    RestrictionOperator.EQUAL: 4,
    RestrictionOperator.NOT_EQUAL: 5,
}
_MATCH = {
    ContentMatch.FULL_STRING: FL_FULLSTRING,
    ContentMatch.SUBSTRING: FL_SUBSTRING,
    ContentMatch.PREFIX: FL_PREFIX,
}
_NODE = 16

#: ``tag_of(key, value)`` gives the 32-bit property tag (identifier in the high 16 bits, type in the low 16) of a key.
TagOf = Callable[[Any, Any], int]


def restriction_blob(restriction: Restriction, tag_of: TagOf) -> bytes:
    """The bytes of property 0x6608 for ``restriction``; ``tag_of`` maps a property key (and value) to its tag."""
    buffer = bytearray(_NODE)

    def reserve(count: int) -> int:
        offset = len(buffer)
        buffer.extend(bytes(_NODE * count))
        return offset

    def write(slot: int, *fields: int) -> None:
        struct.pack_into("<IIII", buffer, slot, *fields)

    def place(node: Restriction, slot: int) -> None:
        if isinstance(node, (AndRestriction, OrRestriction)):
            members = tuple(node.members)
            offset = reserve(len(members)) if members else 0
            write(slot, RES_AND if isinstance(node, AndRestriction) else RES_OR, len(members), offset, 0)
            for index, member in enumerate(members):
                place(member, offset + _NODE * index)
        elif isinstance(node, TrueRestriction):
            write(slot, RES_AND, 0, 0, 0)  # all of nothing
        elif isinstance(node, FalseRestriction):
            write(slot, RES_OR, 0, 0, 0)  # any of nothing
        elif isinstance(node, NotRestriction):
            offset = reserve(1)
            write(slot, RES_NOT, 0, offset, 0)
            place(node.member, offset)
        elif isinstance(node, ContentRestriction):
            tag = tag_of(node.property, node.value)
            fuzzy = _MATCH[node.match] | (FL_IGNORECASE if node.ignore_case else 0)
            write(slot, RES_CONTENT, fuzzy, tag, tag)
        elif isinstance(node, PropertyRestriction):
            tag = tag_of(node.property, node.value)
            write(slot, RES_PROPERTY, _RELOP[node.operator], tag, tag)
        elif isinstance(node, SubRestriction):
            offset = reserve(1)
            write(slot, RES_SUBRESTRICTION, _SUB_OBJECT_TAG[node.target], offset, 0)
            place(node.member, offset)
        elif isinstance(node, ComparePropsRestriction):
            write(slot, RES_COMPAREPROPS, _RELOP[node.operator], tag_of(node.left, None), tag_of(node.right, None))
        elif isinstance(node, SizeRestriction):
            write(slot, RES_SIZE, _RELOP[node.operator], tag_of(node.property, b""), node.size)
        elif isinstance(node, BitmaskRestriction):
            match = 1 if node.match is BitmaskMatch.ANY_SET else 0
            write(slot, RES_BITMASK, match, tag_of(node.property, 0), node.mask)
        elif isinstance(node, CommentRestriction):
            # the tags of the properties follow the node, then the restriction it wraps (the values are not written)
            tags_at = len(buffer)
            buffer.extend(b"".join(struct.pack("<I", tag_of(key, value)) for key, value in node.values))
            child_at = reserve(1)
            write(slot, RES_COMMENT, len(node.values), child_at, tags_at)
            place(node.member, child_at)
        elif isinstance(node, ExistenceRestriction):
            write(slot, RES_EXIST, 0, tag_of(node.property, None), 0)
        else:
            raise ValueError(f"no MAPI form for {type(node).__name__}")

    place(restriction, 0)
    return bytes(buffer)


def restriction_flags(restriction: Restriction) -> int:
    """The value of property 0x660C next to the blob: ``0x80000000`` and, in the high word, the number of values + 1."""

    def values(node: Restriction) -> int:
        if isinstance(node, (AndRestriction, OrRestriction)):
            return sum(values(member) for member in node.members)
        if isinstance(node, (NotRestriction, SubRestriction)):
            return values(node.member)
        if isinstance(node, CommentRestriction):
            return len(node.values) + values(node.member)
        return 1 if isinstance(node, (ContentRestriction, PropertyRestriction)) else 0

    return 0x80000000 | ((values(restriction) + 1) << 16)


__all__ = ["restriction_blob", "restriction_flags"]
