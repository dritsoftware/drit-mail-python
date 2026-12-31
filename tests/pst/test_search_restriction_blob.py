"""The restriction of a search folder is written in the form Outlook keeps in the search criteria object."""

from __future__ import annotations

import struct

import pytest

from drit_mail.mapi.enums import PropertyType
from drit_mail.mapi.property import PropertyTag
from drit_mail.pst import (
    AndRestriction,
    ContentMatch,
    ContentRestriction,
    NotRestriction,
    OrRestriction,
    PropertyRestriction,
    PstFile,
    PstFormat,
    PstMessage,
    SearchFolder,
)
from drit_mail.pst._format import HeapId, HeapOnNode, NidType, NodeId
from drit_mail.pst._format.ltp_spec import read_bth_records
from drit_mail.pst.search import ExistenceRestriction, FalseRestriction, RestrictionOperator, TrueRestriction
from drit_mail.pst.search_blob import restriction_blob, restriction_flags

SUBJECT = PropertyTag(0x001A, PropertyType.STRING)  # a message class: the property Outlook's own searches use
PARENT = PropertyTag(0x0E09, PropertyType.BINARY)


def _tag(key: PropertyTag, _value: object) -> int:
    return (key.property_id << 16) | int(key.property_type)


def _masked(blob: bytes, unused: tuple[int, ...]) -> bytes:
    """``blob`` with the 4-byte fields at ``unused`` (memory that Outlook left as it was) set to zero."""
    result = bytearray(blob)
    for offset in unused:
        result[offset : offset + 4] = bytes(4)
    return bytes(result)


# a criteria blob of an Outlook store of the test corpus: AND( OR( CONTENT, CONTENT ), PROPERTY )
OUTLOOK_OR_OF_TWO_PREFIXES = bytes.fromhex(
    "00000000020000001000000057436b6b01000000020000003000000020477b1e0400000005000000"
    "0201090e0201090e03000000020001001f001a001f001a0003000000020001001f001a001f001a00"
)
# the first 0x90 bytes of another one: AND( AND( NOT(CONTENT) x3 ), AND( ... ) ) with the second AND at 0x90
OUTLOOK_THREE_NOTS = bytes.fromhex(
    "0000000002000000100000005b4b296c00000000030000003000000050feee1f0000000002000000"
    "9000000050feee1f020000000000000060000000c8d5e616020000000000000070000000c8d5e616"
    "020000000000000080000000c8d5e61603000000020001001f001a001f001a000300000002000100"
    "1f001a001f001a0003000000020001001f001a001f001a00"
)


def _prefix(text: str) -> ContentRestriction:
    return ContentRestriction(SUBJECT, text, ContentMatch.PREFIX)


def test_an_or_of_two_prefix_matches_and_a_property_test_is_written_as_outlook_writes_it() -> None:
    restriction = AndRestriction(
        (
            OrRestriction((_prefix("a"), _prefix("b"))),
            PropertyRestriction(PARENT, b"x", RestrictionOperator.NOT_EQUAL),
        )
    )

    blob = restriction_blob(restriction, _tag)

    assert blob == _masked(OUTLOOK_OR_OF_TWO_PREFIXES, (0x0C, 0x1C))


def test_children_are_placed_depth_first_as_outlook_places_them() -> None:
    restriction = AndRestriction(
        (
            AndRestriction((NotRestriction(_prefix("a")), NotRestriction(_prefix("b")), NotRestriction(_prefix("c")))),
            AndRestriction(
                (
                    PropertyRestriction(PARENT, b"x", RestrictionOperator.NOT_EQUAL),
                    PropertyRestriction(PARENT, b"y", RestrictionOperator.NOT_EQUAL),
                )
            ),
        )
    )

    blob = restriction_blob(restriction, _tag)

    head = _masked(OUTLOOK_THREE_NOTS, (0x0C, 0x1C, 0x2C, 0x3C, 0x4C, 0x5C))
    assert blob[:0x90] == head[:0x90]
    # the two property tests of the second AND follow at 0x90
    assert struct.unpack_from("<IIII", blob, 0x20) == (0, 2, 0x90, 0)
    assert struct.unpack_from("<IIII", blob, 0x90) == (4, 5, 0x0E090102, 0x0E090102)
    assert len(blob) == 0xB0


@pytest.mark.parametrize(
    ("restriction", "nodes"),
    [
        (ExistenceRestriction(PARENT), [(8, 0, 0x0E090102, 0)]),
        (
            PropertyRestriction(
                PropertyTag(0x0017, PropertyType.INTEGER32), 2, RestrictionOperator.GREATER_THAN_OR_EQUAL
            ),
            [(4, 3, 0x00170003, 0x00170003)],
        ),
        (
            ContentRestriction(SUBJECT, "x", ContentMatch.FULL_STRING, ignore_case=False),
            [(3, 0, 0x001A001F, 0x001A001F)],
        ),
        (
            ContentRestriction(SUBJECT, "x", ContentMatch.SUBSTRING),
            [(3, 0x10001, 0x001A001F, 0x001A001F)],
        ),
        (TrueRestriction(), [(0, 0, 0, 0)]),
        (FalseRestriction(), [(1, 0, 0, 0)]),
    ],
)
def test_single_restrictions_have_the_node_of_their_kind(restriction, nodes) -> None:
    blob = restriction_blob(restriction, _tag)

    assert [struct.unpack_from("<IIII", blob, offset) for offset in range(0, len(blob), 16)] == nodes


def _criteria(raw: bytes, folder: SearchFolder, store: PstFile) -> dict[int, bytes]:
    from drit_mail.pst.real import PstMessageStoreWriter

    loaded = PstMessageStoreWriter.from_bytes(raw)
    nid = int(NodeId.create(NidType.SEARCH_CRITERIA_OBJECT, NodeId(_search_nid(loaded)).nid_index))
    entry = next(item for item in loaded.writer.nbt_entries if item.nid == nid)
    heap = HeapOnNode.parse_blocks(loaded._data_blocks(entry.block_id))
    result = {}
    for key, value in read_bth_records(heap, 0x20):
        property_id, property_type, data = struct.unpack("<HHI", key + value)
        result[property_id] = heap.allocation_for_hid(HeapId(data)) if property_type == 0x0102 and data else data
    return result


def _search_nid(loaded) -> int:
    return next(item.nid for item in loaded.writer.nbt_entries if NodeId(item.nid).nid_type is NidType.SEARCH_FOLDER)


@pytest.mark.parametrize("variant", list(PstFormat))
def test_the_criteria_object_of_a_search_folder_holds_the_restriction_blob(variant: PstFormat) -> None:
    store = PstFile(format=variant)
    inbox = store.add_folder("Inbox")
    inbox.add_message(PstMessage("match", "needle"))
    search = SearchFolder(
        "Matches", restriction=ContentRestriction("Subject", "ma", ContentMatch.PREFIX), source_folders=[inbox]
    )
    store.root.add_folder(search)

    criteria = _criteria(store.to_bytes(), search, store)

    string_type = 0x001E if variant is PstFormat.ANSI else 0x001F
    assert criteria[0x6608] == struct.pack(
        "<IIII", 3, 0x10002, (0x0037 << 16) | string_type, (0x0037 << 16) | string_type
    )


def test_a_restriction_on_a_property_without_a_tag_leaves_the_blob_out_and_keeps_the_search() -> None:
    import uuid

    from drit_mail.mapi.property import NamedProperty

    store = PstFile()
    inbox = store.add_folder("Inbox")
    inbox.add_message(PstMessage("match", "needle"))
    unknown = NamedProperty(uuid.UUID(int=7), "Unknown", PropertyType.UNSPECIFIED)
    search = SearchFolder("Matches", restriction=ExistenceRestriction(unknown), source_folders=[inbox])
    store.root.add_folder(search)

    raw = store.to_bytes()
    loaded = PstFile.load(raw)

    assert 0x6608 not in _criteria(raw, search, store)
    assert isinstance(
        next(f for f in loaded.root.walk() if isinstance(f, SearchFolder)).restriction, ExistenceRestriction
    )


def _property(index: int) -> PropertyRestriction:
    return PropertyRestriction(PARENT, bytes([index]), RestrictionOperator.NOT_EQUAL)


# (restriction, flags property of the Outlook search folder whose blob has this shape)
_OUTLOOK_SHAPES = [
    # 80 bytes: AND( OR( CONTENT, CONTENT ), PROPERTY )
    (AndRestriction((OrRestriction((_prefix("a"), _prefix("b"))), _property(1))), 0x80040000),
    # 80 bytes: OR( PROPERTY, AND( EXIST, PROPERTY ) )
    (OrRestriction((_property(1), AndRestriction((ExistenceRestriction(PARENT), _property(2))))), 0x80030000),
    # 176 bytes: AND( AND( 6 x PROPERTY ), AND( EXIST, BITMASK ) ): the bitmask carries no value
    (AndRestriction((AndRestriction(tuple(_property(i) for i in range(6))), ExistenceRestriction(PARENT))), 0x80070000),
    # 304 bytes: 8 PROPERTY and 1 CONTENT carry a value
    (AndRestriction((*(_property(i) for i in range(8)), NotRestriction(_prefix("a")))), 0x800A0000),
    # 672 bytes: 12 PROPERTY and 5 CONTENT
    (
        AndRestriction((*(_property(i) for i in range(12)), *(NotRestriction(_prefix(str(i))) for i in range(5)))),
        0x80120000,
    ),
]


@pytest.mark.parametrize(("restriction", "flags"), _OUTLOOK_SHAPES)
def test_the_flags_next_to_the_blob_count_the_values_of_the_restriction_plus_one(restriction, flags) -> None:
    assert restriction_flags(restriction) == flags


def test_the_criteria_object_holds_the_flags_with_the_blob() -> None:
    store = PstFile()
    inbox = store.add_folder("Inbox")
    inbox.add_message(PstMessage("match", "needle"))
    restriction = AndRestriction((_prefix("a"), PropertyRestriction("Importance", 2)))
    search = SearchFolder("Matches", restriction=restriction, source_folders=[inbox])
    store.root.add_folder(search)

    criteria = _criteria(store.to_bytes(), search, store)

    assert criteria[0x660C] == 0x80030000
