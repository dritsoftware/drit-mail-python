"""Sub-restrictions: a test of the recipients or attachments of an item - matching, the descriptor and the node of the blob."""

from __future__ import annotations

import struct

import pytest

from drit_mail.mapi import MapiRecipient
from drit_mail.mapi.enums import PropertyType
from drit_mail.mapi.property import PropertyTag
from drit_mail.pst import (
    AndRestriction,
    ContentMatch,
    ContentRestriction,
    NotRestriction,
    PstFile,
    PstMessage,
    Restriction,
    SearchFolder,
    SizeRestriction,
    SubObject,
    SubRestriction,
)
from drit_mail.pst.search import RestrictionOperator, SearchDescriptorError
from drit_mail.pst.search_blob import restriction_blob, restriction_flags

ADDRESS = PropertyTag(0x3003, PropertyType.STRING)
ATTACH_SIZE = PropertyTag(0x0E20, PropertyType.INTEGER32)


def _tag(key: PropertyTag, _value: object) -> int:
    return (key.property_id << 16) | int(key.property_type)


def _from(address: str) -> SubRestriction:
    return SubRestriction(SubObject.RECIPIENTS, ContentRestriction("EmailAddress", address, ContentMatch.SUBSTRING))


def _message(*addresses: str) -> PstMessage:
    message = PstMessage("Subject", "Body")
    for index, address in enumerate(addresses):
        message.add_recipient(MapiRecipient(address, f"Name {index}", 1))
    return message


def test_a_sub_restriction_matches_when_one_recipient_matches() -> None:
    restriction = _from("@example.test")

    assert restriction.matches(_message("a@other.test", "b@example.test"))
    assert not restriction.matches(_message("a@other.test"))


def test_a_sub_restriction_does_not_match_an_item_without_rows() -> None:
    assert not _from("x").matches(PstMessage("Subject", "Body"))
    assert not SubRestriction(SubObject.ATTACHMENTS, SizeRestriction("AttachSize", 0)).matches(PstMessage("S", "B"))


def test_a_negated_sub_restriction_matches_an_item_without_rows() -> None:
    assert NotRestriction(_from("x")).matches(PstMessage("Subject", "Body"))


def test_a_sub_restriction_round_trips_through_the_descriptor() -> None:
    restriction = AndRestriction((_from("a"), SubRestriction(SubObject.ATTACHMENTS, SizeRestriction(ATTACH_SIZE, 5))))

    assert Restriction.from_bytes(restriction.to_bytes()) == restriction


@pytest.mark.parametrize(
    "descriptor",
    [
        {"kind": "sub"},
        {"kind": "sub", "target": "recipients"},
        {"kind": "sub", "target": "folders", "member": {"kind": "true"}},
        {"kind": "sub", "target": "recipients", "member": "x"},
    ],
)
def test_a_malformed_sub_restriction_descriptor_is_refused(descriptor) -> None:
    with pytest.raises(SearchDescriptorError):
        Restriction.from_dict(descriptor)


def test_a_sub_restriction_needs_a_restriction_to_apply() -> None:
    with pytest.raises(SearchDescriptorError):
        SubRestriction(SubObject.RECIPIENTS, "x")  # type: ignore[arg-type]


@pytest.mark.parametrize(
    ("target", "table_tag"), [(SubObject.RECIPIENTS, 0x0E12000D), (SubObject.ATTACHMENTS, 0x0E13000D)]
)
def test_the_node_names_the_table_and_points_to_the_child_that_follows(target: SubObject, table_tag: int) -> None:
    node = SubRestriction(target, SizeRestriction(ATTACH_SIZE, 5, RestrictionOperator.GREATER_THAN))

    blob = restriction_blob(node, _tag)

    assert len(blob) == 32
    assert struct.unpack_from("<IIII", blob, 0) == (9, table_tag, 16, 0)
    assert struct.unpack_from("<IIII", blob, 16) == (7, 2, 0x0E200003, 5)


def test_the_children_of_a_sub_restriction_follow_the_depth_first_rule() -> None:
    inner = AndRestriction((ContentRestriction(ADDRESS, "a"), ContentRestriction(ADDRESS, "b")))
    blob = restriction_blob(
        AndRestriction((SubRestriction(SubObject.RECIPIENTS, inner), ContentRestriction(ADDRESS, "c"))), _tag
    )

    assert struct.unpack_from("<IIII", blob, 0) == (0, 2, 16, 0)
    assert struct.unpack_from("<IIII", blob, 16)[:3] == (9, 0x0E12000D, 48)
    assert struct.unpack_from("<IIII", blob, 32)[0] == 3
    assert struct.unpack_from("<IIII", blob, 48) == (0, 2, 64, 0)
    assert len(blob) == 96


def test_the_values_inside_a_sub_restriction_are_counted_in_the_flags() -> None:
    restriction = AndRestriction((_from("a"), ContentRestriction(ADDRESS, "b")))

    assert restriction_flags(restriction) == 0x80030000


@pytest.mark.parametrize("target", list(SubObject))
def test_a_search_folder_with_a_sub_restriction_survives_a_write_and_a_read(target: SubObject) -> None:
    store = PstFile()
    inbox = store.add_folder("Inbox")
    inbox.add_message(_message("a@example.test"))
    restriction = SubRestriction(target, ContentRestriction(ADDRESS, "example", ContentMatch.SUBSTRING))
    store.root.add_folder(SearchFolder("People", restriction=restriction, source_folders=[inbox]))

    loaded = PstFile.load(store.to_bytes())
    search = next(folder for folder in loaded.root.walk() if isinstance(folder, SearchFolder))

    assert search.restriction == restriction
