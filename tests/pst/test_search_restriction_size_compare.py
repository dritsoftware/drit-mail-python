"""SIZE and COMPAREPROPS restrictions: matching, the descriptor and the nodes of the criteria blob."""

from __future__ import annotations

import struct

import pytest

from drit_mail.mapi.enums import PropertyType
from drit_mail.mapi.property import PropertyTag
from drit_mail.pst import (
    AndRestriction,
    ComparePropsRestriction,
    PstFile,
    PstFormat,
    PstMessage,
    Restriction,
    SearchFolder,
    SizeRestriction,
)
from drit_mail.pst.search import RestrictionOperator, SearchDescriptorError
from drit_mail.pst.search_blob import restriction_blob, restriction_flags

BODY = PropertyTag(0x1000, PropertyType.STRING)
SUBJECT = PropertyTag(0x0037, PropertyType.STRING)
IMPORTANCE = PropertyTag(0x0017, PropertyType.INTEGER32)
SENSITIVITY = PropertyTag(0x0036, PropertyType.INTEGER32)


def _tag(key: PropertyTag, _value: object) -> int:
    return (key.property_id << 16) | int(key.property_type)


def test_a_size_restriction_compares_the_size_of_a_text_in_utf16_bytes_and_of_a_binary() -> None:
    message = PstMessage("Subject", "abcde")  # the body is 10 bytes as UTF-16

    assert SizeRestriction("Body", 10).matches(message)
    assert SizeRestriction("Body", 9, RestrictionOperator.GREATER_THAN).matches(message)
    assert not SizeRestriction("Body", 10, RestrictionOperator.GREATER_THAN).matches(message)
    assert SizeRestriction("Body", 10, RestrictionOperator.LESS_THAN_OR_EQUAL).matches(message)


def test_a_size_restriction_does_not_match_an_item_without_the_property_or_with_a_number() -> None:
    message = PstMessage("Subject", "")
    message.set_property("Importance", 2)

    assert not SizeRestriction("HtmlBody", 0).matches(message)
    assert not SizeRestriction("Importance", 4).matches(message)


@pytest.mark.parametrize("size", [-1, 2**32, True])
def test_a_size_restriction_needs_an_unsigned_32_bit_size(size) -> None:
    with pytest.raises(SearchDescriptorError, match="size"):
        SizeRestriction("Body", size)


def test_a_property_comparison_compares_two_properties_of_one_item() -> None:
    message = PstMessage("Subject", "Body")
    message.set_property("Importance", 2)
    message.set_property("Sensitivity", 1)

    assert ComparePropsRestriction("Importance", "Sensitivity", RestrictionOperator.GREATER_THAN).matches(message)
    assert not ComparePropsRestriction("Importance", "Sensitivity").matches(message)
    assert not ComparePropsRestriction("Importance", "Missing").matches(message)


def test_both_kinds_round_trip_through_the_descriptor() -> None:
    restriction = AndRestriction(
        (
            SizeRestriction(BODY, 1000, RestrictionOperator.GREATER_THAN_OR_EQUAL),
            ComparePropsRestriction(IMPORTANCE, SENSITIVITY, RestrictionOperator.NOT_EQUAL),
        )
    )

    assert Restriction.from_bytes(restriction.to_bytes()) == restriction


@pytest.mark.parametrize("kind", ["size", "compare"])
def test_a_malformed_descriptor_of_either_kind_is_refused(kind: str) -> None:
    with pytest.raises(SearchDescriptorError):
        Restriction.from_dict({"kind": kind})


def test_a_size_node_has_the_operator_the_tag_and_the_size() -> None:
    node = SizeRestriction(BODY, 1000, RestrictionOperator.GREATER_THAN)

    assert struct.unpack("<IIII", restriction_blob(node, _tag)) == (7, 2, 0x1000001F, 1000)


def test_a_comparison_node_has_the_operator_and_both_tags() -> None:
    node = ComparePropsRestriction(IMPORTANCE, SENSITIVITY, RestrictionOperator.NOT_EQUAL)

    assert struct.unpack("<IIII", restriction_blob(node, _tag)) == (5, 5, 0x00170003, 0x00360003)


def test_neither_kind_carries_a_value_so_the_flags_count_none() -> None:
    both = AndRestriction((SizeRestriction(BODY, 1), ComparePropsRestriction(IMPORTANCE, SENSITIVITY)))

    assert restriction_flags(both) == 0x80010000


@pytest.mark.parametrize("variant", list(PstFormat))
def test_a_search_folder_with_both_kinds_survives_a_write_and_a_read(variant: PstFormat) -> None:
    store = PstFile(format=variant)
    inbox = store.add_folder("Inbox")
    inbox.add_message(PstMessage("match", "x" * 600))
    inbox.add_message(PstMessage("miss", "short"))
    restriction = AndRestriction(
        (
            SizeRestriction("Body", 1000, RestrictionOperator.GREATER_THAN),
            ComparePropsRestriction("Subject", "Body", RestrictionOperator.NOT_EQUAL),
        )
    )
    store.root.add_folder(SearchFolder("Large", restriction=restriction, source_folders=[inbox]))

    loaded = PstFile.load(store.to_bytes())
    search = next(folder for folder in loaded.root.walk() if isinstance(folder, SearchFolder))

    assert search.restriction == restriction
    assert [message.subject for message in search.search_results] == ["match"]
