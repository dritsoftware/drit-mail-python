"""The property ids under which MSG and PST files hold categories, header names, locations and exception times."""

from __future__ import annotations

import uuid
from datetime import UTC, datetime

import pytest

import drit_mail.pst.real as pst_reader
from drit_mail.mapi import MapiExceptionAttachment, MapiExceptionEmbeddedMessage
from drit_mail.mapi.enums import PropertyType
from drit_mail.mapi.property import NamedProperty, PropertyTag
from drit_mail.msg import MsgMapiAppointment, MsgMapiContact, MsgMapiMessage
from drit_mail.pst import PstAppointment, PstContact, PstFile, PstFormat, PstMessage

_PUBLIC_STRINGS = uuid.UUID("00020329-0000-0000-c000-000000000046")
_INTERNET_HEADERS = uuid.UUID("00020386-0000-0000-c000-000000000046")
_APPOINTMENT = uuid.UUID("00062002-0000-0000-c000-000000000046")
_LOCATION_TAG = PropertyTag(0x3A0D, PropertyType.STRING)
_WHEN = datetime(2024, 5, 1, 10, tzinfo=UTC)


def _store_with(message, variant: PstFormat = PstFormat.UNICODE) -> PstFile:
    file = PstFile.create(format=variant)
    file.root.subfolders[0].messages.append(message)
    return file


def _only_message(file: PstFile):
    return next(message for folder in file.root.walk() for message in folder.messages)


def _read_again(message, variant: PstFormat = PstFormat.UNICODE):
    return _only_message(PstFile.load(_store_with(message, variant).to_bytes()))


def _ids_that_hold(data: bytes, text: str, monkeypatch: pytest.MonkeyPatch) -> set:
    """The tags, or the property set and name of a named property, under which the file holds ``text``."""
    found: set = set()
    decode = pst_reader._decode_item

    def spy(context, fmt, **options):
        result = decode(context, fmt, **options)
        if text in result.values():
            for held in context.values():
                if held.property_id < 0x8000:
                    found.add(held.property_id)
                    continue
                entry = options["named_map"].resolve(held.property_id)
                found.add((uuid.UUID(str(entry.property_set)), entry.name))
        return result

    monkeypatch.setattr(pst_reader, "_decode_item", spy)
    PstFile.load(data).root  # noqa: B018 - reading is what is observed
    return found


@pytest.mark.parametrize("attribute", ["categories", "keywords"])
def test_categories_are_the_keywords_of_a_msg(attribute: str) -> None:
    message = MsgMapiMessage()
    setattr(message, attribute, ["Red", "Blue"])
    again = MsgMapiMessage.load(message.to_bytes())
    assert again.categories == again.keywords == ["Red", "Blue"]
    assert again.get_property(NamedProperty(_PUBLIC_STRINGS, "Keywords")) == ["Red", "Blue"]


@pytest.mark.parametrize("variant", list(PstFormat))
def test_categories_are_the_keywords_of_a_pst_item(variant: PstFormat) -> None:
    message = PstMessage("subject", "body")
    message.categories = ["Grün", "Blue"]
    again = _read_again(message, variant)
    assert again.categories == again.keywords == ["Grün", "Blue"]
    assert again.get_property(NamedProperty(_PUBLIC_STRINGS, "Keywords")) == ["Grün", "Blue"]


def test_one_category_may_be_given_as_a_string_and_none_removes_the_property() -> None:
    message = MsgMapiMessage()
    message.categories = "Red"
    assert message.categories == ["Red"]
    message.categories = None
    assert message.categories is None and not message.has_property("Keywords")


def test_an_emptied_list_of_categories_is_not_written() -> None:
    message = MsgMapiMessage()
    message.categories = []
    assert message.categories == []
    assert MsgMapiMessage.load(message.to_bytes()).categories is None
    item = PstMessage("subject", "body")
    item.categories = []
    assert _read_again(item).categories is None


def test_categories_written_under_the_long_id_are_read_and_replaced() -> None:
    long_id = NamedProperty(_PUBLIC_STRINGS, 0x9000)
    message = MsgMapiMessage()
    message.set_property(long_id, ["Old"])
    again = MsgMapiMessage.load(message.to_bytes())
    assert again.categories == ["Old"]
    again.categories = ["New"]
    final = MsgMapiMessage.load(again.to_bytes())
    assert final.categories == ["New"] and final.get_property(long_id) is None


def test_a_header_property_is_stored_under_its_lowercase_name() -> None:
    message = MsgMapiMessage()
    message.set_property("ContentClass", "urn:content-classes:message")
    again = MsgMapiMessage.load(message.to_bytes())
    assert again.get_property("ContentClass") == "urn:content-classes:message"
    assert again.get_property(NamedProperty(_INTERNET_HEADERS, "content-class")) == "urn:content-classes:message"
    assert again.get_property(NamedProperty(_INTERNET_HEADERS, "Content-Class")) == "urn:content-classes:message"


def test_a_header_name_among_the_public_strings_is_found_by_its_model_name() -> None:
    message = MsgMapiMessage()
    message.set_property(NamedProperty(_PUBLIC_STRINGS, "Content-Class"), "urn:content-classes:message")
    again = MsgMapiMessage.load(message.to_bytes())
    assert again.get_property("ContentClass") == "urn:content-classes:message"


@pytest.mark.parametrize("variant", list(PstFormat))
def test_the_location_of_a_pst_contact_is_the_location_tag(variant: PstFormat, monkeypatch) -> None:
    contact = PstContact()
    contact.location = "Büro 12"
    data = _store_with(contact, variant).to_bytes()
    again = _only_message(PstFile.load(data))
    assert again.location == "Büro 12" and again.get_property(_LOCATION_TAG) == "Büro 12"
    ids = _ids_that_hold(data, "Büro 12", monkeypatch)
    assert 0x3A0D in ids and (_APPOINTMENT, 0x8208) not in ids


def test_the_location_of_a_pst_appointment_is_the_named_property(monkeypatch) -> None:
    appointment = PstAppointment()
    appointment.location = "Room 12"
    data = _store_with(appointment).to_bytes()
    assert _only_message(PstFile.load(data)).location == "Room 12"
    ids = _ids_that_hold(data, "Room 12", monkeypatch)
    assert (_APPOINTMENT, 0x8208) in ids and 0x3A0D not in ids


@pytest.mark.parametrize("kind", [MsgMapiContact, MsgMapiAppointment])
def test_a_msg_keeps_the_location_of_either_kind_of_item(kind) -> None:
    item = kind()
    item.location = "Room 12"
    assert MsgMapiMessage.load(item.to_bytes()).get_property("Location") == "Room 12"


def test_an_exception_has_a_replace_time_on_the_attachment_and_another_on_its_message() -> None:
    exception = MapiExceptionEmbeddedMessage()
    exception.subject = "moved"
    exception.exception_replace_time = _WHEN
    attachment = MapiExceptionAttachment()
    attachment.attach_method = 5
    attachment.exception_replace_time = _WHEN
    attachment.embedded_message = exception
    message = MsgMapiAppointment()
    message.add_attachment(attachment)

    again = MsgMapiMessage.load(message.to_bytes()).attachments[0]
    assert again.get_property(PropertyTag(0x7FF9, PropertyType.TIME)) == _WHEN
    assert again.embedded_message.subject == "moved"
    assert again.embedded_message.get_property(NamedProperty(_APPOINTMENT, 0x8228)) == _WHEN
    assert again.embedded_message.get_property(PropertyTag(0x7FF9, PropertyType.TIME)) is None


def test_every_new_store_has_a_record_key_of_its_own() -> None:
    def key_of(file: PstFile) -> bytes:
        return PstFile.load(file.to_bytes()).store_information.record_key

    first, second = PstFile.create(), PstFile.create()
    assert key_of(first) != key_of(second)
    assert key_of(first) == key_of(first) and len(key_of(first)) == 16
    assert first.to_bytes() == first.to_bytes()
    assert key_of(PstFile.load(first.to_bytes())) == key_of(first)
