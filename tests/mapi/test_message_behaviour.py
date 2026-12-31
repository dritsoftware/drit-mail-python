"""What a message does with its properties: flags, status bits, class checks and the general fields."""

from __future__ import annotations

import uuid
from datetime import datetime

import pytest

from drit_mail.mapi import BodyFormatValues, Importance, MapiMessage, Priority, Sensitivity, SideEffects


def test_the_general_fields_of_a_message_keep_what_is_set() -> None:
    message = MapiMessage()
    message.alternate_recipient_allowed = True
    message.auto_forwarded = True
    message.body = "TestBody"
    assert message.alternate_recipient_allowed is True
    assert message.auto_forwarded is True
    assert message.body == "TestBody"
    assert message.body_format == BodyFormatValues.PLAIN_TEXT
    message.categories = ["Category1", "Category2"]
    message.companies = ["Company1", "Company2"]
    assert message.categories[0] == "Category1"
    assert message.companies[0] == "Company1"
    message.html_body = "TestHtmlBody"
    assert message.html_body == "TestHtmlBody"
    message.internet_codepage = 1252
    assert message.internet_codepage == 1252
    message.size = 100
    assert message.size == 100
    assert message.get_property("MessageSize") == 100
    message.mileage = "TestMileage"
    assert message.mileage == "TestMileage"
    message.message_class = "TestMessageClass"
    assert message.message_class == "TestMessageClass"


def test_the_code_page_and_the_locale_name_the_codec_and_the_culture() -> None:
    message = MapiMessage()
    message.codepage = 1250
    assert message.codepage == 1250
    assert message.encoding == "cp1250"
    message.message_locale_id = 0x0409
    assert message.message_locale_id == 0x0409
    assert message.culture_name == "en-US"


def test_the_times_of_a_message_keep_what_is_set() -> None:
    message = MapiMessage()
    message.creation_time = datetime(2010, 2, 3, 2, 1, 7)
    message.last_modification_time = datetime(2024, 5, 20, 14, 30)
    message.retention_expiration_date = datetime(2010, 2, 4, 2, 1, 7)
    assert message.creation_time == datetime(2010, 2, 3, 2, 1, 7)
    assert message.last_modification_time == datetime(2024, 5, 20, 14, 30)
    assert message.retention_expiration_date == datetime(2010, 2, 4, 2, 1, 7)
    assert message.get_property("RetentionDate") == datetime(2010, 2, 4, 2, 1, 7)


def test_the_record_key_of_a_store_object_reads_as_a_guid() -> None:
    message = MapiMessage()
    key = uuid.uuid4()
    message.record_key = key.bytes_le
    assert uuid.UUID(bytes_le=message.record_key) == key


def test_the_handling_hints_of_a_message_keep_what_is_set() -> None:
    message = MapiMessage()
    message.importance = Importance.HIGH
    message.priority = Priority.URGENT
    message.sensitivity = Sensitivity.PRIVATE
    message.private = True
    message.aging_dont_age_me = True
    assert message.importance == Importance.HIGH
    assert message.priority == Priority.URGENT
    assert message.sensitivity == Sensitivity.PRIVATE
    assert message.private is True
    assert message.aging_dont_age_me is True
    assert message.side_effects is None
    message.side_effects = SideEffects.CANNOT_UNDO_COPY
    assert message.side_effects == SideEffects.CANNOT_UNDO_COPY
    message.side_effects = None
    assert message.side_effects is None


_FLAGS = (
    "has_attachments",
    "is_read",
    "is_unmodified",
    "is_submitted",
    "is_unsent",
    "is_from_me",
    "is_associated",
    "includes_request_for_resend",
    "notify_read",
    "notify_unread",
    "ever_read",
    "is_from_internet",
    "is_untrusted",
)


@pytest.mark.parametrize("name", ["is_conflict", "mark_for_download", "is_remote_deletion_marked"])
def test_a_message_status_bit_is_set_and_cleared_alone(name: str) -> None:
    names = ("is_conflict", "mark_for_download", "is_remote_deletion_marked")
    message = MapiMessage()
    message.message_status = 0
    assert not any(getattr(message, other) for other in names)
    setattr(message, name, True)
    assert [other for other in names if getattr(message, other)] == [name]
    setattr(message, name, False)
    assert message.message_status == 0


@pytest.mark.parametrize(
    "value",
    ["", "A" * 257, "\u00ed\u0151", "A."],
    ids=["empty", "longer-than-256", "not-ascii", "ending-with-a-period"],
)
def test_a_message_class_that_breaks_the_rules_is_refused(value: str) -> None:
    message = MapiMessage()
    with pytest.raises(ValueError):
        message.set_message_class(value)


def test_a_subject_is_kept_and_removed_with_none() -> None:
    message = MapiMessage()
    message.subject = "Test Subject"
    assert message.subject == "Test Subject"
    message.subject = None
    assert message.subject is None
