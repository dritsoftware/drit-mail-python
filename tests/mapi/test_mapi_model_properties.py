"""Properties of the MAPI models: what is stored under a name is read back, and the small views over them."""

from __future__ import annotations

import uuid
from datetime import datetime

import pytest

from drit_mail.mapi import (
    Class,
    FolderType,
    MapiAttachment,
    MapiDelegateInformation,
    MapiExceptionAttachment,
    MapiExceptionEmbeddedMessage,
    MapiFolder,
    MapiJournal,
    MapiRecipient,
    MapiReminder,
    MapiRss,
    RecipientType,
)
from drit_mail.msg import MsgMapiAppointment, MsgMapiContact


def assert_round_trips(item: object, values: dict[str, object]) -> None:
    for name, value in values.items():
        assert hasattr(type(item), name), f"{type(item).__name__} has no property {name}"
        setattr(item, name, value)
    for name, value in values.items():
        assert getattr(item, name) == value, name


# --------------------------------------------------------------------- attachment
def test_every_attachment_property_reads_back_what_was_set() -> None:
    assert_round_trips(
        MapiAttachment(),
        {
            "attach_size": 1,
            "attach_number": 2,
            "attach_data_binary": b"\x01\x02",
            "attach_method": 3,
            "attach_long_filename": "TestLongFilename",
            "attach_filename": "TestAttachFilename",
            "attach_extension": "TestAttachExtension",
            "attach_long_pathname": "TestAttachLongPathname",
            "attach_pathname": "TestAttachPathname",
            "rendering_position": 4,
            "attach_rendering": b"\x03\x04",
            "attach_transport_name": "TestAttachTransportName",
            "attach_encoding": b"\x05\x06",
            "attach_additional_information": b"\x07\x08",
            "attachment_link_id": 5,
            "attachment_flags": 6,
            "attachment_hidden": True,
            "text_attachment_charset": "TestTextAttachmentCharset",
            "attach_mime_tag": "TestAttachMimeTag",
            "attach_content_id": "TestAttachContentId",
            "attach_content_location": "TestAttachContentLocation",
            "attach_content_base": "TestAttachContentBase",
            "attach_payload_class": "TestAttachPayloadClass",
            "attach_payload_provider_guid_string": "TestAttachPayloadProviderGuidString",
            "attachment_mac_content_type": "TestAttachmentMacContentType",
            "attachment_mac_info": "TestAttachmentMacInfo",
            "attachment_contact_photo": True,
        },
    )


def test_the_older_and_the_longer_names_of_the_mime_tag_are_the_same_property() -> None:
    attachment = MapiAttachment()
    attachment.mime_tag = "image/png"
    assert attachment.attach_mime_tag == "image/png"
    attachment.attach_content_base = "http://example.com/"
    assert attachment.content_base == "http://example.com/"


def test_an_unset_attachment_property_is_none() -> None:
    attachment = MapiAttachment()
    assert attachment.attach_encoding is None and attachment.attachment_contact_photo is None


def test_an_exception_attachment_keeps_the_times_of_the_exception() -> None:
    assert_round_trips(
        MapiExceptionAttachment(),
        {
            "attachment_hidden": True,
            "attachment_flags": 2,
            "attach_method": 2,
            "exception_start_time": datetime(2010, 1, 2),
            "exception_end_time": datetime(2010, 1, 3),
            "exception_replace_time": datetime(2010, 1, 4),
        },
    )


def test_an_exception_message_keeps_the_fields_of_its_occurrence() -> None:
    assert_round_trips(
        MapiExceptionEmbeddedMessage(),
        {
            "message_class": "IPM.OLE.CLASS.{00061055-0000-0000-C000-000000000046}",
            "start": datetime(2010, 1, 2),
            "end": datetime(2010, 1, 3),
            "exception_replace_time": datetime(2010, 1, 4),
            "f_exceptional_body": True,
            "f_invited": True,
        },
    )


# ----------------------------------------------------------------------- contact


# ----------------------------------------------------------------- other models
def test_delegate_information_keeps_every_schedule_setting() -> None:
    assert_round_trips(
        MapiDelegateInformation(),
        {
            "message_class": "TestMessageClass",
            "normalized_subject": "TestNormalizedSubject",
            "schedule_info_delegator_wants_copy": True,
            "schedule_info_delegator_wants_info": True,
            "schedule_info_delegate_names": ["TestScheduleInfoDelegateName1", "TestScheduleInfoDelegateName2"],
            "schedule_info_delegate_names_w": ["TestScheduleInfoDelegateNameW1", "TestScheduleInfoDelegateNameW2"],
            "schedule_info_delegate_entry_ids": [b"\x01\x02", b"\x03\x04"],
            "delegate_flags": [1, 2],
            "schedule_info_dont_mail_delegates": True,
            "free_busy_count_months": 2,
            "schedule_info_auto_accept_appointments": True,
            "schedule_info_disallow_recurring_appts": True,
            "schedule_info_disallow_overlapping_appts": True,
            "schedule_info_appointment_tombstone": b"\x01\x02",
        },
    )


def test_journal_entry_keeps_its_log_properties() -> None:
    assert_round_trips(
        MapiJournal(),
        {
            "log_type": "TestLogType",
            "log_type_desc": "TestLogTypeDesc",
            "log_start": datetime(2010, 1, 2),
            "log_end": datetime(2010, 1, 3),
            "companies": ["TestCompanies"],
        },
    )


def test_rss_item_keeps_its_feed_properties() -> None:
    assert_round_trips(
        MapiRss(),
        {
            "post_rss_channel_link": "TestPostRssChannelLink",
            "post_rss_item_link": "TestPostRssItemLink",
            "post_rss_item_hash": 2,
            "post_rss_item_guid": str(uuid.uuid4()),
            "message_delivery_time": datetime(2010, 1, 2),
            "sender_name": "TestSenderName",
            "sender_email_address": "TestSenderEmailAddress",
            "sent_representing_name": "TestSentRepresentingName",
            "sent_representing_email_address": "TestSentRepresentingEmailAddress",
        },
    )


def test_reminder_keeps_its_settings() -> None:
    assert_round_trips(
        MapiReminder(),
        {
            "reminder_override": True,
            "reminder_set": True,
            "reminder_file_parameter": "TestSoundFile",
            "reminder_time": datetime(2010, 1, 2),
        },
    )


def test_folder_keeps_its_counts_names_and_type() -> None:
    folder = MapiFolder()
    assert folder.type is None
    assert_round_trips(
        folder,
        {
            "associate_content_count": 1,
            "comment": "TestComment",
            "hidden": True,
            "content_count": 2,
            "content_unread_count": 3,
            "deleted_count_total": 4,
            "display_name": "TestDisplayName",
            "folder_id": 5,
            "type": FolderType.SEARCH,
        },
    )
    folder.type = None
    assert folder.type is None


def test_the_kind_of_a_folder_is_its_container_class() -> None:
    folder = MapiFolder()
    folder.folder_class = Class.MAIL
    assert folder.folder_class == Class.MAIL
    assert folder.container_class == "IPF.Note"
    folder.folder_class = None
    assert folder.container_class is None


@pytest.mark.parametrize(
    ("kind", "container_class"),
    [
        (Class.APPOINTMENT, "IPF.Appointment"),
        (Class.CONTACT, "IPF.Contact"),
        (Class.MAIL, "IPF.Note"),
        (Class.JOURNAL, "IPF.Journal"),
        (Class.TASK, "IPF.Task"),
        (Class.NOTE, "IPF.StickyNote"),
        (Class.CONTACT_RECIPIENT_CACHE, "IPF.Contact.RecipientCache"),
    ],
)
def test_every_folder_kind_has_its_container_class(kind, container_class) -> None:
    folder = MapiFolder()
    folder.folder_class = kind
    assert folder.container_class == container_class
    assert folder.folder_class == kind


@pytest.mark.parametrize(
    ("container_class", "kind"),
    [
        ("IPF.Note.SMIME", Class.MAIL),
        ("ipf.appointment", Class.APPOINTMENT),
        ("IPF.Contact.RecipientCache", Class.CONTACT_RECIPIENT_CACHE),
        ("IPF.Contact.Other", Class.CONTACT),
        ("IPF.Notes", None),
        ("IPF", None),
        ("", None),
    ],
)
def test_a_container_class_is_matched_by_its_longest_known_prefix(container_class, kind) -> None:
    folder = MapiFolder()
    folder.container_class = container_class
    assert folder.folder_class == kind


# --------------------------------------------------------------------- recipient
def test_a_recipient_has_no_type_until_one_is_set() -> None:
    recipient = MapiRecipient()
    assert recipient.recipient_type is None
    recipient.recipient_type = RecipientType.RESEND_DELIVER
    assert recipient.recipient_type == RecipientType.RESEND_DELIVER
    recipient.recipient_type = None
    assert recipient.recipient_type is None


def test_the_search_key_of_a_recipient_is_the_upper_case_address_with_a_closing_nul() -> None:
    recipient = MapiRecipient()
    recipient.display_name = "TestDisplayName"
    recipient.address_type = "TestAddressType"
    recipient.email_address = "TestEmailAddress"
    assert recipient.display_name == "TestDisplayName"
    assert recipient.update_search_key() == b"TESTADDRESSTYPE:TESTEMAILADDRESS\x00"
    assert recipient.search_key == b"TESTADDRESSTYPE:TESTEMAILADDRESS\x00"


def test_the_search_key_is_not_made_while_a_part_of_the_address_is_missing() -> None:
    recipient = MapiRecipient()
    recipient.address_type = "SMTP"
    assert recipient.update_search_key() is None
    recipient.email_address = ""
    assert recipient.update_search_key() is None


# ---------------------------------------------------------------------- structures


# ---------------------------------------------------------------------- bit fields


# ------------------------------------------------------------------ legacy time zones


# ------------------------------------------------------- unsendable recipients


# ------------------------------------------- one name, two properties
@pytest.mark.parametrize(
    ("kind", "stream"),
    [(MsgMapiAppointment, "named"), (MsgMapiContact, "tag")],
)
def test_location_is_the_appointment_property_or_the_contact_property_in_a_msg_file(kind, stream) -> None:
    item = kind()
    item.location = "room 1"
    data = item.to_bytes()
    assert kind.load(data).location == "room 1"
    tag_stream = "__substg1.0_3A0D001F".encode("utf-16-le")
    assert (tag_stream in data) is (stream == "tag")


def test_the_web_page_of_a_contact_is_not_the_html_body() -> None:
    contact = MsgMapiContact()
    contact.html = "http://example.org/"
    loaded = MsgMapiContact.load(contact.to_bytes())
    assert loaded.html == "http://example.org/"
    assert loaded.html_body is None
