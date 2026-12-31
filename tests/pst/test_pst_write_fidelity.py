"""What a PST keeps when it is written and read again."""

from __future__ import annotations

import uuid
from datetime import UTC, datetime

from drit_mail.mapi import MapiAttachment
from drit_mail.mapi.enums import PropertyType
from drit_mail.mapi.property import NamedProperty, PropertyTag
from drit_mail.msg import MsgMapiMessage
from drit_mail.pst import PstAppointment, PstFile, PstMessage, PstRecipient
from drit_mail.pst._format.core import _RangeAllocator
from drit_mail.rtf import compress_rtf, rtf_to_html, rtf_to_text

# microseconds that a conversion through a floating-point timestamp moves
_EXACT = datetime(2013, 3, 1, 14, 54, 51, 514098, UTC)


def _store_with(message: PstMessage) -> PstFile:
    file = PstFile.create()
    file.root.subfolders[0].messages.append(message)
    return file


def _read_again(file: PstFile) -> PstFile:
    return PstFile.load(file.to_bytes())


def _only_message(file: PstFile):
    return next(message for folder in file.root.walk() for message in folder.messages)


def test_times_keep_their_microseconds_in_a_pst_and_in_a_msg() -> None:
    message = PstMessage("subject", "body")
    message.message_delivery_time = _EXACT
    message.add_recipient(PstRecipient("a@example.test", "A", 1))
    message.recipients[0].set_property("LastModificationTime", _EXACT)  # a time in a table cell
    again = _only_message(_read_again(_store_with(message)))
    assert again.message_delivery_time == _EXACT
    assert again.recipients[0].get_property("LastModificationTime") == _EXACT

    msg = MsgMapiMessage()
    msg.message_delivery_time = _EXACT
    assert MsgMapiMessage.load(msg.to_bytes()).message_delivery_time == _EXACT


def test_a_recipient_keeps_properties_that_the_standard_table_has_no_column_for() -> None:
    message = PstMessage("subject", "body")
    message.add_recipient(PstRecipient("a@example.test", "A", 1))
    message.add_recipient(PstRecipient("b@example.test", "B", 2))
    message.recipients[0].set_property("RecipientDisplayName", "First recipient")
    message.recipients[0].set_property(PropertyTag(0x5FDE, PropertyType.INTEGER32), 3)
    first, second = _only_message(_read_again(_store_with(message))).recipients
    assert first.get_property("RecipientDisplayName") == "First recipient"
    assert first.get_property(PropertyTag(0x5FDE, PropertyType.INTEGER32)) == 3
    assert second.get_property("RecipientDisplayName") is None


def test_the_hidden_flag_of_an_attachment_is_a_boolean() -> None:
    message = PstMessage("subject", "body")
    attachment = MapiAttachment()
    attachment.attach_filename = "a.bin"
    attachment.attach_data_binary = b"data"
    attachment.attachment_hidden = True
    message.add_attachment(attachment)
    again = _only_message(_read_again(_store_with(message))).attachments[0]
    assert again.attachment_hidden is True
    assert again.get_property(PropertyTag(0x7FFE, PropertyType.BOOLEAN)) is True


def test_a_written_file_keeps_the_name_and_record_key_of_its_store() -> None:
    file = _read_again(PstFile.create())
    key = uuid.uuid4().bytes_le
    file._real_store, information = None, file.store_information
    file._store_information = type(information)("Archive 2013", key, None, None, None)
    again = _read_again(file)
    assert (again.store_information.display_name, again.store_information.record_key) == ("Archive 2013", key)
    third = _read_again(again)
    assert (third.store_information.display_name, third.store_information.record_key) == ("Archive 2013", key)


def test_a_tag_or_a_named_property_finds_the_property_that_is_held_by_name() -> None:
    message = PstAppointment()
    message.sender_name = "Sender"
    message.common_start = _EXACT
    again = _only_message(_read_again(_store_with(message)))
    tag = PropertyTag(0x0C1A, PropertyType.STRING)
    common_start = NamedProperty(uuid.UUID("00062008-0000-0000-c000-000000000046"), 0x8516, PropertyType.TIME)
    assert again.get_property(tag) == "Sender"
    assert again.has_property(tag)
    assert again.get_property(common_start) == _EXACT

    again.set_property(tag, "Other")  # changes the same property: the item must not hold it twice
    assert again.sender_name == "Other"
    assert tag not in list(again.properties)
    assert _only_message(_read_again(_store_with(again))).sender_name == "Other"
    assert again.delete_property(tag)
    assert again.sender_name is None


def test_a_nul_after_the_last_brace_of_stored_rtf_is_not_text() -> None:
    rtf = "{\\rtf1\\ansi Hello}\0"
    assert "\0" not in rtf_to_text(rtf)
    assert "\0" not in rtf_to_html(rtf)
    message = PstMessage("subject")
    message.set_property("BodyRtf", compress_rtf(rtf.encode("ascii")))
    assert "\0" not in _only_message(_read_again(_store_with(message))).html_body


def test_the_range_allocator_fills_the_first_gap_that_is_large_enough() -> None:
    allocator = _RangeAllocator(0, 64)
    offsets = [allocator.allocate(size).offset for size in (128, 64, 256, 64)]
    assert offsets == [0, 128, 192, 448]
    allocator.release(128)
    allocator.release(192)  # the two holes join
    assert allocator.allocate(320).offset == 128
    assert allocator.allocate(64).offset == 512
    allocator.release(0)
    assert allocator.allocate(512, alignment=512).offset == 1024  # no gap holds it
    assert allocator.allocate(128).offset == 0
    assert [item.offset for item in allocator.ranges] == [0, 128, 448, 512, 1024]


def _attached(message: PstMessage) -> MapiAttachment:
    attachment = MapiAttachment()
    attachment.attach_filename = "attached.msg"
    attachment.attach_method = 5
    attachment.embedded_message = message
    return attachment


def test_an_attached_message_is_kept_with_its_own_recipients_and_attachments() -> None:
    innermost = PstMessage("innermost", "third level")
    inner = PstMessage("inner", "second level")
    inner.sender_name = "Inner sender"
    inner.message_delivery_time = _EXACT
    inner.add_recipient(PstRecipient("in@example.test", "In", 1))
    data = MapiAttachment()
    data.attach_filename = "data.bin"
    data.attach_data_binary = bytes(range(256)) * 80  # larger than one block
    inner.add_attachment(data)
    inner.add_attachment(_attached(innermost))
    outer = PstMessage("outer", "first level")
    outer.add_attachment(_attached(inner))

    first = _read_again(_store_with(outer))
    for file in (first, _read_again(first)):
        attachment = _only_message(file).attachments[0]
        assert attachment.is_embedded_message
        assert attachment.attach_method == 5
        message = attachment.embedded_message
        assert (message.subject, message.body, message.sender_name) == ("inner", "second level", "Inner sender")
        assert message.message_delivery_time == _EXACT
        assert [recipient.email_address for recipient in message.recipients] == ["in@example.test"]
        assert message.attachments[0].attach_data_binary == bytes(range(256)) * 80
        assert message.attachments[1].embedded_message.subject == "innermost"
    assert first.to_bytes()  # the canonical form of the model can still be made


def test_the_object_of_an_ole_attachment_is_kept() -> None:
    message = PstMessage("subject", "body")
    attachment = MapiAttachment()
    attachment.attach_method = 6
    data = bytes(range(256)) * 100  # larger than one block
    attachment.set_property(PropertyTag(0x3701, PropertyType.OBJECT), data)
    message.add_attachment(attachment)
    first = _read_again(_store_with(message))
    for file in (first, _read_again(first)):
        again = _only_message(file).attachments[0]
        assert again.attach_method == 6
        assert again.attach_data_object == data
        assert again.embedded_message is None
