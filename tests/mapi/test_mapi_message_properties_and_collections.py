from __future__ import annotations

import unittest

from drit_mail.mapi import (
    MapiAttachment,
    MapiEmailMessage,
    MapiMessage,
    MapiRecipient,
    PropertyTag,
    PropertyType,
    RecipientType,
)


class MapiMessageTests(unittest.TestCase):
    def test_property_get_set_delete_and_raw_tag(self) -> None:
        message = MapiMessage()
        tag = PropertyTag(14081, PropertyType.STRING)
        message.set_property(tag.value, "subject")
        self.assertEqual(message.get_property(tag.value), "subject")
        self.assertTrue(message.has_property(tag.value))
        self.assertTrue(message.delete_property(tag.value))
        self.assertIsNone(message.get_property(tag.value))
        self.assertFalse(message.delete_property(tag.value))

    def test_recipient_and_attachment_collections_enforce_order_and_types(self) -> None:
        message = MapiMessage()
        recipient = MapiRecipient("one@example.test", "One", RecipientType.PRIMARY_RECIPIENT)
        attachment = MapiAttachment()
        attachment.attach_filename = "one.txt"
        message.recipients.add(recipient)
        message.attachments.add(attachment)
        self.assertEqual(message.recipients[0].email_address, "one@example.test")
        self.assertEqual(message.attachments[0].attach_filename, "one.txt")
        self.assertTrue(message.has_attachments)
        with self.assertRaises(TypeError):
            message.recipients.add(attachment)

    def test_clone_is_deep_for_properties_headers_recipients_and_attachments(self) -> None:
        original = MapiEmailMessage(subject="Original")
        original.headers.add("X-Test", "one")
        original.recipients.add(MapiRecipient("one@example.test"))
        original.attachments.add(MapiAttachment(attach_data_binary=b"one"))
        clone = original.clone()
        clone.subject = "Copy"
        clone.headers["X-Test"].value = "two"
        clone.recipients[0].email_address = "two@example.test"
        clone.attachments[0].attach_data_binary = b"two"
        self.assertEqual(original.subject, "Original")
        self.assertEqual(original.headers.get_value("x-test"), "one")
        self.assertEqual(original.recipients[0].email_address, "one@example.test")
        self.assertEqual(original.attachments[0].attach_data_binary, b"one")
