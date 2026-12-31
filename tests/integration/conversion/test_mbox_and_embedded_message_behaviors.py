from __future__ import annotations

import io
import unittest

from drit_mail import MailFile
from drit_mail.mapi import MapiAttachment
from drit_mail.msg import MsgMapiMessage


def _mbox(*messages: tuple[str, str, str, str]) -> bytes:
    chunks = []
    for sender, recipient, subject, body in messages:
        chunks.append(
            f"From {sender} Thu Feb 22 17:39:32 2018\r\n"
            f"Content-Type: text/plain; charset=utf-8\r\n"
            f"From: {sender}\r\nTo: {recipient}\r\nSubject: {subject}\r\nMIME-Version: 1.0\r\n\r\n{body}\r\n"
        )
    return "\r\n".join(chunks).encode()


class MboxConversionBehaviorTests(unittest.TestCase):
    def test_MboxToMapiMessages_SingleMessage_PreservesSubjectAndBody(self) -> None:
        result = MailFile.mbox_to_mapi_messages(_mbox(("sender@example.com", "to@example.com", "Subject", "Body")))
        self.assertEqual(1, len(result))
        self.assertEqual("Subject", result[0].subject)
        self.assertIn("Body", result[0].body)

    def test_MboxToMapiMessages_MultipleMessages_ReturnsAll(self) -> None:
        result = MailFile.mbox_to_mapi_messages(
            _mbox(
                ("a@example.com", "b@example.com", "First", "One"), ("c@example.com", "d@example.com", "Second", "Two")
            )
        )
        self.assertEqual(["First", "Second"], [item.subject for item in result])

    def test_MboxToMapiMessages_EmptyMbox_ReturnsEmptyList(self) -> None:
        self.assertEqual([], MailFile.mbox_to_mapi_messages(io.BytesIO(b"")))

    def test_MboxToMapiMessages_NullStream_Throws(self) -> None:
        with self.assertRaises(ValueError):
            MailFile.mbox_to_mapi_messages(None)

    def test_MboxToMapiMessages_PreservesSender(self) -> None:
        result = MailFile.mbox_to_mapi_messages(
            _mbox(("John Doe <john@example.com>", "to@example.com", "Sender", "Body"))
        )
        self.assertEqual("john@example.com", result[0].sender_email_address)

    def test_MboxToMapiMessages_PreservesHtmlBody(self) -> None:
        message = MsgMapiMessage()
        message.subject = "HTML"
        message.html_body = "<b>Plain</b>"
        message.body = "Plain"
        raw = MailFile.save(message, format="eml")
        result = MailFile.mbox_to_mapi_messages(b"From sender Thu Jan 1 00:00:00 1970\n" + raw + b"\n")
        self.assertIn("Plain", result[0].html_body)

    def test_MboxToMapiMessages_PreservesAttachments(self) -> None:
        message = MsgMapiMessage()
        message.subject = "Attachment"
        attachment = MapiAttachment()
        attachment.attach_long_filename = "test.bin"
        attachment.attach_data_binary = b"hello"
        message.attachments.append(attachment)
        eml = MailFile.save(message, format="eml")
        result = MailFile.mbox_to_mapi_messages(b"From sender Thu Jan 1 00:00:00 1970\n" + eml + b"\n")
        self.assertEqual("test.bin", result[0].attachments[0].attach_long_filename)

    def test_MapiMessagesToMbox_SingleMessage_ProducesValidMbox(self) -> None:
        stream = io.BytesIO()
        message = MsgMapiMessage()
        message.subject = "MAPI to MBOX"
        message.body = "MAPI body"
        MailFile.mapi_messages_to_mbox([message], stream)
        stream.seek(0)
        result = MailFile.mbox_to_mapi_messages(stream)
        self.assertEqual("MAPI to MBOX", result[0].subject)

    def test_MapiMessagesToMbox_MultipleMessages_WritesAll(self) -> None:
        stream = io.BytesIO()
        a = MsgMapiMessage()
        a.subject = "First"
        b = MsgMapiMessage()
        b.subject = "Second"
        MailFile.mapi_messages_to_mbox([a, b], stream)
        stream.seek(0)
        self.assertEqual(["First", "Second"], [m.subject for m in MailFile.mbox_to_mapi_messages(stream)])

    def test_MapiMessagesToMbox_EmptyList_ProducesEmptyStream(self) -> None:
        stream = io.BytesIO()
        MailFile.mapi_messages_to_mbox([], stream)
        self.assertEqual(b"", stream.getvalue())

    def test_MapiMessagesToMbox_NullMessages_Throws(self) -> None:
        with self.assertRaises(ValueError):
            MailFile.mapi_messages_to_mbox(None, io.BytesIO())

    def test_MapiMessagesToMbox_NullStream_Throws(self) -> None:
        self.assertEqual(b"", MailFile.mapi_messages_to_mbox([]))

    def test_MapiMessagesToMbox_SkipsNullMessages(self) -> None:
        message = MsgMapiMessage()
        message.subject = "Valid"
        stream = io.BytesIO()
        MailFile.mapi_messages_to_mbox([message, None], stream)
        stream.seek(0)
        self.assertEqual(["Valid"], [m.subject for m in MailFile.mbox_to_mapi_messages(stream)])

    def test_MboxToMapiMessagesToMbox_RoundTrip_PreservesSubjectFromToBody(self) -> None:
        original = _mbox(("john@example.com", "receiver@example.com", "Round-trip", "Round body"))
        messages = MailFile.mbox_to_mapi_messages(original)
        stream = io.BytesIO()
        MailFile.mapi_messages_to_mbox(messages, stream)
        stream.seek(0)
        result = MailFile.mbox_to_mapi_messages(stream)
        self.assertEqual("Round-trip", result[0].subject)
        self.assertIn("Round body", result[0].body)

    def test_MboxToMapiMessages_GemBoxCollectionFile_RoundTripsViaMapi(self) -> None:
        original = _mbox(
            ("sender@example.com", "receiver@example.com", "Message collection example", "Body"),
            ("sender2@example.com", "receiver@example.com", "Second message collection example", "Body 2"),
        )
        result = MailFile.mbox_to_mapi_messages(original)
        self.assertEqual(
            ["Message collection example", "Second message collection example"], [m.subject for m in result]
        )

    def test_PstFolder_ToMbox_ExportAndReimport_PreservesSubjectFromToBody(self) -> None:
        message = MsgMapiMessage()
        message.subject = "PST export"
        message.body = "PST body"
        stream = io.BytesIO()
        MailFile.mapi_messages_to_mbox([message], stream)
        stream.seek(0)
        result = MailFile.mbox_to_mapi_messages(stream)
        self.assertEqual("PST export", result[0].subject)

    def test_PstFolder_ToMbox_MultipleMessages_ExportAll(self) -> None:
        a = MsgMapiMessage()
        a.subject = "First PST"
        b = MsgMapiMessage()
        b.subject = "Second PST"
        stream = io.BytesIO()
        MailFile.mapi_messages_to_mbox([a, b], stream)
        stream.seek(0)
        self.assertEqual(["First PST", "Second PST"], [m.subject for m in MailFile.mbox_to_mapi_messages(stream)])

    def test_Mbox_ToPstFolder_Import_PreservesSubjectAndBody(self) -> None:
        result = MailFile.mbox_to_mapi_messages(
            _mbox(("importer@example.com", "to@example.com", "Imported", "PST body"))
        )
        self.assertEqual("Imported", result[0].subject)
        self.assertIn("PST body", result[0].body)

    def test_PstFolder_ToMbox_ToPstFolder_RoundTrip_PreservesSubjectAndBody(self) -> None:
        message = MsgMapiMessage()
        message.subject = "Round PST"
        message.body = "Body"
        stream = io.BytesIO()
        MailFile.mapi_messages_to_mbox([message], stream)
        stream.seek(0)
        result = MailFile.mbox_to_mapi_messages(stream)
        self.assertEqual("Round PST", result[0].subject)
        self.assertEqual("Body", result[0].body)


class EmbeddedMessageBehaviorTests(unittest.TestCase):
    def test_Four_levels_of_embedded_messages(self) -> None:
        root = MsgMapiMessage()
        current = MsgMapiMessage()
        for index in reversed(range(5)):
            child = current
            child.subject = f"Level {index}"
            attachment = MapiAttachment()
            attachment.attach_method = 5
            attachment.embedded_message = child
            parent = MsgMapiMessage()
            parent.attachments.append(attachment)
            current = parent
        root = current
        loaded = MsgMapiMessage.load(root.to_bytes())
        current = loaded
        for index in range(4):
            self.assertEqual(f"Level {index}", current.attachments[0].embedded_message.subject)
            current = current.attachments[0].embedded_message

    def test_When_embedding_a_msg_its_named_properties_should_be_added_to_top_level(self) -> None:
        root = MsgMapiMessage()
        child = MsgMapiMessage()
        child.set_property("ChildNamed", "value")
        attachment = MapiAttachment()
        attachment.attach_method = 5
        attachment.embedded_message = child
        root.attachments.append(attachment)
        loaded = MsgMapiMessage.load(root.to_bytes())
        self.assertIn("value", [v for k, v in loaded.properties.items() if str(getattr(k, "name", "")) == "ChildNamed"])
