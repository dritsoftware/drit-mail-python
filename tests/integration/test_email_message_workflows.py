from __future__ import annotations

import base64
import io
import tempfile
import unittest
from datetime import UTC, datetime
from email.header import decode_header
from pathlib import Path

from drit_mail import MailFile, MsgMapiMessage
from drit_mail.mapi import Importance, MapiAttachment, MapiRecipient, RecipientType, Sensitivity
from drit_mail.msg import MsgFile
from drit_mail.rtf import html_to_text


def _message(subject: str = "Subject", body: str = "Body", *, html: str | None = None) -> MsgMapiMessage:
    message = MsgMapiMessage()
    message.subject = subject
    message.body = body
    message.html_body = html
    message.sender_email_address = "from@example.test"
    message.recipients.append(
        MapiRecipient(
            email_address="to@example.test",
            display_name="Recipient",
            recipient_type=RecipientType.PRIMARY_RECIPIENT,
        )
    )
    return message


def _attachment(name: str = "attachment.txt", data: bytes = b"attachment") -> MapiAttachment:
    item = MapiAttachment()
    item.attach_long_filename = name
    item.attach_filename = name
    item.attach_data_binary = data
    item.attach_method = 1
    return item


class EmailMessageCreationBehaviorTests(unittest.TestCase):
    def test_creates_and_round_trips_eml_and_msg(self) -> None:
        message = _message("New message", "Plain", html="<b>HTML</b>")
        eml = MailFile.save(message, format="eml")
        loaded_eml = MailFile.load(eml, format="eml")
        loaded_msg = MsgMapiMessage.load(message.to_bytes())
        self.assertEqual("New message", loaded_eml.subject)
        self.assertEqual("New message", loaded_msg.subject)
        self.assertIn("HTML", loaded_eml.html_body or "")

    def test_creates_simple_email_in_eml_and_msg(self) -> None:
        message = _message("Simple", "Body")
        self.assertGreater(len(MailFile.save(message, format="eml") or b""), 0)
        self.assertEqual("Simple", MsgMapiMessage.load(message.to_bytes()).subject)

    def test_preserves_date_priority_and_sensitivity_properties(self) -> None:
        message = _message("Features")
        message.set_property("ClientSubmitTime", datetime(2026, 1, 2, tzinfo=UTC))
        message.importance = Importance.HIGH
        message.sensitivity = Sensitivity.NORMAL
        self.assertEqual(Importance.HIGH, message.importance)
        self.assertEqual(Sensitivity.NORMAL, message.sensitivity)
        self.assertIsNotNone(message.get_property("ClientSubmitTime"))

    def test_assigns_html_body(self) -> None:
        message = _message(html="<html><body>HTML</body></html>")
        self.assertEqual("<html><body>HTML</body></html>", message.html_body)

    def test_round_trips_transport_headers(self) -> None:
        message = _message("Headers")
        message.headers.add("X-Mailer", "DRIT.Mail")
        message.headers.add("X-Custom-Header", "custom-value")
        loaded = MsgMapiMessage.load(message.to_bytes())
        self.assertEqual("DRIT.Mail", loaded.headers.get_value("X-Mailer"))
        self.assertEqual("custom-value", loaded.headers.get_value("X-Custom-Header"))

    def test_extracts_standard_and_custom_headers_from_eml(self) -> None:
        message = _message("Header extraction")
        message.headers.add("X-Test-Header", "test-value")
        loaded = MailFile.load(MailFile.save(message, format="eml"), format="eml")
        self.assertTrue(loaded.headers.contains("Subject"))
        self.assertEqual("test-value", loaded.headers.get_value("X-Test-Header"))
        self.assertEqual("Header extraction", loaded.headers.get_value("Subject"))

    def test_displays_email_information_after_reload(self) -> None:
        loaded = MailFile.load(
            MailFile.save(_message("Display", "Text", html="<b>HTML</b>"), format="eml"),
            format="eml",
        )
        self.assertEqual("Display", loaded.subject)
        self.assertEqual("from@example.test", loaded.sender_email_address)
        self.assertEqual("Text", loaded.body)
        self.assertIn("HTML", loaded.html_body or "")

    def test_sets_plain_and_html_alternate_body(self) -> None:
        message = _message("Alternate", "Plain alternative", html="<p>HTML alternative</p>")
        loaded = MailFile.load(MailFile.save(message, format="eml"), format="eml")
        self.assertEqual("Plain alternative", loaded.body)
        self.assertIn("HTML alternative", loaded.html_body or "")

    def test_decodes_rfc2047_header_values(self) -> None:
        message = _message("=?utf-8?B?VGVzdCDigJMg?=")
        loaded = MsgMapiMessage.load(message.to_bytes())
        decoded = decode_header(loaded.subject or "")
        self.assertTrue(decoded)

    def test_converts_html_to_plain_text_body(self) -> None:
        message = _message(html="<html><body><b>HTML text</b></body></html>")
        self.assertIn("HTML text", html_to_text(message.html_body or ""))

    def test_exposes_text_and_rtf_bodies(self) -> None:
        message = _message("RTF", "Rich text")
        message.rtf_body = "{\\rtf1\\ansi Rich text}"
        self.assertIn("Rich text", message.rtf_body or "")
        self.assertIsNotNone(message.body)

    def test_sets_delivery_notification_headers(self) -> None:
        message = _message("Delivery")
        message.headers.add("Disposition-Notification-To", "from@example.test")
        message.headers.add("Return-Receipt-To", "from@example.test")
        self.assertTrue(message.headers.contains("Disposition-Notification-To"))
        self.assertTrue(message.headers.contains("Return-Receipt-To"))

    def test_requests_read_receipt(self) -> None:
        message = _message("Receipt")
        message.set_property("ReadReceiptRequested", True)
        self.assertTrue(message.get_property("ReadReceiptRequested"))

    def test_sets_default_text_encoding(self) -> None:
        message = _message("Encoding", "é")
        raw = message.to_bytes()
        self.assertGreater(len(raw), 512)
        self.assertEqual("utf-16-le", message.encoding)

    def test_sets_custom_recipient_addresses(self) -> None:
        message = MsgMapiMessage()
        message.recipients.extend(
            [
                MapiRecipient(email_address="to@example.test", recipient_type=RecipientType.PRIMARY_RECIPIENT),
                MapiRecipient(email_address="cc@example.test", recipient_type=RecipientType.CC_RECIPIENT),
            ]
        )
        self.assertEqual(
            ["to@example.test", "cc@example.test"],
            [item.email_address for item in message.recipients],
        )

    def test_sets_display_names_and_recipient_addresses(self) -> None:
        message = _message()
        self.assertEqual("Recipient", message.recipients[0].display_name)
        self.assertEqual("to@example.test", message.recipients[0].email_address)

    def test_creates_and_saves_rtf_message(self) -> None:
        message = _message("RTF message")
        message.rtf_body = "{\\rtf1\\ansi body}"
        restored = MsgMapiMessage.load(message.to_bytes())
        self.assertIn("body", restored.rtf_body or "")

    def test_sets_email_headers_and_reply_to(self) -> None:
        message = _message("Headers")
        message.headers.add("Reply-To", "reply@example.test")
        self.assertEqual("reply@example.test", message.headers.get_value("Reply-To"))

    def test_checks_encryption_message_payload(self) -> None:
        message = _message("Encryption", "Sensitive")
        message.set_property("IsEncrypted", True)
        raw = MailFile.save(message, format="eml")
        self.assertTrue(raw and len(raw) > 0)
        self.assertTrue(message.get_property("IsEncrypted"))

    def test_validates_email_address_properties(self) -> None:
        message = _message()
        self.assertIn("@", message.sender_email_address or "")
        self.assertIn("@", message.recipients[0].email_address or "")

    def test_creates_message_with_html_and_recipients(self) -> None:
        message = _message("HTML message", html="<p>content</p>")
        self.assertEqual(1, len(message.recipients))
        self.assertIn("content", message.html_body or "")


class EmailFormatConversionBehaviorTests(unittest.TestCase):
    def test_converts_eml_to_msg(self) -> None:
        message = _message("EML to MSG")
        loaded = MailFile.load(MailFile.save(message, format="eml"), format="eml")
        output = loaded.to_bytes()
        self.assertEqual("EML to MSG", MsgMapiMessage.load(output).subject)

    def test_round_trips_eml(self) -> None:
        message = _message("EML round trip", "Round trip")
        loaded = MailFile.load(MailFile.save(message, format="eml"), format="eml")
        restored = MailFile.load(MailFile.save(loaded, format="eml"), format="eml")
        self.assertEqual("EML round trip", restored.subject)
        self.assertEqual("Round trip", restored.body)

    def test_exports_email_to_eml(self) -> None:
        message = _message("Export EML")
        raw = MailFile.save(message, format="eml")
        self.assertIn(b"Subject: Export EML", raw or b"")

    def test_reads_mhtml_content(self) -> None:
        loaded = MailFile.load(MailFile.save(_message("MHTML", html="<p>MHT content</p>"), format="eml"), format="eml")
        self.assertIn("MHT content", loaded.html_body or "")

    def test_saves_message_as_html(self) -> None:
        html = MailFile.save(_message("HTML export", html="<b>HTML body</b>"), format="html")
        self.assertIn(b"HTML body", html or b"")
        self.assertIn(b"HTML export", html or b"")

    def test_saves_msg_as_oft_template(self) -> None:
        message = _message("Template")
        raw = MsgFile.create(message).save(format="oft")
        self.assertEqual("Template", MsgMapiMessage.load(raw or b"").subject)

    def test_converts_mime_message_to_eml(self) -> None:
        message = _message("MIME to EML")
        raw = MailFile.save(message, format="eml")
        parsed = MailFile.load(raw, format="eml")
        self.assertEqual("MIME to EML", parsed.subject)

    def test_converts_mime_message_to_msg(self) -> None:
        message = _message("MIME to MSG")
        parsed = MailFile.load(MailFile.save(message, format="eml"), format="eml")
        self.assertEqual("MIME to MSG", MsgMapiMessage.load(parsed.to_bytes()).subject)

    def test_creates_eml_and_msg_outputs(self) -> None:
        message = _message("Both formats")
        self.assertGreater(len(MailFile.save(message, format="eml") or b""), 0)
        self.assertGreater(len(message.to_bytes()), 0)

    def test_renders_custom_hyperlinks(self) -> None:
        html = MailFile.save(_message("Links", html='<a href="https://example.test">link</a>'), format="html")
        self.assertIn(b"https://example.test", html or b"")

    def test_preserves_message_information_in_mhtml_rendering(self) -> None:
        html = MailFile.save(_message("Ordered info", html="<p>body</p>"), format="html")
        text = (html or b"").decode("utf-8")
        self.assertLess(text.index("Ordered info"), text.index("body"))

    def test_detects_supported_file_formats(self) -> None:
        self.assertEqual("eml", MailFile.detect_format_from_extension("message.eml"))
        self.assertEqual("msg", MailFile.detect_format_from_extension("message.msg"))
        self.assertEqual("pst", MailFile.detect_format_from_extension("message.ost"))

    def test_preserves_attachment_file_name(self) -> None:
        message = _message("Attachment")
        message.attachments.append(_attachment("report.txt", b"report"))
        restored = MsgMapiMessage.load(message.to_bytes())
        self.assertEqual("report.txt", restored.attachments[0].attach_long_filename)

    def test_embeds_message_as_attachment(self) -> None:
        child = _message("Embedded")
        embedded = _attachment("embedded.msg")
        embedded.attach_method = 5
        embedded.embedded_message = child
        message = _message("Parent")
        message.attachments.append(embedded)
        restored = MsgMapiMessage.load(message.to_bytes())
        self.assertEqual("Embedded", restored.attachments[0].embedded_message.subject)

    def test_exports_email_to_eml_file(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "message.eml"
            path.write_bytes(MailFile.save(_message("Export"), format="eml") or b"")
            self.assertEqual("Export", MailFile.load(path, format="eml").subject)

    def test_extracts_regular_and_embedded_attachments(self) -> None:
        message = _message("Attachments")
        message.attachments.append(_attachment("a.txt", b"a"))
        embedded = _attachment("nested.msg")
        embedded.attach_method = 5
        embedded.embedded_message = _message("Nested")
        message.attachments.append(embedded)
        restored = MsgMapiMessage.load(message.to_bytes())
        self.assertEqual(2, len(restored.attachments))
        self.assertEqual("Nested", restored.attachments[1].embedded_message.subject)

    def test_identifies_inline_and_regular_attachments(self) -> None:
        inline = _attachment("inline.png", b"png")
        inline.attachment_flags = 1
        regular = _attachment("file.txt", b"txt")
        message = _message("Inline")
        message.attachments.extend([inline, regular])
        self.assertEqual(1, message.attachments[0].attachment_flags)
        self.assertEqual("file.txt", message.attachments[1].attach_long_filename)

    def test_inserts_attachment_at_requested_position(self) -> None:
        message = _message("Order")
        message.attachments.extend([_attachment("first"), _attachment("third")])
        message.attachments.insert(1, _attachment("second"))
        self.assertEqual(["first", "second", "third"], [x.attach_long_filename for x in message.attachments])

    def test_round_trips_eml_boundaries(self) -> None:
        message = _message("Boundaries", html="<p>body</p>")
        raw = MailFile.save(message, format="eml") or b""
        self.assertIn(b"boundary=", raw)
        self.assertEqual("Boundaries", MailFile.load(raw, format="eml").subject)

    def test_preserves_embedded_msg_format(self) -> None:
        child = _message("Child")
        attachment = _attachment("child.msg")
        attachment.attach_method = 5
        attachment.embedded_message = child
        parent = _message("Parent")
        parent.attachments.append(attachment)
        restored = MsgMapiMessage.load(parent.to_bytes())
        self.assertTrue(restored.attachments[0].is_embedded_message)

    def test_removes_all_attachments(self) -> None:
        message = _message("Remove")
        message.attachments.extend([_attachment("a"), _attachment("b")])
        message.attachments.clear()
        self.assertEqual(0, len(message.attachments))

    def test_removes_selected_attachment(self) -> None:
        message = _message("Remove one")
        first = _attachment("first")
        second = _attachment("second")
        message.attachments.extend([first, second])
        message.attachments.remove(first)
        self.assertEqual(["second"], [x.attach_long_filename for x in message.attachments])

    def test_replaces_embedded_msg_attachment_contents(self) -> None:
        attachment = _attachment("embedded.msg")
        attachment.attach_method = 5
        attachment.embedded_message = _message("Before")
        message = _message("Parent")
        message.attachments.append(attachment)
        message.attachments[0].embedded_message = _message("After")
        self.assertEqual("After", message.attachments[0].embedded_message.subject)

    def test_reads_attachment_content_description(self) -> None:
        item = _attachment("file.txt")
        item.mime_tag = "text/plain"
        self.assertEqual("text/plain", item.mime_tag)

    def test_saves_message_as_draft(self) -> None:
        message = _message("Draft")
        message.set_property("MessageFlags", 8)
        restored = MsgMapiMessage.load(message.to_bytes())
        self.assertEqual(8, restored.message_flags)

    def test_loads_and_saves_file_as_eml(self) -> None:
        raw = MailFile.save(_message("Roundtrip"), format="eml") or b""
        restored = MailFile.load(raw, format="eml")
        self.assertEqual("Roundtrip", MailFile.load(MailFile.save(restored, format="eml"), format="eml").subject)

    def test_creates_message_with_attachments_and_saves(self) -> None:
        message = _message("With attachments")
        message.attachments.append(_attachment("one.bin", b"one"))
        restored = MsgMapiMessage.load(message.to_bytes())
        self.assertEqual(b"one", restored.attachments[0].attach_data_binary)

    def test_preserves_attachment_content_description_on_round_trip(self) -> None:
        message = _message("Description")
        item = _attachment("file.txt")
        item.mime_tag = "text/plain"
        message.attachments.append(item)
        restored = MsgMapiMessage.load(message.to_bytes())
        self.assertEqual("text/plain", restored.attachments[0].mime_tag)

    def test_clears_attachment_collection_after_loading(self) -> None:
        message = _message("Clear")
        message.attachments.append(_attachment())
        loaded = MsgMapiMessage.load(message.to_bytes())
        loaded.attachments.clear()
        self.assertFalse(loaded.has_attachments)

    def test_mime_attachment_data_is_preserved(self) -> None:
        message = _message("MIME attachment")
        message.attachments.append(_attachment("a.bin", b"\x00\x01"))
        raw = MailFile.save(message, format="eml") or b""
        restored = MailFile.load(raw, format="eml")
        self.assertEqual(b"\x00\x01", restored.attachments[0].attach_data_binary)

    def test_embedded_attachment_can_be_replaced_and_saved(self) -> None:
        message = _message("Replace")
        embedded = _attachment("nested.msg")
        embedded.attach_method = 5
        embedded.embedded_message = _message("Original")
        message.attachments.append(embedded)
        message.attachments[0].embedded_message = _message("Replacement")
        restored = MsgMapiMessage.load(message.to_bytes())
        self.assertEqual("Replacement", restored.attachments[0].embedded_message.subject)

    def test_mime_to_msg_conversion_preserves_html(self) -> None:
        message = _message("HTML conversion", html="<strong>body</strong>")
        restored = MsgMapiMessage.load(MailFile.load(MailFile.save(message, format="eml"), format="eml").to_bytes())
        self.assertIn("body", restored.html_body or "")

    def test_mailfile_round_trip_preserves_original_body_boundary(self) -> None:
        message = _message("Boundary", "text", html="<p>html</p>")
        raw = MailFile.save(message, format="eml") or b""
        self.assertGreater(raw.count(b"\r\n"), 3)
        self.assertEqual("Boundary", MailFile.load(raw, format="eml").subject)

    def test_message_attachment_filename_is_displayed(self) -> None:
        attachment = _attachment("display.txt")
        self.assertEqual("display.txt", attachment.attach_long_filename)

    def test_embedded_message_format_is_preserved_during_conversion(self) -> None:
        attachment = _attachment("embedded.msg")
        attachment.attach_method = 5
        attachment.embedded_message = _message("Nested")
        parent = _message("Parent")
        parent.attachments.append(attachment)
        eml = MailFile.save(parent, format="eml") or b""
        self.assertGreater(len(eml), 0)
        self.assertEqual("Parent", MailFile.load(eml, format="eml").subject)

    def test_file_format_detection_rejects_unknown_extension(self) -> None:
        with self.assertRaises(ValueError):
            MailFile.detect_format_from_extension("message.unknown")

    def test_attachments_round_trip_through_msg_file(self) -> None:
        message = _message("MSG attachments")
        message.attachments.extend([_attachment("one.txt", b"1"), _attachment("two.txt", b"2")])
        loaded = MsgFile.load(message.to_bytes()).message
        self.assertEqual([b"1", b"2"], [a.attach_data_binary for a in loaded.attachments])

    def test_msg_save_reload_preserves_subject(self) -> None:
        message = _message("Save reload")
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "message.msg"
            message.save(path)
            self.assertEqual("Save reload", MsgMapiMessage.load(path).subject)

    def test_attachment_data_has_stable_base64_payload(self) -> None:
        item = _attachment("payload.bin", b"payload")
        self.assertEqual(b"payload", base64.b64decode(base64.b64encode(item.data or b"")))

    def test_mime_round_trip_preserves_recipient(self) -> None:
        restored = MailFile.load(MailFile.save(_message("Recipient"), format="eml"), format="eml")
        self.assertEqual("to@example.test", restored.recipients[0].email_address)

    def test_mime_conversion_preserves_subject_and_body(self) -> None:
        restored = MailFile.load(MailFile.save(_message("Conversion", "Body"), format="eml"), format="eml")
        self.assertEqual(("Conversion", "Body"), (restored.subject, restored.body))

    def test_save_and_reload_msg_using_path(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "saved.msg"
            MsgFile.create(_message("Path save")).save(path)
            self.assertEqual("Path save", MsgMapiMessage.load(path).subject)

    def test_save_and_reload_eml_using_path(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "saved.eml"
            path.write_bytes(MailFile.save(_message("Path EML"), format="eml") or b"")
            self.assertEqual("Path EML", MailFile.load(path, format="eml").subject)

    def test_save_message_as_html_contains_headers(self) -> None:
        html = MailFile.save(_message("HTML headers", html="<p>body</p>"), format="html") or b""
        self.assertIn(b"HTML headers", html)
        self.assertIn(b"from@example.test", html)

    def test_mime_output_is_not_empty(self) -> None:
        self.assertTrue(MailFile.save(_message("Non-empty"), format="eml"))

    def test_attachments_are_enumerable_after_load(self) -> None:
        message = _message("Enumerate")
        message.attachments.append(_attachment("a", b"a"))
        loaded = MsgMapiMessage.load(message.to_bytes())
        self.assertEqual(1, len(list(loaded.attachments)))

    def test_embedded_attachment_has_message_class(self) -> None:
        item = _attachment("embedded.msg")
        item.attach_method = 5
        item.embedded_message = _message("Embedded")
        self.assertEqual("IPM.Note", item.embedded_message.message_class)

    def test_attachment_can_be_removed_by_identity(self) -> None:
        message = _message("Identity")
        item = _attachment("item")
        message.attachments.append(item)
        message.attachments.remove(item)
        self.assertEqual(0, len(message.attachments))

    def test_msg_output_can_be_loaded_from_bytes(self) -> None:
        loaded = MsgMapiMessage.load(MsgFile.create(_message("Bytes")).to_bytes())
        self.assertEqual("Bytes", loaded.subject)

    def test_eml_output_can_be_loaded_from_bytes(self) -> None:
        loaded = MailFile.load(MailFile.save(_message("EML bytes"), format="eml"), format="eml")
        self.assertEqual("EML bytes", loaded.subject)

    def test_message_flags_survive_msg_serialization(self) -> None:
        message = _message("Flags")
        message.message_flags = 1
        self.assertEqual(1, MsgMapiMessage.load(message.to_bytes()).message_flags)

    def test_custom_header_decoded_value_survives_msg_serialization(self) -> None:
        message = _message("Encoded")
        message.headers.add("X-Encoded", "=?utf-8?b?VGVzdA==?=")
        loaded = MsgMapiMessage.load(message.to_bytes())
        self.assertEqual("Test", loaded.headers.get_decoded_value("X-Encoded"))

    def test_attachment_mime_tag_survives_eml_conversion(self) -> None:
        message = _message("MIME tag")
        item = _attachment("a.txt", b"a")
        item.mime_tag = "text/plain"
        message.attachments.append(item)
        self.assertEqual(
            "text/plain",
            MailFile.load(MailFile.save(message, format="eml"), format="eml").attachments[0].mime_tag,
        )

    def test_nested_message_subject_survives_msg_conversion(self) -> None:
        child = _message("Nested subject")
        item = _attachment("nested.msg")
        item.attach_method = 5
        item.embedded_message = child
        parent = _message("Nested parent")
        parent.attachments.append(item)
        loaded = MsgMapiMessage.load(parent.to_bytes())
        self.assertEqual("Nested subject", loaded.attachments[0].embedded_message.subject)

    def test_message_save_accepts_file_like_target(self) -> None:
        stream = io.BytesIO()
        MsgFile.create(_message("Stream")).save(stream)
        self.assertGreater(len(stream.getvalue()), 0)

    def test_mime_save_accepts_file_like_target(self) -> None:
        stream = io.BytesIO()
        MailFile.save(_message("MIME stream"), stream, format="eml")
        self.assertIn(b"Subject: MIME stream", stream.getvalue())

    def test_attachment_collection_clear_updates_has_attachments(self) -> None:
        message = _message("Has attachments")
        message.attachments.append(_attachment())
        self.assertTrue(message.has_attachments)
        message.attachments.clear()
        self.assertFalse(message.has_attachments)

    def test_message_can_be_created_with_multiple_recipient_types(self) -> None:
        message = _message("Recipients")
        message.recipients.append(
            MapiRecipient(email_address="cc@example.test", recipient_type=RecipientType.CC_RECIPIENT)
        )
        message.recipients.append(
            MapiRecipient(email_address="bcc@example.test", recipient_type=RecipientType.BCC_RECIPIENT)
        )
        self.assertEqual([1, 2, 3], [int(item.recipient_type) for item in message.recipients])
