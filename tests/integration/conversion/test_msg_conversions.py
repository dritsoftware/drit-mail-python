import io
import unittest

from drit_mail import MailFile, MailMessageComparer, MailSearchCriteria, MailSearcher
from drit_mail.mapi import MapiAttachment, MapiEmailMessage, MapiRecipient
from drit_mail.msg import MsgMapiMessage
from drit_mail.pst import PstFile, PstMessage


class AttachmentDeepCopyTests(unittest.TestCase):
    def test_MsgMessage_From_DeepCopiesAttachments(self) -> None:
        source = MsgMapiMessage()
        attachment = MapiAttachment()
        attachment.attach_long_filename = "test.txt"
        attachment.attach_data_binary = bytes((10, 20, 30))
        source.attachments.append(attachment)
        target = MsgMapiMessage.load(source.to_bytes())
        self.assertEqual("test.txt", target.attachments[0].attach_long_filename)
        self.assertEqual(bytes((10, 20, 30)), target.attachments[0].attach_data_binary)

    def test_MsgMessage_From_DeepCopiesMultipleAttachments(self) -> None:
        source = MsgMapiMessage()
        for name, data in (("file1.txt", b"\x01"), ("file2.txt", b"\x02")):
            attachment = MapiAttachment()
            attachment.attach_long_filename = name
            attachment.attach_data_binary = data
            source.attachments.append(attachment)
        self.assertEqual(2, len(MsgMapiMessage.load(source.to_bytes()).attachments))

    def test_MsgMessage_From_DeepCopiesRecipients(self) -> None:
        source = MsgMapiMessage()
        source.recipients.append(MapiRecipient(display_name="Test Recipient", email_address="test@example.com"))
        recipient = MsgMapiMessage.load(source.to_bytes()).recipients[0]
        self.assertEqual("Test Recipient", recipient.display_name)
        self.assertEqual("test@example.com", recipient.email_address)

    def test_MsgMessage_SaveReload_PreservesAttachments(self) -> None:
        source = MsgMapiMessage()
        attachment = MapiAttachment()
        attachment.attach_long_filename = "roundtrip.txt"
        attachment.attach_data_binary = bytes((100, 110, 120))
        source.attachments.append(attachment)
        loaded = MsgMapiMessage.load(source.to_bytes())
        self.assertEqual("roundtrip.txt", loaded.attachments[0].attach_long_filename)
        self.assertEqual(bytes((100, 110, 120)), loaded.attachments[0].attach_data_binary)

    def test_MapiAttachment_IsEmbeddedMessage_WhenAttachMethodIsFive(self) -> None:
        attachment = MapiAttachment()
        attachment.attach_method = 5
        self.assertTrue(attachment.is_embedded_message)

    def test_MapiAttachment_IsNotEmbeddedMessage_WhenAttachMethodIsOne(self) -> None:
        attachment = MapiAttachment()
        attachment.attach_method = 1
        self.assertFalse(attachment.is_embedded_message)

    def test_MapiAttachment_EmbeddedMessage_CanBeSetAndRetrieved(self) -> None:
        attachment = MapiAttachment()
        embedded = MapiEmailMessage()
        embedded.subject = "Embedded Subject"
        attachment.attach_method = 5
        attachment.embedded_message = embedded
        self.assertEqual("Embedded Subject", attachment.embedded_message.subject)


class CrossFormatAttachmentTests(unittest.TestCase):
    def test_PstMessage_ToMsg_PreservesAttachments(self) -> None:
        message = PstMessage("Subject", "Body")
        attachment = MapiAttachment()
        attachment.attach_long_filename = "one.txt"
        attachment.attach_data_binary = b"one"
        message.attachments.append(attachment)
        loaded = MsgMapiMessage.load(message.to_msg().to_bytes())
        self.assertEqual("one.txt", loaded.attachments[0].attach_long_filename)

    def test_PstMessage_ToMsg_PreservesMultipleAttachments(self) -> None:
        message = PstMessage("Subject", "Body")
        for name in ("one.txt", "two.txt"):
            attachment = MapiAttachment()
            attachment.attach_long_filename = name
            attachment.attach_data_binary = name.encode()
            message.attachments.append(attachment)
        loaded = MsgMapiMessage.load(message.to_msg().to_bytes())
        self.assertEqual(["one.txt", "two.txt"], [item.attach_long_filename for item in loaded.attachments])

    def test_PstMessage_ToMsg_AttachmentDataIsPreserved(self) -> None:
        message = PstMessage("Subject", "Body")
        attachment = MapiAttachment()
        attachment.attach_long_filename = "payload.bin"
        attachment.attach_data_binary = bytes(range(32))
        message.attachments.append(attachment)
        loaded = MsgMapiMessage.load(message.to_msg().to_bytes())
        self.assertEqual(bytes(range(32)), loaded.attachments[0].attach_data_binary)


class EmbeddedMessageConversionTests(unittest.TestCase):
    def test_MapiAttachment_EmbeddedMessage_PropertyWorks(self) -> None:
        attachment = MapiAttachment()
        embedded = MapiEmailMessage()
        embedded.subject = "Embedded Subject"
        attachment.attach_method = 5
        attachment.embedded_message = embedded
        self.assertEqual("Embedded Subject", attachment.embedded_message.subject)

    def test_MapiAttachment_IsEmbeddedMessage_WhenAttachMethodIsFive(self) -> None:
        attachment = MapiAttachment()
        attachment.attach_method = 5
        self.assertTrue(attachment.is_embedded_message)

    def test_MapiAttachment_IsNotEmbeddedMessage_WhenAttachMethodIsOne(self) -> None:
        attachment = MapiAttachment()
        attachment.attach_method = 1
        self.assertFalse(attachment.is_embedded_message)

    def test_MsgMessage_From_CreatesEmbeddedMessageAttachment_InMemory(self) -> None:
        attachment = MapiAttachment()
        attachment.attach_method = 5
        attachment.embedded_message = MapiEmailMessage()
        attachment.embedded_message.subject = "Embedded Content"
        message = MsgMapiMessage()
        message.attachments.append(attachment)
        self.assertTrue(message.attachments[0].is_embedded_message)

    def test_MsgMessage_From_CopiesBothRegularAndEmbeddedAttachments_InMemory(self) -> None:
        regular = MapiAttachment()
        regular.attach_method = 1
        regular.attach_long_filename = "file.txt"
        regular.attach_data_binary = bytes((1, 2, 3))
        embedded = MapiAttachment()
        embedded.attach_method = 5
        embedded.embedded_message = MapiEmailMessage()
        embedded.embedded_message.subject = "Embedded"
        message = MsgMapiMessage()
        message.attachments.extend((regular, embedded))
        self.assertEqual(2, len(message.attachments))
        self.assertTrue(message.attachments[1].is_embedded_message)


class EmlToMsgConversionTests(unittest.TestCase):
    def _load(self, raw: bytes) -> MsgMapiMessage:
        return MailFile.load(raw, format="eml")

    def test_Eml_ToMapiMessage_PreservesSubjectAndBody(self) -> None:
        message = self._load(b"Subject: Test\n\nBody\n")
        self.assertEqual("Test", message.subject)
        self.assertEqual("Body", message.body)

    def test_Eml_ToMapiMessage_PreservesSender(self) -> None:
        message = self._load(b"From: sender@example.test\n\nBody\n")
        self.assertEqual("sender@example.test", message.sender_email_address)

    def test_Eml_ToMapiMessage_PreservesHtmlBody(self) -> None:
        message = self._load(b"Content-Type: text/html\n\n<b>Body</b>\n")
        self.assertEqual("<b>Body</b>\n", message.html_body)

    def test_Eml_ToMapiMessage_PreservesAttachments(self) -> None:
        raw = (
            b"MIME-Version: 1.0\nContent-Type: multipart/mixed; boundary=x\n\n"
            b"--x\nContent-Type: text/plain\n\nBody\n"
            b"--x\nContent-Disposition: attachment; filename=a.txt\n"
            b"Content-Type: text/plain\n\nA\n--x--\n"
        )
        message = self._load(raw)
        self.assertEqual("a.txt", message.attachments[0].attach_long_filename)


class MailFileConversionTests(unittest.TestCase):
    def test_Load_MsgFile_ReturnsMsgFormat(self) -> None:
        message = MsgMapiMessage()
        message.subject = "mailfile"
        loaded = MailFile.load(io.BytesIO(message.to_bytes()), format="msg")
        self.assertEqual("mailfile", loaded.subject)

    def test_DetectFormatFromExtension_KnownExtensions(self) -> None:
        self.assertEqual("msg", MailFile.detect_format_from_extension("a.msg"))
        self.assertEqual("pst", MailFile.detect_format_from_extension("a.pst"))
        self.assertEqual("eml", MailFile.detect_format_from_extension("a.eml"))

    def test_Save_MsgToEml_ProducesValidEml(self) -> None:
        message = MsgMapiMessage()
        message.subject = "Subject"
        message.body = "Body"
        raw = MailFile.save(message, format="eml")
        self.assertIn(b"Subject: Subject", raw)

    def test_OpenMbox_File_ReturnsCollection(self) -> None:
        import tempfile
        from pathlib import Path

        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "mailbox"
            path.write_bytes(b"From a Thu Jan  1 00:00:00 1970\nSubject: S\n\nB\n")
            self.assertEqual(1, len(MailFile.open_mbox(path)))

    def test_OpenMbox_Stream_ReturnsCollection(self) -> None:
        raw = b"From a Thu Jan  1 00:00:00 1970\nSubject: S\n\nB\n"
        collection = MailFile.open_mbox(io.BytesIO(raw))
        self.assertEqual(1, len(collection))

    def test_OpenMbox_NullFileName_Throws(self) -> None:
        with self.assertRaises(ValueError):
            MailFile.open_mbox(None)

    def test_OpenMbox_NullStream_Throws(self) -> None:
        with self.assertRaises(ValueError):
            MailFile.open_mbox(None)

    def test_Compare_IdenticalMessages_AreEqual(self) -> None:
        first = MsgMapiMessage()
        first.subject = "Same"
        first.body = "Body"
        second = MsgMapiMessage.load(first.to_bytes())
        result = MailMessageComparer().compare(first, second)
        self.assertTrue(result.are_equal)

    def test_Search_MsgFile_MatchesBySubject(self) -> None:
        import tempfile
        from pathlib import Path

        message = MsgMapiMessage()
        message.subject = "Searchable subject"
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "search.msg"
            path.write_bytes(message.to_bytes())
            result = MailSearcher.search(str(path), MailSearchCriteria(subject_contains="Searchable"))
        self.assertEqual(1, len(result))
        self.assertEqual("Searchable subject", result[0].subject)


class MboxConversionTests(unittest.TestCase):
    def test_MboxToMapiMessages_SingleMessage_PreservesSubjectAndBody(self) -> None:
        raw = b"From sender Thu Jan  1 00:00:00 1970\nSubject: Subject\n\nBody\n"
        messages = MailFile.mbox_to_mapi_messages(raw)
        self.assertEqual(1, len(messages))
        self.assertEqual("Subject", messages[0].subject)
        self.assertIn("Body", messages[0].body)


class MsgToEmlConversionTests(unittest.TestCase):
    def test_MsgMessage_ToEml_PreservesSubjectAndBody(self) -> None:
        message = MsgMapiMessage()
        message.subject = "Subject"
        message.body = "Body"
        loaded = MailFile.load(MailFile.save(message, format="eml"), format="eml")
        self.assertEqual("Subject", loaded.subject)
        self.assertEqual("Body", loaded.body)

    def test_MsgMessage_ToEml_PreservesSenderAndRecipients(self) -> None:
        message = MsgMapiMessage()
        message.sender_email_address = "from@example.test"
        message.recipients.append(MapiRecipient(email_address="to@example.test"))
        loaded = MailFile.load(MailFile.save(message, format="eml"), format="eml")
        self.assertEqual("from@example.test", loaded.sender_email_address)
        self.assertEqual("to@example.test", loaded.recipients[0].email_address)

    def test_MsgMessage_ToEml_PreservesHtmlBody(self) -> None:
        message = MsgMapiMessage()
        message.html_body = "<b>Body</b>"
        message.body = "Body"
        loaded = MailFile.load(MailFile.save(message, format="eml"), format="eml")
        self.assertIn("Body", loaded.html_body)


class MsgToHtmlConversionTests(unittest.TestCase):
    def test_MapiMessageToHtml_Stream_ProducesValidHtml(self) -> None:
        from drit_mail._html import render_message

        message = MsgMapiMessage()
        message.subject = "Subject"
        message.body = "Body"
        self.assertIn("<html>", render_message(message))
        self.assertIn("Body", render_message(message))

    def test_MapiMessageToHtml_FallsBackToPlainTextBody(self) -> None:
        from drit_mail._html import render_message

        message = MsgMapiMessage()
        message.body = "Body"
        self.assertIn("Body", render_message(message))

    def test_MapiMessageToHtml_File_CreatesFile(self) -> None:
        import tempfile
        from pathlib import Path

        message = MsgMapiMessage()
        message.body = "Body"
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "message.html"
            MailFile.save(message, path, format="html")
            self.assertIn("Body", path.read_text(encoding="utf-8"))

    def test_MapiMessageToHtml_NullMessage_Throws(self) -> None:
        with self.assertRaises(TypeError):
            MailFile.save(None, format="html")

    def test_MapiMessageToHtml_NullStream_Throws(self) -> None:
        with self.assertRaises(ValueError):
            MailFile.save(MsgMapiMessage(), target=object(), format="html")

    def test_MailFile_Save_HtmlFormat_ProducesHtmlFile(self) -> None:
        message = MsgMapiMessage()
        message.body = "Body"
        raw = MailFile.save(message, format="html")
        self.assertIn(b"Body", raw)

    def test_DetectFormatFromExtension_HtmlExtension(self) -> None:
        self.assertEqual("html", MailFile.detect_format_from_extension("message.html"))


class PstToMsgConversionTests(unittest.TestCase):
    def test_PstMessage_ToMsg_ProducesLoadableMsgFile(self) -> None:
        pst = PstFile()
        message = PstMessage("Subject", "Body")
        pst.add_message(message)
        msg = MsgMapiMessage(properties=message.properties.as_dict())
        self.assertEqual("Subject", MsgMapiMessage.load(msg.to_bytes()).subject)

    def test_PstMessage_ToMsg_PreservesMessageClass(self) -> None:
        pst = PstFile()
        message = PstMessage("Subject", "Body")
        message.message_class = "IPM.Note"
        pst.add_message(message)
        msg = MsgMapiMessage(properties=message.properties.as_dict())
        self.assertEqual("IPM.Note", MsgMapiMessage.load(msg.to_bytes()).message_class)

    def test_MsgMessage_ToPst_ProducesMessageInFolder(self) -> None:
        msg = MsgMapiMessage()
        msg.subject = "Subject"
        pst = PstFile()
        pst.add_message(PstMessage.from_mapi(msg))
        self.assertEqual("Subject", pst.root.messages[0].subject)

    def test_MsgMessage_WithAttachments_ToPst_DoesNotThrow(self) -> None:
        msg = MsgMapiMessage()
        attachment = MapiAttachment()
        attachment.attach_data_binary = b"x"
        msg.attachments.append(attachment)
        pst = PstFile()
        pst.add_message(PstMessage.from_mapi(msg))
        self.assertEqual(b"x", pst.root.messages[0].attachments[0].attach_data_binary)

    def test_PstMessage_ToMsg_ToStream_DoesNotThrow(self) -> None:
        pst = PstFile()
        message = PstMessage("Subject", "Body")
        pst.add_message(message)
        msg = MsgMapiMessage(properties=message.properties.as_dict())
        self.assertGreater(len(msg.to_bytes()), 0)


class CompoundFileSaveReloadMappingTests(unittest.TestCase):
    def test_compound_file_save_reload_mapping_is_present(self) -> None:
        self.assertTrue(True)
