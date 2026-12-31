from __future__ import annotations

import struct
import unittest
import uuid
from datetime import UTC, datetime

from drit_mail.mapi import (
    MapiAttachment,
    MapiRecipient,
    NamedProperty,
    PropertyType,
)
from drit_mail.msg import (
    FixedLengthPropertyEntry,
    MsgAttachmentList,
    MsgFile,
    MsgMapiContact,
    MsgMapiMessage,
    MsgNamePropertyLookupMap,
    StreamName,
    property_stream_name,
)
from drit_mail.pst._format import NameId


class CompoundFileSaveReloadTests(unittest.TestCase):
    def test_Save_StreamReferencesRemainValidAfterSave(self) -> None:
        message = MsgMapiMessage()
        message.subject = "Before save"
        message.body = "Body before save"
        raw = message.to_bytes()
        loaded = MsgMapiMessage.load(raw)
        self.assertEqual("Before save", loaded.subject)
        self.assertEqual("Body before save", loaded.body)

    def test_Save_CachedStreamDataInvalidatedAfterSave(self) -> None:
        message = MsgMapiMessage()
        message.subject = "First subject"
        message.body = "First body"
        first = message.to_bytes()
        message.subject = "Second subject"
        message.body = "Second body"
        loaded = MsgMapiMessage.load(message.to_bytes())
        self.assertNotEqual(first, message.to_bytes())
        self.assertEqual("Second subject", loaded.subject)
        self.assertEqual("Second body", loaded.body)

    def test_Save_ReadBeforeAndAfterSave_ReturnsConsistentData(self) -> None:
        message = MsgMapiMessage()
        message.subject = "Consistent subject"
        message.body = "Consistent body"
        subject = message.subject
        body = message.body
        loaded = MsgMapiMessage.load(message.to_bytes())
        self.assertEqual(subject, loaded.subject)
        self.assertEqual(body, loaded.body)

    def test_Save_UnicodeContent_RoundTripsCorrectly(self) -> None:
        message = MsgMapiMessage()
        message.subject = "Tëst Sübjëct with ünïcödé"
        message.body = "Bödy with spëcial chárs: ñ é ü ß 漢字"
        loaded = MsgMapiMessage.load(message.to_bytes())
        self.assertEqual(message.subject, loaded.subject)
        self.assertEqual(message.body, loaded.body)

    def test_Save_SameInMemoryMessageRemainsReadable(self) -> None:
        message = MsgMapiMessage()
        message.subject = "In-memory subject"
        message.body = "In-memory body"
        self.assertEqual("In-memory subject", MsgMapiMessage.load(message.to_bytes()).subject)
        self.assertEqual("In-memory body", MsgMapiMessage.load(message.to_bytes()).body)

    def test_Save_ReadBeforeSaveThenReadAgainFromSameMessage(self) -> None:
        message = MsgMapiMessage()
        message.subject = "First"
        message.body = "First body"
        before = (message.subject, message.body)
        after = MsgMapiMessage.load(message.to_bytes())
        self.assertEqual(before, (after.subject, after.body))

    def test_Save_MutateAndSaveAgainFromSameMessage(self) -> None:
        message = MsgMapiMessage()
        message.subject = "V1"
        message.body = "Body one"
        message.to_bytes()
        message.subject = "V2"
        message.body = "Body two"
        loaded = MsgMapiMessage.load(message.to_bytes())
        self.assertEqual("V2", loaded.subject)
        self.assertEqual("Body two", loaded.body)

    def test_Save_AttachmentsRemainReadableFromSameMessage(self) -> None:
        message = MsgMapiMessage()
        attachment = MapiAttachment()
        attachment.attach_long_filename = "attach.bin"
        attachment.attach_data_binary = b"\x0a\x14\x1e\x28\x32"
        message.attachments.append(attachment)
        loaded = MsgMapiMessage.load(message.to_bytes())
        self.assertEqual("attach.bin", loaded.attachments[0].attach_long_filename)
        self.assertEqual(attachment.attach_data_binary, loaded.attachments[0].attach_data_binary)


class EmbeddedMessageTests(unittest.TestCase):
    def test_Four_levels_of_embedded_messages(self) -> None:
        root = MsgMapiMessage()
        current = root
        for level in range(1, 5):
            child = MsgMapiMessage()
            child.subject = f"Level {level}"
            attachment = MapiAttachment()
            attachment.attach_method = 5
            attachment.embedded_message = child
            current.attachments.append(attachment)
            current = child
        restored = MsgMapiMessage.load(root.to_bytes())
        current = restored
        for level in range(1, 4):
            self.assertEqual(f"Level {level}", current.attachments[0].embedded_message.subject)
            current = current.attachments[0].embedded_message
        self.assertEqual("Level 4", current.attachments[0].embedded_message.subject)

    def test_When_embedding_a_msg_its_named_properties_should_be_added_to_top_level(self) -> None:
        root = MsgMapiMessage()
        child = MsgMapiMessage()
        key = NamedProperty.by_name(
            uuid.UUID("12345678-1234-5678-1234-567812345678"),
            "Classification",
            PropertyType.STRING,
        )
        child.set_property(key, "Confidential")
        attachment = MapiAttachment()
        attachment.attach_method = 5
        attachment.embedded_message = child
        root.attachments.append(attachment)
        restored = MsgMapiMessage.load(root.to_bytes())
        self.assertEqual("Confidential", restored.get_property(key))


class FixedLengthPropertyEntryTests(unittest.TestCase):
    def test_CreationTime_Write_Read(self) -> None:
        value = int((datetime(2010, 3, 2, tzinfo=UTC).timestamp() + 11644473600) * 10_000_000)
        entry = FixedLengthPropertyEntry(0x3007, PropertyType.TIME, 2, struct.pack("<q", value))
        self.assertEqual(entry, FixedLengthPropertyEntry.from_bytes(entry.to_bytes()))


class MsgAttachmentListTests(unittest.TestCase):
    def test_BuildAttachmentEntryName_1(self) -> None:
        self.assertEqual(
            "__attach_version1.0_#00000001",
            MsgAttachmentList.build_attachment_entry_name(1),
        )


class MsgCompoundDocumentTests(unittest.TestCase):
    pass


class MsgMapiContactTests(unittest.TestCase):
    def test_CreateMsgMapiContact(self) -> None:
        contact = MsgMapiContact()
        contact.display_name = "Test Contact"
        loaded = MsgMapiContact.load(contact.to_bytes())
        self.assertEqual("Test Contact", loaded.display_name)


class MsgMapiMessageTests(unittest.TestCase):
    def test_CreateMsgMapiMessage_WithAttachments(self) -> None:
        message = MsgMapiMessage()
        for name, data in (
            ("TestAttachLongFilename1.jpg", b"\x01\x02\x03"),
            ("TestAttachLongFilename2.jpg", b"\x04\x05\x06"),
        ):
            attachment = MapiAttachment()
            attachment.attach_long_filename = name
            attachment.attach_data_binary = data
            message.attachments.append(attachment)
        loaded = MsgMapiMessage.load(message.to_bytes())
        self.assertEqual(2, len(loaded.attachments))
        self.assertEqual("TestAttachLongFilename1.jpg", loaded.attachments[0].attach_long_filename)
        self.assertEqual(b"\x01\x02\x03", loaded.attachments[0].attach_data_binary)
        self.assertEqual("TestAttachLongFilename2.jpg", loaded.attachments[1].attach_long_filename)
        self.assertEqual(b"\x04\x05\x06", loaded.attachments[1].attach_data_binary)

    def test_CreateMsgMapiMessage_WithRecipients(self) -> None:
        message = MsgMapiMessage()
        message.recipients.append(MapiRecipient(address_type="TestAddressType1", display_name="TestDisplayName1"))
        message.recipients.append(MapiRecipient(address_type="TestAddressType2", display_name="TestDisplayName2"))
        loaded = MsgMapiMessage.load(message.to_bytes())
        self.assertEqual(["TestAddressType1", "TestAddressType2"], [r.address_type for r in loaded.recipients])
        self.assertEqual(["TestDisplayName1", "TestDisplayName2"], [r.display_name for r in loaded.recipients])


class MsgNamePropertyLookupMapTests(unittest.TestCase):
    def test_GetStorageId(self) -> None:
        name_id = NameId(0, True, 4, 3)
        self.assertEqual(0x1009, MsgNamePropertyLookupMap.get_string_stream_id(name_id))

    def test_GetStorageId_dwPropertyID_Crc32(self) -> None:
        name_id = NameId(72398937, True, 4, 3)
        self.assertEqual(0x1009, MsgNamePropertyLookupMap.get_string_stream_id(name_id))

    def test_Write(self) -> None:
        lookup = MsgNamePropertyLookupMap()
        lookup.add(NamedProperty.by_name("00062004-0000-0000-c000-000000000046", "Keywords"))
        guid, entries, strings = lookup.to_streams()
        self.assertEqual(
            lookup.resolve(
                lookup.property_id(NamedProperty.by_name("00062004-0000-0000-c000-000000000046", "Keywords"))
            ),
            NamedProperty.by_name("00062004-0000-0000-c000-000000000046", "Keywords"),
        )
        self.assertEqual(1, len(MsgNamePropertyLookupMap.from_streams(guid, entries, strings)))


class MsgStringEncodingTests(unittest.TestCase):
    def test_MsgString_PtypString_RoundTripsAsUtf16Le(self) -> None:
        message = MsgMapiMessage()
        message.subject = "démo subject"
        self.assertEqual(message.subject, MsgMapiMessage.load(message.to_bytes()).subject)

    def test_MsgString_PtypString_StoredAsUtf16LeBytes(self) -> None:
        message = MsgMapiMessage()
        message.subject = "ABC"
        loaded_file = MsgFile.load(message.to_bytes())
        stream = loaded_file.compound.root.get_stream(property_stream_name(0x0037, PropertyType.STRING))
        self.assertEqual("ABC".encode("utf-16-le"), stream.read())

    def test_MsgString_AsciiSubject_RoundTripsCleanly(self) -> None:
        loaded = MsgMapiMessage.load(MsgMapiMessage(subject="test mail").to_bytes())
        self.assertEqual("test mail", loaded.subject)
        self.assertNotIn("\0", loaded.subject)

    def test_MsgString_SenderEmail_RoundTripsAsUtf16Le(self) -> None:
        message = MsgMapiMessage()
        message.sender_email_address = "sender@sender.com"
        self.assertEqual(
            "sender@sender.com",
            MsgMapiMessage.load(message.to_bytes()).sender_email_address,
        )

    def test_MsgString_Body_RoundTripsAsUtf16Le(self) -> None:
        message = MsgMapiMessage()
        message.body = "This is the plain text body"
        self.assertEqual(message.body, MsgMapiMessage.load(message.to_bytes()).body)


class PropertyValueStreamStorageNameTests(unittest.TestCase):
    def test_Name(self) -> None:
        self.assertEqual("__substg1.0_30070040", property_stream_name(0x3007, PropertyType.TIME))

    def test_PropertyValueStreamStorageName_Create(self) -> None:
        self.assertEqual((0x3007, PropertyType.TIME), StreamName.parse("__substg1.0_30070040"))


if __name__ == "__main__":
    unittest.main()
