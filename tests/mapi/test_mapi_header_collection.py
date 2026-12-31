from __future__ import annotations

import unittest

from drit_mail.mapi import MailHeaderCollection, MapiEmailMessage


class MailHeaderCollectionTests(unittest.TestCase):
    def test_Parse_SimpleHeaders(self) -> None:
        collection = MailHeaderCollection.parse("From: a@b.com\r\nTo: c@d.com\r\nSubject: Test\r\n")

        self.assertEqual(3, collection.count)
        self.assertEqual("a@b.com", collection.get_value("From"))
        self.assertEqual("c@d.com", collection.get_value("To"))
        self.assertEqual("Test", collection.get_value("Subject"))

    def test_Parse_FoldedHeader_IsUnfolded(self) -> None:
        collection = MailHeaderCollection.parse("Subject: This is a\r\n very long\r\n subject\r\n")

        self.assertEqual(1, collection.count)
        self.assertEqual("This is a very long subject", collection.get_value("Subject"))

    def test_Parse_EmptyBlock_ReturnsEmptyCollection(self) -> None:
        collection = MailHeaderCollection.parse("")

        self.assertEqual(0, collection.count)

    def test_Parse_NullBlock_ReturnsEmptyCollection(self) -> None:
        collection = MailHeaderCollection.parse(None)

        self.assertEqual(0, collection.count)

    def test_IndexerByName_IsCaseInsensitive(self) -> None:
        collection = MailHeaderCollection.parse("Content-Type: text/plain\r\n")

        self.assertIsNotNone(collection["content-type"])
        self.assertIsNotNone(collection["CONTENT-TYPE"])
        self.assertEqual("text/plain", collection["Content-Type"].value)  # type: ignore[union-attr]

    def test_IndexerByName_NotFound_ReturnsNull(self) -> None:
        collection = MailHeaderCollection.parse("Subject: Test\r\n")

        self.assertIsNone(collection["X-Missing"])

    def test_IndexerByIndex_ReturnsValue(self) -> None:
        collection = MailHeaderCollection.parse("From: a@b.com\r\nTo: c@d.com\r\n")

        self.assertEqual("a@b.com", collection[0])
        self.assertEqual("c@d.com", collection[1])

    def test_Contains_ReturnsTrueForExistingHeader(self) -> None:
        collection = MailHeaderCollection.parse("X-Custom: yes\r\n")

        self.assertTrue(collection.contains("X-Custom"))
        self.assertTrue(collection.contains("x-custom"))
        self.assertFalse(collection.contains("X-Missing"))

    def test_Add_AddsHeaderAndRebuildsBlock(self) -> None:
        synced: str | None = None

        def sync(value: str) -> None:
            nonlocal synced
            synced = value

        collection = MailHeaderCollection(sync)
        collection.add("X-Custom", "value")

        self.assertEqual(1, collection.count)
        self.assertEqual("value", collection.get_value("X-Custom"))
        self.assertEqual("X-Custom: value\r\n", synced)

    def test_Remove_RemovesAllMatchingHeaders(self) -> None:
        collection = MailHeaderCollection.parse("X-Dup: one\r\nX-Dup: two\r\nSubject: Test\r\n")

        collection.remove("X-Dup")

        self.assertEqual(1, collection.count)
        self.assertFalse(collection.contains("X-Dup"))
        self.assertEqual("Test", collection.get_value("Subject"))

    def test_Set_ReplacesExistingHeader(self) -> None:
        collection = MailHeaderCollection.parse("Subject: Old\r\n")

        collection.set("Subject", "New")

        self.assertEqual(1, collection.count)
        self.assertEqual("New", collection.get_value("Subject"))

    def test_Clear_RemovesAllHeaders(self) -> None:
        collection = MailHeaderCollection.parse("From: a@b.com\r\nTo: c@d.com\r\n")

        collection.clear()

        self.assertEqual(0, collection.count)

    def test_DecodedValue_DecodesRfc2047EncodedWord(self) -> None:
        collection = MailHeaderCollection.parse("Subject: =?utf-8?B?SGVsbG8gV29ybGQ=?=\r\n")

        self.assertEqual("=?utf-8?B?SGVsbG8gV29ybGQ=?=", collection.get_value("Subject"))
        self.assertEqual("Hello World", collection.get_decoded_value("Subject"))
        self.assertEqual("Hello World", collection["Subject"].decoded_value)  # type: ignore[union-attr]

    def test_ValueSetter_TriggersSyncCallback(self) -> None:
        synced: str | None = None

        def sync(value: str) -> None:
            nonlocal synced
            synced = value

        collection = MailHeaderCollection(sync)
        collection.add("Subject", "Old")

        synced = None
        collection["Subject"].value = "New"  # type: ignore[union-attr]

        self.assertEqual("Subject: New\r\n", synced)
        self.assertEqual("New", collection.get_value("Subject"))

    def test_ToHeaderString_RebuildsBlock(self) -> None:
        collection = MailHeaderCollection()
        collection.add("From", "a@b.com")
        collection.add("Subject", "Test")

        self.assertEqual("From: a@b.com\r\nSubject: Test\r\n", collection.to_header_string())

    def test_GetEnumerator_IteratesAllHeaders(self) -> None:
        collection = MailHeaderCollection.parse("From: a@b.com\r\nTo: c@d.com\r\n")

        names = [header.name for header in collection]

        self.assertEqual(["From", "To"], names)

    def test_GetAll_ReturnsAllMatchingHeaders(self) -> None:
        collection = MailHeaderCollection.parse("Received: by server1\r\nReceived: from server2\r\nSubject: Test\r\n")

        received = collection.get_all("Received")

        self.assertEqual(2, len(received))
        self.assertEqual("by server1", received[0].value)
        self.assertEqual("from server2", received[1].value)

    def test_MapiEmailMessage_Headers_LazilyParsesTransportMessageHeaders(self) -> None:
        message = MapiEmailMessage()
        message.transport_message_headers = "From: a@b.com\r\nSubject: Test\r\n"

        headers = message.headers

        self.assertEqual(2, headers.count)
        self.assertEqual("a@b.com", headers.get_value("From"))
        self.assertEqual("Test", headers.get_value("Subject"))

    def test_MapiEmailMessage_Headers_MutationWritesBackToTransportMessageHeaders(self) -> None:
        message = MapiEmailMessage()
        message.transport_message_headers = "From: a@b.com\r\n"

        message.headers.add("X-Custom", "yes")

        self.assertIn("X-Custom: yes", message.transport_message_headers)
        self.assertIn("From: a@b.com", message.transport_message_headers)

    def test_MapiEmailMessage_Headers_ValueChangeWritesBack(self) -> None:
        message = MapiEmailMessage()
        message.transport_message_headers = "Subject: Old\r\n"

        message.headers["Subject"].value = "New"  # type: ignore[union-attr]

        self.assertIn("Subject: New", message.transport_message_headers)
        self.assertNotIn("Subject: Old", message.transport_message_headers)

    def test_MapiEmailMessage_Headers_SetTransportMessageHeadersInvalidatesCache(self) -> None:
        message = MapiEmailMessage()
        message.transport_message_headers = "Subject: First\r\n"

        self.assertEqual("First", message.headers.get_value("Subject"))

        message.transport_message_headers = "Subject: Second\r\n"

        self.assertEqual("Second", message.headers.get_value("Subject"))

    def test_MapiEmailMessage_Headers_NoTransportMessageHeaders_ReturnsEmpty(self) -> None:
        message = MapiEmailMessage()

        self.assertEqual(0, message.headers.count)

    def test_EmailMessage_Headers_DelegatesToMapiEmailMessage(self) -> None:
        mapi_message = MapiEmailMessage()
        mapi_message.transport_message_headers = "From: a@b.com\r\nSubject: Test\r\n"
        email_message = MapiEmailMessage(mapi_message)

        headers = email_message.headers

        self.assertEqual(2, headers.count)
        self.assertEqual("Test", headers.get_value("Subject"))
