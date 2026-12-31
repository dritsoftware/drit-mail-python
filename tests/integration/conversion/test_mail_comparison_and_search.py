from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from drit_mail import MailMessageComparer, MailSearchCriteria, MailSearcher
from drit_mail.mapi import MapiAttachment, MapiEmailMessage
from drit_mail.msg import MsgFile


class MailMessageComparerTests(unittest.TestCase):
    def test_Compare_IdenticalMessages_AreEqual(self):
        a = MapiEmailMessage(subject="Test", body="Body")
        b = MapiEmailMessage(subject="Test", body="Body")
        self.assertTrue(MailMessageComparer().compare(a, b).are_equal)

    def test_Compare_DifferentSubjects_NotEqual(self):
        result = MailMessageComparer().compare(MapiEmailMessage(subject="A"), MapiEmailMessage(subject="B"))
        self.assertFalse(result.are_equal)
        self.assertTrue(any("Subject" in d for d in result.differences))

    def test_Compare_DifferentAttachmentCounts_NotEqual(self):
        a = MapiEmailMessage()
        a.attachments.append(MapiAttachment())
        result = MailMessageComparer().compare(a, MapiEmailMessage())
        self.assertFalse(result.are_equal)
        self.assertTrue(any("Attachment count" in d for d in result.differences))

    def test_Compare_Contacts_AreEqual(self):
        a = MapiEmailMessage(display_name="John Doe")
        b = MapiEmailMessage(display_name="John Doe")
        self.assertTrue(MailMessageComparer().compare(a, b).are_equal)


class MailSearcherTests(unittest.TestCase):
    def test_Search_MsgFile_MatchesBySubject(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "search.msg"
            message = MapiEmailMessage(subject="Searchable Subject")
            MsgFile.create(message).save(path)
            self.assertEqual(1, len(MailSearcher.search(path, MailSearchCriteria(subject_contains="Searchable"))))

    def test_Search_MsgFile_NoMatch_ReturnsEmpty(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "search.msg"
            MsgFile.create(MapiEmailMessage(subject="Some Subject")).save(path)
            self.assertEqual([], MailSearcher.search(path, MailSearchCriteria(subject_contains="NonExistent")))

    def test_Search_HasAttachments_FiltersCorrectly(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "attach.msg"
            message = MapiEmailMessage()
            message.attachments.append(MapiAttachment())
            MsgFile.create(message).save(path)
            self.assertEqual(1, len(MailSearcher.search(path, MailSearchCriteria(has_attachments=True))))
            self.assertEqual(0, len(MailSearcher.search(path, MailSearchCriteria(has_attachments=False))))
