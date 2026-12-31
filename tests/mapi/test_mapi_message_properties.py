from __future__ import annotations

import unittest
from datetime import datetime

from drit_mail.mapi import MapiMessage


class MapiMessagePropertiesTests(unittest.TestCase):
    def test_message_object_properties(self) -> None:
        message = MapiMessage()

        message.has_attachments = True
        self.assertEqual(True, message.has_attachments)
        message.has_attachments = None

        message.message_class = "TestMessageClass"
        self.assertEqual("TestMessageClass", message.message_class)
        message.message_class = None

        message.MessageCodepage = 1
        self.assertEqual(1, message.MessageCodepage)
        message.MessageCodepage = None

        message.MessageLocaleId = 2
        self.assertEqual(2, message.MessageLocaleId)
        message.MessageLocaleId = None

        message.MessageFlags = 3
        self.assertEqual(3, message.MessageFlags)
        message.MessageFlags = None

        message.MessageSize = 4
        self.assertEqual(4, message.MessageSize)
        message.MessageSize = None

        message.MessageStatus = 5
        self.assertEqual(5, message.MessageStatus)
        message.MessageStatus = None

        message.SubjectPrefix = "TestSubjectPrefix"
        self.assertEqual("TestSubjectPrefix", message.SubjectPrefix)
        message.SubjectPrefix = None

        message.NormalizedSubject = "TestNormalizedSubject"
        self.assertEqual("TestNormalizedSubject", message.NormalizedSubject)
        message.NormalizedSubject = None

        message.Importance = 6
        self.assertEqual(6, message.Importance)

        message.Priority = 7
        self.assertEqual(7, message.Priority)

        message.Sensitivity = 8
        self.assertEqual(8, message.Sensitivity)

        message.SmartNoAttach = True
        self.assertTrue(message.SmartNoAttach)

        message.Private = True
        self.assertTrue(message.Private)

        message.SideEffects = 9
        self.assertEqual(9, message.SideEffects)

        message.Keywords = ["TestKeyword1", "TestKeyword2"]
        self.assertEqual(["TestKeyword1", "TestKeyword2"], message.Keywords)

        message.CommonStart = datetime(2010, 1, 2)
        self.assertEqual(datetime(2010, 1, 2), message.CommonStart)

        message.CommonEnd = datetime(2010, 1, 3)
        self.assertEqual(datetime(2010, 1, 3), message.CommonEnd)

        message.AutoForwarded = True
        self.assertTrue(message.AutoForwarded)

        message.AutoForwardComment = "TestAutoForwardComment"
        self.assertEqual("TestAutoForwardComment", message.AutoForwardComment)

        message.Categories = ["TestCategory1", "TestCategory2"]
        self.assertEqual(["TestCategory1", "TestCategory2"], message.Categories)

        message.Classification = "TestClassification"
        self.assertEqual("TestClassification", message.Classification)

        message.ClassificationDescription = "TestClassificationDescription"
        self.assertEqual("TestClassificationDescription", message.ClassificationDescription)

        message.Classified = True
        self.assertTrue(message.Classified)

        message.InternetReferences = "TestInternetReferences"
        self.assertEqual("TestInternetReferences", message.InternetReferences)

        message.InfoPathFormName = "TestInfoPathFormName"
        self.assertEqual("TestInfoPathFormName", message.InfoPathFormName)

        message.MimeSkeleton = bytes((1, 2))
        self.assertEqual(bytes((1, 2)), message.MimeSkeleton)

        message.TnefCorrelationKey = bytes((3, 4))
        self.assertEqual(bytes((3, 4)), message.TnefCorrelationKey)

        message.AddressBookDisplayNamePrintable = "TestAddressBookDisplayNamePrintable"
        self.assertEqual("TestAddressBookDisplayNamePrintable", message.AddressBookDisplayNamePrintable)

        message.CreatorEntryId = bytes((5, 6))
        self.assertEqual(bytes((5, 6)), message.CreatorEntryId)

        message.LastModifierEntryId = bytes((7, 8))
        self.assertEqual(bytes((7, 8)), message.LastModifierEntryId)

        message.AgingDontAgeMe = True
        self.assertTrue(message.AgingDontAgeMe)

        message.CurrentVersion = 10
        self.assertEqual(10, message.CurrentVersion)

        message.CurrentVersionName = "TestCurrentVersionName"
        self.assertEqual("TestCurrentVersionName", message.CurrentVersionName)

        message.AlternateRecipientAllowed = True
        self.assertTrue(message.AlternateRecipientAllowed)

        message.Responsibility = True
        self.assertTrue(message.Responsibility)

        message.Rowid = 11
        self.assertEqual(11, message.Rowid)

        message.HasNamedProperties = True
        self.assertTrue(message.HasNamedProperties)

        message.RecipientOrder = 12
        self.assertEqual(12, message.RecipientOrder)

        message.ContentBase = "TestContentBase"
        self.assertEqual("TestContentBase", message.ContentBase)

        message.AcceptLanguage = "TestAcceptLanguage"
        self.assertEqual("TestAcceptLanguage", message.AcceptLanguage)

        message.PurportedSenderDomain = "TestPurportedSenderDomain"
        self.assertEqual("TestPurportedSenderDomain", message.PurportedSenderDomain)

        message.StoreEntryId = bytes((9, 10))
        self.assertEqual(bytes((9, 10)), message.StoreEntryId)

        message.TrustSender = 13
        self.assertEqual(13, message.TrustSender)

        message.subject = "TestSubject"
        self.assertEqual("TestSubject", message.subject)

        message.MessageRecipients = bytes((11, 12))
        self.assertEqual(bytes((11, 12)), message.MessageRecipients)

        message.ContentClass = "TestContentClass"
        self.assertEqual("TestContentClass", message.ContentClass)

        message.LocalCommitTime = datetime(2010, 1, 4)
        self.assertEqual(datetime(2010, 1, 4), message.LocalCommitTime)

        message.ContentType = "TestContentType"
        self.assertEqual("TestContentType", message.ContentType)

        message.CreatorName = "TestCreatorName"
        self.assertEqual("TestCreatorName", message.CreatorName)

        message.MessageAttachments = bytes((13, 14))
        self.assertEqual(bytes((13, 14)), message.MessageAttachments)

        message.read = True
        self.assertTrue(message.read)

        message.RecipientDisplayName = "TestRecipientDisplayName"
        self.assertEqual("TestRecipientDisplayName", message.RecipientDisplayName)

        message.RecipientEntryId = bytes((15, 16))
        self.assertEqual(bytes((15, 16)), message.RecipientEntryId)


if __name__ == "__main__":
    unittest.main()
