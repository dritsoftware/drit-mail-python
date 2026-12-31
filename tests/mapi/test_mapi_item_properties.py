from __future__ import annotations

import unittest
from datetime import datetime

from drit_mail.mapi import MapiAddressBook, MapiAppointment, MapiContact, MapiTask


class MapiAddressBookTests(unittest.TestCase):
    def setUp(self) -> None:
        self._mapi_address_book = MapiAddressBook()

    def test_Properties(self) -> None:
        address_book = self._mapi_address_book

        address_book.DisplayName = "TestDisplayName"
        self.assertEqual("TestDisplayName", address_book.DisplayName)

        address_book.EntryId = bytes((1, 2))
        self.assertEqual(bytes((1, 2)), address_book.EntryId)

        address_book.Templateid = bytes((3, 4))
        self.assertEqual(bytes((3, 4)), address_book.Templateid)

        address_book.RecordKey = bytes((5, 6))
        self.assertEqual(bytes((5, 6)), address_book.RecordKey)

        address_book.SearchKey = bytes((7, 8))
        self.assertEqual(bytes((7, 8)), address_book.SearchKey)

        address_book.InstanceKey = bytes((9, 10))
        self.assertEqual(bytes((9, 10)), address_book.InstanceKey)

        address_book.AddressBookDisplayNamePrintable = "TestAddressBookDisplayNamePrintable"
        self.assertEqual("TestAddressBookDisplayNamePrintable", address_book.AddressBookDisplayNamePrintable)

        address_book.TransmittableDisplayName = "TestTransmittableDisplayName"
        self.assertEqual("TestTransmittableDisplayName", address_book.TransmittableDisplayName)

        address_book.AddressBookPhoneticDisplayName = "TestAddressBookPhoneticDisplayName"
        self.assertEqual("TestAddressBookPhoneticDisplayName", address_book.AddressBookPhoneticDisplayName)

        address_book.ObjectType = 1
        self.assertEqual(1, address_book.ObjectType)

        address_book.DisplayType = 2
        self.assertEqual(2, address_book.DisplayType)

        address_book.DisplayTypeEx = 3
        self.assertEqual(3, address_book.DisplayTypeEx)

        address_book.AddressType = "TestAddressType"
        self.assertEqual("TestAddressType", address_book.AddressType)

        address_book.EmailAddress = "TestEmailAddress"
        self.assertEqual("TestEmailAddress", address_book.EmailAddress)

        address_book.AddressBookObjectDistinguishedName = "TestAddressBookObjectDistinguishedName"
        self.assertEqual(
            "TestAddressBookObjectDistinguishedName",
            address_book.AddressBookObjectDistinguishedName,
        )

        address_book.SendRichInfo = True
        self.assertEqual(True, address_book.SendRichInfo)

        address_book.SendInternetEncoding = 4
        self.assertEqual(4, address_book.SendInternetEncoding)

        address_book.Account = "TestAccount"
        self.assertEqual("TestAccount", address_book.Account)

        address_book.SmtpAddress = "TestSmtpAddress"
        self.assertEqual("TestSmtpAddress", address_book.SmtpAddress)

        address_book.AddressBookTargetAddress = "TestAddressBookTargetAddress"
        self.assertEqual("TestAddressBookTargetAddress", address_book.AddressBookTargetAddress)

        address_book.AddressBookProxyAddresses = [
            "TestAddressBookProxyAddresses1",
            "TestAddressBookProxyAddresses2",
        ]
        self.assertEqual(
            ["TestAddressBookProxyAddresses1", "TestAddressBookProxyAddresses2"],
            address_book.AddressBookProxyAddresses,
        )

        address_book.AddressBookSeniorityIndex = 5
        self.assertEqual(5, address_book.AddressBookSeniorityIndex)

        address_book.AddressBookObjectGuid = bytes((11, 12))
        self.assertEqual(bytes((11, 12)), address_book.AddressBookObjectGuid)

        address_book.AddressBookSenderHintTranslations = [
            "TestAddressBookSenderHintTranslations1",
            "TestAddressBookSenderHintTranslations2",
        ]
        self.assertEqual(
            ["TestAddressBookSenderHintTranslations1", "TestAddressBookSenderHintTranslations2"],
            address_book.AddressBookSenderHintTranslations,
        )

        address_book.AddressBookDeliveryContentLength = 6
        self.assertEqual(6, address_book.AddressBookDeliveryContentLength)

        address_book.AddressBookModerationEnabled = True
        self.assertEqual(True, address_book.AddressBookModerationEnabled)

        address_book.AddressBookDistributionListMemberCount = 7
        self.assertEqual(7, address_book.AddressBookDistributionListMemberCount)

        address_book.AddressBookDistributionListExternalMemberCount = 8
        self.assertEqual(8, address_book.AddressBookDistributionListExternalMemberCount)

        address_book.Comment = "TestComment"
        self.assertEqual("TestComment", address_book.Comment)

        address_book.MappingSignature = bytes((13, 14))
        self.assertEqual(bytes((13, 14)), address_book.MappingSignature)

        address_book.InitialDetailsPane = 9
        self.assertEqual(9, address_book.InitialDetailsPane)

        address_book.AddressBookDisplayTypeExtended = 10
        self.assertEqual(10, address_book.AddressBookDisplayTypeExtended)

        address_book.Surname = "TestSurname"
        self.assertEqual("TestSurname", address_book.Surname)

        address_book.GivenName = "TestGivenName"
        self.assertEqual("TestGivenName", address_book.GivenName)

        address_book.Initials = "TestInitials"
        self.assertEqual("TestInitials", address_book.Initials)

        address_book.Title = "TestTitle"
        self.assertEqual("TestTitle", address_book.Title)

        address_book.OfficeLocation = "TestOfficeLocation"
        self.assertEqual("TestOfficeLocation", address_book.OfficeLocation)

        address_book.DepartmentName = "TestDepartmentName"
        self.assertEqual("TestDepartmentName", address_book.DepartmentName)

        address_book.CompanyName = "TestCompanyName"
        self.assertEqual("TestCompanyName", address_book.CompanyName)

        address_book.Assistant = "TestAssistant"
        self.assertEqual("TestAssistant", address_book.Assistant)

        address_book.AddressBookManagerDistinguishedName = "TestAddressBookManagerDistinguishedName"
        self.assertEqual(
            "TestAddressBookManagerDistinguishedName",
            address_book.AddressBookManagerDistinguishedName,
        )

        address_book.AddressBookPhoneticGivenName = "TestAddressBookPhoneticGivenName"
        self.assertEqual("TestAddressBookPhoneticGivenName", address_book.AddressBookPhoneticGivenName)

        address_book.AddressBookPhoneticSurname = "TestAddressBookPhoneticSurname"
        self.assertEqual("TestAddressBookPhoneticSurname", address_book.AddressBookPhoneticSurname)

        address_book.AddressBookPhoneticCompanyName = "TestAddressBookPhoneticCompanyName"
        self.assertEqual("TestAddressBookPhoneticCompanyName", address_book.AddressBookPhoneticCompanyName)

        address_book.AddressBookPhoneticDepartmentName = "TestAddressBookPhoneticDepartmentName"
        self.assertEqual(
            "TestAddressBookPhoneticDepartmentName",
            address_book.AddressBookPhoneticDepartmentName,
        )

        address_book.PostOfficeBox = ["TestPostOfficeBox1", "TestPostOfficeBox2"]
        self.assertEqual(["TestPostOfficeBox1", "TestPostOfficeBox2"], address_book.PostOfficeBox)

        address_book.Locality = "TestLocality"
        self.assertEqual("TestLocality", address_book.Locality)

        address_book.StateOrProvince = "TestStateOrProvince"
        self.assertEqual("TestStateOrProvince", address_book.StateOrProvince)

        address_book.PostalCode = "TestPostalCode"
        self.assertEqual("TestPostalCode", address_book.PostalCode)

        address_book.Country = "TestCountry"
        self.assertEqual("TestCountry", address_book.Country)

        address_book.HomeAddressStreet = "TestHomeAddressStreet"
        self.assertEqual("TestHomeAddressStreet", address_book.HomeAddressStreet)

        address_book.BusinessTelephoneNumber = "TestBusinessTelephoneNumber"
        self.assertEqual("TestBusinessTelephoneNumber", address_book.BusinessTelephoneNumber)

        address_book.HomeTelephoneNumber = "TestHomeTelephoneNumber"
        self.assertEqual("TestHomeTelephoneNumber", address_book.HomeTelephoneNumber)

        address_book.Business2TelephoneNumber = "TestBusiness2TelephoneNumber"
        self.assertEqual("TestBusiness2TelephoneNumber", address_book.Business2TelephoneNumber)

        address_book.Business2TelephoneNumbers = [
            "TestBusiness2TelephoneNumber1",
            "TestBusiness2TelephoneNumber2",
        ]
        self.assertEqual(
            ["TestBusiness2TelephoneNumber1", "TestBusiness2TelephoneNumber2"],
            address_book.Business2TelephoneNumbers,
        )

        address_book.Home2TelephoneNumber = "TestHome2TelephoneNumber"
        self.assertEqual("TestHome2TelephoneNumber", address_book.Home2TelephoneNumber)

        address_book.Home2TelephoneNumbers = [
            "TestHome2TelephoneNumber1",
            "TestHome2TelephoneNumber2",
        ]
        self.assertEqual(
            ["TestHome2TelephoneNumber1", "TestHome2TelephoneNumber2"],
            address_book.Home2TelephoneNumbers,
        )

        address_book.MobileTelephoneNumber = "TestMobileTelephoneNumber"
        self.assertEqual("TestMobileTelephoneNumber", address_book.MobileTelephoneNumber)

        address_book.PagerTelephoneNumber = "TestPagerTelephoneNumber"
        self.assertEqual("TestPagerTelephoneNumber", address_book.PagerTelephoneNumber)

        address_book.PrimaryFaxNumber = "TestPrimaryFaxNumber"
        self.assertEqual("TestPrimaryFaxNumber", address_book.PrimaryFaxNumber)

        address_book.TelexNumber = "TestTelexNumber"
        self.assertEqual("TestTelexNumber", address_book.TelexNumber)

        address_book.AssistantTelephoneNumber = "TestAssistantTelephoneNumber"
        self.assertEqual("TestAssistantTelephoneNumber", address_book.AssistantTelephoneNumber)

        address_book.keyword = "TestKeyword"
        self.assertEqual("TestKeyword", address_book.keyword)

        address_book.MessageHandlingSystemCommonName = "TestMessageHandlingSystemCommonName"
        self.assertEqual("TestMessageHandlingSystemCommonName", address_book.MessageHandlingSystemCommonName)

        address_book.UserCertificate = bytes((1, 2))
        self.assertEqual(bytes((1, 2)), address_book.UserCertificate)

        address_book.AddressBookX509Certificate = [bytes((1, 2)), bytes((3, 4))]
        self.assertEqual(bytes((1, 2)), address_book.AddressBookX509Certificate[0])

        address_book.UserX509Certificate = [bytes((3, 4)), bytes((1, 2))]
        self.assertEqual(bytes((1, 2)), address_book.UserX509Certificate[1])

        address_book.AddressBookHomeMessageDatabase = "TestAddressBookHomeMessageDatabase"
        self.assertEqual("TestAddressBookHomeMessageDatabase", address_book.AddressBookHomeMessageDatabase)

        address_book.AddressBookNetworkAddress = [
            "TestAddressBookNetworkAddress1",
            "TestAddressBookNetworkAddress2",
        ]
        self.assertEqual(
            ["TestAddressBookNetworkAddress1", "TestAddressBookNetworkAddress2"],
            address_book.AddressBookNetworkAddress,
        )

        address_book.AddressBookOrganizationalUnitRootDistinguishedName = (
            "TestAddressBookOrganizationalUnitRootDistinguishedName"
        )
        self.assertEqual(
            "TestAddressBookOrganizationalUnitRootDistinguishedName",
            address_book.AddressBookOrganizationalUnitRootDistinguishedName,
        )

        address_book.ThumbnailPhoto = bytes((3, 4))
        self.assertEqual(bytes((3, 4)), address_book.ThumbnailPhoto)

        address_book.SpokenName = bytes((5, 6))
        self.assertEqual(bytes((5, 6)), address_book.SpokenName)

        address_book.OriginalDisplayName = "TestOriginalDisplayName"
        self.assertEqual("TestOriginalDisplayName", address_book.OriginalDisplayName)


class MapiAppointmentTests(unittest.TestCase):
    def setUp(self) -> None:
        self._mapi_appointment = MapiAppointment()

    def test_Properties(self) -> None:
        appointment = self._mapi_appointment

        appointment.Keywords = ["Keyword1", "Keyword2"]
        self.assertEqual(["Keyword1", "Keyword2"], appointment.Keywords)

        appointment.Recurring = True
        self.assertTrue(appointment.Recurring)

        appointment.AllAttendeesString = "TestAllAttendeesString"
        self.assertEqual("TestAllAttendeesString", appointment.AllAttendeesString)

        appointment.ToAttendeesString = "TestToAttendeesString"
        self.assertEqual("TestToAttendeesString", appointment.ToAttendeesString)

        appointment.CcAttendeesString = "TestCcAttendeesString"
        self.assertEqual("TestCcAttendeesString", appointment.CcAttendeesString)

        appointment.NonSendableTo = "TestNonSendableTo"
        self.assertEqual("TestNonSendableTo", appointment.NonSendableTo)

        appointment.NonSendableCc = "TestNonSendableCc"
        self.assertEqual("TestNonSendableCc", appointment.NonSendableCc)

        appointment.NonSendableBcc = "TestNonSendableBcc"
        self.assertEqual("TestNonSendableBcc", appointment.NonSendableBcc)

        appointment.NonSendToTrackStatus = [1, 2]
        self.assertEqual([1, 2], appointment.NonSendToTrackStatus)

        appointment.NonSendCcTrackStatus = [3, 4]
        self.assertEqual([3, 4], appointment.NonSendCcTrackStatus)

        appointment.NonSendBccTrackStatus = [5, 6]
        self.assertEqual([5, 6], appointment.NonSendBccTrackStatus)

        appointment.AppointmentUnsendableRecipients = bytes((7, 8))
        self.assertEqual(bytes((7, 8)), appointment.AppointmentUnsendableRecipients)

        appointment.AppointmentNotAllowPropose = True
        self.assertTrue(appointment.AppointmentNotAllowPropose)

        appointment.GlobalObjectId = bytes((9, 10))
        self.assertEqual(bytes((9, 10)), appointment.GlobalObjectId)

        appointment.CleanGlobalObjectId = bytes((11, 12))
        self.assertEqual(bytes((11, 12)), appointment.CleanGlobalObjectId)

        appointment.OwnerAppointmentId = 2
        self.assertEqual(2, appointment.OwnerAppointmentId)

        appointment.start_date = datetime(2010, 1, 2)
        self.assertEqual(datetime(2010, 1, 2), appointment.start_date)

        appointment.end_date = datetime(2010, 1, 3)
        self.assertEqual(datetime(2010, 1, 3), appointment.end_date)

        appointment.CommonStart = datetime(2010, 1, 4)
        self.assertEqual(datetime(2010, 1, 4), appointment.CommonStart)

        appointment.CommonEnd = datetime(2010, 1, 5)
        self.assertEqual(datetime(2010, 1, 5), appointment.CommonEnd)

        appointment.OwnerCriticalChange = datetime(2010, 1, 6)
        self.assertEqual(datetime(2010, 1, 6), appointment.OwnerCriticalChange)

        appointment.IsException = True
        self.assertTrue(appointment.IsException)

        appointment.ResponseRequested = True
        self.assertTrue(appointment.ResponseRequested)

        appointment.ReplyRequested = True
        self.assertTrue(appointment.ReplyRequested)

    def test_BestBodyProperties(self) -> None:
        appointment = self._mapi_appointment

        appointment.TimeZoneStruct = bytes((1, 2))
        self.assertEqual(bytes((1, 2)), appointment.TimeZoneStruct)

        appointment.TimeZoneDescription = "TestTimeZoneDescription"
        self.assertEqual("TestTimeZoneDescription", appointment.TimeZoneDescription)

        appointment.AppointmentTimeZoneDefinitionRecur = bytes((3, 4))
        self.assertEqual(bytes((3, 4)), appointment.AppointmentTimeZoneDefinitionRecur)

        appointment.AppointmentRecur = bytes((5, 6))
        self.assertEqual(bytes((5, 6)), appointment.AppointmentRecur)

        appointment.RecurrenceType = 2
        self.assertEqual(2, appointment.RecurrenceType)

        appointment.RecurrencePattern = "TestRecurrencePattern"
        self.assertEqual("TestRecurrencePattern", appointment.RecurrencePattern)

        appointment.LinkedTaskItems = [bytes((1, 2)), bytes((3, 4))]
        self.assertEqual(bytes((1, 2)), appointment.LinkedTaskItems[0])

        appointment.MeetingWorkspaceUrl = "TestMeetingWorkspaceUrl"
        self.assertEqual("TestMeetingWorkspaceUrl", appointment.MeetingWorkspaceUrl)

        appointment.IconIndex = 3
        self.assertEqual(3, appointment.IconIndex)

        appointment.AppointmentColor = 4
        self.assertEqual(4, appointment.AppointmentColor)

    def test_CalendarObjectProperties(self) -> None:
        appointment = self._mapi_appointment

        appointment.Directory = "TestMessageClass"
        self.assertEqual("TestMessageClass", appointment.Directory)

        appointment.SideEffects = 2
        self.assertEqual(2, appointment.SideEffects)

        appointment.FExceptionalAttendees = True
        self.assertTrue(appointment.FExceptionalAttendees)

    def test_DeprecatedProperties(self) -> None:
        appointment = self._mapi_appointment

        appointment.AutoStartCheck = True
        self.assertTrue(appointment.AutoStartCheck)

        appointment.ConferencingCheck = True
        self.assertTrue(appointment.ConferencingCheck)

        appointment.ConferencingType = 2
        self.assertEqual(2, appointment.ConferencingType)

        appointment.Directory = "TestDirectory"
        self.assertEqual("TestDirectory", appointment.Directory)

        appointment.AllowExternalCheck = True
        self.assertTrue(appointment.AllowExternalCheck)

        appointment.OrganizerAlias = "TestOrganizerAlias"
        self.assertEqual("TestOrganizerAlias", appointment.OrganizerAlias)

        appointment.CollaborateDoc = "TestCollaborateDoc"
        self.assertEqual("TestCollaborateDoc", appointment.CollaborateDoc)

        appointment.NetShowUrl = "TestNetShowUrl"
        self.assertEqual("TestNetShowUrl", appointment.NetShowUrl)

        appointment.OnlinePassword = "TestOnlinePassword"
        self.assertEqual("TestOnlinePassword", appointment.OnlinePassword)

        appointment.SendMeetingAsIcal = True
        self.assertTrue(appointment.SendMeetingAsIcal)


class MapiContactTests(unittest.TestCase):
    def setUp(self) -> None:
        self._mapi_contact = MapiContact()

    def test_ContactNameProperties(self) -> None:
        contact = self._mapi_contact

        contact.Nickname = "Sam"
        self.assertEqual("Sam", contact.Nickname)

        contact.Generation = "Jr."
        self.assertEqual("Jr.", contact.Generation)

        contact.DisplayNamePrefix = "Mrs."
        self.assertEqual("Mrs.", contact.DisplayNamePrefix)

        contact.Surname = "Smith"
        self.assertEqual("Smith", contact.Surname)

        contact.MiddleName = "TestMiddleName"
        self.assertEqual("TestMiddleName", contact.MiddleName)

        contact.GivenName = "TestGivenName"
        self.assertEqual("TestGivenName", contact.GivenName)

        contact.Initials = "TestInitials"
        self.assertEqual("TestInitials", contact.Initials)

        contact.DisplayName = "TestDisplayName"
        self.assertEqual("TestDisplayName", contact.DisplayName)

        contact.YomiFirstName = "TestYomiFirstName"
        self.assertEqual("TestYomiFirstName", contact.YomiFirstName)

        contact.YomiLastName = "TestYomiFirstName"
        self.assertEqual("TestYomiFirstName", contact.YomiLastName)

        contact.FileUnder = "TestFileUnder"
        self.assertEqual("TestFileUnder", contact.FileUnder)

        contact.FileUnderId = 1
        self.assertEqual(1, contact.FileUnderId)

        contact.FileUnderList = [1, 2]
        self.assertEqual(1, contact.FileUnderId)

    def test_ElectronicAddressProperties(self) -> None:
        contact = self._mapi_contact

        for index, values in enumerate(
            (
                (
                    "TestEmail1DisplayName",
                    "TestEmail1AddressType",
                    "TestEmail1EmailAddress",
                    "TestEmail1OriginalDisplayName",
                    bytes((1, 2)),
                ),
                (
                    "TestEmail2DisplayName",
                    "TestEmail2AddressType",
                    "TestEmail2EmailAddress",
                    "TestEmail2OriginalDisplayName",
                    bytes((3, 4)),
                ),
                (
                    "TestEmail3DisplayName",
                    "TestEmail3AddressType",
                    "TestEmail3EmailAddress",
                    "TestEmail3OriginalDisplayName",
                    bytes((5, 6)),
                ),
            ),
            1,
        ):
            setattr(contact, f"Email{index}DisplayName", values[0])
            self.assertEqual(values[0], getattr(contact, f"Email{index}DisplayName"))
            setattr(contact, f"Email{index}AddressType", values[1])
            self.assertEqual(values[1], getattr(contact, f"Email{index}AddressType"))
            setattr(contact, f"Email{index}EmailAddress", values[2])
            self.assertEqual(values[2], getattr(contact, f"Email{index}EmailAddress"))
            setattr(contact, f"Email{index}OriginalDisplayName", values[3])
            self.assertEqual(values[3], getattr(contact, f"Email{index}OriginalDisplayName"))
            setattr(contact, f"Email{index}OriginalEntryId", values[4])
            self.assertEqual(values[4], getattr(contact, f"Email{index}OriginalEntryId"))

        for index, value in enumerate(("TestFax1AddressType", "TestFax2AddressType", "TestFax3AddressType"), 1):
            setattr(contact, f"Fax{index}AddressType", value)
            self.assertEqual(value, getattr(contact, f"Fax{index}AddressType"))

        contact.PrimaryFaxNumber = "TestPrimaryFaxNumber"
        self.assertEqual("TestPrimaryFaxNumber", contact.PrimaryFaxNumber)
        contact.BusinessFaxNumber = "TestBusinessFaxNumber"
        self.assertEqual("TestBusinessFaxNumber", contact.BusinessFaxNumber)
        contact.HomeFaxNumber = "TestOtherFaxNumber"
        self.assertEqual("TestOtherFaxNumber", contact.HomeFaxNumber)

        for index, value in enumerate(("TestFax1EmailAddress", "TestFax2EmailAddress", "TestFax3EmailAddress"), 1):
            setattr(contact, f"Fax{index}EmailAddress", value)
            self.assertEqual(value, getattr(contact, f"Fax{index}EmailAddress"))

        for index, value in enumerate(
            (
                "TestFax1OriginalDisplayName",
                "TestFax2OriginalDisplayName",
                "TestFax3OriginalDisplayName",
            ),
            1,
        ):
            setattr(contact, f"Fax{index}OriginalDisplayName", value)
            self.assertEqual(value, getattr(contact, f"Fax{index}OriginalDisplayName"))

        for index, value in enumerate((bytes((7, 8)), bytes((9, 10)), bytes((11, 12))), 1):
            setattr(contact, f"Fax{index}OriginalEntryId", value)
            self.assertEqual(value, getattr(contact, f"Fax{index}OriginalEntryId"))

        contact.AddressBookProviderEmailList = [13, 14]
        self.assertEqual([13, 14], contact.AddressBookProviderEmailList)

        contact.AddressBookProviderArrayType = 3
        self.assertEqual(3, contact.AddressBookProviderArrayType)

    def test_PhysicalAddressProperties(self) -> None:
        contact = self._mapi_contact
        values = {
            "HomeAddressStreet": "TestHomeAddressStreet",
            "HomeAddressCity": "TestHomeAddressCity",
            "HomeAddressStateOrProvince": "TestHomeAddressStateOrProvince",
            "HomeAddressPostalCode": "TestHomeAddressPostalCode",
            "HomeAddressCountry": "TestHomeAddressCountry",
            "HomeAddressCountryCode": "TestHomeAddressCountryCode",
            "HomeAddressPostOfficeBox": "TestHomeAddressPostOfficeBox",
            "HomeAddress": "TestHomeAddress",
            "WorkAddressStreet": "TestWorkAddressStreet",
            "WorkAddressCity": "TestWorkAddressCity",
            "WorkAddressState": "TestWorkAddressState",
            "WorkAddressPostalCode": "TestWorkAddressPostalCode",
            "WorkAddressCountry": "TestWorkAddressCountry",
            "WorkAddressCountryCode": "TestWorkAddressCountryCode",
            "WorkAddressPostOfficeBox": "TestWorkAddressPostOfficeBox",
            "WorkAddress": "TestWorkAddress",
            "OtherAddressStreet": "TestOtherAddressStreet",
            "OtherAddressCity": "TestOtherAddressCity",
            "OtherAddressStateOrProvince": "TestOtherAddressStateOrProvince",
            "OtherAddressPostalCode": "TestOtherAddressPostalCode",
            "OtherAddressCountry": "TestOtherAddressCountry",
            "OtherAddressCountryCode": "TestOtherAddressCountryCode",
            "OtherAddressPostOfficeBox": "TestOtherAddressPostOfficeBox",
            "OtherAddress": "TestOtherAddress",
            "StreetAddress": "TestStreetAddress",
            "Locality": "TestLocality",
            "StateOrProvince": "TestStateOrProvince",
            "PostalCode": "TestPostalCode",
            "Country": "TestCountry",
            "AddressCountryCode": "TestAddressCountryCode",
            "PostOfficeBox": "TestPostOfficeBox",
            "PostalAddress": "TestPostalAddress",
        }
        for name, value in values.items():
            setattr(contact, name, value)
            self.assertEqual(value, getattr(contact, name))

        contact.PostalAddressId = 3
        self.assertEqual(3, contact.PostalAddressId)

    def test_TelephoneProperties(self) -> None:
        contact = self._mapi_contact
        values = {
            "PagerTelephoneNumber": "TestPagerTelephoneNumber",
            "CallbackTelephoneNumber": "TestCallbackTelephoneNumber",
            "BusinessTelephoneNumber": "TestBusinessTelephoneNumber",
            "HomeTelephoneNumber": "TestHomeTelephoneNumber",
            "PrimaryTelephoneNumber": "TestPrimaryTelephoneNumber",
            "Business2TelephoneNumber": "TestBusiness2TelephoneNumber",
            "MobileTelephoneNumber": "TestMobileTelephoneNumber",
            "RadioTelephoneNumber": "TestRadioTelephoneNumber",
            "CarTelephoneNumber": "TestCarTelephoneNumber",
            "OtherTelephoneNumber": "TestOtherTelephoneNumber",
            "AssistantTelephoneNumber": "TestAssistantTelephoneNumber",
            "Home2TelephoneNumber": "TestHome2TelephoneNumber",
            "TelecommunicationsDeviceForDeafTelephoneNumber": ("TestTelecommunicationsDeviceForDeafTelephoneNumber"),
            "CompanyMainTelephoneNumber": "TestCompanyMainTelephoneNumber",
            "TelexNumber": "TestTelexNumber",
            "IsdnNumber": "TestIsdnNumber",
        }
        for name, value in values.items():
            setattr(contact, name, value)
            self.assertEqual(value, getattr(contact, name))

    def test_EventProperties(self) -> None:
        contact = self._mapi_contact
        values = (
            ("Birthday", datetime(2010, 1, 2)),
            ("BirthdayLocal", datetime(2010, 1, 3)),
            ("BirthdayEventEntryId", bytes((1, 2))),
            ("WeddingAnniversary", datetime(2010, 1, 4)),
            ("WeddingAnniversaryLocal", datetime(2010, 1, 5)),
            ("AnniversaryEventEntryId", bytes((3, 4))),
        )
        for name, value in values:
            setattr(contact, name, value)
            self.assertEqual(value, getattr(contact, name))

    def test_ProfessionalProperties(self) -> None:
        contact = self._mapi_contact
        values = {
            "Title": "TestTitle",
            "CompanyName": "TestCompanyName",
            "DepartmentName": "TestDepartmentName",
            "Department": "TestDepartment",
            "OfficeLocation": "TestOfficeLocation",
            "ManagerName": "TestManagerName",
            "Assistant": "TestAssistant",
            "YomiCompanyName": "TestYomiCompanyName",
            "Profession": "TestProfession",
        }
        for name, value in values.items():
            setattr(contact, name, value)
            self.assertEqual(value, getattr(contact, name))

    def test_OtherContactProperties(self) -> None:
        contact = self._mapi_contact

        contact.ReferenceEntryId = bytes((1, 2))
        self.assertEqual(bytes((1, 2)), contact.ReferenceEntryId)

        values = {
            "Hobbies": "TestHobbies",
            "SpouseName": "TestSpouseName",
            "Language": "TestLanguage",
            "Location": "TestLocation",
            "InstantMessagingAddress": "TestInstantMessagingAddress",
            "OrganizationalIdNumber": "TestOrganizationalIdNumber",
            "CustomerId": "TestCustomerId",
            "GovernmentIdNumber": "TestGovernmentIdNumber",
            "FreeBusyLocation": "TestFreeBusyLocation",
            "Account": "TestAccount",
            "Html": "TestHtml",
            "PersonalHomePage": "TestPersonalHomePage",
            "BusinessHomePage": "TestBusinessHomePage",
            "FtpSite": "TestFtpSite",
            "ComputerNetworkName": "TestComputerNetworkName",
            "ContactCharacterSet": 3,
            "ReferredByName": "TestReferredByName",
            "Billing": "TestBilling",
        }
        for name, value in values.items():
            setattr(contact, name, value)
            self.assertEqual(value, getattr(contact, name))

        contact.ChildrensNames = ["TestChild1", "TestChild2"]
        self.assertEqual(["TestChild1", "TestChild2"], contact.ChildrensNames)

        contact.AutoLog = True
        self.assertTrue(contact.AutoLog)

        contact.Gender = 1
        self.assertEqual(1, contact.Gender)

        contact.ContactItemData = [3, 4]
        self.assertEqual([3, 4], contact.ContactItemData)

        contact.UserX509Certificate = [bytes((3, 4)), bytes((1, 2))]
        self.assertEqual(bytes((1, 2)), contact.UserX509Certificate[1])

    def test_BusinessCardProperties(self) -> None:
        contact = self._mapi_contact

        contact.BusinessCardDisplayDefinition = bytes((1, 2))
        self.assertEqual(bytes((1, 2)), contact.BusinessCardDisplayDefinition)

        contact.BusinessCardCardPicture = bytes((3, 4))
        self.assertEqual(bytes((3, 4)), contact.BusinessCardCardPicture)

        for index in range(1, 5):
            name = f"ContactUserField{index}"
            value = f"Test{name}"
            setattr(contact, name, value)
            self.assertEqual(value, getattr(contact, name))


class MapiTaskTests(unittest.TestCase):
    def setUp(self) -> None:
        self._mapi_task = MapiTask()

    def test_Properties(self) -> None:
        task = self._mapi_task
        values = (
            ("MessageClass", "IPM"),
            ("CommonStart", datetime(2010, 1, 10)),
            ("CommonEnd", datetime(2010, 1, 11)),
            ("IconIndex", 0x00000501),
            ("TaskMode", 0),
            ("TaskStatus", 0x00000001),
            ("PercentComplete", 0.2),
            ("TaskStartDate", datetime(2010, 1, 12)),
            ("TaskDueDate", datetime(2010, 1, 13)),
            ("TaskDateCompleted", datetime(2010, 1, 14)),
            ("TaskLastUpdate", datetime(2010, 1, 15)),
            ("TaskOwner", "TestTaskOwner"),
            ("TaskAssigner", "TestTaskAssigner"),
            ("TaskLastUser", "TestTaskLastUser"),
            ("TaskLastDelegate", "TestTaskLastDelegate"),
            ("TaskRole", "TestTaskRole"),
        )
        for name, value in values:
            setattr(task, name, value)
            self.assertEqual(value, getattr(task, name))

        nullable_values = (
            ("TaskResetReminder", True),
            ("TaskAccepted", True),
            ("TaskDeadOccurrence", True),
            ("TaskStatusOnComplete", True),
            ("TaskUpdates", True),
            ("TaskComplete", True),
            ("TaskFCreator", True),
            ("TaskFRecurring", True),
            ("TaskFFixOffline", True),
            ("TaskNoCompute", True),
            ("TeamTask", True),
            ("TaskActualEffort", 1),
            ("TaskEstimatedEffort", 2),
            ("TaskVersion", 3),
            ("TaskState", 0x00000002),
            ("TaskHistory", 0x00000005),
            ("TaskOrdinal", 4),
            ("TaskCustomFlags", 5),
            ("TaskGlobalId", bytes((7, 8, 9))),
            ("TaskRecurrence", bytes((1, 2, 3))),
            ("TaskAssigners", bytes((4, 5, 6))),
        )
        for name, value in nullable_values:
            setattr(task, name, value)
            self.assertEqual(value, getattr(task, name))
            setattr(task, name, None)

        task.TaskMultipleRecipients = 0x00001000
        self.assertEqual(0x00001000, task.TaskMultipleRecipients)
        task.TaskMultipleRecipients = 0x00001000

        task.TaskOwnership = 0x00000001
        self.assertEqual(0x00000001, task.TaskOwnership)
        task.TaskOwnership = 0x00000001

        task.TaskAcceptanceState = 0x00000003
        self.assertEqual(0x00000003, task.TaskAcceptanceState)
        task.TaskAcceptanceState = 0x00000003
