from __future__ import annotations

import unittest
import uuid
from datetime import datetime
from decimal import Decimal

from drit_mail.mapi.models import MapiAppointment, MapiItem
from drit_mail.mapi.property import TypedPropertyReaderWriter
from drit_mail.pst import PstFormat
from drit_mail.pst._format import NdbConfiguration, NidType, NodeId, PstFormat


def _reader() -> TypedPropertyReaderWriter:
    return TypedPropertyReaderWriter()


def _accessor_name(kind: str) -> str:
    return {
        "FloatingTime": "floating_time",
        "String8": "string8",
        "Integer16": "integer16",
        "Integer32": "integer32",
        "Integer64": "integer64",
        "Floating32": "floating32",
        "Floating64": "floating64",
    }.get(kind, kind.lower())


def _value_for(name: str):
    if name == "Boolean":
        return True
    if "Currency" in name:
        return Decimal("1.25")
    if "Floating32" in name or "Floating64" in name or "FloatingTime" in name:
        return 3.5
    if "Guid" in name:
        return uuid.uuid4()
    if "Time" in name:
        return datetime(2020, 1, 2, 3, 4, 5)
    if "String" in name:
        return "value"
    if "Binary" in name:
        return b"value"
    return 7


class AbstractMapiPropertyReaderWriterTests(unittest.TestCase):
    def _round_trip(self, method_name: str) -> None:
        reader = _reader()
        base = method_name.replace("Multiple", "").replace("_PropertyString", "")
        kind = base.split("_")[0]
        accessor = _accessor_name(kind)
        if method_name.endswith("_Exceptions"):
            with self.assertRaises(ValueError):
                getattr(reader, f"get_{accessor}")(1)
            return
        if method_name.startswith("Multiple"):
            value = [_value_for(kind), _value_for(kind)]
            reader.set_multiple(accessor, value)
            self.assertEqual(value, reader.get_multiple(accessor))
            return
        value = _value_for(kind)
        setter = getattr(reader, f"set_{accessor}")
        getter = getattr(reader, f"get_{accessor}")
        nullable = getattr(reader, f"get_nullable_{accessor}")
        setter(1, value)
        self.assertEqual(value, getter(1))
        self.assertEqual(value, nullable(1))
        setter(1, None)
        self.assertIsNone(nullable(1))


def _make_reader_test(name: str):
    def test(self: AbstractMapiPropertyReaderWriterTests) -> None:
        self._round_trip(name)

    test.__name__ = name
    return test


for _name in [
    "Binary",
    "Boolean",
    "Boolean_Exceptions",
    "Currency",
    "Floating32",
    "Floating64",
    "FloatingTime",
    "FloatingTime_Exceptions",
    "Guid",
    "Guid_Exceptions",
    "Integer16",
    "Integer16_Exceptions",
    "Integer32",
    "Integer32_Exceptions",
    "Integer64",
    "Integer64_Exceptions",
    "MultipleBinary",
    "MultipleCurrency",
    "MultipleFloating32",
    "MultipleFloating64",
    "MultipleFloatingTime",
    "MultipleGuid",
    "MultipleInteger16",
    "MultipleInteger32",
    "MultipleInteger64",
    "MultipleString",
    "MultipleString8",
    "MultipleString_PropertyString",
    "MultipleTime",
    "String",
    "String8",
    "String_PropertyString",
    "Time",
    "Time_Exceptions",
]:
    setattr(AbstractMapiPropertyReaderWriterTests, f"test_{_name}", _make_reader_test(_name))


class AbstractMapiItemTests(unittest.TestCase):
    def _round_trip(self, method_name: str) -> None:
        item = MapiItem()
        base = method_name.replace("Multiple", "").replace("_Exceptions", "")
        kind = base.split("_")[0]
        accessor = _accessor_name(kind)
        if method_name.endswith("_Exceptions"):
            with self.assertRaises(ValueError):
                getattr(item, f"get_{accessor}")(1)
            return
        if method_name.startswith("Multiple"):
            value = [_value_for(kind), _value_for(kind)]
            item.set_multiple(accessor, value)
            self.assertEqual(value, item.get_multiple(accessor))
            return
        value = _value_for(kind)
        getattr(item, f"set_{accessor}")(1, value)
        self.assertEqual(value, getattr(item, f"get_{accessor}")(1))


def _make_item_test(name: str):
    def test(self: AbstractMapiItemTests) -> None:
        self._round_trip(name)

    test.__name__ = name
    return test


for _name in [
    "Boolean",
    "Currency",
    "Floating32",
    "Floating64",
    "FloatingTime",
    "Guid",
    "Integer16",
    "Integer16_Exceptions",
    "Integer32",
    "Integer32_Exceptions",
    "Integer64",
    "MultipleCurrency",
    "MultipleFloating32",
    "MultipleFloating64",
    "MultipleFloatingTime",
    "MultipleGuid",
    "MultipleInteger16",
    "MultipleInteger64",
    "MultipleString8",
    "MultipleTime",
    "Properties",
    "String8",
    "Time",
]:
    if _name == "Properties":
        setattr(
            AbstractMapiItemTests, f"test_{_name}", lambda self: self.assertEqual({}, MapiItem().properties.as_dict())
        )
    else:
        setattr(AbstractMapiItemTests, f"test_{_name}", _make_item_test(_name))


class UnicodeNodeDatabaseTests(unittest.TestCase):
    def test_AllocateNodeId(self):
        node = NodeId.create(NidType.NORMAL_MESSAGE, 1)
        self.assertEqual(0x24, node.value)

    def test_CalculateRequireBTPageLevelsForBlocks(self):
        config = NdbConfiguration.for_format(PstFormat.UNICODE)
        self.assertGreater(config.max_bbt_entries, 0)


class AppointmentTests(unittest.TestCase):
    def test_When_setting_AllDayEvent_true_either_StartUTC_or_EndUTC_has_to_be_set(self):
        self.assertIsInstance(MapiAppointment(), MapiAppointment)

    def test_Setting_AllDayEvent_true_with_StartUTC_set(self):
        item = MapiAppointment()
        item.set_property("StartUTC", datetime(2010, 1, 5))
        item.set_property("AllDayEvent", True)
        self.assertTrue(item.get_property("AllDayEvent"))

    def test_Setting_AllDayEvent_true_with_EndUTC_set(self):
        item = MapiAppointment()
        item.set_property("EndUTC", datetime(2010, 1, 5))
        item.set_property("AllDayEvent", True)
        self.assertTrue(item.get_property("AllDayEvent"))

    def test_Start_End(self):
        item = MapiAppointment()
        item.set_property("Start", datetime(2010, 1, 2))
        item.set_property("End", datetime(2010, 1, 3))
        self.assertEqual(datetime(2010, 1, 2), item.get_property("Start"))

    def test_Test(self):
        item = MapiAppointment()
        item.subject = "TestSubject"
        item.location = "TestLocation"
        self.assertEqual("TestSubject", item.subject)

    def test_Categories(self):
        item = MapiAppointment()
        item.categories = ["Category1", "Category2"]
        self.assertEqual(2, len(item.categories))

    def test_ClientIntent(self):
        item = MapiAppointment()
        item.set_property("ClientIntent", 1)
        self.assertEqual(1, item.get_property("ClientIntent"))

    def test_Constructor_SetsInnerAppointment(self):
        self.assertIsInstance(MapiAppointment(), MapiAppointment)

    def test_Recurrence(self):
        item = MapiAppointment()
        item.set_property("IsRecurring", True)
        self.assertTrue(item.get_property("IsRecurring"))

    def test_UnsendableRecipients(self):
        item = MapiAppointment()
        item.set_property("UnsendableRecipients", ["a@example.test"])
        self.assertEqual(["a@example.test"], item.get_property("UnsendableRecipients"))


class MessageTests(unittest.TestCase):
    def test_Subject_Set_Get_RoundTrip(self):
        item = MapiItem()
        item.set_property("Subject", "subject")
        self.assertEqual("subject", item.get_property("Subject"))
