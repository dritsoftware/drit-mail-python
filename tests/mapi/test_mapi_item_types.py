from __future__ import annotations

import unittest

from drit_mail.mapi import (
    MapiAppointment,
    MapiContact,
    MapiEmailMessage,
    MapiFolder,
    MapiItem,
    MapiJournal,
    MapiMeeting,
    MapiMessage,
    MapiReminder,
    MapiRss,
    MapiTask,
)


class MapiItemTypeTests(unittest.TestCase):
    def test_item_subclass_relationships(self) -> None:
        self.assertIsInstance(MapiEmailMessage(), MapiMessage)
        self.assertIsInstance(MapiAppointment(), MapiMessage)
        self.assertIsInstance(MapiMeeting(), MapiAppointment)
        self.assertIsInstance(MapiContact(), MapiMessage)
        self.assertIsInstance(MapiTask(), MapiMessage)
        self.assertIsInstance(MapiJournal(), MapiMessage)
        self.assertIsInstance(MapiRss(), MapiMessage)
        self.assertIsInstance(MapiReminder(), MapiItem)
        self.assertIsInstance(MapiFolder(), MapiItem)
