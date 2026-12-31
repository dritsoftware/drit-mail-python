from __future__ import annotations

import unittest

from drit_mail.mapi import (
    AttachFlagValues,
    AttachMethodValue,
    BodyFormatValues,
    BusyStatus,
    MessageFlagValues,
    PropertyType,
    RecipientType,
    SideEffects,
)


class MapiEnumTests(unittest.TestCase):
    def test_enum_values_and_flags_match_generated_inventory(self) -> None:
        self.assertEqual(PropertyType.STRING.value, 31)
        self.assertEqual(AttachMethodValue.BY_VALUE.value, 1)
        self.assertEqual(AttachMethodValue.EMBEDDED_MESSAGE.value, 5)
        self.assertEqual(BodyFormatValues.HTML.value, 3)
        self.assertEqual(BusyStatus.OUT_OF_OFFICE.value, 3)
        self.assertEqual(AttachFlagValues.INVISIBLE_IN_HTML | AttachFlagValues.RENDERED_IN_BODY, 5)
        self.assertTrue(MessageFlagValues.READ | MessageFlagValues.HAS_ATTACH)
        self.assertEqual(SideEffects.OPEN_TO_COPY | SideEffects.OPEN_TO_MOVE, 96)
        self.assertEqual(RecipientType.PRIMARY_RECIPIENT.value, 1)
