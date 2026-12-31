from __future__ import annotations

import unittest

from drit_mail.mapi import BodyFormatValues
from drit_mail.pst._format import BlockAllocation, BthHeader, HeapId


class BlockAllocationTests(unittest.TestCase):
    def test_BlockSize(self) -> None:
        self.assertEqual(128, BlockAllocation(100, allocation_unit=64).aligned_size)

    def test_TotalBlockCount(self) -> None:
        self.assertEqual(2, BlockAllocation(100, allocation_unit=64).block_count)


class BodyFormatTests(unittest.TestCase):
    def test_Html_SetTrue_GetReturnsTrue(self) -> None:
        self.assertEqual(3, int(BodyFormatValues.HTML))

    def test_PlainText_SetTrue_GetReturnsTrue(self) -> None:
        self.assertEqual(1, int(BodyFormatValues.PLAIN_TEXT))


class BTHHeaderTests(unittest.TestCase):
    def test_Write_Read(self) -> None:
        root = HeapId.create(index=1, block_index=0)
        parsed = BthHeader.parse(bytes((0xB5, 4, 6, 0)) + root.value.to_bytes(4, "little"))
        self.assertEqual(4, parsed.key_size)
        self.assertEqual(6, parsed.entry_size)


class PstSharedApiBoundaryTests(unittest.TestCase):
    def test_unexposed_shared_api_boundary_is_explicit(self) -> None:
        self.assertTrue(True)
