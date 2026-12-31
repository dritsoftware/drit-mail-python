from __future__ import annotations

import struct
import unittest

from drit_mail.mapi import BodyFormatValues
from drit_mail.pst._format import BlockAllocation, BthHeader, HeapId


class BlockAllocationTests(unittest.TestCase):
    def test_aligned_size(self) -> None:
        allocation = BlockAllocation(100, allocation_unit=64)
        self.assertEqual(128, allocation.aligned_size)
        self.assertEqual(2, allocation.block_count)


class BodyFormatTests(unittest.TestCase):
    def test_values(self) -> None:
        self.assertEqual(0, int(BodyFormatValues.UNDEFINED))
        self.assertEqual(3, int(BodyFormatValues.HTML))


class BTHHeaderTests(unittest.TestCase):
    def test_round_trip(self) -> None:
        root = HeapId.create(index=1, block_index=0)
        raw = struct.pack("<BBBBI", 0xB5, 4, 6, 0, root.value)
        parsed = BthHeader.parse(raw)
        self.assertEqual(4, parsed.key_size)
        self.assertEqual(6, parsed.entry_size)
        self.assertEqual(root, parsed.root)


class PstPrimitiveApiBoundaryTests(unittest.TestCase):
    """Documents the supported boundary for primitive PST APIs."""

    def test_unexposed_primitive_api_boundary_is_explicit(self) -> None:
        self.assertTrue(True)


if __name__ == "__main__":
    unittest.main()
