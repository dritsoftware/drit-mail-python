from __future__ import annotations

import unittest

from drit_mail.pst._format import NameId


class NAMEIDTests(unittest.TestCase):
    def test_BucketCount(self) -> None:
        value = NameId(0x20, True, 2, 9)
        self.assertEqual(value.bucket, ((0x20 ^ ((2 << 1) | 1)) % 251))

    def test_Write_Read_N_false(self) -> None:
        value = NameId(0x12345678, False, 7, 3)
        self.assertEqual(NameId.parse(value.to_bytes()), value)

    def test_Write_Read_N_true(self) -> None:
        value = NameId(0x12345678, True, 7, 3)
        self.assertEqual(NameId.parse(value.to_bytes()), value)


if __name__ == "__main__":
    unittest.main()
