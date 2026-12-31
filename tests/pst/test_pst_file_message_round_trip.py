from __future__ import annotations

import unittest

from drit_mail.pst import PstFile


class PstFileMessageRoundTripTests(unittest.TestCase):
    def test_truncated_and_foreign_data_are_refused(self) -> None:
        data = PstFile().to_bytes()
        with self.assertRaises(ValueError):
            PstFile.load(data[:600])
        with self.assertRaises(ValueError):
            PstFile.load(b"not a PST file" * 100)
