from __future__ import annotations

import unittest

from drit_mail.pst._format import PstFormat, PstHeader, PstReader, PstWriter


class AnsiHeaderTests(unittest.TestCase):
    def test_Write_Read(self) -> None:
        writer = PstWriter.create(PstFormat.ANSI)
        raw = writer.to_bytes()
        parsed = PstHeader.from_bytes(raw)
        self.assertEqual(PstFormat.ANSI, parsed.format)
        self.assertEqual(len(raw), parsed.root["file_eof"])


class AnsiBlockTrailerTests(unittest.TestCase):
    def test_Write_Read(self) -> None:
        writer = PstWriter.create(PstFormat.ANSI)
        writer.allocate_block(b"ansi")
        raw = writer.to_bytes()
        reader = PstReader.from_bytes(raw)
        self.assertEqual((), reader.diagnostics())

    def test_Test(self) -> None:
        self.assertEqual(PstFormat.ANSI, PstWriter.create(PstFormat.ANSI).format)


class AnsiPAGETRAILERTests(unittest.TestCase):
    def test_Write_Read(self) -> None:
        writer = PstWriter.create(PstFormat.ANSI)
        writer.allocate_block(b"page")
        raw = writer.to_bytes()
        reader = PstReader.from_bytes(raw)
        self.assertEqual((), reader.diagnostics())


class AnsiNodeDatabaseTests(unittest.TestCase):
    def test_Write_Read(self) -> None:
        writer = PstWriter.create(PstFormat.ANSI)
        bid = writer.allocate_block(b"node")
        writer.add_nbt_entry(0x00000042, bid)
        reader = PstReader.from_bytes(writer.to_bytes())
        self.assertEqual(bid, reader.nbt_entries()[0].block_id)


class AllocatorStructuralSmokeTests(unittest.TestCase):
    def test_all_supported_variants_write_and_reload(self) -> None:
        for variant in PstFormat:
            with self.subTest(format=variant):
                raw = PstWriter.create(variant).to_bytes()
                self.assertEqual(variant, PstReader.from_bytes(raw).header.format)


if __name__ == "__main__":
    unittest.main()
