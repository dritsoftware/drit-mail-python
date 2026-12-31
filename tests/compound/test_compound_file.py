from __future__ import annotations

import struct
import unittest

from drit_mail.compound import (
    CompoundChainError,
    CompoundFile,
    CompoundFormatError,
    CompoundValidationError,
)


class CompoundFileTests(unittest.TestCase):
    def test_header_is_strict_and_uses_512_byte_sectors(self) -> None:
        value = CompoundFile.create().to_bytes()
        self.assertEqual(value[:8], b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1")
        self.assertEqual(struct.unpack_from("<H", value, 26)[0], 3)
        self.assertEqual(struct.unpack_from("<H", value, 30)[0], 9)
        self.assertEqual(struct.unpack_from("<H", value, 32)[0], 6)
        self.assertEqual(len(value) % 512, 0)

        broken = bytearray(value)
        broken[30:32] = struct.pack("<H", 10)
        with self.assertRaises(CompoundFormatError):
            CompoundFile.from_bytes(broken)

    def test_create_save_reload_and_mutate(self) -> None:
        compound = CompoundFile.create()
        compound.create_stream("Subject", b"hello")
        stream = compound.ensure_storage("Message/Headers").create_stream("Raw", b"a")
        stream.append(b"bc")
        encoded = compound.save()
        self.assertIsInstance(encoded, bytes)

        restored = CompoundFile.from_bytes(encoded)
        self.assertEqual(restored.get_stream("subject").read(), b"hello")
        self.assertEqual(restored.get_stream("Message/Headers/Raw").read(), b"abc")
        self.assertTrue(restored.remove_stream("Message/Headers/Raw"))
        self.assertTrue(restored.remove_storage("Message"))

    def test_nested_storage_and_case_insensitive_lookup(self) -> None:
        compound = CompoundFile.create()
        compound.ensure_storage("A/B/C").create_stream("value", b"nested")
        self.assertIsNotNone(compound.get_storage("a/b"))
        self.assertEqual(compound.get_stream("A/B/C/VALUE").read(), b"nested")

    def test_mini_and_regular_streams_round_trip(self) -> None:
        compound = CompoundFile.create()
        compound.create_stream("mini", b"m" * 4095)
        compound.create_stream("regular", bytes(range(256)) * 40)
        encoded = compound.to_bytes()
        restored = CompoundFile.from_bytes(encoded)
        self.assertEqual(restored.get_stream("mini").size, 4095)
        self.assertEqual(restored.get_stream("regular").read(), bytes(range(256)) * 40)

    def test_deterministic_output_is_independent_of_insertion_order(self) -> None:
        first = CompoundFile.create()
        first.create_stream("z", b"z")
        first.create_stream("a", b"a")
        first.ensure_storage("box").create_stream("two", b"2")

        second = CompoundFile.create()
        second.ensure_storage("box").create_stream("two", b"2")
        second.create_stream("a", b"a")
        second.create_stream("z", b"z")
        self.assertEqual(first.to_bytes(), second.to_bytes())

    def test_range_reads_and_validation(self) -> None:
        compound = CompoundFile.create()
        stream = compound.create_stream("data", b"0123456789")
        self.assertEqual(stream.read_range(2, 4), b"2345")
        self.assertEqual(stream.read_range(8), b"89")
        self.assertTrue(compound.validate().valid)
        with self.assertRaises(ValueError):
            stream.read_range(-1)
        with self.assertRaises(ValueError):
            stream.read_range(11)
        with self.assertRaises(CompoundValidationError):
            compound.create_stream("DATA", b"duplicate")

    def test_truncated_and_malformed_input_reports_explicit_errors(self) -> None:
        with self.assertRaises(CompoundFormatError):
            CompoundFile.from_bytes(b"\0" * 511)
        encoded = CompoundFile.create().to_bytes()
        with self.assertRaises(CompoundChainError):
            CompoundFile.from_bytes(encoded[:-512])


if __name__ == "__main__":
    unittest.main()
