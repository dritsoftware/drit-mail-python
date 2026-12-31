"""PST physical structure tests."""

from __future__ import annotations

from drit_mail.pst._format import (
    PageTrailer,
)


def test_UnicodePAGETRAILER_Test() -> None:
    value = PageTrailer(1, 1, 2, 3, 4, 8)
    assert value.to_bytes()[:2] == bytes([1, 1])


def test_UnicodePAGETRAILER_Write_Read() -> None:
    value = PageTrailer(1, 1, 2, 3, 4, 8)
    restored = PageTrailer.from_bytes(value.to_bytes(), 8)
    assert (restored.page_type, restored.page_type_repeat, restored.signature, restored.crc, restored.block_id) == (
        1,
        1,
        2,
        3,
        4,
    )
