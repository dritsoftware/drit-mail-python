"""PST physical structure tests."""

from __future__ import annotations

from drit_mail.pst._format import (
    BlockTrailer,
)


def test_UnicodeBlockTrailer_Test() -> None:
    value = BlockTrailer(1, 2, 3, 4, 8)
    assert (value.data_size, value.signature, value.crc, value.block_id) == (1, 2, 3, 4)


def test_UnicodeBlockTrailer_Write_Read() -> None:
    value = BlockTrailer(1, 2, 3, 4, 8)
    restored = BlockTrailer.from_bytes(value.to_bytes(), 8)
    assert (restored.data_size, restored.signature, restored.crc, restored.block_id) == (1, 2, 3, 4)
