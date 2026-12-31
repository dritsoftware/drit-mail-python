"""PST physical structure tests."""

from __future__ import annotations

from drit_mail.pst._format import (
    BlockTrailer,
)


def test_Unicode4KBlockTrailer_Test() -> None:
    value = BlockTrailer(1, 2, 3, 4, 8, trailer_size=24)
    assert value.size == 24


def test_Unicode4KBlockTrailer_Write_Read() -> None:
    value = BlockTrailer(1, 2, 3, 4, 8, trailer_size=24)
    assert BlockTrailer.from_bytes(value.to_bytes(), 8, 24) == value
