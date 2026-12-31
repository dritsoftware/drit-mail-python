"""PST physical structure tests."""

from __future__ import annotations

from drit_mail.pst._format import (
    PageTrailer,
)


def test_Unicode4kPAGETRAILER_Write_Read() -> None:
    value = PageTrailer(1, 1, 2, 3, 4, 8, trailer_size=24)
    assert PageTrailer.from_bytes(value.to_bytes(), 8, 24) == value
