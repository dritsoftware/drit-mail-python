"""PST physical structure tests."""

from __future__ import annotations

from drit_mail.pst._format import (
    DensityListPageEntry,
)


def test_DensityListPageEntry_Construct() -> None:
    entry = DensityListPageEntry(0, 0)
    entry.page_number = 1
    entry.free_slots = 2
    assert (entry.page_number, entry.free_slots) == (1, 2)
