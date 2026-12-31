"""PST physical structure tests."""

from __future__ import annotations

from drit_mail.pst._format import (
    DensityList,
    DensityListPageEntry,
)


def test_UnicodeDensityList_Write_Read() -> None:
    value = DensityList(current_page=3, flags=1, entries=[DensityListPageEntry(4, 4), DensityListPageEntry(5, 5)])
    restored = DensityList.from_bytes(value.to_bytes())
    assert len(restored.entries) == 2 and restored.entries[1].page_number == 5
