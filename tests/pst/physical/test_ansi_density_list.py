"""PST physical structure tests."""

from __future__ import annotations

from drit_mail.pst._format import (
    DensityList,
    DensityListPageEntry,
)


def test_AnsiDensityList_Write_Read() -> None:
    value = DensityList(current_page=3, flags=1, entries=[DensityListPageEntry(4, 4), DensityListPageEntry(5, 5)])
    restored = DensityList.from_bytes(value.to_bytes())
    assert (restored.flags, restored.current_page, [entry.value for entry in restored.entries]) == (
        1,
        3,
        [4 | 4 << 20, 5 | 5 << 20],
    )
