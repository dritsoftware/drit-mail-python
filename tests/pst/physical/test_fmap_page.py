"""PST physical structure tests."""

from __future__ import annotations

from drit_mail.pst._format import (
    FMapPage,
)


def test_FMap_Set_Get_Header() -> None:
    page = FMapPage()
    page.set(3, 12)
    assert page.get(3) == 12


def test_FMap_Set_Get_One_Page() -> None:
    page = FMapPage()
    page.set(0, 7)
    restored = FMapPage.from_bytes(page.to_bytes())
    assert restored.get(0) == 7
