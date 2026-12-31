"""PST physical structure tests."""

from __future__ import annotations

from drit_mail.pst._format import (
    PMapPage,
)


def test_PMap_Allocate_Two_Pages() -> None:
    page = PMapPage()
    assert page.allocate(2) == (0, 2)
    assert page.is_allocated(0) and page.is_allocated(1)


def test_PMap_Construct() -> None:
    page = PMapPage()
    assert page.slot_count == 3968 and (not page.is_allocated(0))


def test_PMap_GetAllocatedOffsetPairs() -> None:
    page = PMapPage()
    page.set_allocated(0)
    page.set_allocated(1)
    page.set_allocated(6)
    page.set_allocated(7)
    assert [index for index in range(8) if page.is_allocated(index)] == [0, 1, 6, 7]


def test_PMap_Write_Read_MultiPage_Unicode() -> None:
    page = PMapPage()
    page.set_allocated(3950)
    assert PMapPage.from_bytes(page.to_bytes()).is_allocated(3950)


def test_PMap_Write_Read_Page_Unicode() -> None:
    page = PMapPage()
    page.set_allocated(0)
    page.set_allocated(6)
    restored = PMapPage.from_bytes(page.to_bytes())
    assert restored.is_allocated(0) and restored.is_allocated(6)
