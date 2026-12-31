"""PST physical structure tests."""

from __future__ import annotations

from drit_mail.pst._format import (
    PMapPage,
)


def test_UnicodePMapPage_OffsetAllocations() -> None:
    page = PMapPage()
    page.set_allocated(68)
    assert page.is_allocated(68)


def test_UnicodePMapPage_SinglePageAllocations() -> None:
    page = PMapPage()
    page.set_allocated(0)
    page.set_allocated(1)
    assert page.is_allocated(0) and page.is_allocated(1)


def test_UnicodePMapPage_Write_Read() -> None:
    page = PMapPage()
    page.set_allocated(0)
    restored = PMapPage.from_bytes(page.to_bytes())
    assert restored.is_allocated(0)
