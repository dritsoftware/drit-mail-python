"""PST physical structure tests."""

from __future__ import annotations

from drit_mail.pst._format import (
    FMapPage,
)


def test_UnicodeFMapPage_SingleBlockAllocations() -> None:
    page = FMapPage()
    page.set(0, 1)
    page.set(496 - 1, 2)
    assert page.get(0) == 1 and page.get(495) == 2


def test_UnicodeFMapPage_Write_Read() -> None:
    page = FMapPage()
    page.set(10, 99)
    assert FMapPage.from_bytes(page.to_bytes()).get(10) == 99
