"""PST physical structure tests."""

from __future__ import annotations

from drit_mail.pst._format import (
    HeapId,
)


def test_HeapID_Construct() -> None:
    assert HeapId.create(1, 0).value == 32


def test_HeapID_F80() -> None:
    value = HeapId(3968)
    assert (value.type, value.index, value.block_index) == (0, 124, 0)


def test_HeapID_GetBlockIndex() -> None:
    assert [HeapId(value).block_index for value in (65535, 4294967295 - 65535, 4294967295)] == [0, 65535, 65535]


def test_HeapID_GetHeapIndex() -> None:
    assert [HeapId(value).index for value in (32, 96, 4294967295, 131040)] == [1, 3, 2047, 2047]


def test_HeapID_GetHidType() -> None:
    assert [HeapId(value).type for value in (1, 16, 31, 4294967295)] == [1, 16, 31, 31]


def test_HeapID_SetHeapIndex() -> None:
    assert [HeapId.create(index, 0).value for index in (1, 3, 2047)] == [32, 96, 65504]


def test_HeapID_Type_Index_BlockIndex_32() -> None:
    value = HeapId(32)
    assert (value.type, value.index, value.block_index) == (0, 1, 0)


def test_HeapID_Type_Index_BlockIndex_96() -> None:
    value = HeapId(96)
    assert (value.type, value.index, value.block_index) == (0, 3, 0)
