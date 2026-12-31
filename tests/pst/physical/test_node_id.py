"""PST physical structure tests."""

from __future__ import annotations

from drit_mail.pst._format import (
    NidType,
    NodeId,
)


def test_NodeID_Create() -> None:
    node = NodeId.create(NidType.INTERNAL, 1)
    assert (node.value, node.nid_type, node.nid_index) == (33, NidType.INTERNAL, 1)


def test_NodeID_NidType_NidIndex() -> None:
    node = NodeId.create(NidType.INTERNAL, 1)
    assert (node.value, node.nid_type, node.nid_index) == (33, NidType.INTERNAL, 1)


def test_NodeID_Normal_Folder() -> None:
    node = NodeId.create(NidType.NORMAL_FOLDER, 1025)
    assert node.value == 32802


def test_NodeID_Normal_Message() -> None:
    node = NodeId.create(NidType.NORMAL_MESSAGE, 65536)
    assert node.value == 2097156
    assert NodeId(2097188).nid_index == 65537


def test_NodeID_SLBlock() -> None:
    assert NodeId(1649).nid_index == 51
    assert NodeId(1682).nid_index == 52
    assert NodeId(32933).nid_index == 1029
    assert NodeId(32831).nid_index == 1025
    assert NodeId(32863).nid_index == 1026


def test_NodeID_SpecialInternalNids() -> None:
    node = NodeId(301)
    assert (node.nid_type, node.nid_index) == (NidType.HIERARCHY_TABLE, 9)


def test_NodeID_Value_0x400() -> None:
    node = NodeId(1024)
    assert (node.nid_type, node.nid_index) == (NidType.HID, 32)
