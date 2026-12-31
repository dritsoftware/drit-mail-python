from __future__ import annotations

import struct

import pytest

from drit_mail.pst import (
    AndRestriction,
    ContentMatch,
    ContentRestriction,
    NotRestriction,
    OrRestriction,
    PropertyRestriction,
    PstFile,
    PstMessage,
    SearchFolder,
)
from drit_mail.pst._format import HeapId, HeapOnNode, NidType, NodeId, PstReader
from drit_mail.pst.search import (
    SUD,
    SUD_MSG_ADD_MOD_DEL,
    SUD_MSG_MOV,
    SUD_SRCH_ADD_DEL,
    FalseRestriction,
    RestrictionOperator,
    SearchDescriptorError,
    SUDFlags,
    SUDType,
    TrueRestriction,
)


def _messages() -> tuple[PstMessage, PstMessage, PstMessage]:
    first = PstMessage("Alpha", "Project status")
    first.set_property("Importance", 2)
    second = PstMessage("Beta", "Unrelated")
    second.set_property("Importance", 1)
    third = PstMessage("alpha follow-up", "project review")
    third.set_property("Importance", 2)
    return first, second, third


def test_restrictions_match_property_content_and_boolean_forms() -> None:
    first, second, third = _messages()
    equal = PropertyRestriction("Importance", 2)
    content = ContentRestriction("Subject", "alpha", ContentMatch.PREFIX)
    combined = AndRestriction((equal, content))
    assert equal.matches(first)
    assert not equal.matches(second)
    assert content.matches(first)
    assert content.matches(third)
    assert combined.matches(first)
    assert combined.matches(third)
    assert not combined.matches(second)
    assert OrRestriction((FalseRestriction(), equal)).matches(first)
    assert NotRestriction(FalseRestriction()).matches(second)
    assert TrueRestriction().matches(second)


def test_restriction_serialization_is_deterministic_and_rejects_bad_forms() -> None:
    restriction = AndRestriction(
        (
            PropertyRestriction("Importance", 2, RestrictionOperator.GREATER_THAN_OR_EQUAL),
            ContentRestriction("Body", "project"),
        )
    )
    raw = restriction.to_bytes()
    assert raw == restriction.to_bytes()
    assert type(restriction).from_bytes(raw).to_dict() == restriction.to_dict()
    with pytest.raises(SearchDescriptorError, match="unsupported restriction"):
        type(restriction).from_bytes(b"not-a-restriction")
    with pytest.raises(SearchDescriptorError, match="requires members"):
        type(restriction).from_dict({"kind": "and", "members": []})


def test_sud_round_trip_and_descriptor_validation() -> None:
    records = (
        SUD(SUDFlags.SUDF_SEARCH_RESTART, SUDType.SUDT_MSG_ADD, SUD_MSG_ADD_MOD_DEL(2, 4)),
        SUD(SUDFlags(0), SUDType.SUDT_MSG_MOV, SUD_MSG_MOV(3, 4, 2)),
        SUD(SUDFlags.SUDF_SRCH_DONE, SUDType.SUDT_SRCH_ADD, SUD_SRCH_ADD_DEL(9)),
    )
    for record in records:
        parsed = SUD.parse(record.serialize())
        assert parsed == record
        assert parsed.w_flags == record.flags
        assert parsed.sud_data == record.payload
    with pytest.raises(SearchDescriptorError, match="exactly 8 bytes"):
        SUD.parse(struct.pack("<HHI", 0, int(SUDType.SUDT_MSG_ADD), 1))
    with pytest.raises(SearchDescriptorError, match="reserved"):
        SUD.parse(struct.pack("<HHII", 0, int(SUDType.SUDT_SRCH_MOD), 4, 1))
    with pytest.raises(SearchDescriptorError, match="unsupported SUD"):
        SUD.parse(struct.pack("<HH", 0, 0xFFFF))


def test_search_folder_results_are_model_ordered_and_materializable() -> None:
    first, second, third = _messages()
    source = PstFile().root
    source.add_message(first)
    source.add_message(second)
    source.add_message(third)
    search = SearchFolder(
        "Project",
        restriction=ContentRestriction("Body", "project"),
        source_folders=[source],
    )
    assert [message.subject for message in search.refresh().messages] == [
        "Alpha",
        "alpha follow-up",
    ]
    assert [message.subject for message in search.materialize()] == ["Alpha", "alpha follow-up"]
    assert [row.row_id for row in search.contents_table] == [1, 2]


def test_search_folder_metadata_persists_in_supported_real_schema() -> None:
    pst = PstFile()
    inbox = pst.add_folder("Inbox")
    inbox.add_message(PstMessage("match", "needle"))
    inbox.add_message(PstMessage("miss", "other"))
    search = SearchFolder("Matches", restriction=ContentRestriction("Body", "needle"), source_folders=[inbox])
    pst.root.add_folder(search)
    raw = pst.to_bytes()
    entries = PstReader(raw).nbt_entries()
    assert any(NodeId(entry.nid).nid_type is NidType.SEARCH_FOLDER for entry in entries)
    loaded = PstFile.load(raw)
    loaded_search = loaded.root.subfolders[1]
    assert isinstance(loaded_search, SearchFolder)
    assert loaded_search.restriction.to_dict() == search.restriction.to_dict()
    assert [message.subject for message in loaded_search.search_results] == ["match"]
    search_nid = loaded._real_store.folder_nids[id(loaded_search)]
    assert NodeId(search_nid).nid_type is NidType.SEARCH_FOLDER
    assert any(NodeId(nid).nid_type is NidType.SEARCH_CONTENTS_TABLE for nid in loaded._real_store.table_nids)


def test_search_persistence_rejects_malformed_restriction_descriptor() -> None:
    with pytest.raises(SearchDescriptorError, match="unsupported restriction"):
        SearchFolder("Empty", properties={"SearchRestriction": b"bad"})


def _store_with_search_folder(*, recursive_child: bool = False) -> tuple[bytes, PstFile]:
    pst = PstFile()
    inbox = pst.add_folder("Inbox")
    inbox.add_message(PstMessage("match", "needle"))
    inbox.add_message(PstMessage("miss", "other"))
    if recursive_child:
        inbox.add_folder("Archive").add_message(PstMessage("deep match", "needle"))
    search = SearchFolder("Matches", restriction=ContentRestriction("Body", "needle"), source_folders=[inbox])
    pst.root.add_folder(search)
    return pst.to_bytes(), pst


def test_a_search_folder_is_written_with_the_nodes_outlook_uses_for_a_search() -> None:
    raw, _ = _store_with_search_folder()
    kinds = [NodeId(entry.nid).nid_type for entry in PstReader(raw).nbt_entries()]
    index = next(
        NodeId(entry.nid).nid_index
        for entry in PstReader(raw).nbt_entries()
        if NodeId(entry.nid).nid_type is NidType.SEARCH_FOLDER
    )
    nids = {entry.nid: entry for entry in PstReader(raw).nbt_entries()}
    for kind in (
        NidType.SEARCH_FOLDER,
        NidType.SEARCH_CONTENTS_TABLE,
        NidType.SEARCH_CRITERIA_OBJECT,
        NidType.SEARCH_UPDATE_QUEUE,
    ):
        assert int(NodeId.create(kind, index)) in nids
    # an Outlook search folder has no hierarchy, contents or associated-contents table of its own
    for kind in (NidType.HIERARCHY_TABLE, NidType.CONTENTS_TABLE, NidType.ASSOC_CONTENTS_TABLE):
        assert int(NodeId.create(kind, index)) not in nids
    assert nids[int(NodeId.create(NidType.SEARCH_UPDATE_QUEUE, index))].block_id == 0
    assert kinds.count(NidType.SEARCH_FOLDER) == 1


def test_the_criteria_of_a_search_folder_list_its_sources_and_the_folders_below_them() -> None:
    raw, _ = _store_with_search_folder(recursive_child=True)
    loaded = PstFile.load(raw)
    search = next(folder for folder in loaded.root.walk() if isinstance(folder, SearchFolder))
    assert [folder.name for folder in search.source_folders] == ["Inbox"]
    assert sorted(message.subject for message in search.search_results) == ["deep match", "match"]
    store = loaded._real_store
    folder_nid = store.folder_nids[id(search)]
    criteria_nid = int(NodeId.create(NidType.SEARCH_CRITERIA_OBJECT, NodeId(folder_nid).nid_index))
    raw_heap = HeapOnNode.parse_blocks(
        tuple(bytes(store.writer.blocks[bid].data) for bid in store.heap.reference(criteria_nid).data_bids)
    )
    criteria = {}
    for record in store.heap.read(criteria_nid).values():
        if record.property_type == 0x0003:
            criteria[record.property_id] = struct.unpack("<i", record.value_or_hnid[:4])[0]
        else:
            hid = int.from_bytes(record.value_or_hnid[:4], "little")
            criteria[record.property_id] = raw_heap.allocation_for_hid(HeapId(hid))

    def nids(property_id: int) -> list[int]:
        value = criteria[property_id]
        return [struct.unpack_from("<I", value, offset)[0] for offset in range(0, len(value), 4)]

    inbox = search.source_folders[0]
    inbox_nid = store.folder_nids[id(inbox)]
    assert nids(0x6609) == [inbox_nid]
    assert nids(0x660A) == [inbox_nid, store.folder_nids[id(inbox.subfolders[0])]]
    assert criteria[0x660B] & 0x04  # SEARCH_RECURSIVE


def test_a_search_folder_with_messages_of_its_own_is_refused() -> None:
    from drit_mail.pst.spec_store import SpecStoreError

    pst = PstFile()
    search = SearchFolder("Matches", restriction=TrueRestriction(), source_folders=[pst.root])
    search.add_message(PstMessage("own", "x"))
    pst.root.add_folder(search)
    with pytest.raises(SpecStoreError, match="holds no messages"):
        pst.to_bytes()


def test_a_search_folder_survives_a_second_write_with_restriction_sources_and_results() -> None:
    raw, _ = _store_with_search_folder()
    again = PstFile.load(PstFile.load(raw).to_bytes())
    search = next(folder for folder in again.root.walk() if isinstance(folder, SearchFolder))
    assert search.restriction.to_dict() == ContentRestriction("Body", "needle").to_dict()
    assert [folder.name for folder in search.source_folders] == ["Inbox"]
    assert [message.subject for message in search.search_results] == ["match"]
