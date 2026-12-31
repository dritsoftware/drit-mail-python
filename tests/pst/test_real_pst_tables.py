from __future__ import annotations

from drit_mail.mapi import MapiAttachment, MapiRecipient
from drit_mail.pst import PstFile, PstMessage
from drit_mail.pst._format import NidType, NodeId, PstReader
from drit_mail.pst.real import PstMessageStoreWriter


def _message_store(pst: PstFile) -> PstMessageStoreWriter:
    return pst._real_store


def test_standard_tables_have_tcinfo_rows_and_nbt_relationships() -> None:
    pst = PstFile()
    inbox = pst.add_folder("Inbox")
    first = inbox.add_message(PstMessage("one", "body"))
    first.add_recipient(MapiRecipient("one@example.test", "One", 1))
    attachment = MapiAttachment()
    attachment.attach_long_filename = "one.txt"
    attachment.attach_data_binary = b"attachment"
    first.add_attachment(attachment)
    inbox.add_message(PstMessage("two", "body two"))

    raw = pst.to_bytes()
    restored = PstFile.load(raw)
    store = _message_store(restored)
    reader = PstReader(raw)
    entries = {entry.nid: entry for entry in reader.nbt_entries()}

    # the root folder and Inbox have the hierarchy, contents and associated contents table
    folder_tables = [
        nid
        for nid in entries
        if NodeId(nid).nid_type in (NidType.HIERARCHY_TABLE, NidType.CONTENTS_TABLE, NidType.ASSOC_CONTENTS_TABLE)
        and not 0x30 <= NodeId(nid).nid_index <= 0x37  # the fixed template nodes of the store
    ]
    assert len(folder_tables) == 6
    assert reader.diagnostics() == ()
    folder_nid = store.folder_nids[id(restored.root.subfolders[0])]
    hierarchy_nid = NodeId.create(NidType.HIERARCHY_TABLE, NodeId(folder_nid).nid_index).value
    hierarchy = store.read_table(hierarchy_nid)
    assert hierarchy.info.signature == 0x7C
    assert hierarchy.info.columns
    assert hierarchy.info.row_size > hierarchy.info.cell_existence_bytes
    assert hierarchy.rows == ()
    contents = store.read_table(NodeId.create(NidType.CONTENTS_TABLE, NodeId(folder_nid).nid_index))
    assert {row.properties["Subject"] for row in contents.rows} == {"one", "two"}
    assert {row.row_id for row in contents.rows} == {
        store.message_nids[id(message)] for message in restored.root.subfolders[0].messages
    }

    message = restored.root.subfolders[0].messages[0]
    message_nid = store.message_nids[id(message)]
    recipient_table = store.read_message_table(message_nid, NidType.RECIPIENT_TABLE)
    assert recipient_table.rows[0].properties["EmailAddress"] == "one@example.test"
    assert message.attachments[0].attach_data_binary == b"attachment"


def test_recipient_and_attachment_tables_use_standard_schemas() -> None:
    pst = PstFile()
    message = pst.add_message(PstMessage("Message", "Body"))
    message.add_recipient(MapiRecipient("one@example.test", "One", 1))
    attachment = MapiAttachment()
    attachment.attach_filename = "one.txt"
    attachment.attach_method = 1
    attachment.attach_size = 4
    attachment.rendering_position = 0
    attachment.attach_data_binary = b"data"
    message.add_attachment(attachment)
    raw = pst.to_bytes()
    store = _message_store(PstFile.load(raw))
    message_nid = store.message_nids[id(store.root.messages[0])]
    recipient_table = store.read_message_table(message_nid, NidType.RECIPIENT_TABLE)
    attachment_table = store.read_message_table(message_nid, NidType.ATTACHMENT_TABLE)
    assert len(recipient_table.columns) == 14
    assert len(attachment_table.columns) == 6
    assert recipient_table.rows[0].properties["EmailAddress"] == "one@example.test"
    assert attachment_table.rows[0].properties["AttachFilename"] == "one.txt"
    assert attachment_table.rows[0].properties["AttachMethod"] == 1
    assert PstFile.load(raw).root.messages[0].attachments[0].attach_data_binary == b"data"


def test_a_changed_message_is_written_again_with_its_new_contents_row() -> None:
    pst = PstFile()
    message = pst.add_message(PstMessage("before", "body"))
    pst.to_bytes()

    message.subject = "after"
    message.body = "changed"
    raw2 = pst.to_bytes()
    after_store = _message_store(PstFile.load(raw2))
    contents_nid = NodeId.create(
        NidType.CONTENTS_TABLE, NodeId(after_store.folder_nids[id(after_store.root)]).nid_index
    ).value

    assert after_store.read_table(contents_nid).rows[0].properties["Subject"] == "after"
    assert PstReader(raw2).diagnostics() == ()


def test_standard_folder_and_contents_schemas_are_complete() -> None:
    pst = PstFile()
    inbox = pst.add_folder("Inbox")
    message = inbox.add_message(PstMessage("Subject", "Body"))
    message.message_flags = 1
    message.importance = 2
    message.sensitivity = 0
    message.display_to = "recipient@example.test"
    raw = pst.to_bytes()
    store = _message_store(PstFile.load(raw))

    hierarchy_nid = NodeId.create(
        NidType.HIERARCHY_TABLE,
        NodeId(store.folder_nids[id(store.root.subfolders[0])]).nid_index,
    ).value
    contents_nid = NodeId.create(
        NidType.CONTENTS_TABLE,
        NodeId(store.folder_nids[id(store.root.subfolders[0])]).nid_index,
    ).value
    hierarchy = store.read_table(hierarchy_nid)
    contents = store.read_table(contents_nid)
    hierarchy_tags = {(column.property_id, column.property_type) for column in hierarchy.columns}
    contents_tags = {(column.property_id, column.property_type) for column in contents.columns}
    assert len(hierarchy.columns) == 13
    assert len(contents.columns) == 28
    assert (0x3001, 0x001F) in hierarchy_tags
    assert (0x3603, 0x0003) in hierarchy_tags
    assert (0x0037, 0x001F) in contents_tags
    assert (0x0E04, 0x001F) in contents_tags
    assert contents.rows[0].properties["Subject"] == "Subject"
    assert contents.rows[0].properties["MessageFlags"] == 1


def test_empty_standard_tables_keep_their_schema() -> None:
    pst = PstFile()
    pst.add_folder("Empty")
    store = _message_store(PstFile.load(pst.to_bytes()))
    folder_nid = store.folder_nids[id(store.root.subfolders[0])]
    for table_type in (
        NidType.HIERARCHY_TABLE,
        NidType.CONTENTS_TABLE,
        NidType.ASSOC_CONTENTS_TABLE,
    ):
        table_nid = NodeId.create(table_type, NodeId(folder_nid).nid_index).value
        table = store.read_table(table_nid)
        assert table.rows == ()
        expected_columns = {
            NidType.HIERARCHY_TABLE: 13,
            NidType.CONTENTS_TABLE: 28,
            NidType.ASSOC_CONTENTS_TABLE: 15,
        }[table_type]
        assert len(table.columns) == expected_columns


def test_folder_and_contents_table_projections_follow_mutations() -> None:
    pst = PstFile()
    inbox = pst.add_folder("Inbox")
    inbox.add_message(PstMessage("First", "Body"))
    raw = pst.to_bytes()
    loaded = PstFile.load(raw)
    loaded_inbox = loaded.root.subfolders[0]
    loaded_inbox.name = "Renamed"
    loaded_inbox.add_folder("Child")
    loaded_inbox.add_message(PstMessage("Second", "Body 2"))
    reread = PstFile.load(loaded.to_bytes())
    store = _message_store(reread)
    folder = reread.root.subfolders[0]
    folder_nid = store.folder_nids[id(folder)]
    hierarchy = store.read_table(NodeId.create(NidType.HIERARCHY_TABLE, NodeId(folder_nid).nid_index))
    contents = store.read_table(NodeId.create(NidType.CONTENTS_TABLE, NodeId(folder_nid).nid_index))
    assert {row.properties["DisplayName"] for row in hierarchy.rows} == {"Child"}
    assert {row.properties["Subject"] for row in contents.rows} == {"First", "Second"}


def test_a_damaged_recipient_table_leaves_the_message_without_recipients() -> None:
    pst = PstFile()
    message = pst.add_message(PstMessage("subject", "body"))
    message.add_recipient(MapiRecipient("one@example.test", "One", 1))
    raw = bytearray(pst.to_bytes())
    store = _message_store(PstFile.load(bytes(raw)))
    nid = store.message_nids[id(store.root.messages[0])]
    entry = next(item for item in store.writer.nbt_entries if item.nid == nid)
    recipient_blocks = store._subnode_tree(entry.subnode_block_id)
    (table_nid, (blocks, _sub)) = next(
        item for item in recipient_blocks.items() if NodeId(item[0]).nid_type == NidType.RECIPIENT_TABLE
    )
    del table_nid
    block = next(bid for bid, stored in store.writer.blocks.items() if bytes(stored.data) == blocks[0])
    damaged = bytearray(store.writer.blocks[block].data)
    damaged[3] = 0xBC  # a property-context client signature, not a table context
    store.writer.write_block(block, bytes(damaged))
    restored = PstFile.load(store.writer.to_bytes())
    assert restored.root.messages[0].subject == "subject"
    assert list(restored.root.messages[0].recipients) == []
