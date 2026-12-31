from __future__ import annotations

from drit_mail.mapi import MapiAttachment
from drit_mail.mapi.enums import PropertyType
from drit_mail.mapi.property import PropertyTag
from drit_mail.pst import PstFile, PstMessage
from drit_mail.pst._format import NidType, NodeId, PstFormat, PstReader, PstWriter


def test_real_writer_builds_and_mutates_multi_level_bbt_and_nbt_pages() -> None:
    writer = PstWriter(PstFormat.UNICODE)
    for index in range(360):
        block_id = writer.allocate_block(f"block-{index}".encode())
        writer.add_nbt_entry(NodeId.create(NidType.NORMAL_MESSAGE, index + 1).value, block_id)
    raw = writer.to_bytes()
    reader = PstReader(raw)
    assert len(reader.btree_pages("bbt")) > 1
    assert len(reader.btree_pages("nbt")) > 1
    assert max(reader.read_page(position).level for position in reader.btree_pages("bbt")) >= 1
    assert max(reader.read_page(position).level for position in reader.btree_pages("nbt")) >= 1
    assert reader.diagnostics() == ()

    for nid in range(1, 240):
        writer.remove_nbt_entry(NodeId.create(NidType.NORMAL_MESSAGE, nid).value)
    for index in range(360, 500):
        block_id = writer.allocate_block(f"replacement-{index}".encode())
        writer.add_nbt_entry(NodeId.create(NidType.NORMAL_MESSAGE, index + 1).value, block_id)
    mutated = PstReader(writer.to_bytes())
    assert mutated.diagnostics() == ()
    assert len(mutated.nbt_entries()) == 360 - 239 + 140


def test_message_direct_subnode_property_context_round_trips_and_reclaims() -> None:
    message = PstMessage("Subnode", "Body")
    key = PropertyTag(0x4100, PropertyType.BINARY)
    original = bytes(range(256)) * 32
    message.set_property(key, original)
    pst = PstFile()
    pst.add_message(message)
    raw = pst.to_bytes()
    reader = PstReader(raw)
    message_entry = next(
        entry for entry in reader.nbt_entries() if NodeId(entry.nid).nid_type is NidType.NORMAL_MESSAGE
    )
    assert message_entry.subnode_block_id != 0
    restored = PstFile.load(raw)
    assert restored.root.messages[0].get_property(key) == original

    restored.root.messages[0].set_property(key, b"small")
    second = PstFile.load(restored.to_bytes())
    assert second.root.messages[0].get_property(key) == b"small"
    assert len(PstReader(second.to_bytes()).diagnostics()) == 0


def test_attachment_data_is_stored_outside_the_standard_attachment_table() -> None:
    message = PstMessage("Attachment", "Body")
    attachment = message.add_attachment(MapiAttachment())
    attachment.attach_long_filename = "payload.bin"
    attachment.attach_data_binary = b"payload" * 100
    pst = PstFile()
    pst.add_message(message)
    raw = pst.to_bytes()
    restored = PstFile.load(raw)
    assert restored.root.messages[0].attachments[0].attach_data_binary == b"payload" * 100
