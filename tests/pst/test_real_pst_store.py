from __future__ import annotations

import uuid
from dataclasses import replace

import pytest

from drit_mail.mapi import MapiAttachment, MapiRecipient
from drit_mail.mapi.enums import PropertyType
from drit_mail.mapi.property import NamedProperty, PropertyTag
from drit_mail.pst import PstFile, PstMessage, PstParseError
from drit_mail.pst._format import NidType, NodeId, PstFormat, PstReader, PstWriter


def test_real_pst_persists_hierarchy_messages_and_metadata() -> None:
    pst = PstFile()
    inbox = pst.add_folder("Inbox")
    nested = pst.add_folder("Nested", inbox)
    first = PstMessage("First", "body one")
    first.add_recipient(MapiRecipient("one@example.test", "One", 1))
    attachment = MapiAttachment()
    attachment.attach_long_filename = "note.txt"
    attachment.attach_method = 1
    attachment.attach_size = 12
    first.add_attachment(attachment)
    second = PstMessage("Second", "body two")
    inbox.add_message(first)
    nested.add_message(second)

    raw = pst.to_bytes()
    reader = PstReader(raw)
    entries = reader.nbt_entries()
    assert raw[:4] == b"!BDN"
    assert sum(NodeId(entry.nid).nid_type == NidType.NORMAL_FOLDER for entry in entries) == 3
    assert sum(NodeId(entry.nid).nid_type == NidType.NORMAL_MESSAGE for entry in entries) == 2

    restored = PstFile.load(raw)
    restored_inbox = restored.root.subfolders[0]
    assert restored_inbox.name == "Inbox"
    assert restored_inbox.subfolders[0].name == "Nested"
    assert [message.subject for message in restored_inbox.messages] == ["First"]
    assert restored_inbox.messages[0].body == "body one"
    assert restored_inbox.messages[0].recipients[0].email_address == "one@example.test"
    assert restored_inbox.messages[0].attachments[0].attach_long_filename == "note.txt"
    assert restored_inbox.subfolders[0].messages[0].subject == "Second"


def test_real_pst_read_modify_write_preserves_nids_and_links() -> None:
    pst = PstFile()
    folder = pst.add_folder("Inbox")
    message = folder.add_message(PstMessage("Before", "body"))
    raw = pst.to_bytes()
    loaded = PstFile.load(raw)
    writer = loaded._real_store.writer
    before = {entry.nid: entry.parent_nid for entry in writer.nbt_entries}

    loaded.root.subfolders[0].messages[0].subject = "After"
    loaded.root.subfolders[0].messages[0].body = "changed"
    raw2 = loaded.to_bytes()
    reread = PstFile.load(raw2)
    after_writer = reread._real_store.writer
    after = {entry.nid: entry.parent_nid for entry in after_writer.nbt_entries}
    assert before == after
    assert reread.root.subfolders[0].messages[0].subject == "After"
    assert reread.root.subfolders[0].messages[0].body == "changed"
    assert message.subject == "Before"


def test_a_message_whose_folder_is_missing_is_left_out() -> None:
    pst = PstFile()
    folder = pst.add_folder("Inbox")
    folder.add_message(PstMessage("Subject", "Body"))
    raw = pst.to_bytes()
    writer = PstWriter.from_bytes(raw)
    message_entry = next(entry for entry in writer.nbt_entries if NodeId(entry.nid).nid_type == NidType.NORMAL_MESSAGE)
    writer._nbt[message_entry.nid] = replace(message_entry, parent_nid=NodeId.create(NidType.NORMAL_FOLDER, 999).value)
    restored = PstFile.load(writer.to_bytes())
    assert [message for folder in restored.root.walk() for message in folder.messages] == []


def test_real_pst_rejects_unsupported_properties_and_encodings() -> None:
    named = PstMessage("subject", "body")
    named.set_property(NamedProperty(uuid.UUID(int=1), "Unsupported"), "value")
    named_pst = PstFile()
    named_pst.add_message(named)
    with pytest.raises(PstParseError, match="named properties"):
        named_pst.to_bytes()

    complex_message = PstMessage("subject", "body")
    complex_message.set_property(PropertyTag(0x4210, PropertyType.SERVER_ID), "unsupported")
    complex_pst = PstFile()
    complex_pst.add_message(complex_message)
    with pytest.raises(PstParseError, match="unsupported"):
        complex_pst.to_bytes()

    ansi = PstFile(format=PstFormat.ANSI.value)
    ansi.add_message(PstMessage("東京", "body"))
    with pytest.raises(PstParseError, match="cp1252"):
        ansi.to_bytes()


@pytest.mark.parametrize("format", [PstFormat.ANSI, PstFormat.UNICODE, PstFormat.UNICODE_4K])
def test_real_pst_variant_round_trip(format: PstFormat) -> None:
    pst = PstFile(format=format.value)
    folder = pst.add_folder("Inbox")
    folder.add_message(PstMessage("café", "body"))
    restored = PstFile.load(pst.to_bytes())
    assert restored.root.subfolders[0].name == "Inbox"
    assert restored.root.subfolders[0].messages[0].subject == "café"
