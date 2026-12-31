"""The key of an index-page entry is the smallest key of the page it points to (so that a lookup finds the leaf)."""

from __future__ import annotations

from drit_mail.pst import PstFile, PstMessage
from drit_mail.pst._format import PstReader


def _store_with_many_blocks() -> bytes:
    store = PstFile()
    folder = store.add_folder("Inbox")
    for number in range(30):
        folder.add_message(PstMessage(f"Message {number}", "body"))
    return store.to_bytes()


def test_bbt_index_entries_hold_the_first_block_id_of_their_child_page() -> None:
    reader = PstReader(_store_with_many_blocks())
    root = reader.header.root
    _, entries = reader.read_bbt_intermediate_page(
        root["bbt_position"] if isinstance(root, dict) else root.bbt_position
    )
    assert len(entries) > 1
    for entry in entries:
        _, leaf = reader.read_bbt_page(entry.child_position)
        assert entry.key == leaf[0].reference.block_id


def test_every_block_is_found_through_the_index_pages() -> None:
    reader = PstReader(_store_with_many_blocks())
    root = reader.header.root
    position = root["bbt_position"] if isinstance(root, dict) else root.bbt_position
    _, entries = reader.read_bbt_intermediate_page(position)
    found = set()
    for block in reader.bbt_entries():
        wanted = block.reference.block_id
        child = [entry for entry in entries if entry.key <= wanted][-1]
        _, leaf = reader.read_bbt_page(child.child_position)
        found.add(wanted in {item.reference.block_id for item in leaf})
    assert found == {True}
