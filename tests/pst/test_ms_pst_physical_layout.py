"""The physical layout of a written PST follows [MS-PST]: fixed map pages, node counters, subject marker."""

from __future__ import annotations

import struct

from drit_mail.mapi import MapiAttachment, MapiRecipient
from drit_mail.pst import PstFile, PstMessage
from drit_mail.pst._format import PstReader
from drit_mail.pst.real import _plain_subject


def _page_trailer(raw: bytes, position: int) -> tuple[int, int, int]:
    """``(page type, repeated type, bid)`` of the 512-byte page at ``position`` (Unicode trailer)."""
    page_type, repeated = raw[position + 496], raw[position + 497]
    (bid,) = struct.unpack_from("<Q", raw, position + 504)
    return page_type, repeated, bid


def _store_with_attachment() -> bytes:
    store = PstFile()
    folder = store.add_folder("Inbox")
    message = folder.add_message(PstMessage("Status", "body"))
    message.add_recipient(MapiRecipient("to@example.test", "To", 1))
    attachment = MapiAttachment()
    attachment.attach_long_filename = "payload.bin"
    attachment.attach_method = 1
    attachment.attach_data_binary = bytes(range(251)) * 40
    message.add_attachment(attachment)
    return store.to_bytes()


def test_first_allocation_map_page_is_at_0x4400_and_first_page_map_at_0x4600() -> None:
    raw = _store_with_attachment()

    assert _page_trailer(raw, 0x4400) == (0x84, 0x84, 0x4400)
    assert _page_trailer(raw, 0x4600) == (0x83, 0x83, 0x4600)
    assert raw[0x4600 : 0x4600 + 496] == b"\xff" * 496
    assert PstReader(raw).header.root["pmap_free"] == 0


def test_the_allocation_map_marks_its_own_page_the_page_map_and_the_index_pages() -> None:
    raw = _store_with_attachment()
    reader = PstReader(raw)
    amap = reader.read_amap_pages()[0]

    def allocated(position: int) -> bool:
        return amap.is_allocated((position - 0x4400) // 64)

    assert allocated(0x4400) and allocated(0x4600)
    root = reader.header.root
    assert allocated(root["bbt_position"]) and allocated(root["nbt_position"])
    # a bitmap page holds 496 bytes: one page covers 0x3E000 bytes
    assert len(amap.bits) == 496


def test_the_header_counts_every_node_and_subnode_id_in_use() -> None:
    raw = _store_with_attachment()
    reader = PstReader(raw)
    counters = reader.header.nid_counters

    for entry in reader.nbt_entries():
        assert counters[entry.nid & 0x1F] > entry.nid >> 5
    # the attachment and its table are subnodes of the message, not nodes of the tree
    assert counters[0x05] > 0
    assert counters[0x1F] > 0x100


def test_a_subject_with_the_outlook_marker_is_read_without_it() -> None:
    assert _plain_subject("\u0001\u0001Status") == "Status"
    assert _plain_subject("\u0001\u0005RE: Status") == "RE: Status"
    assert _plain_subject("Status") == "Status"
    assert _plain_subject("\u0001") == "\u0001"


def _ansi_store() -> bytes:
    store = PstFile(format="ansi")
    folder = store.add_folder("Inbox")
    message = folder.add_message(PstMessage("Status", "body"))
    message.add_recipient(MapiRecipient("to@example.test", "To", 1))
    attachment = MapiAttachment()
    attachment.attach_long_filename = "payload.bin"
    attachment.attach_method = 1
    attachment.attach_data_binary = bytes(range(251)) * 20
    message.add_attachment(attachment)
    return store.to_bytes()


def test_an_ansi_block_trailer_has_the_block_id_before_the_crc() -> None:
    from drit_mail.pst._format import crc32

    raw = _ansi_store()
    reader = PstReader(raw)
    entry = next(iter(reader.bbt_entries()))
    unit = 64
    end = entry.reference.position + (entry.size + 12 + unit - 1) // unit * unit
    cb, signature, bid, crc = struct.unpack_from("<HHII", raw, end - 12)

    assert (cb, bid) == (entry.size, entry.reference.block_id)
    assert crc == crc32(raw[entry.reference.position : entry.reference.position + entry.size])
    assert reader.diagnostics() == ()


def test_an_ansi_page_trailer_has_the_page_id_before_the_crc() -> None:
    raw = _ansi_store()
    reader = PstReader(raw)
    position = reader.header.root["bbt_position"]
    page_type, repeated, _signature, bid, _crc = struct.unpack_from("<BBHII", raw, position + 500)

    assert page_type == repeated == 0x80
    assert bid == reader.header.root["bbt_bid"]


def test_an_ansi_subnode_block_has_a_four_byte_header() -> None:
    raw = _ansi_store()
    reader = PstReader(raw)
    message = next(entry for entry in reader.nbt_entries() if entry.nid & 0x1F == 0x04)
    sub_bid = message.subnode_block_id
    block = next(item for item in reader.bbt_entries() if item.reference.block_id == sub_bid)
    payload = raw[block.reference.position : block.reference.position + block.size]
    block_type, level, count = struct.unpack_from("<BBH", payload)

    assert (block_type, level) == (2, 0)
    assert len(payload) == 4 + count * 12  # entries of nid, data bid, sub bid (4 bytes each)


def test_the_allocation_map_of_an_ansi_file_marks_the_pages_of_the_file() -> None:
    raw = _ansi_store()
    reader = PstReader(raw)
    amap = reader.read_amap_pages()[0]
    position = reader.header.root["bbt_position"]

    assert amap.is_allocated((position - 0x4400) // 64)
    assert amap.is_allocated(0)


def test_the_xblocks_below_an_xxblock_are_counted_as_referenced_once() -> None:
    store = PstFile()
    folder = store.add_folder("Inbox")
    message = folder.add_message(PstMessage("Large", "body"))
    attachment = MapiAttachment()
    attachment.attach_long_filename = "huge.bin"
    attachment.attach_method = 1
    attachment.attach_data_binary = bytes(20_000_000)  # more than one XBLOCK of 8176-byte blocks holds
    message.add_attachment(attachment)
    reader = PstReader(store.to_bytes())

    internal = [entry for entry in reader.bbt_entries() if entry.reference.block_id & 2]
    assert len(internal) >= 4
    # Outlook stores "referenced once" as a count of two
    assert all(entry.reference_count == 2 for entry in internal)


def test_items_without_a_class_get_the_class_of_their_kind_and_the_flags_of_a_read_message() -> None:
    from drit_mail.pst.core import PstAppointment, PstTask

    store = PstFile()
    folder = store.add_folder("Items")
    appointment = PstAppointment()
    appointment.subject = "Review"
    folder.add_message(appointment)
    task = PstTask()
    task.subject = "Report"
    folder.add_message(task)
    with_attachment = folder.add_message(PstMessage("Mail", "body"))
    attachment = MapiAttachment()
    attachment.attach_long_filename = "a.bin"
    attachment.attach_method = 1
    attachment.attach_data_binary = b"data"
    with_attachment.add_attachment(attachment)
    plain = folder.add_message(PstMessage("Plain", "body"))

    restored = PstFile.load(store.to_bytes())
    first, second, third, fourth = restored.root.subfolders[0].messages

    assert [item.message_class for item in (first, second, third)] == ["IPM.Appointment", "IPM.Task", "IPM.Note"]
    assert type(first).__name__ == "PstAppointment" and type(second).__name__ == "PstTask"
    assert third.get_property("MessageFlags") == 0x11  # read, has attachments
    assert fourth.get_property("MessageFlags") == 0x01
    assert plain.message_class in (None, "IPM.Note")  # the model that was written is not changed


def test_a_subnode_reference_with_the_reserved_block_id_bit_set_still_finds_its_block() -> None:
    from drit_mail.pst._format.core import PstWriter

    raw = _store_with_attachment()
    writer = PstWriter.from_bytes(raw)
    message = next(entry for entry in writer.nbt_entries if entry.nid & 0x1F == 0x04)
    block = writer.blocks[message.subnode_block_id]
    (count,) = struct.unpack_from("<H", block.data, 2)
    for index in range(count):
        offset = 8 + index * 24
        data_bid, sub_bid = struct.unpack_from("<QQ", block.data, offset + 8)
        struct.pack_into("<QQ", block.data, offset + 8, data_bid | 1, sub_bid | 1 if sub_bid else 0)

    restored = PstFile.load(writer.to_bytes())
    attachment = restored.root.subfolders[0].messages[0].attachments[0]

    assert attachment.attach_data_binary == bytes(range(251)) * 40
    assert len(restored.root.subfolders[0].messages[0].recipients) == 1


def test_a_message_with_hundreds_of_attachments_keeps_all_of_them() -> None:
    store = PstFile()
    message = store.add_folder("Inbox").add_message(PstMessage("Many", "body"))
    for number in range(400):  # more subnodes than one SLBLOCK holds: the message gets an SIBLOCK
        attachment = MapiAttachment()
        attachment.attach_long_filename = f"file{number}.bin"
        attachment.attach_method = 1
        attachment.attach_data_binary = bytes([number % 256]) * 10
        message.add_attachment(attachment)
    raw = store.to_bytes()
    reader = PstReader(raw)
    entry = next(item for item in reader.nbt_entries() if item.nid & 0x1F == 0x04)
    block = next(item for item in reader.bbt_entries() if item.reference.block_id == entry.subnode_block_id)
    header = raw[block.reference.position : block.reference.position + 4]

    restored = PstFile.load(raw)
    attachments = restored.root.subfolders[0].messages[0].attachments

    assert header[:2] == b"\x02\x01"  # an SIBLOCK, not an SLBLOCK
    assert [item.attach_long_filename for item in attachments] == [f"file{n}.bin" for n in range(400)]
    assert attachments[399].attach_data_binary == bytes([399 % 256]) * 10
    assert reader.diagnostics() == ()
