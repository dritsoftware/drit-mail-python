"""What Outlook's repair tool (SCANPST) checks in a store, held here so that it stays true without the tool."""

from __future__ import annotations

import struct
from datetime import UTC, datetime

import pytest

from drit_mail.mapi import MapiAttachment, MapiRecipient
from drit_mail.mapi.enums import PropertyType
from drit_mail.mapi.property import NamedProperty, PropertyTag
from drit_mail.pst import ContentRestriction, PstFile, PstFolder, PstFormat, PstMessage, SearchFolder, templates
from drit_mail.pst._format import HeapId, HeapOnNode, NidType, PstReader, PstWriter, crc32
from drit_mail.pst._format.encryption import permute
from drit_mail.pst._format.ltp_spec import SIDE_HEAP_COLUMNS_4K, read_bth_records
from drit_mail.pst.real import PstMessageStoreWriter
from drit_mail.pst.spec_store import SpecStoreError

VARIANTS = [PstFormat.UNICODE, PstFormat.ANSI, PstFormat.UNICODE_4K]
OLE_DATA = PropertyTag(0x3701, PropertyType.OBJECT)
PS_PUBLIC_STRINGS = "00020329-0000-0000-c000-000000000046"


def _attachment(size: int = 300) -> MapiAttachment:
    item = MapiAttachment()
    item.attach_filename = "data.bin"
    item.attach_data_binary = bytes(index % 251 for index in range(size))
    return item


def _message(subject: str = "subject") -> PstMessage:
    item = PstMessage(subject, "body text")
    item.message_delivery_time = datetime(2024, 5, 1, 10, tzinfo=UTC)
    return item


def _full_store(variant: PstFormat) -> bytes:
    """An inbox with a plain message and one with a recipient, a file and an attached message."""
    store = PstFile.create(format=variant)
    inbox = store.root.subfolders[0].add_folder("Inbox")
    inbox.add_message(_message("plain"))
    rich = inbox.add_message(_message("rich"))
    rich.add_recipient(MapiRecipient("to@example.test", "To", 1))
    rich.add_attachment(_attachment(20_000))
    holder = MapiAttachment()
    holder.attach_method = 5
    holder.embedded_message = _message("inner")
    rich.add_attachment(holder)
    return store.to_bytes()


class _Store:
    """The nodes of a written store, read at the level of properties and their bytes."""

    def __init__(self, data: bytes) -> None:
        self.store = PstMessageStoreWriter.from_bytes(data)
        self.nodes = {entry.nid: entry for entry in self.store.writer.nbt_entries}
        self.wide = self.store.format.name == "UNICODE_4K"

    def of_type(self, nid_type: int) -> list:
        return [entry for nid, entry in sorted(self.nodes.items()) if nid & 0x1F == nid_type]

    def blocks(self, entry) -> tuple[bytes, ...]:
        return self.store._data_blocks(entry.block_id)

    def tree(self, subnode_bid: int) -> dict:
        return self.store._subnode_tree(subnode_bid) if subnode_bid else {}

    def tree_bytes(self, subnode_bid: int) -> int:
        return sum(sum(map(len, blocks)) + self.tree_bytes(sub) for blocks, sub in self.tree(subnode_bid).values())

    def properties(self, blocks, subnode_bid: int) -> dict[int, bytes]:
        heap = HeapOnNode.parse_blocks(blocks, wide_hid=self.wide)
        subnodes = self.tree(subnode_bid)
        result = {}
        for key, value in read_bth_records(heap, heap.header.user_root.value):
            property_type, raw = struct.unpack("<H4s", value)
            if property_type in (2, 3, 4, 0x0A, 0x0B):
                result[struct.unpack("<H", key)[0]] = raw[: {2: 2, 0x0B: 1}.get(property_type, 4)]
                continue
            hnid = struct.unpack("<I", raw)[0]
            if not hnid:
                data = b""
            elif HeapId(hnid).type == 0:
                data = heap.allocation_for_hid(HeapId(hnid))
            else:
                data = b"".join(subnodes[hnid][0])
            result[struct.unpack("<H", key)[0]] = data
        return result

    def message(self, subject: str):
        for entry in self.of_type(int(NidType.NORMAL_MESSAGE)):
            properties = self.properties(self.blocks(entry), entry.subnode_block_id)
            if subject.encode("utf-16-le") in properties.get(0x37, b"") or subject.encode() in properties.get(
                0x37, b""
            ):
                return entry, properties
        raise AssertionError(f"no message {subject}")


def _folder(data: bytes, name: str) -> PstFolder:
    return next(folder for folder in PstFile.load(data).root.walk() if folder.name == name)


def _number(data: bytes) -> int:
    return struct.unpack("<i", data)[0]


def _assert_ids_below_the_header_counters(data: bytes) -> None:
    reader = PstReader(data)
    blocks = [entry.reference.block_id for entry in reader.bbt_entries()]
    assert any(bid & 2 for bid in blocks), "the store needs internal blocks for this check"
    assert max(bid & ~3 for bid in blocks) < reader.header.bid_next_b
    pages = PstWriter.from_bytes(data)._page_bids
    assert max(bid & ~3 for bid in (*pages["bbt"], *pages["nbt"])) < reader.header.bid_next_p


@pytest.mark.parametrize("variant", VARIANTS)
def test_every_block_and_page_id_is_below_the_next_id_that_the_header_names(variant: PstFormat) -> None:
    _assert_ids_below_the_header_counters(_full_store(variant))


@pytest.mark.parametrize("variant", VARIANTS)
def test_a_store_written_again_at_the_block_level_keeps_both_counters_above_every_id(variant: PstFormat) -> None:
    _assert_ids_below_the_header_counters(PstWriter.from_bytes(_full_store(variant)).to_bytes())


@pytest.mark.parametrize("variant", VARIANTS)
def test_the_header_has_filled_maps_a_sentinel_and_the_first_node_indexes_of_each_type(variant: PstFormat) -> None:
    data = _full_store(variant)
    header = PstReader(data).header
    maps = 204 if variant is PstFormat.ANSI else 256

    assert data[maps : maps + 256] == b"\xff" * 256
    assert (data[maps + 256], data[maps + 257], header.crypt_method) == (0x80, 0, 0)
    assert min(header.nid_counters) >= 0x400
    assert header.nid_counters[NidType.SEARCH_FOLDER] >= 0x4000
    assert header.nid_counters[NidType.NORMAL_MESSAGE] >= 0x10000
    assert header.nid_counters[NidType.ASSOC_MESSAGE] >= 0x8000


@pytest.mark.parametrize("variant", VARIANTS)
def test_the_file_ends_where_the_section_of_its_last_allocation_map_ends(variant: PstFormat) -> None:
    data = _full_store(variant)
    root = PstReader(data).header.root
    coverage = 4072 * 8 * 512 if variant is PstFormat.UNICODE_4K else 496 * 8 * 64

    assert len(data) == root["file_eof"] == root["amap_last"] + coverage


def test_a_permute_encrypted_ansi_store_is_decrypted_on_reading() -> None:
    data = bytearray(_full_store(PstFormat.ANSI))
    for entry in PstReader(bytes(data)).bbt_entries():
        position, size = entry.reference.position, entry.size
        if entry.reference.block_id & 2:
            continue
        encrypted = permute(bytes(data[position : position + size]), decrypt=False)
        data[position : position + size] = encrypted
        trailer = position + (size + 12 + 63) // 64 * 64 - 12
        struct.pack_into("<I", data, trailer + 8, crc32(encrypted))
    data[461] = 1  # bCryptMethod of the ANSI header
    struct.pack_into("<I", data, 4, crc32(bytes(data[8 : 8 + 471])))

    inbox = _folder(bytes(data), "Inbox")

    assert [message.subject for message in inbox.messages] == ["plain", "rich"]
    assert inbox.messages[1].attachments[0].data == _attachment(20_000).attach_data_binary


@pytest.mark.parametrize("variant", VARIANTS)
def test_a_message_has_a_search_key_both_times_and_the_size_of_its_blocks(variant: PstFormat) -> None:
    store = _Store(_full_store(variant))
    for subject in ("plain", "rich"):
        entry, properties = store.message(subject)
        assert len(properties[0x300B]) == 16
        assert len(properties[0x3007]) == len(properties[0x3008]) == 8
        size = sum(map(len, store.blocks(entry))) + store.tree_bytes(entry.subnode_block_id)
        assert _number(properties[0x0E08]) == size


def test_the_contents_row_of_a_message_says_what_the_message_says() -> None:
    data = _full_store(PstFormat.UNICODE)
    store = _Store(data)
    entry, properties = store.message("rich")
    (table,) = [t for t in map(store.store._read_spec_table_of, store.of_type(int(NidType.CONTENTS_TABLE))) if t.rows]
    row = next(row for row in table.rows if row.row_id == entry.nid)

    assert row.properties["MessageSize"] == _number(properties[0x0E08])
    assert row.properties["MessageFlags"] == _number(properties[0x0E07])
    loaded = _folder(data, "Inbox").messages[1]
    assert row.properties["LastModificationTime"] == loaded.get_property("LastModificationTime")


@pytest.mark.parametrize("variant", VARIANTS)
def test_an_attachment_has_a_method_a_position_and_the_size_of_its_values(variant: PstFormat) -> None:
    store = _Store(_full_store(variant))
    entry, _properties = store.message("rich")
    parts = store.tree(entry.subnode_block_id)
    attachments = [
        (blocks, sub, store.properties(blocks, sub)) for nid, (blocks, sub) in sorted(parts.items()) if nid & 0x1F == 5
    ]
    (_, _, by_value), (_, embedded_sub, embedded) = attachments

    assert (_number(by_value[0x3705]), _number(by_value[0x370B])) == (1, -1)
    assert _number(by_value[0x0E20]) == sum(map(len, by_value.values()))

    object_nid, object_size = struct.unpack("<II", embedded[0x3701])
    inner_blocks, inner_sub = store.tree(embedded_sub)[object_nid]
    assert object_size == sum(map(len, inner_blocks)) + store.tree_bytes(inner_sub)
    assert _number(store.properties(inner_blocks, inner_sub)[0x0E08]) == object_size
    # the object counts with the size of what it refers to, not with its own eight bytes
    assert _number(embedded[0x0E20]) == sum(map(len, embedded.values())) - 8 + object_size


def test_the_data_of_an_ole_object_is_in_a_subnode_of_the_type_outlook_uses() -> None:
    store = PstFile.create()
    message = store.root.subfolders[0].add_message(_message("ole"))
    item = MapiAttachment()
    item.attach_method = 6
    item.set_property(OLE_DATA, b"\xd0\xcf\x11\xe0" * 200)
    message.add_attachment(item)
    written = _Store(store.to_bytes())
    entry, _properties = written.message("ole")
    ((blocks, sub),) = [v for nid, v in written.tree(entry.subnode_block_id).items() if nid & 0x1F == 5]
    properties = written.properties(blocks, sub)
    object_nid, object_size = struct.unpack("<II", properties[0x3701])

    assert (object_nid & 0x1F, object_size) == (9, 800)
    assert b"".join(written.tree(sub)[object_nid][0]) == b"\xd0\xcf\x11\xe0" * 200


def test_unread_counts_and_the_attachment_flag_follow_the_messages() -> None:
    store = PstFile.create()
    inbox = store.root.subfolders[0].add_folder("Inbox")
    unread = inbox.add_message(_message("unread"))
    unread.set_property("MessageFlags", 0x10)  # claims an attachment that is not there
    read = inbox.add_message(_message("read"))
    read.set_property("MessageFlags", 1)
    read.add_attachment(_attachment())

    folder = _folder(store.to_bytes(), "Inbox")

    assert folder.get_property("ContentUnreadCount") == 1
    assert [message.get_property("MessageFlags") for message in folder.messages] == [0, 0x11]


def test_a_folder_put_into_the_list_by_hand_is_written_below_the_folder_that_lists_it() -> None:
    store = PstFile.create()
    child = PstFolder("appended")
    child.messages.append(_message("kept"))
    store.root.subfolders[0].subfolders.append(child)

    loaded = _folder(store.to_bytes(), "appended")

    assert loaded.parent.name == "Top of Personal Folders"
    assert [message.subject for message in loaded.messages] == ["kept"]


@pytest.mark.parametrize("variant", VARIANTS)
def test_a_store_has_the_internal_nodes_that_every_outlook_store_has(variant: PstFormat) -> None:
    nodes = _Store(_full_store(variant)).nodes

    assert {0x1E1, 0x201, 0x261, 0xC01, 0xE41, 0xEC1} <= set(nodes)


def test_a_name_given_by_text_is_filed_in_the_bucket_of_its_checksum() -> None:
    store = PstFile.create()
    message = store.root.subfolders[0].add_message(_message())
    message.set_property(NamedProperty(PS_PUBLIC_STRINGS, "x-custom-header"), "value")
    written = _Store(store.to_bytes())
    entry = written.nodes[0x61]
    properties = written.properties(written.blocks(entry), entry.subnode_block_id)

    records = [
        (property_id - 0x1000, *struct.unpack_from("<IH", data, offset))
        for property_id, data in properties.items()
        if property_id >= 0x1000
        for offset in range(0, len(data), 8)
    ]
    assert all((value ^ guid) % 251 == bucket for bucket, value, guid in records)
    assert crc32("x-custom-header".encode("utf-16-le")) in {value for _bucket, value, guid in records if guid & 1}


@pytest.mark.parametrize("variant", VARIANTS)
def test_the_columns_of_a_contents_table_are_where_the_template_table_has_them(variant: PstFormat) -> None:
    store = _Store(_full_store(variant))
    layout = templates.COLUMN_LAYOUTS[
        {"ANSI": "ansi", "UNICODE": "unicode", "UNICODE_4K": "unicode-4k"}[store.store.format.name]
    ][0x60E]
    for entry in store.of_type(int(NidType.CONTENTS_TABLE)):
        columns = {column.property_id: column for column in store.store._read_spec_table_of(entry).info.columns}
        for tag, offset, bit in layout:
            column = columns[tag >> 16]
            if column.data_size < 4:  # flags of one or two bytes follow every wider column, added ones too
                continue
            assert (column.data_offset, column.existence_bit) == (offset, bit), hex(tag)


def test_every_block_of_a_data_tree_but_the_last_is_full() -> None:
    store = PstFile.create()
    inbox = store.root.subfolders[0]
    for index in range(600):
        inbox.add_message(_message(f"number {index}"))
    written = _Store(store.to_bytes())
    capacity = 8192 - 16

    trees = [written.blocks(entry) for entry in written.nodes.values() if entry.block_id]
    assert any(len(blocks) > 1 for blocks in trees)
    for blocks in trees:
        assert all(len(block) == capacity for block in blocks[:-1])


def test_a_4k_contents_table_keeps_the_sender_names_in_a_heap_of_their_own() -> None:
    store = PstFile.create(format=PstFormat.UNICODE_4K)
    inbox = store.root.subfolders[0].add_folder("Inbox")
    message = inbox.add_message(_message("from someone"))
    message.set_property("SentRepresentingName", "Sender Example")
    written = _Store(store.to_bytes())
    contents = written.of_type(int(NidType.CONTENTS_TABLE))

    for entry in contents:
        assert set(SIDE_HEAP_COLUMNS_4K.values()) <= set(written.tree(entry.subnode_block_id))
    (entry,) = [e for e in contents if written.store._read_spec_table_of(e).rows]
    side = b"".join(written.tree(entry.subnode_block_id)[0x541][0])
    assert "Sender Example".encode("utf-16-le") in side
    assert "Sender Example".encode("utf-16-le") not in b"".join(written.blocks(entry))
    assert written.store._read_spec_table_of(entry).rows[0].properties["SentRepresentingName"] == "Sender Example"
    # the table that holds nothing has both heaps too, as Outlook writes them: a header and an empty page map
    empty = next(e for e in contents if e is not entry)
    assert b"".join(written.tree(empty.subnode_block_id)[0x521][0]) == bytes.fromhex(
        "0c00eca50000000000000000000000000c00"
    )


@pytest.mark.parametrize("variant", [PstFormat.UNICODE, PstFormat.ANSI])
def test_only_the_4k_format_has_heaps_for_columns(variant: PstFormat) -> None:
    written = _Store(_full_store(variant))
    for entry in written.of_type(int(NidType.CONTENTS_TABLE)):
        assert not set(SIDE_HEAP_COLUMNS_4K.values()) & set(written.tree(entry.subnode_block_id))


def test_a_search_folder_that_cannot_be_decoded_is_listed_with_the_results_that_the_file_holds(monkeypatch) -> None:
    store = PstFile.create()
    inbox = store.root.subfolders[0].add_folder("Inbox")
    inbox.add_message(_message("found"))
    inbox.add_message(_message("other"))
    store.root.add_folder(
        SearchFolder("Matches", restriction=ContentRestriction("Subject", "found"), source_folders=[inbox])
    )
    data = bytearray(store.to_bytes())
    # as a file of another program: encrypted blocks, and a search folder without this library's restriction
    for entry in PstReader(bytes(data)).bbt_entries():
        position, size = entry.reference.position, entry.size
        if not entry.reference.block_id & 2:
            data[position : position + size] = permute(bytes(data[position : position + size]), decrypt=False)
            trailer = position + (size + 16 + 63) // 64 * 64 - 16
            struct.pack_into("<I", data, trailer + 4, crc32(bytes(data[position : position + size])))
    data[513] = 1
    struct.pack_into("<I", data, 4, crc32(bytes(data[8 : 8 + 471])))
    struct.pack_into("<I", data, 524, crc32(bytes(data[8 : 8 + 516])))
    monkeypatch.setattr(PstMessageStoreWriter, "_is_own_search_folder", lambda self, nid: False)

    loaded = PstFile.load(bytes(data))

    (search,) = loaded.outlook_search_folders
    assert (search.name, search.parent) == ("Matches", loaded.root)
    assert [message.subject for message in search.results] == ["found"]
    assert not [folder for folder in loaded.root.walk() if folder.name == "Matches"]
    assert PstFile.create().outlook_search_folders == ()


def _read_back(store: PstFile) -> PstFile:
    return PstFile.load(store.to_bytes())


def _only_message(store: PstFile):
    return next(message for folder in store.root.walk() for message in folder.messages)


@pytest.mark.parametrize("variant", VARIANTS)
@pytest.mark.parametrize(
    ("given", "name", "kind"),
    [
        (MapiRecipient("a@example.test"), "a@example.test", 1),
        (MapiRecipient(), "", 1),
        (MapiRecipient("a@example.test", "Ann", 3), "Ann", 3),
        (MapiRecipient(display_name="", recipient_type=2), "", 2),
    ],
)
def test_every_recipient_is_written_with_a_type_and_a_display_name(variant, given, name, kind) -> None:
    store = PstFile.create(format=variant)
    message = _message()
    message.recipients.append(given)
    store.add_folder("Inbox").add_message(message)

    (written,) = _only_message(_read_back(store)).recipients

    assert (written.display_name, written.recipient_type) == (name, kind)


def test_the_recipients_of_an_attached_message_get_a_type_and_a_name_too() -> None:
    inner = _message("inner")
    inner.recipients.append(MapiRecipient("a@example.test"))
    holder = MapiAttachment()
    holder.embedded_message = inner
    message = _message()
    message.attachments.append(holder)
    store = PstFile.create()
    store.add_folder("Inbox").add_message(message)

    (written,) = _only_message(_read_back(store)).attachments[0].embedded_message.recipients

    assert (written.display_name, written.recipient_type) == ("a@example.test", 1)


def test_saving_does_not_change_the_recipient_of_the_caller() -> None:
    recipient = MapiRecipient("a@example.test")
    before = recipient.properties.as_dict()
    message = _message()
    message.recipients.append(recipient)
    store = PstFile.create()
    store.add_folder("Inbox").add_message(message)

    store.to_bytes()

    assert recipient.properties.as_dict() == before


def test_a_folder_without_a_name_is_refused() -> None:
    store = PstFile.create()
    store.add_folder("")

    with pytest.raises(SpecStoreError, match="needs a name"):
        store.to_bytes()


@pytest.mark.parametrize("variant", VARIANTS)
def test_a_store_saved_to_a_path_has_the_bytes_of_the_one_built_in_memory(variant: PstFormat, tmp_path) -> None:
    store = PstFile.load(_full_store(variant))
    built = store.to_bytes()
    path = tmp_path / "store.pst"
    path.write_bytes(b"\xff" * (len(built) + 5000))  # whatever was there goes

    store.save(path)

    assert path.read_bytes() == built


def test_a_store_that_cannot_be_written_leaves_the_file_alone(tmp_path) -> None:
    path = tmp_path / "store.pst"
    path.write_bytes(b"kept")
    store = PstFile.create()
    store.add_folder("")

    with pytest.raises(SpecStoreError):
        store.save(path)

    assert path.read_bytes() == b"kept"
