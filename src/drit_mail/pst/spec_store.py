"""Writes a PST that follows MS-PST: property contexts, table contexts and subnodes as Outlook has them.

The model (``PstFolder`` tree) is serialised in one pass.  Nothing in the file is specific to this library:
folders are ``NID_TYPE_NORMAL_FOLDER`` nodes with a property context and the three folder tables, messages
are ``NID_TYPE_NORMAL_MESSAGE`` nodes whose recipient table, attachment table and attachment property
contexts are subnodes, and the property ids of calendar and task fields are named properties.
"""

from __future__ import annotations

import struct
import uuid
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import replace
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from drit_mail.mapi.enums import PropertyType
from drit_mail.mapi.models import MapiAppointment
from drit_mail.mapi.names import CALENDAR_CLASSES, LOCATION_TAG
from drit_mail.mapi.property import NamedProperty, PropertyTag
from drit_mail.pst._format import (
    NamedProperty as PstNamedProperty,
)
from drit_mail.pst._format import (
    NamedPropertyMap as PstNamedPropertyMap,
)
from drit_mail.pst._format import NdbHeapWriter, NidType, NodeId, PstFormat, PstWriter, crc32
from drit_mail.pst._format.ltp_spec import (
    CLIENT_BTREE,
    CLIENT_COLUMN_VALUES,
    SIDE_HEAP_COLUMNS_4K,
    HeapBuilder,
    PcProperty,
    SubnodeSink,
    TcColumn,
    build_property_context,
    build_table_context,
    is_fixed_size,
)

from . import real, templates
from .core import PstAppointment, PstContact, PstFolder, PstMessage, PstParseError, PstTask
from .search import SearchFolder
from .search_blob import restriction_blob, restriction_flags

_ROOT_FOLDER_NID = 0x122
_MESSAGE_STORE_NID = 0x21
_NAMEID_NID = 0x61
_SEARCH_ACTIVITY_LIST_NID = 0x201
_HMP_NID = 0xC01
_CLIENT_HMP = 0x9C
_LAYOUT_NAMES = {PstFormat.ANSI: "ansi", PstFormat.UNICODE: "unicode", PstFormat.UNICODE_4K: "unicode-4k"}
#: the template of the hierarchy, contents, associated and search contents table of a folder, by node type
_TEMPLATE_OF_TYPE = {0x0D: 0x60D, 0x0E: 0x60E, 0x0F: 0x60F, 0x10: 0x610}
_WIDE_ROW_INDEX_TEMPLATES = (0x6D7, 0x6F8)
_FIRST_FOLDER_INDEX = 0x401
_FIRST_MESSAGE_INDEX = 0x10001
_FIRST_ATTACHMENT_INDEX = 0x401
_RECIPIENT_TABLE_NID = 0x692
_PR_RECIPIENT_TYPE = 0x0C15
_PR_DISPLAY_NAME = 0x3001
_MAPI_TO = 1
_EMBEDDED_MESSAGE_INDEX = 0x10000
_CONTENTS_TEMPLATE_NID = 0x60E
_OLE_OBJECT_NID_TYPE = 0x09  # what Outlook gives the data of an OLE object
_ATTACH_BY_VALUE = 1
_ATTACH_OLE = 6
_ATTACH_EMBEDDED_MESSAGE = 5
_MAX_EMBEDDING = 32
_ATTACHMENT_TABLE_NID = 0x671

_INT16 = int(PropertyType.INTEGER16)
_INT32 = int(PropertyType.INTEGER32)
_BOOL = int(PropertyType.BOOLEAN)
_FLOAT32 = int(PropertyType.FLOATING32)
_STRING = int(PropertyType.STRING)
_STRING8 = int(PropertyType.STRING8)
_BINARY = int(PropertyType.BINARY)
_ERROR = int(PropertyType.ERROR_CODE)


class SpecStoreError(PstParseError):
    """The model cannot be written as an MS-PST store."""


def _is_multi(ptype: int) -> bool:
    return ptype >= 0x1000


def _text(value: Any, ptype: int, fmt: PstFormat) -> bytes:
    if not isinstance(value, str):
        raise SpecStoreError(f"property type 0x{ptype:04X} requires a string")
    if ptype == _STRING and fmt is not PstFormat.ANSI:
        return value.encode("utf-16le")
    try:
        return value.encode("cp1252")
    except UnicodeEncodeError as exc:
        raise SpecStoreError("an ANSI store holds text of the cp1252 (Windows-1252) code page only") from exc


def encode_value(ptype: int, value: Any, fmt: PstFormat) -> bytes:
    """The bytes of one property value as Outlook stores them (no terminators, spec multi-values)."""
    if _is_multi(ptype):
        if not isinstance(value, (list, tuple)):
            raise SpecStoreError(f"multi-value property type 0x{ptype:04X} requires a sequence")
        base = ptype & 0x0FFF
        members = [encode_value(base, item, fmt) for item in value]
        if is_fixed_size(base) or base == int(PropertyType.GUID):
            return b"".join(members)
        header = 4 + 4 * len(members)
        offsets, position = [], header
        for member in members:
            offsets.append(position)
            position += len(member)
        return (
            struct.pack("<I", len(members))
            + b"".join(struct.pack("<I", offset) for offset in offsets)
            + b"".join(members)
        )
    if ptype in (_STRING, _STRING8):
        return _text(value, ptype, fmt)
    if ptype == _INT16:
        return struct.pack("<h", int(value))
    if ptype == _INT32:
        return struct.pack("<i", int(value))
    if ptype == _FLOAT32:
        return struct.pack("<f", float(value))
    if ptype == _BOOL:
        return b"\x01" if value else b"\x00"
    if ptype == _ERROR:
        return struct.pack("<I", int(value))
    return real._encode_one_payload(ptype, value, fmt)


_MSGFLAG_READ = 0x01
_MSGFLAG_HASATTACH = 0x10
_DEFAULT_CLASSES = (
    (PstAppointment, "IPM.Appointment"),
    (PstTask, "IPM.Task"),
    (PstContact, "IPM.Contact"),
)


class _Builder:
    def __init__(
        self, root: PstFolder, fmt: PstFormat, *, display_name: str | None = None, record_key: bytes | None = None
    ) -> None:
        if record_key is not None and len(record_key) != 16:
            raise SpecStoreError("a store record key has 16 bytes")
        self.root = root
        self.display_name = display_name
        self.record_key = record_key or uuid.uuid4().bytes_le  # Outlook tells stores apart by this key
        self.format = fmt
        self.ansi = fmt is PstFormat.ANSI
        self.writer = PstWriter.create(fmt)
        self.heap = NdbHeapWriter(self.writer)
        self.capacity = self.writer.config.max_block_size - self.writer.config.block_trailer_size
        self.named_map = PstNamedPropertyMap(
            guids=(
                uuid.UUID("00062002-0000-0000-c000-000000000046"),
                uuid.UUID("00020386-0000-0000-c000-000000000046"),
                uuid.UUID("00062008-0000-0000-c000-000000000046"),
            )
        )
        self.named_map.add(PstNamedProperty("00062002-0000-0000-c000-000000000046", 33285, False, "default"))
        self.named_map.add(PstNamedProperty("00020329-0000-0000-c000-000000000046", "content-class", True, "default"))
        self.folder_nids: dict[int, int] = {}
        # where each folder is in the tree that is written; a folder put into a list by hand has no parent link
        self._parents = {id(child): folder for folder in root.walk() for child in folder.subfolders}
        self.message_nids: dict[int, int] = {}
        self._data_sizes: dict[int, int] = {}  # of a data tree or subnode tree: the bytes of its data blocks
        self._stamps: dict[int, dict[str, Any]] = {}
        self._message_sizes: dict[int, int] = {}
        self._next_folder = _FIRST_FOLDER_INDEX
        self._next_message = _FIRST_MESSAGE_INDEX

    # -- NDB helpers -------------------------------------------------------------------------------------

    def _type(self, ptype: int) -> int:
        if ptype == _STRING and self.ansi:
            return _STRING8
        return ptype

    def _store_chunks(self, chunks: Sequence[bytes]) -> int:
        """Write data blocks (and the XBLOCK/XXBLOCK over them) and return the BID a node refers to."""
        if not chunks:
            raise SpecStoreError("a node needs data")
        bids = []
        # every block of a data tree but the last is full; a heap block finds its page map by the offset at its start
        chunks = [*(chunk.ljust(self.capacity, b"\0") for chunk in chunks[:-1]), chunks[-1]]
        for chunk in chunks:
            if len(chunk) > self.capacity:
                raise SpecStoreError("a data block is larger than the NDB allows")
            bids.append(self.writer.allocate_block(chunk, reference_count=2))
        total = sum(len(chunk) for chunk in chunks)
        if len(bids) == 1:
            self._data_sizes[bids[0]] = total
            return bids[0]
        root, indexes, _level = self.heap._allocate_raw_indexes(tuple(bids), total)
        # a block that is referenced once has a count of two: the XBLOCKs below an XXBLOCK as well as the root
        for bid in (root, *indexes):
            self.writer.blocks[bid].reference_count = 2
        self._data_sizes[root] = total
        return root

    def _split(self, payload: bytes) -> list[bytes]:
        return [payload[i : i + self.capacity] for i in range(0, len(payload), self.capacity)]

    def _subnode_tree(self, entries: Mapping[int, tuple[int, int]]) -> int:
        """SLBLOCK/SIBLOCK for ``{nid: (data bid, subnode bid)}``; returns the root BID."""
        width = 4 if self.ansi else 8
        entry_size = 12 if self.ansi else 24
        capacity = (self.writer.config.max_block_size - self.writer.config.block_trailer_size - 8) // entry_size
        rows = [(nid, data, sub) for nid, (data, sub) in sorted(entries.items())]
        blocks: list[tuple[int, int]] = []
        for start in range(0, len(rows), capacity):
            group = tuple(rows[start : start + capacity])
            bid = self.heap._new_internal_block(self.heap._serialize_sl(group))
            self.writer.blocks[bid].reference_count = 2
            blocks.append((group[0][0], bid))
        del width
        if len(blocks) == 1:
            root = blocks[0][1]
        else:
            root = self.heap._new_internal_block(self.heap._serialize_si(tuple(blocks)))
            self.writer.blocks[root].reference_count = 2
        self._data_sizes[root] = sum(
            self._data_sizes.get(data, 0) + self._data_sizes.get(sub, 0) for _nid, data, sub in rows
        )
        return root

    def _add_node(
        self,
        nid: int,
        chunks: Sequence[bytes] | None,
        *,
        parent: int = 0,
        subnodes: Mapping[int, tuple[int, int]] | None = None,
    ) -> None:
        data_bid = self._store_chunks(chunks) if chunks else 0
        sub_bid = self._subnode_tree(subnodes) if subnodes else 0
        self.writer.add_nbt_entry(nid, data_bid, parent_nid=parent, subnode_block_id=sub_bid)

    def _sink_entries(self, sink: SubnodeSink) -> dict[int, tuple[int, int]]:
        return {nid: (self._store_chunks(self._split(payload)), 0) for nid, payload in sink.payloads.items()}

    # -- value helpers -----------------------------------------------------------------------------------

    def _wire(self, key: Any, value: Any) -> tuple[int, int]:
        property_id, property_type, _ = real._key_tag(key, value, self.format, self.named_map)
        return property_id, property_type

    def _pc_properties(self, values: Mapping[Any, Any]) -> list[PcProperty]:
        result: dict[int, PcProperty] = {}
        for key, value in values.items():
            if value is None:
                continue
            property_id, property_type = self._wire(key, value)
            if property_id in result:
                raise SpecStoreError(f"property 0x{property_id:04X} is in the item twice")
            if property_type in (_STRING, _STRING8):
                property_type = self._type(_STRING)
            result[property_id] = PcProperty(
                property_id, property_type, encode_value(property_type, value, self.format)
            )
        return list(result.values())

    def _row_cells(self, values: Mapping[Any, Any], schema: Iterable[tuple[int, int]]) -> dict[int, bytes]:
        columns = {property_id: self._type(property_type) for property_id, property_type in schema}
        cells: dict[int, bytes] = {}
        for key, value in values.items():
            if value is None:
                continue
            try:
                property_id, _wire_type = self._wire(key, value)
            except Exception:  # noqa: BLE001 - a property that has no wire form has no cell
                continue
            column_type = columns.get(property_id)
            if column_type is None or property_id in cells:
                continue
            try:
                cells[property_id] = encode_value(column_type, value, self.format)
            except Exception:  # noqa: BLE001 - a value of the wrong kind leaves the cell empty
                continue
        return cells

    def _with_columns_for(
        self,
        schema: Iterable[tuple[int, int]],
        rows: Iterable[tuple[int, Mapping[Any, Any]]],
    ) -> tuple[tuple[int, int], ...]:
        """``schema`` and a column for every other property that a row of ``rows`` holds."""
        columns = {int(property_id): int(property_type) for property_id, property_type in schema}
        for _row_id, values in rows:
            for key, value in values.items():
                if value is None:
                    continue
                try:
                    property_id, wire_type = self._wire(key, value)
                    real._table_data_size(int(wire_type))
                except Exception:  # noqa: BLE001 - a property that has no table form has no column
                    continue
                columns.setdefault(int(property_id), int(wire_type))
        return tuple(columns.items())

    def _table(
        self,
        template: int,
        schema: Iterable[tuple[int, int]],
        rows: Iterable[tuple[int, Mapping[Any, Any]]],
        column_heaps: Mapping[int, HeapBuilder] | None = None,
    ) -> tuple[list[bytes], SubnodeSink]:
        """A table with the columns of the template node ``template`` at their positions, and those of ``schema``."""
        layout = templates.COLUMN_LAYOUTS[_LAYOUT_NAMES[self.format]][template]
        columns_of = {tag >> 16: tag & 0xFFFF for tag, _offset, _bit in layout}
        for property_id, property_type in schema:
            columns_of.setdefault(int(property_id), int(property_type))
        schema = tuple(columns_of.items())
        sink = SubnodeSink()
        columns = [TcColumn(i, self._type(t)) for i, t in schema]
        built_rows = [(row_id, self._row_cells(values, schema)) for row_id, values in rows]
        blocks = build_table_context(
            columns,
            built_rows,
            self.capacity,
            sink,
            ansi=self.ansi,
            positions={tag >> 16: (offset, bit) for tag, offset, bit in layout},
            ansi_row_index_size=4 if template in _WIDE_ROW_INDEX_TEMPLATES else 2,
            column_heaps=column_heaps,
        )
        return blocks, sink

    def _table_node(
        self,
        nid: int,
        schema: Iterable[tuple[int, int]],
        rows: Iterable[tuple[int, Mapping[Any, Any]]] = (),
    ) -> None:
        template = nid if nid in templates.COLUMN_LAYOUTS["unicode"] else _TEMPLATE_OF_TYPE[nid & 0x1F]
        column_heaps = {}
        if self.format is PstFormat.UNICODE_4K and template == _CONTENTS_TEMPLATE_NID:
            column_heaps = {i: HeapBuilder(CLIENT_COLUMN_VALUES, self.capacity) for i in SIDE_HEAP_COLUMNS_4K}
        blocks, sink = self._table(template, schema, rows, column_heaps)
        entries = self._sink_entries(sink)
        for property_id, heap in column_heaps.items():  # there even when empty, as in every Outlook table
            entries[SIDE_HEAP_COLUMNS_4K[property_id]] = (self._store_chunks(heap.build()), 0)
        self._add_node(nid, blocks, subnodes=entries)

    # -- node ids ----------------------------------------------------------------------------------------

    def _assign(self) -> None:
        for folder in self.root.walk():
            if folder is self.root:
                self.folder_nids[id(folder)] = _ROOT_FOLDER_NID
            else:
                kind = NidType.SEARCH_FOLDER if isinstance(folder, SearchFolder) else NidType.NORMAL_FOLDER
                self.folder_nids[id(folder)] = int(NodeId.create(kind, self._next_folder))
                self._next_folder += 1
            if folder is not self.root and not folder.name:
                raise SpecStoreError("a folder needs a name: Outlook takes a folder without one for damage")
            if isinstance(folder, SearchFolder) and (folder.messages or folder.subfolders):
                raise SpecStoreError("a search folder holds no messages or folders of its own")
            for message in folder.messages:
                if id(message) in self.message_nids:
                    raise SpecStoreError("one message object cannot belong to two folders")
                self.message_nids[id(message)] = int(NodeId.create(NidType.NORMAL_MESSAGE, self._next_message))
                self._next_message += 1

    def _collect_named(self) -> None:
        for folder in self.root.walk():
            for item in (folder, *folder.messages, *folder.subfolders):
                for key in item.properties:
                    self._add_named(key, real)
                if isinstance(item, PstMessage):
                    self._collect_named_of_parts(item, real, 0)

    def _collect_named_of_parts(self, message: Any, real: Any, depth: int) -> None:
        for child in (*message.recipients, *message.attachments):
            for key in child.properties:
                self._add_named(key, real)
        for attachment in message.attachments:
            embedded = attachment.embedded_message
            if embedded is not None and depth < _MAX_EMBEDDING:
                for key in embedded.properties:
                    self._add_named(key, real)
                self._collect_named_of_parts(embedded, real, depth + 1)

    def _add_named(self, key: Any, real: Any) -> None:
        if isinstance(key, NamedProperty):
            self.named_map.add(real._to_store_named_property(key))
        elif (entry := real._named_entry_of(key)) is not None:
            self.named_map.add(entry)

    # -- the nodes ---------------------------------------------------------------------------------------

    def _entry_id(self, nid: int) -> bytes:
        return b"\0\0\0\0" + self.record_key + struct.pack("<I", nid)

    def _write_store(self) -> None:
        top = next((folder for folder in self.root.subfolders), None)
        properties: dict[Any, Any] = {
            PropertyTag(0x0FF9, PropertyType.BINARY): self.record_key,
            PropertyTag(0x3001, PropertyType.STRING): self.display_name or self.root.name or "Personal Folders",
            PropertyTag(0x67FF, PropertyType.INTEGER32): 0,
        }
        finder = next((folder for folder in self.root.subfolders if folder.name == "Search Root"), None)
        if finder is not None:
            properties[PropertyTag(0x35E7, PropertyType.BINARY)] = self._entry_id(self.folder_nids[id(finder)])
        if top is not None:
            properties[PropertyTag(0x35E0, PropertyType.BINARY)] = self._entry_id(self.folder_nids[id(top)])
            for child in top.subfolders:
                if child.name == "Deleted Items":
                    properties[PropertyTag(0x35E3, PropertyType.BINARY)] = self._entry_id(self.folder_nids[id(child)])
        sink = SubnodeSink()
        blocks = build_property_context(self._pc_properties(properties), self.capacity, sink)
        self._add_node(_MESSAGE_STORE_NID, blocks, subnodes=self._sink_entries(sink))

    def _write_nameid(self) -> None:
        named = self.named_map
        values: dict[Any, Any] = {
            PropertyTag(real._NAMEID_BUCKET_COUNT, PropertyType.INTEGER32): 251,
            PropertyTag(real._NAMEID_GUID_STREAM, PropertyType.BINARY): named.guid_stream(),
            PropertyTag(real._NAMEID_ENTRY_STREAM, PropertyType.BINARY): named.entry_stream(),
        }
        string_stream = named.string_stream()
        if string_stream:
            values[PropertyTag(real._NAMEID_STRING_STREAM, PropertyType.BINARY)] = string_stream
        buckets: dict[int, bytearray] = {}
        for entry, _property_id in named.items():
            name_id = named.name_id(entry)
            if name_id.is_string:
                # a bucket knows a name by the checksum of its text, not by its place in the string stream
                name_id = replace(name_id, property_id_or_offset=crc32(str(entry.name).encode("utf-16-le")))
            buckets.setdefault(name_id.bucket, bytearray()).extend(name_id.to_bytes())
        for bucket, data in buckets.items():
            values[PropertyTag(real._NAMEID_BUCKET_BASE + bucket, PropertyType.BINARY)] = bytes(data)
        properties = [
            PcProperty(
                key.property_id, int(key.property_type), encode_value(int(key.property_type), value, self.format)
            )
            for key, value in values.items()
        ]
        sink = SubnodeSink()
        blocks = build_property_context(properties, self.capacity, sink)
        self._add_node(_NAMEID_NID, blocks, subnodes=self._sink_entries(sink))

    def _receive_folder_rows(self) -> list[tuple[int, dict[Any, Any]]]:
        """The folder each kind of incoming message goes to, as Outlook writes it.

        A store whose root has a folder called "Inbox" delivers messages (any class, ``IPM``, reports) to it and
        keeps ``IPC`` at the root; a store without one has a single row, the default, that points at the root.
        """
        root_nid = self.folder_nids[id(self.root)]
        inbox = next((folder for folder in self.root.subfolders if folder.name.casefold() == "inbox"), None)
        if inbox is None:
            targets = [("", root_nid)]
        else:
            inbox_nid = self.folder_nids[id(inbox)]
            targets = [("", inbox_nid), ("IPM", inbox_nid), ("Report.IPM", inbox_nid), ("IPC", root_nid)]
        return [
            (
                row_id,
                {
                    PropertyTag(0x001A, PropertyType.STRING): message_class,
                    PropertyTag(0x6605, PropertyType.INTEGER32): folder_nid,
                    PropertyTag(0x67F3, PropertyType.INTEGER32): row_id + 1,
                },
            )
            for row_id, (message_class, folder_nid) in enumerate(targets, start=1)
        ]

    def _write_templates(self) -> None:
        self._table_node(int(NodeId.create(NidType.HIERARCHY_TABLE, 0x30)), real._HIERARCHY_TABLE_SCHEMA)
        self._table_node(int(NodeId.create(NidType.CONTENTS_TABLE, 0x30)), real._CONTENTS_TABLE_SCHEMA)
        self._table_node(int(NodeId.create(NidType.ASSOC_CONTENTS_TABLE, 0x30)), real._ASSOCIATED_CONTENTS_TABLE_SCHEMA)
        self._table_node(int(NodeId.create(NidType.SEARCH_CONTENTS_TABLE, 0x30)), templates.SEARCH_CONTENTS_COLUMNS)
        self._table_node(
            int(NodeId.create(NidType.RECEIVE_FOLDER_TABLE, 0x31)),
            templates.RECEIVE_FOLDERS_COLUMNS,
            self._receive_folder_rows(),
        )
        self._table_node(int(NodeId.create(NidType.OUTGOING_QUEUE_TABLE, 0x32)), templates.OUTGOING_QUEUE_COLUMNS)
        self._table_node(_ATTACHMENT_TABLE_NID, real._ATTACHMENT_TABLE_SCHEMA)
        self._table_node(_RECIPIENT_TABLE_NID, real._RECIPIENT_TABLE_SCHEMA)
        self._table_node(int(NodeId.create(NidType.CHANGE_HISTORY_TABLE, 0x35)), templates.CHANGE_HISTORY_COLUMNS)
        self._table_node(int(NodeId.create(NidType.TOMBSTONE_TABLE, 0x36)), templates.TOMBSTONE_COLUMNS)
        self._table_node(int(NodeId.create(NidType.TOMBSTONE_DATE_TABLE, 0x37)), templates.TOMBSTONE_DATE_COLUMNS)
        for nid in (0x1E1, 0x261, 0xE41, 0xEC1):
            self.writer.add_nbt_entry(nid, 0)
        searches = [self.folder_nids[id(folder)] for folder in self.root.walk() if isinstance(folder, SearchFolder)]
        self._add_node(
            _SEARCH_ACTIVITY_LIST_NID, [b"".join(struct.pack("<I", nid) for nid in searches)] if searches else None
        )
        # the "HMP" node that Outlook and its repair tool expect: the number 64 and an empty tree with 16-byte keys
        heap = HeapBuilder(_CLIENT_HMP, self.capacity)
        heap.user_root = heap.allocate(struct.pack("<I", 64))
        heap.allocate(struct.pack("<BBBBI", CLIENT_BTREE, 16, 4, 0, 0))
        self._add_node(_HMP_NID, heap.build())

    def _folder_properties(self, folder: PstFolder) -> dict[Any, Any]:
        values = dict(folder.properties.as_dict())
        # the hierarchy table of the parent has these columns; the folder must say the same
        values.setdefault("PstHiddenCount", 0)
        values.setdefault("PstHiddenUnread", 0)
        if isinstance(folder, SearchFolder):
            # the restriction travels in the private properties of the model; the nodes of the search
            # (results table, scope lists) are the ones Outlook writes
            values["SearchRestriction"] = folder.restriction.to_bytes()
            values["SearchSourceNids"] = [self.folder_nids[id(source)] for source in folder.source_folders]
            values["ContentCount"] = folder.content_count
            values["ContentUnreadCount"] = 0
            values["Subfolders"] = False
            return values
        values["ContentCount"] = len(folder.messages)
        values["ContentUnreadCount"] = sum(real.PstMessageStoreWriter._is_unread(m) for m in folder.messages)
        values["Subfolders"] = bool(folder.subfolders)
        return values

    def _scope(self, folder: SearchFolder) -> list[int]:
        """The folders a search looks into: its sources and, for a recursive search, everything below them."""
        result: list[int] = []
        for source in folder.source_folders:
            for member in source.walk():
                nid = self.folder_nids.get(id(member))
                if nid is not None and nid not in result:
                    result.append(nid)
        return result

    def _restriction_property(self, folder: SearchFolder) -> list[PcProperty]:
        """Property 0x6608 of the criteria object: the restriction as Outlook keeps it (see ``search_blob``).

        A restriction on a property that has no tag (an unnamed key of unknown type) has no such form; the
        folder keeps the restriction in its private property and the criteria object goes without the copy.
        """

        def tag_of(key: Any, value: Any) -> int:
            property_id, property_type = self._wire(key, value)
            if property_type in (_STRING, _STRING8):
                property_type = self._type(_STRING)
            return (property_id << 16) | property_type

        try:
            blob = restriction_blob(folder.restriction, tag_of)
        except (PstParseError, ValueError, TypeError, KeyError):
            return []
        return [
            PcProperty(0x6608, int(PropertyType.BINARY), blob),
            PcProperty(0x660C, int(PropertyType.INTEGER32), struct.pack("<I", restriction_flags(folder.restriction))),
        ]

    def _write_search_folder(self, folder: SearchFolder, nid: int, parent: int) -> None:
        """A search folder: the folder node, its results, the search criteria and the (empty) update queue."""
        index = NodeId(nid).nid_index
        sink = SubnodeSink()
        blocks = build_property_context(self._pc_properties(self._folder_properties(folder)), self.capacity, sink)
        self._add_node(nid, blocks, parent=parent, subnodes=self._sink_entries(sink))
        rows = []
        for row in folder.contents_table.rows:
            values = self._message_values(row.message)
            values["LtpParentNid"] = self.folder_nids.get(id(row.parent_folder), 0)
            rows.append((self.message_nids[id(row.message)], values))
        self._table_node(
            int(NodeId.create(NidType.SEARCH_CONTENTS_TABLE, index)), templates.SEARCH_CONTENTS_COLUMNS, rows
        )
        sources = [self.folder_nids[id(source)] for source in folder.source_folders]
        criteria = [
            *self._restriction_property(folder),
            PcProperty(0x6609, int(PropertyType.BINARY), b"".join(struct.pack("<I", item) for item in sources)),
            PcProperty(
                0x660A,
                int(PropertyType.BINARY),
                b"".join(struct.pack("<I", item) for item in self._scope(folder)),
            ),
            # the search is not running: its results are the ones written here (SEARCH_RECURSIVE = 4)
            PcProperty(0x660B, int(PropertyType.INTEGER32), struct.pack("<i", 4)),
        ]
        sink = SubnodeSink()
        blocks = build_property_context(criteria, self.capacity, sink)
        self._add_node(
            int(NodeId.create(NidType.SEARCH_CRITERIA_OBJECT, index)),
            blocks,
            subnodes=self._sink_entries(sink),
        )
        self.writer.add_nbt_entry(int(NodeId.create(NidType.SEARCH_UPDATE_QUEUE, index)), 0)

    def _write_folder(self, folder: PstFolder) -> None:
        nid = self.folder_nids[id(folder)]
        parent = _ROOT_FOLDER_NID if folder is self.root else self.folder_nids[id(self._parents[id(folder)])]
        if isinstance(folder, SearchFolder):
            self._write_search_folder(folder, nid, parent)
            return
        index = NodeId(nid).nid_index
        sink = SubnodeSink()
        blocks = build_property_context(self._pc_properties(self._folder_properties(folder)), self.capacity, sink)
        self._add_node(nid, blocks, parent=parent, subnodes=self._sink_entries(sink))
        self._table_node(
            int(NodeId.create(NidType.HIERARCHY_TABLE, index)),
            real._HIERARCHY_TABLE_SCHEMA,
            real.PstMessageStoreWriter._folder_hierarchy_rows(folder, self.folder_nids),
        )
        self._table_node(
            int(NodeId.create(NidType.CONTENTS_TABLE, index)),
            real._CONTENTS_TABLE_SCHEMA,
            ((self.message_nids[id(message)], self._message_values(message)) for message in folder.messages),
        )
        self._table_node(
            int(NodeId.create(NidType.ASSOC_CONTENTS_TABLE, index)),
            real._ASSOCIATED_CONTENTS_TABLE_SCHEMA,
        )

    def _message_values(self, message: PstMessage) -> dict[Any, Any]:
        """What the message node and its row in the contents table both say about the message.

        Outlook expects a class, the flags (read, has attachments), a status, a search key and the times of
        creation and last change on every message; a model that does not set them gets the values of a message
        that was received and read, and was created when it was submitted (or now).
        """
        values = real.PstMessageStoreWriter._contents_row_properties(message)
        if values.get("MessageClass") is None:
            for kind, message_class in _DEFAULT_CLASSES:
                if isinstance(message, kind):
                    values["MessageClass"] = message_class
                    break
            else:
                values["MessageClass"] = "IPM.Note"
        if values.get("MessageFlags") is None:
            read = 0 if real.PstMessageStoreWriter._is_unread(message) else _MSGFLAG_READ
            values["MessageFlags"] = read
        # whether there are attachments is a fact, whatever the flags of the file it came from said
        values["MessageFlags"] = int(values["MessageFlags"]) & ~_MSGFLAG_HASATTACH
        if message.attachments:
            values["MessageFlags"] |= _MSGFLAG_HASATTACH
        if values.get("MessageStatus") is None:
            values["MessageStatus"] = 0
        for name, value in self._stamp_of(message, values).items():
            if values.get(name) is None:
                values[name] = value
        if id(message) in self._message_sizes:
            values["MessageSize"] = self._message_sizes[id(message)]  # of this file, not of the one it came from
        if values.get("Keywords") == []:
            del values["Keywords"]  # no category: the property is absent
        # "Location" is a named property of a calendar item and a tag of any other item (a contact), as in a MSG
        calendar = isinstance(message, MapiAppointment) or str(values["MessageClass"]).lower().startswith(
            CALENDAR_CLASSES
        )
        tagged = any(isinstance(key, PropertyTag) and key.property_id == LOCATION_TAG for key in values)
        if not calendar and not tagged and values.get("Location") is not None:
            values[PropertyTag(LOCATION_TAG, PropertyType.STRING)] = values.pop("Location")
        return values

    def _stamp_of(self, message: Any, values: Mapping[Any, Any]) -> dict[str, Any]:
        """The same made-up values each time: a row and its message must agree."""
        stamp = self._stamps.get(id(message))
        if stamp is None:
            created = (
                values.get("CreationTime")
                or values.get("ClientSubmitTime")
                or values.get("MessageDeliveryTime")
                or datetime.now(UTC)
            )
            stamp = self._stamps[id(message)] = {
                "SearchKey": uuid.uuid4().bytes,
                "CreationTime": created,
                "LastModificationTime": values.get("LastModificationTime") or created,
            }
        return stamp

    def _write_message(self, message: PstMessage, folder_nid: int) -> None:
        blocks, entries = self._message_parts(message)
        self._add_node(self.message_nids[id(message)], blocks, parent=folder_nid, subnodes=entries)

    def _recipient_values(self, recipient: Any) -> dict[Any, Any]:
        """The properties of a recipient row.

        Outlook drops a recipient without a type or a display name: one without a type is a "To" recipient, and one without a
        name is named by its address, as Outlook itself does.
        """
        values: dict[Any, Any] = recipient.properties.as_dict()
        present = {number for key, value in values.items() if (number := self._id_of(key, value)) is not None}
        if _PR_RECIPIENT_TYPE not in present:
            values["RecipientType"] = _MAPI_TO
        if _PR_DISPLAY_NAME not in present:
            values["DisplayName"] = recipient.email_address or ""
        return values

    def _id_of(self, key: Any, value: Any) -> int | None:
        """The property id that ``key`` is stored under, ``None`` when it is not stored."""
        if value is None:
            return None
        try:
            return int(self._wire(key, value)[0])
        except Exception:  # noqa: BLE001 - a property that has no wire form is not stored
            return None

    def _message_parts(self, message: Any, depth: int = 0) -> tuple[list[bytes], dict[int, tuple[int, int]]]:
        """The data blocks of a message and its subnodes: recipient table, attachments and attachment table."""
        if depth > _MAX_EMBEDDING:
            raise SpecStoreError("attached messages are nested too deeply")
        sink = SubnodeSink()
        self._message_sizes[id(message)] = 0
        message_values = self._message_values(message)
        blocks = build_property_context(self._pc_properties(message_values), self.capacity, sink)
        entries = self._sink_entries(sink)

        recipient_rows = [
            (index + 1, self._recipient_values(recipient)) for index, recipient in enumerate(message.recipients)
        ]
        table, table_sink = self._table(
            _RECIPIENT_TABLE_NID, self._with_columns_for(real._RECIPIENT_TABLE_SCHEMA, recipient_rows), recipient_rows
        )
        entries[_RECIPIENT_TABLE_NID] = (
            self._store_chunks(table),
            self._subnode_tree(self._sink_entries(table_sink)) if table_sink.payloads else 0,
        )
        if message.attachments:
            rows = []
            for number, attachment in enumerate(message.attachments):
                attachment_nid = int(NodeId.create(NidType.ATTACHMENT, _FIRST_ATTACHMENT_INDEX + number))
                values = real.PstMessageStoreWriter._attachment_row_properties(attachment)
                if values.get("AttachNumber") is not None:  # Outlook does not store it; one that is there stays true
                    values["AttachNumber"] = number
                embedded = attachment.embedded_message
                values.pop("EmbeddedMessage", None)
                own_subnodes: dict[int, tuple[int, int]] = {}
                data_object = values.pop(PropertyTag(0x3701, PropertyType.OBJECT), None)
                object_size = None  # of the data that an object value refers to
                if embedded is None and data_object:
                    object_nid = _EMBEDDED_MESSAGE_INDEX << 5 | _OLE_OBJECT_NID_TYPE
                    own_subnodes[object_nid] = (self._store_chunks(self._split(data_object)), 0)
                    values.pop("AttachDataBinary", None)
                    object_size = len(data_object)
                    reference = struct.pack("<II", object_nid, object_size)
                    values[PropertyTag(0x3701, PropertyType.OBJECT)] = reference
                if embedded is not None:
                    # [MS-PST] 2.4.6.2.2: the data of an attached message is an object that names a subnode
                    parts, inner = self._message_parts(embedded, depth + 1)
                    embedded_nid = int(NodeId.create(NidType.NORMAL_MESSAGE, _EMBEDDED_MESSAGE_INDEX))
                    data_bid, sub_bid = self._store_chunks(parts), self._subnode_tree(inner)
                    own_subnodes[embedded_nid] = (data_bid, sub_bid)
                    values.pop("AttachDataBinary", None)
                    object_size = self._data_sizes[data_bid] + self._data_sizes[sub_bid]
                    values[PropertyTag(0x3701, PropertyType.OBJECT)] = struct.pack("<II", embedded_nid, object_size)
                    values["AttachMethod"] = _ATTACH_EMBEDDED_MESSAGE
                if values.get("AttachMethod") is None:
                    values["AttachMethod"] = _ATTACH_OLE if object_size is not None else _ATTACH_BY_VALUE
                if values.get("RenderingPosition") is None:
                    values["RenderingPosition"] = -1  # not placed in the text
                # as Outlook counts it: the length of every value, an object with the length of what it refers to
                values["AttachSize"] = 0
                size = sum(len(item.data) for item in self._pc_properties(values))
                if object_size is not None:
                    size += object_size - 8
                values["AttachSize"] = size
                rows.append((attachment_nid, values))
                attachment_sink = SubnodeSink()
                attachment_blocks = build_property_context(self._pc_properties(values), self.capacity, attachment_sink)
                own_subnodes.update(self._sink_entries(attachment_sink))
                entries[attachment_nid] = (
                    self._store_chunks(attachment_blocks),
                    self._subnode_tree(own_subnodes) if own_subnodes else 0,
                )
            table, table_sink = self._table(_ATTACHMENT_TABLE_NID, real._ATTACHMENT_TABLE_SCHEMA, rows)
            entries[_ATTACHMENT_TABLE_NID] = (
                self._store_chunks(table),
                self._subnode_tree(self._sink_entries(table_sink)) if table_sink.payloads else 0,
            )
        # as Outlook counts it: the bytes of every data block of the message, subnodes included. The size is an
        # inline number, so writing it does not change what it counts
        size = (len(blocks) - 1) * self.capacity + len(blocks[-1])  # every block of a data tree but the last is full
        for data_bid, sub_bid in entries.values():
            size += self._data_sizes.get(data_bid, 0) + self._data_sizes.get(sub_bid, 0)
        self._message_sizes[id(message)] = message_values["MessageSize"] = size
        blocks = build_property_context(self._pc_properties(message_values), self.capacity, SubnodeSink())
        return blocks, entries

    def build(self) -> PstWriter:
        self._assign()
        for folder in self.root.walk():
            if isinstance(folder, SearchFolder):
                folder.refresh()
        self._collect_named()
        self._write_store()
        for folder in self.root.walk():
            for message in folder.messages:
                self._write_message(message, self.folder_nids[id(folder)])
        for folder in self.root.walk():
            self._write_folder(folder)
        self._write_templates()
        self._write_nameid()
        return self.writer


def build_spec_pst(
    root: PstFolder,
    fmt: PstFormat | str = PstFormat.UNICODE,
    *,
    display_name: str | None = None,
    record_key: bytes | None = None,
) -> bytes:
    """Serialise ``root`` and everything below it as an MS-PST file."""
    return _Builder(root, real._format(fmt), display_name=display_name, record_key=record_key).build().to_bytes()


def save_spec_pst(
    root: PstFolder,
    path: str | Path,
    fmt: PstFormat | str = PstFormat.UNICODE,
    *,
    display_name: str | None = None,
    record_key: bytes | None = None,
) -> None:
    """:func:`build_spec_pst` written to a file without an image of the file in memory."""
    _Builder(root, real._format(fmt), display_name=display_name, record_key=record_key).build().write_file(path)


__all__ = ["SpecStoreError", "build_spec_pst", "save_spec_pst", "encode_value", "CLIENT_BTREE", "HeapBuilder"]
