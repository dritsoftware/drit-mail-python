"""Minimal model-to-real-NDB PST persistence.

This module is deliberately separate from the historical canonical JSON
container.  It stores folders and messages as normal NBT nodes whose property
contexts are backed by HN data blocks and XBLOCK/XXBLOCK references.
"""

from __future__ import annotations

import struct
import uuid
from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any, BinaryIO, overload

from drit_mail._compat.datetime import datetime_to_filetime
from drit_mail.mapi import catalog as _catalog
from drit_mail.mapi import names as _names
from drit_mail.mapi.enums import PropertyType
from drit_mail.mapi.models import MapiAppointment, MapiItem, MapiTask
from drit_mail.mapi.property import NamedProperty, PropertyTag
from drit_mail.pst._format import (
    FormatError,
    HeapClientSignature,
    HeapId,
    HeapNodeId,
    HeapOnNode,
    HeapPageMap,
    LtpProperty,
    MultiBlockPropertyContext,
    NdbHeapWriter,
    NidType,
    NodeId,
    PstAllocationError,
    PstFormat,
    PstWriter,
    TableColumnDescriptor,
    TableContextInfo,
)
from drit_mail.pst._format import (
    NamedProperty as PstNamedProperty,
)
from drit_mail.pst._format import (
    NamedPropertyMap as PstNamedPropertyMap,
)
from drit_mail.rtf import RtfUnsupportedError

from .core import (
    OutlookSearchFolder,
    PstAppointment,
    PstAttachment,
    PstContact,
    PstFolder,
    PstMessage,
    PstParseError,
    PstRecipient,
    PstTask,
)


@dataclass(frozen=True)
class PstStoreInformation:
    """What the message store node of a PST says about the file."""

    display_name: str | None
    record_key: bytes | None
    top_of_folders_nid: int | None
    deleted_items_nid: int | None
    search_root_nid: int | None


# The private properties are ordinary LTP records, not a JSON envelope.
_SCHEMA = 0x7FF0
_NODE_KIND = 0x7FF1
_NODE_FOLDER = 1
_NODE_MESSAGE = 2
_NODE_RECIPIENT = 3
_NODE_ATTACHMENT = 4
_NODE_SEARCH_FOLDER = 5
_PAYLOAD_LENGTH = 0x7FF2
_SEARCH_RESTRICTION = 0x7FF3
_SEARCH_SOURCE_NIDS = 0x7FF4
_SEARCH_FLAGS = 0x7FF5
_PAYLOAD_CHUNK_BASE = 0x6000
_LOCAL_LENGTH_BASE = 0x7E00
_LOCAL_CHUNK_BASE = 0x5000
_LOCAL_MAGIC = 0x564C  # ``LV`` in little-endian

_RECIPIENT_INDEX_BASE = 0x100000
_ATTACHMENT_INDEX_BASE = 0x200000
_PROPERTY_INDEX_BASE = 0x300000
_ATTACHMENT_DATA_BASE = 0x7D00
_INDEX_LIMIT = 0x3FFFFF
_NAMEID_NID = int(NodeId.create(NidType.INTERNAL, 3))  # 0x61
_NAMEID_BUCKET_COUNT = 0x0001
_NAMEID_GUID_STREAM = 0x0002
_NAMEID_ENTRY_STREAM = 0x0003
_NAMEID_STRING_STREAM = 0x0004
_NAMEID_BUCKET_BASE = 0x1000

_STRING = PropertyType.STRING
_STRING8 = PropertyType.STRING8
_BINARY = PropertyType.BINARY
_INT16 = PropertyType.INTEGER16
_INT32 = PropertyType.INTEGER32
_INT64 = PropertyType.INTEGER64
_BOOL = PropertyType.BOOLEAN
_FLOAT32 = PropertyType.FLOATING32
_FLOAT64 = PropertyType.FLOATING64
_CURRENCY = PropertyType.CURRENCY
_FLOATING_TIME = PropertyType.FLOATING_TIME
_TIME = PropertyType.TIME
_GUID = PropertyType.GUID
_OBJECT = PropertyType.OBJECT
_SERVER_ID = PropertyType.SERVER_ID
_RESTRICTION = PropertyType.RESTRICTION
_RULE_ACTION = PropertyType.RULE_ACTION
_ERROR_CODE = PropertyType.ERROR_CODE
_NULL = PropertyType.NULL
_MULTI_TYPES = {int(value) for value in PropertyType if int(value) >= 0x1000}

# Names used by the model map to their canonical MAPI property ids.  Keeping
# this list explicit makes unsupported arbitrary/named properties fail loudly.
_ALIASES: dict[str, tuple[int, PropertyType]] = {
    "DisplayName": (0x3001, _STRING),
    "ContentCount": (0x3602, _INT32),
    "ContentUnreadCount": (0x3603, _INT32),
    "Subfolders": (0x360A, _BOOL),
    "HasSubfolders": (0x360A, _BOOL),
    "ContainerClass": (0x3613, _STRING),
    "LtpRowId": (0x67F2, _INT32),
    "LtpRowVer": (0x67F3, _INT32),
    "LtpParentNid": (0x67F1, _INT32),
    "Subject": (0x0037, _STRING),
    "Body": (0x1000, _STRING),
    "MessageClass": (0x001A, _STRING),
    "BodyRtf": (0x1009, _BINARY),
    "HtmlBody": (0x1013, _STRING),
    "RtfInSync": (0x0E1F, _BOOL),
    "TransportMessageHeaders": (0x007D, _STRING8),
    "CreationTime": (0x3007, _TIME),
    "LastModificationTime": (0x3008, _TIME),
    "EntryId": (0x0FFF, _BINARY),
    "RecordKey": (0x0FF9, _BINARY),
    "SearchKey": (0x300B, _BINARY),
    "Codepage": (0x3FFD, _INT32),
    "InternetCodepage": (0x3FDE, _INT32),
    "MessageFlags": (0x0E07, _INT32),
    "Flags": (0x0E07, _INT32),
    "AddressType": (0x3002, _STRING),
    "EmailAddress": (0x3003, _STRING),
    "RecipientType": (0x0C15, _INT32),
    "RecipientEntryId": (0x0FFF, _BINARY),
    "ObjectType": (0x0FFE, _INT32),
    "DisplayType": (0x3900, _INT32),
    "Responsibility": (0x0E0F, _BOOL),
    "SevenBitDisplayName": (0x39FF, _STRING),
    "SendRichInfo": (0x3A40, _BOOL),
    "ResponseRequested": (0x3902, _BOOL),
    "AttachDataBinary": (0x3701, _BINARY),
    "RenderingPosition": (0x370B, _INT32),
    "AttachMethod": (0x3705, _INT32),
    "AttachLongFilename": (0x3707, _STRING),
    "AttachFilename": (0x3704, _STRING),
    "AttachExtension": (0x3703, _STRING),
    "AttachLongPathname": (0x370D, _STRING),
    "AttachPathname": (0x3708, _STRING),
    "AttachSize": (0x0E20, _INT32),
    "AttachNumber": (0x0E21, _INT32),
    "AttachMimeTag": (0x370E, _STRING),
    "AttachContentBase": (0x3711, _STRING),
    "AttachContentLocation": (0x3710, _STRING),
    "AttachContentId": (0x3712, _STRING),
    "AttachTag": (0x3702, _BINARY),
    "AttachmentFlags": (0x7FFD, _INT32),
    "AttachFlags": (0x7FFD, _INT32),
    "AttachmentHidden": (0x7FFE, _BOOL),
    "AttachmentLinkId": (0x7FFA, _INT32),
    # Private records used by this supported search-folder subset.  They are
    # ordinary MAPI values in the folder property context, not a claim to the
    # full Outlook search-folder definition object.
    "SearchRestriction": (_SEARCH_RESTRICTION, _BINARY),
    "SearchSourceNids": (_SEARCH_SOURCE_NIDS, PropertyType.MULTIPLE_INTEGER32),
    "SearchFlags": (_SEARCH_FLAGS, _INT32),
    # Standard folder hierarchy/content-table properties from MS-PST 2.4.4.
    "MessageStatus": (0x0E17, _INT32),
    "Importance": (0x0017, _INT32),
    "SentRepresentingName": (0x0042, _STRING),
    "MessageDeliveryTime": (0x0E06, _TIME),
    "ClientSubmitTime": (0x0039, _TIME),
    "MessageSize": (0x0E08, _INT32),
    "DisplayTo": (0x0E04, _STRING),
    "DisplayCc": (0x0E03, _STRING),
    "Sensitivity": (0x0036, _INT32),
    "ItemTemporaryFlags": (0x1097, _INT32),
    "ConversationTopic": (0x0070, _STRING),
    "ConversationIndex": (0x0071, _BINARY),
    "ConversationId": (0x3013, _BINARY),
    "SecureSubmitFlags": (0x65C6, _INT32),
    "ReplItemid": (0x0E30, _BINARY),
    "ReplChangenum": (0x0E33, _INT64),
    "ReplVersionHistory": (0x0E34, _BINARY),
    "ReplFlags": (0x0E38, _INT32),
    "ReplCopiedfromVersionhistory": (0x0E3C, _BINARY),
    "ReplCopiedfromItemid": (0x0E3D, _BINARY),
    "MessageToMe": (0x0057, _BOOL),
    "MessageCcMe": (0x0058, _BOOL),
    "PstHiddenCount": (0x6635, _INT32),
    "PstHiddenUnread": (0x6636, _INT32),
    "OfflineAddressBookName": (0x6800, _STRING),
    "OfflineAddressBookTruncatedProperties": (0x6805, PropertyType.MULTIPLE_INTEGER32),
    "SendOutlookRecallReport": (0x6803, _BOOL),
    "ViewDescriptorFlags": (0x7003, _INT32),
    "ViewDescriptorLinkTo": (0x7004, _BINARY),
    "ViewDescriptorViewFolder": (0x7005, _BINARY),
    "ViewDescriptorName": (0x7006, _STRING),
    "ViewDescriptorVersion": (0x7007, _INT32),
    "MapiFormComposeCommand": (0x682F, _STRING),
}

# Fixed schemas are part of the standard table contract.  Empty tables still
# carry these columns; a row's CEB determines which values are present.
_HIERARCHY_TABLE_SCHEMA: tuple[tuple[int, PropertyType], ...] = (
    (0x67F2, _INT32),
    (0x67F3, _INT32),
    (0x3001, _STRING),
    (0x3602, _INT32),
    (0x3603, _INT32),
    (0x360A, _BOOL),
    (0x0E30, _BINARY),
    (0x0E33, _INT64),
    (0x0E34, _BINARY),
    (0x0E38, _INT32),
    (0x3613, _STRING),
    (0x6635, _INT32),
    (0x6636, _INT32),
)
_RECIPIENT_TABLE_SCHEMA: tuple[tuple[int, PropertyType], ...] = (
    (0x67F2, _INT32),
    (0x67F3, _INT32),
    (0x3002, _STRING),
    (0x0FFF, _BINARY),
    (0x3001, _STRING),
    (0x3900, _INT32),
    (0x3003, _STRING),
    (0x0FFE, _INT32),
    (0x0C15, _INT32),
    (0x0FF9, _BINARY),
    (0x0E0F, _BOOL),
    (0x300B, _BINARY),
    (0x3A40, _BOOL),
    (0x39FF, _STRING),
)
_ATTACHMENT_TABLE_SCHEMA: tuple[tuple[int, PropertyType], ...] = (
    (0x67F2, _INT32),
    (0x67F3, _INT32),
    (0x3704, _STRING),
    (0x3705, _INT32),
    (0x0E20, _INT32),
    (0x370B, _INT32),
)
_ASSOCIATED_CONTENTS_TABLE_SCHEMA: tuple[tuple[int, PropertyType], ...] = (
    (0x67F2, _INT32),
    (0x67F3, _INT32),
    (0x3001, _STRING),
    (0x001A, _STRING),
    (0x0E07, _INT32),
    (0x0E17, _INT32),
    (0x6800, _STRING),
    (0x6805, PropertyType.MULTIPLE_INTEGER32),
    (0x6803, _BOOL),
    (0x7003, _INT32),
    (0x7004, _BINARY),
    (0x7006, _STRING),
    (0x7007, _INT32),
    (0x7005, _BINARY),
    (0x682F, _STRING),
)
_CONTENTS_TABLE_SCHEMA: tuple[tuple[int, PropertyType], ...] = (
    (0x67F2, _INT32),
    (0x67F3, _INT32),
    (0x0E17, _INT32),
    (0x001A, _STRING),
    (0x0E07, _INT32),
    (0x0017, _INT32),
    (0x0042, _STRING),
    (0x0037, _STRING),
    (0x0E06, _TIME),
    (0x0039, _TIME),
    (0x0E08, _INT32),
    (0x0E04, _STRING),
    (0x0E03, _STRING),
    (0x0036, _INT32),
    (0x1097, _INT32),
    (0x0070, _STRING),
    (0x0071, _BINARY),
    (0x3013, _BINARY),
    (0x65C6, _INT32),
    (0x3008, _TIME),
    (0x0E30, _BINARY),
    (0x0E33, _INT64),
    (0x0E34, _BINARY),
    (0x0E3D, _BINARY),
    (0x0E3C, _BINARY),
    (0x0E38, _INT32),
    (0x0057, _BOOL),
    (0x0058, _BOOL),
)
_ALIAS_BY_TAG: dict[tuple[int, int], str] = {}
for _alias_name, (_alias_id, _alias_type) in _ALIASES.items():
    _ALIAS_BY_TAG.setdefault((_alias_id, int(_alias_type)), _alias_name)
    if _alias_type == _STRING:
        _ALIAS_BY_TAG.setdefault((_alias_id, int(_STRING8)), _alias_name)


# Calendar and task fields are named properties in a real Outlook store (PidLid*): they have no fixed
# property id, the store's NAMEID map says which id >= 0x8000 means which GUID and LID.  The model
# name, the value type and where Outlook keeps the field (``mapi/catalog.py`` has the GUID and LID).
_NAMED_ALIAS_TYPES: dict[str, PropertyType] = {
    "AppointmentStartWhole": _TIME,
    "AppointmentEndWhole": _TIME,
    "Location": _STRING,
    "AppointmentSubType": _BOOL,
    "IsRecurring": _BOOL,
    "AppointmentSequence": _INT32,
    "BusyStatus": _INT32,
    "ResponseStatus": _INT32,
    "AppointmentRecur": _BINARY,
    "AppointmentTimeZoneDefinitionRecur": _BINARY,
    "TaskRecurrence": _BINARY,
    "TaskStartDate": _TIME,
    "TaskDueDate": _TIME,
    "TaskDateCompleted": _TIME,
    "TaskStatus": _INT32,
    "PercentComplete": _FLOAT64,
}
_NAMED_ALIASES: dict[str, tuple[PstNamedProperty, PropertyType]] = {
    name: (PstNamedProperty(_catalog.LID_IDS[name][0], _catalog.LID_IDS[name][1], False, "model"), value_type)
    for name, value_type in _NAMED_ALIAS_TYPES.items()
}
_NAMED_ALIAS_BY_IDENTITY: dict[tuple[uuid.UUID, int], tuple[str, PropertyType]] = {
    (uuid.UUID(entry.property_set), int(entry.name)): (name, value_type)
    for name, (entry, value_type) in _NAMED_ALIASES.items()
}


def _format(value: PstFormat | str) -> PstFormat:
    return value if isinstance(value, PstFormat) else PstFormat(str(value).lower().replace("_", "-"))


def _node_id(nid_type: NidType, index: int) -> int:
    if not 0 < index <= NodeId.INDEX_MASK:
        raise PstParseError("NID index is outside the supported range")
    return int(NodeId.create(nid_type, index))


def _collection_nid(base: int, message_index: int, row_id: int) -> int:
    if row_id <= 0:
        raise PstParseError("collection row IDs must be positive")
    return _node_id(NidType.LTP, base + message_index * 0x1000 + row_id)


def _pack_scalar(ptype: int, value: Any) -> bytes:
    try:
        if ptype == _INT16:
            return struct.pack("<h", int(value)).ljust(6, b"\0")
        if ptype in (_INT32,):
            return struct.pack("<i", int(value)).ljust(6, b"\0")
        if ptype == _INT64:
            return struct.pack("<q", int(value))
        if ptype == _TIME:
            return struct.pack("<Q", int(value))
        if ptype == _BOOL:
            return struct.pack("<H", 1 if bool(value) else 0).ljust(6, b"\0")
        if ptype == _FLOAT32:
            return struct.pack("<f", float(value)).ljust(6, b"\0")
        if ptype == _FLOAT64:
            raise PstParseError("PtypFloating64 is a variable HN value")
    except (TypeError, ValueError, OverflowError, struct.error) as exc:
        raise PstParseError(f"value cannot be encoded as MAPI type 0x{ptype:04X}") from exc
    raise PstParseError(f"MAPI type 0x{ptype:04X} requires a variable value")


def _unpack_scalar(ptype: int, value: bytes) -> Any:
    if ptype == _INT16:
        return struct.unpack_from("<h", value)[0]
    if ptype == _INT32:
        return struct.unpack_from("<i", value)[0]
    if ptype == _INT64:
        return struct.unpack_from("<q", value)[0]
    if ptype == _BOOL:
        return bool(struct.unpack_from("<H", value)[0])
    if ptype == _FLOAT32:
        return struct.unpack_from("<f", value)[0]
    if ptype == _ERROR_CODE:
        return struct.unpack_from("<I", value)[0]
    if ptype == _FLOAT64:
        # The six-byte LTP value cannot carry a full double.  It is therefore
        # intentionally unsupported rather than silently truncating on write.
        raise PstParseError("PtypFloating64 is not supported in an inline LTP value")
    if ptype == _TIME:
        ticks = struct.unpack_from("<Q", value)[0]
        return datetime(1601, 1, 1, tzinfo=UTC) + __import__("datetime").timedelta(microseconds=ticks // 10)
    raise PstParseError(f"unsupported scalar MAPI type 0x{ptype:04X}")


def _base_type(ptype: int) -> int:
    return ptype & 0x0FFF if ptype >= 0x1000 else ptype


def _is_multi_type(ptype: int) -> bool:
    return ptype in _MULTI_TYPES


def _encode_one_payload(ptype: int, value: Any, fmt: PstFormat) -> bytes:
    base = _base_type(ptype)
    if base in (int(_STRING), int(_STRING8)):
        return _encode_text(value, base, fmt)
    if base in (int(_BINARY), int(_OBJECT), int(_SERVER_ID), int(_RESTRICTION), int(_RULE_ACTION)):
        if not isinstance(value, (bytes, bytearray, memoryview)):
            raise PstParseError(f"unsupported MAPI type 0x{ptype:04X}: values must be bytes for a real PST payload")
        return bytes(value)
    if base == int(_NULL):
        if value is not None:
            raise PstParseError("PtypNull values must be None")
        return b""
    if base == int(_ERROR_CODE):
        return struct.pack("<I", int(value))
    if base == int(_GUID):
        if not hasattr(value, "bytes_le"):
            raise PstParseError("PtypGuid values must be UUID instances")
        return bytes(value.bytes_le)
    if base == int(_TIME):
        if not isinstance(value, datetime):
            raise PstParseError("PtypTime values must be datetime instances")
        instant = value if value.tzinfo is not None else value.replace(tzinfo=UTC)
        return struct.pack("<Q", datetime_to_filetime(instant))
    if base in (int(_INT64), int(_CURRENCY)):
        return struct.pack("<q", int(value))
    if base in (int(_FLOAT64), int(_FLOATING_TIME)):
        return struct.pack("<d", float(value))
    if base in (int(_INT16), int(_INT32), int(_BOOL), int(_FLOAT32)):
        sizes = {int(_INT16): 2, int(_BOOL): 2, int(_INT32): 4, int(_FLOAT32): 4}
        return bytes(_pack_scalar(base, value)[: sizes[base]])
    raise PstParseError(f"MAPI property type 0x{ptype:04X} is unsupported")


def _encode_payload(ptype: int, value: Any, fmt: PstFormat) -> bytes:
    if not _is_multi_type(ptype):
        return _encode_one_payload(ptype, value, fmt)
    if not isinstance(value, (list, tuple)):
        raise PstParseError(f"MAPI multi-value type 0x{ptype:04X} requires a sequence")
    # MV payloads use a count followed by length-delimited values.  The
    # length prefixes are required for binary/string/object members and also
    # make malformed/truncated chains diagnosable before model conversion.
    encoded = [_encode_one_payload(ptype, item, fmt) for item in value]
    return struct.pack("<I", len(encoded)) + b"".join(struct.pack("<I", len(item)) + item for item in encoded)


def _decode_one_payload(ptype: int, payload: bytes, fmt: PstFormat) -> Any:
    base = _base_type(ptype)
    if base in (int(_STRING), int(_STRING8)):
        return _decode_text(payload, base, fmt)
    if base in (int(_BINARY), int(_OBJECT), int(_SERVER_ID), int(_RESTRICTION), int(_RULE_ACTION)):
        return payload
    if base == int(_NULL):
        if payload:
            raise PstParseError("PtypNull payload must be empty")
        return None
    if base == int(_ERROR_CODE):
        if len(payload) != 4:
            raise PstParseError("PtypErrorCode payload is not 4 bytes")
        return struct.unpack("<I", payload)[0]
    if base == int(_GUID):
        if len(payload) != 16:
            raise PstParseError("PtypGuid payload is not 16 bytes")
        return __import__("uuid").UUID(bytes_le=payload)
    if base == int(_INT64):
        if len(payload) != 8:
            raise PstParseError("PtypInteger64 payload is not 8 bytes")
        return struct.unpack("<q", payload)[0]
    if base == int(_TIME):
        if len(payload) != 8:
            raise PstParseError("PtypTime payload is not 8 bytes")
        ticks = struct.unpack("<Q", payload)[0]
        return datetime(1601, 1, 1, tzinfo=UTC) + timedelta(microseconds=ticks // 10)
    if base == int(_CURRENCY):
        if len(payload) != 8:
            raise PstParseError("PtypCurrency payload is not 8 bytes")
        return struct.unpack("<q", payload)[0]
    if base in (int(_FLOAT64), int(_FLOATING_TIME)):
        if len(payload) != 8:
            raise PstParseError("floating64 payload is not 8 bytes")
        return struct.unpack("<d", payload)[0]
    if base == int(_INT16):
        return struct.unpack("<h", payload[:2])[0]
    if base == int(_INT32):
        return struct.unpack("<i", payload[:4])[0]
    if base == int(_BOOL):
        return bool(struct.unpack("<H", payload[:2])[0])
    if base == int(_FLOAT32):
        return struct.unpack("<f", payload[:4])[0]
    raise PstParseError(f"unsupported variable MAPI type 0x{ptype:04X}")


def _decode_external_multi_payload(ptype: int, payload: bytes, fmt: PstFormat) -> list[Any]:
    if len(payload) < 4:
        raise PstParseError("external multi-value payload is missing its count")
    count = struct.unpack_from("<I", payload)[0]
    base = _base_type(ptype)
    if base in (
        int(_INT16),
        int(_BOOL),
        int(_INT32),
        int(_FLOAT32),
        int(_INT64),
        int(_TIME),
        int(_CURRENCY),
        int(_FLOAT64),
        int(_FLOATING_TIME),
        int(_GUID),
    ):
        size = {
            int(_INT16): 2,
            int(_BOOL): 2,
            int(_INT32): 4,
            int(_FLOAT32): 4,
            int(_INT64): 8,
            int(_TIME): 8,
            int(_CURRENCY): 8,
            int(_FLOAT64): 8,
            int(_FLOATING_TIME): 8,
            int(_GUID): 16,
        }[base]
        # MS-PST: a multi-value of a fixed-size type is the values one after the other (no count)
        if len(payload) % size == 0:
            return [
                _decode_one_payload(ptype, payload[index : index + size], fmt) for index in range(0, len(payload), size)
            ]
        raise PstParseError("external fixed-size multi-value payload has an invalid length")
    table_end = 4 + count * 4
    if table_end > len(payload):
        raise PstParseError("external multi-value payload is truncated before offsets")
    offsets = [struct.unpack_from("<I", payload, 4 + index * 4)[0] for index in range(count)]
    result: list[Any] = []
    previous = table_end
    for index, start in enumerate(offsets):
        end = offsets[index + 1] if index + 1 < count else len(payload)
        if start != previous or end < start or end > len(payload):
            raise PstParseError("external multi-value member offset is invalid")
        result.append(_decode_one_payload(ptype, payload[start:end], fmt))
        previous = end
    if previous != len(payload):
        raise PstParseError("external multi-value payload has trailing bytes")
    return result


def _decode_payload_value(ptype: int, payload: bytes, fmt: PstFormat) -> Any:
    if not _is_multi_type(ptype):
        return _decode_one_payload(ptype, payload, fmt)
    if len(payload) < 4:
        raise PstParseError("multi-value payload is missing its count")
    count = struct.unpack_from("<I", payload)[0]
    offset = 4
    result: list[Any] = []
    for _ in range(count):
        if offset + 4 > len(payload):
            raise PstParseError("multi-value payload is truncated before a member length")
        size = struct.unpack_from("<I", payload, offset)[0]
        offset += 4
        if size > len(payload) - offset:
            raise PstParseError("multi-value member exceeds its payload chain")
        result.append(_decode_one_payload(ptype, payload[offset : offset + size], fmt))
        offset += size
    if offset != len(payload):
        raise PstParseError("multi-value payload has trailing bytes")
    return result


def _payload_context(payload: bytes) -> MultiBlockPropertyContext:
    if len(payload) > 0xFFFFFF:
        raise PstParseError("variable property exceeds the supported 16 MiB limit")
    values = [LtpProperty(_PAYLOAD_LENGTH, int(_INT32), struct.pack("<I", len(payload)).ljust(6, b"\0"))]
    for index in range(0, len(payload), 6):
        property_id = _PAYLOAD_CHUNK_BASE + index // 6
        if property_id > 0x6FFF:
            raise PstParseError("variable property requires too many LTP chunks")
        values.append(LtpProperty(property_id, int(_BINARY), payload[index : index + 6].ljust(6, b"\0")))
    return MultiBlockPropertyContext(values)


def _decode_payload(context: MultiBlockPropertyContext) -> bytes:
    length_record = context.get(_PAYLOAD_LENGTH, int(_INT32))
    if length_record is None:
        raise PstParseError("variable-value subnode has no length record")
    length = struct.unpack_from("<I", length_record.value_or_hnid)[0]
    chunks = [item for item in context.values() if _PAYLOAD_CHUNK_BASE <= item.property_id <= 0x6FFF]
    chunks.sort(key=lambda item: item.property_id)
    data = b"".join(item.value_or_hnid for item in chunks)
    if len(data) < length:
        raise PstParseError("variable-value subnode is truncated")
    return data[:length]


def _encode_text(value: str, ptype: int, fmt: PstFormat) -> bytes:
    if not isinstance(value, str):
        raise PstParseError(f"MAPI type 0x{ptype:04X} requires a string")
    if ptype == _STRING and fmt is not PstFormat.ANSI:
        return value.encode("utf-16le") + b"\0\0"
    if ptype in (_STRING, _STRING8):
        try:
            return value.encode("cp1252") + b"\0"
        except UnicodeEncodeError as exc:
            raise PstParseError("ANSI/string8 properties require cp1252 text") from exc
    raise PstParseError("invalid text property type")


def _decode_text(value: bytes, ptype: int, fmt: PstFormat) -> str:
    try:
        if ptype == _STRING and fmt is not PstFormat.ANSI:
            return value.decode("utf-16le").rstrip("\0")
        return value.rstrip(b"\0").decode("cp1252")
    except UnicodeDecodeError as exc:
        raise PstParseError("property text has an unsupported encoding") from exc


def _to_store_named_property(key: NamedProperty) -> PstNamedProperty:
    if key.property_set.int <= 1:
        raise PstParseError("named properties from arbitrary Outlook schemas are not supported by the real PST subset")
    return PstNamedProperty(str(key.property_set), key.name, isinstance(key.name, str), "model")


def _named_property_from_store(entry: PstNamedProperty, property_type: int) -> NamedProperty:
    try:
        value_type = PropertyType(property_type)
    except ValueError as exc:
        raise PstParseError(f"named property 0x{property_type:04X} has an unsupported value type") from exc
    try:
        property_set = uuid.UUID(entry.property_set)
    except (ValueError, AttributeError) as exc:
        raise PstParseError("named property has an invalid property-set GUID") from exc
    return NamedProperty(property_set, entry.name, value_type)


# Files that this library wrote before the fields were named properties keep them under these private
# ids.  They are still read (and written as named properties by the next save).  0x7007 is also the id of
# ``ViewDescriptorVersion``: a message that has the other view descriptor properties is a view.
_LEGACY_CALENDAR_IDS: dict[tuple[int, int], str] = {
    (0x7001, int(_TIME)): "AppointmentStartWhole",
    (0x7002, int(_TIME)): "AppointmentEndWhole",
    (0x7003, int(_STRING)): "Location",
    (0x7003, int(_STRING8)): "Location",
    (0x7004, int(_BOOL)): "AppointmentSubType",
    (0x7005, int(_BOOL)): "IsRecurring",
    (0x7006, int(_INT32)): "AppointmentSequence",
    (0x7007, int(_INT32)): "BusyStatus",
    (0x7008, int(_INT32)): "ResponseStatus",
    (0x7009, int(_BINARY)): "AppointmentRecur",
    (0x700B, int(_BINARY)): "AppointmentTimeZoneDefinitionRecur",
    (0x7010, int(_TIME)): "TaskStartDate",
    (0x7011, int(_TIME)): "TaskDueDate",
    (0x7012, int(_TIME)): "TaskDateCompleted",
    (0x7013, int(_INT32)): "TaskStatus",
    (0x7014, int(_FLOAT64)): "PercentComplete",
    (0x7015, int(_BINARY)): "TaskRecurrence",
}
_VIEW_DESCRIPTOR_MARKS = {
    (0x7005, int(_BINARY)),
    (0x7006, int(_STRING)),
    (0x7006, int(_STRING8)),
}


def _legacy_calendar_name(property_id: int, property_type: int, is_view: bool) -> str | None:
    name = _LEGACY_CALENDAR_IDS.get((property_id, property_type))
    if name == "BusyStatus" and is_view:
        return None
    return name


def _model_name_of_named(entry: PstNamedProperty | None, property_type: int) -> str | None:
    """The model's name for a numeric named property of Outlook's calendar/task sets, else None."""
    if entry is None or entry.is_string or not isinstance(entry.name, int):
        return None
    try:
        identity = (uuid.UUID(entry.property_set), entry.name)
    except ValueError:
        return None
    found = _NAMED_ALIAS_BY_IDENTITY.get(identity)
    if found is None or int(found[1]) != property_type:
        return None
    return found[0]


# The names above are the ones that need care (a fixed type, a second spelling). Every other property of the model
# has the number that DRIT.Mail for .NET uses (``mapi/catalog.py``), as in a MSG file.
def _catalog_type(value: Any) -> PropertyType | None:
    """The wire type of a value of a catalog property, or None when there is none."""
    if isinstance(value, bool):
        return PropertyType.BOOLEAN
    if isinstance(value, str):
        return PropertyType.STRING
    if isinstance(value, (bytes, bytearray, memoryview)):
        return PropertyType.BINARY
    if isinstance(value, datetime):
        return PropertyType.TIME
    if isinstance(value, float):
        return PropertyType.FLOATING64
    if isinstance(value, int):
        return PropertyType.INTEGER32 if -(2**31) <= value < 2**32 else PropertyType.INTEGER64
    if isinstance(value, uuid.UUID):
        return PropertyType.GUID
    if isinstance(value, (list, tuple)) and value:
        return {
            str: PropertyType.MULTIPLE_STRING,
            bytes: PropertyType.MULTIPLE_BINARY,
            int: PropertyType.MULTIPLE_INTEGER32,
        }.get(type(value[0]))
    return None


def _named_entry_of(key: Any) -> PstNamedProperty | None:
    """The named property that a model name is stored as, or None for a name with a property tag (or no number)."""
    if not isinstance(key, str):
        return None
    if key in _NAMED_ALIASES:
        return _NAMED_ALIASES[key][0]
    if key in _names.STRING_PROPERTIES:
        string_set, name = _names.STRING_PROPERTIES[key]
        return PstNamedProperty(str(string_set), name, True, "model")
    if key in _ALIASES or key in _catalog.TAG_IDS or key not in _catalog.LID_IDS:
        return None
    property_set, long_id = _catalog.LID_IDS[key]
    return PstNamedProperty(property_set, long_id, False, "model")


def _catalog_model_name(
    property_id: int, property_type: int, named_entry: PstNamedProperty | None, value: Any
) -> str | None:
    """The model name of a property read from a file, when writing the value under that name gives the same type."""
    if named_entry is not None:
        find = _names.string_model_name if named_entry.is_string else _names.lid_name
        try:
            name = find(uuid.UUID(named_entry.property_set), named_entry.name)
        except ValueError:
            return None
    elif property_id < 0x8000:
        name = _names.tag_name(property_id)
    else:
        return None
    if name is None or name in _ALIASES or name in _NAMED_ALIASES:
        return None
    wire_type = _catalog_type(value)
    if wire_type is None:
        return None
    # String8 is the 8-bit spelling of String (and the same for lists of them)
    if int(wire_type) != (property_type | 0x0001 if property_type & 0x0FFF == int(_STRING8) else property_type):
        return None
    return name


def _key_tag(
    key: Any,
    value: Any,
    fmt: PstFormat,
    named_map: PstNamedPropertyMap | None = None,
) -> tuple[int, int, str | None]:
    """The property id and wire type of a model key. An ANSI file has the 8-bit string types."""
    property_id, property_type, name = _unicode_key_tag(key, value, fmt, named_map)
    if fmt is PstFormat.ANSI and property_type & 0x0FFF == int(_STRING):
        property_type = property_type & 0xF000 | int(_STRING8)
    return property_id, property_type, name


def _unicode_key_tag(
    key: Any,
    value: Any,
    fmt: PstFormat,
    named_map: PstNamedPropertyMap | None = None,
) -> tuple[int, int, str | None]:
    if isinstance(key, str) and key in _NAMED_ALIASES:
        if named_map is None:
            raise PstParseError("named properties require a real PST name-ID map")
        entry, property_type = _NAMED_ALIASES[key]
        return named_map.add(entry), int(property_type), key
    if isinstance(key, str):
        if key in _ALIASES:
            property_id, property_type = _ALIASES[key]
        else:
            wire_type = _catalog_type(value)
            named = _named_entry_of(key)
            if wire_type is None:
                raise PstParseError(f"cannot store a value of type {type(value).__name__} in property {key!r}")
            if named is None and key not in _catalog.TAG_IDS:
                # a custom property: a named property of the public strings set, as Outlook stores them
                named = PstNamedProperty(str(_names.PS_PUBLIC_STRINGS), key, True, "model")
            if named is not None:
                if named_map is None:
                    raise PstParseError("named properties require a real PST name-ID map")
                property_id = named_map.add(named)
            else:
                property_id = _catalog.TAG_IDS[key]
            property_type = wire_type
        if property_type == _STRING and fmt is PstFormat.ANSI:
            property_type = _STRING8
        return property_id, int(property_type), key
    if isinstance(key, NamedProperty):
        if named_map is None:
            raise PstParseError("named properties require a real PST name-ID map")
        property_type = key.property_type
        if property_type == PropertyType.UNSPECIFIED:
            if isinstance(value, bool):
                property_type = PropertyType.BOOLEAN
            elif isinstance(value, str):
                property_type = PropertyType.STRING
            elif isinstance(value, (bytes, bytearray, memoryview)):
                property_type = PropertyType.BINARY
            elif isinstance(value, int):
                property_type = PropertyType.INTEGER32
            elif isinstance(value, float):
                property_type = PropertyType.FLOATING64
            elif isinstance(value, datetime):
                property_type = PropertyType.TIME
            else:
                raise PstParseError(f"cannot infer named property type for {type(value).__name__}")
        if property_type == _STRING and fmt is PstFormat.ANSI:
            property_type = _STRING8
        return named_map.add(_to_store_named_property(key)), int(property_type), None
    if isinstance(key, PropertyTag):
        return key.property_id, int(key.property_type), None
    if isinstance(key, int):
        try:
            tag = PropertyTag.from_value(key)
        except ValueError as exc:
            raise PstParseError(f"property key 0x{key:X} has an unsupported type") from exc
        return tag.property_id, int(tag.property_type), None
    raise PstParseError(f"property key {key!r} is not supported by the real PST subset")


def _encode_property(
    key: Any,
    value: Any,
    fmt: PstFormat,
    *,
    external: bool,
    ordinal: int,
    named_map: PstNamedPropertyMap | None = None,
) -> tuple[LtpProperty, tuple[int, MultiBlockPropertyContext | bytes] | None]:
    property_id, property_type, _ = _key_tag(key, value, fmt, named_map)
    if not 0 <= property_id <= 0xFFFF:
        raise PstParseError("property id must fit uint16")
    if value is None:
        raise PstParseError(f"property 0x{property_id:04X} has no encodable value")
    inline = property_type in {int(_INT16), int(_INT32), int(_BOOL), int(_FLOAT32)}
    if inline:
        return LtpProperty(property_id, property_type, _pack_scalar(property_type, value)), None
    payload = _encode_payload(property_type, value, fmt)
    if not payload:
        return LtpProperty(property_id, property_type, b"\0" * 6), None
    if external:
        child_id = _node_id(NidType.LTP, _PROPERTY_INDEX_BASE + ordinal)
        return LtpProperty(property_id, property_type, child_id.to_bytes(6, "little")), (
            child_id,
            payload,
        )
    if ordinal > 15 or len(payload) > 255 * 6:
        raise PstParseError("nested variable property is too large for the local LTP metadata subset")
    token = struct.pack("<HH", _LOCAL_MAGIC, ordinal) + b"\0\0"
    local_values = [
        LtpProperty(
            _LOCAL_LENGTH_BASE + ordinal,
            int(_INT32),
            struct.pack("<I", len(payload)).ljust(6, b"\0"),
        )
    ]
    for index in range(0, len(payload), 6):
        local_values.append(
            LtpProperty(
                _LOCAL_CHUNK_BASE + ordinal * 256 + index // 6,
                int(_BINARY),
                payload[index : index + 6].ljust(6, b"\0"),
            )
        )
    return LtpProperty(property_id, property_type, token), (
        0,
        MultiBlockPropertyContext(local_values),
    )


def _decode_local_payload(context: MultiBlockPropertyContext, ordinal: int) -> bytes:
    length_record = context.get(_LOCAL_LENGTH_BASE + ordinal, int(_INT32))
    if length_record is None:
        raise PstParseError("local variable property has no length record")
    length = struct.unpack_from("<I", length_record.value_or_hnid)[0]
    start = _LOCAL_CHUNK_BASE + ordinal * 256
    chunks = [item for item in context.values() if start <= item.property_id < start + 256]
    chunks.sort(key=lambda item: item.property_id)
    data = b"".join(item.value_or_hnid for item in chunks)
    if len(data) < length:
        raise PstParseError("local variable property is truncated")
    return data[:length]


def _encode_item(
    item: MapiItem,
    fmt: PstFormat,
    kind: int,
    *,
    external: bool,
    named_map: PstNamedPropertyMap | None = None,
) -> tuple[MultiBlockPropertyContext, dict[int, MultiBlockPropertyContext | bytes]]:
    values = [
        LtpProperty(_SCHEMA, int(_INT32), struct.pack("<i", 1).ljust(6, b"\0")),
        LtpProperty(_NODE_KIND, int(_INT32), struct.pack("<i", kind).ljust(6, b"\0")),
    ]
    children: dict[int, MultiBlockPropertyContext | bytes] = {}
    seen_wires: set[tuple[int, int]] = set()
    ordinal = 0
    for key, value in item.properties.as_dict().items():
        if value is None:
            continue
        wire_key = _key_tag(key, value, fmt, named_map)[:2]
        if wire_key in seen_wires:
            raise PstParseError(f"duplicate wire property 0x{wire_key[0]:04X}/0x{wire_key[1]:04X}")
        seen_wires.add(wire_key)
        record, child = _encode_property(
            key,
            value,
            fmt,
            external=external,
            ordinal=ordinal,
            named_map=named_map,
        )
        values.append(record)
        if child is not None:
            if child[0]:
                children[child[0]] = child[1]
            else:
                local_context = child[1]
                if not isinstance(local_context, MultiBlockPropertyContext):
                    raise PstParseError("local variable property has no HN context")
                values.extend(local_context.values())
        ordinal += 1
    return MultiBlockPropertyContext(values, real_layout=True), children


def _plain_subject(subject: str) -> str:
    r"""The subject without the marker Outlook and Exchange put in front of it.

    A stored subject starts with U+0001 and one character that counts the prefix (``"RE: "``) plus one:
    ``"\u0001\u0005RE: status"``, or ``"\u0001\u0001status"`` when there is no prefix ([MS-OXPROPS] PidTagSubject).
    """
    if len(subject) >= 2 and subject[0] == "\u0001":
        return subject[2:]
    return subject


def _decode_item(
    context: MultiBlockPropertyContext,
    fmt: PstFormat,
    *,
    children: Mapping[int, MultiBlockPropertyContext | bytes],
    named_map: PstNamedPropertyMap | None = None,
    raw_heap: HeapOnNode | None = None,
    require_schema: bool = True,
    catalog_names: bool = True,
) -> dict[Any, Any]:
    schema = context.get(_SCHEMA, int(_INT32))
    if require_schema and (schema is None or struct.unpack_from("<i", schema.value_or_hnid)[0] != 1):
        raise PstParseError("unsupported real PST model schema")
    result: dict[Any, Any] = {}
    # In a file of another program one property that cannot be read is left out; it must not hide the item.
    lenient = raw_heap is not None
    present = {(p.property_id, p.property_type) for p in context.values()}
    # 0x7007 is a view's version unless the message has view-less calendar fields of the old layout
    is_view = bool(present & _VIEW_DESCRIPTOR_MARKS) or not any(
        key in _LEGACY_CALENDAR_IDS and key != (0x7007, int(_INT32)) for key in present
    )
    for item in context.values():
        if (
            item.property_id in (_SCHEMA, _NODE_KIND)
            or _PAYLOAD_CHUNK_BASE <= item.property_id <= 0x6FFF
            or _LOCAL_LENGTH_BASE <= item.property_id < _LOCAL_LENGTH_BASE + 16
            or _LOCAL_CHUNK_BASE <= item.property_id <= 0x5FFF
        ):
            continue
        property_id, property_type = item.property_id, item.property_type
        named_entry = named_map.resolve(property_id) if named_map is not None else None
        if property_id >= 0x8000 and named_map is not None and named_entry is None and not lenient:
            raise PstParseError(f"named property 0x{property_id:04X} is missing from the NAMEID map")
        if property_id >= 0x8000 and named_entry is None and lenient:
            continue  # a named property of a name that the map does not have
        alias = _ALIAS_BY_TAG.get((property_id, property_type))
        if not lenient and named_entry is None and property_id < 0x8000:
            legacy = _legacy_calendar_name(property_id, property_type, is_view)
            if legacy is not None and (alias is None or legacy == "BusyStatus"):
                alias = legacy
        model_name = _model_name_of_named(named_entry, property_type)
        if model_name is not None:
            key: Any = model_name
        elif named_entry is not None:
            key = _named_property_from_store(named_entry, property_type)
        elif alias is not None:
            key = alias
        elif property_type in {int(value) for value in PropertyType}:
            key = PropertyTag(property_id, PropertyType(property_type))
        else:
            key = (property_id << 16) | property_type
        if property_type in {int(_INT16), int(_INT32), int(_BOOL), int(_FLOAT32), int(_ERROR_CODE)}:
            value = _unpack_scalar(property_type, item.value_or_hnid)
        else:
            ref = int.from_bytes(item.value_or_hnid[:4], "little")
            if item.value_or_hnid[:2] == struct.pack("<H", _LOCAL_MAGIC):
                payload = _decode_local_payload(context, struct.unpack_from("<H", item.value_or_hnid, 2)[0])
            else:
                if ref == 0:
                    payload = b""
                elif raw_heap is not None and HeapId(ref).type == 0:
                    payload = raw_heap.allocation_for_hid(HeapId(ref))
                else:
                    child = children.get(ref)
                    if child is None and lenient:
                        continue
                    if child is None:
                        raise PstParseError(f"property 0x{property_id:04X} references a missing HN subnode")
                    if isinstance(child, MultiBlockPropertyContext):
                        payload = _decode_payload(child)
                    else:
                        payload = bytes(child)
            try:
                if raw_heap is not None and _is_multi_type(property_type):
                    value = _decode_external_multi_payload(property_type, payload, fmt)
                else:
                    value = _decode_payload_value(property_type, payload, fmt)
            except (PstParseError, struct.error):
                if lenient:
                    continue
                raise
        # the old layout of this library keeps attachment data under private ids that the catalog also knows
        private = raw_heap is None and _ATTACHMENT_DATA_BASE <= property_id < _ATTACHMENT_DATA_BASE + 0x100
        if catalog_names and not private and not isinstance(key, str):
            name = _catalog_model_name(property_id, property_type, named_entry, value)
            if name is not None and name not in result:
                key = name
        result[key] = value
    if "Location" not in result:
        for key in tuple(result):
            if isinstance(key, PropertyTag) and key.property_id == _names.LOCATION_TAG and isinstance(result[key], str):
                result["Location"] = result.pop(key)
                break
    subject = result.get("Subject")
    if isinstance(subject, str):
        result["Subject"] = _plain_subject(subject)
    return result


@dataclass(frozen=True)
class PstTableRow:
    """A decoded PST table row with its stable ID and CEB bytes."""

    row_id: int
    properties: dict[Any, Any]
    row_version: int
    existence: bytes = b""


@dataclass(frozen=True)
class PstTableContext:
    """A standard TCINFO/row-index/row-matrix table stored in one HN node."""

    info: TableContextInfo
    rows: tuple[PstTableRow, ...]

    @property
    def columns(self) -> tuple[TableColumnDescriptor, ...]:
        return self.info.columns

    @property
    def row_index(self) -> dict[int, int]:
        return {row.row_id: index for index, row in enumerate(self.rows)}


def _table_data_size(property_type: int) -> int:
    if property_type in (int(_INT16), int(_BOOL)):
        return 2
    if property_type in (int(_INT32), int(_FLOAT32)):
        return 4
    if (
        property_type
        in (
            int(_STRING),
            int(_STRING8),
            int(_BINARY),
            int(_GUID),
            int(PropertyType.OBJECT),
            int(PropertyType.SERVER_ID),
        )
        or property_type >= 0x1000
    ):
        return 4
    if property_type in (
        int(_INT64),
        int(_TIME),
        int(_FLOAT64),
        int(_FLOATING_TIME),
        int(_CURRENCY),
    ):
        return 8
    raise PstParseError(f"MAPI type 0x{property_type:04X} is unsupported in a table")


def _table_encode_value(
    key: Any,
    value: Any,
    fmt: PstFormat,
    named_map: PstNamedPropertyMap | None = None,
) -> tuple[int, int, bytes]:
    property_id, property_type, _ = _key_tag(key, value, fmt, named_map)
    if _is_multi_type(property_type):
        payload = _encode_payload(property_type, value, fmt)
    elif property_type in (int(_STRING), int(_STRING8)):
        payload = _encode_text(value, property_type, fmt)
    elif property_type in (int(_BINARY), int(_OBJECT)):
        if not isinstance(value, (bytes, bytearray, memoryview)):
            raise PstParseError("binary/object table properties must be bytes")
        payload = bytes(value)
    elif property_type == int(_GUID):
        if not hasattr(value, "bytes_le"):
            raise PstParseError("PtypGuid table values must be UUID instances")
        payload = value.bytes_le
    elif property_type == int(_TIME):
        if not isinstance(value, datetime):
            raise PstParseError("PtypTime table values must be datetime instances")
        instant = value if value.tzinfo is not None else value.replace(tzinfo=UTC)
        payload = struct.pack("<Q", datetime_to_filetime(instant))
    elif property_type == int(_INT16):
        payload = struct.pack("<h", int(value))
    elif property_type == int(_INT32):
        payload = struct.pack("<i", int(value))
    elif property_type == int(_INT64):
        payload = struct.pack("<q", int(value))
    elif property_type == int(_BOOL):
        payload = struct.pack("<H", 1 if bool(value) else 0)
    elif property_type == int(_FLOAT32):
        payload = struct.pack("<f", float(value))
    elif property_type in (int(_FLOAT64), int(_FLOATING_TIME)):
        payload = struct.pack("<d", float(value))
    elif property_type == int(_CURRENCY):
        payload = struct.pack("<q", int(value))
    else:
        raise PstParseError(f"MAPI type 0x{property_type:04X} is unsupported in a table")
    return property_id, property_type, payload


def _table_decode_value(
    property_id: int,
    property_type: int,
    raw: bytes,
    allocations: tuple[bytes, ...],
    fmt: PstFormat,
) -> Any:
    if _table_data_size(property_type) == 4 and property_type not in (int(_INT32), int(_FLOAT32)):
        if len(raw) != 4:
            raise PstParseError("table HNID cell has an invalid width")
        hid = HeapId(struct.unpack("<I", raw)[0])
        index = hid.index
        if index <= 0 or index > len(allocations):
            raise PstParseError(f"table property 0x{property_id:04X} references a missing HN allocation")
        value = allocations[index - 1]
        if _is_multi_type(property_type):
            return _decode_payload_value(property_type, value, fmt)
        if property_type in (int(_STRING), int(_STRING8)):
            return _decode_text(value, property_type, fmt)
        if property_type == int(_GUID):
            if len(value) != 16:
                raise PstParseError("table GUID allocation is not 16 bytes")
            import uuid

            return uuid.UUID(bytes_le=value)
        return bytes(value)
    try:
        if property_type == int(_INT16):
            return struct.unpack("<h", raw)[0]
        if property_type == int(_INT32):
            return struct.unpack("<i", raw)[0]
        if property_type == int(_INT64):
            return struct.unpack("<q", raw)[0]
        if property_type == int(_BOOL):
            if len(raw) == 1:
                return bool(raw[0])
            return bool(struct.unpack("<H", raw)[0])
        if property_type == int(_FLOAT32):
            return struct.unpack("<f", raw)[0]
        if property_type in (int(_FLOAT64), int(_FLOATING_TIME)):
            return struct.unpack("<d", raw)[0]
        if property_type in (int(_TIME), int(_CURRENCY)):
            value = struct.unpack("<q", raw)[0]
            if property_type == int(_TIME):
                return datetime(1601, 1, 1, tzinfo=UTC) + timedelta(microseconds=value // 10)
            return value
    except struct.error as exc:
        raise PstParseError("table scalar cell has an invalid width") from exc
    raise PstParseError(f"MAPI type 0x{property_type:04X} is unsupported in a table")


def _table_properties(
    rows: Iterable[tuple[int, Mapping[Any, Any]]],
    fmt: PstFormat,
    named_map: PstNamedPropertyMap | None = None,
    schema: Iterable[tuple[int, PropertyType]] = (),
) -> list[tuple[int, int]]:
    result: list[tuple[int, int]] = [
        (
            property_id,
            int(_STRING8 if property_type == _STRING and fmt is PstFormat.ANSI else property_type),
        )
        for property_id, property_type in schema
    ]
    schema_tags = set(result)
    if not result:
        result = [(0x67F2, int(_INT32)), (0x67F3, int(_INT32))]
    elif (0x67F2, int(_INT32)) not in result or (0x67F3, int(_INT32)) not in result:
        raise PstParseError("standard PST table schema must contain LTP row columns")
    seen = set(result)
    for _, properties in rows:
        for key, value in properties.items():
            if value is None:
                continue
            property_id, property_type, _ = _key_tag(key, value, fmt, named_map)
            tag = (property_id, property_type)
            if schema_tags and tag not in schema_tags:
                # Node-context properties outside the table projection remain
                # persisted on the message/child context and are not columns.
                continue
            _table_encode_value(key, value, fmt, named_map)
            if property_id in {item[0] for item in seen} and tag not in seen:
                raise PstParseError(f"unsupported conflicting table types for property 0x{property_id:04X}")
            if tag not in seen:
                result.append(tag)
                seen.add(tag)
    return result


def _table_to_bytes(
    rows: Iterable[tuple[int, Mapping[Any, Any]]],
    fmt: PstFormat,
    max_size: int,
    named_map: PstNamedPropertyMap | None = None,
    schema: Iterable[tuple[int, PropertyType]] = (),
) -> tuple[bytes, PstTableContext]:
    materialized = [(int(row_id), dict(properties)) for row_id, properties in rows]
    tags = _table_properties(materialized, fmt, named_map, schema)
    columns_by_size: list[tuple[int, int]] = []
    columns: list[TableColumnDescriptor] = []
    for bit, (property_id, property_type) in enumerate(tags):
        columns.append(TableColumnDescriptor(property_id, property_type, 0, _table_data_size(property_type), bit))
    for data_size in (8, 4, 2, 1):
        columns_by_size.extend(
            (index, column.data_size) for index, column in enumerate(columns) if column.data_size == data_size
        )
    offset = 0
    for index, data_size in columns_by_size:
        column = columns[index]
        columns[index] = TableColumnDescriptor(
            column.property_id, column.property_type, offset, data_size, column.existence_bit
        )
        offset += data_size
    # Preserve the descriptor order for the CEB bit map while placing values by ibData.
    ceb_size = (len(columns) + 7) // 8
    row_size = offset + ceb_size
    info = TableContextInfo(
        len(columns),
        (
            sum(size for _, size in columns_by_size if size >= 4),
            sum(size for _, size in columns_by_size if size >= 4)
            + sum(size for _, size in columns_by_size if size == 2),
            offset,
            row_size,
        ),
        HeapId.create(2, 0),
        HeapNodeId(HeapId.create(3, 0).value),
        HeapId(0),
        tuple(columns),
        int(HeapClientSignature.TABLE_CONTEXT),
    )
    info.validate()
    payloads: list[bytes] = []
    matrix = bytearray()
    schema_tags = {
        (
            item_id,
            int(_STRING8 if item_type == _STRING and fmt is PstFormat.ANSI else item_type),
        )
        for item_id, item_type in schema
    }
    by_tag = {(column.property_id, column.property_type): column for column in columns}
    for row_index, (row_id, properties) in enumerate(materialized):
        if not 0 <= row_id <= 0xFFFFFFFF:
            raise PstParseError("table row ID must fit uint32")
        row = bytearray(row_size)
        values: dict[tuple[int, int], bytes] = {
            (0x67F2, int(_INT32)): struct.pack("<I", row_id),
            (0x67F3, int(_INT32)): struct.pack("<I", row_index + 1),
        }
        for key, value in properties.items():
            if value is None:
                continue
            property_id, property_type, _ = _key_tag(key, value, fmt, named_map)
            if schema and (property_id, property_type) not in schema_tags:
                continue
            property_id, property_type, encoded = _table_encode_value(key, value, fmt, named_map)
            values[(property_id, property_type)] = encoded
        ceb = bytearray(ceb_size)
        for tag, encoded in values.items():
            cell_column = by_tag.get(tag)
            if cell_column is None:
                continue
            byte_index, bit_index = divmod(cell_column.existence_bit, 8)
            ceb[byte_index] |= 0x80 >> bit_index
            if cell_column.data_size == 4 and cell_column.property_type not in (
                int(_INT32),
                int(_FLOAT32),
            ):
                payloads.append(encoded)
                encoded = struct.pack("<I", HeapId.create(3 + len(payloads), 0).value)
            if len(encoded) != cell_column.data_size:
                raise PstParseError("encoded table cell does not match its column width")
            row[cell_column.data_offset : cell_column.data_offset + cell_column.data_size] = encoded
        row[offset : offset + ceb_size] = ceb
        matrix.extend(row)
    index_entries = b"".join(
        struct.pack("<II", row_id, index)
        for row_id, index in sorted(
            ((row_id, index) for index, (row_id, _) in enumerate(materialized)),
            key=lambda item: item[0],
        )
    )
    index_bytes = struct.pack("<BBBBI", 0xB5, 4, 4, 0, HeapId.create(2, 0).value) + index_entries
    allocations = [info.to_bytes(), index_bytes, bytes(matrix), *payloads]
    cursor = 12
    offsets: list[int] = []
    for allocation in allocations:
        offsets.append(cursor)
        cursor += len(allocation)
    page_map_offset = cursor
    if page_map_offset + 4 + 2 * (len(allocations) + 1) > max_size or page_map_offset > 0xFFFF:
        raise PstParseError("table context exceeds one supported NDB block")
    raw = bytearray(
        struct.pack(
            "<HBBII",
            page_map_offset,
            0xEC,
            int(HeapClientSignature.TABLE_CONTEXT),
            HeapId.create(1, 0).value,
            0,
        )
    )
    for allocation in allocations:
        raw.extend(allocation)
    raw.extend(struct.pack("<HH", len(allocations), 0))
    raw.extend(struct.pack("<" + "H" * (len(offsets) + 1), *offsets, page_map_offset))
    decoded = PstTableContext(
        info,
        tuple(PstTableRow(row_id, dict(props), index + 1) for index, (row_id, props) in enumerate(materialized)),
    )
    return bytes(raw), decoded


def _table_from_bytes(
    raw: bytes,
    fmt: PstFormat,
    named_map: PstNamedPropertyMap | None = None,
    required_schema: Iterable[tuple[int, PropertyType]] = (),
) -> PstTableContext:
    try:
        header = HeapOnNode.parse(raw).header
        if header.signature != 0xEC or header.client_signature != int(HeapClientSignature.TABLE_CONTEXT):
            raise PstParseError("table node is not a table-context HN")
        page_map = HeapPageMap.parse(raw, header.heap_page_map_offset)
        allocations = tuple(
            page_map.allocation_for_hid(index, raw, header) for index in range(1, page_map.allocation_count + 1)
        )
        info_index = header.user_root.index
        if info_index <= 0 or info_index > len(allocations):
            raise PstParseError("table HN user root does not reference TCINFO")
        info = TableContextInfo.parse(allocations[info_index - 1])
        info.validate()
        required = {
            (
                property_id,
                int(_STRING8 if property_type == _STRING and fmt is PstFormat.ANSI else property_type),
            )
            for property_id, property_type in required_schema
        }
        available = {(column.property_id, column.property_type) for column in info.columns}
        missing = required - available
        if missing:
            raise PstParseError(
                "table schema is missing standard columns: "
                + ", ".join(
                    f"0x{property_id:04X}/0x{property_type:04X}" for property_id, property_type in sorted(missing)
                )
            )
        row_index_hid = HeapId(info.row_index.value)
        rows_hid = info.rows.heap_id
        if row_index_hid.index <= 0 or rows_hid is None:
            raise PstParseError("table TCINFO references invalid row allocations")
        if rows_hid.value == 0:
            return PstTableContext(info, ())
        index_header_bytes = allocations[row_index_hid.index - 1]
        if len(index_header_bytes) < 8:
            raise PstParseError("table row-index BTH is truncated")
        kind, key_size, value_size, level, root = struct.unpack_from("<BBBBI", index_header_bytes)
        if (kind, key_size, value_size, level) not in (
            (0xB5, 4, 4, 0),
            (0xB5, 4, 2, 0),
        ):
            raise PstParseError("table row-index BTH header is invalid")
        root_hid = HeapId(root)
        index_data = allocations[root_hid.index - 1] if root_hid.index != row_index_hid.index else index_header_bytes
        index_start = 0 if root_hid.index != row_index_hid.index else 8
        entry_size = key_size + value_size
        if len(index_data) - index_start < 0 or (len(index_data) - index_start) % entry_size:
            raise PstParseError("table row-index entries are truncated")
        if value_size == 4:
            index_rows = [
                struct.unpack_from("<II", index_data, offset)
                for offset in range(index_start, len(index_data), entry_size)
            ]
        else:
            index_rows = [
                (
                    struct.unpack_from("<I", index_data, offset)[0],
                    struct.unpack_from("<H", index_data, offset + key_size)[0],
                )
                for offset in range(index_start, len(index_data), entry_size)
            ]
        if index_rows != sorted(index_rows) or len({row_id for row_id, _ in index_rows}) != len(index_rows):
            raise PstParseError("table row-index B-tree is not ordered")
        matrix = allocations[rows_hid.index - 1]
        if info.row_size <= 0 or len(matrix) % info.row_size:
            raise PstParseError("table row matrix has a partial row")
        if len(index_rows) != len(matrix) // info.row_size:
            raise PstParseError("table row index and matrix have different row counts")
        rows_by_index: dict[int, PstTableRow] = {}
        matrix_count = len(matrix) // info.row_size
        for row_id, row_index in index_rows:
            if row_index >= matrix_count:
                raise PstParseError("table row-index value is outside the row matrix")
            start = row_index * info.row_size
            raw_row = matrix[start : start + info.row_size]
            row_id_column = next(column for column in info.columns if column.property_id == 0x67F2)
            if struct.unpack_from("<I", raw_row, row_id_column.data_offset)[0] != row_id:
                raise PstParseError("table row ID differs from row-index B-tree")
            ceb_size = info.cell_existence_bytes
            ceb = raw_row[-ceb_size:]
            for required_property in (0x67F2, 0x67F3):
                required_column = next(column for column in info.columns if column.property_id == required_property)
                byte_index, bit_index = divmod(required_column.existence_bit, 8)
                if not (ceb[byte_index] & (0x80 >> bit_index)):
                    raise PstParseError("table row is missing a mandatory LTP row cell")
            properties: dict[Any, Any] = {}
            row_version = 0
            for column in info.columns:
                byte_index, bit_index = divmod(column.existence_bit, 8)
                if not (ceb[byte_index] & (0x80 >> bit_index)):
                    continue
                cell = raw_row[column.data_offset : column.data_offset + column.data_size]
                value = _table_decode_value(
                    column.property_id,
                    column.property_type,
                    cell,
                    allocations,
                    fmt,
                )
                named_entry = named_map.resolve(column.property_id) if named_map is not None else None
                if column.property_id >= 0x8000 and named_map is not None and named_entry is None:
                    raise PstParseError(
                        f"named table property 0x{column.property_id:04X} is missing from the NAMEID map"
                    )
                alias = _ALIAS_BY_TAG.get((column.property_id, column.property_type))
                if column.property_id == 0x67F2:
                    continue
                if column.property_id == 0x67F3:
                    row_version = int(value)
                    continue
                key: Any = (
                    _named_property_from_store(named_entry, column.property_type)
                    if named_entry is not None
                    else alias or PropertyTag(column.property_id, PropertyType(column.property_type))
                )
                properties[key] = value
            rows_by_index[row_index] = PstTableRow(row_id, properties, row_version, bytes(ceb))
        if len(rows_by_index) != matrix_count:
            raise PstParseError("table row index does not cover every matrix row")
        return PstTableContext(
            info,
            tuple(rows_by_index[index] for index in range(matrix_count)),
        )
    except (FormatError, IndexError, KeyError, StopIteration, struct.error, ValueError) as exc:
        if isinstance(exc, PstParseError):
            raise
        raise PstParseError(f"malformed PST table context: {exc}") from exc


def _spec_scalar(property_type: int, raw: bytes) -> Any:
    """The value of a fixed-size table cell or of an inline property value."""
    try:
        if property_type == int(_INT16):
            return struct.unpack_from("<h", raw)[0]
        if property_type == int(_INT32):
            return struct.unpack_from("<i", raw)[0]
        if property_type == int(_BOOL):
            return bool(raw[0])
        if property_type == int(_FLOAT32):
            return struct.unpack_from("<f", raw)[0]
        if property_type == int(_ERROR_CODE):
            return struct.unpack_from("<I", raw)[0]
        if property_type == int(_INT64):
            return struct.unpack_from("<q", raw)[0]
        if property_type == int(_CURRENCY):
            return struct.unpack_from("<q", raw)[0]
        if property_type in (int(_FLOAT64), int(_FLOATING_TIME)):
            return struct.unpack_from("<d", raw)[0]
        if property_type == int(_TIME):
            ticks = struct.unpack_from("<Q", raw)[0]
            return datetime(1601, 1, 1, tzinfo=UTC) + timedelta(microseconds=ticks // 10)
    except (struct.error, IndexError) as exc:
        raise PstParseError("table cell has an invalid width") from exc
    raise PstParseError(f"MAPI type 0x{property_type:04X} is not a fixed-size table type")


_SPEC_FIXED_TYPES = {
    int(_INT16),
    int(_INT32),
    int(_BOOL),
    int(_FLOAT32),
    int(_ERROR_CODE),
    int(_INT64),
    int(_CURRENCY),
    int(_FLOAT64),
    int(_FLOATING_TIME),
    int(_TIME),
}


def _table_property_key(property_id: int, property_type: int, named_map: PstNamedPropertyMap | None) -> Any:
    named_entry = named_map.resolve(property_id) if named_map is not None else None
    if property_id >= 0x8000 and named_map is not None and named_entry is None:
        raise PstParseError(f"named table property 0x{property_id:04X} is missing from the NAMEID map")
    model_name = _model_name_of_named(named_entry, property_type)
    if model_name is not None:
        return model_name
    if named_entry is not None:
        return _named_property_from_store(named_entry, property_type)
    alias = _ALIAS_BY_TAG.get((property_id, property_type))
    if alias is not None:
        return alias
    try:
        return PropertyTag(property_id, PropertyType(property_type))
    except ValueError:
        return (property_id << 16) | property_type


def _read_spec_table(
    blocks: tuple[bytes, ...],
    subnodes: Mapping[int, tuple[bytes, ...]],
    fmt: PstFormat,
    named_map: PstNamedPropertyMap | None,
) -> PstTableContext:
    """Read a table context as MS-PST lays it out (any number of heap blocks, rows in a subnode ...)."""
    from drit_mail.pst._format.ltp_spec import SIDE_HEAP_COLUMNS_4K, read_bth_records

    try:
        heap = HeapOnNode.parse_blocks(blocks, wide_hid=fmt is PstFormat.UNICODE_4K)
        column_heaps = {
            property_id: HeapOnNode.parse_blocks(subnodes[nid], wide_hid=True)
            for property_id, nid in SIDE_HEAP_COLUMNS_4K.items()
            if fmt is PstFormat.UNICODE_4K and nid in subnodes
        }
        if heap.header.client_signature != int(HeapClientSignature.TABLE_CONTEXT):
            raise PstParseError("table node is not a table-context HN")
        info = TableContextInfo.parse(heap.allocation_for_hid(heap.header.user_root))
        columns = {column.property_id: column for column in info.columns}
        if 0x67F2 not in columns:
            raise PstParseError("table has no row id column")
        row_size = info.row_size
        matrix_hnid = info.rows.value
        index_records = read_bth_records(heap, info.row_index.value) if info.row_index.value else []

        def payload_of(hnid: int) -> bytes:
            if hnid == 0:
                return b""
            if HeapId(hnid).type == 0:
                return heap.allocation_for_hid(HeapId(hnid))
            try:
                return b"".join(subnodes[hnid])
            except KeyError as exc:
                raise PstParseError("table cell references a missing subnode") from exc

        matrix_in_heap = matrix_hnid != 0 and HeapId(matrix_hnid).type == 0
        heap_matrix = heap.allocation_for_hid(HeapId(matrix_hnid)) if matrix_in_heap else b""
        node_blocks = subnodes.get(matrix_hnid, ()) if matrix_hnid and not matrix_in_heap else ()
        # a row never spans two blocks: the first block says how many rows a block holds (as it does for libpff)
        per_block = max(1, len(node_blocks[0]) // row_size) if row_size and len(node_blocks) > 1 else 1 << 30
        rows: list[PstTableRow] = []
        for key, value in index_records:
            row_id = struct.unpack_from("<I", key)[0]
            position = struct.unpack_from("<H" if len(value) == 2 else "<I", value)[0]
            if matrix_in_heap:
                raw_row = heap_matrix[position * row_size : (position + 1) * row_size]
            else:
                block = node_blocks[position // per_block] if node_blocks else b""
                start = (position % per_block) * row_size
                raw_row = block[start : start + row_size]
            if len(raw_row) != row_size:
                raise PstParseError("table row lies outside the row matrix")
            ceb = raw_row[row_size - info.cell_existence_bytes :]
            properties: dict[Any, Any] = {}
            row_version = 0
            for column in info.columns:
                byte_index, bit_index = divmod(column.existence_bit, 8)
                if byte_index >= len(ceb) or not (ceb[byte_index] & (0x80 >> bit_index)):
                    continue
                cell = raw_row[column.data_offset : column.data_offset + column.data_size]
                if column.property_type in _SPEC_FIXED_TYPES:
                    value_object = _spec_scalar(column.property_type, cell)
                else:
                    hnid = struct.unpack_from("<I", cell)[0]
                    side = column_heaps.get(column.property_id)
                    if side is not None and hnid and HeapId(hnid).type == 0:
                        payload = side.allocation_for_hid(HeapId(hnid))
                    else:
                        payload = payload_of(hnid)
                    if _is_multi_type(column.property_type):
                        value_object = _decode_external_multi_payload(column.property_type, payload, fmt)
                    else:
                        value_object = _decode_one_payload(column.property_type, payload, fmt)
                if column.property_id == 0x67F2:
                    continue
                if column.property_id == 0x67F3:
                    row_version = int(value_object)
                    continue
                property_key = _table_property_key(column.property_id, column.property_type, named_map)
                if not isinstance(property_key, str):
                    entry = named_map.resolve(column.property_id) if named_map is not None else None
                    name = _catalog_model_name(column.property_id, column.property_type, entry, value_object)
                    if name is not None and name not in properties:
                        property_key = name
                properties[property_key] = value_object
            rows.append(PstTableRow(row_id, properties, row_version, bytes(ceb)))
        return PstTableContext(info, tuple(rows))
    except (FormatError, IndexError, KeyError, struct.error, ValueError) as exc:
        if isinstance(exc, PstParseError):
            raise
        raise PstParseError(f"malformed PST table context: {exc}") from exc


class PstMessageStoreWriter:
    """Persist a :class:`PstFolder` tree using real NDB/NBT/HN structures."""

    def __init__(self, root: PstFolder | None = None, *, format: PstFormat | str = PstFormat.UNICODE) -> None:
        self.root = root or PstFolder("Root")
        self.format = _format(format)
        self.writer = PstWriter(self.format)
        self.heap = NdbHeapWriter(self.writer)
        self._folder_nids: dict[int, int] = {}
        self._message_nids: dict[int, int] = {}
        self._table_nids: set[int] = set()
        self._managed_nids: set[int] = set()
        self.named_properties = self._default_named_properties()
        self._next_folder = 1
        self._next_message = 1
        self.skipped_message_nids: list[int] = []
        self.skipped_message_errors: dict[int, str] = {}
        self.outlook_search_folders: list[OutlookSearchFolder] = []

    @classmethod
    def create(
        cls, root: PstFolder | None = None, *, format: PstFormat | str = PstFormat.UNICODE
    ) -> PstMessageStoreWriter:
        return cls(root, format=format)

    @classmethod
    def from_model(cls, root: PstFolder, *, format: PstFormat | str = PstFormat.UNICODE) -> PstMessageStoreWriter:
        result = cls(root, format=format)
        result.to_bytes()
        return result

    @classmethod
    def from_bytes(cls, source: bytes | bytearray | memoryview | str | Path | BinaryIO) -> PstMessageStoreWriter:
        raw = (
            source.read()
            if hasattr(source, "read")
            else Path(source).read_bytes()
            if isinstance(source, (str, Path))
            else bytes(source)
        )
        try:
            writer = PstWriter.from_bytes(raw)
        except (FormatError, ValueError) as exc:
            raise PstParseError(f"invalid real PST physical structure: {exc}") from exc
        result = cls.__new__(cls)
        result.format = writer.format
        result.writer = writer
        result.heap = NdbHeapWriter(writer)
        result._folder_nids = {}
        result._message_nids = {}
        result._table_nids = set()
        result._managed_nids = set()
        result.named_properties = PstNamedPropertyMap()
        result._next_folder = 1
        result._next_message = 1
        result.skipped_message_nids = []
        result.skipped_message_errors = {}
        if not getattr(writer, "_external_input", False):
            # An unencrypted file of another program has the same structure as one of this library, but
            # its folders do not carry the private schema marker.
            folder = next(
                (item for item in writer.nbt_entries if NodeId(item.nid).nid_type == NidType.NORMAL_FOLDER),
                None,
            )
            if folder is not None:
                try:
                    marker = result.heap.read(folder.nid).get(_SCHEMA, int(_INT32))
                except (FormatError, PstAllocationError, ValueError, KeyError):
                    marker = None
                if marker is None:
                    writer._external_input = True
        result._read_nameid_map()
        result.root = result._read_model()
        return result

    @staticmethod
    def _default_named_properties() -> PstNamedPropertyMap:
        mapping = PstNamedPropertyMap(
            guids=(
                uuid.UUID("00062002-0000-0000-c000-000000000046"),
                uuid.UUID("00020386-0000-0000-c000-000000000046"),
                uuid.UUID("00062008-0000-0000-c000-000000000046"),
            )
        )
        mapping.add(PstNamedProperty("00062002-0000-0000-c000-000000000046", 33285, False, "default"))
        mapping.add(PstNamedProperty("00020329-0000-0000-c000-000000000046", "content-class", True, "default"))
        return mapping

    def _collect_named_properties(self) -> None:
        for folder in self.root.walk():
            items: Iterable[MapiItem] = (folder, *folder.messages, *folder.subfolders)
            for item in items:
                for key in item.properties:
                    if isinstance(key, NamedProperty):
                        self.named_properties.add(_to_store_named_property(key))
                    elif (entry := _named_entry_of(key)) is not None:
                        self.named_properties.add(entry)
                if isinstance(item, PstMessage):
                    for child in (*item.recipients, *item.attachments):
                        for key in child.properties:
                            if isinstance(key, NamedProperty):
                                self.named_properties.add(_to_store_named_property(key))

    def _nameid_property_values(self) -> dict[Any, Any]:
        values: dict[Any, Any] = {
            PropertyTag(_NAMEID_BUCKET_COUNT, _INT32): 251,
            PropertyTag(_NAMEID_GUID_STREAM, _BINARY): self.named_properties.guid_stream(),
            PropertyTag(_NAMEID_ENTRY_STREAM, _BINARY): self.named_properties.entry_stream(),
        }
        string_stream = self.named_properties.string_stream()
        if string_stream:
            values[PropertyTag(_NAMEID_STRING_STREAM, _BINARY)] = string_stream
        buckets: dict[int, bytearray] = {}
        for entry, _property_id in self.named_properties.items():
            name_id = self.named_properties.name_id(entry)
            if not name_id.is_string:
                buckets.setdefault(name_id.bucket, bytearray()).extend(name_id.to_bytes())
        for bucket, data in buckets.items():
            values[PropertyTag(_NAMEID_BUCKET_BASE + bucket, _BINARY)] = bytes(data)
        return values

    def _write_nameid_map(self) -> None:
        if not self.named_properties:
            return
        item = MapiItem(properties=self._nameid_property_values())
        self._write_item(_NAMEID_NID, 0, item, 0)
        self._managed_nids.add(_NAMEID_NID)

    def _read_nameid_map(self) -> None:
        entry = next((item for item in self.writer.nbt_entries if item.nid == _NAMEID_NID), None)
        if entry is None:
            return
        try:
            context = self.heap.read(_NAMEID_NID)
            children = self._subnodes(_NAMEID_NID)
            by_id: dict[int, Any]
            if not getattr(self.writer, "_external_input", False):
                # the ids of the name map are not properties of an item: they must not get names
                values_obj = _decode_item(context, self.format, children=children, catalog_names=False)
                by_id = {key.property_id: value for key, value in values_obj.items() if isinstance(key, PropertyTag)}
            else:
                raw_reference = self.heap.reference(_NAMEID_NID)
                raw_heap = HeapOnNode.parse_blocks(
                    tuple(bytes(self.writer.blocks[bid].data) for bid in raw_reference.data_bids),
                    wide_hid=self.format is PstFormat.UNICODE_4K,
                )
                by_id = {}
                for record in context.values():
                    if record.property_type == int(_INT32):
                        by_id[record.property_id] = _unpack_scalar(record.property_type, record.value_or_hnid)
                        continue
                    ref = int.from_bytes(record.value_or_hnid[:4], "little")
                    if HeapId(ref).type == 0:
                        payload = raw_heap.allocation_for_hid(HeapId(ref))
                    else:
                        child = children.get(ref)
                        if child is None:
                            raise PstParseError(
                                f"NAMEID property 0x{record.property_id:04X} references a missing subnode"
                            )
                        payload = (
                            _decode_payload(child) if isinstance(child, MultiBlockPropertyContext) else bytes(child)
                        )
                    by_id[record.property_id] = payload
            bucket_count = by_id.get(_NAMEID_BUCKET_COUNT)
            if bucket_count is not None and int(bucket_count) != 251:
                raise PstParseError("unsupported NAMEID bucket count")
            guid_stream = by_id.get(_NAMEID_GUID_STREAM, b"")
            entry_stream = by_id.get(_NAMEID_ENTRY_STREAM, b"")
            string_stream = by_id.get(_NAMEID_STRING_STREAM, b"")
            if (
                not isinstance(guid_stream, bytes)
                or not isinstance(entry_stream, bytes)
                or not isinstance(string_stream, bytes)
            ):
                raise PstParseError("NAMEID streams have invalid property values")
            self.named_properties = PstNamedPropertyMap.from_streams(
                guid_stream, entry_stream, string_stream, strict=False
            )
            self._managed_nids.add(_NAMEID_NID)
        except (
            FormatError,
            PstAllocationError,
            ValueError,
            KeyError,
            IndexError,
            struct.error,
            PstParseError,
        ) as exc:
            if isinstance(exc, PstParseError):
                raise
            raise PstParseError("malformed PST NAMEID map") from exc

    @property
    def named_property_map(self) -> PstNamedPropertyMap:
        return self.named_properties

    @property
    def folder_nids(self) -> dict[int, int]:
        return dict(self._folder_nids)

    @property
    def message_nids(self) -> dict[int, int]:
        return dict(self._message_nids)

    @property
    def table_nids(self) -> tuple[int, ...]:
        return tuple(sorted(self._table_nids))

    def read_table(self, nid: int | NodeId) -> PstTableContext:
        value = int(nid) if isinstance(nid, NodeId) else int(nid)
        entry = next((item for item in self.writer.nbt_entries if item.nid == value), None)
        if entry is None:
            raise PstParseError(f"unknown table NID 0x{value:X}")
        return self._read_table(entry, entry.parent_nid)

    def read_message_table(self, message_nid: int | NodeId, table_type: NidType) -> PstTableContext:
        """The recipient or attachment table (a subnode) of a message of a file that follows MS-PST."""
        if table_type not in (NidType.RECIPIENT_TABLE, NidType.ATTACHMENT_TABLE):
            raise PstParseError("a message has a recipient table and an attachment table")
        return self._read_external_subnode_table(int(message_nid), table_type, ())

    def _new_nid(self, nid_type: NidType) -> int:
        if nid_type is NidType.NORMAL_FOLDER:
            value = _node_id(nid_type, self._next_folder)
            self._next_folder += 1
            return value
        if nid_type is NidType.SEARCH_FOLDER:
            value = _node_id(nid_type, self._next_folder)
            self._next_folder += 1
            return value
        value = _node_id(nid_type, self._next_message)
        self._next_message += 1
        return value

    def _assign_nids(self) -> tuple[dict[int, int], dict[int, int]]:
        folders: dict[int, int] = {}
        messages: dict[int, int] = {}
        from .search import SearchFolder

        for folder in self.root.walk():
            key = id(folder)
            folder_type = NidType.SEARCH_FOLDER if isinstance(folder, SearchFolder) else NidType.NORMAL_FOLDER
            folders[key] = self._folder_nids.get(key, self._new_nid(folder_type))
            for message in folder.messages:
                message_key = id(message)
                if message_key in messages:
                    raise PstParseError("one message object cannot belong to two folders")
                messages[message_key] = self._message_nids.get(message_key, self._new_nid(NidType.NORMAL_MESSAGE))
        return folders, messages

    def _external_attachment_payloads(self, nid: int) -> tuple[bytes, ...]:
        payloads: list[bytes] = []
        for reference in self.heap.subnode_references_any(nid):
            if not reference.data_bids:
                continue
            data = b"".join(bytes(self.writer.blocks[bid].data) for bid in reference.data_bids)
            if len(data) < 1024 or data[:2] == b"\x02\x00" or data[2:4] == b"\xec\xbc":
                continue
            payloads.append(data)
        return tuple(payloads)

    def _with_own_properties(self, row: Mapping[Any, Any], own: Mapping[Any, Any]) -> dict[Any, Any]:
        """The properties of an object, over the copies of some of them in its table row.

        A table column may have another type than the property (the attachment table of DRIT.Mail for .NET keeps the
        Boolean "hidden" flag as an integer), so the two are matched by property id.
        """

        def property_id(key: Any, value: Any) -> int | None:
            try:
                return _key_tag(key, value, self.format, self.named_properties)[0]
            except (PstParseError, ValueError, TypeError, KeyError):
                return None

        taken = {property_id(key, value) for key, value in own.items()} - {None}
        return {key: value for key, value in row.items() if property_id(key, value) not in taken} | dict(own)

    def _subnodes(self, nid: int) -> dict[int, MultiBlockPropertyContext | bytes]:
        try:
            result: dict[int, MultiBlockPropertyContext | bytes] = {}
            for ref in self.heap.subnode_references_any(nid):
                try:
                    result[ref.nid] = self.heap.read_subnode(nid, ref.nid)
                except (FormatError, PstAllocationError, ValueError):
                    result[ref.nid] = self.heap.read_subnode_payload(nid, ref.nid)
            return result
        except (FormatError, PstAllocationError, ValueError) as exc:
            if getattr(self.writer, "_external_input", False):
                return {}  # a dangling subnode reference of a file of another program: the node has none
            raise PstParseError(f"malformed HN subnode references for NID 0x{nid:X}") from exc

    @staticmethod
    def _require_kind(context: MultiBlockPropertyContext, expected: int) -> None:
        record = context.get(_NODE_KIND, int(_INT32))
        if record is None or struct.unpack_from("<i", record.value_or_hnid)[0] != expected:
            raise PstParseError("real PST node has an unsupported model kind")

    def _subnode_storage(self, nid: int) -> set[int]:
        entry = next((item for item in self.writer.nbt_entries if item.nid == nid), None)
        if entry is None or not entry.subnode_block_id:
            return set()
        try:
            references = self.heap.subnode_references_any(nid)
        except (FormatError, PstAllocationError, ValueError) as exc:
            raise PstParseError(f"malformed HN subnode references for NID 0x{nid:X}") from exc
        result = {entry.subnode_block_id}
        for reference in references:
            result.update(reference.block_ids)
        return result

    def _release_unreferenced(self, block_ids: Iterable[int]) -> None:
        for block_id in sorted(set(block_ids)):
            if block_id not in self.writer.blocks:
                continue
            if any(
                entry.block_id == block_id or entry.subnode_block_id == block_id for entry in self.writer.nbt_entries
            ):
                continue
            self.writer.release_block(block_id)

    def _write_item(
        self,
        nid: int,
        parent_nid: int,
        item: MapiItem,
        kind: int,
        *,
        collections: Iterable[tuple[int, MapiItem]] = (),
    ) -> None:
        old_subnode_storage = self._subnode_storage(nid)
        context, children = _encode_item(
            item,
            self.format,
            kind,
            external=True,
            named_map=self.named_properties,
        )
        for child_nid, child in collections:
            child_kind = _NODE_ATTACHMENT if NodeId(child_nid).nid_index >= _ATTACHMENT_INDEX_BASE else _NODE_RECIPIENT
            child_context, nested = _encode_item(
                child,
                self.format,
                child_kind,
                external=False,
                named_map=self.named_properties,
            )
            if nested:
                raise PstParseError("nested variable properties in metadata records are unsupported")
            children[child_nid] = child_context
        if children:
            self.heap.write_subnodes_mixed(nid, children)
        else:
            previous = next((entry for entry in self.writer.nbt_entries if entry.nid == nid), None)
            if previous is not None:
                self.writer.add_nbt_entry(nid, previous.block_id, parent_nid=parent_nid, subnode_block_id=0)
        self.heap.write(nid, context, parent_nid=parent_nid)
        self._release_unreferenced(old_subnode_storage)

    def _drop_nid(self, nid: int) -> None:
        entry = next((item for item in self.writer.nbt_entries if item.nid == nid), None)
        if entry is None:
            return
        storage = {entry.block_id, entry.subnode_block_id}
        try:
            for reference in self.heap.subnode_references_any(nid):
                storage.update(reference.block_ids)
        except (FormatError, PstAllocationError, ValueError) as exc:
            raise PstParseError(f"malformed HN subnode references for NID 0x{nid:X}") from exc
        try:
            storage.update(self.heap.reference(nid).block_ids)
        except (FormatError, PstAllocationError, ValueError):
            # Direct table blocks are not XBLOCK-backed property contexts.
            pass
        self.writer.remove_nbt_entry(nid)
        self._release_unreferenced(storage)

    def _write_table(
        self,
        nid: int,
        parent_nid: int,
        rows: Iterable[tuple[int, Mapping[Any, Any]]],
        schema: Iterable[tuple[int, PropertyType]] = (),
    ) -> PstTableContext:
        raw, table = _table_to_bytes(
            rows,
            self.format,
            self.writer.config.max_block_size,
            self.named_properties,
            schema,
        )
        previous = next((entry for entry in self.writer.nbt_entries if entry.nid == nid), None)
        if previous is not None and previous.subnode_block_id:
            raise PstParseError(f"table NID 0x{nid:X} unexpectedly has subnodes")
        if previous is None:
            block_id = self.writer.allocate_block(raw)
        else:
            block_id = previous.block_id
            if not block_id:
                block_id = self.writer.allocate_block(raw)
            else:
                self.writer.write_block(block_id, raw)
        self.writer.add_nbt_entry(nid, block_id, parent_nid=parent_nid)
        self._table_nids.add(nid)
        return table

    @staticmethod
    def _attachment_row_properties(attachment: PstAttachment) -> dict[Any, Any]:
        values = dict(attachment.properties.as_dict())
        if values.get("AttachFilename") is None and values.get("AttachLongFilename") is not None:
            values["AttachFilename"] = values["AttachLongFilename"]
        if values.get("AttachSize") is None and attachment.attach_data_binary is not None:
            values["AttachSize"] = len(attachment.attach_data_binary)
        return values

    @staticmethod
    def _contents_row_properties(message: PstMessage) -> dict[Any, Any]:
        """Project message properties used by the standard contents table.

        The message node remains the authoritative property context.  The
        contents row is a table projection, so only values defined by the
        MS-PST contents-table schema are copied into it.
        """
        values = dict(message.properties.as_dict())
        if values.get("MessageClass") is None and message.message_class is not None:
            values["MessageClass"] = message.message_class
        if values.get("Subject") is None and message.subject is not None:
            values["Subject"] = message.subject
        if values.get("DisplayTo") is None:
            display_to = "; ".join(
                str(recipient.display_name or recipient.email_address or "")
                for recipient in message.recipients
                if int(recipient.recipient_type or 1) == 1
            )
            if display_to:
                values["DisplayTo"] = display_to
        if values.get("DisplayCc") is None:
            display_cc = "; ".join(
                str(recipient.display_name or recipient.email_address or "")
                for recipient in message.recipients
                if int(recipient.recipient_type or 1) == 2
            )
            if display_cc:
                values["DisplayCc"] = display_cc
        if values.get("MessageSize") is None:
            values["MessageSize"] = sum(len(item.attach_data_binary or b"") for item in message.attachments) + len(
                (message.body or "").encode("utf-8")
            )
        return values

    @staticmethod
    def _is_unread(message: PstMessage) -> bool:
        flags = message.get_property("MessageFlags")
        if flags is not None:
            return not int(flags) & 1
        return message.get_property("UnRead") is True or message.get_property("Read") is False

    @staticmethod
    def _folder_hierarchy_rows(
        folder: PstFolder, folder_nids: Mapping[int, int]
    ) -> list[tuple[int, Mapping[Any, Any]]]:
        result: list[tuple[int, Mapping[Any, Any]]] = []
        for child in folder.subfolders:
            unread_count = sum(PstMessageStoreWriter._is_unread(message) for message in child.messages)
            values: dict[str, Any] = {
                "DisplayName": child.name,
                "ContentCount": child.content_count,
                "ContentUnreadCount": unread_count,
                "Subfolders": child.has_subfolders,
                "PstHiddenCount": 0,
                "PstHiddenUnread": 0,
            }
            container_class = child.get_property("ContainerClass")
            if container_class is not None:
                values["ContainerClass"] = container_class
            result.append((folder_nids[id(child)], values))
        return result

    def _sync(self) -> None:
        from .search import SearchFolder

        self._collect_named_properties()
        folders, messages = self._assign_nids()
        table_nids: set[int] = set()
        for folder in self.root.walk():
            index = NodeId(folders[id(folder)]).nid_index
            folder_tables: tuple[NidType, ...] = (
                NidType.HIERARCHY_TABLE,
                NidType.CONTENTS_TABLE,
                NidType.ASSOC_CONTENTS_TABLE,
            )
            if isinstance(folder, SearchFolder):
                folder_tables += (NidType.SEARCH_CONTENTS_TABLE,)
            table_nids.update(_node_id(table_type, index) for table_type in folder_tables)
            for message in folder.messages:
                message_index = NodeId(messages[id(message)]).nid_index
                table_nids.update(
                    _node_id(table_type, message_index)
                    for table_type in (NidType.RECIPIENT_TABLE, NidType.ATTACHMENT_TABLE)
                )
        current = set(folders.values()) | set(messages.values()) | table_nids
        if self.named_properties:
            current.add(_NAMEID_NID)
        for nid in sorted(self._managed_nids - current):
            self._drop_nid(nid)
        self._folder_nids, self._message_nids = folders, messages
        self._table_nids = set()
        self._write_nameid_map()
        for folder in self.root.walk():
            nid = folders[id(folder)]
            parent = folders.get(id(folder.parent), 0) if folder.parent is not None else 0
            is_search = isinstance(folder, SearchFolder)
            if isinstance(folder, SearchFolder):
                folder.set_property("SearchRestriction", folder.restriction.to_bytes())
                source_nids = tuple(folders[id(source)] for source in folder.source_folders)
                folder.set_property("SearchSourceNids", list(source_nids))
                folder._source_nids = source_nids
                folder.refresh()
            self._write_item(
                nid,
                parent,
                folder,
                _NODE_SEARCH_FOLDER if is_search else _NODE_FOLDER,
            )
            folder_index = NodeId(nid).nid_index
            hierarchy_nid = _node_id(NidType.HIERARCHY_TABLE, folder_index)
            contents_nid = _node_id(NidType.CONTENTS_TABLE, folder_index)
            associated_nid = _node_id(NidType.ASSOC_CONTENTS_TABLE, folder_index)
            self._write_table(
                hierarchy_nid,
                nid,
                self._folder_hierarchy_rows(folder, folders),
                _HIERARCHY_TABLE_SCHEMA,
            )
            self._write_table(
                contents_nid,
                nid,
                ((messages[id(message)], self._contents_row_properties(message)) for message in folder.messages),
                _CONTENTS_TABLE_SCHEMA,
            )
            self._write_table(associated_nid, nid, (), _ASSOCIATED_CONTENTS_TABLE_SCHEMA)
            if isinstance(folder, SearchFolder):
                search_nid = _node_id(NidType.SEARCH_CONTENTS_TABLE, folder_index)
                self._write_table(
                    search_nid,
                    nid,
                    (
                        (
                            messages[id(row.message)],
                            {
                                **dict(row.properties),
                                "LtpParentNid": folders[id(row.parent_folder)] if row.parent_folder is not None else 0,
                            },
                        )
                        for row in folder.contents_table.rows
                    ),
                )
            for message in folder.messages:
                message_nid = messages[id(message)]
                message_index = NodeId(message_nid).nid_index
                collections = [
                    *(
                        (
                            _collection_nid(_RECIPIENT_INDEX_BASE, message_index, index + 1),
                            MapiItem(),
                        )
                        for index, _recipient in enumerate(message.recipients)
                    ),
                    *(
                        (
                            _collection_nid(_ATTACHMENT_INDEX_BASE, message_index, index + 1),
                            MapiItem(),
                        )
                        for index, _attachment in enumerate(message.attachments)
                    ),
                ]
                try:
                    storage_message = message.clone()
                except RtfUnsupportedError:
                    import copy

                    properties = message.properties.as_dict()
                    raw_rtf = properties.pop("BodyRtf", None)
                    storage_message = type(message)(properties=properties)
                    if raw_rtf is not None:
                        storage_message.set_property("BodyRtf", raw_rtf)
                    storage_message.recipients.extend(copy.deepcopy(list(message.recipients)))
                    storage_message.attachments.extend(copy.deepcopy(list(message.attachments)))
                for index, attachment in enumerate(message.attachments, 1):
                    if attachment.attach_data_binary is not None:
                        storage_message.set_property(
                            PropertyTag(_ATTACHMENT_DATA_BASE + index, _BINARY),
                            bytes(attachment.attach_data_binary),
                        )
                self._write_item(
                    message_nid,
                    nid,
                    storage_message,
                    _NODE_MESSAGE,
                    collections=collections,
                )
                self._write_table(
                    _node_id(NidType.RECIPIENT_TABLE, message_index),
                    message_nid,
                    ((index + 1, recipient.properties.as_dict()) for index, recipient in enumerate(message.recipients)),
                    _RECIPIENT_TABLE_SCHEMA,
                )
                self._write_table(
                    _node_id(NidType.ATTACHMENT_TABLE, message_index),
                    message_nid,
                    (
                        (index + 1, self._attachment_row_properties(attachment))
                        for index, attachment in enumerate(message.attachments)
                    ),
                    _ATTACHMENT_TABLE_SCHEMA,
                )
        self._managed_nids = current

    def _read_table(self, entry: Any, expected_parent: int) -> PstTableContext:
        table_type = NodeId(entry.nid).nid_type
        required_schema: tuple[tuple[int, PropertyType], ...] = ()
        if table_type is NidType.HIERARCHY_TABLE:
            required_schema = _HIERARCHY_TABLE_SCHEMA
        elif table_type is NidType.CONTENTS_TABLE:
            required_schema = _CONTENTS_TABLE_SCHEMA
        elif table_type is NidType.ASSOC_CONTENTS_TABLE:
            required_schema = _ASSOCIATED_CONTENTS_TABLE_SCHEMA
        elif table_type is NidType.RECIPIENT_TABLE:
            required_schema = _RECIPIENT_TABLE_SCHEMA
        elif table_type is NidType.ATTACHMENT_TABLE:
            required_schema = _ATTACHMENT_TABLE_SCHEMA
        if getattr(self.writer, "_external_input", False):
            required_schema = ()
        if entry.parent_nid != expected_parent and not (
            getattr(self.writer, "_external_input", False) and entry.parent_nid == 0
        ):
            raise PstParseError(
                f"table NID 0x{entry.nid:X} has parent 0x{entry.parent_nid:X}, expected 0x{expected_parent:X}"
            )
        if not entry.block_id or entry.block_id not in self.writer.blocks:
            raise PstParseError(f"table NID 0x{entry.nid:X} references a missing BBT block")
        if getattr(self.writer, "_external_input", False):
            try:
                return self._read_spec_table_of(entry)
            except (PstParseError, FormatError, PstAllocationError, KeyError):
                pass
        if getattr(self.writer, "_external_input", False) and entry.block_id & 2:
            return PstTableContext(
                TableContextInfo(
                    0,
                    (0, 0, 0, 0),
                    HeapId(0),
                    HeapNodeId(0),
                    HeapId(0),
                    (),
                    int(HeapClientSignature.TABLE_CONTEXT),
                ),
                (),
            )
        if entry.subnode_block_id and not getattr(self.writer, "_external_input", False):
            raise PstParseError(f"table NID 0x{entry.nid:X} unexpectedly has a subnode reference")
        return _table_from_bytes(
            bytes(self.writer.blocks[entry.block_id].data),
            self.format,
            self.named_properties,
            required_schema,
        )

    @property
    def _block_capacity(self) -> int:
        return min(self.writer.config.max_block_size, 8192) - self.writer.config.block_trailer_size

    def _data_blocks(self, bid: int) -> tuple[bytes, ...]:
        """The data blocks below a node's (or subnode's) data BID: the block itself or what an XBLOCK lists."""
        if not bid:
            return ()
        data_bids, _indexes, _level, _total = self.heap._parse_x_chain_any(bid)
        return tuple(bytes(self.writer.blocks[item].data) for item in data_bids)

    def _subnode_tree(self, subnode_bid: int) -> dict[int, tuple[tuple[bytes, ...], int]]:
        """``{subnode nid: (data blocks, bid of its own subnodes)}`` of a subnode tree."""
        if not subnode_bid:
            return {}
        return {
            nid: (self._data_blocks(data_bid), sub_bid)
            for nid, data_bid, sub_bid in self.heap._parse_subnode_references(subnode_bid)
        }

    def _flat_subnodes(self, subnode_bid: int) -> dict[int, tuple[bytes, ...]]:
        return {nid: blocks for nid, (blocks, _sub) in self._subnode_tree(subnode_bid).items()}

    def _read_spec_table_of(self, entry: Any) -> PstTableContext:
        return _read_spec_table(
            self._data_blocks(entry.block_id),
            self._flat_subnodes(entry.subnode_block_id),
            self.format,
            self.named_properties,
        )

    def _external_attachment_properties(self, message: Any, attachment_nid: int) -> dict[Any, Any] | None:
        """The properties of an attachment's own property context (a subnode of the message), if it has one."""
        found = self._subnode_tree(message.subnode_block_id).get(attachment_nid)
        return None if found is None else self._subnode_properties(*found)

    def _subnode_properties(self, blocks: tuple[bytes, ...], sub_bid: int) -> dict[Any, Any] | None:
        """The properties of the property context that a subnode holds; None when it cannot be read."""
        if not blocks:
            return None
        try:
            context = self.heap._context_from_external_blocks(blocks)
            raw_heap = HeapOnNode.parse_blocks(blocks, wide_hid=self.format is PstFormat.UNICODE_4K)
            children = {nid: b"".join(parts) for nid, (parts, _sub) in self._subnode_tree(sub_bid).items()}
            return _decode_item(
                context,
                self.format,
                children=children,
                named_map=self.named_properties,
                raw_heap=raw_heap,
                require_schema=False,
            )
        except (FormatError, PstAllocationError, PstParseError, KeyError, ValueError):
            return None

    def _read_embedded_message(
        self, attachment_subnodes: int, properties: dict[Any, Any], depth: int = 0
    ) -> Any | None:
        """The message that an attachment holds as an object ([MS-PST] 2.4.6.2.2), or None.

        ``attachment_subnodes`` is the subnode BID of the attachment. The reference to the message is taken out of
        ``properties`` when the message was read. For another object (an OLE attachment) the reference is replaced
        by the bytes of the object, and None is returned.
        """
        key = PropertyTag(0x3701, PropertyType.OBJECT)
        reference = properties.get(key)
        if not isinstance(reference, bytes) or len(reference) < 4 or depth > 32:
            return None
        try:
            found = self._subnode_tree(attachment_subnodes).get(struct.unpack_from("<I", reference)[0])
            if found is None:
                return None
            blocks, sub_bid = found
            if properties.get("AttachMethod") != 5:
                properties[key] = b"".join(blocks)
                return None
            values = self._subnode_properties(blocks, sub_bid)
            if values is None:
                return None
            message = self._embedded_model(values)
            for nid, (table_blocks, table_subnodes) in self._subnode_tree(sub_bid).items():
                kind = NodeId(nid).nid_type
                if kind not in (NidType.RECIPIENT_TABLE, NidType.ATTACHMENT_TABLE) or not table_blocks:
                    continue
                table = _read_spec_table(
                    table_blocks, self._flat_subnodes(table_subnodes), self.format, self.named_properties
                )
                for row in table.rows:
                    if kind is NidType.RECIPIENT_TABLE:
                        message.add_recipient(PstRecipient(properties=dict(row.properties)))
                    else:
                        message.add_attachment(self._embedded_attachment(sub_bid, row, depth + 1))
        except (FormatError, PstAllocationError, PstParseError, KeyError, ValueError, struct.error):
            return None
        del properties[key]
        return message

    def _embedded_attachment(self, message_subnodes: int, row: Any, depth: int) -> Any:
        properties = dict(row.properties)
        found = self._subnode_tree(message_subnodes).get(row.row_id)
        own = None if found is None else self._subnode_properties(*found)
        embedded = None
        if own and found is not None:
            properties = self._with_own_properties(properties, own)
            embedded = self._read_embedded_message(found[1], properties, depth)
        return self._attachment_model(properties, embedded)

    @staticmethod
    def _attachment_model(properties: dict[Any, Any], embedded: Any | None) -> Any:
        attachment = PstAttachment(properties=properties)
        if embedded is not None:
            attachment.embedded_message = embedded
        return attachment

    @staticmethod
    def _embedded_model(values: dict[Any, Any]) -> Any:
        from .core import PstAppointment, PstContact, PstMessage, PstTask

        message_class = str(values.get("MessageClass") or "")
        kinds = {"IPM.Contact": PstContact, "IPM.Appointment": PstAppointment, "IPM.Task": PstTask}
        return kinds.get(message_class, PstMessage)(properties=values)

    def _read_external_subnode_table(
        self,
        parent_nid: int,
        child_type: NidType,
        schema: tuple[tuple[int, PropertyType], ...],
    ) -> PstTableContext:
        parent = next((item for item in self.writer.nbt_entries if item.nid == parent_nid), None)
        if parent is not None and parent.subnode_block_id:
            for nid, (blocks, sub_bid) in self._subnode_tree(parent.subnode_block_id).items():
                if NodeId(nid).nid_type is not child_type or not blocks:
                    continue
                try:
                    return _read_spec_table(
                        blocks,
                        self._flat_subnodes(sub_bid),
                        self.format,
                        self.named_properties,
                    )
                except PstParseError:
                    break
        for reference in self.heap.subnode_references_any(parent_nid):
            if NodeId(reference.nid).nid_type is not child_type:
                continue
            if not reference.data_bids:
                break
            raw = bytes(self.writer.blocks[reference.data_bids[0]].data)
            try:
                return _table_from_bytes(raw, self.format, self.named_properties, ())
            except PstParseError:
                return PstTableContext(
                    TableContextInfo(
                        0,
                        (0, 0, 0, 0),
                        HeapId(0),
                        HeapNodeId(0),
                        HeapId(0),
                        (),
                        int(HeapClientSignature.TABLE_CONTEXT),
                    ),
                    (),
                )
        return PstTableContext(
            TableContextInfo(
                0,
                (0, 0, 0, 0),
                HeapId(0),
                HeapNodeId(0),
                HeapId(0),
                (),
                int(HeapClientSignature.TABLE_CONTEXT),
            ),
            (),
        )

    @staticmethod
    def _find_table(entries: Mapping[int, Any], nid: int, label: str) -> Any:
        try:
            return entries[nid]
        except KeyError as exc:
            raise PstParseError(f"missing {label} table NID 0x{nid:X}") from exc

    def _read_table_or_none(
        self, entries: Mapping[int, Any], nid: int, label: str, folder_nid: int, tolerant: bool
    ) -> PstTableContext | None:
        try:
            return self._read_table(self._find_table(entries, nid, label), folder_nid)
        except PstParseError:
            if not tolerant:
                raise
            return None

    def _is_own_search_folder(self, nid: int) -> bool:
        """A search folder of a file of another program cannot be read: its restriction is in Outlook's own form.

        The ones this library writes carry the restriction of the model in a private property.
        """
        try:
            return self.heap.read(nid).get(_SEARCH_RESTRICTION, int(_BINARY)) is not None
        except (FormatError, PstAllocationError, PstParseError, KeyError, ValueError):
            return False

    def store_information(self) -> PstStoreInformation:
        """The message store of the file: its name, record key and the folders that it points to."""
        nid = int(NodeId.create(NidType.INTERNAL, 1))  # 0x21
        reference = self.heap.reference(nid)
        properties = _decode_item(
            self.heap.read(nid),
            self.format,
            children=self._subnodes(nid),
            named_map=self.named_properties,
            raw_heap=HeapOnNode.parse_blocks(
                tuple(bytes(self.writer.blocks[bid].data) for bid in reference.data_bids),
                wide_hid=self.format is PstFormat.UNICODE_4K,
            ),
            require_schema=False,
        )
        by_id = {
            _key_tag(key, value, self.format, self.named_properties)[0]: value for key, value in properties.items()
        }

        def folder_nid(property_id: int) -> int | None:
            # a store entry id is four flag bytes, the 16 bytes of the record key and the NID
            entry_id = by_id.get(property_id)
            return None if entry_id is None or len(entry_id) < 24 else struct.unpack_from("<I", entry_id, 20)[0]

        return PstStoreInformation(
            by_id.get(0x3001), by_id.get(0x0FF9), folder_nid(0x35E0), folder_nid(0x35E3), folder_nid(0x35E7)
        )

    def _read_model(self) -> PstFolder:
        entries = tuple(self.writer.nbt_entries)
        entries_by_nid = {entry.nid: entry for entry in entries}
        from .search import (
            SearchDescriptorError,
            SearchFolder,
            SearchFolderContentsRow,
            SearchFolderContentsTable,
        )

        external_input = bool(getattr(self.writer, "_external_input", False))
        folders = [
            entry
            for entry in entries
            if NodeId(entry.nid).nid_type == NidType.NORMAL_FOLDER
            or (
                NodeId(entry.nid).nid_type == NidType.SEARCH_FOLDER
                and (not external_input or self._is_own_search_folder(entry.nid))
            )
        ]
        messages = [entry for entry in entries if NodeId(entry.nid).nid_type == NidType.NORMAL_MESSAGE]
        if not folders:
            raise PstParseError("real PST contains no supported folder NBT nodes")
        roots = [entry for entry in folders if entry.parent_nid == 0 or entry.parent_nid == entry.nid]
        if len(roots) != 1:
            raise PstParseError("real PST must contain exactly one root folder NID")
        folder_by_nid: dict[int, PstFolder] = {}
        for entry in sorted(folders, key=lambda value: value.nid):
            try:
                context = self.heap.read(entry.nid)
                raw_folder_heap = None
                if external_input:
                    folder_reference = self.heap.reference(entry.nid)
                    raw_folder_heap = HeapOnNode.parse_blocks(
                        tuple(bytes(self.writer.blocks[bid].data) for bid in folder_reference.data_bids),
                        wide_hid=self.format is PstFormat.UNICODE_4K,
                    )
                is_search = NodeId(entry.nid).nid_type is NidType.SEARCH_FOLDER
                is_external_folder = (
                    external_input
                    and raw_folder_heap is not None
                    and (
                        raw_folder_heap.header.client_signature == int(HeapClientSignature.PROPERTY_CONTEXT)
                        and context.get(_SCHEMA, int(_INT32)) is None
                    )
                )
                if not is_external_folder:
                    self._require_kind(context, _NODE_SEARCH_FOLDER if is_search else _NODE_FOLDER)
                props = _decode_item(
                    context,
                    self.format,
                    children=self._subnodes(entry.nid),
                    named_map=self.named_properties,
                    raw_heap=raw_folder_heap,
                    require_schema=not is_external_folder,
                )
                if is_search:
                    source_nids = props.get("SearchSourceNids", ())
                    if not isinstance(source_nids, (list, tuple)) or any(
                        not isinstance(value, int) or value < 0 for value in source_nids
                    ):
                        raise PstParseError("search folder has malformed source NIDs")
                    folder: PstFolder = SearchFolder(properties=props, source_nids=source_nids)
                else:
                    folder = PstFolder(properties=props)
            except SearchDescriptorError as exc:
                raise PstParseError(f"malformed search descriptor in folder NID 0x{entry.nid:X}") from exc
            except (FormatError, PstAllocationError, PstParseError, ValueError) as exc:
                raise PstParseError(f"malformed folder NID 0x{entry.nid:X}") from exc
            folder_by_nid[entry.nid] = folder
            self._folder_nids[id(folder_by_nid[entry.nid])] = entry.nid
            self._managed_nids.add(entry.nid)
            self._next_folder = max(self._next_folder, NodeId(entry.nid).nid_index + 1)
        for entry in folders:
            if entry.nid != roots[0].nid and entry.parent_nid not in folder_by_nid:
                raise PstParseError(f"folder NID 0x{entry.nid:X} references missing parent 0x{entry.parent_nid:X}")
        if external_input:
            # A message without a folder (a deleted or orphaned node) is in no contents table: it is left out.
            messages = [entry for entry in messages if entry.parent_nid in folder_by_nid]
        for entry in messages:
            if entry.parent_nid not in folder_by_nid:
                raise PstParseError(f"message NID 0x{entry.nid:X} references missing folder 0x{entry.parent_nid:X}")
        hierarchy_tables: dict[int, PstTableContext] = {}
        contents_tables: dict[int, PstTableContext] = {}
        search_tables: dict[int, PstTableContext] = {}
        for entry in folders:
            index = NodeId(entry.nid).nid_index
            hierarchy_nid = _node_id(NidType.HIERARCHY_TABLE, index)
            contents_nid = _node_id(NidType.CONTENTS_TABLE, index)
            associated_nid = _node_id(NidType.ASSOC_CONTENTS_TABLE, index)
            # The tables only repeat what the node tree says. In a file of another program they are read
            # when possible (a damaged or unsupported table must not hide the messages).
            hierarchy_table = self._read_table_or_none(
                entries_by_nid, hierarchy_nid, "folder hierarchy", entry.nid, external_input
            )
            if hierarchy_table is not None:
                hierarchy_tables[entry.nid] = hierarchy_table
            contents_table = self._read_table_or_none(
                entries_by_nid, contents_nid, "folder contents", entry.nid, external_input
            )
            if contents_table is not None:
                contents_tables[entry.nid] = contents_table
            self._read_table_or_none(entries_by_nid, associated_nid, "associated contents", entry.nid, external_input)
            self._managed_nids.update((hierarchy_nid, contents_nid, associated_nid))
            self._table_nids.update((hierarchy_nid, contents_nid, associated_nid))
            if NodeId(entry.nid).nid_type is NidType.SEARCH_FOLDER:
                search_nid = _node_id(NidType.SEARCH_CONTENTS_TABLE, index)
                search_tables[entry.nid] = self._read_table(
                    self._find_table(entries_by_nid, search_nid, "search contents"), entry.nid
                )
                self._managed_nids.add(search_nid)
                self._table_nids.add(search_nid)
        for entry in folders:
            if entry.nid == roots[0].nid:
                continue
            parent = folder_by_nid.get(entry.parent_nid)
            if parent is None:
                raise PstParseError(f"folder NID 0x{entry.nid:X} references missing parent 0x{entry.parent_nid:X}")
            parent.add_folder(folder_by_nid[entry.nid])
        for entry in folders:
            if external_input:
                continue
            expected_children = {child.nid for child in folders if child.parent_nid == entry.nid}
            actual_children = {row.row_id for row in hierarchy_tables[entry.nid].rows}
            if actual_children != expected_children:
                raise PstParseError(f"folder hierarchy table for NID 0x{entry.nid:X} disagrees with NBT")
            hierarchy_rows = {row.row_id: row for row in hierarchy_tables[entry.nid].rows}
            for child_nid in expected_children:
                child_entry = entries_by_nid[child_nid]
                child = folder_by_nid[child_nid]
                row = hierarchy_rows[child_nid]
                if row.properties.get("DisplayName") != child.name:
                    raise PstParseError(f"folder hierarchy row 0x{child_nid:X} has an inconsistent display name")
                if NodeId(child_nid).nid_type is NidType.SEARCH_FOLDER:
                    expected_child_content_count = len(search_tables[child_nid].rows)
                else:
                    expected_child_content_count = sum(message.parent_nid == child_nid for message in messages)
                if row.properties.get("ContentCount") != expected_child_content_count:
                    raise PstParseError(f"folder hierarchy row 0x{child_nid:X} has an inconsistent content count")
                if (
                    row.properties.get("Subfolders") is not None
                    and row.properties.get("Subfolders") != child.has_subfolders
                ):
                    raise PstParseError(f"folder hierarchy row 0x{child_nid:X} has an inconsistent subfolder flag")
                if child_entry.parent_nid != entry.nid:
                    raise PstParseError(f"folder hierarchy row 0x{child_nid:X} has an inconsistent parent")
            expected_messages = {message.nid for message in messages if message.parent_nid == entry.nid}
            actual_messages = {row.row_id for row in contents_tables[entry.nid].rows}
            if actual_messages != expected_messages:
                raise PstParseError(f"folder contents table for NID 0x{entry.nid:X} disagrees with NBT")
            content_rows = {row.row_id: row for row in contents_tables[entry.nid].rows}
            for message_nid in expected_messages:
                message_entry = entries_by_nid[message_nid]
                message_context = self.heap.read(message_nid)
                message_props = _decode_item(
                    message_context,
                    self.format,
                    children=self._subnodes(message_nid),
                    named_map=self.named_properties,
                )
                row = content_rows[message_nid]
                for property_name in ("Subject", "MessageClass"):
                    row_value = row.properties.get(property_name)
                    node_value = message_props.get(property_name)
                    if row_value is not None and row_value != node_value:
                        raise PstParseError(f"folder contents row 0x{message_nid:X} disagrees for {property_name}")
                if message_entry.parent_nid != entry.nid:
                    raise PstParseError(f"folder contents row 0x{message_nid:X} has an inconsistent parent")
        root = folder_by_nid[roots[0].nid]
        message_by_nid: dict[int, PstMessage] = {}
        for entry in sorted(messages, key=lambda value: value.nid):
            try:
                parent = folder_by_nid.get(entry.parent_nid)
                if parent is None:
                    raise PstParseError(f"message NID 0x{entry.nid:X} references missing folder 0x{entry.parent_nid:X}")
                message_context = self.heap.read(entry.nid)
                raw_message_heap = None
                if external_input:
                    message_reference = self.heap.reference(entry.nid)
                    raw_message_heap = HeapOnNode.parse_blocks(
                        tuple(bytes(self.writer.blocks[bid].data) for bid in message_reference.data_bids),
                        wide_hid=self.format is PstFormat.UNICODE_4K,
                    )
                is_external_message = (
                    external_input
                    and raw_message_heap is not None
                    and (
                        raw_message_heap.header.client_signature == int(HeapClientSignature.PROPERTY_CONTEXT)
                        and message_context.get(_SCHEMA, int(_INT32)) is None
                    )
                )
                if not is_external_message:
                    self._require_kind(message_context, _NODE_MESSAGE)
                message_subnodes = self._subnodes(entry.nid)
                props = _decode_item(
                    message_context,
                    self.format,
                    children=message_subnodes,
                    named_map=self.named_properties,
                    raw_heap=raw_message_heap,
                    require_schema=not is_external_message,
                )
                attachment_data: dict[int, bytes] = {}
                for key in tuple(props):
                    if (
                        isinstance(key, PropertyTag)
                        and _ATTACHMENT_DATA_BASE <= key.property_id < _ATTACHMENT_DATA_BASE + 0x100
                    ):
                        value = props.pop(key)
                        if isinstance(value, bytes):
                            attachment_data[key.property_id - _ATTACHMENT_DATA_BASE] = value
                message_type: type[Any]
                message_class = str(props.get("MessageClass") or "")
                if props.get("MessageClass") == "IPM.Contact":
                    message_type = PstContact
                elif message_class == "IPM.Appointment" or (not message_class and "AppointmentStartWhole" in props):
                    message_type = PstAppointment
                elif message_class == "IPM.Task" or (not message_class and "TaskStartDate" in props):
                    message_type = PstTask
                elif external_input:
                    message_type = PstMessage
                elif props.get("MessageClass") == "IPM.Appointment" or "AppointmentStartWhole" in props:
                    message_type = MapiAppointment
                elif props.get("MessageClass") == "IPM.Task" or "TaskStartDate" in props:
                    message_type = MapiTask
                else:
                    message_type = PstMessage
                try:
                    message: Any = message_type(properties=props)
                except Exception as exc:
                    from drit_mail.rtf import RtfUnsupportedError

                    if (not external_input and message_type is not PstContact) or not isinstance(
                        exc, RtfUnsupportedError
                    ):
                        raise
                    raw_rtf = props.pop("BodyRtf", None)
                    message = message_type(properties=props)
                    if raw_rtf is not None:
                        message.set_property("BodyRtf", raw_rtf)
                message_index = NodeId(entry.nid).nid_index
                recipient_nid = _node_id(NidType.RECIPIENT_TABLE, message_index)
                attachment_nid = _node_id(NidType.ATTACHMENT_TABLE, message_index)
                if external_input and recipient_nid not in entries_by_nid:
                    recipients = self._read_external_subnode_table(
                        entry.nid, NidType.RECIPIENT_TABLE, _RECIPIENT_TABLE_SCHEMA
                    )
                else:
                    recipient_entry = self._find_table(entries_by_nid, recipient_nid, "recipient")
                    recipients = self._read_table(recipient_entry, entry.nid)
                if external_input and attachment_nid not in entries_by_nid:
                    attachments = self._read_external_subnode_table(
                        entry.nid, NidType.ATTACHMENT_TABLE, _ATTACHMENT_TABLE_SCHEMA
                    )
                else:
                    attachment_entry = self._find_table(entries_by_nid, attachment_nid, "attachment")
                    attachments = self._read_table(attachment_entry, entry.nid)
                for row in recipients.rows:
                    properties = dict(row.properties)
                    child_context = (
                        None
                        if external_input
                        else message_subnodes.get(_collection_nid(_RECIPIENT_INDEX_BASE, message_index, row.row_id))
                    )
                    if isinstance(child_context, MultiBlockPropertyContext):
                        properties.update(
                            _decode_item(
                                child_context,
                                self.format,
                                children={},
                                named_map=self.named_properties,
                            )
                        )
                    message.add_recipient(PstRecipient(properties=properties))
                attachment_payloads = self._external_attachment_payloads(entry.nid) if external_input else ()
                for attachment_index, row in enumerate(attachments.rows):
                    properties = dict(row.properties)
                    own_properties = self._external_attachment_properties(entry, row.row_id) if external_input else None
                    if own_properties:
                        properties = self._with_own_properties(properties, own_properties)
                    child_context = (
                        None
                        if external_input
                        else message_subnodes.get(_collection_nid(_ATTACHMENT_INDEX_BASE, message_index, row.row_id))
                    )
                    if isinstance(child_context, MultiBlockPropertyContext):
                        properties = self._with_own_properties(
                            properties,
                            _decode_item(
                                child_context,
                                self.format,
                                children={},
                                named_map=self.named_properties,
                            ),
                        )
                    if properties.get("AttachLongFilename") is None and properties.get("AttachFilename") is not None:
                        properties["AttachLongFilename"] = properties["AttachFilename"]
                    data = attachment_data.get(row.row_id)
                    if data is None and not own_properties and attachment_index < len(attachment_payloads):
                        data = attachment_payloads[attachment_index]
                    if data is not None:
                        properties["AttachDataBinary"] = data
                    embedded = None
                    if own_properties:
                        found = self._subnode_tree(entry.subnode_block_id).get(row.row_id)
                        embedded = None if found is None else self._read_embedded_message(found[1], properties)
                    message.add_attachment(self._attachment_model(properties, embedded))
                if not external_input:
                    self._managed_nids.update((recipient_nid, attachment_nid))
                    self._table_nids.update((recipient_nid, attachment_nid))
                parent.add_message(message)
                message_by_nid[entry.nid] = message
                self._message_nids[id(message)] = entry.nid
                self._managed_nids.add(entry.nid)
                self._next_message = max(self._next_message, NodeId(entry.nid).nid_index + 1)
            except (
                FormatError,
                PstAllocationError,
                PstParseError,
                ValueError,
                KeyError,
                IndexError,
                struct.error,
            ) as exc:
                if not external_input:
                    raise
                # a damaged message of a file of another program is left out; the others are still read
                self.skipped_message_nids.append(entry.nid)
                self.skipped_message_errors[entry.nid] = f"{type(exc).__name__}: {exc}"
                continue
        for entry in folders:
            if NodeId(entry.nid).nid_type is not NidType.SEARCH_FOLDER:
                continue
            folder = folder_by_nid[entry.nid]
            if not isinstance(folder, SearchFolder):
                raise PstParseError("search folder NID did not materialize as SearchFolder")
            source_nids = folder.source_nids
            missing = [nid for nid in source_nids if nid not in folder_by_nid]
            if missing:
                raise PstParseError(f"search folder NID 0x{entry.nid:X} references missing source folder")
            folder.set_sources(folder_by_nid[nid] for nid in source_nids)
            rows: list[SearchFolderContentsRow] = []
            for row in search_tables[entry.nid].rows:
                found_message = message_by_nid.get(row.row_id)
                if found_message is None:
                    raise PstParseError(f"search contents table for NID 0x{entry.nid:X} references missing message")
                source_nid = row.properties.get("LtpParentNid", 0)
                source = folder_by_nid.get(int(source_nid)) if source_nid else None
                rows.append(SearchFolderContentsRow(row.row_id, found_message, source))
            folder._search_table = SearchFolderContentsTable(tuple(rows))
        if external_input:
            self.outlook_search_folders = self._read_outlook_search_folders(
                entries_by_nid, folder_by_nid, message_by_nid
            )
        return root

    def _read_outlook_search_folders(
        self,
        entries: Mapping[int, Any],
        folders: Mapping[int, PstFolder],
        messages: Mapping[int, PstMessage],
    ) -> list[OutlookSearchFolder]:
        result = []
        unreadable = (FormatError, PstAllocationError, PstParseError, KeyError, ValueError, IndexError, struct.error)
        for nid, entry in sorted(entries.items()):
            if NodeId(nid).nid_type is not NidType.SEARCH_FOLDER or nid in folders:
                continue
            try:
                reference = self.heap.reference(nid)
                properties = _decode_item(
                    self.heap.read(nid),
                    self.format,
                    children=self._subnodes(nid),
                    named_map=self.named_properties,
                    raw_heap=HeapOnNode.parse_blocks(
                        tuple(bytes(self.writer.blocks[bid].data) for bid in reference.data_bids),
                        wide_hid=self.format is PstFormat.UNICODE_4K,
                    ),
                    require_schema=False,
                )
            except unreadable:
                continue  # a damaged one is left out, like a damaged message
            found: list[PstMessage] = []
            table = entries.get(_node_id(NidType.SEARCH_CONTENTS_TABLE, NodeId(nid).nid_index))
            if table is not None and table.block_id:
                try:
                    found = [
                        messages[row.row_id] for row in self._read_spec_table_of(table).rows if row.row_id in messages
                    ]
                except unreadable:
                    found = []
            result.append(
                OutlookSearchFolder(
                    str(properties.get("DisplayName") or ""), folders.get(entry.parent_nid), tuple(found), properties
                )
            )
        return result

    def to_bytes(self) -> bytes:
        self._sync()
        return self.writer.to_bytes()

    @overload
    def save(self, target: None = None) -> bytes: ...
    @overload
    def save(self, target: str | Path | BinaryIO) -> None: ...
    def save(self, target: str | Path | BinaryIO | None = None) -> bytes | None:
        data = self.to_bytes()
        if target is None:
            return data
        if hasattr(target, "write"):
            target.write(data)
        else:
            Path(target).write_bytes(data)
        return None


__all__ = ["PstMessageStoreWriter", "PstTableContext", "PstTableRow"]
