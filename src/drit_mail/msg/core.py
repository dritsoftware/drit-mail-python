"""Practical MSG/OFT storage backed by the local MS-CFB engine.

This module intentionally implements the useful, interoperable subset of MS-OXMSG:
ordinary property streams, Unicode and binary values, recipients, attachments, and
embedded messages.  It does not claim PST or full Outlook item fidelity.
"""

from __future__ import annotations

import codecs
import re
import struct
import uuid
from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any, BinaryIO, Self, cast, overload

from drit_mail._compat.datetime import datetime_to_filetime
from drit_mail.compound import CompoundError, CompoundFile, CompoundStorage, CompoundStream
from drit_mail.errors import DritMailError
from drit_mail.mapi import catalog as _catalog
from drit_mail.mapi.enums import PropertyType
from drit_mail.mapi.models import (
    MapiAppointment,
    MapiAttachment,
    MapiContact,
    MapiEmailMessage,
    MapiMessage,
    MapiRecipient,
    MapiTask,
)
from drit_mail.mapi.names import CALENDAR_CLASSES, STRING_PROPERTIES, string_model_name
from drit_mail.mapi.property import NamedProperty, PropertyKey, PropertyTag

_PROPERTY_STREAM = "__properties_version1.0"
_NAMEID_STORAGE = "__nameid_version1.0"
_GUID_STREAM = "__substg1.0_00020102"
_ENTRY_STREAM = "__substg1.0_00030102"
_STRING_STREAM = "__substg1.0_00040102"
_RECIPIENT_PREFIX = "__recip_version1.0_#"
_ATTACHMENT_PREFIX = "__attach_version1.0_#"
_EMBEDDED_STREAM = "__substg1.0_3701000D"
_NAMEID_GUID = uuid.UUID("00020329-0000-0000-c000-000000000046")
_STREAM_RE = re.compile(r"^__substg1\.0_([0-9a-fA-F]{4})([0-9a-fA-F]{4})$")

_TAGS: dict[str, tuple[int, PropertyType]] = {
    "MessageClass": (0x001A, PropertyType.STRING),
    "Subject": (0x0037, PropertyType.STRING),
    "Body": (0x1000, PropertyType.STRING),
    "BodyRtf": (0x1009, PropertyType.BINARY),
    "HtmlBody": (0x1013, PropertyType.STRING),
    "RtfInSync": (0x0E1F, PropertyType.BOOLEAN),
    "DisplayTo": (0x0E04, PropertyType.STRING),
    "DisplayCc": (0x0E03, PropertyType.STRING),
    "DisplayBcc": (0x0E02, PropertyType.STRING),
    "TransportMessageHeaders": (0x007D, PropertyType.STRING8),
    "MessageFlags": (0x0E07, PropertyType.INTEGER32),
    "Importance": (0x0017, PropertyType.INTEGER32),
    "Priority": (0x0026, PropertyType.INTEGER32),
    "Sensitivity": (0x0036, PropertyType.INTEGER32),
    "Codepage": (0x3FFD, PropertyType.INTEGER32),
    "InternetCodepage": (0x3FDE, PropertyType.INTEGER32),
    "CreationTime": (0x3007, PropertyType.TIME),
    "LastModificationTime": (0x3008, PropertyType.TIME),
    "AttachSize": (0x0E20, PropertyType.INTEGER32),
    "AttachNumber": (0x0E21, PropertyType.INTEGER32),
    "AttachDataBinary": (0x3701, PropertyType.BINARY),
    "AttachMethod": (0x3705, PropertyType.INTEGER32),
    "AttachFilename": (0x3704, PropertyType.STRING),
    "AttachLongFilename": (0x3707, PropertyType.STRING),
    "AttachPathname": (0x3708, PropertyType.STRING),
    "AttachLongPathname": (0x370D, PropertyType.STRING),
    "AttachMimeTag": (0x370E, PropertyType.STRING),
    "AttachContentBase": (0x3711, PropertyType.STRING),
    "AttachContentId": (0x3712, PropertyType.STRING),
    "AttachExtension": (0x3703, PropertyType.STRING),
    "AttachTag": (0x3702, PropertyType.BINARY),
    "AttachContentLocation": (0x3710, PropertyType.STRING),
    "RenderingPosition": (0x370B, PropertyType.INTEGER32),
    "AttachmentHidden": (0x7FFE, PropertyType.BOOLEAN),
    "AttachmentLinkId": (0x7FFA, PropertyType.INTEGER32),
    "AttachmentFlags": (0x7FFD, PropertyType.INTEGER32),
    "DisplayName": (0x3001, PropertyType.STRING),
    "AddressType": (0x3002, PropertyType.STRING),
    "EmailAddress": (0x3003, PropertyType.STRING),
    "RecipientType": (0x0C15, PropertyType.INTEGER32),
    "RecipientFlags": (0x5FFD, PropertyType.INTEGER32),
    "EntryId": (0x0FFF, PropertyType.BINARY),
    "SenderEmailAddress": (0x0C1F, PropertyType.STRING),
}
_REVERSE_TAGS = {(prop_id, int(prop_type)): key for key, (prop_id, prop_type) in _TAGS.items()}

# The model's other property names have the numbers that DRIT.Mail for .NET uses
# (``mapi/catalog.py``, generated from its constants). Without them every property that
# is not in ``_TAGS`` was written as a made-up named property that no other program
# knows, and a property of a real file never reached the model.
_CATALOG_TAG_BY_NAME: dict[str, int] = {name: tag_id for name, tag_id in _catalog.TAG_IDS.items() if name not in _TAGS}
_CATALOG_TAG_NAME: dict[int, str] = {}
for _name, _tag_id in sorted(_catalog.TAG_IDS.items()):
    if _tag_id in {value[0] for value in _TAGS.values()} or _tag_id < 0x0001:
        continue
    # the name that the model uses wins over the other names of the same number
    if _tag_id not in _CATALOG_TAG_NAME or (
        _name in _catalog.MODEL_NAMES and _CATALOG_TAG_NAME[_tag_id] not in _catalog.MODEL_NAMES
    ):
        _CATALOG_TAG_NAME[_tag_id] = _name
_CATALOG_LID_BY_NAME: dict[str, tuple[uuid.UUID, int]] = {
    name: (uuid.UUID(guid), lid)
    for name, (guid, lid) in _catalog.LID_IDS.items()
    if name in _catalog.MODEL_NAMES and name not in _TAGS and name not in _catalog.TAG_IDS
}
_CATALOG_LID_NAME: dict[tuple[uuid.UUID, int], str] = {value: name for name, value in _CATALOG_LID_BY_NAME.items()}
_VARIABLE_TYPES = {
    PropertyType.STRING,
    PropertyType.STRING8,
    PropertyType.BINARY,
    PropertyType.GUID,
    PropertyType.OBJECT,
    PropertyType.SERVER_ID,
    PropertyType.RESTRICTION,
    PropertyType.RULE_ACTION,
}
_MULTI_BASE = {
    PropertyType.MULTIPLE_INTEGER16: (PropertyType.INTEGER16, 2),
    PropertyType.MULTIPLE_INTEGER32: (PropertyType.INTEGER32, 4),
    PropertyType.MULTIPLE_FLOATING32: (PropertyType.FLOATING32, 4),
    PropertyType.MULTIPLE_FLOATING64: (PropertyType.FLOATING64, 8),
    PropertyType.MULTIPLE_CURRENCY: (PropertyType.CURRENCY, 8),
    PropertyType.MULTIPLE_FLOATING_TIME: (PropertyType.FLOATING_TIME, 8),
    PropertyType.MULTIPLE_INTEGER64: (PropertyType.INTEGER64, 8),
    PropertyType.MULTIPLE_STRING: (PropertyType.STRING, None),
    PropertyType.MULTIPLE_STRING8: (PropertyType.STRING8, None),
    PropertyType.MULTIPLE_GUID: (PropertyType.GUID, 16),
    PropertyType.MULTIPLE_BINARY: (PropertyType.BINARY, None),
}


class MsgError(DritMailError, ValueError):
    """Base class for MSG validation and serialization errors."""


class MsgParseError(MsgError):
    """The input is truncated, malformed, or not an MSG/OFT file."""


class MsgUnsupportedFormatError(MsgParseError):
    """The file uses an MSG feature outside this focused backend."""


@dataclass(frozen=True, slots=True)
class PropertyStreamHeader:
    """Validated property stream metadata."""

    header_size: int
    entry_count: int
    recipient_count: int = 0
    attachment_count: int = 0


@dataclass(frozen=True, slots=True)
class FixedLengthPropertyEntry:
    property_id: int
    property_type: PropertyType
    flags: int
    value: bytes

    def to_bytes(self) -> bytes:
        if len(self.value) != 8:
            raise ValueError("fixed-length property values require eight bytes")
        return struct.pack("<HHI", self.property_type, self.property_id, self.flags) + self.value

    @classmethod
    def from_bytes(cls, data: bytes) -> FixedLengthPropertyEntry:
        if len(data) != 16:
            raise MsgParseError("fixed-length property entry requires 16 bytes")
        prop_type, prop_id, flags = struct.unpack_from("<HHI", data)
        return cls(prop_id, PropertyType(prop_type), flags, data[8:])

    """One 16-byte MS-OXMSG property entry."""


@dataclass(frozen=True, slots=True)
class PropertyEntry:
    property_id: int
    property_type: PropertyType
    flags: int
    value: bytes

    @property
    def tag(self) -> int:
        return (self.property_id << 16) | int(self.property_type)


def property_stream_name(property_id: int, property_type: int | PropertyType) -> str:
    """Return the canonical ``__substg1.0_XXXXXXXX`` stream name."""
    if not 0 <= int(property_id) <= 0xFFFF or not 0 <= int(property_type) <= 0xFFFF:
        raise ValueError("property id and type must be unsigned 16-bit values")
    return f"__substg1.0_{int(property_id):04X}{int(property_type):04X}"


def make_property_stream_name(property_id: int, property_type: int | PropertyType) -> str:
    return property_stream_name(property_id, property_type)


def parse_property_stream_name(name: str) -> tuple[int, PropertyType]:
    """Parse a property stream name, rejecting suffixes and invalid types."""
    match = _STREAM_RE.fullmatch(name)
    if match is None:
        raise MsgParseError(f"invalid property stream name: {name!r}")
    property_id, raw_type = int(match.group(1), 16), int(match.group(2), 16)
    try:
        prop_type = PropertyType(raw_type)
    except ValueError as exc:
        raise MsgUnsupportedFormatError(f"unsupported property type 0x{raw_type:04X}") from exc
    return property_id, prop_type


def is_property_stream_name(name: str) -> bool:
    return _STREAM_RE.fullmatch(name) is not None


class StreamName:
    """Compatibility helper for constructing and parsing MSG stream names."""

    property = staticmethod(property_stream_name)
    parse = staticmethod(parse_property_stream_name)
    is_property = staticmethod(is_property_stream_name)
    property_name = staticmethod(property_stream_name)


class MsgNamePropertyLookupMap:
    """Strict ``NAMEID`` map for ``__nameid_version1.0``.

    MSG uses the same eight-byte NAMEID records as PST.  Its string stream is
    length-prefixed UTF-16 (without a terminator); property IDs are assigned by
    the ``wPropIdx`` field, not by the physical record offset.
    """

    MAPPING_STREAM_PROPERTY_ID_START = 0x1000
    MAPPING_STREAM_PROPERTY_ID_END = 0x101F
    MAPI_PROPERTY_SET_GUID = uuid.UUID("00020328-0000-0000-c000-000000000046")
    PUBLIC_STRINGS_PROPERTY_SET_GUID = uuid.UUID("00020329-0000-0000-c000-000000000046")

    def __init__(self) -> None:
        self._by_key: dict[NamedProperty, int] = {}
        self._by_id: dict[int, NamedProperty] = {}

    def add(self, prop: NamedProperty, property_id: int | None = None) -> int:
        prop = NamedProperty(prop.property_set, prop.name, prop.property_type)
        existing = self._by_key.get(prop)
        if existing is not None:
            if property_id is not None and existing != property_id:
                raise MsgParseError("duplicate named-property mapping")
            return existing
        if property_id is None:
            property_id = next(
                (candidate for candidate in range(0x8000, 0xFFFF) if candidate not in self._by_id),
                None,
            )
        if property_id is None or not 0x8000 <= property_id <= 0xFFFE:
            raise MsgParseError("named-property id is outside the valid lookup range")
        if property_id in self._by_id:
            raise MsgParseError("named-property id is assigned to multiple names")
        self._by_key[prop] = property_id
        self._by_id[property_id] = prop
        return property_id

    def property_id(self, prop: NamedProperty) -> int:
        return self.add(prop)

    def resolve(self, property_id: int) -> NamedProperty | None:
        return self._by_id.get(property_id)

    def __len__(self) -> int:
        return len(self._by_key)

    def items(self) -> tuple[tuple[NamedProperty, int], ...]:
        return tuple(sorted(self._by_key.items(), key=lambda pair: pair[1]))

    @classmethod
    def _guid_wire_index(cls, property_set: uuid.UUID, guids: list[uuid.UUID]) -> int:
        if property_set == cls.MAPI_PROPERTY_SET_GUID:
            return 1
        if property_set == cls.PUBLIC_STRINGS_PROPERTY_SET_GUID:
            return 2
        try:
            return guids.index(property_set) + 3
        except ValueError:
            guids.append(property_set)
            return len(guids) + 2

    @classmethod
    def _guid_from_wire(cls, index: int, guids: list[uuid.UUID]) -> uuid.UUID:
        if index == 1:
            return cls.MAPI_PROPERTY_SET_GUID
        if index == 2:
            return cls.PUBLIC_STRINGS_PROPERTY_SET_GUID
        if index >= 3 and index - 3 < len(guids):
            return guids[index - 3]
        raise MsgParseError("named-property GUID index is out of bounds")

    def to_streams(self) -> tuple[bytes, bytes, bytes]:
        guids: list[uuid.UUID] = []
        entries = bytearray()
        strings = bytearray()
        for prop, property_id in self.items():
            if isinstance(prop.name, str):
                identifier = len(strings)
                encoded = prop.name.encode("utf-16-le")
                strings.extend(struct.pack("<I", len(encoded)))
                strings.extend(encoded)
            else:
                identifier = int(prop.name)
                if not 0 <= identifier <= 0xFFFF:
                    raise MsgParseError("numeric named property names must fit uint16")
            wire_guid = self._guid_wire_index(prop.property_set, guids)
            if wire_guid > 0x7FFF:
                raise MsgParseError("named-property GUID stream has too many entries")
            entries.extend(
                struct.pack(
                    "<IHH",
                    identifier,
                    wire_guid << 1 | int(isinstance(prop.name, str)),
                    property_id - 0x8000,
                )
            )
        return b"".join(value.bytes_le for value in guids), bytes(entries), bytes(strings)

    @classmethod
    def from_streams(cls, guid_bytes: bytes, entry_bytes: bytes, string_bytes: bytes) -> MsgNamePropertyLookupMap:
        if len(guid_bytes) % 16:
            raise MsgParseError("named-property GUID stream is truncated")
        if len(entry_bytes) % 8:
            raise MsgParseError("named-property entry stream is truncated")
        guids = [uuid.UUID(bytes_le=guid_bytes[index : index + 16]) for index in range(0, len(guid_bytes), 16)]
        result = cls()
        for offset in range(0, len(entry_bytes), 8):
            identifier, wire_guid, property_index = struct.unpack_from("<IHH", entry_bytes, offset)
            is_string = bool(wire_guid & 1)
            property_set = cls._guid_from_wire(wire_guid >> 1, guids)
            if is_string:
                if identifier + 4 > len(string_bytes) or identifier % 2:
                    raise MsgParseError("named-property string offset is out of bounds")
                length = struct.unpack_from("<I", string_bytes, identifier)[0]
                start = identifier + 4
                raw = string_bytes[start : start + length]
                if len(raw) != length or length % 2:
                    raise MsgParseError("named-property string record is truncated or not UTF-16")
                try:
                    name: str | int = raw.decode("utf-16-le")
                except UnicodeDecodeError as exc:
                    raise MsgParseError("named-property string is not valid UTF-16") from exc
            else:
                name = identifier
            result.add(NamedProperty(property_set, name), 0x8000 + property_index)
        return result

    @staticmethod
    def get_numerical_stream_id(name_id: Any) -> int:
        return 0x1000 + ((int(name_id.property_id_or_offset) ^ (int(name_id.guid_index) << 1)) % 0x1F)

    @staticmethod
    def get_string_stream_id(name_id: Any) -> int:
        return 0x1000 + ((int(name_id.property_id_or_offset) ^ (int(name_id.guid_index) << 1 | 1)) % 0x1F)

    @classmethod
    def get_stream_name(cls, name_id: Any) -> str:
        stream_id = cls.get_string_stream_id(name_id) if name_id.is_string else cls.get_numerical_stream_id(name_id)
        return f"__substg1.0_{stream_id:04X}0102"


NamePropertyLookupMap = MsgNamePropertyLookupMap


def _filetime(value: Any) -> int:
    if isinstance(value, datetime):
        current = value if value.tzinfo else value.replace(tzinfo=UTC)
        return datetime_to_filetime(current)
    return int(value)


_FILETIME_EPOCH = datetime(1601, 1, 1, tzinfo=UTC)
_FILETIME_MAX = datetime(9999, 12, 31, 23, 59, 59, tzinfo=UTC)


def _decode_filetime(value: int) -> datetime | None:
    """Return the UTC time of a FILETIME; ``None`` for 0 and for values out of range.

    Outlook writes 0x7FFFFFFFFFFFFFFF ("never") and negative values for times
    that are not set; ``datetime.fromtimestamp`` raises ``OSError`` for them on
    Windows and ``OverflowError`` elsewhere.
    """
    if value <= 0:
        return None
    try:
        return _FILETIME_EPOCH + timedelta(microseconds=value // 10)
    except OverflowError:
        return None


_FIXED_NUMERIC = frozenset({
    PropertyType.INTEGER16, PropertyType.INTEGER32, PropertyType.INTEGER64,
    PropertyType.FLOATING32, PropertyType.FLOATING64, PropertyType.CURRENCY,
    PropertyType.FLOATING_TIME, PropertyType.ERROR_CODE, PropertyType.BOOLEAN,
})  # fmt: skip


def _value_fits(prop_type: PropertyType, value: Any) -> bool:
    """Whether ``value`` can be written as ``prop_type`` (a declared type can be stale)."""
    if prop_type in _FIXED_NUMERIC:
        return isinstance(value, (int, float, bool))
    if prop_type == PropertyType.TIME:
        return isinstance(value, (datetime, int, float))
    if prop_type in (PropertyType.STRING, PropertyType.STRING8):
        return isinstance(value, str)
    if prop_type in (PropertyType.MULTIPLE_STRING, PropertyType.MULTIPLE_STRING8):
        return isinstance(value, (list, tuple))
    return True


def _infer_type(key: object, value: Any) -> PropertyType:
    # The type of a key is a hint: a named property has no type of its own in the
    # model, so a key can carry the type of an earlier value that is not this one.
    if (
        isinstance(key, (PropertyTag, NamedProperty))
        and key.property_type != PropertyType.UNSPECIFIED
        and _value_fits(key.property_type, value)
    ):
        return key.property_type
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
        return PropertyType.INTEGER32
    if isinstance(value, (list, tuple)):
        if not value:
            return PropertyType.MULTIPLE_BINARY
        return {
            str: PropertyType.MULTIPLE_STRING,
            bytes: PropertyType.MULTIPLE_BINARY,
            int: PropertyType.MULTIPLE_INTEGER32,
        }.get(type(value[0]), PropertyType.MULTIPLE_BINARY)
    raise MsgUnsupportedFormatError(f"cannot infer MSG type for {type(value).__name__}")


def _key_to_named(key: PropertyKey) -> NamedProperty | None:
    if isinstance(key, NamedProperty):
        return key
    if isinstance(key, tuple) and len(key) == 2:
        try:
            return NamedProperty(uuid.UUID(str(key[0])), key[1])
        except (ValueError, TypeError):
            return None
    if isinstance(key, str) and key in STRING_PROPERTIES:
        return NamedProperty(*STRING_PROPERTIES[key])
    if isinstance(key, str) and key in _CATALOG_LID_BY_NAME:
        property_set, long_id = _CATALOG_LID_BY_NAME[key]
        return NamedProperty(property_set, long_id)
    if isinstance(key, str) and key not in _TAGS and key not in _CATALOG_TAG_BY_NAME:
        return NamedProperty(_NAMEID_GUID, key)
    return None


def _tag_for_key(
    key: PropertyKey, value: Any, lookup: MsgNamePropertyLookupMap
) -> tuple[int, PropertyType, NamedProperty | None]:
    named = _key_to_named(key)
    if named is not None:
        prop_type = _infer_type(key, value)
        named = NamedProperty(named.property_set, named.name, prop_type)
        return lookup.property_id(named), prop_type, named
    if isinstance(key, PropertyTag):
        prop_id = key.property_id
        prop_type = key.property_type if key.property_type != PropertyType.UNSPECIFIED else _infer_type(key, value)
    elif isinstance(key, int):
        if key > 0xFFFF:
            prop_id, raw_type = key >> 16, key & 0xFFFF
            try:
                prop_type = PropertyType(raw_type)
            except ValueError as exc:
                raise MsgUnsupportedFormatError(f"unsupported property type 0x{raw_type:04X}") from exc
        else:
            prop_id, prop_type = key, _infer_type(key, value)
    elif isinstance(key, str) and key in _TAGS:
        prop_id, prop_type = _TAGS[key]
    elif isinstance(key, str) and key in _CATALOG_TAG_BY_NAME:
        prop_id, prop_type = _CATALOG_TAG_BY_NAME[key], _infer_type(key, value)
    else:
        raise MsgUnsupportedFormatError(f"unsupported MAPI property key {key!r}")
    if not 0 <= prop_id <= 0xFFFF:
        raise MsgParseError("property id is outside the valid range")
    return prop_id, prop_type, None


def _encode_fixed(prop_type: PropertyType, value: Any) -> bytes:
    formats = {
        PropertyType.NULL: ("<Q", None),
        PropertyType.INTEGER16: ("<h", int),
        PropertyType.INTEGER32: ("<i", int),
        PropertyType.FLOATING32: ("<f", float),
        PropertyType.FLOATING64: ("<d", float),
        PropertyType.CURRENCY: ("<q", int),
        PropertyType.FLOATING_TIME: ("<d", float),
        PropertyType.ERROR_CODE: ("<I", int),
        PropertyType.BOOLEAN: ("<H", lambda item: 1 if item else 0),
        PropertyType.INTEGER64: ("<q", int),
        PropertyType.TIME: ("<q", _filetime),
    }
    if prop_type not in formats:
        raise MsgUnsupportedFormatError(f"property type {prop_type.name} requires an external stream")
    fmt, transform = formats[prop_type]
    raw = struct.pack(fmt, value if transform is None else transform(value))
    return raw.ljust(8, b"\0")


def _encode_value(prop_type: PropertyType, value: Any) -> tuple[bytes, bytes | None]:
    if prop_type in _VARIABLE_TYPES or prop_type in _MULTI_BASE:
        if prop_type == PropertyType.STRING:
            return b"\0" * 8, str(value).encode("utf-16-le")
        if prop_type == PropertyType.STRING8:
            return b"\0" * 8, str(value).encode("cp1252", errors="replace")
        if prop_type in (
            PropertyType.BINARY,
            PropertyType.OBJECT,
            PropertyType.SERVER_ID,
            PropertyType.RESTRICTION,
            PropertyType.RULE_ACTION,
        ):
            return b"\0" * 8, bytes(value)
        if prop_type == PropertyType.GUID:
            raw = value.bytes_le if isinstance(value, uuid.UUID) else uuid.UUID(str(value)).bytes_le
            return b"\0" * 8, raw
        if prop_type in (PropertyType.MULTIPLE_STRING, PropertyType.MULTIPLE_STRING8):
            encoded = bytearray()
            for item in value:
                encoded.extend(
                    str(item).encode("utf-16-le")
                    if prop_type == PropertyType.MULTIPLE_STRING
                    else str(item).encode("cp1252", errors="replace")
                )
                encoded.extend(b"\0\0" if prop_type == PropertyType.MULTIPLE_STRING else b"\0")
            return b"\0" * 8, bytes(encoded)
        if prop_type == PropertyType.MULTIPLE_GUID:
            return b"\0" * 8, b"".join(
                (item.bytes_le if isinstance(item, uuid.UUID) else uuid.UUID(str(item)).bytes_le) for item in value
            )
        if prop_type == PropertyType.MULTIPLE_BINARY:
            return b"\0" * 8, b"".join(struct.pack("<I", len(bytes(item))) + bytes(item) for item in value)
        base, _ = _MULTI_BASE[prop_type]
        return b"\0" * 8, b"".join(_encode_fixed(base, item) for item in value)
    return _encode_fixed(prop_type, value), None


_STRING_FAMILY = {
    PropertyType.STRING8: PropertyType.STRING,
    PropertyType.MULTIPLE_STRING8: PropertyType.MULTIPLE_STRING,
}


def _codec_for(code_page: int | None) -> str:
    """The Python codec of a Windows code page (``cp1252`` when it is unknown)."""
    if not code_page:
        return "cp1252"
    name = {65001: "utf-8", 1200: "utf-16-le", 1201: "utf-16-be", 20127: "ascii"}.get(code_page, f"cp{code_page}")
    try:
        codecs.lookup(name)
    except LookupError:
        return "cp1252"
    return name


def _decode_value(prop_type: PropertyType, inline: bytes, external: bytes | None, code_page: int | None = None) -> Any:
    codec = _codec_for(code_page)
    if prop_type in _VARIABLE_TYPES or prop_type in _MULTI_BASE:
        if external is None:
            raise MsgParseError(f"missing stream for {prop_type.name}")
        if prop_type == PropertyType.STRING:
            if len(external) % 2:
                # A stream that was cut in the middle of a character: keep the whole characters.
                external = external[:-1]
            raw = external[:-2] if external.endswith(b"\0\0") else external
            return raw.decode("utf-16-le", errors="replace")
        if prop_type == PropertyType.STRING8:
            return (
                external[:-1].decode(codec, errors="replace")
                if external.endswith(b"\0")
                else external.decode(codec, errors="replace")
            )
        if prop_type in (
            PropertyType.BINARY,
            PropertyType.OBJECT,
            PropertyType.SERVER_ID,
            PropertyType.RESTRICTION,
            PropertyType.RULE_ACTION,
        ):
            return bytes(external)
        if prop_type == PropertyType.GUID:
            if len(external) != 16:
                raise MsgParseError("GUID property stream must contain 16 bytes")
            return uuid.UUID(bytes_le=external)
        if prop_type == PropertyType.MULTIPLE_STRING:
            try:
                decoded = external.decode("utf-16-le")
            except UnicodeDecodeError as exc:
                raise MsgParseError("multi-string property is not valid UTF-16") from exc
            return [part for part in decoded.rstrip("\0").split("\0")]
        if prop_type == PropertyType.MULTIPLE_STRING8:
            decoded = external.rstrip(b"\0").decode(codec, errors="replace")
            return decoded.split("\0") if decoded else []
        if prop_type == PropertyType.MULTIPLE_GUID:
            if len(external) % 16:
                raise MsgParseError("multi-GUID property length is invalid")
            return [uuid.UUID(bytes_le=external[index : index + 16]) for index in range(0, len(external), 16)]
        if prop_type == PropertyType.MULTIPLE_BINARY:
            result: list[bytes] = []
            offset = 0
            while offset < len(external):
                if offset + 4 > len(external):
                    raise MsgParseError("multi-binary length is truncated")
                size = struct.unpack_from("<I", external, offset)[0]
                offset += 4
                if offset + size > len(external):
                    raise MsgParseError("multi-binary value is truncated")
                result.append(external[offset : offset + size])
                offset += size
            return result
        base, size = _MULTI_BASE[prop_type]
        if size is None or len(external) % size:
            raise MsgParseError("multi-value property length is invalid")
        return [
            _decode_value(base, external[index : index + size].ljust(8, b"\0"), None, code_page)
            for index in range(0, len(external), size)
        ]
    formats: dict[PropertyType, tuple[str, Any]] = {
        PropertyType.NULL: ("<Q", lambda value: None),
        PropertyType.INTEGER16: ("<h", int),
        PropertyType.INTEGER32: ("<i", int),
        PropertyType.FLOATING32: ("<f", float),
        PropertyType.FLOATING64: ("<d", float),
        PropertyType.CURRENCY: ("<q", int),
        PropertyType.FLOATING_TIME: ("<d", float),
        PropertyType.ERROR_CODE: ("<I", int),
        PropertyType.BOOLEAN: ("<H", bool),
        PropertyType.INTEGER64: ("<q", int),
        PropertyType.TIME: ("<q", _decode_filetime),
    }
    if prop_type not in formats:
        raise MsgUnsupportedFormatError(f"unsupported fixed property type {prop_type.name}")
    fmt, transform = formats[prop_type]
    return transform(struct.unpack_from(fmt, inline)[0])


def parse_property_stream(
    data: bytes, *, top_level: bool = False, embedded: bool = False, strict: bool = True
) -> tuple[PropertyStreamHeader, tuple[PropertyEntry, ...]]:
    """Parse a top-level, embedded, or child property stream.

    With ``strict=False`` (what :meth:`MsgFile.load` uses) a duplicate tag, a type
    that is not known and a trailing partial entry are skipped instead of raising.
    """
    header_size = 32 if top_level else 24 if embedded else 8
    if len(data) < header_size:
        raise MsgParseError("property stream header is truncated")
    if top_level:
        _, _, _, recipient_count, attachment_count, _ = struct.unpack_from("<QIIIIQ", data, 0)
        declared_count = None
    elif embedded:
        _, _, _, recipient_count, attachment_count = struct.unpack_from("<QIIII", data, 0)
        declared_count = None
    else:
        recipient_count = attachment_count = 0
        declared_count = None
    remaining = len(data) - header_size
    if remaining % 16:
        if strict:
            raise MsgParseError("property stream contains a truncated entry")
        data = data[: len(data) - remaining % 16]
        remaining -= remaining % 16
    count = remaining // 16
    if declared_count is not None and declared_count != count:
        raise MsgParseError("property stream entry count does not match its header")
    entries: list[PropertyEntry] = []
    seen_tags: set[int] = set()
    for offset in range(header_size, len(data), 16):
        raw_tag, flags = struct.unpack_from("<II", data, offset)
        prop_id, raw_type = raw_tag >> 16, raw_tag & 0xFFFF
        if raw_tag in seen_tags:
            # The same tag twice: the first entry is the one that readers use.
            if strict:
                raise MsgParseError(f"duplicate property tag 0x{raw_tag:08X}")
            continue
        seen_tags.add(raw_tag)
        try:
            prop_type = PropertyType(raw_type)
        except ValueError as exc:
            if strict:
                raise MsgUnsupportedFormatError(f"unsupported property type 0x{raw_type:04X}") from exc
            # A type that this reader does not know cannot be read, and must not
            # make the other properties of the message unreadable.
            continue
        entries.append(PropertyEntry(prop_id, prop_type, flags, data[offset + 8 : offset + 16]))
    return PropertyStreamHeader(header_size, count, recipient_count, attachment_count), tuple(entries)


def _property_stream(
    entries: Iterable[PropertyEntry],
    *,
    top_level: bool,
    embedded: bool = False,
    recipient_count: int = 0,
    attachment_count: int = 0,
) -> bytes:
    values = sorted(entries, key=lambda entry: (entry.property_id, int(entry.property_type)))
    if top_level:
        header = struct.pack("<QIIIIQ", 0, recipient_count, attachment_count, recipient_count, attachment_count, 0)
    elif embedded:
        header = struct.pack("<QIIII", 0, recipient_count, attachment_count, recipient_count, attachment_count)
    else:
        header = struct.pack("<Q", 0)
    return header + b"".join(struct.pack("<II", item.tag, item.flags) + item.value for item in values)


# ``Location`` is two properties: PidTagLocation (a contact) and PidLidLocation (an appointment or meeting).
_APPOINTMENT_LOCATION = (uuid.UUID(_catalog.LID_IDS["Location"][0]), _catalog.LID_IDS["Location"][1])
_CATALOG_LID_NAME[_APPOINTMENT_LOCATION] = "Location"


def _model_properties(item: Any) -> Mapping[PropertyKey, Any]:
    properties = dict(cast(Mapping[PropertyKey, Any], item.properties.as_dict()))
    if properties.get("Keywords") == []:
        del properties["Keywords"]  # no category: the property is absent
    message_class = str(properties.get("MessageClass") or "").lower()
    if "Location" in properties and (isinstance(item, MapiAppointment) or message_class.startswith(CALENDAR_CLASSES)):
        named = NamedProperty(*_APPOINTMENT_LOCATION)
        return {named if key == "Location" else key: value for key, value in properties.items()}
    return properties


def _collect_named(item: MapiMessage, lookup: MsgNamePropertyLookupMap) -> None:
    for key, value in _model_properties(item).items():
        if key == "EmbeddedMessage":
            continue
        named = _key_to_named(key)
        if named is not None:
            lookup.add(NamedProperty(named.property_set, named.name, _infer_type(key, value)))
    for recipient in item.recipients:
        _collect_named_item(recipient, lookup)
    for attachment in item.attachments:
        _collect_named_item(attachment, lookup)
        if attachment.embedded_message is not None and isinstance(attachment.embedded_message, MapiMessage):
            _collect_named(attachment.embedded_message, lookup)


def _collect_named_item(item: Any, lookup: MsgNamePropertyLookupMap) -> None:
    for key, value in _model_properties(item).items():
        if key == "EmbeddedMessage":
            continue
        named = _key_to_named(key)
        if named is not None:
            lookup.add(NamedProperty(named.property_set, named.name, _infer_type(key, value)))


_MULTI_VARIABLE = frozenset({
    PropertyType.MULTIPLE_STRING,
    PropertyType.MULTIPLE_STRING8,
    PropertyType.MULTIPLE_BINARY,
})  # fmt: skip
_PROPERTY_FLAGS = 0x00000006  # PROPATTR_READABLE | PROPATTR_WRITABLE


def _encode_multi_variable(prop_type: PropertyType, value: Any) -> tuple[bytes, list[bytes]]:
    """Encode a multi-valued string or binary property as [MS-OXMSG] 2.1.3.2 stores it.

    The property's own stream is the array of the lengths (4 bytes each) of the
    values; every value is a stream of its own, ``<property stream>-<index>``.
    """
    parts: list[bytes] = []
    for item in value:
        if prop_type == PropertyType.MULTIPLE_STRING:
            parts.append(str(item).encode("utf-16-le") + b"\0\0")
        elif prop_type == PropertyType.MULTIPLE_STRING8:
            parts.append(str(item).encode("cp1252", errors="replace") + b"\0")
        else:
            parts.append(bytes(item))
    return b"".join(struct.pack("<I", len(part)) for part in parts), parts


def _decode_multi_variable(
    storage: Any, name: str, prop_type: PropertyType, main: bytes, codec: str
) -> list[Any] | None:
    """Read a multi-valued property that is stored with a stream for every value."""
    count = len(main) // 4
    if count == 0 or storage.get_entry(f"{name}-{0:08X}") is None:
        return None
    result: list[Any] = []
    for index in range(count):
        part = storage.get_entry(f"{name}-{index:08X}")
        data = bytes(part.data) if isinstance(part, CompoundStream) else b""
        if prop_type == PropertyType.MULTIPLE_STRING:
            data = data[: len(data) - len(data) % 2]
            data = data[:-2] if data.endswith(b"\0\0") else data
            result.append(data.decode("utf-16-le", errors="replace"))
        elif prop_type == PropertyType.MULTIPLE_STRING8:
            data = data[:-1] if data.endswith(b"\0") else data
            result.append(data.decode(codec, errors="replace"))
        else:
            result.append(data)
    return result


def _variable_size(prop_type: PropertyType, external: bytes) -> int:
    """The size that the property stream records for a variable-length value."""
    if prop_type == PropertyType.STRING:
        return len(external) + 2
    if prop_type == PropertyType.STRING8:
        return len(external) + 1
    return len(external)


def _encode_item_properties(
    item: Any, lookup: MsgNamePropertyLookupMap
) -> tuple[tuple[PropertyEntry, ...], dict[str, bytes]]:
    entries: list[PropertyEntry] = []
    streams: dict[str, bytes] = {}
    for key, value in _model_properties(item).items():
        if key == "EmbeddedMessage" or value is None:
            continue
        property_id, prop_type, _ = _tag_for_key(key, value, lookup)
        name = property_stream_name(property_id, prop_type)
        if prop_type in _MULTI_VARIABLE:
            lengths, parts = _encode_multi_variable(prop_type, value)
            streams[name] = lengths
            for index, part in enumerate(parts):
                streams[f"{name}-{index:08X}"] = part
            inline = struct.pack("<II", len(lengths), 0)
        else:
            inline, external = _encode_value(prop_type, value)
            if external is not None:
                streams[name] = external
                inline = struct.pack("<II", _variable_size(prop_type, external), 0)
        entries.append(PropertyEntry(property_id, prop_type, _PROPERTY_FLAGS, inline))
    return tuple(entries), streams


def _message_code_page(entries: Iterable[PropertyEntry]) -> int | None:
    """``PidTagMessageCodepage`` (else ``PidTagInternetCodepage``) of a property stream."""
    found: dict[int, int] = {}
    for entry in entries:
        if entry.property_type == PropertyType.INTEGER32 and entry.property_id in (
            0x3FFD,
            0x3FDE,
        ):
            found[entry.property_id] = struct.unpack_from("<i", entry.value)[0]
    return found.get(0x3FFD) or found.get(0x3FDE) or None


def _compound_code_page(storage: Any) -> int | None:
    return None


def _decode_item_properties(
    storage: Any,
    lookup: MsgNamePropertyLookupMap,
    *,
    top_level: bool,
    embedded: bool = False,
    strict: bool = False,
    code_page: int | None = None,
) -> dict[PropertyKey, Any]:
    prop_stream = storage.get_stream(_PROPERTY_STREAM)
    if prop_stream is None:
        raise MsgParseError(f"missing {_PROPERTY_STREAM} in {storage.path}")
    header, entries = parse_property_stream(prop_stream.data, top_level=top_level, embedded=embedded, strict=strict)
    if strict and (top_level or embedded):
        child_names = [child.name.casefold() for child in storage.iter_entries() if isinstance(child, CompoundStorage)]
        recipient_count = sum(name.startswith(_RECIPIENT_PREFIX.casefold()) for name in child_names)
        attachment_count = sum(name.startswith(_ATTACHMENT_PREFIX.casefold()) for name in child_names)
        if (recipient_count, attachment_count) != (header.recipient_count, header.attachment_count):
            raise MsgParseError("property stream object counts do not match storages")
    if code_page is None:
        code_page = _message_code_page(entries) or _compound_code_page(storage)
    values: dict[PropertyKey, Any] = {}
    location_is_named = False
    for entry in entries:
        entry_name = property_stream_name(entry.property_id, entry.property_type)
        found = storage.get_entry(entry_name)
        if isinstance(found, CompoundStorage):
            # A property of type Object (an embedded message) is a storage; it is
            # read where the attachment is read, not as a value.
            continue
        stream = found
        if stream is None and entry.property_type in _VARIABLE_TYPES and not strict:
            # The entry says that there is a value and the stream is not there:
            # the property is lost, the message is not.
            continue
        try:
            value: Any = None
            if entry.property_type in _MULTI_VARIABLE and stream is not None:
                value = _decode_multi_variable(
                    storage,
                    entry_name,
                    entry.property_type,
                    bytes(stream.data),
                    _codec_for(code_page),
                )
            if value is None:
                value = _decode_value(
                    entry.property_type,
                    entry.value,
                    None if stream is None else stream.data,
                    code_page,
                )
        except (MsgParseError, struct.error, ValueError):
            if strict:
                raise
            continue
        if entry.property_id == 0x1013 and entry.property_type == PropertyType.BINARY:
            try:
                value = bytes(value).decode("utf-8")
            except UnicodeDecodeError:
                value = bytes(value).decode("cp1252")
        named = lookup.resolve(entry.property_id)
        if named is not None:
            key: PropertyKey = (
                _CATALOG_LID_NAME.get((named.property_set, named.name))  # type: ignore[arg-type]
                or string_model_name(named.property_set, named.name)
                or NamedProperty(named.property_set, named.name, entry.property_type)
            )
        elif entry.property_id == 0x1013 and entry.property_type == PropertyType.BINARY:
            # Older focused-backend files used binary HTML; accept them while
            # writing the standard Unicode PtypString representation.
            key = "HtmlBody"
        else:
            lookup_type = _STRING_FAMILY.get(entry.property_type, entry.property_type)
            key = _REVERSE_TAGS.get(
                (entry.property_id, int(entry.property_type)),
                _REVERSE_TAGS.get(
                    (entry.property_id, int(lookup_type)),
                    _CATALOG_TAG_NAME.get(
                        entry.property_id,
                        PropertyTag(entry.property_id, entry.property_type),
                    ),
                ),
            )
        if key == "Location":
            if named is None and location_is_named:
                continue  # the appointment's own property wins over the contact one
            if named is not None and not location_is_named:
                location_is_named = True
                values.pop(key, None)
        if isinstance(key, NamedProperty) and key in values:
            # A named property has no type in the model: when a file holds the same
            # name under two types, the first value is the one that is kept.
            continue
        if entry.property_type in _STRING_FAMILY and key in values:
            # The same property as 8-bit text and as Unicode: the Unicode one is the
            # value that Outlook shows, whichever of the two comes first.
            if entry.property_type in (PropertyType.STRING8, PropertyType.MULTIPLE_STRING8):
                continue
        values[key] = value
    for child in storage.iter_entries() if strict else ():
        if isinstance(child, CompoundStorage):
            continue
        if is_property_stream_name(child.name):
            property_id, prop_type = parse_property_stream_name(child.name)
            if not any(entry.property_id == property_id and entry.property_type == prop_type for entry in entries):
                raise MsgParseError(f"orphan property stream {child.name}")
    return values


def _write_item(
    storage: Any,
    item: Any,
    lookup: MsgNamePropertyLookupMap,
    *,
    top_level: bool,
    embedded: bool = False,
) -> None:
    entries, streams = _encode_item_properties(item, lookup)
    for name, data in sorted(streams.items()):
        storage.create_stream(name, data)
    storage.create_stream(
        _PROPERTY_STREAM,
        _property_stream(
            entries,
            top_level=top_level,
            embedded=embedded,
            recipient_count=len(item.recipients) if (top_level or embedded) else 0,
            attachment_count=len(item.attachments) if (top_level or embedded) else 0,
        ),
    )


def _write_recipient(parent: Any, index: int, recipient: MapiRecipient, lookup: MsgNamePropertyLookupMap) -> None:
    storage = parent.create_storage(f"{_RECIPIENT_PREFIX}{index:08X}")
    _write_item(storage, recipient, lookup, top_level=False)


def _write_attachment(parent: Any, index: int, attachment: MapiAttachment, lookup: MsgNamePropertyLookupMap) -> None:
    storage = parent.create_storage(f"{_ATTACHMENT_PREFIX}{index:08X}")
    item = attachment
    if attachment.embedded_message is not None and attachment.attach_method is None:
        item = attachment.clone()
        item.attach_method = 5
    elif attachment.data is not None and (attachment.attach_method is None or attachment.attach_size is None):
        item = attachment.clone()
        if item.attach_method is None:
            item.attach_method = 1
        if item.attach_size is None:
            item.attach_size = len(item.data or b"")
    _write_item(storage, item, lookup, top_level=False)
    if item.attach_method == 5 and item.embedded_message is not None:
        embedded_storage = storage.create_storage(_EMBEDDED_STREAM)
        embedded = item.embedded_message
        if not isinstance(embedded, MapiMessage):
            raise MsgUnsupportedFormatError("embedded_message must be a MapiMessage")
        _write_item(embedded_storage, embedded, lookup, top_level=False, embedded=True)
        for child_index, recipient in enumerate(embedded.recipients):
            _write_recipient(embedded_storage, child_index, recipient, lookup)
        for child_index, nested in enumerate(embedded.attachments):
            _write_attachment(embedded_storage, child_index, nested, lookup)


def _storage_code_page(storage: Any, *, top_level: bool, embedded: bool = False) -> int | None:
    stream = storage.get_stream(_PROPERTY_STREAM)
    if stream is None:
        return None
    try:
        _, entries = parse_property_stream(stream.data, top_level=top_level, embedded=embedded, strict=False)
    except MsgParseError:
        return None
    return _message_code_page(entries)


def _read_recipients(
    storage: Any, lookup: MsgNamePropertyLookupMap, code_page: int | None = None
) -> list[MapiRecipient]:
    result: list[tuple[int, MapiRecipient]] = []
    for child in storage.iter_entries():
        name = child.name
        if not isinstance(child, CompoundStorage) or not name.casefold().startswith(_RECIPIENT_PREFIX.casefold()):
            continue
        try:
            index = int(name[len(_RECIPIENT_PREFIX) :], 16)
        except ValueError:
            continue  # not a recipient of this message
        if child.get_stream(_PROPERTY_STREAM) is None:
            continue
        result.append(
            (
                index,
                MapiRecipient(properties=_decode_item_properties(child, lookup, top_level=False, code_page=code_page)),
            )
        )
    # Storage names are unique in a compound file, so an index cannot repeat except
    # by letter case; the order of the indexes is the order of the recipients.
    result.sort(key=lambda item: item[0])
    return [item for _, item in result]


def _read_attachments(
    storage: Any, lookup: MsgNamePropertyLookupMap, code_page: int | None = None
) -> list[MapiAttachment]:
    result: list[tuple[int, MapiAttachment]] = []
    for child in storage.iter_entries():
        name = child.name
        if not isinstance(child, CompoundStorage) or not name.casefold().startswith(_ATTACHMENT_PREFIX.casefold()):
            continue
        try:
            index = int(name[len(_ATTACHMENT_PREFIX) :], 16)
        except ValueError:
            continue  # not an attachment of this message
        if child.get_stream(_PROPERTY_STREAM) is None:
            continue
        attachment = MapiAttachment(
            properties=_decode_item_properties(child, lookup, top_level=False, code_page=code_page)
        )
        embedded = child.get_storage(_EMBEDDED_STREAM)
        if embedded is not None and embedded.get_stream(_PROPERTY_STREAM) is not None:
            # An embedded message has the code page of its own property stream,
            # else the one of the message that holds it.
            inner_code_page = _storage_code_page(embedded, top_level=False, embedded=True) or code_page
            embedded_message = MsgMapiMessage(
                properties=_decode_item_properties(
                    embedded,
                    lookup,
                    top_level=False,
                    embedded=True,
                    code_page=inner_code_page,
                )
            )
            embedded_message.recipients.extend(_read_recipients(embedded, lookup, inner_code_page))
            embedded_message.attachments.extend(_read_attachments(embedded, lookup, inner_code_page))
            attachment.embedded_message = embedded_message
        result.append((index, attachment))
    result.sort(key=lambda item: item[0])
    return [item for _, item in result]


def _load_nameid(compound: CompoundFile) -> MsgNamePropertyLookupMap:
    storage = compound.get_storage(_NAMEID_STORAGE)
    if storage is None:
        return MsgNamePropertyLookupMap()
    guid = storage.get_stream(_GUID_STREAM)
    entries = storage.get_stream(_ENTRY_STREAM)
    strings = storage.get_stream(_STRING_STREAM)
    if guid is None or entries is None:
        # Without the GUID or the entry stream no name can be mapped; the message
        # itself is still readable.
        return MsgNamePropertyLookupMap()
    try:
        return MsgNamePropertyLookupMap.from_streams(guid.data, entries.data, b"" if strings is None else strings.data)
    except MsgParseError:
        return MsgNamePropertyLookupMap()


def _write_nameid(compound: CompoundFile, lookup: MsgNamePropertyLookupMap) -> None:
    # [MS-OXMSG] 2.2.3: the named property mapping storage is there in every message,
    # with its three streams, also when no property is named. Readers (extract_msg
    # among them) refuse a file that has none.
    storage = compound.root.create_storage(_NAMEID_STORAGE)
    guid, entries, strings = lookup.to_streams()
    storage.create_stream(_GUID_STREAM, guid)
    storage.create_stream(_ENTRY_STREAM, entries)
    storage.create_stream(_STRING_STREAM, strings)


class MsgAttachmentList(list[MapiAttachment]):
    """Mutable attachment list."""

    @staticmethod
    def build_attachment_entry_name(index: int) -> str:
        if index < 0:
            raise ValueError("attachment index must be non-negative")
        return f"__attach_version1.0_#{index:08d}"


class MsgRecipientList(list[MapiRecipient]):
    """The recipients of a MSG file."""


class MsgEmbeddedMessageList(list[Any]):
    """The messages attached to a MSG file."""


class MsgMapiMessage(MapiEmailMessage):
    """A MAPI message with deterministic MSG serialization helpers."""

    @property
    def encoding(self) -> str:
        return "utf-16-le"

    @property
    def embedded_messages(self) -> MsgEmbeddedMessageList:
        return MsgEmbeddedMessageList(
            attachment.embedded_message
            for attachment in self.attachments
            if isinstance(attachment.embedded_message, MsgMapiMessage)
        )

    def to_bytes(self) -> bytes:
        return MsgFile.create(self).to_bytes()

    @overload
    def save(self, target: None = None, *, format: str | None = None) -> bytes: ...
    @overload
    def save(self, target: str | Path | BinaryIO, *, format: str | None = None) -> None: ...
    def save(self, target: str | Path | BinaryIO | None = None, *, format: str | None = None) -> bytes | None:
        return MsgFile.create(self).save(target, format=format)

    @classmethod
    def load(cls, source: str | Path | bytes | bytearray | memoryview | BinaryIO) -> Self:
        """Read a MSG file as this kind of item (a ``MsgMapiAppointment`` has the properties of an appointment ...)."""
        message = cast(MsgMapiMessage, MsgFile.load(source).message)
        if type(message) is cls:
            return message
        result = cls()
        result.from_item(message)
        return result


class MsgMapiEmailMessage(MsgMapiMessage):
    pass


class _KindOfMsgMessage(MsgMapiMessage):
    """A MSG message of a kind other than mail: a new one starts with the message class of its kind, not ``IPM.Note``."""

    def __init__(self, *args: Any, **kwargs: Any) -> None:
        super().__init__(*args, **kwargs)
        if self.message_class == "IPM.Note":
            self.message_class = self.message_class_name


class MsgMapiAppointment(_KindOfMsgMessage, MapiAppointment):
    message_class_name = "IPM.Appointment"


class MsgMapiContact(_KindOfMsgMessage, MapiContact):
    message_class_name = "IPM.Contact"


class MsgMapiTask(_KindOfMsgMessage, MapiTask):
    message_class_name = "IPM.Task"


class MsgFile:
    """Create, load, and save simple MSG and MSG-compatible OFT files."""

    def __init__(self, message: MapiMessage | None = None, *, compound: CompoundFile | None = None) -> None:
        self.message = message if message is not None else MsgMapiMessage()
        self.compound = compound

    @property
    def mapi_message(self) -> MapiMessage:
        return self.message

    @property
    def attachments(self) -> MsgAttachmentList:
        return MsgAttachmentList(self.message.attachments)

    @property
    def recipients(self) -> MsgRecipientList:
        return MsgRecipientList(self.message.recipients)

    @property
    def embedded_messages(self) -> MsgEmbeddedMessageList:
        return self.message.embedded_messages if isinstance(self.message, MsgMapiMessage) else MsgEmbeddedMessageList()

    @property
    def encoding(self) -> str:
        return "utf-16-le"

    @classmethod
    def create(cls, message: MapiMessage | None = None) -> MsgFile:
        return cls(message)

    @classmethod
    def load(cls, source: str | Path | bytes | bytearray | memoryview | BinaryIO) -> MsgFile:
        try:
            compound = CompoundFile.open(source)
        except (CompoundError, OSError, ValueError, TypeError, struct.error, IndexError) as exc:
            raise MsgParseError(f"invalid MSG/OFT compound file: {exc}") from exc
        lookup = _load_nameid(compound)
        code_page = _storage_code_page(compound.root, top_level=True)
        values = _decode_item_properties(compound.root, lookup, top_level=True, code_page=code_page)
        message = MsgMapiMessage(properties=values)
        message.recipients.extend(_read_recipients(compound.root, lookup, code_page))
        message.attachments.extend(_read_attachments(compound.root, lookup, code_page))

        def promote_embedded_named_properties(item: MapiMessage) -> None:
            for attachment in item.attachments:
                embedded = attachment.embedded_message
                if isinstance(embedded, MapiMessage):
                    for key, value in embedded.properties.items():
                        if isinstance(key, NamedProperty) and not message.has_property(key):
                            message.set_property(key, value)
                    promote_embedded_named_properties(embedded)

        promote_embedded_named_properties(message)
        return cls(message, compound=compound)

    open = load

    def to_bytes(self) -> bytes:
        compound = CompoundFile.create()
        lookup = MsgNamePropertyLookupMap()
        _collect_named(self.message, lookup)
        _write_nameid(compound, lookup)
        _write_item(compound.root, self.message, lookup, top_level=True)
        for index, recipient in enumerate(self.message.recipients):
            _write_recipient(compound.root, index, recipient, lookup)
        for index, attachment in enumerate(self.message.attachments):
            _write_attachment(compound.root, index, attachment, lookup)
        return compound.to_bytes()

    @overload
    def save(self, target: None = None, *, format: str | None = None) -> bytes: ...
    @overload
    def save(self, target: str | Path | BinaryIO, *, format: str | None = None) -> None: ...
    def save(self, target: str | Path | BinaryIO | None = None, *, format: str | None = None) -> bytes | None:
        if format is not None and format.lower().lstrip(".") not in {"msg", "oft"}:
            raise MsgUnsupportedFormatError(f"unsupported MSG output format: {format}")
        value = self.to_bytes()
        if target is None:
            return value
        if isinstance(target, (str, Path)):
            Path(target).write_bytes(value)
        else:
            target.write(value)
        return None


__all__ = [
    "MsgAttachmentList",
    "MsgEmbeddedMessageList",
    "MsgError",
    "MsgFile",
    "MsgMapiAppointment",
    "MsgMapiContact",
    "MsgMapiEmailMessage",
    "MsgMapiMessage",
    "MsgMapiTask",
    "MsgNamePropertyLookupMap",
    "MsgRecipientList",
    "NamePropertyLookupMap",
    "MsgParseError",
    "MsgUnsupportedFormatError",
    "FixedLengthPropertyEntry",
    "PropertyEntry",
    "PropertyStreamHeader",
    "StreamName",
    "is_property_stream_name",
    "make_property_stream_name",
    "parse_property_stream",
    "parse_property_stream_name",
    "property_stream_name",
]
