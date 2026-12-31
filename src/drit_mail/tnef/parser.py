"""Standard-library TNEF (``winmail.dat``) reader.

The implementation follows MS-OXTNEF's little-endian attribute and encapsulated
MAPI property encodings. It keeps raw attributes while projecting supported
values into the existing in-memory MAPI model.
"""

from __future__ import annotations

import codecs
import struct
import uuid
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from email.message import EmailMessage
from email.utils import formataddr
from enum import IntEnum
from pathlib import Path
from typing import Any, BinaryIO, cast

from drit_mail.errors import DritMailError
from drit_mail.mapi.enums import PropertyType
from drit_mail.mapi.models import MapiAttachment, MapiEmailMessage, MapiMessage, MapiRecipient
from drit_mail.mapi.names import lid_name, string_model_name, tag_name
from drit_mail.mapi.property import NamedProperty


class TnefError(DritMailError, ValueError):
    """Base class for TNEF parse and validation errors."""


class TnefParseError(TnefError):
    """The input is not a structurally valid TNEF stream."""


class TnefChecksumError(TnefParseError):
    """An attribute checksum does not match its payload."""


class TnefUnsupportedError(TnefError, NotImplementedError):
    """A valid feature is outside this port's supported TNEF subset."""


class TnefLevel(IntEnum):
    MESSAGE = 0x0001
    ATTACHMENT = 0x0002


class TnefDataType(IntEnum):
    TRIPLES = 0x0000
    STRING = 0x0001
    TEXT = 0x0002
    DATE = 0x0003
    SHORT = 0x0004
    LONG = 0x0005
    BYTE = 0x0006
    WORD = 0x0007
    DWORD = 0x0008


class TnefAttributeType(IntEnum):
    OWNER = 0x0000
    SENT_FOR = 0x0001
    DELEGATE = 0x0002
    DATE_START = 0x0006
    DATE_END = 0x0007
    AID_OWNER = 0x0008
    REQUESTRES = 0x0009
    FROM = 0x8000
    SUBJECT = 0x8004
    DATE_SENT = 0x8005
    DATE_RECD = 0x8006
    MESSAGE_STATUS = 0x8007
    MESSAGE_CLASS = 0x8008
    MESSAGE_ID = 0x8009
    PARENT_ID = 0x800A
    CONVERSATION_ID = 0x800B
    BODY = 0x800C
    PRIORITY = 0x800D
    ATTACH_DATA = 0x800F
    ATTACH_TITLE = 0x8010
    ATTACH_METAFILE = 0x8011
    ATTACH_CREATE_DATE = 0x8012
    ATTACH_MODIFY_DATE = 0x8013
    DATE_MODIFIED = 0x8020
    ATTACH_TRANSPORT_FILENAME = 0x9001
    ATTACH_REND_DATA = 0x9002
    MAPI_PROPS = 0x9003
    RECIP_TABLE = 0x9004
    ATTACHMENT = 0x9005
    TNEF_VERSION = 0x9006
    OEM_CODEPAGE = 0x9007
    ORIGINAL_MESSAGE_CLASS = 0x9008


_SIGNATURE = 0x223E9F78
_HEADER_SIZE = 9
_CHECKSUM_SIZE = 2
_MAX_ATTRIBUTE_SIZE = 64 * 1024 * 1024


@dataclass(frozen=True, slots=True)
class TnefAttribute:
    """One TNEF attribute, including its verified raw payload."""

    level: TnefLevel
    attribute_type: int
    data_type: int
    size: int
    data: bytes
    checksum: int
    checksum_valid: bool
    value: Any

    @property
    def type(self) -> TnefAttributeType | int:
        try:
            return TnefAttributeType(self.attribute_type)
        except ValueError:
            return self.attribute_type

    @property
    def data_kind(self) -> TnefDataType | int:
        try:
            return TnefDataType(self.data_type)
        except ValueError:
            return self.data_type


class _Cursor:
    def __init__(self, data: bytes) -> None:
        self.data = data
        self.pos = 0

    @property
    def remaining(self) -> int:
        return len(self.data) - self.pos

    def take(self, size: int, what: str = "data") -> bytes:
        if size < 0 or self.pos + size > len(self.data):
            raise TnefParseError(f"truncated {what}")
        value = self.data[self.pos : self.pos + size]
        self.pos += size
        return value

    def unpack(self, fmt: str, what: str = "value") -> Any:
        return struct.unpack(fmt, self.take(struct.calcsize(fmt), what))[0]

    def align4(self) -> None:
        self.take((-self.pos) % 4, "property padding")

    def done(self) -> bool:
        return self.pos == len(self.data)


def _codec(codepage: int) -> str:
    if codepage in {65001, 1208}:
        return "utf-8"
    if codepage == 1200:
        return "utf-16-le"
    aliases = {28591: "iso8859-1", 20127: "ascii"}
    name = aliases.get(codepage, f"cp{codepage}")
    try:
        codecs.lookup(name)
    except LookupError as exc:
        raise TnefUnsupportedError(f"unsupported TNEF OEM code page {codepage}") from exc
    return name


def _decode_tnef_value(data_type: int, data: bytes, encoding: str) -> Any:
    try:
        kind = TnefDataType(data_type)
    except ValueError:
        return data
    if kind in {TnefDataType.STRING, TnefDataType.TEXT}:
        return data.decode(encoding)
    if kind is TnefDataType.DATE:
        if len(data) not in {12, 14}:
            raise TnefParseError(f"TNEF date attribute must contain 14 bytes, got {len(data)}")
        year, month, day, hour, minute, second = struct.unpack_from("<6H", data)
        try:
            return datetime(year, month, day, hour, minute, second)
        except ValueError as exc:
            raise TnefParseError(f"invalid TNEF date {year}-{month}-{day}") from exc
    # A number of the wrong size stays raw (attOemCodepage is typed as a word and has eight bytes); the
    # attributes that are read check their own sizes.
    for number_kind, size, fmt in (
        (TnefDataType.SHORT, 2, "<h"),
        (TnefDataType.LONG, 4, "<i"),
        (TnefDataType.WORD, 2, "<H"),
        (TnefDataType.DWORD, 4, "<I"),
    ):
        if kind is number_kind:
            return struct.unpack(fmt, data)[0] if len(data) == size else data
    return data


def _filetime(value: int) -> datetime:
    try:
        return datetime(1601, 1, 1, tzinfo=UTC) + timedelta(microseconds=value // 10)
    except (OverflowError, ValueError) as exc:
        raise TnefParseError(f"invalid MAPI FILETIME {value}") from exc


def _strip_nul(value: str) -> str:
    return value[:-1] if value.endswith("\x00") else value


_FIXED_MAPI_SIZES: dict[int, int] = {
    int(PropertyType.INTEGER16): 2,
    int(PropertyType.INTEGER32): 4,
    int(PropertyType.FLOATING32): 4,
    int(PropertyType.FLOATING64): 8,
    int(PropertyType.CURRENCY): 8,
    int(PropertyType.FLOATING_TIME): 8,
    int(PropertyType.BOOLEAN): 2,
    int(PropertyType.INTEGER64): 8,
    int(PropertyType.TIME): 8,
    int(PropertyType.GUID): 16,
    int(PropertyType.ERROR_CODE): 4,
}
_VARIABLE_MAPI_TYPES = {
    int(PropertyType.STRING),
    int(PropertyType.STRING8),
    int(PropertyType.BINARY),
    int(PropertyType.OBJECT),
}
_MULTI_FIXED_BASES = {
    int(PropertyType.MULTIPLE_INTEGER16): int(PropertyType.INTEGER16),
    int(PropertyType.MULTIPLE_INTEGER32): int(PropertyType.INTEGER32),
    int(PropertyType.MULTIPLE_FLOATING32): int(PropertyType.FLOATING32),
    int(PropertyType.MULTIPLE_FLOATING64): int(PropertyType.FLOATING64),
    int(PropertyType.MULTIPLE_CURRENCY): int(PropertyType.CURRENCY),
    int(PropertyType.MULTIPLE_FLOATING_TIME): int(PropertyType.FLOATING_TIME),
    int(PropertyType.MULTIPLE_INTEGER64): int(PropertyType.INTEGER64),
    int(PropertyType.MULTIPLE_TIME): int(PropertyType.TIME),
    int(PropertyType.MULTIPLE_GUID): int(PropertyType.GUID),
}
_MULTI_VARIABLE_BASES = {
    int(PropertyType.MULTIPLE_STRING): int(PropertyType.STRING),
    int(PropertyType.MULTIPLE_STRING8): int(PropertyType.STRING8),
    int(PropertyType.MULTIPLE_BINARY): int(PropertyType.BINARY),
}


def _read_named_property(cursor: _Cursor, prop_type: int) -> NamedProperty:
    property_set = uuid.UUID(bytes_le=cursor.take(16, "named property GUID"))
    kind = cursor.unpack("<I", "named property kind")
    if kind == 0:
        name: str | int = cursor.unpack("<I", "named property LID")
    elif kind == 1:
        length = cursor.unpack("<I", "named property name length")
        raw = cursor.take(length, "named property name")
        if length % 2:
            raise TnefParseError("named property string length is not UTF-16 aligned")
        name = _strip_nul(raw.decode("utf-16-le"))
        cursor.align4()
    else:
        raise TnefUnsupportedError(f"unsupported TNEF named property kind {kind}")
    try:
        property_type = PropertyType(prop_type)
    except ValueError as exc:
        raise TnefUnsupportedError(f"unsupported named MAPI property type 0x{prop_type:04x}") from exc
    return NamedProperty(property_set, name, property_type)


def _read_mapi_scalar(cursor: _Cursor, prop_type: int, encoding: str) -> Any:
    if prop_type == int(PropertyType.NULL):
        return None
    if prop_type in _VARIABLE_MAPI_TYPES:
        count = cursor.unpack("<I", "MAPI variable value count")
        if count != 1:
            raise TnefParseError(f"single-valued MAPI property has count {count}")
        length = cursor.unpack("<I", "MAPI value length")
        raw = cursor.take(length, "MAPI variable value")
        cursor.align4()
        if prop_type == int(PropertyType.STRING):
            return _strip_nul(raw.decode("utf-16-le"))
        if prop_type == int(PropertyType.STRING8):
            return _strip_nul(raw.decode(encoding))
        return raw
    size = _FIXED_MAPI_SIZES.get(prop_type)
    if size is None:
        raise TnefUnsupportedError(f"unsupported MAPI property type 0x{prop_type:04x}")
    raw = cursor.take(size, "MAPI fixed value")
    cursor.align4()
    if prop_type == int(PropertyType.INTEGER16):
        return struct.unpack("<h", raw)[0]
    if prop_type == int(PropertyType.INTEGER32):
        return struct.unpack("<i", raw)[0]
    if prop_type == int(PropertyType.FLOATING32):
        return struct.unpack("<f", raw)[0]
    if prop_type == int(PropertyType.FLOATING64):
        return struct.unpack("<d", raw)[0]
    if prop_type == int(PropertyType.CURRENCY):
        return struct.unpack("<q", raw)[0]
    if prop_type == int(PropertyType.FLOATING_TIME):
        return struct.unpack("<d", raw)[0]
    if prop_type == int(PropertyType.BOOLEAN):
        return struct.unpack("<h", raw)[0] != 0
    if prop_type == int(PropertyType.INTEGER64):
        return struct.unpack("<q", raw)[0]
    if prop_type == int(PropertyType.TIME):
        return _filetime(struct.unpack("<q", raw)[0])
    if prop_type == int(PropertyType.GUID):
        return uuid.UUID(bytes_le=raw)
    return struct.unpack("<I", raw)[0]


def _read_mapi_variable_item(cursor: _Cursor, prop_type: int, encoding: str) -> Any:
    length = cursor.unpack("<I", "MAPI value length")
    raw = cursor.take(length, "MAPI variable value")
    cursor.align4()
    if prop_type == int(PropertyType.STRING):
        return _strip_nul(raw.decode("utf-16-le"))
    if prop_type == int(PropertyType.STRING8):
        return _strip_nul(raw.decode(encoding))
    return raw


def _read_mapi_value(cursor: _Cursor, prop_type: int, encoding: str) -> Any:
    if prop_type in _MULTI_FIXED_BASES:
        count = cursor.unpack("<I", "MAPI multi-value count")
        if count > 1_000_000:
            raise TnefParseError("MAPI multi-value count is unreasonably large")
        base = _MULTI_FIXED_BASES[prop_type]
        return [_read_mapi_scalar(cursor, base, encoding) for _ in range(count)]
    if prop_type in _MULTI_VARIABLE_BASES:
        count = cursor.unpack("<I", "MAPI multi-value count")
        if count > 1_000_000:
            raise TnefParseError("MAPI multi-value count is unreasonably large")
        base = _MULTI_VARIABLE_BASES[prop_type]
        return [_read_mapi_variable_item(cursor, base, encoding) for _ in range(count)]
    return _read_mapi_scalar(cursor, prop_type, encoding)


_MESSAGE_TAGS: dict[int, str] = {
    0x001A: "MessageClass",
    0x0026: "Priority",
    0x0037: "Subject",
    0x0039: "ClientSubmitTime",
    0x007D: "TransportMessageHeaders",
    0x0C1A: "SenderName",
    0x0C1E: "SenderAddressType",
    0x0C1F: "SenderEmailAddress",
    0x0E06: "MessageDeliveryTime",
    0x0E17: "MessageStatus",
    0x1000: "Body",
    0x1009: "BodyRtf",
    0x1013: "HtmlBody",
    0x1035: "InternetMessageId",
    0x3007: "CreationTime",
    0x3008: "LastModificationTime",
    0x3FDE: "InternetCodepage",
    0x3FFD: "Codepage",
    0x800F: "OriginalMessageClass",
}
_ATTACHMENT_TAGS: dict[int, str] = {
    0x3001: "DisplayName",
    0x3701: "AttachDataBinary",
    0x3704: "AttachFilename",
    0x3705: "AttachMethod",
    0x3707: "AttachLongFilename",
    0x3708: "AttachPathname",
    0x370D: "AttachLongPathname",
    0x370E: "AttachMimeTag",
    0x3711: "AttachContentBase",
    0x3712: "AttachContentId",
    0x3714: "AttachmentFlags",
}
_RECIPIENT_TAGS: dict[int, str] = {
    0x3001: "DisplayName",
    0x3002: "AddressType",
    0x3003: "EmailAddress",
    0x0C15: "RecipientType",
    0x0FFF: "EntryId",
    0x0FF9: "SearchKey",
    0x5FFD: "RecipientFlags",
}


def _apply_property(target: Any, property_id: int, property_type: int, value: Any, *, context: str) -> None:
    mapping = (
        _MESSAGE_TAGS if context == "message" else _ATTACHMENT_TAGS if context == "attachment" else _RECIPIENT_TAGS
    )
    name = mapping.get(property_id)
    if name is not None:
        target.set_property(name, value)
        if context == "attachment" and property_id == 0x3701 and property_type == int(PropertyType.OBJECT):
            target.set_property("EmbeddedData", value)
        if context == "message" and name == "HtmlBody" and isinstance(value, bytes):
            target.html_body = value.decode("utf-8", errors="replace").rstrip("\x00")
        elif context == "message" and name == "BodyRtf":
            target.body_rtf = value
        elif context == "attachment" and name == "AttachDataBinary":
            target.attach_data_binary = value
        elif context == "recipient":
            recipient_names = {
                "DisplayName": "display_name",
                "AddressType": "address_type",
                "EmailAddress": "email_address",
                "RecipientType": "recipient_type",
                "EntryId": "entry_id",
                "SearchKey": "search_key",
                "RecipientFlags": "recipient_flags",
            }
            setattr(target, recipient_names[name], value)
    target.set_property((property_id << 16) | property_type, value)
    if name is None:
        model_name = tag_name(property_id)
        if model_name is not None and target.get_property(model_name) is None:
            target.set_property(model_name, value)


def _read_mapi_properties(data: bytes, target: Any, encoding: str, *, context: str) -> None:
    cursor = _Cursor(data)
    count = cursor.unpack("<I", "MAPI property count")
    if count > 1_000_000:
        raise TnefParseError("MAPI property count is unreasonably large")
    for _ in range(count):
        prop_type = cursor.unpack("<H", "MAPI property type")
        property_id = cursor.unpack("<H", "MAPI property id")
        key: Any = (property_id << 16) | prop_type
        if property_id >= 0x8000:
            key = _read_named_property(cursor, prop_type)
            key = lid_name(key.property_set, key.name) or string_model_name(key.property_set, key.name) or key
        value = _read_mapi_value(cursor, prop_type, encoding)
        target.set_property(key, value)
        if isinstance(key, int):
            _apply_property(target, property_id, prop_type, value, context=context)
    if not cursor.done():
        raise TnefParseError("trailing bytes in encapsulated MAPI properties")


def _read_recipients(data: bytes, encoding: str) -> list[MapiRecipient]:
    cursor = _Cursor(data)
    row_count = cursor.unpack("<I", "recipient row count")
    if row_count > 100_000:
        raise TnefParseError("recipient row count is unreasonably large")
    result: list[MapiRecipient] = []
    for _ in range(row_count):
        count = cursor.unpack("<I", "recipient property count")
        if count > 100_000:
            raise TnefParseError("recipient property count is unreasonably large")
        recipient = MapiRecipient()
        for _ in range(count):
            prop_type = cursor.unpack("<H", "recipient property type")
            property_id = cursor.unpack("<H", "recipient property id")
            key: Any = (property_id << 16) | prop_type
            if property_id >= 0x8000:
                key = _read_named_property(cursor, prop_type)
                key = lid_name(key.property_set, key.name) or string_model_name(key.property_set, key.name) or key
            value = _read_mapi_value(cursor, prop_type, encoding)
            recipient.set_property(key, value)
            if isinstance(key, int):
                _apply_property(recipient, property_id, prop_type, value, context="recipient")
        result.append(recipient)
    if not cursor.done():
        raise TnefParseError("trailing bytes in recipient table")
    return result


def _decode_from(data: bytes, encoding: str) -> tuple[str, str]:
    if len(data) < 8:
        raise TnefParseError("attFrom is truncated")
    _, structure_length, name_length, email_length = struct.unpack_from("<4H", data)
    if name_length < 1 or email_length < 1:
        raise TnefParseError("attFrom has an empty string length")
    end = 8 + name_length + email_length - 2
    if structure_length and structure_length > len(data):
        raise TnefParseError("attFrom structure length exceeds attribute size")
    if end > len(data):
        raise TnefParseError("attFrom string lengths exceed attribute size")
    name_raw = data[8 : 8 + name_length - 1]
    email_start = 8 + name_length
    email_raw = data[email_start : email_start + email_length - 1]
    return name_raw.decode(encoding), email_raw.decode(encoding)


def _read_source(source: str | Path | bytes | bytearray | memoryview | BinaryIO) -> bytes:
    if isinstance(source, (str, Path)):
        return Path(source).read_bytes()
    if isinstance(source, (bytes, bytearray, memoryview)):
        return bytes(source)
    try:
        return source.read()
    except AttributeError as exc:
        raise TypeError("TNEF source must be bytes, a path, or a readable binary stream") from exc


@dataclass(slots=True)
class TnefMessage:
    """Parsed TNEF stream and its projected MAPI message."""

    key: int
    tnef_version: int | None
    attributes: list[TnefAttribute]
    mapi_message: MapiEmailMessage
    encoding: str

    @property
    def message(self) -> MapiEmailMessage:
        return self.mapi_message

    @property
    def version(self) -> int | None:
        return self.tnef_version

    @property
    def recipients(self) -> Any:
        return self.mapi_message.recipients

    @property
    def attachments(self) -> Any:
        return self.mapi_message.attachments

    def to_mapi(self) -> MapiEmailMessage:
        return cast(MapiEmailMessage, self.mapi_message.clone())

    def to_msg(self) -> Any:
        from drit_mail.msg import MsgMapiMessage

        result = MsgMapiMessage()
        result.from_item(self.mapi_message)
        return result

    def to_pst(self) -> Any:
        from drit_mail.pst import PstMessage

        return PstMessage.from_mapi(self.mapi_message)

    def to_mime(self) -> EmailMessage:
        output = EmailMessage()
        subject = self.mapi_message.subject
        if subject is not None:
            output["Subject"] = str(subject)
        sender_name = self.mapi_message.get_property("SenderName")
        sender_email = self.mapi_message.get_property("SenderEmailAddress")
        if sender_email:
            output["From"] = formataddr((str(sender_name or ""), str(sender_email)))
        for recipient in self.mapi_message.recipients:
            address = recipient.email_address
            if not address:
                continue
            header = (
                "To" if recipient.recipient_type in {None, 0, 1} else "Cc" if recipient.recipient_type == 2 else "Bcc"
            )
            output[header] = formataddr((str(recipient.display_name or ""), str(address)))
        body = self.mapi_message.body
        html = self.mapi_message.html_body
        if body is not None:
            output.set_content(str(body))
            if html is not None:
                output.add_alternative(str(html), subtype="html")
        elif html is not None:
            output.set_content(str(html), subtype="html")
        else:
            output.set_content("")
        for attachment in self.mapi_message.attachments:
            data = attachment.data
            if data is None and attachment.embedded_message is not None:
                embedded = attachment.embedded_message
                if isinstance(embedded, MapiMessage):
                    embedded_email = TnefMessage(0, None, [], cast(MapiEmailMessage, embedded), self.encoding)
                    data = embedded_email.to_mime().as_bytes()
            if data is None:
                continue
            mime = str(attachment.mime_tag or "application/octet-stream")
            maintype, _, subtype = mime.partition("/")
            if not subtype:
                maintype, subtype = "application", "octet-stream"
            filename = attachment.attach_long_filename or attachment.attach_filename
            output.add_attachment(data, maintype=maintype, subtype=subtype, filename=filename)
        return output

    to_email = to_mime

    @classmethod
    def parse(cls, source: str | Path | bytes | bytearray | memoryview | BinaryIO) -> TnefMessage:
        return TnefParser().parse(source)

    @classmethod
    def load(cls, source: str | Path | bytes | bytearray | memoryview | BinaryIO) -> TnefMessage:
        return cls.parse(source)

    from_bytes = parse


class TnefParser:
    """Strict TNEF parser with bounded attribute and recipient counts."""

    def __init__(self, *, max_attribute_size: int = _MAX_ATTRIBUTE_SIZE) -> None:
        if max_attribute_size <= 0:
            raise ValueError("max_attribute_size must be positive")
        self.max_attribute_size = max_attribute_size

    def parse(self, source: str | Path | bytes | bytearray | memoryview | BinaryIO) -> TnefMessage:
        data = _read_source(source)
        if len(data) < 6:
            raise TnefParseError("TNEF stream is truncated before signature and key")
        signature, key = struct.unpack_from("<IH", data)
        if signature != _SIGNATURE:
            raise TnefParseError(f"invalid TNEF signature 0x{signature:08x}")
        message = MapiEmailMessage()
        attributes: list[TnefAttribute] = []
        encoding = "cp1252"
        version: int | None = None
        current_attachment: MapiAttachment | None = None
        offset = 6
        while offset < len(data):
            if len(data) - offset < _HEADER_SIZE + _CHECKSUM_SIZE:
                raise TnefParseError("truncated TNEF attribute header")
            try:
                level = TnefLevel(data[offset])
            except ValueError as exc:
                raise TnefUnsupportedError(f"unsupported TNEF level 0x{data[offset]:02x}") from exc
            attribute_type, size = struct.unpack_from("<II", data, offset + 1)
            offset += _HEADER_SIZE
            if size > self.max_attribute_size:
                raise TnefParseError(f"TNEF attribute exceeds {self.max_attribute_size} bytes")
            if size > len(data) - offset - _CHECKSUM_SIZE:
                raise TnefParseError("TNEF attribute length exceeds remaining stream")
            payload = data[offset : offset + size]
            offset += size
            checksum = struct.unpack_from("<H", data, offset)[0]
            offset += _CHECKSUM_SIZE
            actual = sum(payload) & 0xFFFF
            if actual != checksum:
                raise TnefChecksumError(
                    f"TNEF checksum mismatch for attribute 0x{attribute_type & 0xFFFF:04x}: expected 0x{checksum:04x}, calculated 0x{actual:04x}"
                )
            attr_id = attribute_type & 0xFFFF
            data_type = (attribute_type >> 16) & 0xFFFF
            value = _decode_tnef_value(data_type, payload, encoding)
            attr = TnefAttribute(level, attr_id, data_type, size, payload, checksum, True, value)
            attributes.append(attr)
            try:
                attr_enum = TnefAttributeType(attr_id)
            except ValueError:
                attr_enum = None
            if level is TnefLevel.MESSAGE:
                if attr_enum is TnefAttributeType.TNEF_VERSION:
                    if len(payload) != 4:
                        raise TnefParseError("attTnefVersion must contain four bytes")
                    version = struct.unpack("<I", payload)[0]
                elif attr_enum is TnefAttributeType.OEM_CODEPAGE:
                    # the code page of the writer and a second one (eight bytes in files of Outlook and Exchange)
                    if len(payload) not in (4, 8):
                        raise TnefParseError("attOemCodepage must contain four or eight bytes")
                    codepage = struct.unpack_from("<I", payload)[0]
                    encoding = _codec(codepage)
                    message.internet_codepage = codepage
                elif attr_enum is TnefAttributeType.FROM:
                    name, email = _decode_from(payload, encoding)
                    message.set_property("SenderName", name)
                    message.set_property("SenderEmailAddress", email)
                elif attr_enum is TnefAttributeType.SUBJECT:
                    message.subject = _strip_nul(payload.decode(encoding))
                elif attr_enum is TnefAttributeType.BODY:
                    message.body = payload.decode(encoding)
                elif attr_enum is TnefAttributeType.MESSAGE_CLASS:
                    message.message_class = _strip_nul(payload.decode(encoding))
                elif attr_enum is TnefAttributeType.ORIGINAL_MESSAGE_CLASS:
                    message.set_property("OriginalMessageClass", _strip_nul(payload.decode(encoding)))
                elif attr_enum is TnefAttributeType.MESSAGE_ID:
                    message.internet_message_id = _strip_nul(payload.decode(encoding))
                elif attr_enum is TnefAttributeType.MESSAGE_STATUS:
                    # one byte in the specification, four in some writers
                    if not payload:
                        raise TnefParseError("attMessageStatus must not be empty")
                    message.message_flags = int.from_bytes(payload[:4], "little")
                elif attr_enum is TnefAttributeType.PRIORITY:
                    # a short (two bytes) in the specification, four in some writers
                    if len(payload) not in (2, 4):
                        raise TnefParseError("attPriority must contain two or four bytes")
                    message.priority = int.from_bytes(payload, "little", signed=True)
                elif attr_enum is TnefAttributeType.DATE_SENT:
                    message.set_property("ClientSubmitTime", value)
                elif attr_enum is TnefAttributeType.DATE_RECD:
                    message.set_property("MessageDeliveryTime", value)
                elif attr_enum is TnefAttributeType.DATE_MODIFIED:
                    message.last_modification_time = value
                elif attr_enum is TnefAttributeType.DATE_START:
                    message.set_property("DateStart", value)
                elif attr_enum is TnefAttributeType.DATE_END:
                    message.set_property("DateEnd", value)
                elif attr_enum is TnefAttributeType.MAPI_PROPS:
                    _read_mapi_properties(payload, message, encoding, context="message")
                elif attr_enum is TnefAttributeType.RECIP_TABLE:
                    message.recipients.extend(_read_recipients(payload, encoding))
            else:
                if attr_enum is TnefAttributeType.ATTACH_REND_DATA:
                    if current_attachment is not None:
                        message.add_attachment(current_attachment)
                    current_attachment = MapiAttachment()
                    if len(payload) >= 14:
                        current_attachment.set_property("AttachRendData", payload)
                elif current_attachment is None:
                    current_attachment = MapiAttachment()
                if attr_enum is TnefAttributeType.ATTACH_TITLE:
                    current_attachment.attach_long_filename = _strip_nul(payload.decode(encoding))
                elif attr_enum is TnefAttributeType.ATTACH_TRANSPORT_FILENAME:
                    filename = _strip_nul(payload.decode(encoding))
                    current_attachment.set_property("AttachTransportFilename", filename)
                    if current_attachment.attach_long_filename is None:
                        current_attachment.attach_long_filename = filename
                elif attr_enum is TnefAttributeType.ATTACH_CREATE_DATE:
                    current_attachment.set_property("CreationTime", value)
                elif attr_enum is TnefAttributeType.ATTACH_MODIFY_DATE:
                    current_attachment.set_property("LastModificationTime", value)
                elif attr_enum is TnefAttributeType.ATTACH_DATA:
                    current_attachment.attach_data_binary = payload
                elif attr_enum is TnefAttributeType.ATTACHMENT:
                    _read_mapi_properties(payload, current_attachment, encoding, context="attachment")
        if current_attachment is not None:
            _try_project_embedded(current_attachment, self)
            message.add_attachment(current_attachment)
        return TnefMessage(key, version, attributes, message, encoding)


def _try_project_embedded(attachment: MapiAttachment, parser: TnefParser) -> None:
    raw = attachment.get_property("EmbeddedData")
    if not isinstance(raw, bytes) or not raw:
        return
    if raw[:4] == struct.pack("<I", _SIGNATURE):
        try:
            nested = parser.parse(raw)
        except TnefError:
            return
        attachment.embedded_message = nested.mapi_message
        return
    if raw[:8] == bytes.fromhex("d0cf11e0a1b11ae1"):
        try:
            from drit_mail.msg import MsgMapiMessage

            attachment.embedded_message = MsgMapiMessage.load(raw)
        except (DritMailError, OSError, ValueError, TypeError):
            return


def parse_tnef(source: str | Path | bytes | bytearray | memoryview | BinaryIO) -> TnefMessage:
    """Parse a TNEF stream from bytes, a path, or a readable binary stream."""

    return TnefParser().parse(source)


load_tnef = parse_tnef
TnefFile = TnefMessage

__all__ = [
    "TnefAttribute",
    "TnefAttributeType",
    "TnefChecksumError",
    "TnefDataType",
    "TnefError",
    "TnefFile",
    "TnefLevel",
    "TnefMessage",
    "TnefParseError",
    "TnefParser",
    "TnefUnsupportedError",
    "load_tnef",
    "parse_tnef",
]
