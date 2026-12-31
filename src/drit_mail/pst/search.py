"""Supported PST search-folder models, restrictions, and SUD records.

This is a deliberately small, deterministic client-side search implementation.  It
models the restriction forms needed by the supported PST subset and rejects wire
forms which cannot be interpreted without Outlook's search provider.
"""

from __future__ import annotations

import base64
import json
import struct
import uuid
from collections.abc import Iterable, Iterator, Mapping, Sequence
from dataclasses import dataclass, field
from datetime import date, datetime
from enum import IntEnum, IntFlag, StrEnum
from typing import Any, ClassVar, Self, cast

from drit_mail.errors import DritMailError
from drit_mail.mapi.enums import PropertyType
from drit_mail.mapi.models import MapiItem
from drit_mail.mapi.property import NamedProperty, PropertyTag

from .core import PstFolder, PstMessage


class SearchDescriptorError(DritMailError, ValueError):
    """Raised for malformed or unsupported search descriptors."""


class RestrictionOperator(StrEnum):
    LESS_THAN = "lt"
    LESS_THAN_OR_EQUAL = "le"
    GREATER_THAN = "gt"
    GREATER_THAN_OR_EQUAL = "ge"
    EQUAL = "eq"
    NOT_EQUAL = "ne"


class ContentMatch(StrEnum):
    SUBSTRING = "substring"
    PREFIX = "prefix"
    FULL_STRING = "full"


class BitmaskMatch(StrEnum):
    """What a bitmask restriction asks of the masked bits (MAPI ``BMR_EQZ`` and ``BMR_NEZ``)."""

    ALL_CLEAR = "eqz"
    ANY_SET = "nez"


class SubObject(StrEnum):
    """The table of an item that a sub-restriction looks into (``PR_MESSAGE_RECIPIENTS``, ``PR_MESSAGE_ATTACHMENTS``)."""

    RECIPIENTS = "recipients"
    ATTACHMENTS = "attachments"


class SUDType(IntEnum):
    SUDT_NULL = 0x00
    SUDT_MSG_ADD = 0x01
    SUDT_MSG_MOD = 0x02
    SUDT_MSG_DEL = 0x03
    SUDT_MSG_MOV = 0x04
    SUDT_FLD_ADD = 0x05
    SUDT_FLD_MOD = 0x06
    SUDT_FLD_DEL = 0x07
    SUDT_FLD_MOV = 0x08
    SUDT_SRCH_ADD = 0x09
    SUDT_SRCH_MOD = 0x0A
    SUDT_SRCH_DEL = 0x0B
    SUDT_MSG_ROW_MOD = 0x0C
    SUDT_MSG_SPAM = 0x0D
    SUDT_IDX_MSG_DEL = 0x0E
    SUDT_MSG_IDX = 0x0F


class SUDFlags(IntFlag):
    SUDF_PRIORITY_LOW = 0x0001
    SUDF_PRIORITY_HIGH = 0x0002
    SUDF_SEARCH_RESTART = 0x0004
    SUDF_NAME_CHANGED = 0x0008
    SUDF_MOVE_OUT_TO_IN = 0x0010
    SUDF_MOVE_IN_TO_IN = 0x0020
    SUDF_MOVE_IN_TO_OUT = 0x0040
    SUDF_MOVE_OUT_TO_OUT = 0x0080
    SUDF_SPAM_CHECK_SERVER = 0x0100
    SUDF_SET_DEL_NAME = 0x0200
    SUDF_SRCH_DONE = 0x0400
    SUDF_DOMAIN_CHECKED = 0x8000


# -- restriction model -----------------------------------------------------


def _key_to_json(key: Any) -> dict[str, Any]:
    if isinstance(key, PropertyTag):
        return {"kind": "tag", "id": key.property_id, "type": int(key.property_type)}
    if isinstance(key, NamedProperty):
        return {
            "kind": "named",
            "set": str(key.property_set),
            "name": key.name,
            "type": int(key.property_type),
        }
    if isinstance(key, bool):
        return {"kind": "bool", "value": key}
    if isinstance(key, int):
        return {"kind": "int", "value": key}
    if isinstance(key, str):
        return {"kind": "str", "value": key}
    raise SearchDescriptorError(f"unsupported restriction property key {key!r}")


def _key_from_json(value: Mapping[str, Any]) -> Any:
    kind = value.get("kind")
    try:
        if kind == "tag":
            return PropertyTag(int(value["id"]), PropertyType(int(value["type"])))
        if kind == "named":
            return NamedProperty(
                uuid.UUID(str(value["set"])),
                value["name"],
                PropertyType(int(value["type"])),
            )
        if kind in {"bool", "int", "str"}:
            return value["value"]
    except (KeyError, TypeError, ValueError) as exc:
        raise SearchDescriptorError("malformed restriction property key") from exc
    raise SearchDescriptorError("unsupported restriction property key encoding")


def _value_to_json(value: Any) -> Any:
    if isinstance(value, bytes):
        return {"kind": "bytes", "value": base64.b64encode(value).decode("ascii")}
    if isinstance(value, bytearray):
        return _value_to_json(bytes(value))
    if isinstance(value, uuid.UUID):
        return {"kind": "uuid", "value": str(value)}
    if isinstance(value, datetime):
        return {"kind": "datetime", "value": value.isoformat()}
    if isinstance(value, date):
        return {"kind": "date", "value": value.isoformat()}
    if isinstance(value, (str, int, float, bool)) or value is None:
        return value
    if isinstance(value, (tuple, list)):
        return [_value_to_json(item) for item in value]
    raise SearchDescriptorError(f"unsupported restriction value {type(value).__name__}")


def _value_from_json(value: Any) -> Any:
    if isinstance(value, list):
        return [_value_from_json(item) for item in value]
    if not isinstance(value, Mapping) or "kind" not in value:
        return value
    kind = value.get("kind")
    try:
        if kind == "bytes":
            return base64.b64decode(str(value["value"]), validate=True)
        if kind == "uuid":
            return uuid.UUID(str(value["value"]))
        if kind == "datetime":
            return datetime.fromisoformat(str(value["value"]))
        if kind == "date":
            return date.fromisoformat(str(value["value"]))
    except (KeyError, TypeError, ValueError) as exc:
        raise SearchDescriptorError("malformed restriction value") from exc
    raise SearchDescriptorError("unsupported restriction value encoding")


def _property_value(item: MapiItem, key: Any) -> Any:
    if item.has_property(key):
        return item.get_property(key)
    if isinstance(key, str):
        # Attribute spellings such as ``subject`` are useful for model callers.
        for candidate in (key, key[:1].upper() + key[1:]):
            if item.has_property(candidate):
                return item.get_property(candidate)
        return None
    if isinstance(key, PropertyTag):
        aliases = {
            0x001A: "MessageClass",
            0x0037: "Subject",
            0x1000: "Body",
            0x1013: "HtmlBody",
            0x007D: "TransportMessageHeaders",
            0x3001: "DisplayName",
        }
        alias = aliases.get(key.property_id)
        if alias is not None and item.has_property(alias):
            return item.get_property(alias)
    if isinstance(key, int):
        return _property_value(item, PropertyTag.from_value(key))
    return None


def _compare(left: Any, right: Any, operator: RestrictionOperator) -> bool:
    if operator is RestrictionOperator.EQUAL:
        return bool(left == right)
    if operator is RestrictionOperator.NOT_EQUAL:
        return bool(left != right)
    try:
        if operator is RestrictionOperator.LESS_THAN:
            return bool(left < right)
        if operator is RestrictionOperator.LESS_THAN_OR_EQUAL:
            return bool(left <= right)
        if operator is RestrictionOperator.GREATER_THAN:
            return bool(left > right)
        if operator is RestrictionOperator.GREATER_THAN_OR_EQUAL:
            return bool(left >= right)
    except TypeError:
        return False
    return False


class Restriction:
    """Base class for deterministic client-side search restrictions."""

    kind: ClassVar[str]

    def matches(self, item: MapiItem) -> bool:
        raise NotImplementedError

    def to_dict(self) -> dict[str, Any]:
        raise NotImplementedError

    def to_bytes(self) -> bytes:
        payload = json.dumps(self.to_dict(), sort_keys=True, separators=(",", ":")).encode()
        return b"DRIT-SEARCH-1\0" + payload

    @classmethod
    def from_dict(cls, value: Mapping[str, Any]) -> Restriction:
        if not isinstance(value, Mapping) or not isinstance(value.get("kind"), str):
            raise SearchDescriptorError("restriction descriptor must contain a kind")
        kind = value["kind"]
        if kind == "true":
            return TrueRestriction()
        if kind == "false":
            return FalseRestriction()
        if kind == "property":
            try:
                return PropertyRestriction(
                    _key_from_json(value["property"]),
                    _value_from_json(value["value"]),
                    RestrictionOperator(str(value["operator"])),
                )
            except (KeyError, TypeError, ValueError) as exc:
                raise SearchDescriptorError("malformed property restriction") from exc
        if kind == "content":
            try:
                return ContentRestriction(
                    _key_from_json(value["property"]),
                    _value_from_json(value["value"]),
                    ContentMatch(str(value.get("match", ContentMatch.SUBSTRING))),
                    bool(value.get("ignore_case", True)),
                )
            except (KeyError, TypeError, ValueError) as exc:
                raise SearchDescriptorError("malformed content restriction") from exc
        if kind == "exists":
            try:
                return ExistenceRestriction(_key_from_json(value["property"]))
            except (KeyError, TypeError, ValueError) as exc:
                raise SearchDescriptorError("malformed existence restriction") from exc
        if kind == "sub":
            member = value.get("member")
            if not isinstance(member, Mapping):
                raise SearchDescriptorError("sub restriction requires one member")
            try:
                return SubRestriction(SubObject(str(value["target"])), cls.from_dict(member))
            except (KeyError, ValueError) as exc:
                raise SearchDescriptorError("malformed sub restriction") from exc
        if kind == "size":
            try:
                return SizeRestriction(
                    _key_from_json(value["property"]),
                    int(value["size"]),
                    RestrictionOperator(str(value["operator"])),
                )
            except (KeyError, TypeError, ValueError) as exc:
                raise SearchDescriptorError("malformed size restriction") from exc
        if kind == "compare":
            try:
                return ComparePropsRestriction(
                    _key_from_json(value["left"]),
                    _key_from_json(value["right"]),
                    RestrictionOperator(str(value["operator"])),
                )
            except (KeyError, TypeError, ValueError) as exc:
                raise SearchDescriptorError("malformed property comparison") from exc
        if kind == "bitmask":
            try:
                return BitmaskRestriction(
                    _key_from_json(value["property"]),
                    int(value["mask"]),
                    BitmaskMatch(str(value["match"])),
                )
            except (KeyError, TypeError, ValueError) as exc:
                raise SearchDescriptorError("malformed bitmask restriction") from exc
        if kind == "comment":
            try:
                member = value["member"]
                pairs = tuple(
                    (_key_from_json(pair["property"]), _value_from_json(pair["value"])) for pair in value["values"]
                )
            except (KeyError, TypeError) as exc:
                raise SearchDescriptorError("malformed comment restriction") from exc
            if not isinstance(member, Mapping):
                raise SearchDescriptorError("comment restriction requires one member")
            return CommentRestriction(cls.from_dict(member), pairs)
        if kind in {"and", "or"}:
            members = value.get("members")
            if not isinstance(members, list) or not members:
                raise SearchDescriptorError(f"{kind} restriction requires members")
            parsed = tuple(cls.from_dict(member) for member in members)
            return AndRestriction(parsed) if kind == "and" else OrRestriction(parsed)
        if kind == "not":
            members = value.get("member")
            if not isinstance(members, Mapping):
                raise SearchDescriptorError("not restriction requires one member")
            return NotRestriction(cls.from_dict(members))
        raise SearchDescriptorError(f"unsupported restriction kind {kind!r}")

    @classmethod
    def from_bytes(cls, raw: bytes | bytearray | memoryview) -> Restriction:
        data = bytes(raw)
        prefix = b"DRIT-SEARCH-1\0"
        if not data.startswith(prefix):
            raise SearchDescriptorError("unsupported restriction encoding")
        try:
            value = json.loads(data[len(prefix) :].decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise SearchDescriptorError("malformed restriction encoding") from exc
        return cls.from_dict(value)


@dataclass(frozen=True)
class TrueRestriction(Restriction):
    kind: ClassVar[str] = "true"

    def matches(self, item: MapiItem) -> bool:
        return True

    def to_dict(self) -> dict[str, Any]:
        return {"kind": self.kind}


@dataclass(frozen=True)
class FalseRestriction(Restriction):
    kind: ClassVar[str] = "false"

    def matches(self, item: MapiItem) -> bool:
        return False

    def to_dict(self) -> dict[str, Any]:
        return {"kind": self.kind}


@dataclass(frozen=True)
class PropertyRestriction(Restriction):
    property: Any
    value: Any
    operator: RestrictionOperator = RestrictionOperator.EQUAL
    kind: ClassVar[str] = "property"

    def __post_init__(self) -> None:
        object.__setattr__(self, "operator", RestrictionOperator(self.operator))

    def matches(self, item: MapiItem) -> bool:
        current = _property_value(item, self.property)
        return current is not None and _compare(current, self.value, self.operator)

    def to_dict(self) -> dict[str, Any]:
        return {
            "kind": self.kind,
            "property": _key_to_json(self.property),
            "operator": self.operator.value,
            "value": _value_to_json(self.value),
        }


EqualityRestriction = PropertyRestriction


@dataclass(frozen=True)
class ContentRestriction(Restriction):
    property: Any
    value: str | bytes
    match: ContentMatch = ContentMatch.SUBSTRING
    ignore_case: bool = True
    kind: ClassVar[str] = "content"

    def __post_init__(self) -> None:
        if not isinstance(self.value, (str, bytes, bytearray)):
            raise SearchDescriptorError("content restriction value must be text or bytes")
        object.__setattr__(self, "match", ContentMatch(self.match))
        if isinstance(self.value, bytearray):
            object.__setattr__(self, "value", bytes(self.value))

    def matches(self, item: MapiItem) -> bool:
        current = _property_value(item, self.property)
        values = current if isinstance(current, (list, tuple)) else (current,)
        for candidate in values:
            if isinstance(candidate, str) and isinstance(self.value, str):
                left = candidate.casefold() if self.ignore_case else candidate
                right = self.value.casefold() if self.ignore_case else self.value
                if self.match is ContentMatch.SUBSTRING and right in left:
                    return True
                if self.match is ContentMatch.PREFIX and left.startswith(right):
                    return True
                if self.match is ContentMatch.FULL_STRING and left == right:
                    return True
            elif isinstance(candidate, (bytes, bytearray)) and isinstance(self.value, bytes):
                left_bytes = bytes(candidate)
                right_bytes = bytes(self.value)
                if self.match is ContentMatch.SUBSTRING and right_bytes in left_bytes:
                    return True
                if self.match is ContentMatch.PREFIX and left_bytes.startswith(right_bytes):
                    return True
                if self.match is ContentMatch.FULL_STRING and left_bytes == right_bytes:
                    return True
        return False

    def to_dict(self) -> dict[str, Any]:
        return {
            "kind": self.kind,
            "property": _key_to_json(self.property),
            "value": _value_to_json(self.value),
            "match": self.match.value,
            "ignore_case": self.ignore_case,
        }


@dataclass(frozen=True)
class ExistenceRestriction(Restriction):
    property: Any
    kind: ClassVar[str] = "exists"

    def matches(self, item: MapiItem) -> bool:
        return _property_value(item, self.property) is not None

    def to_dict(self) -> dict[str, Any]:
        return {"kind": self.kind, "property": _key_to_json(self.property)}


def _size_of(value: Any) -> int | None:
    """The size in bytes of a text (as UTF-16) or binary value; ``None`` for a value without a defined size."""
    if isinstance(value, str):
        return len(value.encode("utf-16-le"))
    if isinstance(value, (bytes, bytearray, memoryview)):
        return len(value)
    return None


@dataclass(frozen=True)
class SizeRestriction(Restriction):
    """The size of a text (counted in UTF-16 bytes) or binary property compared with ``size``."""

    property: Any
    size: int
    operator: RestrictionOperator = RestrictionOperator.EQUAL
    kind: ClassVar[str] = "size"

    def __post_init__(self) -> None:
        object.__setattr__(self, "operator", RestrictionOperator(self.operator))
        if isinstance(self.size, bool) or not isinstance(self.size, int) or not 0 <= self.size <= 0xFFFFFFFF:
            raise SearchDescriptorError("size restriction size must be an unsigned 32-bit integer")

    def matches(self, item: MapiItem) -> bool:
        size = _size_of(_property_value(item, self.property))
        return size is not None and _compare(size, self.size, self.operator)

    def to_dict(self) -> dict[str, Any]:
        return {
            "kind": self.kind,
            "property": _key_to_json(self.property),
            "size": self.size,
            "operator": self.operator.value,
        }


@dataclass(frozen=True)
class ComparePropsRestriction(Restriction):
    """Two properties of the same item compared with each other; an item that lacks one of them does not match."""

    left: Any
    right: Any
    operator: RestrictionOperator = RestrictionOperator.EQUAL
    kind: ClassVar[str] = "compare"

    def __post_init__(self) -> None:
        object.__setattr__(self, "operator", RestrictionOperator(self.operator))

    def matches(self, item: MapiItem) -> bool:
        left = _property_value(item, self.left)
        right = _property_value(item, self.right)
        return left is not None and right is not None and _compare(left, right, self.operator)

    def to_dict(self) -> dict[str, Any]:
        return {
            "kind": self.kind,
            "left": _key_to_json(self.left),
            "right": _key_to_json(self.right),
            "operator": self.operator.value,
        }


@dataclass(frozen=True)
class SubRestriction(Restriction):
    """``member`` holds for at least one recipient (or attachment) of the item (MAPI ``RES_SUBRESTRICTION``)."""

    target: SubObject
    member: Restriction
    kind: ClassVar[str] = "sub"

    def __post_init__(self) -> None:
        object.__setattr__(self, "target", SubObject(self.target))
        if not isinstance(self.member, Restriction):
            raise SearchDescriptorError("sub restriction requires one restriction")

    def matches(self, item: MapiItem) -> bool:
        rows = getattr(item, self.target.value, None) or ()
        return any(self.member.matches(row) for row in rows)

    def to_dict(self) -> dict[str, Any]:
        return {"kind": self.kind, "target": self.target.value, "member": self.member.to_dict()}


@dataclass(frozen=True)
class BitmaskRestriction(Restriction):
    """An integer property ANDed with ``mask`` is zero (``ALL_CLEAR``) or not zero (``ANY_SET``)."""

    property: Any
    mask: int
    match: BitmaskMatch = BitmaskMatch.ANY_SET
    kind: ClassVar[str] = "bitmask"

    def __post_init__(self) -> None:
        object.__setattr__(self, "match", BitmaskMatch(self.match))
        if isinstance(self.mask, bool) or not isinstance(self.mask, int) or not 0 <= self.mask <= 0xFFFFFFFF:
            raise SearchDescriptorError("bitmask restriction mask must be an unsigned 32-bit integer")

    def matches(self, item: MapiItem) -> bool:
        current = _property_value(item, self.property)
        if isinstance(current, bool) or not isinstance(current, int):
            return False  # a property that is missing (or not a number) fails the test, as in MAPI
        masked = (current & self.mask) != 0
        return masked if self.match is BitmaskMatch.ANY_SET else not masked

    def to_dict(self) -> dict[str, Any]:
        return {
            "kind": self.kind,
            "property": _key_to_json(self.property),
            "mask": self.mask,
            "match": self.match.value,
        }


@dataclass(frozen=True)
class CommentRestriction(Restriction):
    """A restriction with properties attached (MAPI ``RES_COMMENT``); it matches when ``member`` matches."""

    member: Restriction
    values: tuple[tuple[Any, Any], ...]
    kind: ClassVar[str] = "comment"

    def __init__(self, member: Restriction, values: Iterable[tuple[Any, Any]]) -> None:
        pairs = tuple((key, value) for key, value in values)
        if not isinstance(member, Restriction):
            raise SearchDescriptorError("comment restriction requires one restriction")
        if not pairs:
            raise SearchDescriptorError("comment restriction requires one or more properties")
        object.__setattr__(self, "member", member)
        object.__setattr__(self, "values", pairs)

    def matches(self, item: MapiItem) -> bool:
        return self.member.matches(item)

    def to_dict(self) -> dict[str, Any]:
        return {
            "kind": self.kind,
            "member": self.member.to_dict(),
            "values": [{"property": _key_to_json(key), "value": _value_to_json(value)} for key, value in self.values],
        }


@dataclass(frozen=True)
class AndRestriction(Restriction):
    members: tuple[Restriction, ...]
    kind: ClassVar[str] = "and"

    def __init__(self, members: Sequence[Restriction] | Iterable[Restriction]) -> None:
        values = tuple(members)
        if not values or any(not isinstance(item, Restriction) for item in values):
            raise SearchDescriptorError("and restriction requires one or more restrictions")
        object.__setattr__(self, "members", values)

    def matches(self, item: MapiItem) -> bool:
        return all(member.matches(item) for member in self.members)

    def to_dict(self) -> dict[str, Any]:
        return {"kind": self.kind, "members": [member.to_dict() for member in self.members]}


@dataclass(frozen=True)
class OrRestriction(Restriction):
    members: tuple[Restriction, ...]
    kind: ClassVar[str] = "or"

    def __init__(self, members: Sequence[Restriction] | Iterable[Restriction]) -> None:
        values = tuple(members)
        if not values or any(not isinstance(item, Restriction) for item in values):
            raise SearchDescriptorError("or restriction requires one or more restrictions")
        object.__setattr__(self, "members", values)

    def matches(self, item: MapiItem) -> bool:
        return any(member.matches(item) for member in self.members)

    def to_dict(self) -> dict[str, Any]:
        return {"kind": self.kind, "members": [member.to_dict() for member in self.members]}


@dataclass(frozen=True)
class NotRestriction(Restriction):
    member: Restriction
    kind: ClassVar[str] = "not"

    def __post_init__(self) -> None:
        if not isinstance(self.member, Restriction):
            raise SearchDescriptorError("not restriction requires one restriction")

    def matches(self, item: MapiItem) -> bool:
        return not self.member.matches(item)

    def to_dict(self) -> dict[str, Any]:
        return {"kind": self.kind, "member": self.member.to_dict()}


# Short aliases make descriptors pleasant to construct without losing explicit types.
And = AndRestriction
Or = OrRestriction
Not = NotRestriction
Exists = ExistenceRestriction


@dataclass(frozen=True)
class SearchFolderContentsRow:
    row_id: int
    message: PstMessage
    parent_folder: PstFolder | None = None

    @property
    def properties(self) -> Mapping[Any, Any]:
        return self.message.properties.as_dict()

    def get_property(self, key: Any, default: Any = None) -> Any:
        return self.message.get_property(key, default)


@dataclass
class SearchFolderContentsTable:
    """Deterministic rows for a materialized search-folder result set."""

    MANDATORY_PROPERTIES: ClassVar[tuple[tuple[str | int, PropertyType], ...]] = (
        ("LtpRowId", PropertyType.INTEGER32),
        ("LtpRowVer", PropertyType.INTEGER32),
        ("DisplayCc", PropertyType.STRING),
        ("DisplayTo", PropertyType.STRING),
        ("ExchangeRemoteHeader", PropertyType.BOOLEAN),
        ("Importance", PropertyType.INTEGER32),
        ("LastModificationTime", PropertyType.TIME),
        ("LtpParentNid", PropertyType.INTEGER32),
        ("MessageClass", PropertyType.STRING),
        ("MessageDeliveryTime", PropertyType.TIME),
        ("MessageFlags", PropertyType.INTEGER32),
        ("MessageSize", PropertyType.INTEGER32),
        ("MessageStatus", PropertyType.INTEGER32),
        ("MessageToMe", PropertyType.BOOLEAN),
        ("ParentDisplay", PropertyType.STRING),
        ("SentRepresentingName", PropertyType.STRING),
        ("Sensitivity", PropertyType.INTEGER32),
        ("Subject", PropertyType.STRING),
        (0x0058, PropertyType.BOOLEAN),
    )

    rows: tuple[SearchFolderContentsRow, ...] = ()

    def __iter__(self) -> Iterator[SearchFolderContentsRow]:
        return iter(self.rows)

    @property
    def messages(self) -> tuple[PstMessage, ...]:
        return tuple(row.message for row in self.rows)

    @classmethod
    def get_mandatory_properties(cls) -> tuple[tuple[str | int, PropertyType], ...]:
        return cls.MANDATORY_PROPERTIES

    @classmethod
    def from_messages(cls, values: Iterable[tuple[int, PstMessage, PstFolder | None]]) -> SearchFolderContentsTable:
        rows = tuple(SearchFolderContentsRow(int(row_id), message, folder) for row_id, message, folder in values)
        return cls(rows)

    def get_messages(self) -> Iterator[SearchFolderContentsRow]:
        return iter(self.rows)


@dataclass
class SearchFolder(PstFolder):
    """A supported, in-memory search folder backed by a restriction and sources."""

    _restriction: Restriction = field(default_factory=TrueRestriction, init=False, repr=False)
    _sources: list[PstFolder] = field(default_factory=list, init=False, repr=False)
    _source_nids: tuple[int, ...] = field(default=(), init=False, repr=False)
    _search_table: SearchFolderContentsTable = field(default_factory=SearchFolderContentsTable, init=False, repr=False)

    def __init__(
        self,
        name: str = "",
        *,
        restriction: Restriction | None = None,
        source_folders: Iterable[PstFolder] = (),
        sources: Iterable[PstFolder] | None = None,
        folders: Iterable[PstFolder] | None = None,
        parent: PstFolder | None = None,
        properties: Any = None,
        source_nids: Iterable[int] = (),
        **values: Any,
    ) -> None:
        # Dataclass-generated initialisation is intentionally not used: PstFolder
        # owns the collection setup and is the stable model base.
        PstFolder.__init__(self, name, parent=parent, properties=properties, **values)
        encoded = self.get_property("SearchRestriction")
        self._restriction = restriction or (
            Restriction.from_bytes(encoded) if isinstance(encoded, bytes) else TrueRestriction()
        )
        self._sources = list(sources if sources is not None else folders if folders is not None else source_folders)
        self._source_nids = tuple(int(value) for value in source_nids)
        self._search_table = SearchFolderContentsTable()

    @classmethod
    def create(
        cls,
        name: str,
        restriction: Restriction,
        source_folders: Iterable[PstFolder],
        *,
        parent: PstFolder | None = None,
    ) -> SearchFolder:
        return cls(
            name,
            restriction=restriction,
            source_folders=source_folders,
            parent=parent,
        )

    @property
    def restriction(self) -> Restriction:
        return self._restriction

    @restriction.setter
    def restriction(self, value: Restriction) -> None:
        if not isinstance(value, Restriction):
            raise SearchDescriptorError("search folder restriction must be a Restriction")
        self._restriction = value

    @property
    def source_folders(self) -> tuple[PstFolder, ...]:
        return tuple(self._sources)

    @property
    def contents_table(self) -> SearchFolderContentsTable:
        return self._search_table

    @property
    def search_results(self) -> tuple[PstMessage, ...]:
        return self._search_table.messages

    @property
    def content_count(self) -> int:
        return len(self._search_table.rows)

    @property
    def source_nids(self) -> tuple[int, ...]:
        return self._source_nids

    def set_sources(self, folders: Iterable[PstFolder]) -> None:
        self._sources = list(folders)

    def refresh(self, *, recursive: bool = True) -> SearchFolderContentsTable:
        values: list[tuple[int, PstMessage, PstFolder | None]] = []
        seen: set[int] = set()
        for source in self._sources:
            iterator = source.iter_messages(recursive=recursive)
            for message in iterator:
                if not isinstance(message, PstMessage):
                    continue
                identity = id(message)
                if identity in seen or not self._restriction.matches(message):
                    continue
                seen.add(identity)
                values.append((identity, message, source))
        # Folder/message collection order is the model's deterministic order.
        # Do not sort by object identity: addresses are process-dependent.
        self._search_table = SearchFolderContentsTable.from_messages(
            (index, message, folder) for index, (_, message, folder) in enumerate(values, 1)
        )
        return self._search_table

    def materialize(self) -> tuple[PstMessage, ...]:
        """Return detached copies of matching messages for client-side use."""
        return tuple(PstMessage.from_mapi(message) for message in self.search_results)


# -- SUD records -----------------------------------------------------------


@dataclass(frozen=True)
class SUD_MSG_ADD_MOD_DEL:
    nid_parent: int
    nid_msg: int

    def to_bytes(self) -> bytes:
        return struct.pack("<II", self.nid_parent, self.nid_msg)

    @classmethod
    def from_bytes(cls, raw: bytes) -> Self:
        if len(raw) != 8:
            raise SearchDescriptorError("message SUD descriptor must be exactly 8 bytes")
        return cls(*struct.unpack("<II", raw))


@dataclass(frozen=True)
class SUD_MSG_MOV:
    nid_parent_new: int
    nid_msg: int
    nid_parent_old: int

    def to_bytes(self) -> bytes:
        return struct.pack("<III", self.nid_parent_new, self.nid_msg, self.nid_parent_old)

    @classmethod
    def from_bytes(cls, raw: bytes) -> Self:
        if len(raw) != 12:
            raise SearchDescriptorError("message move SUD descriptor must be exactly 12 bytes")
        return cls(*struct.unpack("<III", raw))


@dataclass(frozen=True)
class SUD_FLD_ADD_MOV:
    nid_parent: int
    nid_fld: int
    dw_reserved1: int = 0
    dw_reserved2: int = 0

    def to_bytes(self) -> bytes:
        if self.dw_reserved1 or self.dw_reserved2:
            raise SearchDescriptorError("folder add/move reserved fields must be zero")
        return struct.pack("<IIII", self.nid_parent, self.nid_fld, 0, 0)

    @classmethod
    def from_bytes(cls, raw: bytes) -> Self:
        if len(raw) != 16:
            raise SearchDescriptorError("folder add/move SUD descriptor must be exactly 16 bytes")
        values = struct.unpack("<IIII", raw)
        if values[2:] != (0, 0):
            raise SearchDescriptorError("folder add/move reserved fields must be zero")
        return cls(*values)


@dataclass(frozen=True)
class SUD_FLD_MOD_DEL:
    nid_fld: int
    dw_reserved: int = 0

    def to_bytes(self) -> bytes:
        if self.dw_reserved:
            raise SearchDescriptorError("folder modify/delete reserved field must be zero")
        return struct.pack("<II", self.nid_fld, 0)

    @classmethod
    def from_bytes(cls, raw: bytes) -> Self:
        if len(raw) != 8:
            raise SearchDescriptorError("folder modify/delete SUD descriptor must be exactly 8 bytes")
        values = struct.unpack("<II", raw)
        if values[1]:
            raise SearchDescriptorError("folder modify/delete reserved field must be zero")
        return cls(*values)


@dataclass(frozen=True)
class SUD_MSG_SPAM(SUD_MSG_ADD_MOD_DEL):
    pass


@dataclass(frozen=True)
class SUD_MSG_IDX:
    nid_msg: int

    def to_bytes(self) -> bytes:
        return struct.pack("<I", self.nid_msg)

    @classmethod
    def from_bytes(cls, raw: bytes) -> Self:
        if len(raw) != 4:
            raise SearchDescriptorError("message index SUD descriptor must be exactly 4 bytes")
        return cls(*struct.unpack("<I", raw))


@dataclass(frozen=True)
class SUD_SRCH_ADD_DEL:
    nid_srch: int

    def to_bytes(self) -> bytes:
        return struct.pack("<I", self.nid_srch)

    @classmethod
    def from_bytes(cls, raw: bytes) -> Self:
        if len(raw) != 4:
            raise SearchDescriptorError("search-folder add/delete descriptor must be exactly 4 bytes")
        return cls(*struct.unpack("<I", raw))


@dataclass(frozen=True)
class SUD_SRCH_MOD:
    nid_srch: int
    dw_reserved: int = 0

    def to_bytes(self) -> bytes:
        if self.dw_reserved:
            raise SearchDescriptorError("search-folder modify reserved field must be zero")
        return struct.pack("<II", self.nid_srch, 0)

    @classmethod
    def from_bytes(cls, raw: bytes) -> Self:
        if len(raw) != 8:
            raise SearchDescriptorError("search-folder modify descriptor must be exactly 8 bytes")
        values = struct.unpack("<II", raw)
        if values[1]:
            raise SearchDescriptorError("search-folder modify reserved field must be zero")
        return cls(*values)


SUD_MSG_ADD = SUD_MSG_ADD_MOD_DEL
SUD_MSG_MOD = SUD_MSG_ADD_MOD_DEL
SUD_MSG_DEL = SUD_MSG_ADD_MOD_DEL
SUD_FLD_ADD = SUD_FLD_ADD_MOV
SUD_FLD_MOV = SUD_FLD_ADD_MOV
SUD_FLD_MOD = SUD_FLD_MOD_DEL
SUD_FLD_DEL = SUD_FLD_MOD_DEL
SUD_SRCH_ADD = SUD_SRCH_ADD_DEL
SUD_SRCH_DEL = SUD_SRCH_ADD_DEL


_DESCRIPTOR_TYPES: dict[SUDType, tuple[type[Any], ...]] = {
    SUDType.SUDT_MSG_ADD: (SUD_MSG_ADD_MOD_DEL,),
    SUDType.SUDT_MSG_MOD: (SUD_MSG_ADD_MOD_DEL,),
    SUDType.SUDT_MSG_DEL: (SUD_MSG_ADD_MOD_DEL,),
    SUDType.SUDT_MSG_ROW_MOD: (SUD_MSG_ADD_MOD_DEL,),
    SUDType.SUDT_MSG_MOV: (SUD_MSG_MOV,),
    SUDType.SUDT_FLD_ADD: (SUD_FLD_ADD_MOV,),
    SUDType.SUDT_FLD_MOD: (SUD_FLD_MOD_DEL,),
    SUDType.SUDT_FLD_DEL: (SUD_FLD_MOD_DEL,),
    SUDType.SUDT_FLD_MOV: (SUD_FLD_ADD_MOV,),
    SUDType.SUDT_SRCH_ADD: (SUD_SRCH_ADD_DEL,),
    SUDType.SUDT_SRCH_MOD: (SUD_SRCH_MOD,),
    SUDType.SUDT_SRCH_DEL: (SUD_SRCH_ADD_DEL,),
    SUDType.SUDT_MSG_SPAM: (SUD_MSG_SPAM,),
    SUDType.SUDT_MSG_IDX: (SUD_MSG_IDX,),
    SUDType.SUDT_IDX_MSG_DEL: (SUD_MSG_IDX,),
}


@dataclass(frozen=True)
class SUD:
    flags: SUDFlags
    sud_type: SUDType
    data: Any

    def __post_init__(self) -> None:
        try:
            object.__setattr__(self, "flags", SUDFlags(self.flags))
            object.__setattr__(self, "sud_type", SUDType(self.sud_type))
        except ValueError as exc:
            raise SearchDescriptorError("unsupported SUD flags or type") from exc
        expected = _DESCRIPTOR_TYPES.get(self.sud_type)
        if expected is None:
            if self.data not in (b"", None):
                raise SearchDescriptorError(f"SUD type {self.sud_type.name} has no supported descriptor")
        elif not isinstance(self.data, expected):
            raise SearchDescriptorError(f"SUD type {self.sud_type.name} requires {expected[0].__name__}")

    @property
    def w_flags(self) -> SUDFlags:
        return self.flags

    @property
    def w_sud_type(self) -> SUDType:
        return self.sud_type

    @property
    def sud_data(self) -> bytes:
        return self.payload

    @property
    def payload(self) -> bytes:
        if self.data is None:
            return b""
        if isinstance(self.data, bytes):
            return self.data
        return cast(bytes, self.data.to_bytes())

    def to_bytes(self) -> bytes:
        return struct.pack("<HH", int(self.flags), int(self.sud_type)) + self.payload

    @classmethod
    def from_bytes(cls, raw: bytes | bytearray | memoryview) -> Self:
        data = bytes(raw)
        if len(data) < 4:
            raise SearchDescriptorError("SUD record is truncated before its header")
        flags_value, type_value = struct.unpack_from("<HH", data)
        try:
            sud_type = SUDType(type_value)
            flags = SUDFlags(flags_value)
        except ValueError as exc:
            raise SearchDescriptorError("unsupported SUD flags or type") from exc
        known_flags = (
            SUDFlags.SUDF_DOMAIN_CHECKED
            | SUDFlags.SUDF_SRCH_DONE
            | SUDFlags.SUDF_SET_DEL_NAME
            | SUDFlags.SUDF_SPAM_CHECK_SERVER
            | SUDFlags.SUDF_MOVE_OUT_TO_OUT
            | SUDFlags.SUDF_MOVE_IN_TO_OUT
            | SUDFlags.SUDF_MOVE_IN_TO_IN
            | SUDFlags.SUDF_MOVE_OUT_TO_IN
            | SUDFlags.SUDF_NAME_CHANGED
            | SUDFlags.SUDF_SEARCH_RESTART
            | SUDFlags.SUDF_PRIORITY_HIGH
            | SUDFlags.SUDF_PRIORITY_LOW
        )
        if flags_value & ~int(known_flags):
            raise SearchDescriptorError("SUD contains unknown flag bits")
        expected = _DESCRIPTOR_TYPES.get(sud_type)
        payload = data[4:]
        if expected is None:
            if payload:
                raise SearchDescriptorError(f"SUD type {sud_type.name} has unsupported data")
            descriptor = None
        else:
            descriptor = expected[0].from_bytes(payload)
        return cls(flags, sud_type, descriptor)

    serialize = to_bytes
    parse = from_bytes


class SearchFolderAction(StrEnum):
    ADD = "add"
    MODIFY = "modify"
    DELETE = "delete"
    MOVE = "move"


@dataclass(frozen=True)
class SearchFolderUpdateDescriptor:
    """High-level update descriptor that can be encoded as a SUD."""

    action: SearchFolderAction
    search_folder_nid: int
    flags: SUDFlags = SUDFlags(0)
    message_nid: int | None = None
    parent_nid: int | None = None
    old_parent_nid: int | None = None

    def to_sud(self) -> SUD:
        action = SearchFolderAction(self.action)
        if action is SearchFolderAction.ADD:
            return SUD(self.flags, SUDType.SUDT_SRCH_ADD, SUD_SRCH_ADD_DEL(self.search_folder_nid))
        if action is SearchFolderAction.DELETE:
            return SUD(self.flags, SUDType.SUDT_SRCH_DEL, SUD_SRCH_ADD_DEL(self.search_folder_nid))
        if action is SearchFolderAction.MODIFY:
            return SUD(self.flags, SUDType.SUDT_SRCH_MOD, SUD_SRCH_MOD(self.search_folder_nid))
        raise SearchDescriptorError("search-folder MOVE is not a supported SUD descriptor")

    @classmethod
    def from_sud(cls, sud: SUD) -> Self:
        if sud.sud_type is SUDType.SUDT_SRCH_ADD:
            return cls(SearchFolderAction.ADD, sud.data.nid_srch, sud.flags)
        if sud.sud_type is SUDType.SUDT_SRCH_MOD:
            return cls(SearchFolderAction.MODIFY, sud.data.nid_srch, sud.flags)
        if sud.sud_type is SUDType.SUDT_SRCH_DEL:
            return cls(SearchFolderAction.DELETE, sud.data.nid_srch, sud.flags)
        raise SearchDescriptorError("SUD is not a search-folder update")


__all__ = [
    "And",
    "AndRestriction",
    "BitmaskMatch",
    "BitmaskRestriction",
    "CommentRestriction",
    "ComparePropsRestriction",
    "SizeRestriction",
    "SubObject",
    "SubRestriction",
    "ContentMatch",
    "ContentRestriction",
    "EqualityRestriction",
    "Exists",
    "ExistenceRestriction",
    "FalseRestriction",
    "Not",
    "NotRestriction",
    "Or",
    "OrRestriction",
    "PropertyRestriction",
    "Restriction",
    "RestrictionOperator",
    "SearchDescriptorError",
    "SearchFolder",
    "SearchFolderAction",
    "SearchFolderContentsRow",
    "SearchFolderContentsTable",
    "SearchFolderUpdateDescriptor",
    "SUD",
    "SUDFlags",
    "SUDType",
    "SUD_FLD_ADD",
    "SUD_FLD_ADD_MOV",
    "SUD_FLD_DEL",
    "SUD_FLD_MOD",
    "SUD_FLD_MOD_DEL",
    "SUD_FLD_MOV",
    "SUD_MSG_ADD",
    "SUD_MSG_ADD_MOD_DEL",
    "SUD_MSG_DEL",
    "SUD_MSG_IDX",
    "SUD_MSG_MOD",
    "SUD_MSG_MOV",
    "SUD_MSG_SPAM",
    "SUD_SRCH_ADD",
    "SUD_SRCH_ADD_DEL",
    "SUD_SRCH_DEL",
    "SUD_SRCH_MOD",
    "TrueRestriction",
]
