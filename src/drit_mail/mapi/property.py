"""In-memory MAPI property tags and storage.

This module intentionally models properties only.  It does not read or write MSG,
PST, or another persisted format; those backends are later migration batches.
"""

from __future__ import annotations

import copy
import uuid
from collections.abc import Iterator, Mapping, MutableMapping
from dataclasses import dataclass
from dataclasses import field as dataclass_field
from typing import Any, TypeVar, cast, overload

from .enums import PropertyType
from .names import (
    CALENDAR_CLASSES,
    LOCATION_TAG,
    names_of_lid,
    names_of_tag,
    string_model_name,
    string_variants,
)

T = TypeVar("T")


@dataclass(frozen=True, slots=True)
class PropertyTag:
    """A numeric MAPI property id and its wire type."""

    property_id: int
    property_type: PropertyType = PropertyType.UNSPECIFIED

    @property
    def value(self) -> int:
        return (self.property_id << 16) | int(self.property_type)

    @classmethod
    def from_value(cls, value: int) -> PropertyTag:
        return cls((value >> 16) & 0xFFFF, PropertyType(value & 0xFFFF))

    def __int__(self) -> int:
        return self.value


@dataclass(frozen=True, slots=True)
class NamedProperty:
    """A named property identified by a property-set GUID and name/id.

    The property type is a value-wire detail, not part of named-property
    identity.  This lets a lookup map reuse one property ID when a caller
    first probes a property as unspecified and later supplies its type.
    """

    property_set: uuid.UUID
    name: str | int
    property_type: PropertyType = dataclass_field(default=PropertyType.UNSPECIFIED, compare=False)

    def __post_init__(self) -> None:
        object.__setattr__(self, "property_set", uuid.UUID(str(self.property_set).strip("{}")))
        if isinstance(self.name, bool) or not isinstance(self.name, (str, int)):
            raise TypeError("named property names must be strings or unsigned integers")
        if isinstance(self.name, int) and not 0 <= self.name <= 0xFFFF:
            raise ValueError("numeric named property names must fit uint16")
        object.__setattr__(self, "property_type", PropertyType(self.property_type))

    @classmethod
    def by_name(
        cls,
        property_set: uuid.UUID | str,
        name: str,
        property_type: PropertyType = PropertyType.UNSPECIFIED,
    ) -> NamedProperty:
        return cls(uuid.UUID(str(property_set)), name, property_type)

    @classmethod
    def by_id(
        cls,
        property_set: uuid.UUID | str,
        property_id: int,
        property_type: PropertyType = PropertyType.UNSPECIFIED,
    ) -> NamedProperty:
        return cls(uuid.UUID(str(property_set)), property_id, property_type)


PropertyKey = int | str | tuple[str, int] | tuple[uuid.UUID, str | int] | NamedProperty | PropertyTag


class MapiPropertyStore(MutableMapping[PropertyKey, Any]):
    """Ordered, deep-copyable property storage used by every model object.

    Values are retained as supplied, including unknown tags and raw bytes.  A
    value returned by ``get`` is copied so mutating a list/dict does not silently
    bypass the model's property boundary.
    """

    def __init__(self, values: Mapping[PropertyKey, Any] | None = None) -> None:
        self._values: dict[PropertyKey, Any] = {}
        if values:
            for key, value in values.items():
                self.set(key, value)

    def _is_calendar_item(self) -> bool:
        return str(self._values.get("MessageClass") or "").lower().startswith(CALENDAR_CLASSES)

    def _held(self, key: Any) -> Any:
        """The key under which the property of ``key`` is held.

        A tag or a named property also finds the property that is held under its catalog name.
        """
        if isinstance(key, PropertyTag):
            # an object tag is not the binary property of the same id (an attached message against attachment data)
            skip = key in self._values or key.property_type == PropertyType.OBJECT
            candidates: tuple[PropertyKey, ...] = () if skip else names_of_tag(key.property_id)
            if not skip and key.property_id == LOCATION_TAG and not self._is_calendar_item():
                candidates = ("Location",)
        elif isinstance(key, NamedProperty):
            candidates = () if key in self._values else names_of_lid(key.property_set, key.name)
            if isinstance(key.name, str) and key not in self._values:
                model_name = string_model_name(key.property_set, key.name)
                candidates = () if model_name is None else (model_name,)
        elif isinstance(key, str) and key not in self._values:
            candidates = tuple(NamedProperty(*item) for item in string_variants(key))
        else:
            return key
        return next((name for name in candidates if name in self._values), key)

    def __getitem__(self, key: PropertyKey) -> Any:
        return copy.deepcopy(self._values[self._held(key)])

    def __setitem__(self, key: PropertyKey, value: Any) -> None:
        self.set(key, value)

    def __delitem__(self, key: PropertyKey) -> None:
        del self._values[self._held(key)]

    def __iter__(self) -> Iterator[PropertyKey]:
        return iter(self._values)

    def __len__(self) -> int:
        return len(self._values)

    def __contains__(self, key: object) -> bool:
        return self._held(key) in self._values

    @overload
    def get(self, key: PropertyKey) -> Any | None: ...

    @overload
    def get(self, key: PropertyKey, default: T) -> Any | T: ...

    def get(self, key: PropertyKey, default: Any = None) -> Any:
        return copy.deepcopy(self._values.get(self._held(key), default))

    def set(self, key: PropertyKey, value: Any) -> None:
        self._values[self._held(key)] = copy.deepcopy(value)

    def delete(self, key: PropertyKey) -> bool:
        key = self._held(key)
        if key not in self._values:
            return False
        del self._values[key]
        return True

    def has(self, key: PropertyKey) -> bool:
        return self._held(key) in self._values

    def clone(self) -> MapiPropertyStore:
        return MapiPropertyStore(self._values)

    def as_dict(self) -> dict[PropertyKey, Any]:
        return copy.deepcopy(self._values)


class PropertyReader:
    """Typed read facade over :class:`MapiPropertyStore`."""

    def __init__(self, store: MapiPropertyStore) -> None:
        self._store = store

    def get(self, key: PropertyKey, default: T | None = None) -> Any | T | None:
        return self._store.get(key, default)

    def get_int(self, key: PropertyKey, default: int | None = None) -> int | None:
        value = self._store.get(key, default)
        return None if value is None else int(value)

    def get_bool(self, key: PropertyKey, default: bool | None = None) -> bool | None:
        value = self._store.get(key, default)
        return None if value is None else bool(value)

    def get_str(self, key: PropertyKey, default: str | None = None) -> str | None:
        value = self._store.get(key, default)
        return None if value is None else str(value)

    def get_bytes(self, key: PropertyKey, default: bytes | None = None) -> bytes | None:
        value = self._store.get(key, default)
        return None if value is None else bytes(value)


class PropertyWriter(PropertyReader):
    """Typed write facade over :class:`MapiPropertyStore`."""

    def set(self, key: PropertyKey, value: Any) -> None:
        self._store.set(key, value)

    def delete(self, key: PropertyKey) -> bool:
        return self._store.delete(key)


class TypedPropertyReaderWriter:
    """Typed get and set accessors over a property store."""

    def __init__(self, store: MapiPropertyStore | None = None) -> None:
        self._store = store or MapiPropertyStore()

    def _storage(self) -> MapiPropertyStore:
        try:
            return cast(MapiPropertyStore, object.__getattribute__(self, "_store"))
        except AttributeError:
            return cast(MapiPropertyStore, object.__getattribute__(self, "_properties"))

    def _get(self, key: PropertyKey, required: bool = False) -> Any:
        value = self._storage().get(key)
        if value is None and required:
            raise ValueError(f"property {key!r} is not set")
        return value

    def _set(self, key: PropertyKey, value: Any) -> None:
        if value is None:
            self._storage().delete(key)
        else:
            self._storage().set(key, value)

    def get_value(self, key: PropertyKey) -> Any:
        return self._get(key, True)

    def get_nullable_value(self, key: PropertyKey) -> Any:
        return self._get(key)

    def set_value(self, key: PropertyKey, value: Any) -> None:
        self._set(key, value)

    def get_boolean(self, key: PropertyKey) -> bool:
        return bool(self.get_value(key))

    def get_nullable_boolean(self, key: PropertyKey) -> bool | None:
        return cast(bool | None, self._get(key))

    def set_boolean(self, key: PropertyKey, value: bool | None) -> None:
        self._set(key, value)

    def get_integer16(self, key: PropertyKey) -> int:
        return int(self.get_value(key))

    def get_nullable_integer16(self, key: PropertyKey) -> int | None:
        return cast(int | None, self._get(key))

    def set_integer16(self, key: PropertyKey, value: int | None) -> None:
        self._set(key, value)

    get_integer32 = get_integer16
    get_nullable_integer32 = get_nullable_integer16
    set_integer32 = set_integer16

    def get_integer64(self, key: PropertyKey) -> int | None:
        return int(self.get_value(key))

    get_nullable_integer64 = get_nullable_integer16
    set_integer64 = set_integer16
    get_floating32 = get_value
    get_nullable_floating32 = get_nullable_value
    set_floating32 = set_value
    get_floating64 = get_value
    get_nullable_floating64 = get_nullable_value
    set_floating64 = set_value
    get_currency = get_value
    get_nullable_currency = get_nullable_value
    set_currency = set_value
    get_floating_time = get_value
    get_nullable_floating_time = get_nullable_value
    set_floating_time = set_value
    get_time = get_value
    get_nullable_time = get_nullable_value
    set_time = set_value
    get_guid = get_value
    get_nullable_guid = get_nullable_value
    set_guid = set_value
    get_string = get_value
    get_nullable_string = get_nullable_value
    set_string = set_value
    get_string8 = get_value
    get_nullable_string8 = get_nullable_value
    set_string8 = set_value
    get_binary = get_value
    get_nullable_binary = get_nullable_value
    set_binary = set_value

    def get_multiple(self, key: PropertyKey) -> list[Any]:
        return list(self.get_value(key))

    def get_nullable_multiple(self, key: PropertyKey) -> list[Any] | None:
        value = self._get(key)
        return None if value is None else list(value)

    def set_multiple(self, key: PropertyKey, value: Any) -> None:
        self._set(key, list(value) if value is not None else None)

    get_multiple_binary = get_multiple
    get_nullable_multiple_binary = get_nullable_multiple
    set_multiple_binary = set_multiple
    get_multiple_string = get_multiple
    get_nullable_multiple_string = get_nullable_multiple
    set_multiple_string = set_multiple
    get_multiple_string8 = get_multiple
    get_nullable_multiple_string8 = get_nullable_multiple
    set_multiple_string8 = set_multiple
    get_multiple_time = get_multiple
    get_nullable_multiple_time = get_nullable_multiple
    set_multiple_time = set_multiple


__all__ = [
    "MapiPropertyStore",
    "NamedProperty",
    "PropertyKey",
    "PropertyReader",
    "PropertyTag",
    "PropertyType",
    "PropertyWriter",
    "TypedPropertyReaderWriter",
]
