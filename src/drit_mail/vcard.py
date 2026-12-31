"""vCard reader and writer (RFC 6350, RFC 2426 / vCard 3.0 and vCard 2.1) for contact conversions.

Built on :mod:`drit_mail._contentlines`, so grouped properties (``item1.EMAIL``), quoted
parameter values, the bare parameters of vCard 2.1 (``TEL;WORK;VOICE:``), quoted-printable
values, folding at 75 octets and several cards in one file all read the way other programs
write them; the writer refuses what would inject a property (line breaks and ``:``/``;``
in parameter values are quoted, never copied raw).

``VCardProperty.value`` is the text of the value with its escapes resolved, except for the
structured properties (``N``, ``ADR``, ``ORG``, ``GENDER``, ``CATEGORIES``, ``NICKNAME``):
there it stays in wire form (components separated by ``;``, a ``;`` or ``,`` inside a
component escaped) so no component boundary is lost; ``VCardProperty.components`` and
:meth:`VCard.add_structured` give the components themselves.
"""

from __future__ import annotations

import base64
import binascii
import re
from dataclasses import dataclass, field
from datetime import UTC, date, datetime, timedelta, timezone
from typing import NamedTuple, overload

from drit_mail._contentlines import (
    ContentLine,
    escape_text,
    format_line,
    join_lines,
    parse_lines,
    split_unescaped,
    unescape_text,
)

#: Properties whose value is a list of components (RFC 6350 6.2.2, 6.3.1, 6.6.4).
STRUCTURED_PROPERTIES = frozenset({"N", "ADR", "ORG", "GENDER", "CATEGORIES", "NICKNAME"})
_NO_ESCAPE_PROPERTIES = frozenset({"PHOTO", "LOGO", "SOUND", "KEY"})  # binary (base64) or uri values


def _escape(value: str) -> str:
    return escape_text(value)


def _unescape(value: str) -> str:
    return unescape_text(value)


def _structured_wire(value: str) -> str:
    """A structured value as given by the caller: only line breaks must not stay raw."""
    return value.replace("\r\n", "\n").replace("\r", "\n").replace("\n", "\\n")


def _raw_value(name: str, parameters: dict[str, str], value: str) -> bool:
    """True when the value is base64 data or a URI and so must not be text-escaped (``,`` and ``;`` are part of it)."""
    if name.upper() == "GEO":
        return True  # coordinates: the ; (or , of a geo: URI) is the separator, not text
    if name.upper() not in _NO_ESCAPE_PROPERTIES:
        return False
    return (
        parameters.get("ENCODING", "").upper() in ("B", "BASE64")
        or parameters.get("VALUE", "").lower() == "uri"
        or value.startswith("data:")
    )


class VCardAddress(NamedTuple):
    """An ``ADR`` value: the seven components of RFC 6350 6.3.1 plus the types."""

    post_office_box: str = ""
    extended_address: str = ""
    street: str = ""
    locality: str = ""
    region: str = ""
    postal_code: str = ""
    country: str = ""
    types: tuple[str, ...] = ()
    preferred: bool = False


class VCardPhoneNumber(NamedTuple):
    number: str
    types: tuple[str, ...] = ()
    preferred: bool = False


class VCardEmail(NamedTuple):
    address: str
    types: tuple[str, ...] = ()
    preferred: bool = False


class VCardGeo(NamedTuple):
    latitude: float
    longitude: float


def _types_of(item: VCardProperty) -> tuple[tuple[str, ...], bool]:
    """The ``TYPE`` values without ``pref``, and whether the entry is the preferred one (``TYPE=pref`` or ``PREF=n``)."""
    types = item.types
    preferred = "pref" in types or "PREF" in item.parameters
    return tuple(kind for kind in types if kind != "pref"), preferred


def _parse_vcard_date(text: str) -> date | datetime | None:
    """``1985-06-15``, ``19850615`` or a date-time of either style (``19850615T101500Z``); None when it is not one."""
    text = text.strip()
    match = re.fullmatch(
        r"(\d{4})-?(\d{2})-?(\d{2})(?:[Tt](\d{2}):?(\d{2}):?(\d{2})(?:\.\d+)?([Zz]|[+-]\d{2}:?\d{2})?)?", text
    )
    if not match:
        return None
    year, month, day, hour, minute, second, zone = match.groups()
    try:
        if hour is None:
            return date(int(year), int(month), int(day))
        tz = None
        if zone:
            if zone in "Zz":
                tz = UTC
            else:
                sign = -1 if zone[0] == "-" else 1
                digits = zone[1:].replace(":", "")
                tz = timezone(sign * timedelta(hours=int(digits[:2]), minutes=int(digits[2:])))
        return datetime(int(year), int(month), int(day), int(hour), int(minute), int(second), tzinfo=tz)
    except ValueError:
        return None


def _photo_of(item: VCardProperty) -> tuple[bytes, str | None] | None:
    """The bytes and media type of an embedded ``PHOTO`` (base64 or ``data:`` URI); None for a link or damaged data."""
    value = item.value.strip()
    media: str | None = item.parameters.get("MEDIATYPE") or None
    if value.lower().startswith("data:"):
        head, _, payload = value[5:].partition(",")
        pieces = head.split(";")
        if not any(piece.lower() == "base64" for piece in pieces[1:]):
            return None
        media = media or (pieces[0] or None)
    elif item.parameters.get("ENCODING", "").upper() in ("B", "BASE64"):
        payload = value
        kind = item.parameters.get("TYPE", "").split(",")[0].strip()
        if media is None and kind:
            media = kind if "/" in kind else f"image/{kind.lower()}"
    else:
        return None
    try:
        return base64.b64decode(re.sub(r"\s+", "", payload), validate=True), media
    except (binascii.Error, ValueError):
        return None


@dataclass(frozen=True)
class VCardProperty:
    name: str
    value: str
    parameters: dict[str, str] = field(default_factory=dict)
    group: str | None = None

    @property
    def structured(self) -> bool:
        return self.name.upper() in STRUCTURED_PROPERTIES

    @property
    def components(self) -> list[str]:
        """The ``;``-separated components (unescaped); one element for a plain property."""
        if not self.structured:
            return [self.value]
        return [unescape_text(part) for part in split_unescaped(self.value, ";")]

    @property
    def types(self) -> list[str]:
        """The ``TYPE`` values in lower case (``work``, ``voice``, ``pref`` ...)."""
        raw = self.parameters.get("TYPE", "")
        return [item.strip().lower() for item in raw.split(",") if item.strip()]

    def to_line(self) -> str:
        return VCard._format(self, [])


@dataclass
class VCard:
    version: str = "3.0"
    properties: list[VCardProperty] = field(default_factory=list)

    # ------------------------------------------------------------------ building
    def add(self, name: str, value: str, **parameters: str) -> VCard:
        self.properties.append(VCardProperty(name, value, {key.upper(): val for key, val in parameters.items()}))
        return self

    def add_structured(self, name: str, components: list[str], **parameters: str) -> VCard:
        """Add ``N``, ``ADR``, ``ORG`` ... from its components (each is escaped for you)."""
        wire = ";".join(escape_text(part) for part in components)
        self.properties.append(VCardProperty(name, wire, {key.upper(): val for key, val in parameters.items()}))
        return self

    # ------------------------------------------------------------------- reading
    def get(self, name: str, default: str | None = None) -> str | None:
        wanted = name.upper()
        for item in self.properties:
            if item.name.upper() == wanted:
                return item.value
        return default

    def get_all(self, name: str) -> list[str]:
        wanted = name.upper()
        return [item.value for item in self.properties if item.name.upper() == wanted]

    def get_properties(self, name: str) -> list[VCardProperty]:
        wanted = name.upper()
        return [item for item in self.properties if item.name.upper() == wanted]

    @property
    def full_name(self) -> str | None:
        return self.get("FN")

    @property
    def email(self) -> str | None:
        return self.get("EMAIL")

    @property
    def emails(self) -> list[str]:
        return self.get_all("EMAIL")

    @property
    def telephones(self) -> list[str]:
        return self.get_all("TEL")

    @property
    def name_parts(self) -> dict[str, str]:
        """``N`` as family, given, additional, prefix and suffix."""
        found = self.get_properties("N")
        parts = found[0].components if found else []
        labels = ("family", "given", "additional", "prefix", "suffix")
        return {label: (parts[index] if index < len(parts) else "") for index, label in enumerate(labels)}

    # ----------------------------------------------------------- typed values
    @property
    def note(self) -> str | None:
        return self.get("NOTE")

    @property
    def title(self) -> str | None:
        return self.get("TITLE")

    @property
    def url(self) -> str | None:
        return self.get("URL")

    @property
    def organization(self) -> str | None:
        """The organisation name (the first component of ``ORG``; the units follow it in :meth:`get_properties`)."""
        found = self.get_properties("ORG")
        return found[0].components[0] if found else None

    @property
    def categories(self) -> list[str]:
        """Every ``CATEGORIES`` value, comma separated, in order."""
        result: list[str] = []
        for item in self.get_properties("CATEGORIES"):
            result.extend(unescape_text(part) for part in split_unescaped(item.value, ",") if part)
        return result

    @property
    def birthday(self) -> date | datetime | None:
        value = self.get("BDAY")
        return _parse_vcard_date(value) if value else None

    @property
    def revision(self) -> date | datetime | None:
        value = self.get("REV")
        return _parse_vcard_date(value) if value else None

    @property
    def geo(self) -> VCardGeo | None:
        """``GEO:lat;lon`` (vCard 2.1, 3.0) or ``GEO:geo:lat,lon`` (4.0)."""
        value = self.get("GEO")
        if not value:
            return None
        text = value[4:] if value.lower().startswith("geo:") else value
        pieces = re.split(r"[;,]", text)
        try:
            return VCardGeo(float(pieces[0]), float(pieces[1]))
        except (ValueError, IndexError):
            return None

    @property
    def classification(self) -> str | None:
        """``CLASS`` in upper case (``PUBLIC``, ``PRIVATE``, ``CONFIDENTIAL``)."""
        value = self.get("CLASS")
        return value.strip().upper() if value else None

    @property
    def photo(self) -> bytes | None:
        """The bytes of the first embedded ``PHOTO``."""
        for item in self.get_properties("PHOTO"):
            found = _photo_of(item)
            if found is not None:
                return found[0]
        return None

    @property
    def photo_media_type(self) -> str | None:
        for item in self.get_properties("PHOTO"):
            found = _photo_of(item)
            if found is not None:
                return found[1]
        return None

    @property
    def phone_numbers(self) -> list[VCardPhoneNumber]:
        return [VCardPhoneNumber(item.value, *_types_of(item)) for item in self.get_properties("TEL")]

    @property
    def email_addresses(self) -> list[VCardEmail]:
        return [VCardEmail(item.value, *_types_of(item)) for item in self.get_properties("EMAIL")]

    @property
    def addresses(self) -> list[VCardAddress]:
        result: list[VCardAddress] = []
        for item in self.get_properties("ADR"):
            parts = item.components + [""] * 7
            types, preferred = _types_of(item)
            box, extended, street, locality, region, postal_code, country = parts[:7]
            result.append(VCardAddress(box, extended, street, locality, region, postal_code, country, types, preferred))
        return result

    @property
    def extended_properties(self) -> list[VCardProperty]:
        """The ``X-`` properties, in file order."""
        return [item for item in self.properties if item.name.upper().startswith("X-")]

    # -------------------------------------------------------------------- writing
    def _line_for(self, item: VCardProperty, version: str) -> str:
        name = item.name.upper()
        parameters = dict(item.parameters)
        value = item.value
        if name == "PHOTO":
            found = _photo_of(item)
            if found is not None:
                data, media = found
                parameters = {
                    key: val for key, val in parameters.items() if key not in ("ENCODING", "TYPE", "MEDIATYPE", "VALUE")
                }
                payload = base64.b64encode(data).decode("ascii")
                if version == "4.0":
                    if media:
                        parameters["MEDIATYPE"] = media
                    value = f"data:{media or 'application/octet-stream'};base64,{payload}"
                else:
                    parameters["ENCODING"] = "base64"
                    if media:
                        parameters["TYPE"] = media.partition("/")[2].upper() or media.upper()
                    value = payload
                item = VCardProperty(item.name, value, parameters, item.group)
        elif name == "BDAY":
            parsed = _parse_vcard_date(value)
            if isinstance(parsed, date) and not isinstance(parsed, datetime):
                item = VCardProperty(
                    item.name, parsed.strftime("%Y-%m-%d" if version == "4.0" else "%Y%m%d"), parameters, item.group
                )
        if version == "2.1":
            if not item.value.isascii() and "CHARSET" not in item.parameters:
                parameters["CHARSET"] = "UTF-8"
            bare = [kind for kind in parameters.pop("TYPE", "").split(",") if kind]
            if parameters.get("ENCODING", "").upper() in ("B", "BASE64"):
                parameters.pop("ENCODING")
                bare.append("BASE64")
            item = VCardProperty(item.name, item.value, parameters, item.group)
            return self._format(item, bare)
        return self._format(VCardProperty(item.name, item.value, parameters, item.group), [])

    @staticmethod
    def _format(item: VCardProperty, bare: list[str]) -> str:
        name = item.name.upper()
        if name in STRUCTURED_PROPERTIES:
            wire = _structured_wire(item.value)
        elif _raw_value(name, item.parameters, item.value) or (name == "PHOTO" and "BASE64" in bare):
            wire = item.value
        else:
            wire = escape_text(item.value)
        return format_line(name, wire, item.parameters, item.group, bare)

    def to_ical(self, version: str | None = None) -> str:
        """The card as text; ``version`` (``"2.1"``, ``"3.0"``, ``"4.0"``) writes it in that dialect instead of its own.

        The version decides how a ``PHOTO`` is embedded (``ENCODING=base64`` or a ``data:`` URI), how a ``BDAY`` date is
        written and whether ``TYPE=`` becomes bare parameters (``TEL;WORK;VOICE:``, vCard 2.1)."""
        target = (version or self.version).strip()
        lines = ["BEGIN:VCARD", format_line("VERSION", target)]
        for item in self.properties:
            if item.name.upper() in ("BEGIN", "END", "VERSION"):
                continue
            lines.append(self._line_for(item, target))
        lines.append("END:VCARD")
        return join_lines(lines)

    def to_bytes(self, encoding: str = "utf-8", version: str | None = None) -> bytes:
        return self.to_ical(version).encode(encoding)

    @classmethod
    def _from_lines(cls, lines: list[ContentLine]) -> VCard:
        card = cls()
        for line in lines:
            if line.name == "VERSION" and line.group is None:
                card.version = line.value.strip()
                continue
            parameters = {key: value for key, value in line.parameters.items() if key != "X-DECODED-QP"}
            name = line.name
            if name in STRUCTURED_PROPERTIES:
                value = line.value
            elif _raw_value(name, parameters, line.value):
                value = line.value
            else:
                value = unescape_text(line.value)
            card.properties.append(VCardProperty(name, value, parameters, line.group))
        return card

    @classmethod
    def parse_all(cls, text: str) -> list[VCard]:
        """Every card of a file (``BEGIN:VCARD`` ... ``END:VCARD``); text without them is one card."""
        cards: list[VCard] = []
        current: list[ContentLine] | None = None
        loose: list[ContentLine] = []
        for line in parse_lines(text):
            if line.name == "BEGIN" and line.value.strip().upper() == "VCARD":
                current = []
            elif line.name == "END" and line.value.strip().upper() == "VCARD":
                if current is not None:
                    cards.append(cls._from_lines(current))
                current = None
            elif current is not None:
                current.append(line)
            elif line.name not in ("BEGIN", "END"):
                loose.append(line)
        if current:  # the END line is missing
            cards.append(cls._from_lines(current))
        if not cards and loose:
            cards.append(cls._from_lines(loose))
        return cards

    @classmethod
    def from_ical(cls, text: str, *, encoding: str = "utf-8") -> VCard:
        cards = cls.parse_all(text)
        return cards[0] if cards else cls()

    @staticmethod
    def _decode(source: bytes, encoding: str) -> str:
        if source.startswith(b"\xef\xbb\xbf"):
            source = source[3:]
        for name in (encoding, "utf-8", "cp1252"):
            try:
                return source.decode(name)
            except (UnicodeDecodeError, LookupError):
                continue
        return source.decode("latin-1")

    @classmethod
    def load(cls, source: str | bytes, *, encoding: str = "utf-8") -> VCard:
        text = cls._decode(source, encoding) if isinstance(source, bytes) else source
        return cls.from_ical(text, encoding=encoding)

    @classmethod
    def load_all(cls, source: str | bytes, *, encoding: str = "utf-8") -> list[VCard]:
        text = cls._decode(source, encoding) if isinstance(source, bytes) else source
        return cls.parse_all(text)

    @overload
    def save(self, target: None = None, *, encoding: str = "utf-8", version: str | None = None) -> bytes: ...
    @overload
    def save(self, target: str, *, encoding: str = "utf-8", version: str | None = None) -> None: ...
    def save(self, target: str | None = None, *, encoding: str = "utf-8", version: str | None = None) -> bytes | None:
        data = self.to_bytes(encoding, version)
        if target is None:
            return data
        with open(target, "wb") as stream:
            stream.write(data)
        return None


class VCardBuilder:
    def __init__(self) -> None:
        self.card = VCard()

    def property(self, name: str, value: str, **parameters: str) -> VCardBuilder:
        self.card.add(name, value, **parameters)
        return self

    def full_name(self, value: str) -> VCardBuilder:
        return self.property("FN", value)

    def name(self, value: str) -> VCardBuilder:
        """``N`` in wire form (``Family;Given;Additional;Prefix;Suffix``)."""
        return self.property("N", value)

    def structured_name(
        self, family: str = "", given: str = "", additional: str = "", prefix: str = "", suffix: str = ""
    ) -> VCardBuilder:
        self.card.add_structured("N", [family, given, additional, prefix, suffix])
        return self

    def email(self, value: str, **parameters: str) -> VCardBuilder:
        return self.property("EMAIL", value, **parameters)

    def telephone(self, value: str, **parameters: str) -> VCardBuilder:
        return self.property("TEL", value, **parameters)

    def address(
        self,
        street: str = "",
        city: str = "",
        region: str = "",
        postal_code: str = "",
        country: str = "",
        *,
        post_office_box: str = "",
        extended_address: str = "",
        **parameters: str,
    ) -> VCardBuilder:
        self.card.add_structured(
            "ADR", [post_office_box, extended_address, street, city, region, postal_code, country], **parameters
        )
        return self

    def version(self, value: str) -> VCardBuilder:
        """The dialect the card is written in: ``"2.1"``, ``"3.0"`` or ``"4.0"``."""
        if value not in ("2.1", "3.0", "4.0"):
            raise ValueError(f"unsupported vCard version: {value!r}")
        self.card.version = value
        return self

    def title(self, value: str) -> VCardBuilder:
        return self.property("TITLE", value)

    def note(self, value: str) -> VCardBuilder:
        return self.property("NOTE", value)

    def url(self, value: str) -> VCardBuilder:
        return self.property("URL", value)

    def categories(self, *values: str) -> VCardBuilder:
        self.card.properties.append(VCardProperty("CATEGORIES", ",".join(escape_text(value) for value in values)))
        return self

    def birthday(self, value: date) -> VCardBuilder:
        """The birthday as a date (written as ``19850615`` in 2.1 and 3.0, ``1985-06-15`` in 4.0)."""
        return self.property(
            "BDAY", value.strftime("%Y%m%d") if not isinstance(value, datetime) else value.date().strftime("%Y%m%d")
        )

    def revision(self, value: datetime) -> VCardBuilder:
        """When the card was last changed; a time zone is converted to UTC, a naive time is taken as UTC."""
        if value.tzinfo is not None:
            value = value.astimezone(UTC)
        return self.property("REV", value.strftime("%Y%m%dT%H%M%SZ"))

    def geo(self, latitude: float, longitude: float) -> VCardBuilder:
        return self.property("GEO", f"{latitude!r};{longitude!r}")

    def classification(self, value: str) -> VCardBuilder:
        return self.property("CLASS", value.upper())

    def photo(self, data: bytes, media_type: str | None = None) -> VCardBuilder:
        """An embedded photo; how it is embedded follows the version it is written in."""
        parameters = {"ENCODING": "base64"}
        if media_type:
            parameters["MEDIATYPE"] = media_type
        self.card.properties.append(VCardProperty("PHOTO", base64.b64encode(data).decode("ascii"), parameters))
        return self

    def extended_property(self, name: str, value: str, **parameters: str) -> VCardBuilder:
        if not name.upper().startswith("X-"):
            raise ValueError("the name of an extended property starts with X-")
        return self.property(name, value, **parameters)

    def organization(self, *components: str) -> VCardBuilder:
        self.card.add_structured("ORG", list(components))
        return self

    def build(self) -> VCard:
        return self.card


class VCardReader:
    @staticmethod
    def read(source: str | bytes, *, encoding: str = "utf-8") -> VCard:
        return VCard.load(source, encoding=encoding)

    @staticmethod
    def read_all(source: str | bytes, *, encoding: str = "utf-8") -> list[VCard]:
        return VCard.load_all(source, encoding=encoding)


class VCardWriter:
    @staticmethod
    def write(
        card: VCard, target: str | None = None, *, encoding: str = "utf-8", version: str | None = None
    ) -> bytes | None:
        return card.save(target, encoding=encoding, version=version)


def parse_vcard(source: str | bytes, *, encoding: str = "utf-8") -> VCard:
    return VCard.load(source, encoding=encoding)


def render_vcard(card: VCard, *, encoding: str = "utf-8", version: str | None = None) -> bytes:
    return card.to_bytes(encoding, version)


__all__ = [
    "STRUCTURED_PROPERTIES",
    "VCard",
    "VCardAddress",
    "VCardBuilder",
    "VCardEmail",
    "VCardGeo",
    "VCardPhoneNumber",
    "VCardProperty",
    "VCardReader",
    "VCardWriter",
    "parse_vcard",
    "render_vcard",
]
