"""Small ASN.1 encoder and reader used by the CMS implementation.

The encoder writes DER. The reader is strict DER by default (indefinite lengths,
non-minimal lengths and non-minimal INTEGER encodings are rejected); with
``strict=False`` it also reads the BER that mail programs write in practice:
indefinite lengths (OpenSSL ``-stream``, some Outlook and Exchange gateways), lengths
that are not minimal, and constructed OCTET STRINGs.
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import UTC, datetime

from drit_mail.errors import DritMailError

_MAX_DEPTH = 64


class DerError(DritMailError, ValueError):
    """Raised for malformed or non-DER input."""


def encode_length(length: int) -> bytes:
    if length < 0:
        raise DerError("negative DER length")
    if length < 0x80:
        return bytes([length])
    raw = length.to_bytes((length.bit_length() + 7) // 8, "big")
    return bytes([0x80 | len(raw)]) + raw


def decode_length(data: bytes, offset: int = 0, *, strict: bool = True) -> tuple[int, int]:
    """``(length, consumed)``: the definite length that starts at ``offset`` and the bytes it takes (strict: the shortest form only)."""
    if offset >= len(data):
        raise DerError("truncated DER length")
    first = data[offset]
    if first == 0x80:
        raise DerError("indefinite length")
    if not first & 0x80:
        return first, 1
    count = first & 0x7F
    if count > 4 or offset + 1 + count > len(data):
        raise DerError("invalid DER length")
    raw = data[offset + 1 : offset + 1 + count]
    length = int.from_bytes(raw, "big")
    if strict and (raw[0] == 0 or length < 0x80):
        raise DerError("non-minimal DER length")
    return length, 1 + count


def tlv(tag: int, value: bytes) -> bytes:
    if not 0 <= tag <= 0xFF:
        raise DerError("only one-byte tags are supported")
    return bytes([tag]) + encode_length(len(value)) + value


def sequence(*values: bytes) -> bytes:
    return tlv(0x30, b"".join(values))


def set_of(*values: bytes) -> bytes:
    return tlv(0x31, b"".join(sorted(values)))


def context(tag: int, value: bytes, constructed: bool = True) -> bytes:
    if not 0 <= tag <= 0x1F:
        raise DerError("context tag out of range")
    return tlv((0xA0 if constructed else 0x80) | tag, value)


def integer(value: int | bytes, *, signed: bool = False) -> bytes:
    if isinstance(value, int):
        if value < 0 and not signed:
            raise DerError("negative INTEGER is not supported")
        if value == 0:
            raw = b"\x00"
        elif value > 0:
            raw = value.to_bytes((value.bit_length() + 7) // 8, "big")
            if raw[0] & 0x80:
                raw = b"\x00" + raw
        else:
            size = ((~value).bit_length() + 8) // 8  # the bytes of the shortest two's complement (-128 is one byte)
            raw = value.to_bytes(size, "big", signed=True)
        return tlv(0x02, raw)
    raw = bytes(value) or b"\x00"
    if raw[0] & 0x80:
        raw = b"\x00" + raw
    if len(raw) > 1 and raw[0] == 0 and not raw[1] & 0x80:
        raw = raw.lstrip(b"\x00") or b"\x00"
    return tlv(0x02, raw)


def octet_string(value: bytes) -> bytes:
    return tlv(0x04, value)


def bit_string(value: bytes, unused_bits: int = 0) -> bytes:
    if not 0 <= unused_bits <= 7:
        raise DerError("invalid unused bit count")
    if unused_bits and (not value or value[-1] & ((1 << unused_bits) - 1)):
        raise DerError("unused bits must be zero")
    return tlv(0x03, bytes([unused_bits]) + value)


def null() -> bytes:
    return b"\x05\x00"


def oid(value: str) -> bytes:
    try:
        parts = [int(part) for part in value.split(".")]
    except (AttributeError, ValueError) as exc:
        raise DerError("invalid OID") from exc
    if len(parts) < 2 or parts[0] not in (0, 1, 2) or parts[1] < 0:
        raise DerError("invalid OID arcs")
    if parts[0] < 2 and parts[1] > 39:
        raise DerError("invalid OID second arc")
    body = bytearray()
    for arc in [parts[0] * 40 + parts[1], *parts[2:]]:
        if arc < 0:
            raise DerError("negative OID arc")
        encoded = [arc & 0x7F]
        arc >>= 7
        while arc:
            encoded.append(0x80 | (arc & 0x7F))
            arc >>= 7
        body.extend(reversed(encoded))
    return tlv(0x06, bytes(body))


def utf8_string(value: str) -> bytes:
    return tlv(0x0C, value.encode("utf-8"))


def boolean(value: bool) -> bytes:
    return tlv(0x01, b"\xff" if value else b"\x00")


def printable_string(value: str) -> bytes:
    return tlv(0x13, value.encode("ascii"))


def ia5_string(value: str) -> bytes:
    return tlv(0x16, value.encode("ascii"))


def _utc(value: datetime) -> datetime:
    return value.replace(tzinfo=UTC) if value.tzinfo is None else value.astimezone(UTC)


def utc_time(value: datetime) -> bytes:
    """UTCTime (``YYMMDDHHMMSSZ``): the years 1950 to 2049 (RFC 5280 4.1.2.5.1)."""
    moment = _utc(value)
    if not 1950 <= moment.year <= 2049:
        raise DerError("UTCTime holds the years 1950 to 2049")
    return tlv(0x17, moment.strftime("%y%m%d%H%M%SZ").encode("ascii"))


def generalized_time(value: datetime) -> bytes:
    """GeneralizedTime (``YYYYMMDDHHMMSSZ``)."""
    return tlv(0x18, _utc(value).strftime("%Y%m%d%H%M%SZ").encode("ascii"))


def explicit(tag: int, value: bytes) -> bytes:
    """``[tag] EXPLICIT``: the encoded ``value`` inside a constructed context tag."""
    return context(tag, value, constructed=True)


def implicit(tag: int, value: bytes, *, constructed: bool = False) -> bytes:
    """``[tag] IMPLICIT``: the content ``value`` under a context tag (constructed when it holds encoded elements)."""
    return context(tag, value, constructed=constructed)


@dataclass(frozen=True)
class Tlv:
    tag: int
    value: bytes
    encoded: bytes


class DerReader:
    """Cursor-based reader: strict DER, or tolerant BER with ``strict=False``."""

    def __init__(self, data: bytes, *, strict: bool = True, _depth: int = 0):
        self.data = bytes(data)
        self.offset = 0
        self.strict = strict
        self._depth = _depth

    @property
    def remaining(self) -> int:
        return len(self.data) - self.offset

    def peek_tag(self) -> int | None:
        return self.data[self.offset] if self.remaining else None

    def read(self, expected_tag: int | None = None) -> Tlv:
        if self._depth > _MAX_DEPTH:
            raise DerError("ASN.1 nesting is too deep")
        start = self.offset
        if self.remaining < 2:
            raise DerError("truncated DER header")
        tag = self.data[self.offset]
        self.offset += 1
        if tag & 0x1F == 0x1F:
            raise DerError("high-tag-number form is not supported")
        first = self.data[self.offset]
        self.offset += 1
        if first == 0x80:
            if self.strict:
                raise DerError("indefinite length is not DER")
            if not tag & 0x20:
                raise DerError("indefinite length on a primitive value")
            result = self._read_indefinite(tag, start)
        else:
            length, consumed = decode_length(self.data, self.offset - 1, strict=self.strict)
            self.offset += consumed - 1
            end = self.offset + length
            if end > len(self.data):
                raise DerError("truncated DER value")
            value = self.data[self.offset : end]
            self.offset = end
            result = Tlv(tag, value, self.data[start:end])
        if expected_tag is not None and tag != expected_tag:
            raise DerError(f"expected tag 0x{expected_tag:02x}, got 0x{tag:02x}")
        return result

    def _read_indefinite(self, tag: int, start: int) -> Tlv:
        body_start = self.offset
        inner = DerReader(self.data[body_start:], strict=False, _depth=self._depth + 1)
        while True:
            if inner.remaining < 2:
                raise DerError("unterminated indefinite length")
            if inner.data[inner.offset : inner.offset + 2] == b"\x00\x00":
                break
            inner.read()
        value = self.data[body_start : body_start + inner.offset]
        self.offset = body_start + inner.offset + 2
        return Tlv(tag, value, self.data[start : self.offset])

    def read_octets(self, expected_tag: int = 0x04) -> bytes:
        """The bytes of an OCTET STRING (or of a context tag that is one), also if constructed."""
        item = self.read()
        return octets_of(item, expected_tag)

    def require_end(self) -> None:
        if self.remaining:
            raise DerError("trailing DER data")

    # -- typed reads: each reads the next element and refuses another type -----------------------------------------------------
    @property
    def has_data(self) -> bool:
        return self.remaining > 0

    @property
    def position(self) -> int:
        return self.offset

    def is_context_tag(self, number: int) -> bool:
        """Whether the next element has the context tag ``[number]`` (constructed or not)."""
        tag = self.peek_tag()
        return tag is not None and tag & 0xDF == 0x80 | number

    def read_raw_tlv(self) -> bytes:
        """The next element as it is encoded, tag and length included."""
        return self.read().encoded

    def read_integer(self) -> bytes:
        """The content bytes of the next INTEGER (two's complement, as they are encoded)."""
        return self.read(0x02).value

    def read_int(self) -> int:
        """The next INTEGER as a signed number."""
        return decode_integer(self.read(0x02).encoded, signed=True, strict=self.strict)

    def read_boolean(self) -> bool:
        value = self.read(0x01).value
        if len(value) != 1:
            raise DerError("a BOOLEAN has one byte")
        return value != b"\x00"

    def read_null(self) -> None:
        if self.read(0x05).value:
            raise DerError("NULL has no content")

    def read_octet_string(self) -> bytes:
        return self.read_octets(0x04)

    def read_bit_string(self) -> bytes:
        """The bytes of the next BIT STRING without the count of unused bits (which is checked to be 0 to 7)."""
        value = self.read(0x03).value
        if not value or value[0] > 7 or (len(value) == 1 and value[0]):
            raise DerError("invalid BIT STRING")
        return value[1:]

    def read_oid(self) -> str:
        return decode_oid(self.read(0x06).encoded)

    def _read_text(self, tag: int, encoding: str) -> str:
        try:
            return self.read(tag).value.decode(encoding)
        except UnicodeDecodeError as exc:
            raise DerError("the string is not valid text") from exc

    def read_utf8_string(self) -> str:
        return self._read_text(0x0C, "utf-8")

    def read_printable_string(self) -> str:
        return self._read_text(0x13, "ascii")

    def read_ia5_string(self) -> str:
        return self._read_text(0x16, "ascii")

    def read_utc_time(self) -> datetime:
        text = self._read_text(0x17, "ascii")
        try:
            if len(text) != 13 or not text[:12].isdigit() or text[12] != "Z":
                raise ValueError(text)
            moment = datetime.strptime(text, "%y%m%d%H%M%SZ")
        except ValueError as exc:
            raise DerError(f"invalid UTCTime: {text}") from exc
        if moment.year >= 2050:  # strptime reads 00-68 as 20xx; RFC 5280 reads 50-99 as 19xx and 00-49 as 20xx
            moment = moment.replace(year=moment.year - 100)
        elif moment.year < 1950:
            moment = moment.replace(year=moment.year + 100)
        return moment.replace(tzinfo=UTC)

    def read_generalized_time(self) -> datetime:
        text = self._read_text(0x18, "ascii")
        try:
            if len(text) != 15 or not text[:14].isdigit() or text[14] != "Z":
                raise ValueError(text)
            return datetime.strptime(text, "%Y%m%d%H%M%SZ").replace(tzinfo=UTC)
        except ValueError as exc:
            raise DerError(f"invalid GeneralizedTime: {text}") from exc

    def _read_constructed(self, tag: int) -> DerReader:
        return DerReader(self.read(tag).value, strict=self.strict, _depth=self._depth + 1)

    def read_sequence(self) -> DerReader:
        """A reader over the content of the next SEQUENCE."""
        return self._read_constructed(0x30)

    def read_set(self) -> DerReader:
        return self._read_constructed(0x31)

    def read_sequence_items(self, member_tag: int) -> list[list[DerReader]]:
        """The next SEQUENCE of ``member_tag`` elements (SETs), each as the readers of the SEQUENCEs it holds (a ``Name``)."""
        members: list[list[DerReader]] = []
        sequence_reader = self.read_sequence()
        while sequence_reader.has_data:
            member = DerReader(sequence_reader.read(member_tag).value, strict=self.strict, _depth=self._depth + 1)
            attributes: list[DerReader] = []
            while member.has_data:
                attributes.append(member.read_sequence())
            members.append(attributes)
        return members

    def read_explicit(self, number: int) -> DerReader:
        """A reader over the content of the next ``[number] EXPLICIT`` element."""
        return self._read_constructed(0xA0 | number)


def octets_of(item: Tlv, primitive_tag: int = 0x04) -> bytes:
    """The content of a primitive item, or the joined content of a constructed (BER) one."""
    if item.tag == primitive_tag:
        return item.value
    if item.tag == primitive_tag | 0x20:
        reader = DerReader(item.value, strict=False)
        parts: list[bytes] = []
        while reader.remaining:
            child = reader.read()
            parts.append(octets_of(child, 0x04))
        return b"".join(parts)
    raise DerError(f"expected OCTET STRING, got tag 0x{item.tag:02x}")


def read_exact(data: bytes, expected_tag: int) -> bytes:
    reader = DerReader(data)
    value = reader.read(expected_tag).value
    reader.require_end()
    return value


def decode_integer(data: bytes, *, signed: bool = False, strict: bool = True) -> int:
    value = read_exact(data, 0x02)
    if not value:
        raise DerError("empty INTEGER")
    if (
        strict
        and len(value) > 1
        and ((value[0] == 0 and not value[1] & 0x80) or (value[0] == 0xFF and value[1] & 0x80))
    ):
        raise DerError("non-minimal INTEGER")
    if value[0] & 0x80 and not signed:
        raise DerError("negative INTEGER is not supported")
    return int.from_bytes(value, "big", signed=signed)


def decode_oid(data: bytes) -> str:
    body = read_exact(data, 0x06)
    if not body:
        raise DerError("empty OID")
    arcs: list[int] = []
    value = 0
    in_arc = False
    for byte in body:
        if not in_arc and byte == 0x80:
            raise DerError("non-minimal OID arc")
        value = (value << 7) | (byte & 0x7F)
        in_arc = True
        if not byte & 0x80:
            arcs.append(value)
            value = 0
            in_arc = False
    if in_arc or not arcs:
        raise DerError("truncated OID")
    first = arcs.pop(0)
    if first < 40:
        first_arc, second = 0, first
    elif first < 80:
        first_arc, second = 1, first - 40
    else:
        first_arc, second = 2, first - 80
    return ".".join(str(part) for part in [first_arc, second, *arcs])
