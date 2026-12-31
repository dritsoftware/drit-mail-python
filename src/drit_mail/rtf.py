"""MS-OXRTFCP compression and the supported RTF body fallback subset.

The compressed RTF container (LZFU) is deliberately implemented with only the
Python standard library.  Compression emits literal tokens, which is valid
MS-OXRTFCP and deterministic; decompression accepts both literal and dictionary
reference tokens emitted by Outlook.
"""

from __future__ import annotations

import codecs
import html
import struct
from html.parser import HTMLParser
from typing import Final

from drit_mail.errors import DritMailError

RTF_COMPRESSED_MAGIC: Final[int] = 0x75465A4C  # LZFU
RTF_UNCOMPRESSED_MAGIC: Final[int] = 0x414C454D  # MELA
_HEADER = struct.Struct("<IIII")
_PREBUFFER = (
    r"{\rtf1\ansi\mac\deff0\deftab720{\fonttbl;}"
    r"{\f0\fnil \froman \fswiss \fmodern \fscript "
    r"\fdecor MS Sans SerifSymbolArialTimes New RomanCourier"
    "{\\colortbl\\red0\\green0\\blue0\n\r\\par "
    r"\pard\plain\f0\fs20\b\i\u\tab\tx"
).encode("ascii")


class RtfError(DritMailError, ValueError):
    """Base class for malformed compressed or textual RTF."""


class RtfParseError(RtfError):
    """The compressed-RTF header or RTF syntax is malformed."""


class RtfUnsupportedError(RtfError):
    """The RTF uses a construct outside the supported body fallback subset."""


def _crc32(data: bytes) -> int:
    # MS-OXRTFCP uses the CRC-32 polynomial with both initial/final inversion
    # omitted (the behavior used by the reference CLZF implementation).
    value = 0
    for byte in data:
        value ^= byte
        for _ in range(8):
            value = (value >> 1) ^ (0xEDB88320 if value & 1 else 0)
    return value & 0xFFFFFFFF


def _as_rtf_bytes(value: str | bytes | bytearray | memoryview) -> bytes:
    if isinstance(value, str):
        try:
            return value.encode("cp1252")
        except UnicodeEncodeError as exc:
            raise RtfError("RTF text contains characters outside its ANSI codepage; use \\u controls") from exc
    return bytes(value)


def calculate_crc32(value: bytes | bytearray | memoryview, offset: int = 0, length: int | None = None) -> int:
    """Calculate the MS-OXRTFCP CRC used by the compressed-RTF header."""
    data = bytes(value)
    end = len(data) if length is None else offset + length
    if offset < 0 or end < offset or end > len(data):
        raise ValueError("CRC range is outside the input")
    return _crc32(data[offset:end])


def compress_rtf(
    value: str | bytes | bytearray | memoryview,
    *,
    uncompressed: bool = False,
) -> bytes:
    """Wrap RTF bytes in an MS-OXRTFCP container.

    Literal-only LZFU tokens are used for compression.  This is intentionally
    conservative but interoperable and avoids claiming a lossy or partial
    compressor implementation.
    """
    data = _as_rtf_bytes(value)
    if uncompressed:
        payload = data
        magic = RTF_UNCOMPRESSED_MAGIC
    else:
        encoded = bytearray()
        for offset in range(0, len(data), 8):
            chunk = data[offset : offset + 8]
            encoded.append(0)  # eight literal flags
            encoded.extend(chunk)
        payload = bytes(encoded)
        magic = RTF_COMPRESSED_MAGIC
    return _HEADER.pack(len(payload) + 12, len(data), magic, _crc32(payload)) + payload


def decompress_rtf(value: bytes | bytearray | memoryview | None) -> bytes:
    """Decode an MS-OXRTFCP compressed or uncompressed RTF stream."""
    if value is None:
        raise RtfParseError("compressed-RTF header is missing")
    source = bytes(value)
    if len(source) < _HEADER.size:
        raise RtfParseError("compressed-RTF header is truncated")
    compressed_size, uncompressed_size, magic, expected_crc = _HEADER.unpack_from(source)
    if compressed_size != len(source) - 4:
        raise RtfParseError("compressed-RTF data size mismatch")
    payload = source[_HEADER.size :]
    if _crc32(payload) != expected_crc:
        raise RtfParseError("compressed-RTF CRC32 failed")
    if magic == RTF_UNCOMPRESSED_MAGIC:
        if uncompressed_size > len(payload):
            raise RtfParseError("uncompressed-RTF payload is truncated")
        return payload[:uncompressed_size]
    if magic != RTF_COMPRESSED_MAGIC:
        raise RtfParseError(f"unknown compressed-RTF magic 0x{magic:08X}")
    if uncompressed_size == 0:
        return b""

    output = bytearray(_PREBUFFER)
    input_pos = 0
    flags = 0
    flag_count = 8
    while len(output) < len(_PREBUFFER) + uncompressed_size:
        if flag_count == 8:
            if input_pos >= len(payload):
                raise RtfParseError("compressed-RTF flags are truncated")
            flags = payload[input_pos]
            input_pos += 1
            flag_count = 0
        if flags & 1:
            if input_pos + 2 > len(payload):
                raise RtfParseError("compressed-RTF reference is truncated")
            first, second = payload[input_pos], payload[input_pos + 1]
            input_pos += 2
            offset = (first << 4) | (second >> 4)
            length = (second & 0x0F) + 2
            block_start = (len(output) // 4096) * 4096
            reference = block_start + offset
            if reference >= len(output):
                reference -= 4096
            if reference < 0:
                raise RtfParseError("compressed-RTF reference points before dictionary")
            for _ in range(length):
                if len(output) >= len(_PREBUFFER) + uncompressed_size:
                    break
                if reference >= len(output):
                    raise RtfParseError("compressed-RTF reference is out of range")
                output.append(output[reference])
                reference += 1
        else:
            if input_pos >= len(payload):
                raise RtfParseError("compressed-RTF literal is truncated")
            output.append(payload[input_pos])
            input_pos += 1
        flags >>= 1
        flag_count += 1
    return bytes(output[len(_PREBUFFER) :])


class _PlainTextFromHtml(HTMLParser):
    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.parts: list[str] = []

    def handle_data(self, data: str) -> None:
        self.parts.append(data)

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        if tag.lower() in {"br", "p", "div", "li", "tr"} and self.parts and not self.parts[-1].endswith("\n"):
            self.parts.append("\n")

    def handle_endtag(self, tag: str) -> None:
        if tag.lower() in {"p", "div", "li", "tr"} and self.parts and not self.parts[-1].endswith("\n"):
            self.parts.append("\n")


def html_to_text(value: str) -> str:
    """Return a conservative plain-text fallback for an HTML body."""
    parser = _PlainTextFromHtml()
    parser.feed(value)
    parser.close()
    return "".join(parser.parts).strip("\n")


# --------------------------------------------------------------------------------------
# RTF reader
#
# One tokenizer feeds both the plain-text and the HTML renderer. It follows what
# Outlook and Word write: groups that carry a destination (a font table, a field
# instruction, a picture) are skipped as a whole, text is decoded with the code
# page of the font that is in effect (``\fcharset`` of the font table, else
# ``\ansicpg``), a two-byte character that is written as two ``\'hh`` escapes is
# decoded as one character, and the HTML that Outlook embeds in a message that came
# from HTML (``\fromhtml1``, [MS-OXRTFEX]) is taken from the ``\htmltag`` groups.
# --------------------------------------------------------------------------------------
_CHARSET_CODE_PAGES = {
    0: 1252, 77: 10000, 128: 932, 129: 949, 130: 1361, 134: 936, 136: 950, 161: 1253,
    162: 1254, 163: 1258, 177: 1255, 178: 1256, 186: 1257, 204: 1251, 222: 874, 238: 1250,
    254: 437, 255: 850,
}  # fmt: skip

# A group that starts with one of these control words is not text of the message.
_SKIPPED_DESTINATIONS = frozenset({
    "fonttbl", "colortbl", "stylesheet", "info", "generator", "header", "headerl", "headerr",
    "headerf", "footer", "footerl", "footerr", "footerf", "footnote", "pict", "object",
    "objdata", "objclass", "objname", "result", "filetbl", "listtable", "listoverridetable",
    "revtbl", "rsidtbl", "fldinst", "xmlnstbl", "themedata", "colorschememapping",
    "datastore", "latentstyles", "mmathpr", "bkmkstart", "bkmkend", "shpinst", "nonshppict",
    "pnseclvl", "pgdsctbl", "private", "wgrffmtfilter", "factoidname", "template",
    "operator", "title", "subject", "author", "keywords", "comment", "doccomm", "userprops",
    "propname", "staticval", "listtext", "pntext", "falt", "panose", "fname", "ftnsep",
    "ftnsepc", "aftnsep", "aftnsepc", "protusertbl", "password", "passwordhash",
})  # fmt: skip
# Destinations that mean something even when they are written as ``{\*\name ...}``.
_KEPT_IGNORABLE = frozenset({"htmltag", "mhtmltag", "fldrslt", "shprslt"})
# Only the HTML that is encapsulated in the RTF is wanted from these.
_UNSUPPORTED_FOR_STRICT = frozenset({"pict", "object", "objdata", "field", "fldinst"})

_SYMBOLS = {
    "emdash": "—", "endash": "–", "bullet": "•", "lquote": "‘",
    "rquote": "’", "ldblquote": "“", "rdblquote": "”", "enspace": " ",
    "emspace": " ", "qmspace": " ", "zwj": "‍", "zwnj": "‌",
    "ltrmark": "‎", "rtlmark": "‏",
}  # fmt: skip
_LINE_BREAKS = frozenset({"par", "line", "row", "nestrow", "sect", "page"})
_TABS = frozenset({"tab", "cell", "nestcell"})


class _Group:
    __slots__ = ("skip", "uc", "font", "htmlrtf", "htmltag", "fonttbl")

    def __init__(self, parent: _Group | None = None) -> None:
        self.skip: bool = parent.skip if parent else False
        self.uc: int = parent.uc if parent else 1
        self.font: int = parent.font if parent else -1
        self.htmlrtf: bool = parent.htmlrtf if parent else False
        self.htmltag: bool = parent.htmltag if parent else False
        self.fonttbl: bool = parent.fonttbl if parent else False


def _codec_for_code_page(code_page: int) -> str:
    name = {65001: "utf-8", 10000: "mac_roman", 20127: "ascii"}.get(code_page, f"cp{code_page}")
    try:
        codecs.lookup(name)
    except LookupError:
        return "cp1252"
    return name


class _RtfReader:
    """Walks an RTF document and produces its text and the HTML that it carries."""

    def __init__(self, raw: str, *, strict: bool = False) -> None:
        self.raw = raw
        self.strict = strict
        self.from_html = False
        self.text: list[str] = []  # the text of the message
        self.html: list[str] = []  # the encapsulated HTML (only for \fromhtml)
        self.ansi_code_page = 1252
        self.font_code_page: dict[int, int] = {}
        self._pending = bytearray()
        self._pending_codec = "cp1252"
        self._pending_group: _Group | None = None

    # -- output -----------------------------------------------------------------------
    def _emit(self, group: _Group, value: str) -> None:
        """Text that is part of the message."""
        if group.skip or group.fonttbl:
            return
        if group.htmltag:
            self.html.append(value)
            return
        self.text.append(value)
        if not group.htmlrtf:
            self.html.append(html.escape(value, quote=False) if self.from_html else value)

    def _flush(self) -> None:
        if self._pending and self._pending_group is not None:
            value = bytes(self._pending).decode(self._pending_codec, errors="replace")
            self._emit(self._pending_group, value)
        self._pending.clear()
        self._pending_group = None

    def _codec(self, group: _Group) -> str:
        return _codec_for_code_page(self.font_code_page.get(group.font, self.ansi_code_page))

    # -- parse ------------------------------------------------------------------------
    def run(self) -> None:
        raw = self.raw
        length = len(raw)
        stack: list[_Group] = []
        group = _Group()
        index = 0
        font_in_table = -1
        skip_chars = 0  # characters of the fallback that follow a \uN
        first_word_in_group = False
        ignorable_pending = False
        while index < length:
            char = raw[index]
            if char == "{":
                self._flush()
                stack.append(group)
                group = _Group(group)
                first_word_in_group = True
                ignorable_pending = False
                index += 1
                continue
            if char == "}":
                self._flush()
                if stack:
                    group = stack.pop()
                first_word_in_group = False
                index += 1
                continue
            if char in "\r\n":
                index += 1
                continue
            if char != "\\":
                if skip_chars > 0:
                    skip_chars -= 1
                else:
                    self._text_char(group, char)
                first_word_in_group = False
                index += 1
                continue
            # a control word or symbol
            index += 1
            if index >= length:
                break
            nxt = raw[index]
            if nxt == "'":
                digits = raw[index + 1 : index + 3]
                index += 3
                try:
                    value = int(digits, 16)
                except ValueError:
                    continue
                if skip_chars > 0:
                    skip_chars -= 1
                    continue
                if group.skip or group.fonttbl:
                    continue
                codec = self._codec(group)
                if self._pending and (self._pending_group is not group or self._pending_codec != codec):
                    self._flush()
                self._pending.append(value)
                self._pending_codec = codec
                self._pending_group = group
                continue
            if not nxt.isalpha():
                index += 1
                self._flush()
                if nxt in "\\{}":
                    if skip_chars > 0:
                        skip_chars -= 1
                    else:
                        self._text_char(group, nxt)
                elif nxt == "*":
                    ignorable_pending = True
                    continue
                elif nxt == "~":
                    self._emit(group, " ")
                elif nxt == "_":
                    self._emit(group, "‑")
                elif nxt in "\r\n":
                    self._emit(group, "\n")
                first_word_in_group = False
                continue
            start = index
            while index < length and raw[index].isalpha():
                index += 1
            name = raw[start:index].lower()
            sign = 1
            if index < length and raw[index] == "-":
                sign = -1
                index += 1
            digit_start = index
            while index < length and raw[index].isdigit():
                index += 1
            parameter = sign * int(raw[digit_start:index]) if index > digit_start else None
            if index < length and raw[index] == " ":
                index += 1
            self._flush()
            if ignorable_pending or first_word_in_group:
                # The first control word of a group is its destination.
                if name in _SKIPPED_DESTINATIONS or (ignorable_pending and name not in _KEPT_IGNORABLE):
                    if self.strict and name in _UNSUPPORTED_FOR_STRICT:
                        raise RtfUnsupportedError(f"unsupported RTF control destination \\{name}")
                    if name == "fonttbl":
                        group.fonttbl = True
                    else:
                        group.skip = True
                    first_word_in_group = False
                    ignorable_pending = False
                    continue
                if name in ("htmltag", "mhtmltag"):
                    group.htmltag = True
                    first_word_in_group = False
                    ignorable_pending = False
                    continue
            first_word_in_group = False
            ignorable_pending = False
            if name == "bin" and parameter and parameter > 0:
                index += parameter
                continue
            if name in ("ansicpg",) and parameter:
                self.ansi_code_page = parameter
            elif name == "fromhtml":
                self.from_html = parameter != 0
            elif name == "htmlrtf":
                group.htmlrtf = parameter != 0
            elif name == "uc" and parameter is not None:
                group.uc = max(0, parameter)
            elif name == "u" and parameter is not None:
                code = parameter & 0xFFFF
                self._emit(group, chr(code))
                skip_chars = group.uc
            elif name == "f" and parameter is not None:
                if group.fonttbl:
                    font_in_table = parameter
                group.font = parameter
            elif name == "fcharset" and parameter is not None and group.fonttbl:
                code_page = _CHARSET_CODE_PAGES.get(parameter)
                if code_page is not None and font_in_table >= 0:
                    self.font_code_page[font_in_table] = code_page
            elif name == "cpg" and parameter and group.fonttbl and font_in_table >= 0:
                self.font_code_page[font_in_table] = parameter
            elif name in _LINE_BREAKS:
                self._emit(group, "\n")
                if group.htmlrtf is False and self.from_html:
                    pass
            elif name in _TABS:
                self._emit(group, "\t")
            elif name in _SYMBOLS:
                self._emit(group, _SYMBOLS[name])
            elif name == "pard" or name == "plain":
                if name == "plain":
                    group.font = -1
        self._flush()

    def _text_char(self, group: _Group, char: str) -> None:
        if self._pending:
            self._flush()
        self._emit(group, char)

    def result_text(self) -> str:
        text = "".join(self.text)
        if self.from_html and self.html:
            text = html_to_text("".join(self.html))
        return _join_surrogates(text)

    def result_html(self) -> str:
        if self.from_html and self.html:
            return _join_surrogates("".join(self.html))
        text = _join_surrogates("".join(self.text))
        return html.escape(text).replace("\n", "<br>\n")


def _join_surrogates(text: str) -> str:
    """Join the UTF-16 surrogate pairs that ``\\u`` controls make; drop lone halves."""
    try:
        return text.encode("utf-16", "surrogatepass").decode("utf-16")
    except UnicodeDecodeError:
        return text.encode("utf-16", "surrogatepass").decode("utf-16", errors="replace")


def _rtf_reader(value: str | bytes, strict: bool) -> _RtfReader:
    raw = value.decode("latin-1") if isinstance(value, bytes) else value
    raw = raw.rstrip("\0")  # Outlook stores a NUL after the last brace; it is not text
    raw = raw.lstrip("﻿ \t\r\n")
    if not raw.startswith("{\\rtf"):
        raise RtfParseError("RTF body must start with an RTF header")
    reader = _RtfReader(raw, strict=strict)
    reader.run()
    return reader


def rtf_to_text(value: str | bytes, *, strict: bool = False) -> str:
    """Extract the text of an RTF document.

    Formatting is discarded. A picture, an embedded object, a field instruction, a
    font or colour table and the other destinations that are not text are skipped;
    the text of a field result is kept. Text is decoded with the code page of its
    font (``\\fcharset``, else ``\\ansicpg``). A document that Outlook made from HTML
    (``\\fromhtml1``) gives the text of its encapsulated HTML.

    With ``strict=True`` a picture, an object or a field raises
    :class:`RtfUnsupportedError` (what a caller that must not lose content wants).
    """
    return _rtf_reader(value, strict).result_text()


def rtf_to_html(value: str | bytes, *, strict: bool = False) -> str:
    """Return the HTML of an RTF document.

    A document that Outlook made from HTML gives back that HTML (the content of its
    ``\\htmltag`` groups, [MS-OXRTFEX]); any other document gives its text as
    escaped HTML with ``<br>`` for line breaks.
    """
    return _rtf_reader(value, strict).result_html()


def text_to_rtf(value: str) -> str:
    """Create a minimal Unicode-safe RTF body from plain text."""
    chunks: list[str] = [r"{\rtf1\ansi\deff0 "]
    for char in value:
        codepoint = ord(char)
        if char == "\\":
            chunks.append(r"\\")
        elif char == "{":
            chunks.append(r"\{")
        elif char == "}":
            chunks.append(r"\}")
        elif char == "\n":
            chunks.append(r"\par ")
        elif char == "\t":
            chunks.append(r"\tab ")
        elif 0x20 <= codepoint < 0x7F:
            chunks.append(char)
        elif codepoint <= 0xFFFF:
            signed = codepoint if codepoint < 0x8000 else codepoint - 0x10000
            chunks.append(rf"\u{signed}?")
        else:
            encoded = char.encode("utf-16-le")
            for offset in range(0, len(encoded), 2):
                unit = int.from_bytes(encoded[offset : offset + 2], "little")
                signed = unit if unit < 0x8000 else unit - 0x10000
                chunks.append(rf"\u{signed}?")
    chunks.append("}")
    return "".join(chunks)


__all__ = [
    "RTF_COMPRESSED_MAGIC",
    "RTF_UNCOMPRESSED_MAGIC",
    "RtfError",
    "RtfParseError",
    "RtfUnsupportedError",
    "calculate_crc32",
    "compress_rtf",
    "decompress_rtf",
    "html_to_text",
    "rtf_to_html",
    "rtf_to_text",
    "text_to_rtf",
]
