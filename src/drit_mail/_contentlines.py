"""Content lines of iCalendar (RFC 5545 3.1) and vCard (RFC 6350 3.3, RFC 2425, vCard 2.1).

One reader and writer for both formats: unfolding (any line end, a byte order mark), the
group prefix (``item1.EMAIL``), parameters with quoted values (a ``:`` or ``;`` inside
quotes is data), the bare parameters of vCard 2.1 (``TEL;WORK;VOICE:``), the caret
encoding of parameter values (RFC 6868), quoted-printable values with soft line breaks,
TEXT escaping, and folding at 75 *octets* without cutting a UTF-8 sequence.
"""

from __future__ import annotations

import quopri
import re
from dataclasses import dataclass, field

from drit_mail.errors import DritMailError

_NAME = re.compile(r"^[A-Za-z0-9-]+$")
# parameters whose value is a list: each element is quoted on its own
_LIST_PARAMETERS = frozenset({"TYPE", "MEMBER", "DELEGATED-TO", "DELEGATED-FROM", "PID", "SORT-AS"})


class ContentLineError(DritMailError, ValueError):
    """A line that is not a content line."""


@dataclass
class ContentLine:
    name: str
    value: str
    parameters: dict[str, str] = field(default_factory=dict)
    group: str | None = None

    def parameter(self, name: str, default: str | None = None) -> str | None:
        return self.parameters.get(name.upper(), default)


# ----------------------------------------------------------------------- unfolding
def unfold(text: str) -> list[str]:
    """The logical lines of ``text``.

    A line that starts with a space or tab continues the one before it (RFC 5545 3.1); a
    quoted-printable value that ends in ``=`` continues on the next line (vCard 2.1).
    """
    if text.startswith("\ufeff"):
        text = text[1:]
    physical = re.split(r"\r\n|\n|\r", text)
    logical: list[str] = []
    open_quoted_printable = False
    for line in physical:
        if open_quoted_printable and logical:
            logical[-1] = logical[-1][:-1] + line  # drop the soft line break "="
            open_quoted_printable = _wants_continuation(logical[-1])
            continue
        if line[:1] in (" ", "\t") and logical:
            logical[-1] += line[1:]
            open_quoted_printable = _wants_continuation(logical[-1])
            continue
        if not line.strip():
            continue
        logical.append(line)
        open_quoted_printable = _wants_continuation(line)
    return logical


def _wants_continuation(line: str) -> bool:
    if not line.endswith("="):
        return False
    head = line.split(":", 1)[0].upper()
    return "QUOTED-PRINTABLE" in head


# ------------------------------------------------------------------------- parsing
def _split_outside_quotes(text: str, separator: str) -> list[str]:
    parts: list[str] = []
    current: list[str] = []
    quoted = False
    for char in text:
        if char == '"':
            quoted = not quoted
            current.append(char)
        elif char == separator and not quoted:
            parts.append("".join(current))
            current = []
        else:
            current.append(char)
    parts.append("".join(current))
    return parts


def _decode_parameter(value: str) -> str:
    """RFC 6868: ``^n`` newline, ``^'`` double quote, ``^^`` caret."""
    return re.sub(r"\^([n'^])", lambda m: {"n": "\n", "'": '"', "^": "^"}[m.group(1)], value)


def _unquote(value: str) -> str:
    value = value.strip()
    if len(value) >= 2 and value[0] == '"' and value[-1] == '"':
        value = value[1:-1]
    return value


def parse_line(line: str) -> ContentLine:
    """Split one unfolded line into group, name, parameters and (still escaped) value."""
    # the first ":" outside quotes ends the name and parameters
    quoted = False
    colon = -1
    for index, char in enumerate(line):
        if char == '"':
            quoted = not quoted
        elif char == ":" and not quoted:
            colon = index
            break
    if colon < 0:
        raise ContentLineError("a content line needs a colon")
    head, value = line[:colon], line[colon + 1 :]
    pieces = _split_outside_quotes(head, ";")
    name = pieces[0].strip()
    group = None
    if "." in name:
        group, name = name.rsplit(".", 1)
    if not _NAME.match(name):
        raise ContentLineError(f"invalid property name: {name!r}")
    parameters: dict[str, str] = {}
    for piece in pieces[1:]:
        if not piece.strip():
            continue
        if "=" in piece:
            key, raw = piece.split("=", 1)
            values = [_decode_parameter(_unquote(item)) for item in _split_outside_quotes(raw, ",")]
            parameters.setdefault(key.strip().upper(), ",".join(values))
        else:
            # vCard 2.1: a bare ENCODING, or a TYPE value such as WORK or VOICE
            bare = piece.strip().upper()
            if bare in ("QUOTED-PRINTABLE", "BASE64", "8BIT", "7BIT", "B"):
                parameters.setdefault("ENCODING", bare)
            else:
                existing = parameters.get("TYPE")
                parameters["TYPE"] = bare if not existing else f"{existing},{bare}"
    return ContentLine(name.upper(), value, parameters, group)


def decode_quoted_printable(value: str, charset: str | None) -> str:
    raw = quopri.decodestring(value.encode("latin-1", "replace"))
    for name in (charset, "utf-8", "cp1252"):
        if not name:
            continue
        try:
            return raw.decode(name)
        except (UnicodeDecodeError, LookupError):
            continue
    return raw.decode("latin-1")


def parse_lines(text: str) -> list[ContentLine]:
    """All content lines of ``text`` (lines that are not content lines are skipped)."""
    result: list[ContentLine] = []
    for line in unfold(text):
        try:
            item = parse_line(line)
        except ContentLineError:
            continue
        if item.parameters.get("ENCODING", "").upper() == "QUOTED-PRINTABLE":
            item.value = decode_quoted_printable(item.value, item.parameters.get("CHARSET"))
            item.parameters.pop("ENCODING", None)
            item.parameters.pop("CHARSET", None)
            item.parameters["X-DECODED-QP"] = "1"
        result.append(item)
    return result


# ------------------------------------------------------------------------- TEXT values
def escape_text(value: str) -> str:
    """Escape a TEXT value (RFC 5545 3.3.11); line ends become ``\\n``."""
    value = value.replace("\r\n", "\n").replace("\r", "\n")
    return value.replace("\\", "\\\\").replace(";", "\\;").replace(",", "\\,").replace("\n", "\\n")


def unescape_text(value: str) -> str:
    result: list[str] = []
    escaped = False
    for char in value:
        if escaped:
            result.append("\n" if char in "nN" else char)
            escaped = False
        elif char == "\\":
            escaped = True
        else:
            result.append(char)
    if escaped:
        result.append("\\")
    return "".join(result)


def split_unescaped(value: str, separator: str) -> list[str]:
    """Split at a separator that is not escaped with a backslash; the pieces are still escaped."""
    parts: list[str] = []
    current: list[str] = []
    escaped = False
    for char in value:
        if escaped:
            current.append(char)
            escaped = False
        elif char == "\\":
            current.append(char)
            escaped = True
        elif char == separator:
            parts.append("".join(current))
            current = []
        else:
            current.append(char)
    parts.append("".join(current))
    return parts


# ------------------------------------------------------------------------- writing
def _encode_parameter(value: str) -> str:
    return value.replace("^", "^^").replace("\r\n", "\n").replace("\r", "\n").replace("\n", "^n").replace('"', "^'")


def _format_parameter_value(name: str, value: str) -> str:
    def element(item: str) -> str:
        item = _encode_parameter(item)
        return f'"{item}"' if any(c in item for c in ":;") else item

    if name in _LIST_PARAMETERS:
        return ",".join(element(item) for item in value.split(","))
    encoded = _encode_parameter(value)
    return f'"{encoded}"' if any(c in encoded for c in ":;,") else encoded


def format_line(
    name: str,
    value: str,
    parameters: dict[str, str] | None = None,
    group: str | None = None,
    bare: tuple[str, ...] | list[str] = (),
) -> str:
    """One content line (not folded). The value must already be escaped for its type.

    ``bare`` are parameters without a name, written straight after the property name
    (``TEL;WORK;VOICE:``, the vCard 2.1 form of ``TYPE=``)."""
    if not _NAME.match(name):
        raise ContentLineError(f"invalid property name: {name!r}")
    if group is not None and not _NAME.match(group):
        raise ContentLineError(f"invalid group name: {group!r}")
    if "\r" in value or "\n" in value:
        raise ContentLineError("a value must not contain a line break (escape it)")
    text = (f"{group}." if group else "") + name.upper()
    for item in bare:
        if not _NAME.match(item):
            raise ContentLineError(f"invalid parameter: {item!r}")
        text += f";{item}"
    for key, parameter in (parameters or {}).items():
        if not _NAME.match(key):
            raise ContentLineError(f"invalid parameter name: {key!r}")
        if key.upper() == "X-DECODED-QP":
            continue
        text += f";{key.upper()}={_format_parameter_value(key.upper(), parameter)}"
    return text + ":" + value


def fold(line: str, limit: int = 75) -> list[str]:
    """Fold at ``limit`` octets (UTF-8); a continuation starts with one space (RFC 5545 3.1)."""
    encoded = line.encode("utf-8")
    if len(encoded) <= limit:
        return [line]
    pieces: list[str] = []
    start = 0
    width = limit
    while start < len(encoded):
        end = min(start + width, len(encoded))
        while end < len(encoded) and (encoded[end] & 0xC0) == 0x80:
            end -= 1  # do not cut a multi-byte sequence
        pieces.append(encoded[start:end].decode("utf-8"))
        start = end
        width = limit - 1  # the continuation line has the space in front
    return [pieces[0], *(" " + piece for piece in pieces[1:])]


def join_lines(lines: list[str]) -> str:
    return "".join(piece + "\r\n" for line in lines for piece in fold(line))


__all__ = [
    "ContentLine",
    "ContentLineError",
    "decode_quoted_printable",
    "escape_text",
    "fold",
    "format_line",
    "join_lines",
    "parse_line",
    "parse_lines",
    "split_unescaped",
    "unescape_text",
    "unfold",
]
