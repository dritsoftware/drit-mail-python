"""mbox files (mboxo, mboxrd and mboxcl) read and written byte for byte.

The file is split at the ``From`` lines that start a message. A line of a message body
that starts with ``From`` is written as ``>From`` (mboxrd also escapes ``>From`` as
``>>From``) and read back as it was, so a body that quotes a mail does not end the
message. A message that has a ``Content-Length`` field (mboxcl) is cut at that length
when a ``From`` line follows it.
"""

from __future__ import annotations

import re
from collections.abc import Iterable
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta, timezone
from email.utils import parseaddr
from pathlib import Path
from typing import BinaryIO

from drit_mail.mime import MimeMessage

# "From sender@example.com Fri Nov 21 10:00:05 2025", also with a time zone name or no
# sender ("From  Fri ..."), the forms that mail programs write.
_FROM_LINE = re.compile(
    rb"^From (?:\S+)?\s+(?:Mon|Tue|Wed|Thu|Fri|Sat|Sun) "
    rb"(?:Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec) [ 0-3]\d "
    rb"\d\d:\d\d(?::\d\d)?(?: [A-Z]{3,4}| [+-]\d{4})? ?\d{0,4}"
)
_ESCAPED_FROM = re.compile(rb"^>+From ")
_CONTENT_LENGTH = re.compile(rb"^Content-Length:\s*(\d+)\s*$", re.IGNORECASE | re.MULTILINE)


def split_messages(raw: bytes, *, variant: str = "auto") -> list[tuple[bytes, bytes]]:
    """Split mbox bytes into ``(From line, message bytes)`` pairs.

    ``variant`` is ``"auto"`` (the default: ``>From`` lines of a body lose one ``>`` and a ``Content-Length`` that fits the
    message is used to find its end), ``"mboxrd"`` (the same without ``Content-Length``), or ``"mboxo"`` and ``"mboxcl"``
    (the lines of the body are kept as they are; ``mboxcl`` uses ``Content-Length``).
    Text before the first ``From`` line that is not blank is a message without a ``From`` line (its line is empty).
    """
    if variant not in {"auto", "mboxrd", "mboxo", "mboxcl"}:
        raise ValueError(f"unknown mbox variant: {variant!r}")
    lines = raw.splitlines(keepends=True)
    starts: list[int] = []
    previous_blank = True  # the start of the file counts as a blank line
    index = 0
    skip_until = -1
    while index < len(lines):
        line = lines[index]
        stripped = line.rstrip(b"\r\n")
        bare_first = stripped == b"From" and not starts and not any(earlier.strip() for earlier in lines[:index])
        if index >= skip_until and (line.startswith(b"From ") or bare_first):
            if previous_blank or bare_first or _FROM_LINE.match(stripped):
                starts.append(index)
                length = _declared_length(lines, index, variant)
                if length is not None:
                    # skip the body that the length covers: it may hold "From " lines
                    consumed = 0
                    cursor = index + 1
                    while cursor < len(lines) and consumed < length:
                        consumed += len(lines[cursor])
                        cursor += 1
                    if consumed == length and _is_boundary(lines, cursor):
                        skip_until = cursor
        previous_blank = stripped == b""
        index += 1
    result: list[tuple[bytes, bytes]] = []
    first = starts[0] if starts else len(lines)
    preamble = lines[:first]
    if any(line.strip() for line in preamble):
        while preamble and preamble[-1].rstrip(b"\r\n") == b"":
            preamble.pop()
        while preamble and preamble[0].rstrip(b"\r\n") == b"":
            preamble.pop(0)
        result.append((b"", b"".join(preamble)))
    for position, start in enumerate(starts):
        end = starts[position + 1] if position + 1 < len(starts) else len(lines)
        body = lines[start + 1 : end]
        # the empty line that mbox writers put after every message is not the message's
        if body and body[-1].rstrip(b"\r\n") == b"":
            body = body[:-1]
        if variant in ("mboxrd", "auto"):
            body = [line[1:] if _ESCAPED_FROM.match(line) else line for line in body]
        result.append((lines[start].rstrip(b"\r\n"), b"".join(body)))
    return result


def _declared_length(lines: list[bytes], start: int, variant: str) -> int | None:
    """The bytes after the ``From`` line that a ``Content-Length`` field covers (mboxcl)."""
    if variant not in ("mboxcl", "auto"):
        return None
    header = bytearray()
    blank = 0
    for line in lines[start + 1 :]:
        if line.rstrip(b"\r\n") == b"":
            blank = len(line)
            break
        header += line
    match = _CONTENT_LENGTH.search(bytes(header))
    if match is None or not blank:
        return None
    return len(header) + blank + int(match.group(1))


def _is_boundary(lines: list[bytes], index: int) -> bool:
    """A "From " line follows (after the blank line) or the file ends."""
    while index < len(lines) and lines[index].rstrip(b"\r\n") == b"":
        index += 1
    return index >= len(lines) or lines[index].startswith(b"From ")


def escape_body(data: bytes, *, variant: str = "mboxrd") -> bytes:
    """Escape the lines that would be read as the start of a message.

    mboxrd puts ``>`` before every line of the form ``>*From `` (so that reading can take
    one ``>`` off again); mboxo and mboxcl put it before ``From`` lines only.
    """
    pattern = re.compile(rb"^>*From ") if variant in ("mboxrd", "auto") else re.compile(rb"^From ")
    return b"".join(b">" + line if pattern.match(line) else line for line in data.splitlines(keepends=True))


def from_line(message: MimeMessage) -> bytes:
    """The ``From`` line of a message: the envelope sender and the time as ``asctime``."""
    if message.mbox_from:
        return b"From " + message.mbox_from.encode("ascii", errors="replace")
    sender = parseaddr(message.sender)[1] or message.sender or "MAILER-DAEMON"
    sender = re.sub(r"[\s]+", "", sender) or "MAILER-DAEMON"
    moment = (message.date or datetime.now(UTC)).astimezone(UTC)
    stamp = f"{moment:%a %b} {moment.day:2d} {moment:%H:%M:%S %Y}"
    return b"From " + sender.encode("ascii", errors="replace") + b" " + stamp.encode("ascii")


_MONTHS = {
    name: number
    for number, name in enumerate(
        ("Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"), 1
    )
}
_DAYS = ("Mon", "Tue", "Wed", "Thu", "Fri", "Sat", "Sun")
_CTIME = re.compile(
    r"^(?:(?P<day_name>[A-Za-z]{3}) )?(?P<month>[A-Za-z]{3}) +(?P<day>\d{1,2}) (?P<h>\d{2}):(?P<m>\d{2}):(?P<s>\d{2})"
    r"(?: (?P<offset>[+-]\d{4}|GMT|UTC|UT|Z))?(?: GMT)? (?P<year>\d{4})$"
)
_ISO = re.compile(r"^(\d{4})-(\d{2})-(\d{2})[T ](\d{2}):(\d{2})(?::(\d{2}))?(?:\.\d+)? ?(Z|[+-]\d{2}:?\d{2})?$")


def _offset(text: str | None) -> timezone:
    if not text or text in ("Z", "GMT", "UTC", "UT"):
        return UTC
    sign = -1 if text[0] == "-" else 1
    digits = text[1:].replace(":", "")
    return timezone(sign * timedelta(hours=int(digits[:2]), minutes=int(digits[2:4])))


def _parse_timestamp(text: str) -> datetime | None:
    """The time of a ``From`` line: ctime/asctime (with an optional zone) or ISO 8601; times without a zone are UTC."""
    text = text.strip()
    match = _CTIME.match(text)
    try:
        if match:
            month = _MONTHS.get(match["month"].title())
            if month is None:
                return None
            return datetime(
                int(match["year"]),
                month,
                int(match["day"]),
                int(match["h"]),
                int(match["m"]),
                int(match["s"]),
                tzinfo=_offset(match["offset"]),
            )
        match = _ISO.match(text)
        if match:
            return datetime(
                int(match[1]),
                int(match[2]),
                int(match[3]),
                int(match[4]),
                int(match[5]),
                int(match[6] or 0),
                tzinfo=_offset(match[7]),
            )
    except ValueError:
        return None
    return None


@dataclass(frozen=True)
class MboxFromLine:
    """The ``From`` line that starts a message: the envelope sender, the time (or ``None``) and the line as it was."""

    envelope_sender: str
    timestamp: datetime | None
    raw_line: str

    @classmethod
    def parse(cls, raw_line: str | None) -> MboxFromLine | None:
        if raw_line is None:
            return None
        line = raw_line
        had_prefix = line.startswith("From ")
        if had_prefix:
            line = line[5:]
        line = line.strip()
        if not line:
            return cls("", None, raw_line) if had_prefix else None
        sender, _, rest = line.partition(" ")
        if len(sender) >= 2 and sender[0] == "<" and sender[-1] == ">":
            sender = sender[1:-1]
        rest = rest.strip()
        return cls(sender, _parse_timestamp(rest) if rest else None, raw_line)

    def to_canonical_string(self) -> str:
        """``From sender`` and, when there is a time, the time in UTC in ``asctime`` form."""
        text = "From " + self.envelope_sender
        if self.timestamp is not None:
            moment = self.timestamp.astimezone(UTC)
            text += f" {_DAYS[moment.weekday()]} {list(_MONTHS)[moment.month - 1]} {moment.day:2d} {moment:%H:%M:%S} {moment.year}"
        return text


class MboxMessageCollection(list[MimeMessage]):
    """A list of messages that reads and writes an mbox file."""

    @classmethod
    def load(cls, source: str | Path | bytes | BinaryIO, *, variant: str = "auto") -> MboxMessageCollection:
        if source is None:
            raise TypeError("source must not be None")
        if isinstance(source, (str, Path)):
            raw = Path(source).read_bytes()
        elif isinstance(source, (bytes, bytearray, memoryview)):
            raw = bytes(source)
        else:
            raw = source.read()
        if raw.startswith(b"\xef\xbb\xbf"):
            raw = raw[3:]
        messages: list[MimeMessage] = []
        pairs = split_messages(raw, variant=variant)
        for header_line, body in pairs:
            if not body.strip() and not header_line:
                continue
            parsed = MimeMessage.parse(body)
            parsed.mbox_from = header_line[5:].decode("ascii", errors="replace") or None
            messages.append(parsed)
        return cls(messages)

    def to_bytes(self, *, variant: str = "mboxrd") -> bytes:
        chunks: list[bytes] = []
        for message in self:
            body = message.to_bytes().replace(b"\r\n", b"\n")
            if not body.endswith(b"\n"):
                body += b"\n"
            chunks.append(from_line(message) + b"\n" + escape_body(body, variant=variant) + b"\n")
        return b"".join(chunks)

    def save(self, target: str | Path | BinaryIO, *, variant: str = "mboxrd") -> None:
        if target is None:
            raise TypeError("target must not be None")
        raw = self.to_bytes(variant=variant)
        if isinstance(target, (str, Path)):
            Path(target).write_bytes(raw)
        else:
            target.write(raw)

    def extend_messages(self, messages: Iterable[MimeMessage]) -> None:
        self.extend(messages)


__all__ = ["MboxFromLine", "MboxMessageCollection", "escape_body", "from_line", "split_messages"]
