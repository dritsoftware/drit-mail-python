# mypy: ignore-errors
"""Deterministic IMAP command, search, sequence-set, and modified UTF-7 helpers."""

from __future__ import annotations

import base64
import enum
import re
from collections.abc import Iterable, Sequence
from dataclasses import dataclass
from datetime import date, datetime


def encode_modified_utf7(value: str) -> str:
    result: list[str] = []
    pending: list[str] = []

    def flush() -> None:
        if pending:
            raw = "".join(pending).encode("utf-16-be")
            result.append("&" + base64.b64encode(raw).decode("ascii").rstrip("=").replace("/", ",") + "-")
            pending.clear()

    for char in value:
        if 0x20 <= ord(char) <= 0x7E and char != "&":
            flush()
            result.append(char)
        elif char == "&":
            flush()
            result.append("&-")
        else:
            pending.append(char)
    flush()
    return "".join(result)


def decode_modified_utf7(value: str) -> str:
    result: list[str] = []
    index = 0
    while index < len(value):
        if value[index] != "&":
            result.append(value[index])
            index += 1
            continue
        end = value.find("-", index)
        if end < 0:
            raise ValueError("unterminated modified UTF-7 sequence")
        token = value[index + 1 : end]
        if not token:
            result.append("&")
        else:
            raw = base64.b64decode(token.replace(",", "/") + "=" * ((4 - len(token) % 4) % 4))
            result.append(raw.decode("utf-16-be"))
        index = end + 1
    return "".join(result)


class ImapFetchOptions(enum.IntFlag):
    NONE = 0
    ENVELOPE = 0x01
    FLAGS = 0x02
    INTERNAL_DATE = 0x04
    UID = 0x08
    SIZE = 0x10
    HEADERS = 0x20
    BODY = 0x40
    STRUCTURE = 0x80
    ALL = ENVELOPE | FLAGS | INTERNAL_DATE | UID | SIZE


class ImapMessageFlags(enum.IntFlag):
    NONE = 0
    SEEN = 0x01
    ANSWERED = 0x02
    FLAGGED = 0x04
    DELETED = 0x08
    DRAFT = 0x10
    RECENT = 0x20


class ImapFolderFlags(enum.IntFlag):
    NONE = 0
    MARKED = 0x01
    UNMARKED = 0x02
    NOSELECT = 0x04
    HAS_CHILDREN = 0x08
    HAS_NO_CHILDREN = 0x10
    INBOX = 0x20


class ImapFlagOperation(enum.Enum):
    SET = "FLAGS"
    ADD = "+FLAGS"
    REMOVE = "-FLAGS"


class ImapStatusItems(enum.IntFlag):
    NONE = 0
    MESSAGES = 0x01
    RECENT = 0x02
    UNSEEN = 0x04
    UID_NEXT = 0x08
    UID_VALIDITY = 0x10


@dataclass(frozen=True)
class ImapMessageSet:
    value: str
    is_uid: bool = False

    @classmethod
    def all(cls):
        return cls("1:*")

    @classmethod
    def single(cls, value: int):
        if value < 1:
            raise ValueError("message sequence must be positive")
        return cls(str(value))

    @classmethod
    def range(cls, first: int, last: int):
        if first < 1 or last < 1:
            raise ValueError("message sequence must be positive")
        return cls(f"{first}:{last}")

    @classmethod
    def _from(cls, values: Iterable[int], uid: bool) -> ImapMessageSet:
        values = sorted(set(int(x) for x in values))
        parts = []
        start = prev = None
        for value in values:
            if value < 1:
                raise ValueError("message sequence must be positive")
            if start is None:
                start = prev = value
            elif value == prev + 1:
                prev = value
            else:
                parts.append(str(start) if start == prev else f"{start}:{prev}")
                start = prev = value
        if start is not None:
            parts.append(str(start) if start == prev else f"{start}:{prev}")
        return cls(",".join(parts), uid)

    @classmethod
    def from_sequence_numbers(cls, values: Iterable[int]) -> ImapMessageSet:
        return cls._from(values, False)

    @classmethod
    def from_uids(cls, values):
        return cls._from(values, True)

    def to_command_string(self):
        return self.value


@dataclass(frozen=True)
class ImapCommand:
    """The text of a command and the literals that follow it; each ``{n}`` in the text stands for the next literal."""

    text: str
    literals: tuple[bytes, ...] = ()


def _printable_ascii(value: str) -> bool:
    return all(0x20 <= ord(c) <= 0x7E for c in value)


def _atom_char(c: str) -> bool:
    return 0x20 < ord(c) < 0x7F and c not in '(){ %*"\\]'


def _astring(value: str) -> tuple[str, tuple[bytes, ...]]:
    """An atom, a quoted string, or - for text a quoted string cannot hold (a line break, accents) - a UTF-8 literal."""
    if value and all(_atom_char(c) for c in value):
        return value, ()
    if _printable_ascii(value):
        return '"' + value.replace("\\", "\\\\").replace('"', '\\"') + '"', ()
    raw = value.encode("utf-8")
    return "{%d}" % len(raw), (raw,)


class _Builder:
    def __init__(self) -> None:
        self.text: list[str] = []
        self.literals: list[bytes] = []

    def add(self, text: str) -> _Builder:
        self.text.append(text)
        return self

    def astring(self, value: str) -> _Builder:
        text, literals = _astring(value)
        self.text.append(text)
        self.literals.extend(literals)
        return self

    def mailbox(self, name: str) -> _Builder:
        return self.astring(encode_modified_utf7(name))

    def build(self) -> ImapCommand:
        return ImapCommand("".join(self.text), tuple(self.literals))


def _require(value, name: str) -> None:
    if value is None:
        raise TypeError(f"{name} must not be None")


def _prefixed(message_set: ImapMessageSet, verb: str) -> str:
    _require(message_set, "message_set")
    return ("UID " if message_set.is_uid else "") + verb + " " + message_set.to_command_string()


def _keyword(value: str) -> str:
    if not value or not all(_atom_char(c) for c in value):
        raise ValueError(
            "a keyword is a word without spaces, control characters, quotes, parentheses, braces, % * or backslash"
        )
    return value


_FLAG_NAMES = (
    (ImapMessageFlags.SEEN, "\\Seen"),
    (ImapMessageFlags.ANSWERED, "\\Answered"),
    (ImapMessageFlags.FLAGGED, "\\Flagged"),
    (ImapMessageFlags.DELETED, "\\Deleted"),
    (ImapMessageFlags.DRAFT, "\\Draft"),
    (ImapMessageFlags.RECENT, "\\Recent"),
)


class ImapCommandFormatter:
    @staticmethod
    def capability():
        return ImapCommand("CAPABILITY")

    @staticmethod
    def noop():
        return ImapCommand("NOOP")

    @staticmethod
    def start_tls():
        return ImapCommand("STARTTLS")

    @staticmethod
    def logout():
        return ImapCommand("LOGOUT")

    @staticmethod
    def close():
        return ImapCommand("CLOSE")

    @staticmethod
    def expunge():
        return ImapCommand("EXPUNGE")

    @staticmethod
    def idle():
        return ImapCommand("IDLE")

    @staticmethod
    def login(user: str, password: str) -> ImapCommand:
        return _Builder().add("LOGIN ").astring(user).add(" ").astring(password).build()

    @staticmethod
    def authenticate(mechanism: str, initial_response: str | None = None) -> ImapCommand:
        if not re.fullmatch(r"[A-Za-z0-9_-]+", mechanism or ""):
            raise ValueError("not a SASL mechanism name")
        if initial_response is not None and not re.fullmatch(r"[A-Za-z0-9+/=]*", initial_response):
            raise ValueError("the initial response must be base64")
        return ImapCommand("AUTHENTICATE " + mechanism + (" " + initial_response if initial_response else ""))

    @staticmethod
    def select(mailbox: str) -> ImapCommand:
        return _Builder().add("SELECT ").mailbox(mailbox).build()

    @staticmethod
    def examine(mailbox: str) -> ImapCommand:
        return _Builder().add("EXAMINE ").mailbox(mailbox).build()

    @staticmethod
    def create(mailbox: str) -> ImapCommand:
        return _Builder().add("CREATE ").mailbox(mailbox).build()

    @staticmethod
    def delete(mailbox: str) -> ImapCommand:
        return _Builder().add("DELETE ").mailbox(mailbox).build()

    @staticmethod
    def subscribe(mailbox: str) -> ImapCommand:
        return _Builder().add("SUBSCRIBE ").mailbox(mailbox).build()

    @staticmethod
    def unsubscribe(mailbox: str) -> ImapCommand:
        return _Builder().add("UNSUBSCRIBE ").mailbox(mailbox).build()

    @staticmethod
    def rename(old: str, new: str) -> ImapCommand:
        return _Builder().add("RENAME ").mailbox(old).add(" ").mailbox(new).build()

    @staticmethod
    def list_mailboxes(reference: str, pattern: str) -> ImapCommand:
        return ImapCommandFormatter._list("LIST", reference, pattern)

    @staticmethod
    def lsub(reference: str, pattern: str) -> ImapCommand:
        return ImapCommandFormatter._list("LSUB", reference, pattern)

    @staticmethod
    def _list(verb: str, reference: str, pattern: str) -> ImapCommand:
        # the pattern keeps its wildcards, so it is always sent quoted (an atom may not contain * or %)
        b = _Builder().add(verb + " ").mailbox(reference).add(" ")
        text, literals = _astring(encode_modified_utf7(pattern))
        if not text.startswith(("{", '"')):
            text = '"' + text + '"'
        b.text.append(text)
        b.literals.extend(literals)
        return b.build()

    @staticmethod
    def build_fetch_items(options: ImapFetchOptions) -> str:
        options = ImapFetchOptions(options)
        names = (
            (ImapFetchOptions.ENVELOPE, "ENVELOPE"),
            (ImapFetchOptions.FLAGS, "FLAGS"),
            (ImapFetchOptions.INTERNAL_DATE, "INTERNALDATE"),
            (ImapFetchOptions.UID, "UID"),
            (ImapFetchOptions.SIZE, "RFC822.SIZE"),
            (ImapFetchOptions.HEADERS, "BODY.PEEK[HEADER]"),
            (ImapFetchOptions.BODY, "BODY.PEEK[]"),
            (ImapFetchOptions.STRUCTURE, "BODYSTRUCTURE"),
        )
        items = [name for flag, name in names if options & flag]
        if not items:
            return "UID"
        return items[0] if len(items) == 1 else "(" + " ".join(items) + ")"

    @staticmethod
    def fetch(message_set: ImapMessageSet, options: ImapFetchOptions) -> ImapCommand:
        return ImapCommand(_prefixed(message_set, "FETCH") + " " + ImapCommandFormatter.build_fetch_items(options))

    @staticmethod
    def fetch_body_part(message_set: ImapMessageSet, section: str, offset: int, length: int) -> ImapCommand:
        _require(section, "section")
        if not re.fullmatch(r"[A-Za-z0-9.\[\]() _-]*", section):
            raise ValueError("not a body section")
        return ImapCommand(f"{_prefixed(message_set, 'FETCH')} BODY.PEEK[{section}]<{int(offset)}.{int(length)}>")

    @staticmethod
    def store(
        message_set: ImapMessageSet,
        operation: ImapFlagOperation,
        flags=ImapMessageFlags.NONE,
        keywords: Sequence[str] | None = None,
        silent: bool = False,
    ) -> ImapCommand:
        if isinstance(flags, (list, tuple)):  # Store(set, op, ["$Junk"], silent=...) : keywords only
            flags, keywords = ImapMessageFlags.NONE, flags
        items = [name for flag, name in _FLAG_NAMES if ImapMessageFlags(flags) & flag]
        items += [_keyword(k) for k in (keywords or ()) if k]
        return ImapCommand(
            f"{_prefixed(message_set, 'STORE')} {operation.value}{'.SILENT' if silent else ''} ({' '.join(items)})"
        )

    @staticmethod
    def copy(message_set: ImapMessageSet, destination: str) -> ImapCommand:
        return _Builder().add(_prefixed(message_set, "COPY") + " ").mailbox(destination).build()

    @staticmethod
    def move(message_set: ImapMessageSet, destination: str) -> ImapCommand:
        return _Builder().add(_prefixed(message_set, "MOVE") + " ").mailbox(destination).build()

    @staticmethod
    def status(mailbox: str, items: ImapStatusItems) -> ImapCommand:
        items = ImapStatusItems(items)
        names = (
            (ImapStatusItems.MESSAGES, "MESSAGES"),
            (ImapStatusItems.RECENT, "RECENT"),
            (ImapStatusItems.UNSEEN, "UNSEEN"),
            (ImapStatusItems.UID_NEXT, "UIDNEXT"),
            (ImapStatusItems.UID_VALIDITY, "UIDVALIDITY"),
        )
        text = " ".join(name for flag, name in names if items & flag) or "MESSAGES"
        return _Builder().add("STATUS ").mailbox(mailbox).add(f" ({text})").build()

    @staticmethod
    def search(criteria: ImapSearchCriteria) -> ImapCommand:
        return ImapCommandFormatter._search("SEARCH", criteria)

    @staticmethod
    def uid_search(criteria: ImapSearchCriteria) -> ImapCommand:
        return ImapCommandFormatter._search("UID SEARCH", criteria)

    @staticmethod
    def _search(verb: str, criteria: ImapSearchCriteria) -> ImapCommand:
        _require(criteria, "criteria")
        charset = "CHARSET UTF-8 " if criteria.needs_utf8_charset else ""
        return ImapCommand(f"{verb} {charset}{criteria.to_command_string()}", criteria.literals)


_MONTHS = ("Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec")


def _imap_date(value: date | datetime) -> str:
    return f"{value.day:02d}-{_MONTHS[value.month - 1]}-{value.year:04d}"


@dataclass(frozen=True)
class ImapSearchCriteria:
    """An immutable SEARCH expression. A term is a tuple of text pieces and ``bytes`` literals; the text of a literal is ``{n}``."""

    terms: tuple[tuple[str | bytes, ...], ...] = ()

    @classmethod
    def create(cls) -> ImapSearchCriteria:
        return cls()

    def _add(self, *pieces: str | bytes) -> ImapSearchCriteria:
        return ImapSearchCriteria(self.terms + (tuple(pieces),))

    @staticmethod
    def _quote(value) -> str | bytes:
        _require(value, "value")
        text = str(value)
        if _printable_ascii(text):
            return '"' + text.replace("\\", "\\\\").replace('"', '\\"') + '"'
        return text.encode("utf-8")

    def _keyed(self, key: str, *values) -> ImapSearchCriteria:
        pieces: list[str | bytes] = [key]
        for value in values:
            pieces.append(" ")
            pieces.append(self._quote(value))
        return self._add(*pieces)

    @property
    def literals(self) -> tuple[bytes, ...]:
        return tuple(p for term in self.terms for p in term if isinstance(p, bytes))

    @property
    def needs_utf8_charset(self) -> bool:
        return any(
            not p.isascii()
            for p in (x.decode("utf-8") if isinstance(x, bytes) else x for term in self.terms for x in term)
        )

    @staticmethod
    def _render(term: tuple[str | bytes, ...]) -> str:
        return "".join("{%d}" % len(p) if isinstance(p, bytes) else p for p in term)

    def to_command_string(self) -> str:
        return " ".join(self._render(t) for t in self.terms) or "ALL"

    def parts(self) -> list[str | bytes]:
        """The expression as text pieces and literals in order, for a client that sends each literal after a continuation."""
        out: list[str | bytes] = []
        for index, term in enumerate(self.terms):
            if index:
                out.append(" ")
            out.extend(term)
        return out or ["ALL"]

    @staticmethod
    def and_(a: ImapSearchCriteria, b: ImapSearchCriteria) -> ImapSearchCriteria:
        _require(a, "a")
        _require(b, "b")
        return ImapSearchCriteria(a.terms + b.terms)

    @staticmethod
    def _wrapped(criteria: ImapSearchCriteria) -> tuple[str | bytes, ...]:
        pieces: list[str | bytes] = []
        for index, term in enumerate(criteria.terms):
            if index:
                pieces.append(" ")
            pieces.extend(term)
        if not pieces:
            pieces = ["ALL"]
        return ("(", *pieces, ")") if len(criteria.terms) > 1 else tuple(pieces)

    @staticmethod
    def or_(a: ImapSearchCriteria, b: ImapSearchCriteria) -> ImapSearchCriteria:
        _require(a, "a")
        _require(b, "b")
        return ImapSearchCriteria(
            ((("OR ",) + ImapSearchCriteria._wrapped(a) + (" ",) + ImapSearchCriteria._wrapped(b)),)
        )

    @staticmethod
    def not_(a: ImapSearchCriteria) -> ImapSearchCriteria:
        _require(a, "a")
        return ImapSearchCriteria((("NOT ",) + ImapSearchCriteria._wrapped(a),))

    def all(self):
        return self._add("ALL")

    def from_item(self, v):
        return self._keyed("FROM", v)

    def to(self, v):
        return self._keyed("TO", v)

    def cc(self, v):
        return self._keyed("CC", v)

    def bcc(self, v):
        return self._keyed("BCC", v)

    def subject(self, v):
        return self._keyed("SUBJECT", v)

    def body(self, v):
        return self._keyed("BODY", v)

    def text(self, v):
        return self._keyed("TEXT", v)

    def header(self, name, value):
        return self._keyed("HEADER", name, value)

    def _date(self, key, value):
        _require(value, "date")
        return self._add(f"{key} {_imap_date(value)}")

    def since(self, v):
        return self._date("SINCE", v)

    def before(self, v):
        return self._date("BEFORE", v)

    def on(self, v):
        return self._date("ON", v)

    def sent_since(self, v):
        return self._date("SENTSINCE", v)

    def sent_before(self, v):
        return self._date("SENTBEFORE", v)

    def sent_on(self, v):
        return self._date("SENTON", v)

    def keyword(self, v):
        return self._add(f"KEYWORD {_keyword(v)}")

    def unkeyword(self, v):
        return self._add(f"UNKEYWORD {_keyword(v)}")

    def larger(self, v):
        return self._add(f"LARGER {int(v)}")

    def smaller(self, v):
        return self._add(f"SMALLER {int(v)}")

    def uid(self, message_set):
        _require(message_set, "message_set")
        return self._add(f"UID {message_set.to_command_string()}")

    def seen(self):
        return self._add("SEEN")

    def unseen(self):
        return self._add("UNSEEN")

    def answered(self):
        return self._add("ANSWERED")

    def unanswered(self):
        return self._add("UNANSWERED")

    def flagged(self):
        return self._add("FLAGGED")

    def unflagged(self):
        return self._add("UNFLAGGED")

    def deleted(self):
        return self._add("DELETED")

    def undeleted(self):
        return self._add("UNDELETED")

    def draft(self):
        return self._add("DRAFT")

    def new(self):
        return self._add("NEW")

    def old(self):
        return self._add("OLD")

    def recent(self):
        return self._add("RECENT")


ModifiedUtf7 = type(
    "ModifiedUtf7", (), {"Encode": staticmethod(encode_modified_utf7), "Decode": staticmethod(decode_modified_utf7)}
)
__all__ = [
    "ModifiedUtf7",
    "encode_modified_utf7",
    "decode_modified_utf7",
    "ImapMessageSet",
    "ImapCommand",
    "ImapCommandFormatter",
    "ImapSearchCriteria",
    "ImapFetchOptions",
    "ImapFolderFlags",
    "ImapMessageFlags",
    "ImapFlagOperation",
    "ImapStatusItems",
]
