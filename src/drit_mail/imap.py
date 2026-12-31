"""IMAP4rev1 client (RFC 3501, 2177, 2595, 7162): a real connection with ``ImapClient.connect``, or an in-memory list of messages."""

from __future__ import annotations

import base64
import binascii
import re
import socket
import ssl
import time
from collections.abc import Iterable, Iterator, Sequence
from dataclasses import dataclass, field, replace
from datetime import datetime
from typing import TYPE_CHECKING, Any

from drit_mail._imap_protocol import (
    ImapCommandFormatter,
    ImapFetchOptions,
    ImapFolderFlags,
    ImapMessageFlags,
    ImapMessageSet,
    ImapSearchCriteria,
    decode_modified_utf7,
    encode_modified_utf7,
)
from drit_mail._sasl import SaslError, SaslMechanism, SaslSession, select_mechanism, token_mechanism
from drit_mail.errors import DritMailError
from drit_mail.transport import LineTransport, Proxy, SslMode, TransportError

if TYPE_CHECKING:
    from drit_mail.mime import MimeMessage


class ImapError(DritMailError, RuntimeError):
    """The server answered NO or BAD, said BYE, or the dialogue broke (``code`` holds a response code such as ``AUTHENTICATIONFAILED``)."""

    def __init__(self, message: str, code: str = "") -> None:
        super().__init__(message)
        self.code = code


class ImapMailboxNotSelectedError(ImapError):
    """A command that works on the selected mailbox was given before SELECT or EXAMINE."""


@dataclass(frozen=True)
class ImapFetchedMessage:
    uid: int
    data: bytes


@dataclass(frozen=True)
class ImapMailboxStatus:
    """What SELECT or EXAMINE told about the mailbox."""

    exists: int = 0
    recent: int = 0
    uid_validity: int = 0
    uid_next: int = 0
    flags: tuple[str, ...] = ()
    read_only: bool = False
    first_unseen: int | None = None
    highest_modseq: int | None = None  # of a mailbox that keeps modification sequences (CONDSTORE)
    vanished: tuple[int, ...] = ()  # SELECT with QRESYNC: the UIDs expunged since the given state ...
    changed: tuple[ImapMessageInfo, ...] = ()  # ... and the messages whose flags changed since then


@dataclass(frozen=True)
class ImapServerCapabilities:
    """The words of a CAPABILITY response (upper case) and what they mean."""

    all: tuple[str, ...] = ()

    @classmethod
    def parse(cls, text: str | None) -> ImapServerCapabilities:
        return cls(tuple(word.upper() for word in (text or "").split()))

    def _has(self, word: str) -> bool:
        return word in self.all

    supports_imap4rev1 = property(lambda self: self._has("IMAP4REV1"))
    supports_imap4rev2 = property(lambda self: self._has("IMAP4REV2"))
    supports_starttls = property(lambda self: self._has("STARTTLS"))
    supports_idle = property(lambda self: self._has("IDLE"))
    supports_move = property(lambda self: self._has("MOVE"))
    supports_children = property(lambda self: self._has("CHILDREN"))
    supports_namespace = property(lambda self: self._has("NAMESPACE"))
    supports_uidplus = property(lambda self: self._has("UIDPLUS"))
    supports_condstore = property(lambda self: self._has("CONDSTORE") or self._has("QRESYNC"))
    supports_qresync = property(lambda self: self._has("QRESYNC"))

    @property
    def sasl_mechanisms(self) -> tuple[str, ...]:
        return tuple(word[5:] for word in self.all if word.startswith("AUTH="))


_SYSTEM_FLAGS = {
    "\\SEEN": ImapMessageFlags.SEEN,
    "\\ANSWERED": ImapMessageFlags.ANSWERED,
    "\\FLAGGED": ImapMessageFlags.FLAGGED,
    "\\DELETED": ImapMessageFlags.DELETED,
    "\\DRAFT": ImapMessageFlags.DRAFT,
    "\\RECENT": ImapMessageFlags.RECENT,
}


@dataclass(frozen=True)
class ImapMessageInfo:
    """What FETCH told about one message without its body."""

    sequence_number: int
    uid: int | None = None
    flags: tuple[str, ...] = ()
    size: int | None = None
    internal_date: str | None = None
    envelope: tuple[Any, ...] = ()
    modseq: int | None = None

    @property
    def system_flags(self) -> ImapMessageFlags:
        result = ImapMessageFlags.NONE
        for flag in self.flags:
            result |= _SYSTEM_FLAGS.get(flag.upper(), ImapMessageFlags.NONE)
        return result

    @property
    def keywords(self) -> tuple[str, ...]:
        return tuple(flag for flag in self.flags if not flag.startswith("\\"))


@dataclass(frozen=True)
class ImapFolderStatus:
    """The answer to STATUS; an item that was not asked for is ``None``."""

    messages: int | None = None
    recent: int | None = None
    unseen: int | None = None
    uid_next: int | None = None
    uid_validity: int | None = None
    highest_modseq: int | None = None


@dataclass(frozen=True)
class ImapChanges:
    """What happened since a modification sequence: messages with new flags (or new), and UIDs that are gone (QRESYNC only)."""

    changed: tuple[ImapMessageInfo, ...] = ()
    vanished: tuple[int, ...] = ()

    @property
    def highest_modseq(self) -> int | None:
        return max((info.modseq for info in self.changed if info.modseq is not None), default=None)


#: a server that names more messages than this in one set is not believed
_MAX_SET_SIZE = 10_000_000


def _expand_set(text: str) -> tuple[int, ...]:
    """The numbers of a sequence set such as ``41,43:45``."""
    result: list[int] = []
    for part in str(text).split(","):
        first, _, last = part.partition(":")
        if not first.isdigit() or (last and not last.isdigit()):
            raise ImapError(f"not a sequence set: {text[:60]!r}")
        low, high = sorted((int(first), int(last or first)))
        if high - low + len(result) >= _MAX_SET_SIZE:
            raise ImapError("the server named too many messages")
        result.extend(range(low, high + 1))
    return tuple(result)


def _info_of(item: list[Any]) -> ImapMessageInfo | None:
    """``n FETCH (...)`` as an ``ImapMessageInfo``; None for any other response."""
    if len(item) < 3 or str(item[1]).upper() != "FETCH" or not isinstance(item[2], list):
        return None
    fields = {str(key).upper(): data for key, data in zip(item[2][0::2], item[2][1::2], strict=False)}
    flags = fields.get("FLAGS")
    size = fields.get("RFC822.SIZE")
    date = fields.get("INTERNALDATE")
    envelope = fields.get("ENVELOPE")
    modseq = fields.get("MODSEQ")
    return ImapMessageInfo(
        int(item[0]),
        int(fields["UID"]) if "UID" in fields else None,
        tuple(str(flag) for flag in flags) if isinstance(flags, list) else (),
        int(size) if size is not None else None,
        str(date) if date is not None else None,
        tuple(envelope) if isinstance(envelope, list) else (),
        int(modseq[0]) if isinstance(modseq, list) and modseq else None,
    )


def _one_per_message(items: Iterable[list[Any]]) -> list[ImapMessageInfo]:
    """The FETCH responses of a reply, one for each message.

    A server may report new flags on its own while it answers (RFC 3501 7.4.2), so a message can come twice, once without a UID.
    The response with the higher modification sequence is the later state; what only the other one told is kept.
    """
    found: dict[int, ImapMessageInfo] = {}
    for item in items:
        if (info := _info_of(item)) is None:
            continue
        old = found.get(info.sequence_number)
        if old is not None:
            newer, older = (info, old) if (info.modseq or 0) >= (old.modseq or 0) else (old, info)
            info = replace(
                newer,
                uid=newer.uid if newer.uid is not None else older.uid,
                size=newer.size if newer.size is not None else older.size,
                internal_date=newer.internal_date or older.internal_date,
                envelope=newer.envelope or older.envelope,
                modseq=newer.modseq if newer.modseq is not None else older.modseq,
            )
        found[info.sequence_number] = info
    return list(found.values())


def _vanished_of(item: list[Any]) -> tuple[int, ...]:
    """The UIDs of ``VANISHED [(EARLIER)] set``; empty for any other response."""
    if len(item) >= 2 and str(item[0]).upper() == "VANISHED":
        return _expand_set(item[-1])
    return ()


_FOLDER_FLAGS = {
    "\\MARKED": ImapFolderFlags.MARKED,
    "\\UNMARKED": ImapFolderFlags.UNMARKED,
    "\\NOSELECT": ImapFolderFlags.NOSELECT,
    "\\HASCHILDREN": ImapFolderFlags.HAS_CHILDREN,
    "\\HASNOCHILDREN": ImapFolderFlags.HAS_NO_CHILDREN,
}


@dataclass(frozen=True)
class ImapFolderInfo:
    name: str
    delimiter: str | None
    flags: tuple[str, ...] = ()

    @property
    def system_flags(self) -> ImapFolderFlags:
        result = ImapFolderFlags.INBOX if self.name.upper() == "INBOX" else ImapFolderFlags.NONE
        for flag in self.flags:
            result |= _FOLDER_FLAGS.get(flag.upper(), ImapFolderFlags.NONE)
        return result


@dataclass
class _Reply:
    status: str = ""  # OK, NO or BAD (the tagged line)
    text: str = ""
    untagged: list[list[Any]] = field(default_factory=list)  # each: the tokens of one untagged response


class _Literal(bytes):
    """A value that goes to the server as a literal (``{n}`` and the bytes), for text that a quoted string cannot hold."""


_PLACEHOLDER = "\x00{}\x00"
_ATOM_END = " ()\r\n"


def _quote(value: str) -> str | _Literal:
    """An astring for a command: quoted when it is plain ASCII, a literal otherwise (so no value can add to the command)."""
    if "\x00" in value:
        raise ValueError("an IMAP argument cannot contain a NUL")
    if any(ord(c) < 0x20 or ord(c) > 0x7E for c in value):
        return _Literal(value.encode("utf-8"))
    return '"' + value.replace("\\", "\\\\").replace('"', '\\"') + '"'


def _astr(value: str) -> str | _Literal:
    """An atom when the value is one, otherwise what ``_quote`` makes of it."""
    if value and all(0x20 < ord(c) < 0x7F and c not in '(){ %*"\\]' for c in value):
        return value
    return _quote(value)


def _mailbox(name: str) -> str | _Literal:
    return _astr(encode_modified_utf7(name))


class _Tokens:
    """The tokens of one response line: atoms and numbers as ``str``, quoted strings as ``str``, literals as ``bytes``, lists, ``None`` for NIL."""

    def __init__(self, text: str, literals: list[bytes]) -> None:
        self.text = text
        self.literals = literals
        self.index = 0

    def parse_all(self) -> list[Any]:
        items: list[Any] = []
        while True:
            self._skip_space()
            if self.index >= len(self.text):
                return items
            items.append(self._value())

    def _skip_space(self) -> None:
        while self.index < len(self.text) and self.text[self.index] == " ":
            self.index += 1

    def _value(self) -> Any:
        char = self.text[self.index]
        if char == "(":
            self.index += 1
            items: list[Any] = []
            while True:
                self._skip_space()
                if self.index >= len(self.text):
                    raise ImapError("unbalanced parenthesis in a server response")
                if self.text[self.index] == ")":
                    self.index += 1
                    return items
                items.append(self._value())
        if char == '"':
            self.index += 1
            out: list[str] = []
            while self.index < len(self.text):
                char = self.text[self.index]
                self.index += 1
                if char == "\\" and self.index < len(self.text):
                    out.append(self.text[self.index])
                    self.index += 1
                elif char == '"':
                    return "".join(out)
                else:
                    out.append(char)
            raise ImapError("unterminated quoted string in a server response")
        if char == "\x00":
            end = self.text.index("\x00", self.index + 1)
            number = int(self.text[self.index + 1 : end])
            self.index = end + 1
            return self.literals[number]
        start = self.index
        depth = 0
        while self.index < len(self.text):
            char = self.text[self.index]
            if char == "[":
                depth += 1
            elif char == "]":
                depth = max(0, depth - 1)
            elif depth == 0 and char in _ATOM_END:
                break
            self.index += 1
        atom = self.text[start : self.index]
        return None if atom.upper() == "NIL" else atom


class ImapClient:
    """A connection to an IMAP server; create it with :meth:`connect`."""

    def __init__(self) -> None:
        self._disposed = False
        self._link: LineTransport | None = None
        self.capabilities: set[str] = set()
        self.mailbox = ImapMailboxStatus()
        self._tag = 0
        self._allow_plaintext_auth = False
        self._logged_in = False
        self._selected = False
        self.enabled: set[str] = set()

    # -- connection ---------------------------------------------------------------------------------------------------------

    @classmethod
    def connect(
        cls,
        host: str,
        port: int | None = None,
        *,
        ssl_mode: SslMode | str = SslMode.IMPLICIT,
        timeout: float | None = 30.0,
        ssl_context: ssl.SSLContext | None = None,
        allow_plaintext_auth: bool = False,
        sock: socket.socket | None = None,
        proxy: Proxy | str | None = None,
    ) -> ImapClient:
        """Connect, read the greeting and (``STARTTLS``) upgrade; the upgrade fails when the server does not offer it."""
        mode = SslMode.coerce(ssl_mode)
        client = cls()
        client._allow_plaintext_auth = allow_plaintext_auth
        try:
            client._link = LineTransport(
                host,
                port or {SslMode.IMPLICIT: 993, SslMode.STARTTLS: 143, SslMode.NONE: 143}[mode],
                ssl_mode=mode,
                timeout=timeout,
                ssl_context=ssl_context,
                sock=sock,
                proxy=proxy,
            )
        except OSError as exc:
            raise ImapError(f"cannot connect to {host}: {exc}") from exc
        try:
            greeting = client._read_response()[0]
            if greeting[:1] != ["*"] or str(greeting[1]).upper() not in {"OK", "PREAUTH"}:
                raise ImapError("the server refused the connection: " + " ".join(str(x) for x in greeting))
            client._logged_in = str(greeting[1]).upper() == "PREAUTH"
            client.refresh_capabilities()
            if mode is SslMode.STARTTLS:
                client.starttls()
        except BaseException:
            client.dispose()
            raise
        return client

    @property
    def server_capabilities(self) -> ImapServerCapabilities:
        return ImapServerCapabilities(tuple(sorted(self.capabilities)))

    def _require_selected(self) -> None:
        if not self._selected:
            raise ImapMailboxNotSelectedError("no mailbox is selected")

    @property
    def is_encrypted(self) -> bool:
        return bool(self._link and self._link.tls_active)

    def _transport(self) -> LineTransport:
        if self._link is None:
            raise ImapError("the client has no connection")
        return self._link

    def _read_response(self, *, keep_on_timeout: bool = False) -> list[list[Any]]:
        """One response (a line and the literals in it) as ``[tokens]``; a continuation request is ``["+", text]``."""
        link = self._transport()
        parts: list[str] = []
        literals: list[bytes] = []
        try:
            while True:
                line = link.read_line().decode("latin-1")
                if "\x00" in line:
                    raise ImapError("the server sent a NUL")
                match = re.search(r"\{(\d+)\+?\}$", line)
                if match is None:
                    parts.append(line)
                    break
                parts.append(line[: match.start()] + _PLACEHOLDER.format(len(literals)))
                literals.append(link.read_exact(int(match.group(1))))
        except TimeoutError:
            if keep_on_timeout:
                raise
            self._drop()
            raise ImapError("the connection timed out") from None
        except TransportError as exc:
            self._drop()
            raise ImapError(f"the connection failed: {exc}") from exc
        text = "".join(parts)
        if text.startswith("+"):
            return [["+", text[1:].strip()]]
        status = re.match(r"(\*|\S+) (OK|NO|BAD|BYE|PREAUTH)(?: (.*))?$", text, re.IGNORECASE)
        if status:  # free text: it is not parsed (it may hold an unbalanced bracket or quote)
            return [[status.group(1), status.group(2).upper(), status.group(3) or ""]]
        return [_Tokens(text, literals).parse_all()]

    def _drop(self) -> None:
        if self._link is not None:
            self._link.close()
            self._link = None

    def _run(self, *parts: str | _Literal) -> _Reply:
        """Send ``tag + parts`` (a literal waits for the server's go-ahead) and read until the tagged status."""
        link = self._transport()
        self._tag += 1
        tag = f"A{self._tag:04d}"
        outgoing: list[str | _Literal] = [tag + " "]
        for part in parts:
            outgoing.append(part)
        buffer = bytearray()
        for part in outgoing:
            if isinstance(part, _Literal):
                buffer += b"{%d}\r\n" % len(part)
                link.write(bytes(buffer))
                buffer.clear()
                reply = self._read_response()[0]
                if reply[0] != "+":
                    self._drain(tag, reply)  # the server refused the command before the literal
                    raise ImapError("the server refused the command: " + " ".join(str(x) for x in reply))
                buffer += bytes(part)
            else:
                if "\r" in part or "\n" in part:
                    raise ValueError("an IMAP command cannot contain a line break")
                buffer += part.encode("ascii") if part.isascii() else part.encode("utf-8")
        link.write(bytes(buffer) + b"\r\n")
        return self._collect(tag)

    def _drain(self, tag: str, first: list[Any]) -> None:
        item = first
        while not (item and item[0] == tag):
            item = self._read_response()[0]

    def _collect(self, tag: str) -> _Reply:
        result = _Reply()
        while True:
            tokens = self._read_response()[0]
            if not tokens:
                continue
            if tokens[0] == tag:
                result.status = str(tokens[1]).upper() if len(tokens) > 1 else ""
                result.text = " ".join(str(x) for x in tokens[2:])
                if result.status != "OK":
                    code = re.match(r"\[([A-Za-z-]+)", result.text)
                    raise ImapError(f"{result.status}: {result.text}", code.group(1).upper() if code else "")
                return result
            if tokens[0] == "*":
                rest = tokens[1:]
                if rest and str(rest[0]).upper() == "BYE":
                    self._drop()
                    raise ImapError("the server closed the connection: " + " ".join(str(x) for x in rest[1:]))
                result.untagged.append(rest)
            elif tokens[0] == "+":
                continue

    # -- session ------------------------------------------------------------------------------------------------------------

    def refresh_capabilities(self) -> set[str]:
        reply = self._run("CAPABILITY")
        self.capabilities = set()
        for item in reply.untagged:
            if item and str(item[0]).upper() == "CAPABILITY":
                self.capabilities = {str(x).upper() for x in item[1:]}
        return self.capabilities

    def starttls(self) -> None:
        if self.is_encrypted:
            return
        if "STARTTLS" not in self.capabilities:
            raise ImapError("the server does not offer STARTTLS; the connection is not encrypted")
        self._run("STARTTLS")
        try:
            self._transport().start_tls()
        except (ssl.SSLError, OSError) as exc:
            self._drop()
            raise ImapError(f"the TLS handshake failed: {exc}") from exc
        self.refresh_capabilities()

    def _require_secure(self) -> None:
        if not (self.is_encrypted or self._allow_plaintext_auth):
            raise ImapError("refusing to send credentials over a connection that is not encrypted")

    def login(self, user: str, password: str) -> None:
        self._require_secure()
        if "LOGINDISABLED" in self.capabilities:
            raise ImapError("the server disabled LOGIN for this connection")
        self._run("LOGIN ", _astr(user), " ", _astr(password))
        self._logged_in = True
        self.refresh_capabilities()

    def authenticate(self, user: str, secret: str, mechanism: SaslMechanism | str = SaslMechanism.AUTO) -> None:
        """AUTHENTICATE. ``secret`` is the password, or the access token for XOAUTH2 and OAUTHBEARER.

        ``AUTO`` takes SCRAM-SHA-256, SCRAM-SHA-1, CRAM-MD5, PLAIN or LOGIN in that order, from what the server offers (PLAIN when it
        names no mechanism). A mechanism that sends the password in clear text is refused over a connection that is not encrypted
        unless ``allow_plaintext_auth`` was given.
        """
        try:
            chosen = SaslMechanism.coerce(mechanism)
        except SaslError as exc:
            raise ValueError(f"AUTHENTICATE {mechanism} is not supported by this client") from exc
        if chosen is SaslMechanism.AUTO:
            offered = self.server_capabilities.sasl_mechanisms
            if offered:
                try:
                    chosen = select_mechanism(
                        offered,
                        encrypted=self.is_encrypted,
                        require_encryption=not self._allow_plaintext_auth,
                        token_available=False,
                    )
                except SaslError as exc:
                    raise ImapError(str(exc)) from exc
            else:
                chosen = SaslMechanism.PLAIN
        if chosen.sends_password_in_clear:
            self._require_secure()
        try:
            self._exchange(SaslSession(chosen, user, secret, host=self._transport().host, port=self._transport().port))
        except SaslError as exc:
            raise ImapError(str(exc), "AUTHENTICATIONFAILED") from exc
        self._logged_in = True
        self.refresh_capabilities()

    def authenticate_oauth2(self, user: str, token: str) -> None:
        self.authenticate(user, token, token_mechanism(self.server_capabilities.sasl_mechanisms))

    def _exchange(self, session: SaslSession) -> None:
        """AUTHENTICATE and the challenges that follow (RFC 3501 6.2.2, with the initial response of RFC 4959)."""
        link = self._transport()
        initial = session.initial
        inline = initial is not None and "SASL-IR" in self.capabilities
        pending = None if inline else initial
        self._tag += 1
        tag = f"A{self._tag:04d}"
        command = f"{tag} AUTHENTICATE {session.mechanism.value}"
        if inline and initial is not None:
            command += " " + base64.b64encode(initial).decode("ascii")
        link.write(command.encode("ascii") + b"\r\n")
        while True:
            answer = self._read_response()[0]
            if answer and answer[0] == "+":
                if pending is not None:  # the server's go-ahead for the first message
                    response, pending = pending, None
                else:
                    try:
                        response = session.respond(base64.b64decode(str(answer[1]), validate=True))
                    except (SaslError, binascii.Error, ValueError) as exc:
                        link.write(b"*\r\n")  # cancel the exchange
                        self._drain(tag, answer)
                        if isinstance(exc, SaslError):
                            raise
                        raise SaslError(f"the {session.mechanism.value} challenge is not base64") from None
                link.write(base64.b64encode(response) + b"\r\n")
            elif answer and answer[0] == tag:
                if str(answer[1]).upper() != "OK":
                    text = " ".join(str(x) for x in answer[1:])
                    code = re.search(r"\[([A-Za-z-]+)", text)
                    raise ImapError(text, code.group(1).upper() if code else "")
                if pending is not None:
                    raise SaslError("the server did not ask for the credentials")
                session.complete()
                return

    def enable(self, *names: str) -> tuple[str, ...]:
        """ENABLE (RFC 5161); the extensions that the server says it switched on."""
        if not all(re.fullmatch(r"[A-Za-z0-9=.-]+", name) for name in names) or not names:
            raise ValueError("not an IMAP capability name")
        reply = self._run("ENABLE " + " ".join(names))
        done = tuple(
            str(x).upper() for item in reply.untagged if item and str(item[0]).upper() == "ENABLED" for x in item[1:]
        )
        self.enabled.update(done)
        return done

    def noop(self) -> None:
        self._events(self._run("NOOP"))

    def logout(self) -> None:
        if self._link is not None:
            try:
                self._run("LOGOUT")
            except (ImapError, OSError):
                pass
        self._drop()
        self._disposed = True

    # -- mailboxes ----------------------------------------------------------------------------------------------------------

    def _events(self, reply: _Reply) -> None:
        for item in reply.untagged:
            if len(item) >= 2 and str(item[1]).upper() == "EXISTS":
                self.mailbox = replace(self.mailbox, exists=int(item[0]))
            elif gone := _vanished_of(item):
                self.mailbox = replace(self.mailbox, exists=max(0, self.mailbox.exists - len(gone)))

    def select(
        self,
        mailbox: str = "INBOX",
        *,
        read_only: bool = False,
        condstore: bool = False,
        qresync: tuple[int, int] | None = None,
        known_uids: str | None = None,
    ) -> ImapMailboxStatus:
        """SELECT or EXAMINE.

        ``condstore`` asks for modification sequences (``highest_modseq``). ``qresync`` is ``(uid_validity, highest_modseq)`` from
        an earlier session: the server answers with what changed (``changed``) and what is gone (``vanished``) since, when the UID
        validity still holds; ``known_uids`` narrows the answer to the UIDs the caller has (RFC 7162 3.2.5).
        """
        parameter = ""
        if qresync is not None:
            if "QRESYNC" not in self.capabilities:
                raise ImapError("the server does not offer QRESYNC")
            if known_uids is not None and not re.fullmatch(r"[0-9:,]+", known_uids):
                raise ValueError("not a set of UIDs")
            if "QRESYNC" not in self.enabled:
                self.enable("QRESYNC")
            known = "" if known_uids is None else f" {known_uids}"
            parameter = f" (QRESYNC ({int(qresync[0])} {int(qresync[1])}{known}))"
        elif condstore:
            if not self.server_capabilities.supports_condstore:
                raise ImapError("the server does not offer CONDSTORE")
            parameter = " (CONDSTORE)"
        self._selected = False
        command = ["EXAMINE " if read_only else "SELECT ", _mailbox(mailbox)]
        reply = self._run(*command, *([parameter] if parameter else []))
        exists = recent = uid_validity = uid_next = 0
        first_unseen: int | None = None
        highest_modseq: int | None = None
        flags: tuple[str, ...] = ()
        vanished: list[int] = []
        for item in reply.untagged:
            if len(item) >= 2 and str(item[1]).upper() == "EXISTS":
                exists = int(item[0])
            elif len(item) >= 2 and str(item[1]).upper() == "RECENT":
                recent = int(item[0])
            elif item and str(item[0]).upper() == "FLAGS" and len(item) > 1 and isinstance(item[1], list):
                flags = tuple(str(x) for x in item[1])
            elif item and str(item[0]).upper() == "OK" and len(item) > 1:
                code = " ".join(str(x) for x in item[1:])
                values = dict(re.findall(r"\[(UNSEEN|UIDVALIDITY|UIDNEXT|HIGHESTMODSEQ) (\d+)\]", code))
                first_unseen = int(values["UNSEEN"]) if "UNSEEN" in values else first_unseen
                uid_validity = int(values.get("UIDVALIDITY", uid_validity))
                uid_next = int(values.get("UIDNEXT", uid_next))
                highest_modseq = int(values["HIGHESTMODSEQ"]) if "HIGHESTMODSEQ" in values else highest_modseq
            else:
                vanished.extend(_vanished_of(item))
        changed = [info for info in _one_per_message(reply.untagged) if info.uid is not None]
        self.mailbox = ImapMailboxStatus(
            exists,
            recent,
            uid_validity,
            uid_next,
            flags,
            read_only or "[READ-ONLY]" in reply.text.upper(),
            first_unseen,
            highest_modseq,
            tuple(vanished),
            tuple(changed),
        )
        self._selected = True
        return self.mailbox

    def changes_since(self, modseq: int, message_set: str = "1:*") -> ImapChanges:
        """The messages (by UID) of the selected mailbox that changed after ``modseq`` (UID FETCH ... CHANGEDSINCE, RFC 7162).

        Expunged messages are reported only after ``enable("QRESYNC")`` (or a SELECT with ``qresync``).
        """
        self._require_selected()
        if not self.server_capabilities.supports_condstore:
            raise ImapError("the server does not offer CONDSTORE")
        if not re.fullmatch(r"[0-9*:,]+", message_set):
            raise ValueError("not an IMAP message set")
        vanished = " VANISHED" if "QRESYNC" in self.enabled else ""
        reply = self._run(f"UID FETCH {message_set} (UID FLAGS) (CHANGEDSINCE {int(modseq)}{vanished})")
        # ``n:*`` always names the last message, changed or not
        changed = [
            info
            for info in _one_per_message(reply.untagged)
            if info.uid is not None and (info.modseq is None or info.modseq > modseq)
        ]
        gone = [uid for item in reply.untagged for uid in _vanished_of(item)]
        return ImapChanges(tuple(changed), tuple(gone))

    def list_folders(self, reference: str = "", pattern: str = "*") -> list[ImapFolderInfo]:
        return self._list("LIST", reference, pattern)

    def list_subscribed_folders(self, reference: str = "", pattern: str = "*") -> list[ImapFolderInfo]:
        return self._list("LSUB", reference, pattern)

    def _list(self, verb: str, reference: str, pattern: str) -> list[ImapFolderInfo]:
        reply = self._run(verb + " ", _mailbox(reference), " ", _quote(encode_modified_utf7(pattern)))
        folders: list[ImapFolderInfo] = []
        for item in reply.untagged:
            if item and str(item[0]).upper() == verb and len(item) >= 4:
                name = item[3].decode("utf-8", "replace") if isinstance(item[3], bytes) else str(item[3])
                try:
                    name = decode_modified_utf7(name)
                except ValueError:
                    pass
                folders.append(
                    ImapFolderInfo(name, item[2], tuple(str(f) for f in item[1]) if isinstance(item[1], list) else ())
                )
        return folders

    def create_folder(self, name: str) -> None:
        self._run("CREATE ", _mailbox(name))

    def delete_folder(self, name: str) -> None:
        self._run("DELETE ", _mailbox(name))

    def rename_folder(self, old: str, new: str) -> None:
        self._run("RENAME ", _mailbox(old), " ", _mailbox(new))

    def subscribe(self, name: str) -> None:
        self._run("SUBSCRIBE ", _mailbox(name))

    def unsubscribe(self, name: str) -> None:
        self._run("UNSUBSCRIBE ", _mailbox(name))

    def folder_status(self, name: str, *items: str) -> ImapFolderStatus:
        """STATUS of a folder; ``items`` are MESSAGES, RECENT, UNSEEN, UIDNEXT and UIDVALIDITY (all of them when none is given)
        and, on a server with CONDSTORE, HIGHESTMODSEQ."""
        wanted = [item.upper() for item in items] or ["MESSAGES", "RECENT", "UNSEEN", "UIDNEXT", "UIDVALIDITY"]
        if not all(
            item in {"MESSAGES", "RECENT", "UNSEEN", "UIDNEXT", "UIDVALIDITY", "HIGHESTMODSEQ"} for item in wanted
        ):
            raise ValueError("not a STATUS item")
        reply = self._run("STATUS ", _mailbox(name), f" ({' '.join(wanted)})")
        values: dict[str, int] = {}
        for item in reply.untagged:
            if item and str(item[0]).upper() == "STATUS" and len(item) >= 3 and isinstance(item[2], list):
                fields = item[2]
                for key, number in zip(fields[0::2], fields[1::2], strict=False):
                    values[str(key).upper()] = int(number)
        return ImapFolderStatus(
            values.get("MESSAGES"),
            values.get("RECENT"),
            values.get("UNSEEN"),
            values.get("UIDNEXT"),
            values.get("UIDVALIDITY"),
            values.get("HIGHESTMODSEQ"),
        )

    def close_mailbox(self) -> None:
        self._run("CLOSE")
        self.mailbox = ImapMailboxStatus()
        self._selected = False

    # -- messages -----------------------------------------------------------------------------------------------------------

    def search(self, criteria: ImapSearchCriteria | str | None = None, *, uid: bool = True) -> list[int]:
        """SEARCH; text outside printable ASCII is sent as UTF-8 literals after ``CHARSET UTF-8`` (RFC 9051 6.4.4)."""
        self._require_selected()
        if criteria is None:
            criteria = ImapSearchCriteria.create()
        elif isinstance(criteria, str):
            if not criteria.isascii() or "\r" in criteria or "\n" in criteria:
                raise ValueError("a search given as text must be plain ASCII on one line; use ImapSearchCriteria")
            parts: list[str | _Literal] = [criteria]
            reply = self._run(("UID " if uid else "") + "SEARCH ", *parts)
            return self._search_numbers(reply)
        parts = [_Literal(p) if isinstance(p, bytes) else p for p in criteria.parts()]
        reply = self._run(
            ("UID " if uid else "") + "SEARCH " + ("CHARSET UTF-8 " if criteria.needs_utf8_charset else ""), *parts
        )
        return self._search_numbers(reply)

    @staticmethod
    def _search_numbers(reply: _Reply) -> list[int]:
        numbers: list[int] = []
        for item in reply.untagged:
            if item and str(item[0]).upper() == "SEARCH":
                numbers.extend(int(x) for x in item[1:] if str(x).isdigit())
        return numbers

    @staticmethod
    def _set_of(message_set: ImapMessageSet | str | None) -> tuple[str, bool]:
        if message_set is None:
            return "1:*", False
        if isinstance(message_set, ImapMessageSet):
            return message_set.value, message_set.is_uid
        return str(message_set), False

    def fetch_messages(
        self, message_set: ImapMessageSet | str | None = None, *, partial: tuple[int, int] | None = None
    ) -> list[ImapFetchedMessage]:
        """The messages of the set (``BODY.PEEK``: they are not marked as read); ``partial`` is (offset, length) of each message."""
        self._ensure_open()
        self._require_selected()
        value, uid = self._set_of(message_set)
        if not re.fullmatch(r"[0-9*:,]+", value):
            raise ValueError("not an IMAP message set")
        section = "BODY.PEEK[]" if partial is None else f"BODY.PEEK[]<{int(partial[0])}.{int(partial[1])}>"
        reply = self._run(("UID " if uid else "") + f"FETCH {value} (UID {section})")
        result: list[ImapFetchedMessage] = []
        for item in reply.untagged:
            if len(item) >= 3 and str(item[1]).upper() == "FETCH" and isinstance(item[2], list):
                fields = item[2]
                uid_value = 0
                body: bytes | None = None
                for key, data in zip(fields[0::2], fields[1::2], strict=False):
                    if str(key).upper() == "UID":
                        uid_value = int(data)
                    elif str(key).upper().startswith("BODY["):
                        body = data if isinstance(data, bytes) else str(data or "").encode("latin-1")
                if body is not None:  # without a body it is only a report of new flags
                    result.append(ImapFetchedMessage(uid_value, body))
        return result

    def fetch_infos(
        self,
        message_set: ImapMessageSet | str | None = None,
        options: ImapFetchOptions = ImapFetchOptions.UID | ImapFetchOptions.FLAGS | ImapFetchOptions.SIZE,
    ) -> list[ImapMessageInfo]:
        """UID, flags, size, internal date and envelope of the messages (the body options are not part of this)."""
        self._require_selected()
        value, uid = self._set_of(message_set)
        if not re.fullmatch(r"[0-9*:,]+", value):
            raise ValueError("not an IMAP message set")
        wanted = ImapFetchOptions(options) & ~(
            ImapFetchOptions.BODY | ImapFetchOptions.HEADERS | ImapFetchOptions.STRUCTURE
        )
        reply = self._run(ImapCommandFormatter.fetch(ImapMessageSet(value, uid), wanted).text)
        return [info for info in _one_per_message(reply.untagged) if info.uid is not None or not uid]

    def fetch_body_part(self, message_set: ImapMessageSet, section: str, offset: int, length: int) -> bytes:
        """Part of one section of a message (``BODY.PEEK[section]<offset.length>``), for example the first kilobyte of part ``1.2``."""
        self._require_selected()
        reply = self._run(ImapCommandFormatter.fetch_body_part(message_set, section, offset, length).text)
        for item in reply.untagged:
            if len(item) >= 3 and str(item[1]).upper() == "FETCH" and isinstance(item[2], list):
                for key, data in zip(item[2][0::2], item[2][1::2], strict=False):
                    if str(key).upper().startswith("BODY["):
                        return data if isinstance(data, bytes) else str(data or "").encode("latin-1")
        return b""

    def search_and_fetch(self, criteria: ImapSearchCriteria) -> list[MimeMessage]:
        """The messages that match, parsed as MIME messages (no match: an empty list)."""
        numbers = self.search(criteria, uid=False)
        if not numbers:
            return []
        from drit_mail.mime import MimeMessage

        return [MimeMessage.parse(data) for data in self.fetch(ImapMessageSet.from_sequence_numbers(numbers))]

    def fetch_message(self, message_set: ImapMessageSet | str) -> MimeMessage:
        """The first message of the set parsed as a MIME message."""
        from drit_mail.mime import MimeMessage

        data = self.fetch(message_set)
        if not data:
            raise ImapError("the server returned no message")
        return MimeMessage.parse(data[0])

    def fetch(
        self, message_set: ImapMessageSet | str | None = None, *, partial: tuple[int, int] | None = None
    ) -> list[bytes]:
        self._ensure_open()
        return [item.data for item in self.fetch_messages(message_set, partial=partial)]

    def store_flags(
        self,
        message_set: ImapMessageSet | str,
        flags: Sequence[str],
        mode: str = "add",
        *,
        silent: bool = True,
        unchanged_since: int | None = None,
    ) -> tuple[int, ...]:
        """Add (``add``), remove (``remove``) or replace (``replace``) system flags and keywords such as ``\\Seen`` on the messages.

        With ``unchanged_since`` (CONDSTORE) a message that changed after that modification sequence is left alone; the result
        names those (UIDs for a UID set, else sequence numbers). It is empty when everything was stored.
        """
        self._require_selected()
        value, uid = self._set_of(message_set)
        if not re.fullmatch(r"[0-9*:,]+", value):
            raise ValueError("not an IMAP message set")
        operation = {"add": "+FLAGS", "remove": "-FLAGS", "replace": "FLAGS"}[mode] + (".SILENT" if silent else "")
        if not all(re.fullmatch(r"\\?[A-Za-z0-9$_.-]+", flag) for flag in flags):
            raise ValueError("not an IMAP flag")
        condition = ""
        if unchanged_since is not None:
            if not self.server_capabilities.supports_condstore:
                raise ImapError("the server does not offer CONDSTORE")
            condition = f" (UNCHANGEDSINCE {int(unchanged_since)})"
        reply = self._run(("UID " if uid else "") + f"STORE {value}{condition} {operation} ({' '.join(flags)})")
        modified = re.search(r"\[MODIFIED ([0-9:,]+)\]", reply.text)
        return _expand_set(modified.group(1)) if modified else ()

    def expunge(self) -> list[int]:
        """Remove the messages flagged ``\\Deleted``; the sequence numbers the server reported, in the order it reported them
        (each is the number at that moment, so removing messages 2 and 3 reports 2 and 2). After ``enable("QRESYNC")`` the server
        reports UIDs instead, and those are returned."""
        self._require_selected()
        reply = self._run("EXPUNGE")
        numbers = [int(item[0]) for item in reply.untagged if len(item) >= 2 and str(item[1]).upper() == "EXPUNGE"]
        return numbers or [uid for item in reply.untagged for uid in _vanished_of(item)]

    def _transfer(self, verb: str, message_set: ImapMessageSet | str, destination: str) -> None:
        self._require_selected()
        value, uid = self._set_of(message_set)
        if not re.fullmatch(r"[0-9*:,]+", value):
            raise ValueError("not an IMAP message set")
        self._run(("UID " if uid else "") + f"{verb} {value} ", _mailbox(destination))

    def copy(self, message_set: ImapMessageSet | str, destination: str) -> None:
        self._transfer("COPY", message_set, destination)

    def move(self, message_set: ImapMessageSet | str, destination: str) -> None:
        """MOVE (RFC 6851); the server has to offer it, otherwise nothing is sent."""
        if "MOVE" not in self.capabilities:
            raise ImapError("the server does not offer MOVE")
        self._transfer("MOVE", message_set, destination)

    def append(self, mailbox: str, raw: bytes, flags: Sequence[str] = (), date: datetime | None = None) -> None:
        """Store a message in a mailbox (APPEND)."""
        if not all(re.fullmatch(r"\\?[A-Za-z0-9$_.-]+", flag) for flag in flags):
            raise ValueError("not an IMAP flag")
        parts: list[str | _Literal] = ["APPEND ", _mailbox(mailbox)]
        if flags:
            parts.append(f" ({' '.join(flags)})")
        if date is not None:
            parts.append(' "' + date.strftime("%d-%b-%Y %H:%M:%S ") + (date.strftime("%z") or "+0000") + '"')
        parts.append(" ")
        parts.append(_Literal(re.sub(rb"\r\n|\r|\n", b"\r\n", raw)))
        self._run(*parts)

    def idle(self, timeout: float | None = None) -> list[str]:
        """Wait up to ``timeout`` seconds (default 60) for the server to report changes and return them, such as ``"3 EXISTS"``."""
        self._ensure_open()
        if "IDLE" not in self.capabilities:
            raise ImapError("the server does not support IDLE")
        self._require_selected()
        link = self._transport()
        self._tag += 1
        tag = f"A{self._tag:04d}"
        link.write(f"{tag} IDLE\r\n".encode("ascii"))
        first = self._read_response()[0]
        if first[0] != "+":
            self._drain(tag, first)
            raise ImapError("the server did not start IDLE: " + " ".join(str(x) for x in first[1:]))
        events: list[str] = []
        previous = link.timeout
        link.set_timeout(60.0 if timeout is None else timeout)
        ended = False
        try:
            while True:
                tokens = self._read_response(keep_on_timeout=True)[0]
                if tokens and tokens[0] == tag:  # the server ended IDLE by itself
                    ended = True
                    if str(tokens[1]).upper() != "OK":
                        raise ImapError(" ".join(str(x) for x in tokens[1:]))
                    break
                events.append(" ".join(str(x) for x in tokens[1:]))
                link.set_timeout(0.2)  # whatever the server pushed together with this event
        except TimeoutError:
            pass  # nothing (more) happened in the time asked for
        finally:
            if self._link is not None:
                self._link.set_timeout(previous)
        if not ended:
            link.write(b"DONE\r\n")
            while True:
                tokens = self._read_response()[0]
                if tokens and tokens[0] == tag:
                    if str(tokens[1]).upper() != "OK":
                        raise ImapError(" ".join(str(x) for x in tokens[1:]))
                    break
                if tokens and tokens[0] == "*":
                    events.append(" ".join(str(x) for x in tokens[1:]))
        for event in events:
            number, _, word = event.partition(" ")
            if not number.isdigit():
                continue
            if word.upper() == "EXISTS":
                self.mailbox = replace(self.mailbox, exists=int(number))
            elif word.upper() == "EXPUNGE":
                self.mailbox = replace(self.mailbox, exists=max(0, self.mailbox.exists - 1))
            elif word.upper() == "RECENT":
                self.mailbox = replace(self.mailbox, recent=int(number))
        for event in events:
            if gone := _vanished_of(event.split()):
                self.mailbox = replace(self.mailbox, exists=max(0, self.mailbox.exists - len(gone)))
        return events

    def watch(self, *, duration: float | None = None, renew_after: float = 25 * 60) -> Iterator[str]:
        """The changes that the server pushes, such as ``"3 EXISTS"``, for as long as the caller asks (or ``duration`` seconds).

        IDLE is ended and issued again within ``renew_after`` seconds: a server may drop a connection that idles for 30 minutes
        (RFC 2177). A change is handed out while no IDLE is running, so the caller may use the client inside the loop.
        """
        self._transport()  # fail at once when there is no connection
        if renew_after <= 0:
            raise ValueError("renew_after is a time in seconds")
        deadline = None if duration is None else time.monotonic() + duration
        while True:
            wait = renew_after
            if deadline is not None:
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    return
                wait = min(wait, remaining)
            events = self.idle(timeout=wait)
            for event in events:
                if not event.upper().startswith("OK "):  # "still here" notes keep the line open and say nothing
                    yield event

    @property
    def count(self) -> int:
        self._ensure_open()
        return self.mailbox.exists

    def dispose(self) -> None:
        self.logout()
        self._disposed = True

    def __enter__(self) -> ImapClient:
        return self

    def __exit__(self, *_exc: object) -> None:
        self.dispose()

    def _ensure_open(self) -> None:
        if self._disposed:
            raise ImapError("IMAP client is disposed")


__all__ = ["ImapChanges", "ImapClient", "ImapError", "ImapFetchedMessage", "ImapFolderInfo", "ImapMailboxStatus"]
