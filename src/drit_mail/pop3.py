"""POP3 client (RFC 1939, 2449, 2595, 5034): a real connection with ``Pop3Client.connect``, or an in-memory list of messages."""

from __future__ import annotations

import base64
import binascii
import hashlib
import re
import socket
import ssl
from collections.abc import Iterable
from dataclasses import dataclass
from typing import TYPE_CHECKING, ClassVar

from drit_mail._sasl import SaslError, SaslMechanism, SaslSession, select_mechanism, token_mechanism
from drit_mail.errors import DritMailError
from drit_mail.transport import LineTransport, Proxy, SslMode, TransportError

if TYPE_CHECKING:
    from drit_mail.mime import MimeMessage


class Pop3Error(DritMailError, RuntimeError):
    pass


class Pop3AuthenticationError(Pop3Error):
    """The credentials were refused, or no mechanism fits the server and the connection."""


@dataclass(frozen=True)
class Pop3Message:
    number: int
    data: bytes


@dataclass(frozen=True)
class Pop3MailboxStatus:
    """The answer of STAT: how many messages and how many bytes they have."""

    message_count: int
    total_size: int


@dataclass(frozen=True)
class Pop3MessageInfo:
    """One line of LIST or UIDL: the number of the message, its size (LIST) or its unique id (UIDL)."""

    message_number: int
    size: int | None = None
    uid: str | None = None


@dataclass(frozen=True)
class Pop3ServerCapabilities:
    """What the server said to CAPA (RFC 2449)."""

    supports_stls: bool = False
    supports_uidl: bool = False
    supports_top: bool = False
    sasl_mechanisms: tuple[str, ...] = ()
    implementation: str | None = None

    EMPTY: ClassVar[Pop3ServerCapabilities]  # set below: the capabilities of a server that said nothing

    @property
    def supports_sasl(self) -> bool:
        return bool(self.sasl_mechanisms)

    @classmethod
    def parse(cls, lines: Iterable[str]) -> Pop3ServerCapabilities:
        stls = uidl = top = False
        mechanisms: list[str] = []
        implementation: str | None = None
        seen = False
        for line in lines:
            name, _, rest = line.strip().partition(" ")
            if not name:
                continue
            seen = True
            key = name.upper()
            if key == "STLS":
                stls = True
            elif key == "UIDL":
                uidl = True
            elif key == "TOP":
                top = True
            elif key == "SASL":
                mechanisms.extend(item.upper() for item in rest.split())
            elif key == "IMPLEMENTATION":
                implementation = rest.strip() or None
        if not seen:
            return cls.EMPTY
        return cls(stls, uidl, top, tuple(mechanisms), implementation)


Pop3ServerCapabilities.EMPTY = Pop3ServerCapabilities()

# An address with one @ and no nested brackets. A server that is free to choose any bytes can pick a challenge that lets it learn the
# password from the digest (Leurent 2007), so nothing else is accepted as the challenge of APOP.
_APOP_TIMESTAMP = re.compile(r"<[A-Za-z0-9!#$%&'*+/=?^_`{|}~.\-]{1,128}@[A-Za-z0-9.\-]{1,128}>")


def extract_apop_timestamp(greeting: str | None) -> str | None:
    """The challenge in the greeting for APOP, or ``None`` when the greeting has none that is valid (APOP is then not used)."""
    if greeting is None:
        return None
    matches = list(_APOP_TIMESTAMP.finditer(greeting))
    if len(matches) != 1:
        return None
    match = matches[0]
    rest = greeting[: match.start()] + greeting[match.end() :]
    # text with another bracket than the challenge's own, or two challenges, is not a greeting to trust
    return None if "<" in rest or ">" in rest else match.group(0)


class Pop3Client:
    """A connection to a POP3 server; create it with :meth:`connect`."""

    def __init__(self) -> None:
        self._disposed = False
        self._link: LineTransport | None = None
        self.capabilities: dict[str, str] = {}
        self.server_capabilities: Pop3ServerCapabilities = Pop3ServerCapabilities.EMPTY
        self._greeting = ""
        self._apop_timestamp: str | None = None
        self._authenticated = False
        self._allow_plaintext_auth = False

    # -- connection -----------------------------------------------------------------------------------------------------------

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
        user: str | None = None,
        password: str | None = None,
        oauth2_token: str | None = None,
        auth_mechanism: SaslMechanism | str = SaslMechanism.AUTO,
        use_apop: bool = True,
    ) -> Pop3Client:
        """Connect and read the greeting.

        ``ssl_mode`` ``STARTTLS`` (the STLS command) fails when the server does not offer it; ``AUTO`` is implicit TLS on port 995, else
        STLS when the server offers it, else plain text. With ``user`` and ``password`` (or ``oauth2_token``) the client logs in at once
        (see ``authenticate``).
        """
        mode = SslMode.coerce(ssl_mode)
        client = cls()
        client._allow_plaintext_auth = allow_plaintext_auth
        port = port or {SslMode.IMPLICIT: 995, SslMode.AUTO: 995, SslMode.STARTTLS: 110, SslMode.NONE: 110}[mode]
        mode = mode.resolve(port, 995)
        try:
            client._link = LineTransport(
                host, port, ssl_mode=mode, timeout=timeout, ssl_context=ssl_context, sock=sock, proxy=proxy
            )
        except OSError as exc:
            raise Pop3Error(f"cannot connect to {host}: {exc}") from exc
        try:
            client._greeting = client._status()
            client._apop_timestamp = extract_apop_timestamp(client._greeting)
            client.refresh_capabilities()
            if mode is SslMode.STARTTLS or (mode is SslMode.AUTO and client.server_capabilities.supports_stls):
                client.starttls()
            if user is not None and (password is not None or oauth2_token is not None):
                client.authenticate(
                    user, password, oauth2_token=oauth2_token, mechanism=auth_mechanism, use_apop=use_apop
                )
        except BaseException:
            client.dispose()
            raise
        return client

    @property
    def is_encrypted(self) -> bool:
        return bool(self._link and self._link.tls_active)

    @property
    def is_connected(self) -> bool:
        return self._link is not None and not self._disposed

    @property
    def is_authenticated(self) -> bool:
        return self._authenticated

    def _transport(self) -> LineTransport:
        if self._link is None:
            raise Pop3Error("the client has no connection")
        return self._link

    def _line(self) -> str:
        try:
            return self._transport().read_line().decode("utf-8", "replace")
        except (TransportError, TimeoutError) as exc:
            self._drop()
            raise Pop3Error(f"the connection failed: {exc}") from exc

    def _status(self) -> str:
        line = self._line()
        if line.startswith("+OK"):
            return line[3:].strip()
        raise Pop3Error(line[4:].strip() if line.startswith("-ERR") else f"not a POP3 reply: {line[:60]!r}")

    def _command(self, text: str) -> str:
        if "\r" in text or "\n" in text:
            raise ValueError("a POP3 command cannot contain a line break")
        self._transport().write(text.encode("utf-8") + b"\r\n")
        return self._status()

    def _multiline(self) -> list[bytes]:
        """The lines of a multi-line response, dot-unstuffed, up to the line with a single dot."""
        lines: list[bytes] = []
        link = self._transport()
        while True:
            try:
                line = link.read_line()
            except (TransportError, TimeoutError) as exc:
                self._drop()
                raise Pop3Error(f"the connection failed: {exc}") from exc
            if line == b".":
                return lines
            lines.append(line[1:] if line.startswith(b"..") else line)

    def _drop(self) -> None:
        if self._link is not None:
            self._link.close()
            self._link = None

    def refresh_capabilities(self) -> dict[str, str]:
        try:
            self._command("CAPA")
        except Pop3Error:
            self.capabilities = {}  # the server does not know CAPA (RFC 2449 is optional)
            self.server_capabilities = Pop3ServerCapabilities.EMPTY
            return self.capabilities
        self.capabilities = {}
        lines = [line.decode("utf-8", "replace") for line in self._multiline()]
        for line in lines:
            name, _, rest = line.partition(" ")
            self.capabilities[name.upper()] = rest
        self.server_capabilities = Pop3ServerCapabilities.parse(lines)
        return self.capabilities

    def starttls(self) -> None:
        if self.is_encrypted:
            return
        if "STLS" not in self.capabilities:
            raise Pop3Error("the server does not offer STLS; the connection is not encrypted")
        self._command("STLS")
        try:
            self._transport().start_tls()
        except (ssl.SSLError, OSError) as exc:
            self._drop()
            raise Pop3Error(f"the TLS handshake failed: {exc}") from exc
        self.refresh_capabilities()

    # -- authentication -----------------------------------------------------------------------------------------------------

    def login(self, user: str, password: str) -> None:
        """USER and PASS; refused over a connection that is not encrypted unless ``allow_plaintext_auth`` was given."""
        if not (self.is_encrypted or self._allow_plaintext_auth):
            raise Pop3AuthenticationError("refusing to send a password over a connection that is not encrypted")
        try:
            self._command(f"USER {user}")
            self._command(f"PASS {password}")
        except Pop3Error as exc:
            if self._link is None:
                raise
            raise Pop3AuthenticationError(str(exc)) from exc
        self._authenticated = True

    def apop(self, user: str, password: str) -> None:
        """APOP login: the password is not sent, only a digest of it and of the server's timestamp (needs the ``<...>`` banner)."""
        if self._apop_timestamp is None:
            raise Pop3AuthenticationError("the server did not send a valid timestamp for APOP")
        digest = hashlib.md5((self._apop_timestamp + password).encode("utf-8")).hexdigest()  # noqa: S324 - the protocol's own digest
        try:
            self._command(f"APOP {user} {digest}")
        except Pop3Error as exc:
            if self._link is None:
                raise
            raise Pop3AuthenticationError(str(exc)) from exc
        self._authenticated = True

    def authenticate(
        self,
        user: str | None = None,
        password: str | None = None,
        *,
        oauth2_token: str | None = None,
        mechanism: SaslMechanism | str = SaslMechanism.AUTO,
        use_apop: bool = True,
    ) -> None:
        """Log in. With ``oauth2_token`` the mechanism is XOAUTH2 or OAUTHBEARER (``user`` is the account). Otherwise ``mechanism`` is
        used when given; by default the first that the server offers of SCRAM-SHA-256, SCRAM-SHA-1, CRAM-MD5, PLAIN, LOGIN, then APOP
        when the greeting has a valid timestamp, then USER and PASS. A mechanism that sends the password in clear text is not used over a connection
        that is not encrypted unless ``allow_plaintext_auth`` was given.
        """
        self._ensure_open()
        if user is None or (password is None and oauth2_token is None):
            raise ValueError("a user and a password or an OAuth2 token are required")
        wanted = SaslMechanism.coerce(mechanism)
        capabilities = self.server_capabilities
        blocked = not self._allow_plaintext_auth
        try:
            if oauth2_token is not None:
                chosen = select_mechanism(
                    capabilities.sasl_mechanisms,
                    wanted if wanted.uses_token else token_mechanism(capabilities.sasl_mechanisms),
                    encrypted=self.is_encrypted,
                    require_encryption=blocked,
                )
            elif wanted is not SaslMechanism.AUTO:
                chosen = select_mechanism(
                    capabilities.sasl_mechanisms, wanted, encrypted=self.is_encrypted, require_encryption=blocked
                )
            else:
                chosen = select_mechanism(
                    capabilities.sasl_mechanisms,
                    SaslMechanism.AUTO,
                    encrypted=self.is_encrypted,
                    require_encryption=blocked,
                    token_available=False,
                )
        except SaslError as exc:
            if oauth2_token is not None or wanted is not SaslMechanism.AUTO:
                raise Pop3AuthenticationError(str(exc)) from exc
            # no SASL mechanism fits: APOP (the password is not sent), then USER and PASS
            if use_apop and self._apop_timestamp is not None:
                self.apop(user, password or "")
            else:
                self.login(user, password or "")
            return
        self._sasl(chosen, user, oauth2_token if chosen.uses_token and oauth2_token is not None else password or "")

    def authenticate_oauth2(self, user: str, token: str) -> None:
        self.authenticate(user, oauth2_token=token)

    def _auth_step(self, text: str) -> tuple[bool, str]:
        """Send one line of the AUTH dialogue; ``(True, text)`` is +OK, ``(False, challenge)`` is a ``+`` continuation."""
        self._transport().write(text.encode("ascii") + b"\r\n")
        line = self._line()
        if line.startswith("+OK"):
            return True, line[3:].strip()
        if line == "+" or line.startswith("+ "):
            return False, line[2:].strip()
        raise Pop3AuthenticationError(
            line[4:].strip() if line.startswith("-ERR") else f"not a POP3 reply: {line[:60]!r}"
        )

    def _sasl(self, mechanism: SaslMechanism, user: str, secret: str) -> None:
        """AUTH and the challenges that follow (RFC 5034)."""
        try:
            session = SaslSession(mechanism, user, secret, host=self._transport().host, port=self._transport().port)
            initial = session.initial
            line = f"AUTH {mechanism.value}"
            if initial is not None:
                line += " " + base64.b64encode(initial).decode("ascii")
            done, detail = self._auth_step(line)
            while not done:
                try:
                    response = session.respond(base64.b64decode(detail, validate=True))
                except (SaslError, binascii.Error, ValueError) as exc:
                    try:
                        self._auth_step("*")  # cancel the exchange
                    except Pop3Error:
                        pass
                    if isinstance(exc, SaslError):
                        raise
                    raise Pop3AuthenticationError(f"the {mechanism.value} challenge is not base64") from None
                done, detail = self._auth_step(base64.b64encode(response).decode("ascii"))
                if session.server_error is not None:
                    break
            session.complete()
        except SaslError as exc:
            raise Pop3AuthenticationError(str(exc)) from exc
        except Pop3AuthenticationError:
            raise
        except Pop3Error as exc:
            raise Pop3AuthenticationError(str(exc)) from exc
        self._authenticated = True

    @staticmethod
    def _decode(detail: str) -> str:
        try:
            return base64.b64decode(detail).decode("utf-8", "replace")
        except (binascii.Error, ValueError):
            return detail

    def _require_login(self) -> None:
        if not self._authenticated:
            raise Pop3Error("log in first")

    # -- the mailbox --------------------------------------------------------------------------------------------------------

    def _sizes(self, message: int | None) -> dict[int, int]:
        if message is not None:
            number, size = self._command(f"LIST {message}").split()[:2]
            return {int(number): int(size)}
        self._command("LIST")
        return {
            int(a): int(b)
            for a, b in (line.split()[:2] for line in map(bytes.decode, self._multiline()) if line.strip())
        }

    def mailbox_status(self) -> Pop3MailboxStatus:
        """STAT: the number of messages and their total size."""
        self._ensure_open()
        self._require_login()
        parts = self._command("STAT").split()
        if len(parts) < 2 or not parts[0].isdigit() or not parts[1].isdigit():
            raise Pop3Error(f"malformed STAT reply: {' '.join(parts)!r}")
        return Pop3MailboxStatus(int(parts[0]), int(parts[1]))

    def list_sizes(self) -> dict[int, int]:
        """Message number -> size in bytes (LIST)."""
        self._require_login()
        return self._sizes(None)

    def list_messages(self) -> list[Pop3MessageInfo]:
        """The messages with their sizes (LIST)."""
        return [Pop3MessageInfo(number, size) for number, size in self.list_sizes().items()]

    def unique_ids(self) -> dict[int, str]:
        """Message number -> the server's unique id (UIDL), stable between sessions."""
        self._require_login()
        self._command("UIDL")
        result: dict[int, str] = {}
        for line in self._multiline():
            number, _, uid = line.decode("ascii", "replace").partition(" ")
            result[int(number)] = uid.strip()
        return result

    def list_messages_with_uids(self) -> list[Pop3MessageInfo]:
        """The messages with their unique ids (UIDL)."""
        return [Pop3MessageInfo(number, None, uid) for number, uid in self.unique_ids().items()]

    def top(self, number: int, lines: int = 0) -> bytes:
        """The headers and the first ``lines`` lines of the body (TOP)."""
        self._require_login()
        self._command(f"TOP {int(number)} {int(lines)}")
        return b"\r\n".join(self._multiline()) + b"\r\n"

    def get_message_headers(self, number: int) -> MimeMessage:
        """The headers of a message as a ``MimeMessage`` (TOP with no body lines)."""
        from drit_mail.mime import MimeMessage

        return MimeMessage.parse(self.top(number, 0))

    def get_message(self, number: int) -> MimeMessage:
        """A message as a ``MimeMessage`` (RETR)."""
        from drit_mail.mime import MimeMessage

        return MimeMessage.parse(self.fetch(number))

    def delete(self, number: int) -> None:
        """Mark a message for deletion; the server removes it at ``quit``."""
        self._require_login()
        self._command(f"DELE {int(number)}")

    def reset(self) -> None:
        self._require_login()
        self._command("RSET")

    def noop(self) -> None:
        self._ensure_open()
        self._require_login()
        self._command("NOOP")

    def quit(self) -> None:
        if self._link is not None:
            try:
                self._command("QUIT")
            except (Pop3Error, OSError):
                pass
        self._drop()
        self._disposed = True

    # -- reading -----------------------------------------------------------------------------------------------------------

    @property
    def count(self) -> int:
        self._ensure_open()
        return self.mailbox_status().message_count

    def fetch(self, number: int) -> bytes:
        """The message with this number (from 1) as it is on the server."""
        self._ensure_open()
        self._require_login()
        if number < 1:
            raise IndexError("POP3 message number is out of range")
        try:
            self._command(f"RETR {int(number)}")
        except Pop3Error as exc:
            raise IndexError(f"POP3 message {number}: {exc}") from exc
        return b"\r\n".join(self._multiline()) + b"\r\n"

    get_message_raw = fetch

    def receive(self, number: int) -> list[bytes]:
        return [self.fetch(number)]

    def receive_all(self) -> list[bytes]:
        self._ensure_open()
        return [self.fetch(number) for number in range(1, self.count + 1)]

    def dispose(self) -> None:
        self.quit()

    def __enter__(self) -> Pop3Client:
        return self

    def __exit__(self, *_exc: object) -> None:
        self.dispose()

    def _ensure_open(self) -> None:
        if self._disposed:
            raise Pop3Error("POP3 client is disposed")


__all__ = [
    "Pop3AuthenticationError",
    "Pop3Client",
    "Pop3Error",
    "Pop3MailboxStatus",
    "Pop3Message",
    "Pop3MessageInfo",
    "Pop3ServerCapabilities",
    "extract_apop_timestamp",
]
