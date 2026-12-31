"""SMTP client (RFC 5321): EHLO, STARTTLS or implicit TLS, AUTH (PLAIN, LOGIN, CRAM-MD5, XOAUTH2), pipelining and message submission."""

from __future__ import annotations

import base64
import binascii
import re
import socket
import ssl
from collections.abc import Callable, Iterable, Sequence
from dataclasses import dataclass, field
from typing import Any, ClassVar

from drit_mail._sasl import SaslError, SaslMechanism, SaslSession, select_mechanism, token_mechanism
from drit_mail.errors import DritMailError
from drit_mail.transport import LineTransport, Proxy, SslMode, TransportError

_ADDRESS_FORBIDDEN = re.compile(
    r"[\x00-\x20<>\x7f]"
)  # a path is one token: no space, no control character, no angle bracket
_MAX_REPLY_LINES = 1000
_ENHANCED_STATUS = re.compile(r"^([245]\.\d{1,3}\.\d{1,3})(?: |$)")

#: ``dkim`` arguments are functions from the message bytes to the signed message bytes (``functools.partial(DkimSigner.sign, ...)``)
DkimSign = Callable[[bytes], bytes]


class SmtpError(DritMailError, RuntimeError):
    """The server refused a command (``code`` and ``text`` are its reply) or the dialogue broke."""

    def __init__(self, message: str, code: int = 0, text: str = "") -> None:
        super().__init__(message)
        self.code = code
        self.text = text


class SmtpAuthenticationError(SmtpError):
    """The credentials were refused or no usable mechanism was offered."""


class SmtpTimeoutError(SmtpError):
    """The server did not answer (or did not accept the connection) in time."""


class SmtpRecipientsRefused(SmtpError):
    """The server refused every recipient; ``refused`` maps each address to its (code, text)."""

    def __init__(self, refused: dict[str, tuple[int, str]]) -> None:
        super().__init__("every recipient was refused: " + ", ".join(f"{a} ({c})" for a, (c, _) in refused.items()))
        self.refused = refused


@dataclass(frozen=True)
class SmtpReply:
    code: int
    lines: tuple[str, ...]

    @property
    def text(self) -> str:
        return "\n".join(self.lines)

    @property
    def ok(self) -> bool:
        return 200 <= self.code < 400

    @property
    def enhanced_status_code(self) -> str | None:
        """The ``x.y.z`` status (RFC 3463) at the start of the first line of the reply, when there is one."""
        match = _ENHANCED_STATUS.match(self.lines[0]) if self.lines else None
        return match.group(1) if match else None

    @property
    def is_positive(self) -> bool:
        return 200 <= self.code < 300

    @property
    def is_transient_negative(self) -> bool:
        return 400 <= self.code < 500

    @property
    def is_permanent_negative(self) -> bool:
        return 500 <= self.code < 600

    @property
    def is_negative(self) -> bool:
        return self.is_transient_negative or self.is_permanent_negative

    def is_code(self, code: int) -> bool:
        return self.code == code

    def __str__(self) -> str:
        return f"{self.code} {' '.join(self.lines)}"


@dataclass(frozen=True)
class SmtpServerCapabilities:
    """What the server said to EHLO."""

    supports_pipelining: bool = False
    supports_starttls: bool = False
    supports_8bitmime: bool = False
    supports_smtputf8: bool = False
    supports_enhanced_status_codes: bool = False
    max_message_size: int | None = None
    auth_mechanisms: tuple[str, ...] = ()
    server_name: str = ""

    EMPTY: ClassVar[SmtpServerCapabilities]  # set below: the capabilities of a server that said nothing

    @classmethod
    def parse(cls, reply: SmtpReply) -> SmtpServerCapabilities:
        if reply is None:
            raise TypeError("reply must not be None")
        name = reply.lines[0].split(" ", 1)[0] if reply.lines else ""
        flags = {
            "PIPELINING": False,
            "STARTTLS": False,
            "8BITMIME": False,
            "SMTPUTF8": False,
            "ENHANCEDSTATUSCODES": False,
        }
        size: int | None = None
        mechanisms: list[str] = []
        for line in reply.lines[1:]:
            keyword, _, rest = line.strip().partition(" ")
            keyword = keyword.upper()
            if keyword in flags:
                flags[keyword] = True
            elif keyword == "SIZE":
                first = rest.split()[0] if rest.split() else ""
                size = int(first) if first.isdigit() else None
            elif keyword == "AUTH":
                mechanisms.extend(item.upper() for item in rest.split())
        return cls(
            flags["PIPELINING"],
            flags["STARTTLS"],
            flags["8BITMIME"],
            flags["SMTPUTF8"],
            flags["ENHANCEDSTATUSCODES"],
            size,
            tuple(mechanisms),
            name,
        )


SmtpServerCapabilities.EMPTY = SmtpServerCapabilities()


@dataclass(frozen=True)
class SmtpSendResult:
    """What a submission came to: the final reply, the recipients the server refused and those it accepted."""

    reply: SmtpReply
    refused: dict[str, tuple[int, str]] = field(default_factory=dict)
    accepted: tuple[str, ...] = ()

    @property
    def enhanced_status_code(self) -> str | None:
        return self.reply.enhanced_status_code


@dataclass(frozen=True)
class SmtpBatchItem:
    """The outcome of one message of a batch: ``result`` when it was sent, ``error`` when it was not."""

    index: int
    result: SmtpSendResult | None = None
    error: Exception | None = None

    @property
    def success(self) -> bool:
        return self.result is not None


@dataclass(frozen=True)
class SmtpBatchResult:
    """The outcomes of a batch, in the order of the messages; ``aborted`` when the connection was lost or the server closed the dialogue (421)."""

    items: tuple[SmtpBatchItem, ...] = ()
    aborted: bool = False

    @property
    def total(self) -> int:
        return len(self.items)

    @property
    def succeeded(self) -> int:
        return sum(1 for item in self.items if item.success)

    @property
    def failed(self) -> int:
        return self.total - self.succeeded


def _path(address: str) -> str:
    """``address`` for a MAIL FROM or RCPT TO path; an address that could add a command or a parameter is refused."""
    if not isinstance(address, str) or _ADDRESS_FORBIDDEN.search(address):
        raise ValueError(f"not a valid mail address: {address!r}")
    return address


def _normalise_lines(raw: bytes) -> bytes:
    """The message with CRLF line ends (a bare CR or LF is a line end too), as the DATA command needs it."""
    return re.sub(rb"\r\n|\r|\n", b"\r\n", raw)


def _dot_stuff(raw: bytes) -> bytes:
    """The message as it goes over the wire: a line that starts with a dot gets a second one, the end is ``CRLF . CRLF``."""
    body = _normalise_lines(raw)
    if body.startswith(b"."):
        body = b"." + body
    body = body.replace(b"\r\n.", b"\r\n..")
    if not body.endswith(b"\r\n"):
        body += b"\r\n"
    return body + b".\r\n"


def _strip_header(raw: bytes, names: Iterable[str]) -> bytes:
    """``raw`` without the named header fields (a message sent with Bcc must not tell the others)."""
    wanted = {name.lower() for name in names}
    head, separator, body = raw.partition(b"\r\n\r\n")
    if not separator:
        head, separator, body = raw.partition(b"\n\n")
        newline = b"\n"
    else:
        newline = b"\r\n"
    kept: list[bytes] = []
    skipping = False
    for line in head.split(newline):
        if line[:1] in (b" ", b"\t"):
            if not skipping:
                kept.append(line)
            continue
        skipping = line.split(b":", 1)[0].strip().lower().decode("latin-1") in wanted
        if not skipping:
            kept.append(line)
    return newline.join(kept) + separator + body


class SmtpClient:
    """One connection to a submission or relay server.

    ``ssl_mode`` ``IMPLICIT`` connects over TLS, ``STARTTLS`` upgrades after the greeting and *fails* when the server does not
    offer it (no silent downgrade), ``NONE`` stays in plain text, ``AUTO`` is implicit TLS on port 465, else STARTTLS when the server
    offers it, else plain text. ``authenticate`` refuses to send a password in clear text unless the connection is encrypted or
    ``allow_plaintext_auth`` is set; ``require_encryption`` makes ``connect`` fail when the connection is not encrypted.

    With ``user`` and ``password`` (or ``oauth2_token``) the client logs in as part of ``connect`` (``auto_authenticate``); the
    send methods connect first when the client is not connected (``auto_connect``). ``use_pipelining`` sends MAIL, RCPT and DATA
    at once when the server offers PIPELINING (RFC 2920). ``dkim`` signs every message before it is sent.
    """

    def __init__(
        self,
        host: str,
        port: int | None = None,
        *,
        ssl_mode: SslMode | str = SslMode.STARTTLS,
        timeout: float | None = 30.0,
        ssl_context: ssl.SSLContext | None = None,
        local_hostname: str | None = None,
        allow_plaintext_auth: bool = False,
        sock: socket.socket | None = None,
        proxy: Proxy | str | None = None,
        user: str | None = None,
        password: str | None = None,
        oauth2_token: str | None = None,
        auth_mechanism: SaslMechanism | str = SaslMechanism.AUTO,
        auto_authenticate: bool = True,
        auto_connect: bool = True,
        use_pipelining: bool = True,
        require_encryption: bool = False,
        max_recipients: int = 100,
        dkim: DkimSign | None = None,
    ) -> None:
        """``proxy`` is a ``Proxy`` or its URL (``socks5://`` or ``http://``); ``sock`` is an already connected socket."""
        mode = SslMode.coerce(ssl_mode)
        self._sock = sock
        self.proxy = proxy
        self.host = host
        self.port = (
            port
            if port is not None
            else {SslMode.IMPLICIT: 465, SslMode.AUTO: 587, SslMode.STARTTLS: 587, SslMode.NONE: 25}[mode]
        )
        self.ssl_mode = mode
        self.timeout = timeout
        self.local_hostname = local_hostname or socket.getfqdn() or "localhost"
        self.allow_plaintext_auth = allow_plaintext_auth
        self.user = user
        self.password = password
        self.oauth2_token = oauth2_token
        self.auth_mechanism = SaslMechanism.coerce(auth_mechanism)
        self.auto_authenticate = auto_authenticate
        self.auto_connect = auto_connect
        self.use_pipelining = use_pipelining
        self.require_encryption = require_encryption
        self.max_recipients = max_recipients
        self.dkim = dkim
        self._ssl_context = ssl_context
        self._transport: LineTransport | None = None
        self._disposed = False
        self.capabilities: dict[str, str] = {}
        self.server_capabilities: SmtpServerCapabilities = SmtpServerCapabilities.EMPTY
        self.greeting: SmtpReply | None = None
        self.is_authenticated = False

    # -- connection ---------------------------------------------------------------------------------------------------------

    def connect(self) -> SmtpReply:
        """Open the connection, read the greeting, say EHLO, upgrade to TLS when asked to and log in when credentials were given."""
        if self._disposed:
            raise SmtpError("the client is disposed")
        if self._transport is not None:
            raise SmtpError("the client is already connected")
        mode = self.ssl_mode.resolve(self.port, 465)
        try:
            self._transport = LineTransport(
                self.host,
                self.port,
                ssl_mode=mode,
                timeout=self.timeout,
                ssl_context=self._ssl_context,
                sock=self._sock,
                proxy=self.proxy,
            )
        except TimeoutError as exc:
            raise SmtpTimeoutError(f"the connection to {self.host}:{self.port} timed out") from exc
        except OSError as exc:
            raise SmtpError(f"cannot connect to {self.host}:{self.port}: {exc}") from exc
        try:
            self.greeting = self._reply(220)
            self.ehlo()
            if mode is SslMode.STARTTLS or (mode is SslMode.AUTO and self.supports("STARTTLS")):
                self.starttls()
            if self.require_encryption and not self.is_encrypted:
                raise SmtpError("encryption is required but the connection is not encrypted")
        except BaseException:
            self.close()
            raise
        if (
            self.auto_authenticate
            and self.user is not None
            and (self.password is not None or self.oauth2_token is not None)
        ):
            self.authenticate()
        return self.greeting

    def __enter__(self) -> SmtpClient:
        if self._transport is None:
            self.connect()
        return self

    def __exit__(self, *_exc: object) -> None:
        self.dispose()

    @property
    def is_encrypted(self) -> bool:
        return bool(self._transport and self._transport.tls_active)

    @property
    def is_connected(self) -> bool:
        return self._transport is not None

    def _link(self) -> LineTransport:
        if self._transport is None:
            raise SmtpError("the client is not connected")
        return self._transport

    def _ensure_connected(self) -> None:
        if self._disposed:
            raise SmtpError("the client is disposed")
        if self._transport is None:
            if not self.auto_connect:
                raise SmtpError("the client is not connected")
            self.connect()

    def _send(self, line: str) -> None:
        if "\r" in line or "\n" in line:
            raise ValueError("an SMTP command cannot contain a line break")
        self._write(line.encode("utf-8") + b"\r\n")

    def _write(self, data: bytes) -> None:
        try:
            self._link().write(data)
        except TimeoutError as exc:
            self.close()
            raise SmtpTimeoutError("the server did not take the data in time") from exc
        except OSError as exc:
            self.close()
            raise SmtpError(f"the connection failed: {exc}") from exc

    def _read_reply(self) -> SmtpReply:
        lines: list[str] = []
        code = 0
        while True:
            try:
                raw = self._link().read_line().decode("utf-8", "replace")
            except TimeoutError as exc:
                self.close()
                raise SmtpTimeoutError("the server did not answer in time") from exc
            except (TransportError, OSError) as exc:
                self.close()
                raise SmtpError(f"the connection failed: {exc}") from exc
            match = re.match(r"(\d{3})([ -]?)(.*)$", raw)
            if match is None or (match.group(2) == "" and match.group(3) != ""):
                self.close()
                raise SmtpError(f"not an SMTP reply: {raw[:60]!r}")
            this = int(match.group(1))
            if lines and this != code:
                self.close()
                raise SmtpError("the lines of a reply have different codes")
            code = this
            lines.append(match.group(3))
            if match.group(2) != "-":
                return SmtpReply(code, tuple(lines))
            if len(lines) > _MAX_REPLY_LINES:
                self.close()
                raise SmtpError("the reply is too long")

    def _reply(self, *expected: int) -> SmtpReply:
        reply = self._read_reply()
        if expected and reply.code not in expected:
            raise SmtpError(f"unexpected reply {reply.code} {reply.text}", reply.code, reply.text)
        return reply

    def command(self, line: str, *expected: int) -> SmtpReply:
        """Send one command and read its reply; ``expected`` codes (any 2xx/3xx when empty) or ``SmtpError``."""
        self._send(line)
        reply = self._read_reply()
        if (expected and reply.code not in expected) or (not expected and not reply.ok):
            raise SmtpError(
                f"{line.split(' ', 1)[0].upper()} failed: {reply.code} {reply.text}", reply.code, reply.text
            )
        return reply

    # -- session ------------------------------------------------------------------------------------------------------------

    def ehlo(self) -> SmtpReply:
        self._send(f"EHLO {self.local_hostname}")
        reply = self._read_reply()
        if reply.code in (500, 501, 502, 504):  # a server without ESMTP
            self._send(f"HELO {self.local_hostname}")
            reply = self._read_reply()
        if not reply.ok:
            raise SmtpError(f"EHLO failed: {reply.code} {reply.text}", reply.code, reply.text)
        self.capabilities = {}
        for line in reply.lines[1:]:
            name, _, parameters = line.partition(" ")
            self.capabilities[name.upper()] = parameters
        self.server_capabilities = SmtpServerCapabilities.parse(reply)
        return reply

    def supports(self, extension: str) -> bool:
        return extension.upper() in self.capabilities

    @property
    def max_message_size(self) -> int:
        """The size the server announced with SIZE (0 when it did not say or has no limit)."""
        return self.server_capabilities.max_message_size or 0

    def starttls(self) -> None:
        if self.is_encrypted:
            return
        if not self.supports("STARTTLS"):
            raise SmtpError("the server does not offer STARTTLS; the connection is not encrypted")
        self.command("STARTTLS", 220)
        link = self._link()
        try:
            link.start_tls()
        except (ssl.SSLError, OSError) as exc:
            self.close()
            raise SmtpError(f"the TLS handshake failed: {exc}") from exc
        self.ehlo()  # what the server offers can change after the upgrade; what was read before it is not to be trusted

    def authenticate(
        self,
        user: str | None = None,
        password: str | None = None,
        mechanism: SaslMechanism | str | None = None,
        *,
        oauth2_token: str | None = None,
    ) -> None:
        """Log in with the given credentials or, without arguments, with those of the constructor.

        ``mechanism`` is one of ``SaslMechanism`` (for XOAUTH2 and OAUTHBEARER ``oauth2_token``, or else ``password``, is the access
        token); by default the first the server offers in the order of ``select_mechanism``, a token mechanism only with a token.
        A mechanism that sends the credentials in clear text is refused over a connection that is not encrypted unless
        ``allow_plaintext_auth`` is set.
        """
        self._ensure_open()
        user = user if user is not None else self.user
        password = password if password is not None else self.password
        token = oauth2_token if oauth2_token is not None else (self.oauth2_token if password is None else None)
        wanted = SaslMechanism.coerce(mechanism) if mechanism is not None else self.auth_mechanism
        if wanted.uses_token and token is None:
            token, password = password, None
        if user is None or (password is None and token is None):
            raise SmtpAuthenticationError("a user name and a password or an OAuth2 token are required")
        try:
            chosen = select_mechanism(
                self.server_capabilities.auth_mechanisms,
                token_mechanism(self.server_capabilities.auth_mechanisms)
                if (token is not None and password is None and wanted is SaslMechanism.AUTO)
                else wanted,
                encrypted=self.is_encrypted,
                require_encryption=not self.allow_plaintext_auth,
                token_available=token is not None,
            )
        except SaslError as exc:
            raise SmtpAuthenticationError(str(exc)) from exc
        secret = token if chosen.uses_token else password
        if secret is None:
            raise SmtpAuthenticationError(
                f"{chosen.value} needs {'an OAuth2 token' if chosen.uses_token else 'a password'}"
            )
        try:
            self._exchange(SaslSession(chosen, user, secret, host=self.host, port=self.port))
        except SaslError as exc:
            raise SmtpAuthenticationError(str(exc)) from exc
        except SmtpAuthenticationError:
            raise
        except SmtpTimeoutError:
            raise
        except SmtpError as exc:
            if self._transport is None:
                raise
            raise SmtpAuthenticationError(f"authentication failed: {exc.code} {exc.text}", exc.code, exc.text) from exc
        self.is_authenticated = True

    def _exchange(self, session: SaslSession) -> None:
        """AUTH and the challenges that follow (RFC 4954)."""
        initial = session.initial
        line = f"AUTH {session.mechanism.value}"
        if initial is not None:
            line += " " + base64.b64encode(initial).decode("ascii")
        reply = self.command(line, 235, 334)
        while reply.code == 334:
            try:
                response = session.respond(base64.b64decode(reply.text.strip(), validate=True))
            except (SaslError, binascii.Error, ValueError) as exc:
                self._send("*")  # cancel the exchange
                self._read_reply()
                if isinstance(exc, SaslError):
                    raise SmtpAuthenticationError(str(exc)) from None
                raise SmtpAuthenticationError(f"the {session.mechanism.value} challenge is not base64") from None
            encoded = base64.b64encode(response).decode("ascii")
            if session.server_error is not None:  # the reason came as a challenge; the failure follows the answer
                self._send(encoded)
                failure = self._read_reply()
                raise SmtpAuthenticationError(
                    f"{session.mechanism.value} failed: {failure.code} {failure.text}", failure.code, failure.text
                )
            reply = self.command(encoded, 235, 334)
        session.complete()

    def authenticate_oauth2(self, user: str, token: str) -> None:
        self.authenticate(user, oauth2_token=token, mechanism=token_mechanism(self.server_capabilities.auth_mechanisms))

    # -- submission ---------------------------------------------------------------------------------------------------------

    def _ensure_open(self) -> None:
        if self._disposed:
            raise SmtpError("the client is disposed")
        if self._transport is None:
            raise SmtpError("the client is not connected")

    def send_raw(
        self, raw: bytes, sender: str, recipients: Sequence[str], *, dkim: DkimSign | None = None
    ) -> SmtpSendResult:
        """Submit the RFC 5322 message ``raw`` from ``sender`` to ``recipients`` (envelope addresses, not the headers).

        Recipients that the server refuses are reported in the result as long as one is accepted; when none is, or when the
        server refuses the sender or the data, ``SmtpError`` is raised and the transaction is reset. Everything that can be
        checked without the server (the recipients, the size, the extensions the message needs) is checked before a command is sent.
        """
        if raw is None:
            raise TypeError("the message must not be None")
        recipients = list(recipients)
        if not recipients:
            raise ValueError("a message needs at least one recipient")
        if len(recipients) > self.max_recipients:
            raise SmtpError(f"a message has {len(recipients)} recipients; at most {self.max_recipients} are allowed")
        sender_path = _path(sender) if sender else ""
        paths = [_path(item) for item in recipients]
        self._ensure_connected()
        signer = dkim if dkim is not None else self.dkim
        if signer is not None:
            raw = signer(bytes(raw))
        wire = _dot_stuff(raw)
        needs_utf8 = any(not item.isascii() for item in (sender_path, *paths))
        if needs_utf8 and not self.server_capabilities.supports_smtputf8:
            raise SmtpError("an address has non-ASCII characters and the server does not offer SMTPUTF8")
        non_ascii = any(byte > 0x7F for byte in raw)
        if non_ascii and not needs_utf8 and not self.server_capabilities.supports_8bitmime:
            raise SmtpError("the message has 8-bit text and the server does not offer 8BITMIME")
        limit = self.max_message_size
        if limit and len(wire) > limit:
            raise SmtpError(
                f"the message ({len(wire)} bytes) is larger than the server accepts: it exceeds server maximum size ({limit})"
            )
        parameters = ""
        if self.supports("SIZE"):
            parameters += f" SIZE={len(wire) - 3}"
        if non_ascii and self.server_capabilities.supports_8bitmime:
            parameters += " BODY=8BITMIME"
        if needs_utf8:
            parameters += " SMTPUTF8"
        mail = f"MAIL FROM:<{sender_path}>{parameters}"
        rcpts = [f"RCPT TO:<{path}>" for path in paths]
        if self.use_pipelining and self.server_capabilities.supports_pipelining:
            return self._transaction_pipelined(mail, rcpts, paths, wire)
        return self._transaction_sequential(mail, rcpts, paths, wire)

    def _reset_quietly(self) -> None:
        if self._transport is not None:
            try:
                self._send("RSET")
                self._read_reply()
            except SmtpError:
                pass

    def _transaction_sequential(self, mail: str, rcpts: list[str], paths: list[str], wire: bytes) -> SmtpSendResult:
        refused: dict[str, tuple[int, str]] = {}
        try:
            self.command(mail, 250)
            for line, path in zip(rcpts, paths, strict=False):
                self._send(line)
                reply = self._read_reply()
                if reply.code not in (250, 251):
                    refused[path] = (reply.code, reply.text)
            if len(refused) == len(paths):
                raise SmtpRecipientsRefused(refused)
            self.command("DATA", 354)
            self._write(wire)
            final = self._reply()
            if final.code != 250:
                raise SmtpError(f"the server refused the message: {final.code} {final.text}", final.code, final.text)
        except (SmtpError, ValueError):
            self._reset_quietly()
            raise
        return SmtpSendResult(final, refused, tuple(path for path in paths if path not in refused))

    def _transaction_pipelined(self, mail: str, rcpts: list[str], paths: list[str], wire: bytes) -> SmtpSendResult:
        """MAIL, RCPT and DATA in one write (RFC 2920); the replies are read in the order of the commands."""
        self._write("".join(f"{line}\r\n" for line in (mail, *rcpts, "DATA")).encode("utf-8"))
        mail_reply = self._read_reply()
        rcpt_replies = [self._read_reply() for _ in rcpts]
        data_reply = self._read_reply()
        if mail_reply.code != 250:  # the server refused the rest of the pipeline too; there is nothing to reset
            raise SmtpError(f"MAIL failed: {mail_reply.code} {mail_reply.text}", mail_reply.code, mail_reply.text)
        refused = {
            path: (reply.code, reply.text)
            for path, reply in zip(paths, rcpt_replies, strict=False)
            if reply.code not in (250, 251)
        }
        if len(refused) == len(paths):
            if data_reply.code == 354:  # a server that took DATA without a recipient: end the data, then reset
                self._write(b"\r\n.\r\n")
                self._read_reply()
            self._reset_quietly()
            raise SmtpRecipientsRefused(refused)
        if data_reply.code != 354:
            self._reset_quietly()
            raise SmtpError(f"DATA failed: {data_reply.code} {data_reply.text}", data_reply.code, data_reply.text)
        self._write(wire)
        final = self._reply()
        if final.code != 250:
            self._reset_quietly()
            raise SmtpError(f"the server refused the message: {final.code} {final.text}", final.code, final.text)
        return SmtpSendResult(final, refused, tuple(path for path in paths if path not in refused))

    @staticmethod
    def _render(message: Any, sender: str | None, recipients: Sequence[str] | None) -> tuple[bytes, str, list[str]]:
        """The bytes of a message and its envelope: from a ``MimeMessage`` or a ``MsgMapiMessage`` (Bcc is not in the headers)."""
        from drit_mail.mailfile import MailFile  # the module imports this package
        from drit_mail.mime import MimeMessage

        if isinstance(message, MimeMessage):
            raw = message.to_bytes(include_bcc=False)
            envelope = [*message.recipients, *message.cc, *message.bcc]
            envelope_sender = message.sender
        else:
            raw = _strip_header(MailFile.save(message, format="eml") or b"", ["Bcc"])
            envelope = [
                item.email_address
                for item in getattr(message, "recipients", ())
                if getattr(item, "email_address", None)
            ]
            envelope_sender = getattr(message, "sender_email_address", None) or ""
        return (
            raw,
            (sender if sender is not None else envelope_sender),
            list(recipients if recipients is not None else envelope),
        )

    def send_message(
        self,
        message: Any,
        *,
        sender: str | None = None,
        recipients: Sequence[str] | None = None,
        dkim: DkimSign | None = None,
    ) -> SmtpSendResult:
        """Submit a ``MimeMessage`` or a ``MsgMapiMessage``; the envelope comes from the message unless given. Bcc is not sent in the headers."""
        if message is None:
            raise TypeError("the message must not be None")
        raw, envelope_sender, envelope = self._render(message, sender, recipients)
        return self.send_raw(raw, envelope_sender, envelope, dkim=dkim)

    def send_batch(self, messages: Iterable[Any], *, dkim: DkimSign | None = None) -> SmtpBatchResult:
        """Send several messages over one connection.

        A message that fails does not stop the batch (its item has the ``error``); the batch is *aborted* when the connection is lost
        or the server answers 421 (it is closing the dialogue): the messages after it are not tried.
        """
        if messages is None:
            raise TypeError("messages must not be None")
        queue = list(messages)
        if queue:
            self._ensure_connected()
        items: list[SmtpBatchItem] = []
        aborted = False
        for index, message in enumerate(queue):
            try:
                if message is None:
                    raise TypeError("the message must not be None")
                items.append(SmtpBatchItem(index, result=self.send_message(message, dkim=dkim)))
            except (SmtpError, ValueError, TypeError) as exc:
                items.append(SmtpBatchItem(index, error=exc))
                if self._transport is None or (isinstance(exc, SmtpError) and exc.code == 421):
                    self.close()
                    aborted = True
                    break
        return SmtpBatchResult(tuple(items), aborted)

    def verify(self, address: str) -> SmtpReply:
        """VRFY: the reply is returned whatever it is (252 and 502 are normal answers)."""
        if address is None:
            raise TypeError("address must not be None")
        self._ensure_open()
        self._send(f"VRFY {_path(address)}")
        return self._read_reply()

    def noop(self) -> SmtpReply:
        return self.command("NOOP", 250)

    def reset(self) -> SmtpReply:
        return self.command("RSET", 250)

    def quit(self) -> None:
        """Say QUIT (when the connection is still there) and close it."""
        if self._transport is not None:
            try:
                self._send("QUIT")
                self._read_reply()
            except (SmtpError, OSError):
                pass
        self.close()

    def close(self) -> None:
        if self._transport is not None:
            self._transport.close()
            self._transport = None
            self.is_authenticated = False

    def dispose(self) -> None:
        """QUIT and close; a disposed client does not connect again."""
        self.quit()
        self._disposed = True


__all__ = [
    "SmtpAuthenticationError",
    "SmtpBatchItem",
    "SmtpBatchResult",
    "SmtpClient",
    "SmtpError",
    "SmtpRecipientsRefused",
    "SmtpReply",
    "SmtpSendResult",
    "SmtpServerCapabilities",
    "SmtpTimeoutError",
]
