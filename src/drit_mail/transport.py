"""The socket under the SMTP, POP3 and IMAP clients: lines, counted reads, STARTTLS and implicit TLS, time limits."""

from __future__ import annotations

import base64
import ipaddress
import socket
import ssl
from dataclasses import dataclass, field
from enum import StrEnum
from urllib.parse import unquote, urlsplit

from drit_mail.errors import DritMailError

#: the longest line a server may send before the connection is given up (RFC 5321 allows 512, IMAP has no limit; this is a guard)
MAX_LINE_BYTES = 1 << 20


class SslMode(StrEnum):
    """How the connection is protected."""

    NONE = "none"  # plain text
    STARTTLS = "starttls"  # plain text first, then upgraded; the upgrade is required, never silently skipped
    IMPLICIT = "implicit"  # TLS from the first byte (SMTPS 465, POP3S 995, IMAPS 993)
    AUTO = "auto"  # TLS from the first byte on the port of the protocol's TLS service, else STARTTLS when the server offers it, else plain text

    def resolve(self, port: int, implicit_port: int) -> SslMode:
        """``AUTO`` on the implicit-TLS port is ``IMPLICIT``; every other mode is itself."""
        return SslMode.IMPLICIT if self is SslMode.AUTO and port == implicit_port else self

    @classmethod
    def coerce(cls, value: SslMode | str) -> SslMode:
        return value if isinstance(value, cls) else cls(str(value).lower())


def accept_all_certificates() -> ssl.SSLContext:
    """A TLS context that accepts any certificate: an untrusted chain, a name that does not match, an expired certificate.

    The connection is encrypted but not authenticated - whoever answers is trusted. For a test server or a host on a closed
    network whose certificate is known by other means; never for the internet. The default context checks the chain and the host name.
    """
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.check_hostname = False
    context.verify_mode = ssl.CERT_NONE
    return context


class TransportError(DritMailError, OSError):
    """The connection failed or the server sent something no client can continue from."""


_SOCKS_REPLIES = {
    1: "general failure",
    2: "not allowed by the proxy's rules",
    3: "network unreachable",
    4: "host unreachable",
    5: "connection refused",
    6: "TTL expired",
    7: "command not supported",
    8: "address type not supported",
}


def _receive(sock: socket.socket, count: int) -> bytes:
    data = bytearray()
    while len(data) < count:
        chunk = sock.recv(count - len(data))
        if not chunk:
            raise TransportError("the proxy closed the connection")
        data.extend(chunk)
    return bytes(data)


@dataclass(frozen=True)
class Proxy:
    """A SOCKS5 (RFC 1928, with the user name and password of RFC 1929) or HTTP ``CONNECT`` proxy.

    The proxy resolves the server's name. The proxy's own connection is not encrypted: its password, and anything sent before
    TLS, can be read between the client and the proxy.
    """

    kind: str
    host: str
    port: int
    username: str | None = None
    password: str | None = field(default=None, repr=False)

    def __post_init__(self) -> None:
        if self.kind not in ("socks5", "http"):
            raise ValueError("a proxy is socks5 or http")

    @classmethod
    def coerce(cls, value: Proxy | str | None) -> Proxy | None:
        """A ``Proxy``, or one read from ``socks5://user:password@host:port`` or ``http://host:port``."""
        if value is None or isinstance(value, Proxy):
            return value
        parts = urlsplit(value)
        kind = {"socks5": "socks5", "socks5h": "socks5", "http": "http"}.get(parts.scheme.lower())
        if kind is None or not parts.hostname:
            raise ValueError("a proxy URL is socks5://[user:password@]host[:port] or http://...")
        return cls(
            kind,
            parts.hostname,
            parts.port or (1080 if kind == "socks5" else 8080),
            None if parts.username is None else unquote(parts.username),
            None if parts.password is None else unquote(parts.password),
        )

    def connect(self, host: str, port: int, timeout: float | None) -> socket.socket:
        """A socket that is connected to ``host`` and ``port`` through the proxy."""
        if not host or any(c in host for c in "\r\n \0") or not 0 < port < 65536:
            raise TransportError("not a host and port to connect to")
        sock = socket.create_connection((self.host, self.port), timeout=timeout)
        try:
            (self._socks5 if self.kind == "socks5" else self._http)(sock, host, port)
        except BaseException:
            sock.close()
            raise
        return sock

    def _socks5(self, sock: socket.socket, host: str, port: int) -> None:
        methods = b"\x00\x02" if self.username is not None else b"\x00"
        sock.sendall(bytes((5, len(methods))) + methods)
        version, method = _receive(sock, 2)
        if version != 5 or method not in methods:
            raise TransportError("the SOCKS5 proxy accepts none of the offered ways to log in")
        if method == 2:
            user, password = (self.username or "").encode(), (self.password or "").encode()
            if len(user) > 255 or len(password) > 255:
                raise TransportError("a SOCKS5 user name and password have at most 255 bytes")
            sock.sendall(b"\x01" + bytes((len(user),)) + user + bytes((len(password),)) + password)
            if _receive(sock, 2)[1] != 0:
                raise TransportError("the SOCKS5 proxy refused the user name and password")
        try:
            address = ipaddress.ip_address(host)
            target = bytes((1 if address.version == 4 else 4,)) + address.packed
        except ValueError:
            name = host.encode("idna")
            if len(name) > 255:
                raise TransportError("the host name is too long for SOCKS5") from None
            target = bytes((3, len(name))) + name
        sock.sendall(b"\x05\x01\x00" + target + port.to_bytes(2, "big"))
        version, reply, _reserved, kind = _receive(sock, 4)
        if version != 5 or reply != 0:
            raise TransportError(f"the SOCKS5 proxy cannot connect: {_SOCKS_REPLIES.get(reply, f'reply {reply}')}")
        if kind == 3:
            _receive(sock, _receive(sock, 1)[0] + 2)
        else:
            _receive(sock, (4 if kind == 1 else 16) + 2)

    def _http(self, sock: socket.socket, host: str, port: int) -> None:
        target = f"[{host}]:{port}" if ":" in host else f"{host.encode('idna').decode('ascii')}:{port}"
        lines = [f"CONNECT {target} HTTP/1.1", f"Host: {target}"]
        if self.username is not None:
            credentials = base64.b64encode(f"{self.username}:{self.password or ''}".encode()).decode("ascii")
            lines.append(f"Proxy-Authorization: Basic {credentials}")
        sock.sendall(("\r\n".join(lines) + "\r\n\r\n").encode("ascii"))
        answer = bytearray()
        # byte by byte: whatever follows the header belongs to the server behind the proxy
        while not answer.endswith(b"\r\n\r\n"):
            answer.extend(_receive(sock, 1))
            if len(answer) > 65536:
                raise TransportError("the HTTP proxy sent a header that is too long")
        status = bytes(answer).split(b"\r\n", 1)[0].decode("latin-1").split(" ", 2)
        if len(status) < 2 or not status[0].startswith("HTTP/") or not status[1].startswith("2"):
            raise TransportError("the HTTP proxy cannot connect: " + " ".join(status[1:])[:100])


class LineTransport:
    """A connection read by lines (CRLF, a bare LF is accepted) and by byte counts."""

    def __init__(
        self,
        host: str,
        port: int,
        *,
        ssl_mode: SslMode | str = SslMode.NONE,
        timeout: float | None = 30.0,
        ssl_context: ssl.SSLContext | None = None,
        sock: socket.socket | None = None,
        proxy: Proxy | str | None = None,
    ) -> None:
        proxy = Proxy.coerce(proxy)
        if proxy is not None and sock is not None:
            raise ValueError("give a proxy or a connected socket, not both")
        self.host = host
        self.port = port
        self.ssl_mode = SslMode.coerce(ssl_mode)
        self.timeout = timeout
        self._context = ssl_context
        self._buffer = bytearray()
        self.tls_active = False
        self._socket: socket.socket | None = sock
        if proxy is not None:
            self._socket = proxy.connect(host, port, timeout)
        elif sock is None:
            self._socket = socket.create_connection((host, port), timeout=timeout)
        else:
            sock.settimeout(timeout)
        if self.ssl_mode is SslMode.IMPLICIT:
            self.start_tls()

    @property
    def is_open(self) -> bool:
        return self._socket is not None

    def _context_or_default(self) -> ssl.SSLContext:
        return self._context or ssl.create_default_context()  # verifies the certificate and the host name

    def start_tls(self) -> None:
        """Wrap the connection in TLS. Bytes already buffered would be plain text sent before the handshake: refused."""
        if self._buffer:
            raise TransportError("data was received before the TLS handshake")
        if self._socket is None:
            raise TransportError("the connection is closed")
        self._socket = self._context_or_default().wrap_socket(self._socket, server_hostname=self.host)
        self.tls_active = True

    def set_timeout(self, timeout: float | None) -> None:
        self.timeout = timeout
        if self._socket is not None:
            self._socket.settimeout(timeout)

    def write(self, data: bytes) -> None:
        if self._socket is None:
            raise TransportError("the connection is closed")
        self._socket.sendall(data)

    def _fill(self) -> None:
        if self._socket is None:
            raise TransportError("the connection is closed")
        chunk = self._socket.recv(65536)
        if not chunk:
            raise TransportError("the server closed the connection")
        self._buffer.extend(chunk)

    def read_line(self) -> bytes:
        """The next line without its line end."""
        searched = 0
        while True:
            index = self._buffer.find(b"\n", searched)
            if index >= 0:
                line = bytes(self._buffer[:index])
                del self._buffer[: index + 1]
                return line[:-1] if line.endswith(b"\r") else line
            if len(self._buffer) > MAX_LINE_BYTES:
                raise TransportError("the server sent a line that is too long")
            searched = len(self._buffer)
            self._fill()

    def read_exact(self, count: int) -> bytes:
        while len(self._buffer) < count:
            self._fill()
        data = bytes(self._buffer[:count])
        del self._buffer[:count]
        return data

    def close(self) -> None:
        if self._socket is not None:
            try:
                self._socket.close()
            finally:
                self._socket = None
                self._buffer.clear()


__all__ = ["LineTransport", "MAX_LINE_BYTES", "Proxy", "SslMode", "TransportError", "accept_all_certificates"]
