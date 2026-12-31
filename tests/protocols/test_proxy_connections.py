"""SOCKS5 and HTTP CONNECT proxies: the handshake on the wire and a mail session carried through them.

The proxy of these tests records what it is asked for and connects to the loopback mail server whatever the name was, so a
session that works shows that the client did not look the name up itself.
"""

from __future__ import annotations

import base64
import socket
import threading

import pytest
from mail_servers import ImapServer, Server

from drit_mail.imap import ImapClient, ImapError
from drit_mail.pop3 import Pop3Client, Pop3Error
from drit_mail.smtp import SmtpClient, SmtpError
from drit_mail.transport import Proxy, TransportError

NAME = "mail.example.invalid"  # resolves nowhere
MESSAGE = b"Subject: Through a proxy\r\n\r\nbody\r\n"


def read_exactly(sock: socket.socket, count: int) -> bytes:
    data = b""
    while len(data) < count:
        chunk = sock.recv(count - len(data))
        if not chunk:
            raise OSError("closed")
        data += chunk
    return data


def relay(first: socket.socket, second: socket.socket) -> None:
    def pump(source: socket.socket, target: socket.socket) -> None:
        try:
            while chunk := source.recv(65536):
                target.sendall(chunk)
        except OSError:
            pass
        finally:
            for sock in (source, target):
                try:
                    sock.shutdown(socket.SHUT_RDWR)
                except OSError:
                    pass

    back = threading.Thread(target=pump, args=(second, first), daemon=True)
    back.start()
    pump(first, second)
    back.join(5)


class SocksProxy(Server):
    def __init__(self, target: int, *, credentials: tuple[bytes, bytes] | None = None, reply: int = 0) -> None:
        self.target = target
        self.credentials = credentials
        self.reply = reply
        self.asked: list[tuple[str, int]] = []
        super().__init__()

    def handle(self, connection) -> None:
        client = connection.sock
        _version, count = read_exactly(client, 2)
        offered = read_exactly(client, count)
        method = 2 if self.credentials else 0
        if method not in offered:
            client.sendall(b"\x05\xff")
            return
        client.sendall(bytes((5, method)))
        if self.credentials:
            user = read_exactly(client, read_exactly(client, 2)[1])
            password = read_exactly(client, read_exactly(client, 1)[0])
            ok = (user, password) == self.credentials
            client.sendall(b"\x01" + (b"\x00" if ok else b"\x01"))
            if not ok:
                return
        _version, _command, _reserved, kind = read_exactly(client, 4)
        if kind == 3:
            name = read_exactly(client, read_exactly(client, 1)[0]).decode("ascii")
        else:
            name = socket.inet_ntop(
                socket.AF_INET if kind == 1 else socket.AF_INET6, read_exactly(client, 4 if kind == 1 else 16)
            )
        self.asked.append((name, int.from_bytes(read_exactly(client, 2), "big")))
        client.sendall(bytes((5, self.reply, 0, 1)) + bytes(6))
        if self.reply == 0:
            with socket.create_connection(("127.0.0.1", self.target), timeout=10) as server:
                relay(client, server)


class HttpProxy(Server):
    def __init__(
        self, target: int, *, status: str = "200 Connection established", greeting_in_same_packet: bool = False
    ) -> None:
        self.target = target
        self.status = status
        self.together = greeting_in_same_packet
        self.requests: list[list[str]] = []
        super().__init__()

    def handle(self, connection) -> None:
        client = connection.sock
        header = b""
        while not header.endswith(b"\r\n\r\n"):
            header += read_exactly(client, 1)
        self.requests.append(header.decode("ascii").split("\r\n")[:-2])
        answer = f"HTTP/1.1 {self.status}\r\n\r\n".encode()
        if not self.status.startswith("2"):
            client.sendall(answer)
            return
        with socket.create_connection(("127.0.0.1", self.target), timeout=10) as server:
            client.sendall(answer + (server.recv(65536) if self.together else b""))
            relay(client, server)


@pytest.fixture
def imap():
    with ImapServer([MESSAGE]) as server:
        yield server


def read_subject(proxy: str) -> str:
    client = ImapClient.connect(NAME, 143, ssl_mode="none", allow_plaintext_auth=True, proxy=proxy)
    client.login("user", 'p"ss w\\rd')
    client.select("INBOX")
    try:
        return client.fetch_message("1").subject
    finally:
        client.dispose()


def test_a_session_runs_through_a_socks5_proxy_that_looks_the_name_up(imap) -> None:
    with SocksProxy(imap.port) as proxy:
        assert read_subject(f"socks5://127.0.0.1:{proxy.port}") == "Through a proxy"
        assert proxy.asked == [(NAME, 143)]


def test_socks5_logs_in_with_a_name_and_password_that_the_url_percent_encodes(imap) -> None:
    with SocksProxy(imap.port, credentials=(b"a@b", b"p:w/d")) as proxy:
        assert read_subject(f"socks5://a%40b:p%3Aw%2Fd@127.0.0.1:{proxy.port}") == "Through a proxy"


def test_a_session_runs_through_an_http_proxy(imap) -> None:
    with HttpProxy(imap.port) as proxy:
        assert read_subject(f"http://user:secret@127.0.0.1:{proxy.port}") == "Through a proxy"
        request = proxy.requests[0]
        assert request[0] == f"CONNECT {NAME}:143 HTTP/1.1"
        assert "Proxy-Authorization: Basic " + base64.b64encode(b"user:secret").decode() in request


def test_what_the_server_sends_with_the_proxys_answer_is_not_lost(imap) -> None:
    with HttpProxy(imap.port, greeting_in_same_packet=True) as proxy:
        assert read_subject(f"http://127.0.0.1:{proxy.port}") == "Through a proxy"


@pytest.mark.parametrize(
    ("make", "url", "reason"),
    [
        (lambda: SocksProxy(1, credentials=(b"u", b"right")), "socks5://u:wrong@127.0.0.1:{}", "refused the user name"),
        (lambda: SocksProxy(1, credentials=(b"u", b"p")), "socks5://127.0.0.1:{}", "none of the offered"),
        (lambda: SocksProxy(1, reply=5), "socks5://127.0.0.1:{}", "cannot connect"),
        (lambda: HttpProxy(1, status="407 Proxy Authentication Required"), "http://127.0.0.1:{}", "407"),
    ],
)
def test_a_proxy_that_refuses_is_reported(make, url, reason) -> None:
    with make() as proxy, pytest.raises(TransportError, match=reason):
        Proxy.coerce(url.format(proxy.port)).connect(NAME, 143, 5)


@pytest.mark.parametrize(
    ("connect", "error"),
    [
        (lambda url: ImapClient.connect(NAME, 143, ssl_mode="none", proxy=url), ImapError),
        (lambda url: Pop3Client.connect(NAME, 110, ssl_mode="none", proxy=url), Pop3Error),
        (lambda url: SmtpClient(NAME, 25, ssl_mode="none", proxy=url).connect(), SmtpError),
    ],
)
def test_each_client_reports_a_refused_connection_as_its_own_error(connect, error) -> None:
    with HttpProxy(1, status="403 Forbidden") as proxy, pytest.raises(error, match="403"):
        connect(f"http://127.0.0.1:{proxy.port}")


def test_the_proxy_url_has_default_ports_and_the_password_is_not_shown() -> None:
    assert Proxy.coerce("socks5://host").port == 1080
    assert Proxy.coerce("http://host").port == 8080
    assert "secret" not in repr(Proxy.coerce("socks5://u:secret@host"))
    assert Proxy.coerce(None) is None


@pytest.mark.parametrize("value", ["ftp://host", "host:1080", "socks5://"])
def test_what_is_not_a_proxy_url_is_refused(value) -> None:
    with pytest.raises(ValueError):
        Proxy.coerce(value)


def test_a_host_name_cannot_add_lines_to_the_connect_request() -> None:
    with pytest.raises(TransportError):
        Proxy("http", "127.0.0.1", 9).connect("a\r\nX: y", 25, 1)
