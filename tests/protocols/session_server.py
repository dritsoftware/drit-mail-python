"""A server that runs a script: the test writes the dialogue of one connection as a function, like a mock session.

``SessionServer(handler)`` accepts one connection and calls ``handler(session)``; the session reads the lines of the client and
sends lines. An assertion that fails in the handler is kept and raised by ``finish()`` (a thread cannot fail a test by itself).
"""

from __future__ import annotations

import ssl
import threading
from collections.abc import Callable
from pathlib import Path

from mail_servers import Server, _Connection


class Session:
    def __init__(self, server: SessionServer, connection: _Connection) -> None:
        self._server = server
        self._connection = connection
        self.lines: list[str] = []

    def read_line(self) -> str:
        raw = self._connection.line()
        if raw is None:
            raise AssertionError("the client closed the connection while the server expected a line")
        text = raw.decode("utf-8", "replace")
        self.lines.append(text)
        return text

    def send_line(self, text: str = "") -> None:
        self._connection.send(text + "\r\n")

    def send_data(self, data: bytes) -> None:
        """The lines of ``data`` dot-stuffed and the end of the data (a line with a single dot)."""
        body = data if data.endswith(b"\r\n") or not data else data + b"\r\n"
        out = b""
        for line in body.split(b"\r\n")[:-1]:
            out += (b"." + line if line.startswith(b".") else line) + b"\r\n"
        self._connection.send(out + b".\r\n")

    def upgrade_tls(self) -> None:
        self._server.upgrade(self._connection)

    @property
    def is_tls(self) -> bool:
        return isinstance(self._connection.sock, ssl.SSLSocket)


class SessionServer(Server):
    def __init__(
        self,
        handler: Callable[[Session], None],
        cert: tuple[Path, Path] | None = None,
        implicit_tls: bool = False,
    ) -> None:
        self.handler = handler
        self.errors: list[BaseException] = []
        self.finished = threading.Event()
        self.session: Session | None = None
        super().__init__(cert, implicit_tls)

    def handle(self, connection: _Connection) -> None:
        self.session = Session(self, connection)
        try:
            self.handler(self.session)
        except (OSError, ssl.SSLError):
            pass
        except BaseException as exc:  # noqa: BLE001 - kept for finish()
            self.errors.append(exc)
        finally:
            self.finished.set()

    def finish(self, timeout: float = 10.0) -> None:
        """Wait for the dialogue to end and raise what failed in it."""
        if not self.finished.wait(timeout):
            raise AssertionError("the scripted server did not finish its dialogue")
        if self.errors:
            raise self.errors[0]
