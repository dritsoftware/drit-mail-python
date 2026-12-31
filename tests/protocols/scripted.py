"""A socket that plays a script: the lines a server sends and what the client wrote.

``ScriptedSocket(greeting, replies)`` queues ``greeting`` for the client to read; every time the client writes, the next entry of
``replies`` is queued. A reply is a list of lines (``str``, or ``bytes`` for raw data such as a literal); ``{tag}`` in a line is
replaced by the tag of the latest IMAP command (``A0001``...), so ``DONE`` after ``IDLE`` is answered with the tag of the ``IDLE``.
When nothing is queued the client sees the connection closed - or, with ``hold_open``, a read that times out.
"""

from __future__ import annotations

import re


class ScriptedSocket:
    def __init__(
        self, greeting: list[str | bytes] = (), replies: list[list[str | bytes]] = (), *, hold_open: bool = False
    ) -> None:
        self._inbox = bytearray()
        self._replies = [list(reply) for reply in replies]
        self._hold_open = hold_open
        self.sent: list[bytes] = []
        self.closed = False
        self.last_tag = ""
        self._push(greeting)

    def _push(self, lines) -> None:
        for line in lines:
            if isinstance(line, bytes):
                self._inbox += line
            else:
                self._inbox += (line.replace("{tag}", self.last_tag) + "\r\n").encode("utf-8")

    # the part of the socket interface the transport uses
    def sendall(self, data: bytes) -> None:
        self.sent.append(bytes(data))
        first = bytes(data).split(b" ", 1)[0].decode("ascii", "replace").strip()
        if re.fullmatch(r"A\d{4}", first):
            self.last_tag = first
        if self._replies:
            self._push(self._replies.pop(0))

    def recv(self, size: int) -> bytes:
        if not self._inbox:
            if self._hold_open:
                raise TimeoutError("timed out")
            return b""
        chunk = bytes(self._inbox[:size])
        del self._inbox[:size]
        return chunk

    def settimeout(self, _timeout) -> None:
        pass

    def close(self) -> None:
        self.closed = True

    # for assertions
    @property
    def written(self) -> str:
        return b"".join(self.sent).decode("utf-8", "replace")

    @property
    def commands(self) -> list[str]:
        """What the client wrote, one entry per write, without the line end."""
        return [item.decode("utf-8", "replace").rstrip("\r\n") for item in self.sent]


class QueueSocket:
    """A socket with a queue of lines for the client to read, whatever it writes (the writes are only recorded).

    This is the model of a server whose replies do not depend on how the client splits its commands into writes - pipelined
    commands arrive in one write, and the replies are read one after the other. ``max_writes_before_read`` is the longest run of
    writes without a read in between.
    """

    def __init__(self, *lines: str) -> None:
        self._inbox = bytearray()
        self.sent: list[bytes] = []
        self.closed = False
        self.upgraded = False
        self._run = 0
        self.max_writes_before_read = 0
        self.enqueue(*lines)

    def enqueue(self, *lines: str | bytes) -> None:
        for line in lines:
            self._inbox += line if isinstance(line, bytes) else (line + "\r\n").encode("utf-8")

    def sendall(self, data: bytes) -> None:
        self.sent.append(bytes(data))
        self._run += 1
        self.max_writes_before_read = max(self.max_writes_before_read, self._run)

    def recv(self, size: int) -> bytes:
        self._run = 0
        chunk = bytes(self._inbox[:size])
        del self._inbox[:size]
        return chunk

    def settimeout(self, _timeout) -> None:
        pass

    def close(self) -> None:
        self.closed = True

    @property
    def written(self) -> str:
        return b"".join(self.sent).decode("utf-8", "replace")

    @property
    def written_bytes(self) -> bytes:
        return b"".join(self.sent)
