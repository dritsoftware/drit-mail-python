"""DNS TXT lookup: the wire format (RFC 1035) and a client that asks nameservers over UDP, then TCP when the answer is truncated.

DKIM finds the public key of a signer in a TXT record. ``DnsClient`` can be given a ``resolver`` function (portable tests and
deployments that own the DNS transport); without one it queries the nameservers itself.
"""

from __future__ import annotations

import ipaddress
import secrets
import socket
import struct
import time
from collections.abc import Callable, Iterable
from dataclasses import dataclass, field
from enum import IntEnum
from pathlib import Path

from drit_mail.errors import DritMailError

_MAX_LABEL = 63
_MAX_NAME = 253
_MAX_COMPRESSION_JUMPS = 64
_DEFAULT_TIMEOUT = 5.0
# What is asked when the system names no nameserver (the same two as DRIT.Mail for .NET).
_FALLBACK_NAMESERVERS = ("8.8.8.8", "8.8.4.4")


class DnsError(DritMailError, OSError):
    pass


class DnsRecordType(IntEnum):
    A = 1
    NS = 2
    CNAME = 5
    MX = 15
    TXT = 16
    AAAA = 28


class DnsResponseCode(IntEnum):
    NO_ERROR = 0
    FORMAT_ERROR = 1
    SERVER_FAILURE = 2
    NAME_ERROR = 3
    NOT_IMPLEMENTED = 4
    REFUSED = 5


@dataclass(frozen=True)
class DnsTxtRecord:
    name: str
    text: str
    ttl: int | None = None

    @property
    def value(self) -> str:
        return self.text


@dataclass(frozen=True)
class DnsQuestion:
    name: str
    record_type: int = DnsRecordType.TXT
    record_class: int = 1


@dataclass(frozen=True)
class DnsRecord:
    name: str
    record_type: int
    record_class: int
    ttl: int
    rdata: bytes

    @property
    def is_txt(self) -> bool:
        return self.record_type == DnsRecordType.TXT


@dataclass(frozen=True)
class DnsResponse:
    id: int
    response_code: int
    is_authoritative: bool
    is_truncated: bool
    recursion_available: bool
    questions: list[DnsQuestion] = field(default_factory=list)
    answers: list[DnsRecord] = field(default_factory=list)
    authority: list[DnsRecord] = field(default_factory=list)
    additional: list[DnsRecord] = field(default_factory=list)


class DnsMessageCodec:
    """Encode a query and decode a response (RFC 1035 4.1)."""

    @staticmethod
    def encode_query(query_id: int, question: DnsQuestion) -> bytes:
        if question is None:
            raise TypeError("question must not be None")
        _validate_name(question.name)
        header = struct.pack(">HHHHHH", query_id & 0xFFFF, 0x0100, 1, 0, 0, 0)  # QR=0, OPCODE=0, RD=1
        name = b"".join(bytes([len(label)]) + label.encode("ascii") for label in question.name.split(".")) + b"\x00"
        return header + name + struct.pack(">HH", int(question.record_type), question.record_class)

    @staticmethod
    def decode_response(data: bytes) -> DnsResponse:
        if data is None:
            raise TypeError("data must not be None")
        if len(data) < 12:
            raise DnsError("DNS response is too short (minimum 12 bytes for header).")
        reader = _Reader(bytes(data))
        message_id, flags, qd, an, ns, ar = (reader.u16() for _ in range(6))
        if not flags & 0x8000:
            raise DnsError("DNS message has QR=0 (not a response).")
        questions = [DnsQuestion(reader.name(), reader.u16(), reader.u16()) for _ in range(qd)]
        answers = [reader.record() for _ in range(an)]
        authority = [reader.record() for _ in range(ns)]
        additional = [reader.record() for _ in range(ar)]
        return DnsResponse(
            message_id,
            flags & 0x000F,
            bool(flags & 0x0400),
            bool(flags & 0x0200),
            bool(flags & 0x0080),
            questions,
            answers,
            authority,
            additional,
        )

    @staticmethod
    def extract_txt_string(rdata: bytes) -> str:
        """The text of a TXT record: its character-strings (each up to 255 bytes) joined."""
        if rdata is None:
            raise TypeError("rdata must not be None")
        parts: list[bytes] = []
        position = 0
        while position < len(rdata):
            length = rdata[position]
            position += 1
            if position + length > len(rdata):
                raise DnsError("TXT character-string extends past RDATA boundary.")
            parts.append(bytes(rdata[position : position + length]))
            position += length
        return b"".join(parts).decode("ascii", errors="replace")


class _Reader:
    def __init__(self, data: bytes) -> None:
        self.data = data
        self.position = 0

    def _take(self, count: int) -> bytes:
        if count < 0 or self.position + count > len(self.data):
            raise DnsError("DNS message ends before the field is complete.")
        chunk = self.data[self.position : self.position + count]
        self.position += count
        return chunk

    def u16(self) -> int:
        return int(struct.unpack(">H", self._take(2))[0])

    def u32(self) -> int:
        return int(struct.unpack(">I", self._take(4))[0])

    def name(self) -> str:
        labels: list[str] = []
        jumps = 0
        resume: int | None = None
        while True:
            length = self._take(1)[0]
            if length == 0:
                break
            if length & 0xC0 == 0xC0:
                pointer = ((length & 0x3F) << 8) | self._take(1)[0]
                if resume is None:
                    resume = self.position
                jumps += 1
                if jumps > _MAX_COMPRESSION_JUMPS:
                    raise DnsError("Too many compression pointer jumps (possible loop).")
                if pointer >= len(self.data):
                    raise DnsError("A compression pointer points outside the message.")
                self.position = pointer
            elif length & 0xC0 == 0:
                labels.append(self._take(length).decode("ascii", errors="replace"))
            else:
                raise DnsError("A label has a reserved length prefix.")
        if resume is not None:
            self.position = resume
        return ".".join(labels)

    def record(self) -> DnsRecord:
        name = self.name()
        record_type, record_class = self.u16(), self.u16()
        ttl = self.u32()
        return DnsRecord(name, record_type, record_class, ttl, self._take(self.u16()))


def _validate_name(name: str) -> None:
    if name is None:
        raise TypeError("name must not be None")
    if not name:
        raise DnsError("DNS name cannot be empty.")
    if len(name) > _MAX_NAME:
        raise DnsError(f"DNS name exceeds {_MAX_NAME} characters.")
    for label in name.split("."):
        if not label:
            raise DnsError("DNS name contains an empty label.")
        if len(label) > _MAX_LABEL:
            raise DnsError(f"DNS label exceeds {_MAX_LABEL} characters.")


def _normalise_name(name: str) -> str:
    if not name:
        raise DnsError("DNS name cannot be empty.")
    if name.endswith("."):
        name = name[:-1]
    if not name:
        raise DnsError("DNS name cannot be just a root label.")
    _validate_name(name)
    return name.lower()


def _code_name(code: int) -> str:
    try:
        return DnsResponseCode(code).name
    except ValueError:
        return str(code)


def system_nameservers() -> list[str]:
    """The nameservers the system names (``/etc/resolv.conf``), else the fallback pair."""
    servers: list[str] = []
    resolv = Path("/etc/resolv.conf")
    try:
        for line in resolv.read_text(encoding="ascii", errors="ignore").splitlines():
            parts = line.split()
            if len(parts) >= 2 and parts[0] == "nameserver":
                servers.append(parts[1])
    except OSError:
        pass
    return list(dict.fromkeys(servers)) or list(_FALLBACK_NAMESERVERS)


Resolver = Callable[[str, str, str | None], Iterable[DnsTxtRecord | str]]


class DnsClient:
    """Resolve TXT records.

    ``resolver`` replaces the network: ``resolver(name, "TXT", nameserver)`` returns the records (text or ``DnsTxtRecord``).
    Without it the client asks ``nameservers`` (the system's when none are given) in turn, UDP first and TCP when the
    answer is truncated; an answer that is not the answer to the query (another id or question) is ignored.
    """

    def __init__(
        self,
        resolver: Resolver | None = None,
        nameservers: Iterable[str] = (),
        *,
        timeout: float = _DEFAULT_TIMEOUT,
        port: int = 53,
    ) -> None:
        if timeout is None or timeout <= 0:
            raise ValueError("Query timeout must be positive.")
        if not 1 <= port <= 65535:
            raise ValueError("Port must be between 1 and 65535.")
        self._resolver = resolver
        self.nameservers = tuple(nameservers)
        self.timeout = float(timeout)
        self.port = port

    def resolve_txt(self, name: str, *, nameserver: str | None = None) -> list[DnsTxtRecord]:
        if name is None:
            raise TypeError("name must not be None")
        if not name:
            raise ValueError("DNS name is required")
        if self._resolver is not None:
            try:
                return [
                    value if isinstance(value, DnsTxtRecord) else DnsTxtRecord(name, str(value))
                    for value in self._resolver(name, "TXT", nameserver)
                ]
            except (OSError, ValueError) as exc:
                raise DnsError(str(exc)) from exc
        servers = [nameserver] if nameserver else list(self.nameservers) or system_nameservers()
        return [DnsTxtRecord(name, text) for text in self.resolve_txt_records(name, *servers)]

    def resolve_txt_records(self, name: str, *nameservers: str) -> list[str]:
        """The TXT strings of ``name`` from the first nameserver that answers; ``[]`` for a name that does not exist."""
        if name is None:
            raise TypeError("name must not be None")
        if not nameservers:
            raise ValueError("At least one nameserver must be specified.")
        normalised = _normalise_name(name)
        query_id = secrets.randbits(16)  # not guessable: a guessable id makes a forged answer possible
        query = DnsMessageCodec.encode_query(query_id, DnsQuestion(normalised, DnsRecordType.TXT))
        last_error: Exception | None = None
        for server in nameservers:
            try:
                address = ipaddress.ip_address(server)
            except ValueError:
                last_error = DnsError(f"Invalid nameserver address: {server}")
                continue
            try:
                response = self._query_server(query, str(address), query_id, normalised)
            except DnsError as exc:
                last_error = exc
                continue
            except OSError as exc:
                last_error = DnsError(f"DNS query to {server} failed.")
                last_error.__cause__ = exc
                continue
            if response.response_code == DnsResponseCode.NAME_ERROR:
                return []
            if response.response_code != DnsResponseCode.NO_ERROR:
                last_error = DnsError(f"DNS server {server} returned error: {_code_name(response.response_code)}")
                continue
            return [DnsMessageCodec.extract_txt_string(record.rdata) for record in response.answers if record.is_txt]
        error = DnsError(f"Failed to resolve TXT records for '{name}' from any nameserver.")
        error.__cause__ = last_error
        raise error

    # ------------------------------------------------------------------ transport
    def _query_server(self, query: bytes, server: str, query_id: int, name: str) -> DnsResponse:
        response = self._query_udp(query, server, query_id, name)
        if response is None:
            raise DnsError(f"DNS query to {server} returned no response.")
        if response.is_truncated:
            response = self._query_tcp(query, server, query_id, name)
        return response

    @staticmethod
    def _answers(response: DnsResponse, name: str) -> bool:
        if not response.questions:
            # a server that refuses the query (FORMERR, SERVFAIL, ...) may not repeat it
            return response.response_code not in (DnsResponseCode.NO_ERROR, DnsResponseCode.NAME_ERROR)
        question = response.questions[0]
        return (
            len(response.questions) == 1
            and question.record_type == DnsRecordType.TXT
            and question.record_class == 1
            and question.name.rstrip(".").lower() == name.rstrip(".").lower()
        )

    def _query_udp(self, query: bytes, server: str, query_id: int, name: str) -> DnsResponse | None:
        family = socket.AF_INET6 if ":" in server else socket.AF_INET
        deadline = time.monotonic() + self.timeout
        with socket.socket(family, socket.SOCK_DGRAM) as udp:
            udp.connect((server, self.port))  # only datagrams from the nameserver's address and port are received
            udp.settimeout(self.timeout)
            udp.send(query)
            while True:
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    return None
                udp.settimeout(remaining)
                try:
                    data = udp.recv(65535)
                except TimeoutError:
                    return None
                except ConnectionError as exc:  # ICMP port unreachable
                    raise DnsError(f"DNS query to {server} failed.") from exc
                # What is not the answer is not an answer: another id (or a short packet) is ignored and the wait goes on,
                # so that one forged packet does not end the query.
                if len(data) < 12 or struct.unpack(">H", data[:2])[0] != query_id:
                    continue
                try:
                    response = DnsMessageCodec.decode_response(data)
                except DnsError:
                    continue
                if self._answers(response, name):
                    return response

    def _query_tcp(self, query: bytes, server: str, query_id: int, name: str) -> DnsResponse:
        try:
            with socket.create_connection((server, self.port), timeout=self.timeout) as tcp:
                tcp.settimeout(self.timeout)
                tcp.sendall(struct.pack(">H", len(query)) + query)
                length = struct.unpack(">H", _recv_exactly(tcp, 2, "Truncated TCP response (missing length prefix)."))[
                    0
                ]
                if length < 12:
                    raise DnsError("TCP response is too short.")
                response = DnsMessageCodec.decode_response(
                    _recv_exactly(tcp, length, "Connection closed during TCP response read.")
                )
        except OSError as exc:
            if isinstance(exc, DnsError):
                raise
            raise DnsError(f"DNS query to {server} failed.") from exc
        if response.id != query_id or not self._answers(response, name):
            raise DnsError(f"The TCP response of {server} is not the answer to the query.")
        return response


def _recv_exactly(sock: socket.socket, count: int, message: str) -> bytes:
    chunks: list[bytes] = []
    remaining = count
    while remaining:
        chunk = sock.recv(remaining)
        if not chunk:
            raise DnsError(message)
        chunks.append(chunk)
        remaining -= len(chunk)
    return b"".join(chunks)


def resolve_txt(name: str, *, nameserver: str | None = None, resolver: Resolver | None = None) -> list[DnsTxtRecord]:
    return DnsClient(resolver, (nameserver,) if nameserver else ()).resolve_txt(name, nameserver=nameserver)


__all__ = [
    "DnsClient",
    "DnsError",
    "DnsMessageCodec",
    "DnsQuestion",
    "DnsRecord",
    "DnsRecordType",
    "DnsResponse",
    "DnsResponseCode",
    "DnsTxtRecord",
    "resolve_txt",
    "system_nameservers",
]
