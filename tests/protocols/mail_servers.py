"""Small SMTP, POP3 and IMAP servers on the loopback interface for the client tests.

They follow the RFC dialogues (RFC 5321, 1939/2449/2595, 3501/2177) closely enough to test a client end to end - TLS included -
and record what the client sent, so that a test can also check the bytes on the wire.
"""

from __future__ import annotations

import base64
import datetime
import hashlib
import ipaddress
import re
import socket
import ssl
import threading
from pathlib import Path


def make_certificate(folder: Path) -> tuple[Path, Path]:
    """A self-signed certificate for ``localhost`` (and its key) written into ``folder``."""
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import rsa
    from cryptography.x509.oid import NameOID

    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "localhost")])
    now = datetime.datetime.now(datetime.UTC)
    certificate = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(1)
        .not_valid_before(now - datetime.timedelta(days=1))
        .not_valid_after(now + datetime.timedelta(days=30))
        .add_extension(
            x509.SubjectAlternativeName([x509.DNSName("localhost"), x509.IPAddress(ipaddress.ip_address("127.0.0.1"))]),
            critical=False,
        )
        .sign(key, hashes.SHA256())
    )
    cert_path, key_path = folder / "cert.pem", folder / "key.pem"
    cert_path.write_bytes(certificate.public_bytes(serialization.Encoding.PEM))
    key_path.write_bytes(
        key.private_bytes(
            serialization.Encoding.PEM, serialization.PrivateFormat.TraditionalOpenSSL, serialization.NoEncryption()
        )
    )
    return cert_path, key_path


class _Connection:
    """A server-side connection read by lines."""

    def __init__(self, sock: socket.socket) -> None:
        self.sock = sock
        self.buffer = b""
        self.received: list[bytes] = []  # every line the client sent (commands, not message data)

    def line(self) -> bytes | None:
        while b"\n" not in self.buffer:
            try:
                chunk = self.sock.recv(65536)
            except (OSError, ssl.SSLError):
                return None
            if not chunk:
                return None
            self.buffer += chunk
        line, _, self.buffer = self.buffer.partition(b"\n")
        return line.rstrip(b"\r")

    def exact(self, count: int) -> bytes:
        while len(self.buffer) < count:
            self.buffer += self.sock.recv(65536)
        data, self.buffer = self.buffer[:count], self.buffer[count:]
        return data

    def send(self, text: str | bytes) -> None:
        self.sock.sendall(text.encode() if isinstance(text, str) else text)


class Server:
    """Base: accepts connections on a port and runs ``handle`` for each in its own thread."""

    def __init__(self, cert: tuple[Path, Path] | None = None, implicit_tls: bool = False) -> None:
        self._listener = socket.socket()
        self._listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self._listener.bind(("127.0.0.1", 0))
        self._listener.listen(5)
        self.port = self._listener.getsockname()[1]
        self.tls_context: ssl.SSLContext | None = None
        if cert:
            self.tls_context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            self.tls_context.load_cert_chain(str(cert[0]), str(cert[1]))
        self.implicit_tls = implicit_tls
        self.sessions: list[_Connection] = []
        self._threads: list[threading.Thread] = []
        self._stopped = False
        thread = threading.Thread(target=self._accept, daemon=True)
        thread.start()
        self._threads.append(thread)

    def _accept(self) -> None:
        while not self._stopped:
            try:
                sock, _ = self._listener.accept()
            except OSError:
                return
            sock.settimeout(10)
            if self.implicit_tls and self.tls_context:
                try:
                    sock = self.tls_context.wrap_socket(sock, server_side=True)
                except (ssl.SSLError, OSError):
                    sock.close()
                    continue
            connection = _Connection(sock)
            self.sessions.append(connection)
            thread = threading.Thread(target=self._guard, args=(connection,), daemon=True)
            thread.start()
            self._threads.append(thread)

    def _guard(self, connection: _Connection) -> None:
        try:
            self.handle(connection)
        except (OSError, ssl.SSLError):
            pass
        finally:
            try:
                connection.sock.close()
            except OSError:
                pass

    def upgrade(self, connection: _Connection) -> None:
        assert self.tls_context is not None
        connection.sock = self.tls_context.wrap_socket(connection.sock, server_side=True)

    def handle(self, connection: _Connection) -> None:  # pragma: no cover - overridden
        raise NotImplementedError

    def stop(self) -> None:
        self._stopped = True
        self._listener.close()

    def __enter__(self) -> Server:
        return self

    def __exit__(self, *_exc: object) -> None:
        self.stop()


class SmtpServer(Server):
    def __init__(
        self,
        cert=None,
        implicit_tls=False,
        *,
        starttls: bool = True,
        auth: tuple[str, str] | None = ("user", "secret"),
        size_limit: int = 0,
        eight_bit: bool = True,
        refuse: tuple[str, ...] = ("bad@example.test",),
        mechanisms: str = "PLAIN LOGIN",
    ) -> None:
        self.offer_starttls = starttls and cert is not None
        self.auth = auth
        self.size_limit = size_limit
        self.eight_bit = eight_bit
        self.refuse = refuse
        self.mechanisms = mechanisms
        self.messages: list[tuple[str, list[str], bytes, str]] = []  # sender, recipients, data, MAIL FROM line
        super().__init__(cert, implicit_tls)

    def handle(self, c: _Connection) -> None:
        c.send("220 test.local ESMTP ready\r\n")
        secure = isinstance(c.sock, ssl.SSLSocket)
        sender, recipients, mail_line, authenticated = "", [], "", False
        while (raw := c.line()) is not None:
            c.received.append(raw)
            line = raw.decode("utf-8", "replace")
            verb = line.split(" ", 1)[0].upper()
            if verb == "EHLO":
                extensions = ["250-test.local"]
                if self.eight_bit:
                    extensions.append("250-8BITMIME")
                if self.size_limit:
                    extensions.append(f"250-SIZE {self.size_limit}")
                if self.offer_starttls and not secure:
                    extensions.append("250-STARTTLS")
                if self.auth:
                    extensions.append(f"250-AUTH {self.mechanisms}")
                extensions.append("250 PIPELINING")
                c.send("\r\n".join(extensions) + "\r\n")
            elif verb == "STARTTLS":
                c.send("220 go ahead\r\n")
                self.upgrade(c)
                secure = True
            elif verb == "AUTH":
                parts = line.split()
                mechanism = parts[1].upper()
                if mechanism == "PLAIN":
                    given = base64.b64decode(parts[2]).split(b"\0") if len(parts) > 2 else []
                    ok = self.auth is not None and given[1:] == [self.auth[0].encode(), self.auth[1].encode()]
                elif mechanism == "LOGIN":
                    c.send("334 " + base64.b64encode(b"Username:").decode() + "\r\n")
                    user = base64.b64decode(c.line() or b"")
                    c.send("334 " + base64.b64encode(b"Password:").decode() + "\r\n")
                    password = base64.b64decode(c.line() or b"")
                    ok = self.auth is not None and (user, password) == (self.auth[0].encode(), self.auth[1].encode())
                elif mechanism == "XOAUTH2":
                    token = base64.b64decode(parts[2]).decode()
                    ok = f"auth=Bearer {self.auth[1]}" in token if self.auth else False
                    if not ok:
                        c.send("334 " + base64.b64encode(b'{"status":"401"}').decode() + "\r\n")
                        c.line()
                        c.send("535 5.7.8 token rejected\r\n")
                        continue
                else:
                    ok = False
                authenticated = ok
                c.send("235 2.7.0 welcome\r\n" if ok else "535 5.7.8 bad credentials\r\n")
            elif verb == "MAIL":
                mail_line = line
                sender = re.match(r"MAIL FROM:<(.*?)>", line, re.IGNORECASE).group(1)  # type: ignore[union-attr]
                recipients = []
                c.send("250 sender ok\r\n")
            elif verb == "RCPT":
                address = re.match(r"RCPT TO:<(.*?)>", line, re.IGNORECASE).group(1)  # type: ignore[union-attr]
                if address in self.refuse:
                    c.send("550 5.1.1 no such user\r\n")
                else:
                    recipients.append(address)
                    c.send("250 recipient ok\r\n")
            elif verb == "DATA":
                c.send("354 end with <CRLF>.<CRLF>\r\n")
                lines = []
                while (data_line := c.line()) is not None and data_line != b".":
                    lines.append(data_line[1:] if data_line.startswith(b"..") else data_line)
                self.messages.append((sender, recipients, b"\r\n".join(lines) + b"\r\n", mail_line))
                c.send("250 2.0.0 queued\r\n")
            elif verb == "RSET":
                recipients = []
                c.send("250 reset\r\n")
            elif verb == "NOOP":
                c.send("250 ok\r\n")
            elif verb == "QUIT":
                c.send("221 bye\r\n")
                return
            else:
                c.send("502 not implemented\r\n")
            _ = authenticated


class Pop3Server(Server):
    def __init__(
        self, messages: list[bytes], cert=None, implicit_tls=False, *, stls: bool = True, apop: bool = False
    ) -> None:
        self.messages = list(messages)
        self.stls = stls and cert is not None
        self.apop = apop
        self.deleted: set[int] = set()
        self.committed: list[int] = []
        self.timestamp = "<1896.697170952@test.local>"
        super().__init__(cert, implicit_tls)

    def _send_multiline(self, c: _Connection, data: bytes) -> None:
        out = b""
        for line in data.split(b"\r\n"):
            out += (b"." + line if line.startswith(b".") else line) + b"\r\n"
        c.send(out + b".\r\n")

    def handle(self, c: _Connection) -> None:
        c.send("+OK POP3 ready" + (" " + self.timestamp if self.apop else "") + "\r\n")
        user, ok, secure = "", False, isinstance(c.sock, ssl.SSLSocket)
        while (raw := c.line()) is not None:
            c.received.append(raw)
            parts = raw.decode().split(" ")
            verb = parts[0].upper()
            if verb == "CAPA":
                lines = (
                    ["+OK capabilities", "USER", "UIDL", "TOP"] + (["STLS"] if self.stls and not secure else []) + ["."]
                )
                c.send("\r\n".join(lines) + "\r\n")
            elif verb == "STLS":
                c.send("+OK begin TLS\r\n")
                self.upgrade(c)
                secure = True
            elif verb == "USER":
                user = parts[1]
                c.send("+OK\r\n")
            elif verb == "PASS":
                ok = user == "user" and " ".join(parts[1:]) == "secret"
                c.send("+OK logged in\r\n" if ok else "-ERR invalid password\r\n")
            elif verb == "APOP":
                expect = hashlib.md5((self.timestamp + "secret").encode()).hexdigest()
                ok = parts[1] == "user" and parts[2] == expect
                c.send("+OK\r\n" if ok else "-ERR bad digest\r\n")
            elif not ok and verb != "QUIT":
                c.send("-ERR not authenticated\r\n")
            elif verb == "STAT":
                alive = [m for i, m in enumerate(self.messages, 1) if i not in self.deleted]
                c.send(f"+OK {len(alive)} {sum(map(len, alive))}\r\n")
            elif verb == "LIST":
                if len(parts) > 1:
                    number = int(parts[1])
                    c.send(
                        f"+OK {number} {len(self.messages[number - 1])}\r\n"
                        if 1 <= number <= len(self.messages)
                        else "-ERR no such message\r\n"
                    )
                else:
                    c.send(
                        "+OK\r\n"
                        + "".join(f"{i} {len(m)}\r\n" for i, m in enumerate(self.messages, 1) if i not in self.deleted)
                        + ".\r\n"
                    )
            elif verb == "UIDL":
                c.send(
                    "+OK\r\n"
                    + "".join(f"{i} uid{i:04d}\r\n" for i in range(1, len(self.messages) + 1) if i not in self.deleted)
                    + ".\r\n"
                )
            elif verb in ("RETR", "TOP"):
                number = int(parts[1])
                if not 1 <= number <= len(self.messages) or number in self.deleted:
                    c.send("-ERR no such message\r\n")
                    continue
                data = self.messages[number - 1]
                if verb == "TOP":
                    head, _, body = data.partition(b"\r\n\r\n")
                    data = head + b"\r\n\r\n" + b"\r\n".join(body.split(b"\r\n")[: int(parts[2])])
                c.send("+OK follows\r\n")
                self._send_multiline(c, data.rstrip(b"\r\n") if verb == "TOP" else data.removesuffix(b"\r\n"))
            elif verb == "DELE":
                self.deleted.add(int(parts[1]))
                c.send("+OK deleted\r\n")
            elif verb == "RSET":
                self.deleted.clear()
                c.send("+OK\r\n")
            elif verb == "QUIT":
                self.committed = sorted(self.deleted)
                c.send("+OK bye\r\n")
                return
            else:
                c.send("-ERR unknown command\r\n")


class ImapServer(Server):
    """One mailbox ``INBOX`` (messages numbered from 1, uid = 100 + number) and the folders in ``folders``."""

    def __init__(
        self, messages: list[bytes], cert=None, implicit_tls=False, *, starttls: bool = True, move: bool = True
    ) -> None:
        self.move = move
        self.refuse: set[str] = set()  # command words the server answers with NO
        self.subscribed: list[str] = ["INBOX"]
        self.copied: list[tuple[str, list[bytes]]] = []
        self.messages = list(messages)
        self.flags: list[set[str]] = [set() for _ in messages]
        self.folders = ["INBOX", "Sent", "&AOk-t&AOk-"]  # the last one is "été" in modified UTF-7
        self.appended: list[tuple[str, bytes, str]] = []
        self.starttls = starttls and cert is not None
        self.idle_event: str | list[str] | None = None
        self.commands: list[str] = []
        self.search_literals: list[bytes] = []
        super().__init__(cert, implicit_tls)

    def _caps(self, secure: bool) -> str:
        extra = "" if secure or not self.starttls else " STARTTLS"
        login = "" if secure else " LOGINDISABLED" if self.starttls else ""
        return (
            f"IMAP4rev1 IDLE SASL-IR AUTH=PLAIN CHILDREN NAMESPACE UIDPLUS{' MOVE' if self.move else ''}{extra}{login}"
        )

    def handle(self, c: _Connection) -> None:
        secure = isinstance(c.sock, ssl.SSLSocket)
        c.send(f"* OK [CAPABILITY {self._caps(secure)}] ready\r\n")
        authenticated = False
        while (raw := c.line()) is not None:
            c.received.append(raw)
            text = raw.decode("utf-8", "replace")
            self.commands.append(text)
            tag, _, rest = text.partition(" ")
            verb = rest.split(" ", 1)[0].upper()
            args = rest[len(verb) :].strip()
            if verb == "CAPABILITY":
                c.send(f"* CAPABILITY {self._caps(secure)}\r\n{tag} OK done\r\n")
            elif verb == "STARTTLS":
                c.send(f"{tag} OK begin TLS\r\n")
                self.upgrade(c)
                secure = True
            elif verb == "LOGIN":
                user, password = self._astrings(c, args)
                if not secure and self.starttls:
                    c.send(f"{tag} NO [PRIVACYREQUIRED] login disabled\r\n")
                elif (user, password) == ("user", 'p"ss w\\rd'):
                    authenticated = True
                    c.send(f"{tag} OK [CAPABILITY {self._caps(secure)}] logged in\r\n")
                else:
                    c.send(f"{tag} NO [AUTHENTICATIONFAILED] invalid credentials (Failure :-( \r\n")
            elif verb == "AUTHENTICATE":
                mechanism, _, initial = args.partition(" ")
                if not initial:
                    c.send("+ \r\n")
                    initial = (c.line() or b"").decode()
                given = base64.b64decode(initial).split(b"\0")
                if mechanism.upper() == "PLAIN" and given[1:] == [b"user", b"secret"]:
                    authenticated = True
                    c.send(f"{tag} OK authenticated\r\n")
                else:
                    c.send(f"{tag} NO [AUTHENTICATIONFAILED] bad\r\n")
            elif not authenticated and verb not in ("LOGOUT", "NOOP"):
                c.send(f"{tag} BAD login first\r\n")
            elif verb in self.refuse:
                c.send(f"{tag} NO [CANNOT] {verb} refused\r\n")
            elif verb in ("RENAME", "SUBSCRIBE", "UNSUBSCRIBE", "LSUB", "STATUS", "COPY", "MOVE"):
                self._folder_command(c, tag, verb, args)
            elif verb in ("SELECT", "EXAMINE"):
                count = len(self.messages)
                c.send(
                    f"* {count} EXISTS\r\n* 0 RECENT\r\n* FLAGS (\\Seen \\Answered \\Deleted)\r\n"
                    f"* OK [UIDVALIDITY 3857529045] UIDs valid\r\n* OK [UIDNEXT {101 + count}] next\r\n"
                    f"{tag} OK {'[READ-ONLY]' if verb == 'EXAMINE' else '[READ-WRITE]'} done\r\n"
                )
            elif verb == "LIST":
                lines = "".join(
                    f'* LIST (\\HasNoChildren) "/" {name if re.fullmatch("[A-Za-z]+", name) else chr(34) + name + chr(34)}\r\n'
                    for name in self.folders
                )
                c.send(lines + f"{tag} OK done\r\n")
            elif verb in ("SEARCH", "UID", "FETCH"):
                self._search_or_fetch(c, tag, verb, args)
            elif verb == "STORE":
                self._store(c, tag, args, uid=False)
            elif verb == "EXPUNGE":
                gone = [i for i, flags in enumerate(self.flags, 1) if "\\Deleted" in flags]
                out = ""
                for offset, index in enumerate(gone):
                    out += f"* {index - offset} EXPUNGE\r\n"
                self.messages = [m for i, m in enumerate(self.messages, 1) if i not in gone]
                self.flags = [f for i, f in enumerate(self.flags, 1) if i not in gone]
                c.send(out + f"{tag} OK expunged\r\n")
            elif verb == "APPEND":
                match = re.match(r"(\S+)(?: \((.*?)\))?(?: \"[^\"]*\")? \{(\d+)\}$", args)
                assert match
                c.send("+ Ready for literal data\r\n")
                data = c.exact(int(match.group(3)))
                c.line()
                self.appended.append((match.group(1).strip('"'), data, match.group(2) or ""))
                c.send(f"{tag} OK appended\r\n")
            elif verb == "CREATE":
                self.folders.append(self._astrings(c, args)[0])
                c.send(f"{tag} OK done\r\n")
            elif verb == "DELETE":
                name = self._astrings(c, args)[0]
                if name in self.folders:
                    self.folders.remove(name)
                c.send(f"{tag} OK done\r\n")
            elif verb == "CLOSE":
                c.send(f"{tag} OK done\r\n")
            elif verb == "IDLE":
                c.send("+ idling\r\n")
                for event in [self.idle_event] if isinstance(self.idle_event, str) else self.idle_event or []:
                    c.send(f"* {event}\r\n")
                while (done := c.line()) is not None and done.upper() != b"DONE":
                    pass
                c.send(f"{tag} OK idle terminated\r\n")
            elif verb == "NOOP":
                c.send(f"{tag} OK noop\r\n")
            elif verb == "LOGOUT":
                c.send(f"* BYE logging out\r\n{tag} OK done\r\n")
                return
            else:
                c.send(f"{tag} BAD unknown command\r\n")

    def _folder_command(self, c: _Connection, tag: str, verb: str, args: str, uid: bool = False) -> None:
        if verb in ("COPY", "MOVE"):
            spec, _, rest = args.partition(" ")
            target = self._astrings(c, rest)[0]
            chosen = self._numbers(spec, uid)
            self.copied.append((target, [self.messages[i - 1] for i in chosen]))
            out = ""
            if verb == "MOVE":
                for offset, index in enumerate(chosen):
                    out += f"* {index - offset} EXPUNGE\r\n"
                self.messages = [m for i, m in enumerate(self.messages, 1) if i not in chosen]
                self.flags = [f for i, f in enumerate(self.flags, 1) if i not in chosen]
            c.send(out + f"{tag} OK done\r\n")
            return
        names = self._astrings(c, args)
        if verb == "RENAME":
            self.folders = [names[1] if name == names[0] else name for name in self.folders]
        elif verb == "SUBSCRIBE":
            self.subscribed.append(names[0])
        elif verb == "UNSUBSCRIBE":
            self.subscribed = [name for name in self.subscribed if name != names[0]]
        elif verb == "LSUB":
            lines = "".join(
                f'* LSUB () "/" {name if re.fullmatch("[A-Za-z]+", name) else chr(34) + name + chr(34)}\r\n'
                for name in self.subscribed
            )
            c.send(lines + f"{tag} OK done\r\n")
            return
        elif verb == "STATUS":
            wanted = re.search(r"\((.*)\)", args).group(1).split()
            values = {
                "MESSAGES": len(self.messages),
                "RECENT": 0,
                "UNSEEN": sum("\\Seen" not in f for f in self.flags),
                "UIDNEXT": 101 + len(self.messages),
                "UIDVALIDITY": 3857529045,
            }
            c.send(f"* STATUS {names[0]} (" + " ".join(f"{w} {values[w]}" for w in wanted) + f")\r\n{tag} OK done\r\n")
            return
        c.send(f"{tag} OK done\r\n")

    def _astrings(self, c: _Connection, args: str) -> list[str]:
        """The arguments of a command that are quoted strings, literals or atoms."""
        values: list[str] = []
        while True:
            args = args.lstrip()
            if not args:
                return values
            if args[0] == '"':
                out, index = [], 1
                while args[index] != '"':
                    if args[index] == "\\":
                        index += 1
                    out.append(args[index])
                    index += 1
                values.append("".join(out))
                args = args[index + 1 :]
            elif args[0] == "{":
                size = int(args[1 : args.index("}")])
                c.send("+ go ahead\r\n")
                values.append(c.exact(size).decode("utf-8"))
                args = (c.line() or b"").decode()
            else:
                head, _, args = args.partition(" ")
                values.append(head)

    def _numbers(self, spec: str, uid: bool) -> list[int]:
        """Sequence numbers of the messages in a set such as ``1:3,5`` or ``101:*``."""
        chosen: list[int] = []
        for part in spec.split(","):
            first, _, last = part.partition(":")
            last = last or first
            for index in range(1, len(self.messages) + 1):
                key = 100 + index if uid else index
                high = 10**9 if last == "*" else int(last)
                if int(first if first != "*" else "0") <= key <= high:
                    chosen.append(index)
        return sorted(set(chosen))

    def _store(self, c: _Connection, tag: str, args: str, uid: bool) -> None:
        match = re.match(r"(\S+) ([+-]?FLAGS(?:\.SILENT)?) \((.*)\)$", args)
        assert match
        for index in self._numbers(match.group(1), uid):
            flags = set(match.group(3).split())
            current = self.flags[index - 1]
            if match.group(2).startswith("+"):
                current |= flags
            elif match.group(2).startswith("-"):
                current -= flags
            else:
                self.flags[index - 1] = flags
        c.send(f"{tag} OK stored\r\n")

    def _search_or_fetch(self, c: _Connection, tag: str, verb: str, args: str) -> None:
        uid = verb == "UID"
        if uid:
            verb, _, args = args.partition(" ")
            verb = verb.upper()
        if verb in self.refuse:
            c.send(f"{tag} NO [CANNOT] {verb} refused\r\n")
        elif verb == "STORE":
            self._store(c, tag, args, uid)
        elif verb == "SEARCH":
            args = self._inline_literals(c, args)
            hits = [i for i in range(1, len(self.messages) + 1) if self._matches(i, args)]
            numbers = " ".join(str(100 + i if uid else i) for i in hits)
            c.send(f"* SEARCH {numbers}\r\n".replace("SEARCH \r", "SEARCH\r") + f"{tag} OK search done\r\n")
        elif verb in ("COPY", "MOVE"):
            if verb in self.refuse:
                c.send(f"{tag} NO [CANNOT] {verb} refused\r\n")
            else:
                self._folder_command(c, tag, verb, args, uid)
        elif verb == "FETCH" and "BODY" not in args:
            spec, _, items = args.partition(" ")
            wanted = items.strip("()").split()
            out = ""
            for index in self._numbers(spec, uid):
                fields = []
                if uid or "UID" in wanted:
                    fields.append(f"UID {100 + index}")
                for word in wanted:
                    message = self.messages[index - 1]
                    if word == "FLAGS":
                        fields.append("FLAGS (" + " ".join(sorted(self.flags[index - 1])) + ")")
                    elif word == "RFC822.SIZE":
                        fields.append(f"RFC822.SIZE {len(message)}")
                    elif word == "INTERNALDATE":
                        fields.append('INTERNALDATE "01-Jan-2026 00:00:00 +0000"')
                    elif word == "ENVELOPE":
                        subject = self._header(message.decode("utf-8", "replace"), "Subject")
                        fields.append(f'ENVELOPE (NIL "{subject}" NIL NIL NIL NIL NIL NIL NIL NIL)')
                out += f"* {index} FETCH (" + " ".join(fields) + ")\r\n"
            c.send(out + f"{tag} OK fetch done\r\n")
        elif verb == "FETCH":
            match = re.match(r"(\S+) \(UID BODY\.PEEK\[\](?:<(\d+)\.(\d+)>)?\)$", args)
            assert match, args
            out = b""
            for index in self._numbers(match.group(1), uid):
                data = self.messages[index - 1]
                origin = ""
                if match.group(2) is not None:
                    start = int(match.group(2))
                    data = data[start : start + int(match.group(3))]
                    origin = f"<{start}>"
                out += (
                    f"* {index} FETCH (UID {100 + index} BODY[]{origin} {{{len(data)}}}\r\n".encode() + data + b")\r\n"
                )
            c.send(out + f"{tag} OK fetch done\r\n".encode())
        else:
            c.send(f"{tag} BAD unknown\r\n")

    def _inline_literals(self, c: _Connection, args: str) -> str:
        """Read the literals a command ends with and put each back into the text as a quoted string (kept in ``search_literals``)."""
        while match := re.search(r"\{(\d+)\}$", args):
            c.send("+ go ahead\r\n")
            data = c.exact(int(match.group(1)))
            self.search_literals.append(data)
            quoted = data.decode("utf-8").replace("\\", "\\\\").replace('"', '\\"')
            args = args[: match.start()] + '"' + quoted + '"' + (c.line() or b"").decode("utf-8").rstrip("\r\n")
        return args

    def _matches(self, index: int, criteria: str) -> bool:
        """Evaluate a SEARCH expression (AND of terms; OR, NOT, parentheses, the common keys and flags) against message ``index``."""
        tokens = re.findall(r'"(?:[^"\\]|\\.)*"|\(|\)|[^\s()]+', re.sub(r"^CHARSET \S+ ", "", criteria))
        position = 0

        def text(token: str) -> str:
            return token[1:-1].replace('\\"', '"').replace("\\\\", "\\") if token.startswith('"') else token

        def term() -> bool:
            nonlocal position
            token = tokens[position]
            position += 1
            word = token.upper()
            message = self.messages[index - 1].decode("utf-8", "replace")
            flags = self.flags[index - 1]
            if token == "(":
                result = True
                while tokens[position] != ")":
                    result = term() and result
                position += 1
                return result
            if word == "OR":
                left = term()
                right = term()
                return left or right
            if word == "NOT":
                return not term()
            if word in ("FROM", "TO", "CC", "BCC", "SUBJECT"):
                value = text(tokens[position])
                position += 1
                return value.lower() in self._header(message, word).lower()
            if word == "HEADER":
                name, value = text(tokens[position]), text(tokens[position + 1])
                position += 2
                return value.lower() in self._header(message, name).lower()
            if word in ("BODY", "TEXT"):
                value = text(tokens[position])
                position += 1
                haystack = message if word == "TEXT" else message.partition("\r\n\r\n")[2]
                return value.lower() in haystack.lower()
            if word in (
                "SINCE",
                "BEFORE",
                "ON",
                "SENTSINCE",
                "SENTBEFORE",
                "SENTON",
                "UID",
                "LARGER",
                "SMALLER",
                "KEYWORD",
                "UNKEYWORD",
            ):
                position += 1  # the messages of this server carry no dates, sizes or keywords: the term matches
                return True
            seen = {
                "SEEN": "\\Seen",
                "ANSWERED": "\\Answered",
                "FLAGGED": "\\Flagged",
                "DELETED": "\\Deleted",
                "DRAFT": "\\Draft",
            }
            if word in seen:
                return seen[word] in flags
            if word.startswith("UN") and word[2:] in seen:
                return seen[word[2:]] not in flags
            return True  # ALL, NEW, OLD, RECENT

        result = True
        while position < len(tokens):
            result = term() and result
        return result

    @staticmethod
    def _header(message: str, name: str) -> str:
        match = re.search(rf"^{name}:(.*)$", message, re.IGNORECASE | re.MULTILINE)
        return match.group(1).strip() if match else ""
