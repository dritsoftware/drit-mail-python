"""SMTP client against a loopback server over real sockets: whole sessions, real TLS handshakes, certificate checks, batches, sending a MAPI message."""

from __future__ import annotations

import base64
import datetime
import ipaddress
import ssl
import threading
from dataclasses import dataclass, field
from pathlib import Path

import pytest
from mail_servers import make_certificate
from session_server import Session, SessionServer

from drit_mail.mapi import MapiRecipient
from drit_mail.mime import MimeAttachment, MimeMessage
from drit_mail.msg import MsgMapiMessage
from drit_mail.smtp import SmtpAuthenticationError, SmtpClient, SmtpError, SmtpRecipientsRefused
from drit_mail.transport import SslMode, accept_all_certificates


def b64(text: str | bytes) -> str:
    return base64.b64encode(text.encode() if isinstance(text, str) else text).decode()


@dataclass
class Received:
    sender: str
    recipients: list[str]
    data: bytes
    parameters: str = ""


@dataclass
class Dialogue:
    """A configurable SMTP server dialogue: what it offers, who may log in, which addresses it refuses, what it received."""

    extensions: tuple[str, ...] = ("PIPELINING", "8BITMIME", "SMTPUTF8")
    extensions_after_tls: tuple[str, ...] | None = None
    starttls: bool = False
    auth: tuple[str, str] | None = None
    refuse_senders: tuple[str, ...] = ()
    refuse_recipients: tuple[str, ...] = ()
    close_after: int | None = None
    received: list[Received] = field(default_factory=list)
    commands: list[str] = field(default_factory=list)
    tls_seen: list[bool] = field(default_factory=list)
    lock: threading.Lock = field(default_factory=threading.Lock)

    def _ehlo(self, session: Session) -> None:
        offered = list(self.extensions)
        if session.is_tls and self.extensions_after_tls is not None:
            offered = list(self.extensions_after_tls)
        elif self.starttls and not session.is_tls:
            offered.append("STARTTLS")
        if self.auth:
            offered.append("AUTH PLAIN LOGIN")
        lines = ["server.test", *offered]
        for index, line in enumerate(lines):
            session.send_line(("250-" if index < len(lines) - 1 else "250 ") + line)

    def run(self, session: Session) -> None:
        session.send_line("220 server.test ESMTP")
        sender, recipients, parameters, open_transaction = "", [], "", False
        while True:
            line = session.read_line()
            verb = line.split(" ", 1)[0].upper()
            self.commands.append(verb)
            self.tls_seen.append(session.is_tls)
            if verb == "EHLO":
                self._ehlo(session)
            elif verb == "STARTTLS":
                session.send_line("220 2.0.0 Ready to start TLS")
                session.upgrade_tls()
            elif verb == "AUTH":
                self._authenticate(session, line)
            elif verb == "MAIL":
                path, _, parameters = line[len("MAIL FROM:") :].partition(" ")
                sender = path.strip("<>")
                recipients = []
                open_transaction = sender not in self.refuse_senders
                session.send_line("250 2.1.0 OK" if open_transaction else "550 5.1.7 Sender address rejected")
            elif verb == "RCPT":
                address = line[len("RCPT TO:") :].strip("<>")
                if not open_transaction:
                    session.send_line("503 5.5.1 Need MAIL before RCPT")
                elif address in self.refuse_recipients:
                    session.send_line("550 5.1.1 No such user")
                else:
                    recipients.append(address)
                    session.send_line("250 2.1.5 OK")
            elif verb == "DATA" and not recipients:
                session.send_line("503 5.5.1 Need RCPT before DATA")
            elif verb == "DATA":
                session.send_line("354 Start mail input")
                data = self._read_data(session)
                with self.lock:
                    self.received.append(Received(sender, list(recipients), data, parameters))
                    count = len(self.received)
                if self.close_after is not None and count >= self.close_after:
                    return
                session.send_line("250 2.0.0 OK queued")
            elif verb == "RSET":
                open_transaction, recipients = False, []
                session.send_line("250 2.0.0 OK")
            elif verb == "NOOP":
                session.send_line("250 2.0.0 OK")
            elif verb == "QUIT":
                session.send_line("221 2.0.0 Bye")
                return
            else:
                session.send_line("502 5.5.2 Command not recognized")

    def _read_data(self, session: Session) -> bytes:
        lines: list[str] = []
        while True:
            line = session.read_line()
            if line == ".":
                break
            lines.append(line[1:] if line.startswith("..") else line)
        return ("\r\n".join(lines) + "\r\n").encode("utf-8") if lines else b""

    def _authenticate(self, session: Session, line: str) -> None:
        parts = line.split(" ")
        mechanism = parts[1].upper()
        user, password = self.auth or ("", "")
        if mechanism == "PLAIN":
            payload = base64.b64decode(parts[2]) if len(parts) > 2 else b""
            ok = payload == f"\0{user}\0{password}".encode()
        elif mechanism == "LOGIN":
            session.send_line("334 " + b64("Username:"))
            got_user = base64.b64decode(session.read_line()).decode()
            session.send_line("334 " + b64("Password:"))
            got_password = base64.b64decode(session.read_line()).decode()
            ok = (got_user, got_password) == (user, password)
        else:
            ok = False
        session.send_line(
            "235 2.7.0 Authentication successful" if ok else "535 5.7.8 Authentication credentials invalid"
        )


def serve(dialogue: Dialogue, *, cert: tuple[Path, Path] | None = None, implicit_tls: bool = False) -> SessionServer:
    return SessionServer(dialogue.run, cert=cert, implicit_tls=implicit_tls)


def message(
    subject: str = "Test", *, to=("recipient@example.com",), sender="sender@example.com", body="Hello", **extra
) -> MimeMessage:
    return MimeMessage(subject=subject, sender=sender, recipients=list(to), text_body=body, **extra)


def client_for(server: SessionServer, **options) -> SmtpClient:
    options.setdefault("ssl_mode", "none")
    options.setdefault("timeout", 10.0)
    options.setdefault("local_hostname", "client.test")
    return SmtpClient("127.0.0.1", server.port, **options)


@pytest.fixture(scope="module")
def certificate(tmp_path_factory) -> tuple[Path, Path]:
    return make_certificate(tmp_path_factory.mktemp("smtp-cert"))


def trusting(cert: tuple[Path, Path]) -> ssl.SSLContext:
    return ssl.create_default_context(cafile=str(cert[0]))


def make_named_certificate(folder: Path, dns_name: str) -> tuple[Path, Path]:
    """A self-signed certificate for ``dns_name`` only (no address): to connect to 127.0.0.1 with a name that does not match."""
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import rsa
    from cryptography.x509.oid import NameOID

    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, dns_name)])
    now = datetime.datetime.now(datetime.UTC)
    certificate = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(2)
        .not_valid_before(now - datetime.timedelta(days=1))
        .not_valid_after(now + datetime.timedelta(days=30))
        .add_extension(x509.SubjectAlternativeName([x509.DNSName(dns_name)]), critical=False)
        .sign(key, hashes.SHA256())
    )
    cert_path, key_path = folder / "named-cert.pem", folder / "named-key.pem"
    cert_path.write_bytes(certificate.public_bytes(serialization.Encoding.PEM))
    key_path.write_bytes(
        key.private_bytes(
            serialization.Encoding.PEM, serialization.PrivateFormat.TraditionalOpenSSL, serialization.NoEncryption()
        )
    )
    assert ipaddress.ip_address("127.0.0.1")
    return cert_path, key_path


# -- plain sessions -----------------------------------------------------------------------------------------------------------------


def test_a_message_is_delivered_with_its_envelope_and_content() -> None:
    dialogue = Dialogue()
    with serve(dialogue) as server:
        with client_for(server) as client:
            result = client.send_message(message("End to end", body="Hello over a real socket"))
        server.finish()
    assert result.reply.code == 250 and result.accepted == ("recipient@example.com",)
    (received,) = dialogue.received
    assert received.sender == "sender@example.com" and received.recipients == ["recipient@example.com"]
    assert b"Subject: End to end" in received.data and b"Hello over a real socket" in received.data
    assert dialogue.commands[-1] == "QUIT"


def test_a_message_body_with_lines_that_start_with_a_dot_arrives_unchanged() -> None:
    dialogue = Dialogue()
    body = "first\r\n.second line starts with a dot\r\n..third\r\n.\r\nlast"
    with serve(dialogue) as server:
        with client_for(server) as client:
            client.send_message(message("Dots", body=body))
        server.finish()
    text = dialogue.received[0].data.decode()
    for expected in (".second line starts with a dot", "..third", "last"):
        assert expected in text.replace("\r\n", "\n")
    assert "\n.\n" in text.replace("\r\n", "\n")


def test_the_server_refusing_the_sender_is_reported_to_the_caller() -> None:
    dialogue = Dialogue(refuse_senders=("bad@example.com",))
    with serve(dialogue) as server:
        with client_for(server) as client:
            with pytest.raises(SmtpError) as raised:
                client.send_message(message(sender="bad@example.com"))
            client.noop()
        server.finish()
    assert raised.value.code == 550 and dialogue.received == []


def test_a_refused_recipient_does_not_stop_the_delivery_to_the_others() -> None:
    dialogue = Dialogue(refuse_recipients=("bad@example.com",))
    with serve(dialogue) as server:
        with client_for(server) as client:
            result = client.send_message(message(to=("good@example.com", "bad@example.com")))
        server.finish()
    assert result.accepted == ("good@example.com",) and list(result.refused) == ["bad@example.com"]
    assert dialogue.received[0].recipients == ["good@example.com"]


def test_every_recipient_refused_delivers_nothing_and_the_connection_stays_usable() -> None:
    dialogue = Dialogue(refuse_recipients=("bad@example.com",))
    with serve(dialogue) as server:
        with client_for(server) as client:
            with pytest.raises(SmtpRecipientsRefused):
                client.send_message(message(to=("bad@example.com",)))
            assert client.send_message(message(to=("good@example.com",))).accepted == ("good@example.com",)
        server.finish()
    assert [item.recipients for item in dialogue.received] == [["good@example.com"]] and "RSET" in dialogue.commands


def test_a_non_ascii_message_is_delivered_with_the_parameters_the_server_offers() -> None:
    dialogue = Dialogue()
    with serve(dialogue) as server:
        with client_for(server) as client:
            client.send_raw("Subject: x\r\n\r\nHello café\r\n".encode(), "sender@example.com", ["tëst@example.com"])
        server.finish()
    received = dialogue.received[0]
    assert "SMTPUTF8" in received.parameters and "BODY=8BITMIME" in received.parameters
    assert received.recipients == ["tëst@example.com"] and "café".encode() in received.data


def test_a_server_that_does_not_offer_8bitmime_gets_nothing_for_an_8_bit_message() -> None:
    dialogue = Dialogue(extensions=("PIPELINING",))
    with serve(dialogue) as server:
        with client_for(server) as client:
            with pytest.raises(SmtpError, match="8BITMIME"):
                client.send_raw("Subject: x\r\n\r\ncafé\r\n".encode(), "sender@example.com", ["recipient@example.com"])
        server.finish()
    assert dialogue.received == [] and "MAIL" not in dialogue.commands


def test_a_ten_megabyte_attachment_is_delivered_intact() -> None:
    dialogue = Dialogue()
    payload = bytes(range(256)) * (10 * 1024 * 1024 // 256)
    mime = message("Large", body="with attachment")
    mime.attachments.append(MimeAttachment("large.bin", payload))
    with serve(dialogue) as server:
        with client_for(server, timeout=60.0) as client:
            client.send_message(mime)
        server.finish(60.0)
    (received,) = dialogue.received
    (attachment,) = MimeMessage.parse(received.data).attachments
    assert attachment.filename == "large.bin" and attachment.data == payload


# -- logging in ---------------------------------------------------------------------------------------------------------------------


def test_a_login_with_the_right_password_succeeds_and_delivers() -> None:
    dialogue = Dialogue(auth=("user", "secret"))
    with serve(dialogue) as server:
        with client_for(server, user="user", password="secret", allow_plaintext_auth=True) as client:
            assert client.is_authenticated
            client.send_message(message())
        server.finish()
    assert "AUTH" in dialogue.commands and len(dialogue.received) == 1


def test_a_login_with_the_wrong_password_fails_and_nothing_is_delivered() -> None:
    dialogue = Dialogue(auth=("user", "secret"))
    with serve(dialogue) as server:
        client = client_for(server, user="user", password="wrong", allow_plaintext_auth=True)
        with pytest.raises(SmtpAuthenticationError) as raised:
            client.connect()
        client.quit()
        server.finish()
    assert raised.value.code == 535 and dialogue.received == []


def test_a_password_is_not_sent_in_clear_text_unless_the_caller_allows_it() -> None:
    dialogue = Dialogue(auth=("user", "secret"))
    with serve(dialogue) as server:
        client = client_for(server, user="user", password="secret")
        with pytest.raises(SmtpAuthenticationError):
            client.connect()
        client.quit()
        server.finish()
    assert "AUTH" not in dialogue.commands


def test_the_login_mechanism_can_be_chosen() -> None:
    dialogue = Dialogue(auth=("user", "secret"))
    with serve(dialogue) as server:
        with client_for(
            server, user="user", password="secret", auth_mechanism="login", allow_plaintext_auth=True
        ) as client:
            assert client.is_authenticated
        server.finish()


# -- encryption ---------------------------------------------------------------------------------------------------------------------


def test_implicit_tls_delivers_a_message_over_an_encrypted_connection(certificate) -> None:
    dialogue = Dialogue()
    with serve(dialogue, cert=certificate, implicit_tls=True) as server:
        with client_for(server, ssl_mode="implicit", ssl_context=trusting(certificate)) as client:
            assert client.is_encrypted
            client.send_message(message("Implicit TLS"))
        server.finish()
    assert all(dialogue.tls_seen) and len(dialogue.received) == 1


def test_starttls_upgrades_the_connection_and_the_session_continues_encrypted(certificate) -> None:
    dialogue = Dialogue(starttls=True, extensions_after_tls=("PIPELINING", "8BITMIME"))
    with serve(dialogue, cert=certificate) as server:
        with client_for(server, ssl_mode="starttls", ssl_context=trusting(certificate)) as client:
            assert client.is_encrypted
            client.send_message(message("STARTTLS"))
        server.finish()
    assert dialogue.commands[:3] == ["EHLO", "STARTTLS", "EHLO"]
    assert dialogue.tls_seen[:2] == [False, False] and all(dialogue.tls_seen[2:]) and len(dialogue.received) == 1


def test_the_capabilities_are_read_again_after_starttls(certificate) -> None:
    dialogue = Dialogue(starttls=True, auth=("u", "p"), extensions_after_tls=("SIZE 5000",))
    with serve(dialogue, cert=certificate) as server:
        with client_for(server, ssl_mode="starttls", ssl_context=trusting(certificate)) as client:
            assert (
                not client.server_capabilities.supports_starttls and client.server_capabilities.max_message_size == 5000
            )
        server.finish()


def test_a_password_is_sent_after_starttls_without_the_plain_text_switch(certificate) -> None:
    dialogue = Dialogue(starttls=True, auth=("user", "secret"))
    with serve(dialogue, cert=certificate) as server:
        with client_for(
            server, ssl_mode="starttls", ssl_context=trusting(certificate), user="user", password="secret"
        ) as client:
            assert client.is_authenticated and client.is_encrypted
        server.finish()


def test_auto_takes_starttls_when_the_server_offers_it(certificate) -> None:
    dialogue = Dialogue(starttls=True)
    with serve(dialogue, cert=certificate) as server:
        with client_for(server, ssl_mode="auto", ssl_context=trusting(certificate)) as client:
            assert client.is_encrypted
        server.finish()


def test_auto_stays_in_plain_text_when_the_server_does_not_offer_starttls() -> None:
    dialogue = Dialogue()
    with serve(dialogue) as server:
        with client_for(server, ssl_mode="auto") as client:
            assert client.is_connected and not client.is_encrypted
        server.finish()
    assert "STARTTLS" not in dialogue.commands


# -- the certificate ----------------------------------------------------------------------------------------------------------------


def test_a_certificate_that_is_trusted_and_matches_the_address_is_accepted(certificate) -> None:
    with serve(Dialogue(), cert=certificate, implicit_tls=True) as server:
        with client_for(server, ssl_mode="implicit", ssl_context=trusting(certificate)) as client:
            assert client.is_encrypted
        server.finish()


def test_a_certificate_of_an_untrusted_issuer_is_refused_by_default(certificate) -> None:
    with serve(Dialogue(), cert=certificate, implicit_tls=True) as server:
        client = client_for(server, ssl_mode="implicit")
        with pytest.raises((OSError, SmtpError)):
            client.connect()
        assert not client.is_connected


def test_a_certificate_of_an_untrusted_issuer_is_refused_on_starttls_too(certificate) -> None:
    with serve(Dialogue(starttls=True), cert=certificate) as server:
        client = client_for(server, ssl_mode="starttls")
        with pytest.raises((OSError, SmtpError)):
            client.connect()
        assert not client.is_connected


def test_a_certificate_for_another_name_is_refused_even_when_the_issuer_is_trusted(tmp_path) -> None:
    other = make_named_certificate(tmp_path, "mail.other-domain.test")
    with serve(Dialogue(), cert=other, implicit_tls=True) as server:
        client = client_for(server, ssl_mode="implicit", ssl_context=trusting(other))
        with pytest.raises((OSError, SmtpError)):
            client.connect()
        assert not client.is_connected


def test_accepting_all_certificates_accepts_an_untrusted_issuer_and_a_name_that_does_not_match(tmp_path) -> None:
    other = make_named_certificate(tmp_path, "mail.other-domain.test")
    dialogue = Dialogue()
    with serve(dialogue, cert=other, implicit_tls=True) as server:
        with client_for(server, ssl_mode="implicit", ssl_context=accept_all_certificates()) as client:
            assert client.is_encrypted
            client.send_message(message("Accept all"))
        server.finish()
    assert len(dialogue.received) == 1


def test_required_encryption_fails_against_a_server_without_starttls() -> None:
    with serve(Dialogue()) as server:
        client = client_for(server, ssl_mode="auto", require_encryption=True)
        with pytest.raises(SmtpError):
            client.connect()
        assert not client.is_connected


# -- batches ------------------------------------------------------------------------------------------------------------------------


def numbered(count: int) -> list[MimeMessage]:
    return [message(f"batch {i}", to=(f"recipient{i}@example.com",)) for i in range(count)]


def test_a_hundred_messages_are_delivered_over_one_connection() -> None:
    dialogue = Dialogue()
    with serve(dialogue) as server:
        with client_for(server, use_pipelining=False) as client:
            result = client.send_batch(numbered(100))
        server.finish()
    assert (result.total, result.succeeded, result.failed, result.aborted) == (100, 100, 0, False)
    assert dialogue.commands.count("EHLO") == 1
    assert [item.recipients[0] for item in dialogue.received] == [f"recipient{i}@example.com" for i in range(100)]


def test_a_pipelined_batch_delivers_the_same_messages() -> None:
    dialogue = Dialogue()
    with serve(dialogue) as server:
        with client_for(server, use_pipelining=True) as client:
            result = client.send_batch(numbered(25))
        server.finish()
    assert result.succeeded == 25 and len(dialogue.received) == 25


def test_a_message_the_server_refuses_in_the_middle_of_a_batch_does_not_stop_the_others() -> None:
    dialogue = Dialogue(refuse_senders=("bad@example.com",))
    batch = [message("first"), message("refused", sender="bad@example.com"), message("last")]
    with serve(dialogue) as server:
        with client_for(server) as client:
            result = client.send_batch(batch)
        server.finish()
    assert [item.success for item in result.items] == [True, False, True] and not result.aborted
    assert [b"first" in item.data or b"last" in item.data for item in dialogue.received] == [True, True]


def test_a_server_that_drops_the_connection_aborts_the_batch() -> None:
    dialogue = Dialogue(close_after=3)
    with serve(dialogue) as server:
        client = client_for(server, use_pipelining=False)
        client.connect()
        result = client.send_batch(numbered(10))
        server.finish()
    assert result.aborted and result.succeeded == 2 and result.failed == 1 and result.total == 3
    assert len(dialogue.received) == 3 and not client.is_connected


# -- sending a MAPI message --------------------------------------------------------------------------------------------------------


def mapi_message() -> MsgMapiMessage:
    mapi = MsgMapiMessage()
    mapi.subject = "MapiMessage send test"
    mapi.sender_name = "Sender"
    mapi.sender_email_address = "sender@example.com"
    mapi.body = "Hello from MapiMessage!"
    mapi.recipients.append(
        MapiRecipient(display_name="Recipient", email_address="recipient@example.com", recipient_type=1)
    )
    return mapi


def test_a_mapi_message_is_converted_and_sent() -> None:
    dialogue = Dialogue()
    with serve(dialogue) as server:
        with client_for(server, use_pipelining=False) as client:
            result = client.send_message(mapi_message())
        server.finish()
    assert result.reply.code == 250
    (received,) = dialogue.received
    assert received.sender == "sender@example.com" and received.recipients == ["recipient@example.com"]
    parsed = MimeMessage.parse(received.data)
    assert parsed.subject == "MapiMessage send test" and "Hello from MapiMessage!" in parsed.text_body


def test_a_mapi_message_can_be_signed_with_dkim() -> None:
    from functools import partial

    from cryptography.hazmat.primitives.asymmetric import rsa

    from drit_mail.dkim import DkimSigner

    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    dialogue = Dialogue()
    with serve(dialogue) as server:
        with client_for(server, use_pipelining=False) as client:
            client.send_message(
                mapi_message(),
                dkim=partial(
                    DkimSigner.sign,
                    domain="example.com",
                    selector="selector1",
                    private_key=key,
                    headers=["From", "To", "Subject"],
                ),
            )
        server.finish()
    assert b"DKIM-Signature:" in dialogue.received[0].data


def test_no_message_is_refused_when_sending() -> None:
    client = SmtpClient("mock.example.com", 25, ssl_mode="none", local_hostname="client.test")
    with pytest.raises(TypeError):
        client.send_message(None)


# -- time limits --------------------------------------------------------------------------------------------------------------------


def test_a_server_that_does_not_answer_ends_in_a_timeout_error() -> None:
    from drit_mail.smtp import SmtpTimeoutError

    def silent(session: Session) -> None:
        session.send_line("220 server.test ESMTP")
        session.read_line()
        threading.Event().wait(3)

    with SessionServer(silent) as server:
        client = client_for(server, timeout=0.5)
        with pytest.raises(SmtpTimeoutError):
            client.connect()
        assert not client.is_connected


def test_the_default_mode_is_starttls_and_the_default_port_is_587() -> None:
    client = SmtpClient("mail.example.com", local_hostname="client.test")
    assert client.ssl_mode is SslMode.STARTTLS and client.port == 587
