"""SMTP client against a scripted server: commands on the wire, replies, extensions, authentication, TLS modes, batches, pipelining.

The server is a queue of reply lines (``QueueSocket``): what the client writes is recorded, what it reads is what was queued - so a
test lists the replies the server gives, in order, and then looks at the commands the client sent.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
from datetime import UTC
from functools import partial

import pytest
from scripted import QueueSocket

from drit_mail.mime import MimeMessage
from drit_mail.smtp import (
    SmtpAuthenticationError,
    SmtpClient,
    SmtpError,
    SmtpRecipientsRefused,
    SmtpReply,
    SmtpServerCapabilities,
    SmtpTimeoutError,
)
from drit_mail.transport import LineTransport


def b64(text: str | bytes) -> str:
    return base64.b64encode(text.encode() if isinstance(text, str) else text).decode()


def ehlo(*extensions: str, name: str = "mock.example.com") -> list[str]:
    if not extensions:
        return [f"250 {name}"]
    return [f"250-{name}", *(f"250-{item}" for item in extensions[:-1]), f"250 {extensions[-1]}"]


OK_MAIL, OK_RCPT, OK_DATA, OK_QUEUED = "250 2.1.0 OK", "250 2.1.5 OK", "354 Start mail input", "250 2.0.0 OK queued"
TRANSACTION = [OK_MAIL, OK_RCPT, OK_DATA, OK_QUEUED]


def smtp(*replies: str, extensions: tuple[str, ...] = ("PIPELINING",), connect: bool = True, **options):
    """A client connected to a server that greets, answers EHLO with ``extensions`` and then gives ``replies``."""
    sock = QueueSocket("220 mock ESMTP", *ehlo(*extensions), *replies)
    options.setdefault("ssl_mode", "none")
    options.setdefault("use_pipelining", False)
    options.setdefault("allow_plaintext_auth", True)
    client = SmtpClient("mock.example.com", 25, sock=sock, local_hostname="client.test", **options)
    if connect:
        client.connect()
    return client, sock


def message(
    subject: str = "Test", *, to=("recipient@example.com",), cc=(), sender="sender@example.com", body="Hello", **extra
) -> MimeMessage:
    return MimeMessage(subject=subject, sender=sender, recipients=list(to), cc=list(cc), text_body=body, **extra)


@pytest.fixture
def tls(monkeypatch):
    """The TLS upgrade of ``LineTransport`` replaced by a record: the scripted socket is not a real socket."""
    calls: list[str] = []

    def fake(self: LineTransport) -> None:
        calls.append(self.host)
        self.tls_active = True

    monkeypatch.setattr(LineTransport, "start_tls", fake)
    return calls


# -- commands -----------------------------------------------------------------------------------------------------------------------


def test_the_greeting_is_read_and_ehlo_is_sent_with_the_client_name() -> None:
    client, sock = smtp(extensions=("PIPELINING", "SIZE 10485760"))
    caps = client.server_capabilities
    assert (
        client.is_connected
        and caps.supports_pipelining
        and caps.max_message_size == 10485760
        and caps.server_name == "mock.example.com"
    )
    assert "EHLO client.test\r\n" in sock.written


def test_helo_is_the_fallback_when_ehlo_is_not_known() -> None:
    sock = QueueSocket("220 mock ESMTP", "500 Command not recognized", "250 mock.example.com")
    client = SmtpClient("mock.example.com", 25, ssl_mode="none", sock=sock, local_hostname="client.test")
    client.connect()
    assert sock.written == "EHLO client.test\r\nHELO client.test\r\n" and client.is_connected


def test_a_greeting_that_is_not_220_is_an_error_and_closes_the_connection() -> None:
    sock = QueueSocket("421 Service not available")
    client = SmtpClient("mock.example.com", 25, ssl_mode="none", sock=sock)
    with pytest.raises(SmtpError) as raised:
        client.connect()
    assert raised.value.code == 421 and not client.is_connected and sock.closed


def test_a_connected_client_cannot_connect_again() -> None:
    client, _ = smtp()
    with pytest.raises(SmtpError):
        client.connect()


def test_mail_from_rcpt_to_and_data_are_sent() -> None:
    client, sock = smtp(*TRANSACTION)
    result = client.send_message(message())
    assert result.reply.code == 250 and result.accepted == ("recipient@example.com",) and result.refused == {}
    written = sock.written
    assert (
        "MAIL FROM:<sender@example.com>\r\n" in written
        and "RCPT TO:<recipient@example.com>\r\n" in written
        and "DATA\r\n" in written
    )


def test_a_mail_from_without_a_sender_is_the_empty_path() -> None:
    client, sock = smtp(*TRANSACTION)
    client.send_raw(b"Subject: bounce\r\n\r\nx\r\n", "", ["recipient@example.com"])
    assert "MAIL FROM:<>\r\n" in sock.written


def test_the_session_commands_noop_reset_and_quit() -> None:
    client, sock = smtp("250 OK", "250 OK", "221 Bye")
    client.noop()
    client.reset()
    client.quit()
    assert sock.written.endswith("NOOP\r\nRSET\r\nQUIT\r\n") and not client.is_connected


def test_quit_when_not_connected_writes_nothing() -> None:
    client, sock = smtp(connect=False)
    client.quit()
    assert not client.is_connected and sock.sent == []


def test_a_command_with_a_line_break_is_refused_and_not_written() -> None:
    client, sock = smtp()
    before = list(sock.sent)
    with pytest.raises(ValueError):
        client.command("NOOP\r\nRSET")
    assert sock.sent == before


@pytest.mark.parametrize(
    "address", ["a b@example.com", "a@example.com>\r\nRCPT TO:<x@y", "a<b@example.com", "a\x00b@example.com"]
)
def test_an_address_that_could_add_a_command_is_refused_before_anything_is_sent(address: str) -> None:
    client, sock = smtp()
    before = list(sock.sent)
    with pytest.raises(ValueError):
        client.send_raw(b"x\r\n", "sender@example.com", [address])
    assert sock.sent == before


# -- reading the replies ------------------------------------------------------------------------------------------------------------


def reply_of(*lines: str) -> SmtpReply:
    sock = QueueSocket(*lines)
    client = SmtpClient("x", 25, ssl_mode="none", sock=sock, local_hostname="client.test")
    client._transport = LineTransport("x", 25, sock=sock)
    return client._read_reply()


def test_a_single_line_reply_has_code_text_and_lines() -> None:
    reply = reply_of("250 OK")
    assert (reply.code, reply.text, reply.lines, reply.is_positive) == (250, "OK", ("OK",), True)


def test_a_multi_line_reply_is_assembled() -> None:
    sock = QueueSocket("250-mock.example.com", "250-PIPELINING", "250 SIZE 10485760")
    client = SmtpClient("x", 25, ssl_mode="none", sock=sock, local_hostname="client.test")
    client._transport = LineTransport("x", 25, sock=sock)
    reply = client._read_reply()
    assert reply.code == 250 and reply.lines == ("mock.example.com", "PIPELINING", "SIZE 10485760")
    assert str(reply) == "250 mock.example.com PIPELINING SIZE 10485760"


def test_the_enhanced_status_code_is_read_from_the_first_line() -> None:
    assert reply_of("250 2.1.0 OK").enhanced_status_code == "2.1.0"
    assert reply_of("250-2.1.0 sender OK", "250 2.1.5 recipient OK").enhanced_status_code == "2.1.0"


def test_a_reply_without_an_enhanced_status_code_has_none() -> None:
    assert reply_of("250 OK").enhanced_status_code is None
    assert reply_of("250 2.1 OK").enhanced_status_code is None


@pytest.mark.parametrize("line", ["22", "ABC text", "250*OK", ""])
def test_a_line_that_is_not_a_reply_is_an_error(line: str) -> None:
    with pytest.raises(SmtpError):
        reply_of(line)


def test_a_closed_connection_is_an_error() -> None:
    with pytest.raises(SmtpError):
        reply_of()


def test_the_lines_of_a_reply_must_have_the_same_code() -> None:
    with pytest.raises(SmtpError):
        reply_of("250-first", "251 second")


def test_a_421_reply_is_a_transient_negative() -> None:
    reply = reply_of("421 Service not available, closing")
    assert reply.code == 421 and reply.is_transient_negative and reply.is_negative and not reply.is_positive


@pytest.mark.parametrize(
    ("code", "positive", "transient", "permanent"),
    [(250, True, False, False), (354, False, False, False), (450, False, True, False), (550, False, False, True)],
)
def test_the_class_of_a_reply_follows_its_first_digit(
    code: int, positive: bool, transient: bool, permanent: bool
) -> None:
    reply = SmtpReply(code, ("text",))
    assert (reply.is_positive, reply.is_transient_negative, reply.is_permanent_negative) == (
        positive,
        transient,
        permanent,
    )
    assert reply.is_negative == (transient or permanent)


def test_a_reply_knows_its_code_and_its_text() -> None:
    reply = SmtpReply(354, ("Start mail input",))
    assert reply.is_code(354) and not reply.is_code(250) and str(reply) == "354 Start mail input"
    assert SmtpReply(250, ("a", "b", "c")).lines == ("a", "b", "c")


# -- what the server offers ---------------------------------------------------------------------------------------------------------


def caps(*lines: str) -> SmtpServerCapabilities:
    return SmtpServerCapabilities.parse(SmtpReply(250, tuple(lines)))


def test_several_extensions_are_parsed() -> None:
    parsed = caps("mock.example.com", "PIPELINING", "SIZE 10485760", "8BITMIME")
    assert (
        parsed.supports_pipelining
        and parsed.supports_8bitmime
        and not parsed.supports_starttls
        and not parsed.supports_smtputf8
    )
    assert parsed.max_message_size == 10485760 and parsed.server_name == "mock.example.com"


def test_the_auth_mechanisms_are_listed() -> None:
    assert caps("mock.example.com", "AUTH PLAIN LOGIN CRAM-MD5").auth_mechanisms == ("PLAIN", "LOGIN", "CRAM-MD5")


def test_starttls_smtputf8_and_enhanced_status_codes_are_detected() -> None:
    parsed = caps("mock.example.com", "STARTTLS", "SMTPUTF8", "ENHANCEDSTATUSCODES")
    assert parsed.supports_starttls and parsed.supports_smtputf8 and parsed.supports_enhanced_status_codes


def test_size_without_a_value_has_no_limit() -> None:
    assert caps("mock.example.com", "SIZE").max_message_size is None


def test_auth_without_mechanisms_has_none() -> None:
    assert caps("mock.example.com", "AUTH").auth_mechanisms == ()


def test_a_greeting_without_extensions_offers_nothing() -> None:
    parsed = caps("mock.example.com")
    assert not (
        parsed.supports_pipelining or parsed.supports_starttls or parsed.supports_8bitmime or parsed.supports_smtputf8
    )
    assert parsed.max_message_size is None and parsed.auth_mechanisms == () and parsed.server_name == "mock.example.com"


def test_the_empty_capabilities_offer_nothing() -> None:
    parsed = SmtpServerCapabilities.EMPTY
    assert (
        not (parsed.supports_pipelining or parsed.supports_starttls)
        and parsed.server_name == ""
        and parsed.auth_mechanisms == ()
    )


def test_no_reply_is_refused() -> None:
    with pytest.raises(TypeError):
        SmtpServerCapabilities.parse(None)  # type: ignore[arg-type]


def test_a_full_gmail_style_ehlo_is_parsed() -> None:
    parsed = caps(
        "gmail-smtp-in.l.google.com at your service",
        "PIPELINING",
        "SIZE 35882577",
        "8BITMIME",
        "STARTTLS",
        "ENHANCEDSTATUSCODES",
        "SMTPUTF8",
    )
    assert (
        parsed.supports_pipelining
        and parsed.supports_starttls
        and parsed.supports_8bitmime
        and parsed.supports_smtputf8
    )
    assert (
        parsed.supports_enhanced_status_codes
        and parsed.max_message_size == 35882577
        and parsed.server_name == "gmail-smtp-in.l.google.com"
    )


# -- the data ------------------------------------------------------------------------------------------------------------------------


def wire_of(raw: bytes) -> bytes:
    """What goes over the wire after the DATA command for ``raw``."""
    client, sock = smtp(*TRANSACTION)
    client.send_raw(raw, "sender@example.com", ["recipient@example.com"])
    return sock.written_bytes.split(b"DATA\r\n", 1)[1]


@pytest.mark.parametrize(
    ("raw", "expected"),
    [
        (b"Hello, world!\r\n", b"Hello, world!\r\n.\r\n"),
        (b".dot-line\r\n", b"..dot-line\r\n.\r\n"),
        (b"..dots\r\n", b"...dots\r\n.\r\n"),
        (b"Hello", b"Hello\r\n.\r\n"),
        (b"", b"\r\n.\r\n"),
        (b"Line 1\r\n.dot-line\r\nLine 3\r\n", b"Line 1\r\n..dot-line\r\nLine 3\r\n.\r\n"),
        (b"a\nb\rc\r\n", b"a\r\nb\r\nc\r\n.\r\n"),
    ],
)
def test_the_data_is_dot_stuffed_and_ends_with_a_line_with_a_dot(raw: bytes, expected: bytes) -> None:
    assert wire_of(raw) == expected


def test_no_message_is_refused() -> None:
    client, _ = smtp()
    with pytest.raises(TypeError):
        client.send_raw(None, "a@example.com", ["b@example.com"])  # type: ignore[arg-type]
    with pytest.raises(TypeError):
        client.send_message(None)


# -- failures of a transaction ------------------------------------------------------------------------------------------------------


def test_a_rejected_sender_is_an_error_and_no_rcpt_or_data_is_sent() -> None:
    client, sock = smtp("550 5.1.7 Sender address rejected", "250 OK")
    with pytest.raises(SmtpError) as raised:
        client.send_message(message())
    assert raised.value.code == 550
    assert "RCPT TO" not in sock.written and "DATA" not in sock.written


def test_a_rejected_recipient_is_reported_and_the_message_goes_to_the_others() -> None:
    client, _ = smtp(OK_MAIL, OK_RCPT, "550 5.1.1 No such user", OK_DATA, OK_QUEUED)
    result = client.send_message(message(to=("good@example.com",), cc=("bad@example.com",)))
    assert result.accepted == ("good@example.com",) and list(result.refused) == ["bad@example.com"]
    assert result.refused["bad@example.com"][0] == 550


def test_when_every_recipient_is_rejected_the_transaction_is_reset_and_no_data_is_sent() -> None:
    client, sock = smtp(OK_MAIL, "550 5.1.1 No such user", "250 2.0.0 OK")
    with pytest.raises(SmtpRecipientsRefused) as raised:
        client.send_message(message(to=("bad@example.com",)))
    assert list(raised.value.refused) == ["bad@example.com"]
    assert "RSET" in sock.written and "DATA" not in sock.written


def test_a_rejected_data_command_resets_the_transaction() -> None:
    client, sock = smtp(OK_MAIL, OK_RCPT, "451 Requested action aborted", "250 2.0.0 OK")
    with pytest.raises(SmtpError) as raised:
        client.send_message(message())
    assert raised.value.code == 451 and "RSET" in sock.written


def test_a_rejected_message_resets_the_transaction() -> None:
    client, sock = smtp(OK_MAIL, OK_RCPT, OK_DATA, "554 5.6.0 rejected as spam", "250 OK")
    with pytest.raises(SmtpError) as raised:
        client.send_message(message())
    assert raised.value.code == 554 and sock.written.endswith("RSET\r\n")


def test_a_message_without_recipients_is_refused() -> None:
    client, _ = smtp()
    with pytest.raises(ValueError):
        client.send_message(message(to=()))


def test_a_message_with_too_many_recipients_is_refused_before_a_command() -> None:
    client, sock = smtp(max_recipients=2)
    before = list(sock.sent)
    with pytest.raises(SmtpError):
        client.send_message(message(to=("r1@example.com", "r2@example.com", "r3@example.com")))
    assert sock.sent == before


def test_the_bcc_recipients_are_in_the_envelope_and_not_in_the_headers() -> None:
    client, sock = smtp(OK_MAIL, OK_RCPT, OK_RCPT, OK_RCPT, OK_DATA, OK_QUEUED)
    client.send_message(message(to=("to@example.com",), cc=("cc@example.com",), bcc=["secret@example.com"]))
    written = sock.written
    assert "RCPT TO:<secret@example.com>\r\n" in written
    assert written.split("DATA\r\n", 1)[1].count("secret@example.com") == 0


def test_the_client_connects_when_a_message_is_sent_and_it_is_not_connected() -> None:
    client, sock = smtp(*TRANSACTION, connect=False)
    assert not client.is_connected
    assert client.send_message(message()).reply.code == 250
    assert client.is_connected


def test_the_client_does_not_connect_by_itself_when_auto_connect_is_off() -> None:
    client, sock = smtp(connect=False, auto_connect=False)
    with pytest.raises(SmtpError):
        client.send_message(message())
    assert sock.sent == []


def test_a_disposed_client_refuses_to_send() -> None:
    client, _ = smtp(*TRANSACTION, "221 bye")
    client.dispose()
    with pytest.raises(SmtpError):
        client.send_message(message())
    with pytest.raises(SmtpError):
        client.connect()


# -- authentication -----------------------------------------------------------------------------------------------------------------


def test_connect_logs_in_with_plain_when_credentials_are_given() -> None:
    client, sock = smtp("235 2.7.0 OK", extensions=("PIPELINING", "AUTH PLAIN LOGIN"), user="user", password="pass")
    assert client.is_authenticated
    assert "AUTH PLAIN " + b64(b"\0user\0pass") + "\r\n" in sock.written


def test_connect_logs_in_with_the_preferred_mechanism() -> None:
    client, sock = smtp(
        "334 " + b64("Username:"),
        "334 " + b64("Password:"),
        "235 2.7.0 OK",
        extensions=("AUTH PLAIN LOGIN",),
        user="user",
        password="pass",
        auth_mechanism="login",
    )
    assert client.is_authenticated
    assert sock.written.endswith(f"AUTH LOGIN\r\n{b64('user')}\r\n{b64('pass')}\r\n")


def test_cram_md5_answers_the_challenge_with_the_hmac() -> None:
    challenge = "<test>"
    client, sock = smtp(
        "334 " + b64(challenge), "235 2.7.0 OK", extensions=("AUTH CRAM-MD5",), user="user", password="pass"
    )
    digest = hmac.new(b"pass", challenge.encode(), hashlib.md5).hexdigest()
    assert client.is_authenticated and sock.written.endswith(f"AUTH CRAM-MD5\r\n{b64(f'user {digest}')}\r\n")


def test_connect_logs_in_with_xoauth2_when_a_token_is_given() -> None:
    client, sock = smtp(
        "235 2.7.0 OK", extensions=("AUTH XOAUTH2 PLAIN",), user="user@gmail.com", oauth2_token="ya29.token"
    )
    assert client.is_authenticated
    assert (
        f"AUTH XOAUTH2 {b64('user=user@gmail.com' + chr(1) + 'auth=Bearer ya29.token' + chr(1) + chr(1))}\r\n"
        in sock.written
    )


def test_connect_does_not_log_in_when_auto_authenticate_is_off_or_there_are_no_credentials() -> None:
    client, sock = smtp(extensions=("AUTH PLAIN",), user="user", password="pass", auto_authenticate=False)
    assert not client.is_authenticated and "AUTH " not in sock.written.replace("AUTH PLAIN\r\n", "")
    client, sock = smtp(extensions=("AUTH PLAIN",))
    assert not client.is_authenticated and "AUTH PLAIN " not in sock.written


def test_a_refused_login_is_an_authentication_error_and_the_connection_stays() -> None:
    sock = QueueSocket("220 mock ESMTP", *ehlo("AUTH PLAIN"), "535 5.7.8 Authentication failed")
    client = SmtpClient(
        "mock.example.com", 25, ssl_mode="none", sock=sock, allow_plaintext_auth=True, user="user", password="bad"
    )
    with pytest.raises(SmtpAuthenticationError) as raised:
        client.connect()
    assert raised.value.code == 535 and client.is_connected and not client.is_authenticated


def test_the_login_can_be_done_after_connect_with_explicit_credentials() -> None:
    client, sock = smtp("235 2.7.0 OK", extensions=("AUTH PLAIN LOGIN",), auto_authenticate=False)
    assert not client.is_authenticated
    client.authenticate("explicit-user", "explicit-pass")
    assert client.is_authenticated and "AUTH PLAIN " + b64(b"\0explicit-user\0explicit-pass") in sock.written


def test_the_login_can_use_an_oauth2_token_given_to_authenticate() -> None:
    client, _ = smtp("235 2.7.0 OK", extensions=("AUTH XOAUTH2",), auto_authenticate=False)
    client.authenticate_oauth2("user@gmail.com", "ya29.token")
    assert client.is_authenticated


def test_a_login_without_credentials_is_refused() -> None:
    client, _ = smtp(extensions=("AUTH PLAIN",))
    with pytest.raises(SmtpAuthenticationError):
        client.authenticate()


def test_a_login_on_a_client_that_is_not_connected_is_refused() -> None:
    client, _ = smtp(connect=False)
    with pytest.raises(SmtpError):
        client.authenticate("u", "p")


def test_a_server_without_auth_refuses_the_login() -> None:
    client, _ = smtp(auto_authenticate=False)
    with pytest.raises(SmtpAuthenticationError):
        client.authenticate("u", "p")


def test_a_server_with_only_mechanisms_the_client_does_not_know_refuses_the_login() -> None:
    client, _ = smtp(extensions=("AUTH GSSAPI NTLM",), auto_authenticate=False)
    with pytest.raises(SmtpAuthenticationError):
        client.authenticate("u", "p")


def test_a_preferred_mechanism_that_is_not_offered_refuses_the_login() -> None:
    client, sock = smtp(extensions=("AUTH PLAIN",), auto_authenticate=False)
    with pytest.raises(SmtpAuthenticationError):
        client.authenticate("u", "p", "cram-md5")
    assert "AUTH" not in sock.written.replace("AUTH PLAIN\r\n", "").split("EHLO", 1)[1].split("\r\n", 1)[1]


def test_xoauth2_is_refused_when_the_server_does_not_offer_it() -> None:
    client, _ = smtp(extensions=("AUTH PLAIN",), auto_authenticate=False)
    with pytest.raises(SmtpAuthenticationError):
        client.authenticate("u@gmail.com", oauth2_token="token")


def test_plain_text_credentials_are_not_sent_over_a_connection_that_is_not_encrypted_unless_allowed() -> None:
    client, sock = smtp(extensions=("AUTH PLAIN LOGIN",), auto_authenticate=False, allow_plaintext_auth=False)
    with pytest.raises(SmtpAuthenticationError):
        client.authenticate("u", "p")
    assert "AUTH PLAIN " not in sock.written


def test_cram_md5_does_not_need_encryption() -> None:
    client, _ = smtp(
        "334 " + b64("<c>"),
        "235 OK",
        extensions=("AUTH CRAM-MD5 PLAIN",),
        auto_authenticate=False,
        allow_plaintext_auth=False,
    )
    client.authenticate("u", "p")
    assert client.is_authenticated


def test_a_cram_md5_challenge_that_is_not_base64_cancels_the_exchange() -> None:
    client, sock = smtp(
        "334 !!!not-base64!!!", "501 5.0.0 cancelled", extensions=("AUTH CRAM-MD5",), auto_authenticate=False
    )
    with pytest.raises(SmtpAuthenticationError):
        client.authenticate("u", "p")
    assert sock.written.endswith("AUTH CRAM-MD5\r\n*\r\n")


def test_a_cram_md5_server_that_does_not_send_a_challenge_is_an_error() -> None:
    client, _ = smtp("535 5.7.8 no", extensions=("AUTH CRAM-MD5",), auto_authenticate=False)
    with pytest.raises(SmtpAuthenticationError):
        client.authenticate("u", "p")


def test_the_login_mechanism_fails_when_a_challenge_is_refused() -> None:
    client, _ = smtp("334 " + b64("Username:"), "535 5.7.8 no", extensions=("AUTH LOGIN",), auto_authenticate=False)
    with pytest.raises(SmtpAuthenticationError):
        client.authenticate("u", "p")
    client, _ = smtp(
        "334 " + b64("Username:"),
        "334 " + b64("Password:"),
        "535 5.7.8 no",
        extensions=("AUTH LOGIN",),
        auto_authenticate=False,
    )
    with pytest.raises(SmtpAuthenticationError):
        client.authenticate("u", "p")


def test_xoauth2_error_continuation_is_answered_with_an_empty_line() -> None:
    error = '{"status":"401"}'
    client, sock = smtp(
        "334 " + b64(error), "535 5.7.8 token rejected", extensions=("AUTH XOAUTH2",), auto_authenticate=False
    )
    with pytest.raises(SmtpAuthenticationError) as raised:
        client.authenticate("u@gmail.com", oauth2_token="expired")
    assert raised.value.code == 535 and sock.sent[-1] == b"\r\n"


def test_a_login_with_a_wrong_password_for_plain_is_an_authentication_error() -> None:
    client, _ = smtp("535 5.7.8 no", extensions=("AUTH PLAIN",), auto_authenticate=False)
    with pytest.raises(SmtpAuthenticationError):
        client.authenticate("u", "wrong")


def test_a_message_can_be_sent_after_the_login() -> None:
    client, _ = smtp("235 2.7.0 OK", *TRANSACTION, extensions=("AUTH PLAIN",), user="user", password="pass")
    assert client.send_message(message(subject="Auth test")).reply.code == 250 and client.is_authenticated


# -- encryption ---------------------------------------------------------------------------------------------------------------------


def test_starttls_upgrades_and_says_ehlo_again(tls) -> None:
    sock = QueueSocket(
        "220 mock ESMTP",
        *ehlo("STARTTLS", "PIPELINING"),
        "220 2.0.0 Ready to start TLS",
        *ehlo("PIPELINING", "AUTH PLAIN LOGIN"),
    )
    client = SmtpClient("mock.example.com", 587, ssl_mode="starttls", sock=sock, local_hostname="client.test")
    client.connect()
    assert client.is_encrypted and tls == ["mock.example.com"]
    assert "STARTTLS\r\n" in sock.written and sock.written.count("EHLO client.test\r\n") == 2
    assert client.server_capabilities.auth_mechanisms == ("PLAIN", "LOGIN")


def test_auto_upgrades_when_starttls_is_offered(tls) -> None:
    sock = QueueSocket(
        "220 mock ESMTP", *ehlo("STARTTLS", "PIPELINING"), "220 2.0.0 Ready to start TLS", *ehlo("PIPELINING")
    )
    client = SmtpClient("mock.example.com", 587, ssl_mode="auto", sock=sock)
    client.connect()
    assert client.is_encrypted and "STARTTLS\r\n" in sock.written


def test_auto_stays_in_plain_text_when_starttls_is_not_offered(tls) -> None:
    sock = QueueSocket("220 mock ESMTP", *ehlo("PIPELINING"))
    client = SmtpClient("mock.example.com", 587, ssl_mode="auto", sock=sock)
    client.connect()
    assert client.is_connected and not client.is_encrypted and tls == [] and "STARTTLS" not in sock.written


def test_none_never_sends_starttls(tls) -> None:
    sock = QueueSocket("220 mock ESMTP", *ehlo("STARTTLS", "PIPELINING"))
    client = SmtpClient("mock.example.com", 587, ssl_mode="none", sock=sock)
    client.connect()
    assert not client.is_encrypted and tls == [] and "STARTTLS" not in sock.written


def test_starttls_fails_when_the_server_does_not_offer_it(tls) -> None:
    sock = QueueSocket("220 mock ESMTP", *ehlo("PIPELINING"))
    client = SmtpClient("mock.example.com", 587, ssl_mode="starttls", sock=sock)
    with pytest.raises(SmtpError):
        client.connect()
    assert not client.is_connected and sock.closed and tls == []


def test_starttls_fails_when_the_server_refuses_it(tls) -> None:
    sock = QueueSocket("220 mock ESMTP", *ehlo("STARTTLS", "PIPELINING"), "454 4.7.0 TLS not available")
    client = SmtpClient("mock.example.com", 587, ssl_mode="starttls", sock=sock)
    with pytest.raises(SmtpError) as raised:
        client.connect()
    assert raised.value.code == 454 and not client.is_connected and sock.closed


def test_implicit_tls_is_encrypted_from_the_start_and_sends_no_starttls(tls) -> None:
    sock = QueueSocket("220 mock ESMTP", *ehlo("PIPELINING", "AUTH PLAIN LOGIN"))
    client = SmtpClient("mock.example.com", 465, ssl_mode="implicit", sock=sock)
    client.connect()
    assert client.is_encrypted and tls == ["mock.example.com"] and "STARTTLS" not in sock.written


def test_auto_is_implicit_tls_on_port_465(tls) -> None:
    sock = QueueSocket("220 mock ESMTP", *ehlo("PIPELINING"))
    client = SmtpClient("mock.example.com", 465, ssl_mode="auto", sock=sock)
    client.connect()
    assert client.is_encrypted and "STARTTLS" not in sock.written


def test_required_encryption_fails_when_the_connection_is_not_encrypted(tls) -> None:
    sock = QueueSocket("220 mock ESMTP", *ehlo("PIPELINING"))
    client = SmtpClient("mock.example.com", 25, ssl_mode="auto", sock=sock, require_encryption=True)
    with pytest.raises(SmtpError):
        client.connect()
    assert not client.is_connected


def test_required_encryption_is_met_after_starttls(tls) -> None:
    sock = QueueSocket("220 mock ESMTP", *ehlo("STARTTLS", "PIPELINING"), "220 Ready", *ehlo("PIPELINING"))
    client = SmtpClient("mock.example.com", 587, ssl_mode="starttls", sock=sock, require_encryption=True)
    client.connect()
    assert client.is_encrypted


def test_a_message_can_be_sent_after_starttls(tls) -> None:
    sock = QueueSocket(
        "220 mock ESMTP", *ehlo("STARTTLS", "PIPELINING"), "220 Ready", *ehlo("PIPELINING"), *TRANSACTION
    )
    client = SmtpClient("mock.example.com", 587, ssl_mode="starttls", sock=sock, use_pipelining=False)
    client.connect()
    assert client.send_message(message(subject="TLS test")).reply.code == 250 and client.is_encrypted


def test_a_password_may_be_sent_after_starttls_without_the_plain_text_switch(tls) -> None:
    sock = QueueSocket("220 mock ESMTP", *ehlo("STARTTLS"), "220 Ready", *ehlo("AUTH PLAIN"), "235 OK")
    client = SmtpClient("mock.example.com", 587, ssl_mode="starttls", sock=sock, user="u", password="p")
    client.connect()
    assert client.is_authenticated


# -- the order of the mechanisms ----------------------------------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("advertised", "encrypted", "expected"),
    [
        (("PLAIN", "LOGIN", "XOAUTH2"), True, "XOAUTH2"),
        (("PLAIN", "LOGIN", "CRAM-MD5"), False, "CRAM-MD5"),
        (("PLAIN", "LOGIN"), True, "PLAIN"),
        (("LOGIN",), True, "LOGIN"),
    ],
)
def test_auto_takes_the_first_of_xoauth2_cram_md5_plain_login(advertised, encrypted, expected) -> None:
    from drit_mail._sasl import select_mechanism

    assert select_mechanism(advertised, "auto", encrypted=encrypted, require_encryption=not encrypted).value == expected


def test_mechanism_selection_refuses_what_would_send_the_password_in_clear_text() -> None:
    from drit_mail._sasl import SaslError, select_mechanism

    with pytest.raises(SaslError):
        select_mechanism(("PLAIN", "LOGIN"), "auto", encrypted=False, require_encryption=True)
    assert select_mechanism(("PLAIN",), "auto", encrypted=True, require_encryption=True).value == "PLAIN"
    assert select_mechanism(("CRAM-MD5",), "auto", encrypted=False, require_encryption=True).value == "CRAM-MD5"


def test_mechanism_selection_uses_the_preferred_one_when_it_is_offered() -> None:
    from drit_mail._sasl import SaslError, select_mechanism

    assert select_mechanism(("PLAIN", "LOGIN"), "login", encrypted=True).value == "LOGIN"
    with pytest.raises(SaslError):
        select_mechanism(("PLAIN",), "cram-md5", encrypted=True)
    with pytest.raises(SaslError):
        select_mechanism(("GSSAPI", "NTLM"), "auto", encrypted=True)
    with pytest.raises(SaslError):
        select_mechanism((), "auto", encrypted=True)


def test_the_mechanism_names_are_understood_in_the_spellings_of_both_libraries() -> None:
    from drit_mail._sasl import SaslMechanism

    assert SaslMechanism.coerce("CramMd5") is SaslMechanism.CRAM_MD5
    assert SaslMechanism.coerce("cram_md5") is SaslMechanism.CRAM_MD5
    assert SaslMechanism.coerce(None) is SaslMechanism.AUTO


# -- batches ------------------------------------------------------------------------------------------------------------------------


def numbered(count: int):
    return [message(f"msg{i}", to=(f"recipient{i}@example.com",)) for i in range(count)]


def test_a_batch_is_sent_over_one_connection() -> None:
    client, sock = smtp(*TRANSACTION * 3)
    result = client.send_batch(numbered(3))
    assert (result.total, result.succeeded, result.failed, result.aborted) == (3, 3, 0, False)
    assert [item.result.accepted for item in result.items] == [(f"recipient{i}@example.com",) for i in range(3)]
    assert sock.written.count("EHLO") == 1 and sock.written.count("DATA\r\n") == 3


def test_a_message_that_fails_does_not_stop_the_batch() -> None:
    client, _ = smtp(*TRANSACTION, "550 5.1.7 Sender rejected", "250 OK", *TRANSACTION)
    result = client.send_batch(numbered(3))
    assert (result.succeeded, result.failed, result.aborted) == (2, 1, False)
    assert [item.success for item in result.items] == [True, False, True]
    assert isinstance(result.items[1].error, SmtpError)


def test_a_message_whose_recipients_were_all_refused_does_not_stop_the_batch() -> None:
    client, _ = smtp(OK_MAIL, "550 5.1.1 No such user", "250 OK", *TRANSACTION)
    result = client.send_batch(numbered(2))
    assert (result.total, result.succeeded, result.failed, result.aborted) == (2, 1, 1, False)
    assert isinstance(result.items[0].error, SmtpRecipientsRefused)


def test_a_421_reply_aborts_the_batch_and_closes_the_connection() -> None:
    client, _ = smtp(*TRANSACTION, "421 4.7.0 Service not available")
    result = client.send_batch(numbered(3))
    assert (result.total, result.succeeded, result.failed, result.aborted) == (2, 1, 1, True)
    assert not client.is_connected


def test_a_lost_connection_aborts_the_batch() -> None:
    client, _ = smtp(*TRANSACTION)
    result = client.send_batch(numbered(3))
    assert result.aborted and (result.total, result.succeeded, result.failed) == (2, 1, 1) and not client.is_connected


def test_an_empty_batch_sends_nothing() -> None:
    client, sock = smtp()
    before = list(sock.sent)
    result = client.send_batch([])
    assert (result.total, result.succeeded, result.failed, result.aborted) == (0, 0, 0, False) and sock.sent == before


def test_a_message_that_is_none_is_a_failure_and_the_batch_goes_on() -> None:
    client, _ = smtp(*TRANSACTION * 2)
    result = client.send_batch([numbered(1)[0], None, numbered(3)[2]])
    assert (result.total, result.succeeded, result.failed, result.aborted) == (3, 2, 1, False)
    assert result.items[1].result is None


def test_a_message_that_fails_a_check_before_any_command_does_not_stop_the_batch() -> None:
    client, _ = smtp(*TRANSACTION, max_recipients=1)
    result = client.send_batch([message("too many", to=("r1@example.com", "r2@example.com")), message("one")])
    assert (result.total, result.succeeded, result.failed, result.aborted) == (2, 1, 1, False)


def test_a_batch_needs_a_connection_when_auto_connect_is_off() -> None:
    client, _ = smtp(connect=False, auto_connect=False)
    with pytest.raises(SmtpError):
        client.send_batch(numbered(1))


def test_no_messages_are_refused() -> None:
    client, _ = smtp()
    with pytest.raises(TypeError):
        client.send_batch(None)  # type: ignore[arg-type]


def test_a_disposed_client_refuses_a_batch() -> None:
    client, _ = smtp("221 bye")
    client.dispose()
    with pytest.raises(SmtpError):
        client.send_batch(numbered(1))


# -- pipelining ---------------------------------------------------------------------------------------------------------------------


def test_with_pipelining_mail_rcpt_and_data_are_written_together() -> None:
    client, sock = smtp(OK_MAIL, OK_RCPT, OK_DATA, OK_QUEUED, use_pipelining=True)
    sock.sent.clear()
    client.send_message(message())
    commands = sock.sent[0].decode()
    assert commands == "MAIL FROM:<sender@example.com>\r\nRCPT TO:<recipient@example.com>\r\nDATA\r\n"
    assert len(sock.sent) == 2  # the commands, then the data


def test_without_pipelining_one_command_is_written_at_a_time() -> None:
    client, sock = smtp(*TRANSACTION)
    sock.sent.clear()
    client.send_message(message())
    assert [item.decode().split("\r\n")[0].split(":")[0] for item in sock.sent[:3]] == ["MAIL FROM", "RCPT TO", "DATA"]


def test_a_server_that_does_not_offer_pipelining_gets_the_commands_one_at_a_time() -> None:
    client, sock = smtp(*TRANSACTION, extensions=(), use_pipelining=True)
    sock.sent.clear()
    client.send_message(message())
    assert sock.sent[0] == b"MAIL FROM:<sender@example.com>\r\n"


def test_a_pipelined_message_with_several_recipients_is_accepted() -> None:
    client, _ = smtp(OK_MAIL, OK_RCPT, OK_RCPT, OK_RCPT, OK_DATA, OK_QUEUED, use_pipelining=True)
    result = client.send_message(message(to=("r1@example.com", "r2@example.com", "r3@example.com")))
    assert result.accepted == ("r1@example.com", "r2@example.com", "r3@example.com") and result.refused == {}


def test_a_pipelined_message_goes_to_the_recipients_that_were_accepted() -> None:
    client, _ = smtp(OK_MAIL, OK_RCPT, "550 5.1.1 No such user", OK_DATA, OK_QUEUED, use_pipelining=True)
    result = client.send_message(message(to=("good@example.com",), cc=("bad@example.com",)))
    assert result.accepted == ("good@example.com",) and list(result.refused) == ["bad@example.com"]


def test_a_pipelined_message_with_a_rejected_sender_reads_the_rest_of_the_replies() -> None:
    client, sock = smtp(
        "550 5.1.7 Sender rejected", "550 5.1.7 Sender rejected", "503 5.5.1 Bad sequence", use_pipelining=True
    )
    with pytest.raises(SmtpError) as raised:
        client.send_message(message(sender="bad@example.com"))
    assert raised.value.code == 550 and client.is_connected and "RSET" not in sock.written


def test_a_pipelined_message_with_every_recipient_rejected_is_reset() -> None:
    client, sock = smtp(
        OK_MAIL, "550 5.1.1 No such user", "503 5.5.1 Bad sequence", "250 2.0.0 OK", use_pipelining=True
    )
    with pytest.raises(SmtpRecipientsRefused):
        client.send_message(message(to=("bad@example.com",)))
    assert sock.written.endswith("RSET\r\n")


def test_a_pipelined_data_command_that_is_refused_resets_the_transaction() -> None:
    client, sock = smtp(OK_MAIL, OK_RCPT, "554 5.3.0 no", "250 OK", use_pipelining=True)
    with pytest.raises(SmtpError) as raised:
        client.send_message(message())
    assert raised.value.code == 554 and sock.written.endswith("RSET\r\n")


# -- DKIM ---------------------------------------------------------------------------------------------------------------------------


@pytest.fixture(scope="module")
def dkim_key():
    from cryptography.hazmat.primitives.asymmetric import rsa

    return rsa.generate_private_key(public_exponent=65537, key_size=2048)


def signer_for(key):
    from drit_mail.dkim import DkimSigner

    return partial(
        DkimSigner.sign,
        domain="example.com",
        selector="selector1",
        private_key=key,
        headers=["From", "To", "Subject", "Date"],
    )


def dated(subject: str, **extra) -> MimeMessage:
    from datetime import datetime

    return message(subject, date=datetime(2026, 7, 20, 12, 0, tzinfo=UTC), **extra)


def test_a_signed_message_carries_the_signature(dkim_key) -> None:
    client, sock = smtp(*TRANSACTION, extensions=("8BITMIME",))
    client.send_message(dated("DKIM test"), dkim=signer_for(dkim_key))
    assert "DKIM-Signature:" in sock.written


def test_a_message_without_a_signer_has_no_signature() -> None:
    client, sock = smtp(*TRANSACTION)
    client.send_message(dated("No DKIM test"))
    assert "DKIM-Signature:" not in sock.written


def test_the_signature_verifies_for_the_receiver(dkim_key) -> None:
    from cryptography.hazmat.primitives import serialization

    from drit_mail.dkim import DkimVerificationStatus, DkimVerifier

    client, sock = smtp(*TRANSACTION, dkim=signer_for(dkim_key))
    client.send_message(dated("DKIM verification test"))
    received = sock.written_bytes.split(b"DATA\r\n", 1)[1].removesuffix(b".\r\n")
    public = dkim_key.public_key().public_bytes(
        serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo
    )
    result = DkimVerifier(
        lambda name: f"v=DKIM1; k=rsa; p={b64(public)}" if name == "selector1._domainkey.example.com" else None
    ).verify(received)
    assert (
        result.has_valid_signature
        and len(result.signatures) == 1
        and result.signatures[0].status is DkimVerificationStatus.PASSED
    )


def test_every_message_of_a_batch_is_signed(dkim_key) -> None:
    client, sock = smtp(*TRANSACTION * 3)
    result = client.send_batch(
        [dated(f"DKIM batch test {i}", to=(f"recipient{i}@example.com",)) for i in range(3)], dkim=signer_for(dkim_key)
    )
    assert result.succeeded == 3 and sock.written.count("DKIM-Signature:") == 3


def test_raw_bytes_are_sent_as_they_are() -> None:
    client, sock = smtp(*TRANSACTION)
    raw = message("Raw bytes test", body="Hello as raw bytes!").to_bytes()
    result = client.send_raw(raw, "sender@example.com", ["recipient@example.com"])
    assert result.accepted == ("recipient@example.com",) and "Subject: Raw bytes test" in sock.written


# -- the parameters of MAIL FROM ----------------------------------------------------------------------------------------------------


def mail_from(sock: QueueSocket) -> str:
    return next(line for line in sock.written.split("\r\n") if line.startswith("MAIL FROM"))


def test_an_ascii_message_has_no_body_parameter() -> None:
    client, sock = smtp(*TRANSACTION, extensions=("8BITMIME",))
    client.send_message(message())
    assert mail_from(sock) == "MAIL FROM:<sender@example.com>"


def test_an_8_bit_message_has_body_8bitmime_when_the_server_offers_it() -> None:
    client, sock = smtp(*TRANSACTION, extensions=("8BITMIME",))
    client.send_raw("Subject: x\r\n\r\nHello with café\r\n".encode(), "sender@example.com", ["recipient@example.com"])
    assert "BODY=8BITMIME" in mail_from(sock)


def test_an_8_bit_message_is_refused_before_any_command_when_the_server_does_not_offer_8bitmime() -> None:
    client, sock = smtp(*TRANSACTION)
    before = list(sock.sent)
    with pytest.raises(SmtpError, match="8BITMIME"):
        client.send_raw(
            "Subject: x\r\n\r\nHello with café\r\n".encode(), "sender@example.com", ["recipient@example.com"]
        )
    assert sock.sent == before


def test_a_non_ascii_recipient_adds_smtputf8_when_the_server_offers_it() -> None:
    client, sock = smtp(*TRANSACTION, extensions=("SMTPUTF8",))
    client.send_raw(b"From: a@example.com\r\n\r\nx\r\n", "sender@example.com", ["tëst@example.com"])
    assert mail_from(sock).endswith(" SMTPUTF8") and "RCPT TO:<tëst@example.com>" in sock.written


def test_a_non_ascii_sender_adds_smtputf8_when_the_server_offers_it() -> None:
    client, sock = smtp(*TRANSACTION, extensions=("SMTPUTF8",))
    client.send_raw(b"From: a@example.com\r\n\r\nx\r\n", "sënder@example.com", ["recipient@example.com"])
    assert "SMTPUTF8" in mail_from(sock)


def test_a_non_ascii_address_is_refused_before_any_command_when_the_server_does_not_offer_smtputf8() -> None:
    client, sock = smtp(*TRANSACTION)
    before = list(sock.sent)
    with pytest.raises(SmtpError, match="SMTPUTF8"):
        client.send_raw(b"x\r\n", "sender@example.com", ["tëst@example.com"])
    assert sock.sent == before


def test_8bitmime_and_smtputf8_are_both_added_when_both_are_needed() -> None:
    client, sock = smtp(*TRANSACTION, extensions=("8BITMIME", "SMTPUTF8"))
    client.send_raw("To: tëst@example.com\r\n\r\nx\r\n".encode(), "sënder@example.com", ["tëst@example.com"])
    line = mail_from(sock)
    assert "SMTPUTF8" in line and "BODY=8BITMIME" in line


def test_size_is_announced_when_the_server_offers_it() -> None:
    client, sock = smtp(*TRANSACTION, extensions=("SIZE 1000000",))
    client.send_raw(b"Subject: x\r\n\r\nx\r\n", "sender@example.com", ["recipient@example.com"])
    assert " SIZE=" in mail_from(sock)


def test_a_message_larger_than_the_announced_size_is_refused_before_data() -> None:
    client, sock = smtp(*TRANSACTION, extensions=("PIPELINING", "SIZE 100"))
    before = list(sock.sent)
    with pytest.raises(SmtpError, match="exceeds server maximum"):
        client.send_message(message(body="This message is larger than 100 bytes when serialized. " * 3))
    assert sock.sent == before


# -- VRFY ---------------------------------------------------------------------------------------------------------------------------


def test_vrfy_returns_the_reply_of_a_verified_address() -> None:
    client, sock = smtp("250 2.1.5 user@example.com")
    reply = client.verify("user@example.com")
    assert reply.is_positive and reply.code == 250 and sock.written.endswith("VRFY user@example.com\r\n")


@pytest.mark.parametrize(
    ("line", "positive", "permanent"),
    [
        ("252 Cannot verify, but will accept", True, False),
        ("502 Command not implemented", False, True),
        ("550 5.1.1 No such user", False, True),
    ],
)
def test_vrfy_returns_a_negative_reply_without_raising(line: str, positive: bool, permanent: bool) -> None:
    client, _ = smtp(line)
    reply = client.verify("user@example.com")
    assert (reply.is_positive, reply.is_permanent_negative) == (positive, permanent)
    if line.startswith("550"):
        assert reply.enhanced_status_code == "5.1.1"


def test_vrfy_without_an_address_is_refused() -> None:
    client, _ = smtp()
    with pytest.raises(TypeError):
        client.verify(None)  # type: ignore[arg-type]


def test_vrfy_on_a_disposed_client_is_refused() -> None:
    client, _ = smtp("221 bye")
    client.dispose()
    with pytest.raises(SmtpError):
        client.verify("user@example.com")


# -- enhanced status codes and time limits ------------------------------------------------------------------------------------------


def test_the_enhanced_status_code_of_the_final_reply_is_in_the_result() -> None:
    client, _ = smtp(*TRANSACTION)
    assert client.send_message(message()).enhanced_status_code == "2.0.0"


def test_a_server_without_enhanced_status_codes_gives_none() -> None:
    client, _ = smtp("250 OK", "250 OK", OK_DATA, "250 OK queued")
    assert client.send_message(message()).enhanced_status_code is None


def test_a_timeout_while_reading_is_a_timeout_error() -> None:

    class Silent(QueueSocket):
        def recv(self, size: int) -> bytes:
            raise TimeoutError("timed out")

    client = SmtpClient("mock.example.com", 25, ssl_mode="none", sock=Silent())
    with pytest.raises(SmtpTimeoutError):
        client.connect()
    assert not client.is_connected


def test_a_thousand_messages_are_sent_in_one_batch_with_one_ehlo() -> None:
    client, sock = smtp(*TRANSACTION * 1000)
    result = client.send_batch(numbered(1000))
    assert (result.total, result.succeeded, result.failed, result.aborted) == (1000, 1000, 0, False)
    assert (
        sock.written.count("EHLO") == 1
        and sock.written.count("DATA\r\n") == 1000
        and sock.written.count("MAIL FROM") == 1000
    )
