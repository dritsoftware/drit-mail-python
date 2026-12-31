"""POP3 client: the commands it sends, the replies it reads, capabilities, authentication (USER/PASS, APOP, SASL) and whole sessions."""

from __future__ import annotations

import base64
import hashlib
import hmac
import os
import ssl
from pathlib import Path

import pytest
from mail_servers import make_certificate
from scripted import ScriptedSocket
from session_server import SessionServer

from drit_mail.pop3 import (
    Pop3AuthenticationError,
    Pop3Client,
    Pop3Error,
    Pop3MailboxStatus,
    Pop3ServerCapabilities,
    extract_apop_timestamp,
)
from drit_mail.transport import SslMode

OK = "+OK"


def b64(text: str | bytes) -> str:
    return base64.b64encode(text.encode() if isinstance(text, str) else text).decode()


def connect(replies=(), *, caps=("UIDL", "TOP"), greeting="+OK POP3 server ready", login=False, **options):
    """A client connected to a scripted server: ``caps`` answers CAPA, ``replies`` answer the next commands, one per write."""
    capa = [] if caps is None else [["+OK Capability list follows", *caps, "."]]
    if caps is None:
        capa = [["-ERR unknown command"]]
    sock = ScriptedSocket([greeting], [*capa, *replies])
    options.setdefault("allow_plaintext_auth", True)
    client = Pop3Client.connect("test.local", 110, ssl_mode="none", sock=sock, **options)
    if login:
        client._authenticated = True
    return client, sock


# -- the commands -------------------------------------------------------------------------------------------------------------------


def sent(sock: ScriptedSocket) -> list[str]:
    return sock.commands[1:]  # the first write is CAPA


@pytest.mark.parametrize(
    ("call", "reply", "wire"),
    [
        (lambda c: c.login("alice", "secret"), [[OK], [OK]], ["USER alice", "PASS secret"]),
        (lambda c: c.mailbox_status(), [["+OK 2 300"]], ["STAT"]),
        (lambda c: c.list_sizes(), [[OK, "1 10", "."]], ["LIST"]),
        (lambda c: c.unique_ids(), [[OK, "1 a", "."]], ["UIDL"]),
        (lambda c: c.fetch(3), [[OK, "x", "."]], ["RETR 3"]),
        (lambda c: c.top(2, 10), [[OK, "x", "."]], ["TOP 2 10"]),
        (lambda c: c.top(1), [[OK, "x", "."]], ["TOP 1 0"]),
        (lambda c: c.delete(1), [[OK]], ["DELE 1"]),
        (lambda c: c.reset(), [[OK]], ["RSET"]),
        (lambda c: c.noop(), [[OK]], ["NOOP"]),
        (lambda c: c.quit(), [[OK]], ["QUIT"]),
    ],
)
def test_each_operation_sends_its_command(call, reply, wire) -> None:
    client, sock = connect(reply, login=True)
    if wire[0] == "USER alice":
        client._authenticated = False
    call(client)
    assert sent(sock) == [f"{line}" for line in wire]
    assert all(item.endswith(b"\r\n") for item in sock.sent)


def test_capa_is_the_first_command() -> None:
    _, sock = connect()
    assert sock.commands[0] == "CAPA"


def test_apop_sends_the_md5_digest_of_the_timestamp_and_the_password() -> None:
    client, sock = connect([[OK]], greeting="+OK <1896.697170952@dbc.mtview.ca.us>", caps=())
    client.apop("mrose", "tanstaaf")  # the example of RFC 1939
    assert sent(sock) == ["APOP mrose c4c9334bac560ecc979e58001b3e22fb"]


def test_an_apop_digest_has_32_hex_digits() -> None:
    client, sock = connect([[OK]], greeting="+OK <1234@server>", caps=())
    client.apop("alice", "secret")
    digest = sent(sock)[0].split(" ")[2]
    assert len(digest) == 32 and digest == hashlib.md5(b"<1234@server>secret").hexdigest()


def test_a_command_with_a_line_break_is_refused() -> None:
    client, sock = connect(login=True)
    with pytest.raises(ValueError):
        client._command("DELE 1\r\nQUIT")
    assert sent(sock) == []


# -- reading replies ----------------------------------------------------------------------------------------------------------------


def test_an_ok_greeting_is_read_and_the_client_is_not_encrypted() -> None:
    client, _ = connect()
    assert client.is_connected and not client.is_encrypted


def test_an_err_greeting_is_an_error() -> None:
    sock = ScriptedSocket(["-ERR go away"])
    with pytest.raises(Pop3Error, match="go away"):
        Pop3Client.connect("test.local", 110, ssl_mode="none", sock=sock)


def test_a_greeting_that_is_not_a_status_line_is_an_error() -> None:
    with pytest.raises(Pop3Error):
        Pop3Client.connect("test.local", 110, ssl_mode="none", sock=ScriptedSocket(["GARBAGE"]))


def test_a_closed_connection_instead_of_a_greeting_is_an_error() -> None:
    with pytest.raises(Pop3Error):
        Pop3Client.connect("test.local", 110, ssl_mode="none", sock=ScriptedSocket([]))


def test_an_ok_without_text_is_a_success() -> None:
    client, _ = connect([[OK]], login=True)
    client.noop()


def test_an_err_reply_is_an_error_with_its_text() -> None:
    client, _ = connect([["-ERR no such message"]], login=True)
    with pytest.raises(Pop3Error, match="no such message"):
        client.delete(9)


def test_a_data_reply_is_read_up_to_the_line_with_a_single_dot_and_dot_unstuffed() -> None:
    client, _ = connect([["+OK message follows", "header: value", "", "..leading dot", "."]], login=True)
    assert client.fetch(1) == b"header: value\r\n\r\n.leading dot\r\n"


def test_a_message_with_a_line_of_two_dots_keeps_two_dots_after_unstuffing() -> None:
    raw = "From: a@b.test\r\n\r\n..leading dot line\r\nnormal line\r\n"
    stuffed = [("." + line if line.startswith(".") else line) for line in raw.split("\r\n")[:-1]]
    client, _ = connect([["+OK message follows", *stuffed, "."]], login=True)
    text = client.fetch(1).decode()
    assert "..leading dot line" in text and "normal line" in text and "...leading" not in text


def test_a_data_reply_that_ends_before_the_dot_is_an_error() -> None:
    client, _ = connect([["+OK message follows", "some data"]], login=True)
    with pytest.raises(Pop3Error):
        client.fetch(1)
    assert not client.is_connected


def test_a_failing_retr_is_an_index_error() -> None:
    client, _ = connect([["-ERR no such message"]], login=True)
    with pytest.raises(IndexError):
        client.fetch(5)


def test_a_message_number_below_one_is_refused_without_a_command() -> None:
    client, sock = connect(login=True)
    with pytest.raises(IndexError):
        client.fetch(0)
    assert sent(sock) == []


def test_the_list_is_read_as_message_infos() -> None:
    client, _ = connect([["+OK List follows", "1 1200", "2 3400", "3 5600", "."]], login=True)
    infos = client.list_messages()
    assert [(i.message_number, i.size) for i in infos] == [(1, 1200), (2, 3400), (3, 5600)]


def test_the_uid_list_is_read_as_message_infos() -> None:
    client, _ = connect([["+OK UIDL list follows", "1 abc123", "2 def456", "."]], login=True)
    assert [(i.message_number, i.uid) for i in client.list_messages_with_uids()] == [(1, "abc123"), (2, "def456")]


def test_the_status_is_the_count_and_the_size() -> None:
    client, _ = connect([["+OK 3 12345"]], login=True)
    assert client.mailbox_status() == Pop3MailboxStatus(3, 12345)


@pytest.mark.parametrize("reply", ["+OK", "+OK 3", "+OK x y", "+OK 3 y"])
def test_a_malformed_status_is_an_error(reply: str) -> None:
    client, _ = connect([[reply]], login=True)
    with pytest.raises(Pop3Error):
        client.mailbox_status()


def test_the_message_is_parsed() -> None:
    raw = ["From: sender@test.com", "To: rcpt@test.com", "Subject: Test", "", "Hello World"]
    client, _ = connect([["+OK message follows", *raw, "."]], login=True)
    message = client.get_message(1)
    assert (message.subject, message.sender, message.recipients, message.text_body) == (
        "Test",
        "sender@test.com",
        ["rcpt@test.com"],
        "Hello World",
    )


def test_the_headers_come_from_top_with_no_body_lines() -> None:
    client, sock = connect(
        [["+OK top of message follows", "From: sender@test.com", "Subject: HeaderTest", "."]], login=True
    )
    assert client.get_message_headers(1).subject == "HeaderTest"
    assert sent(sock) == ["TOP 1 0"]


def test_disconnect_sends_quit_and_closes() -> None:
    client, sock = connect([["+OK bye"]])
    client.quit()
    assert sent(sock) == ["QUIT"] and not client.is_connected and sock.closed


def test_a_disposed_client_refuses_to_read() -> None:
    client, _ = connect([["+OK bye"]], login=True)
    client.dispose()
    with pytest.raises(Pop3Error):
        client.count


def test_the_operations_need_a_login() -> None:
    client, sock = connect()
    for call in (client.mailbox_status, client.list_sizes, client.unique_ids, client.noop, client.reset):
        with pytest.raises(Pop3Error):
            call()
    assert sent(sock) == []


# -- capabilities -------------------------------------------------------------------------------------------------------------------


def parse(*lines: str) -> Pop3ServerCapabilities:
    return Pop3ServerCapabilities.parse(list(lines))


def test_no_capability_lines_are_the_empty_capabilities() -> None:
    assert parse() is Pop3ServerCapabilities.EMPTY


def test_the_empty_capabilities_have_nothing() -> None:
    caps = Pop3ServerCapabilities.EMPTY
    assert not (caps.supports_stls or caps.supports_uidl or caps.supports_top or caps.supports_sasl)
    assert caps.sasl_mechanisms == () and caps.implementation is None


@pytest.mark.parametrize(
    ("line", "name"), [("STLS", "supports_stls"), ("UIDL", "supports_uidl"), ("TOP", "supports_top")]
)
def test_a_flag_capability_is_recognised_in_any_case(line: str, name: str) -> None:
    assert getattr(parse(line), name) and getattr(parse(line.lower()), name)


def test_sasl_lists_its_mechanisms() -> None:
    caps = parse("SASL PLAIN LOGIN CRAM-MD5")
    assert caps.supports_sasl and caps.sasl_mechanisms == ("PLAIN", "LOGIN", "CRAM-MD5")


def test_the_implementation_is_kept() -> None:
    assert parse("IMPLEMENTATION mock-pop3-1.0").implementation == "mock-pop3-1.0"


def test_several_capabilities_are_all_read() -> None:
    caps = parse("STLS", "UIDL", "TOP", "SASL PLAIN LOGIN", "IMPLEMENTATION test-server")
    assert (caps.supports_stls, caps.supports_uidl, caps.supports_top, caps.supports_sasl) == (True, True, True, True)
    assert len(caps.sasl_mechanisms) == 2 and caps.implementation == "test-server"


def test_the_client_keeps_what_the_server_offered() -> None:
    client, _ = connect(caps=("UIDL", "TOP", "SASL PLAIN"))
    assert client.server_capabilities.supports_uidl and client.server_capabilities.sasl_mechanisms == ("PLAIN",)
    assert client.capabilities["SASL"] == "PLAIN"


def test_a_server_without_capa_has_no_capabilities() -> None:
    client, _ = connect(caps=None)
    assert client.server_capabilities is Pop3ServerCapabilities.EMPTY and client.capabilities == {}


# -- the APOP challenge -------------------------------------------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("greeting", "expected"),
    [
        ("POP3 server ready <1896.697170952@dbc.mtview.ca.us>", "<1896.697170952@dbc.mtview.ca.us>"),
        ("<1896.697170952@dbc.mtview.ca.us> ready", "<1896.697170952@dbc.mtview.ca.us>"),
        ("Dovecot ready. <2e9c.5a1b2c3d@mail.example.org>", "<2e9c.5a1b2c3d@mail.example.org>"),
        ("ready <pid+1/2=3@host-1.example>", "<pid+1/2=3@host-1.example>"),
    ],
)
def test_a_valid_challenge_is_used(greeting: str, expected: str) -> None:
    assert extract_apop_timestamp(greeting) == expected


@pytest.mark.parametrize(
    "greeting",
    [
        "ready",
        "ready <no-at-sign>",
        "ready <a b@host>",
        "ready <a@host name>",
        "ready <>",
        "ready <@host>",
        "ready <a@>",
        "ready <a<b@host>",
        "ready <café@host>",
        "ready <a\u0001b@host>",
        "ready <a@host> <b@host>",
        "ready <ready> <a@host>",
        "ready <a@host>>",
    ],
)
def test_a_challenge_that_is_not_a_message_id_is_not_used(greeting: str) -> None:
    assert extract_apop_timestamp(greeting) is None


def test_a_challenge_that_is_too_long_is_not_used() -> None:
    assert extract_apop_timestamp("ready <" + "a" * 200 + "@host>") is None
    assert extract_apop_timestamp("ready <a@" + "h" * 200 + ">") is None


def test_apop_without_a_valid_challenge_is_refused_without_a_command() -> None:
    client, sock = connect(greeting="+OK ready <a b@host>")
    with pytest.raises(Pop3AuthenticationError):
        client.apop("alice", "secret")
    assert sent(sock) == []


# -- authentication -----------------------------------------------------------------------------------------------------------------


def auth(client: Pop3Client, user: str = "user", password: str | None = "pass", **options) -> None:
    client.authenticate(user, password, **options)


def test_user_and_pass_log_in() -> None:
    client, sock = connect([[OK], [OK]])
    auth(client, use_apop=False)
    assert client.is_authenticated and sent(sock) == ["USER user", "PASS pass"]


def test_a_wrong_user_is_an_authentication_error() -> None:
    client, _ = connect([["-ERR unknown user"]])
    with pytest.raises(Pop3AuthenticationError):
        auth(client, "bad", use_apop=False)
    assert not client.is_authenticated


def test_a_wrong_password_is_an_authentication_error() -> None:
    client, _ = connect([[OK], ["-ERR invalid password"]])
    with pytest.raises(Pop3AuthenticationError):
        auth(client, password="bad", use_apop=False)


def test_a_password_is_not_sent_over_a_connection_that_is_not_encrypted_unless_allowed() -> None:
    client, sock = connect(allow_plaintext_auth=False)
    with pytest.raises(Pop3AuthenticationError):
        auth(client, use_apop=False)
    assert sent(sock) == []


def test_apop_is_used_when_the_greeting_has_a_challenge() -> None:
    client, sock = connect([[OK]], greeting="+OK <1234.5678@server> POP3 ready", caps=("UIDL",))
    auth(client)
    assert client.is_authenticated
    assert sent(sock)[0].startswith("APOP user ") and not any(item.startswith("USER ") for item in sent(sock))


def test_apop_is_allowed_over_a_connection_that_is_not_encrypted() -> None:
    client, sock = connect(
        [[OK]], greeting="+OK <1234.5678@server> POP3 ready", caps=("UIDL",), allow_plaintext_auth=False
    )
    auth(client)
    assert client.is_authenticated and sent(sock)[0].startswith("APOP ")


def test_apop_can_be_switched_off() -> None:
    client, sock = connect([[OK], [OK]], greeting="+OK <1234.5678@server> POP3 ready", caps=("UIDL",))
    auth(client, use_apop=False)
    assert sent(sock) == ["USER user", "PASS pass"]


def test_sasl_is_preferred_over_apop() -> None:
    client, sock = connect([[OK]], greeting="+OK <1234.5678@server> POP3 ready", caps=("UIDL", "SASL PLAIN"))
    auth(client)
    assert sent(sock)[0].startswith("AUTH PLAIN ") and not any(item.startswith("APOP") for item in sent(sock))


def test_without_sasl_and_apop_the_client_falls_back_to_user_and_pass() -> None:
    client, sock = connect([[OK], [OK]], caps=("UIDL", "TOP"))
    auth(client)
    assert sent(sock) == ["USER user", "PASS pass"]


def test_sasl_plain_sends_the_payload() -> None:
    client, sock = connect([[OK]], caps=("SASL PLAIN",))
    auth(client, mechanism="plain")
    assert client.is_authenticated
    assert sent(sock) == ["AUTH PLAIN " + b64(b"\0user\0pass")]


def test_sasl_plain_failure_is_an_authentication_error() -> None:
    client, _ = connect([["-ERR authentication failed"]], caps=("SASL PLAIN",))
    with pytest.raises(Pop3AuthenticationError):
        auth(client, mechanism="plain")
    assert client.is_connected


def test_sasl_login_answers_both_challenges() -> None:
    client, sock = connect([["+ " + b64("Username:")], ["+ " + b64("Password:")], [OK]], caps=("SASL LOGIN",))
    auth(client, mechanism="login")
    assert client.is_authenticated
    assert sent(sock) == ["AUTH LOGIN", b64("user"), b64("pass")]


def test_sasl_login_fails_when_the_server_refuses_the_mechanism() -> None:
    client, _ = connect([["-ERR not supported"]], caps=("SASL LOGIN",))
    with pytest.raises(Pop3AuthenticationError):
        auth(client, mechanism="login")


def test_sasl_cram_md5_answers_the_challenge_with_the_hmac() -> None:
    challenge = "<test-challenge@example.com>"
    client, sock = connect([["+ " + b64(challenge)], [OK]], caps=("SASL CRAM-MD5",))
    auth(client, mechanism="cram-md5")
    digest = hmac.new(b"pass", challenge.encode(), hashlib.md5).hexdigest()
    assert client.is_authenticated
    assert sent(sock) == ["AUTH CRAM-MD5", b64(f"user {digest}")]


def test_sasl_cram_md5_failure_is_an_authentication_error() -> None:
    client, _ = connect([["+ " + b64("<c@x>")], ["-ERR bad credentials"]], caps=("SASL CRAM-MD5",))
    with pytest.raises(Pop3AuthenticationError):
        auth(client, mechanism="cram-md5")


def test_a_cram_md5_challenge_that_is_not_base64_cancels_the_exchange() -> None:
    client, sock = connect([["+ !!!not-base64!!!"], ["-ERR cancelled"]], caps=("SASL CRAM-MD5",))
    with pytest.raises(Pop3AuthenticationError):
        auth(client, mechanism="cram-md5")
    assert sent(sock) == ["AUTH CRAM-MD5", "*"]


def test_xoauth2_sends_the_user_and_the_bearer_token() -> None:
    client, sock = connect([[OK]], caps=("SASL XOAUTH2",))
    client.authenticate("user@gmail.com", oauth2_token="ya29.test-token")
    assert client.is_authenticated
    assert sent(sock) == ["AUTH XOAUTH2 " + b64("user=user@gmail.com\x01auth=Bearer ya29.test-token\x01\x01")]


def test_xoauth2_failure_is_an_authentication_error() -> None:
    client, _ = connect([["-ERR invalid token"]], caps=("SASL XOAUTH2",))
    with pytest.raises(Pop3AuthenticationError):
        client.authenticate("user@gmail.com", oauth2_token="ya29.bad")


def test_xoauth2_error_continuation_is_answered_with_an_empty_line() -> None:
    error = '{"status":"401","schemes":"Bearer","scope":"https://mail.google.com/"}'
    client, sock = connect([["+ " + b64(error)], ["-ERR invalid grant"]], caps=("SASL XOAUTH2",))
    with pytest.raises(Pop3AuthenticationError):
        client.authenticate("user@gmail.com", oauth2_token="ya29.expired")
    assert b"\r\n\r\n" in b"".join(sock.sent) and sock.sent[-1] == b"\r\n"


def test_xoauth2_needs_the_server_to_offer_it() -> None:
    client, sock = connect(caps=("SASL PLAIN",))
    with pytest.raises(Pop3AuthenticationError):
        client.authenticate("user@gmail.com", oauth2_token="ya29.test")
    assert sent(sock) == []


def test_the_oauth2_overload_logs_in() -> None:
    client, _ = connect([[OK]], caps=("SASL XOAUTH2 PLAIN",))
    client.authenticate_oauth2("user@gmail.com", "ya29.test-token")
    assert client.is_authenticated


def test_auto_prefers_cram_md5_over_plain_and_login() -> None:
    client, sock = connect([["+ " + b64("<challenge>")], [OK]], caps=("SASL CRAM-MD5 PLAIN LOGIN",))
    auth(client, use_apop=False)
    assert sent(sock)[0] == "AUTH CRAM-MD5" and not any(item.startswith("AUTH PLAIN") for item in sent(sock))


def test_auto_prefers_plain_over_login() -> None:
    client, sock = connect([[OK]], caps=("SASL PLAIN LOGIN",))
    auth(client, use_apop=False)
    assert sent(sock)[0].startswith("AUTH PLAIN ") and "AUTH LOGIN" not in sent(sock)


def test_a_preferred_mechanism_the_server_does_not_offer_is_an_error() -> None:
    client, sock = connect(caps=("SASL PLAIN",))
    with pytest.raises(Pop3AuthenticationError):
        auth(client, mechanism="cram-md5")
    assert sent(sock) == []


def test_sasl_plain_is_not_sent_without_encryption_unless_allowed() -> None:
    client, sock = connect(caps=("SASL PLAIN",), allow_plaintext_auth=False)
    with pytest.raises(Pop3AuthenticationError):
        auth(client, mechanism="plain")
    assert sent(sock) == []


def test_cram_md5_is_allowed_without_encryption() -> None:
    client, _ = connect([["+ " + b64("<c@x>")], [OK]], caps=("SASL CRAM-MD5 PLAIN",), allow_plaintext_auth=False)
    auth(client)
    assert client.is_authenticated


def test_logging_in_without_credentials_is_refused() -> None:
    client, _ = connect(caps=("SASL PLAIN",))
    with pytest.raises(ValueError):
        client.authenticate()
    with pytest.raises(ValueError):
        client.authenticate("user")


def test_the_credentials_can_be_given_to_connect() -> None:
    sock = ScriptedSocket(["+OK ready"], [["+OK", "SASL PLAIN", "."], [OK], ["+OK 1 100"]])
    client = Pop3Client.connect(
        "test.local", 110, ssl_mode="none", sock=sock, allow_plaintext_auth=True, user="user", password="pass"
    )
    assert client.is_authenticated and client.mailbox_status().message_count == 1


# -- the modes of TLS ---------------------------------------------------------------------------------------------------------------


def test_auto_is_implicit_tls_on_the_tls_port_and_otherwise_itself() -> None:
    assert SslMode.AUTO.resolve(995, 995) is SslMode.IMPLICIT
    assert SslMode.AUTO.resolve(110, 995) is SslMode.AUTO
    assert SslMode.STARTTLS.resolve(995, 995) is SslMode.STARTTLS


def test_starttls_fails_when_the_server_does_not_offer_stls() -> None:
    sock = ScriptedSocket(["+OK ready"], [["+OK", "UIDL", "."]])
    with pytest.raises(Pop3Error, match="STLS"):
        Pop3Client.connect("test.local", 110, ssl_mode="starttls", sock=sock)


def test_auto_stays_in_plain_text_when_the_server_does_not_offer_stls() -> None:
    sock = ScriptedSocket(["+OK ready"], [["+OK", "UIDL", "."]])
    client = Pop3Client.connect("test.local", 110, ssl_mode="auto", sock=sock)
    assert not client.is_encrypted and sock.commands == ["CAPA"]


# -- whole sessions on the loopback interface ---------------------------------------------------------------------------------------


MESSAGE = (
    b"From: alice@example.com\r\nTo: bob@example.com\r\nSubject: End-to-End Test\r\nDate: Mon, 20 Jul 2026 10:00:00 +0000\r\n"
    b"Message-ID: <test@example.com>\r\nMIME-Version: 1.0\r\nContent-Type: text/plain; charset=utf-8\r\n\r\nHello from the mock POP3 server!\r\n"
)


def capa_lines(session, *lines: str) -> None:
    session.send_line("+OK Capability list follows")
    for line in lines:
        session.send_line(line)
    session.send_line(".")


def greet_and_capa(session, *lines: str, greeting: str = "+OK POP3 mock server ready") -> None:
    session.send_line(greeting)
    assert session.read_line() == "CAPA"
    capa_lines(session, *lines)


def plain_client(server: SessionServer, **options) -> Pop3Client:
    options.setdefault("allow_plaintext_auth", True)
    return Pop3Client.connect("127.0.0.1", server.port, ssl_mode="none", **options)


def test_session_log_in_count_and_read_a_message() -> None:
    def script(session) -> None:
        greet_and_capa(session, "UIDL", "TOP")
        assert session.read_line() == "USER alice"
        session.send_line(OK)
        assert session.read_line() == "PASS secret"
        session.send_line(OK)
        assert session.read_line() == "STAT"
        session.send_line(f"+OK 1 {len(MESSAGE)}")
        assert session.read_line() == "RETR 1"
        session.send_line("+OK message follows")
        session.send_data(MESSAGE)
        assert session.read_line() == "QUIT"
        session.send_line("+OK bye")

    with SessionServer(script) as server:
        client = plain_client(server)
        client.authenticate("alice", "secret", use_apop=False)
        assert client.mailbox_status().message_count == 1
        message = client.get_message(1)
        assert (message.subject, message.sender, message.recipients) == (
            "End-to-End Test",
            "alice@example.com",
            ["bob@example.com"],
        )
        client.quit()
        server.finish()


def test_session_apop_log_in_and_read_a_message() -> None:
    def script(session) -> None:
        greet_and_capa(session, "UIDL", greeting="+OK <1896.697170952@mock> POP3 mock ready")
        assert session.read_line().startswith("APOP alice ")
        session.send_line(OK)
        assert session.read_line() == "RETR 1"
        session.send_line("+OK message follows")
        session.send_data(b"From: alice@example.com\r\nSubject: APOP Test\r\n\r\nAPOP authenticated message.\r\n")
        session.read_line()
        session.send_line("+OK bye")

    with SessionServer(script) as server:
        client = plain_client(server)
        client.authenticate("alice", "secret")
        assert client.get_message(1).subject == "APOP Test"
        client.quit()
        server.finish()


def test_session_dot_stuffed_lines_are_restored() -> None:
    raw = (
        b"From: alice@example.com\r\nSubject: Dot\r\n\r\n.this line starts with a dot\r\nnormal line\r\n..two dots\r\n"
    )

    def script(session) -> None:
        greet_and_capa(session, "UIDL")
        for _ in range(2):
            session.read_line()
            session.send_line(OK)
        assert session.read_line() == "RETR 1"
        session.send_line("+OK message follows")
        session.send_data(raw)
        session.read_line()
        session.send_line("+OK bye")

    with SessionServer(script) as server:
        client = plain_client(server)
        client.authenticate("user", "pass", use_apop=False)
        assert client.fetch(1) == raw
        client.quit()
        server.finish()


def test_session_delete_reset_delete_and_quit() -> None:
    def script(session) -> None:
        greet_and_capa(session, "UIDL")
        for _ in range(2):
            session.read_line()
            session.send_line(OK)
        for expected, reply in (
            ("DELE 1", "+OK deleted"),
            ("RSET", "+OK undeleted"),
            ("DELE 1", "+OK deleted"),
            ("QUIT", "+OK bye"),
        ):
            assert session.read_line() == expected
            session.send_line(reply)

    with SessionServer(script) as server:
        client = plain_client(server)
        client.authenticate("user", "pass", use_apop=False)
        client.delete(1)
        client.reset()
        client.delete(1)
        client.quit()
        server.finish()


def test_session_an_err_reply_is_an_error_and_the_client_can_still_quit() -> None:
    def script(session) -> None:
        greet_and_capa(session, "UIDL")
        for _ in range(2):
            session.read_line()
            session.send_line(OK)
        assert session.read_line() == "STAT"
        session.send_line("-ERR mailbox locked")
        assert session.read_line() == "QUIT"
        session.send_line("+OK bye")

    with SessionServer(script) as server:
        client = plain_client(server)
        client.authenticate("user", "pass", use_apop=False)
        with pytest.raises(Pop3Error, match="mailbox locked"):
            client.mailbox_status()
        client.quit()
        server.finish()


@pytest.mark.parametrize(
    ("mechanism", "caps"), [("plain", "SASL PLAIN"), ("login", "SASL LOGIN"), ("cram-md5", "SASL CRAM-MD5")]
)
def test_session_sasl_log_in(mechanism: str, caps: str) -> None:
    challenge = "<test-challenge@example.com>"

    def script(session) -> None:
        greet_and_capa(session, caps)
        line = session.read_line()
        if mechanism == "plain":
            assert line == "AUTH PLAIN " + b64(b"\0user\0pass")
        elif mechanism == "login":
            assert line == "AUTH LOGIN"
            session.send_line("+ " + b64("Username:"))
            assert session.read_line() == b64("user")
            session.send_line("+ " + b64("Password:"))
            assert session.read_line() == b64("pass")
        else:
            assert line == "AUTH CRAM-MD5"
            session.send_line("+ " + b64(challenge))
            expected = hmac.new(b"pass", challenge.encode(), hashlib.md5).hexdigest()
            assert base64.b64decode(session.read_line()).decode() == f"user {expected}"
        session.send_line(OK)
        session.read_line()
        session.send_line("+OK bye")

    with SessionServer(script) as server:
        client = plain_client(server)
        client.authenticate("user", "pass", mechanism=mechanism)
        assert client.is_authenticated
        client.quit()
        server.finish()


def test_session_xoauth2_log_in_and_failure() -> None:
    def script(session) -> None:
        greet_and_capa(session, "SASL XOAUTH2 PLAIN")
        line = session.read_line()
        assert line.startswith("AUTH XOAUTH2 ")
        decoded = base64.b64decode(line.removeprefix("AUTH XOAUTH2 ")).decode()
        assert decoded.startswith("user=user@gmail.com") and "auth=Bearer ya29.test-token" in decoded
        session.send_line(OK)
        session.read_line()
        session.send_line("+OK bye")

    with SessionServer(script) as server:
        client = plain_client(server)
        client.authenticate("user@gmail.com", oauth2_token="ya29.test-token")
        assert client.is_authenticated
        client.quit()
        server.finish()

    def refuse(session) -> None:
        greet_and_capa(session, "SASL XOAUTH2")
        session.read_line()
        session.send_line("-ERR invalid token")
        session.read_line()
        session.send_line("+OK bye")

    with SessionServer(refuse) as server:
        client = plain_client(server)
        with pytest.raises(Pop3AuthenticationError):
            client.authenticate("user@gmail.com", oauth2_token="ya29.expired")
        client.quit()
        server.finish()


@pytest.fixture(scope="module")
def certificate(tmp_path_factory: pytest.TempPathFactory) -> tuple[Path, Path]:
    return make_certificate(tmp_path_factory.mktemp("pop3tls"))


@pytest.fixture(scope="module")
def trust(certificate: tuple[Path, Path]) -> ssl.SSLContext:
    return ssl.create_default_context(cafile=str(certificate[0]))


def retrieve_one(session) -> None:
    assert session.read_line() == "RETR 1"
    session.send_line("+OK message follows")
    session.send_data(b"From: alice@example.com\r\nSubject: TLS Test\r\n\r\nBody\r\n")
    session.read_line()
    session.send_line("+OK bye")


def test_session_implicit_tls(certificate, trust) -> None:
    def script(session) -> None:
        assert session.is_tls
        greet_and_capa(session, "UIDL")
        for _ in range(2):
            session.read_line()
            session.send_line(OK)
        retrieve_one(session)

    with SessionServer(script, certificate, implicit_tls=True) as server:
        client = Pop3Client.connect("localhost", server.port, ssl_mode="implicit", ssl_context=trust)
        assert client.is_encrypted
        client.authenticate("user", "pass", use_apop=False)
        assert client.get_message(1).subject == "TLS Test"
        client.quit()
        server.finish()


def test_session_implicit_tls_with_a_certificate_that_is_not_trusted_fails(certificate) -> None:
    with SessionServer(lambda session: None, certificate, implicit_tls=True) as server:
        with pytest.raises(Pop3Error):
            Pop3Client.connect("localhost", server.port, ssl_mode="implicit")


def test_session_starttls_then_sasl(certificate, trust) -> None:
    def script(session) -> None:
        session.send_line("+OK POP3 mock ready")
        assert session.read_line() == "CAPA"
        capa_lines(session, "STLS", "SASL PLAIN")
        assert session.read_line() == "STLS"
        session.send_line("+OK Begin TLS negotiation")
        session.upgrade_tls()
        assert session.read_line() == "CAPA"
        capa_lines(session, "SASL PLAIN")
        assert session.read_line() == "AUTH PLAIN " + b64(b"\0user\0pass")
        session.send_line(OK)
        session.read_line()
        session.send_line("+OK bye")

    with SessionServer(script, certificate) as server:
        client = Pop3Client.connect("localhost", server.port, ssl_mode="starttls", ssl_context=trust)
        assert client.is_encrypted and client.server_capabilities.sasl_mechanisms == ("PLAIN",)
        client.authenticate("user", "pass", mechanism="plain")  # no allow_plaintext_auth: the connection is encrypted
        assert client.is_authenticated
        client.quit()
        server.finish()


def test_session_starttls_with_a_certificate_that_is_not_trusted_fails(certificate) -> None:
    def script(session) -> None:
        session.send_line("+OK POP3 mock ready")
        session.read_line()
        capa_lines(session, "STLS")
        session.read_line()
        session.send_line("+OK Begin TLS negotiation")
        session.upgrade_tls()

    with SessionServer(script, certificate) as server:
        with pytest.raises(Pop3Error):
            Pop3Client.connect("localhost", server.port, ssl_mode="starttls")


def test_session_auto_upgrades_when_the_server_offers_stls(certificate, trust) -> None:
    def script(session) -> None:
        session.send_line("+OK POP3 mock ready")
        session.read_line()
        capa_lines(session, "STLS")
        assert session.read_line() == "STLS"
        session.send_line("+OK Begin TLS negotiation")
        session.upgrade_tls()
        session.read_line()
        capa_lines(session, "UIDL")
        session.read_line()
        session.send_line("+OK bye")

    with SessionServer(script, certificate) as server:
        client = Pop3Client.connect("localhost", server.port, ssl_mode="auto", ssl_context=trust)
        assert client.is_encrypted
        client.quit()
        server.finish()


# -- a server that is really there --------------------------------------------------------------------------------------------------


@pytest.mark.skipif(
    not (
        os.environ.get("POP3_LIVE_TEST") == "1"
        and all(os.environ.get(name) for name in ("POP3_HOST", "POP3_USER", "POP3_PASS"))
    ),
    reason="set POP3_LIVE_TEST=1 and POP3_HOST/POP3_USER/POP3_PASS to run the live POP3 test",
)
def test_live_connect_authenticate_list_and_retrieve() -> None:
    port = int(os.environ.get("POP3_PORT") or 995)
    client = Pop3Client.connect(os.environ["POP3_HOST"], port, ssl_mode="auto")
    assert client.is_encrypted
    client.authenticate(os.environ["POP3_USER"], os.environ["POP3_PASS"])
    status = client.mailbox_status()
    assert status.message_count >= 0
    if status.message_count:
        assert len(client.list_messages_with_uids()) == status.message_count
        assert client.get_message(1).header_fields
    client.quit()
