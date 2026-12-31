"""SCRAM and OAUTHBEARER, alone and through the SMTP, POP3 and IMAP clients.

The SCRAM dialogues are the ones printed in RFC 5802 (SHA-1) and RFC 7677 (SHA-256): the client nonce is fixed to the one of the
document, so every byte the client sends can be compared with it.
"""

from __future__ import annotations

import base64

import pytest
from scripted import QueueSocket, ScriptedSocket

from drit_mail import _sasl as sasl
from drit_mail._sasl import (
    SaslError,
    SaslMechanism,
    SaslSession,
    oauthbearer_response,
    saslprep,
    select_mechanism,
)
from drit_mail.imap import ImapClient, ImapError
from drit_mail.pop3 import Pop3AuthenticationError, Pop3Client
from drit_mail.smtp import SmtpAuthenticationError, SmtpClient

EXCHANGES = {
    "SCRAM-SHA-1": {
        "nonce": "fyko+d2lbbFgONRv9qkxdawL",
        "client_first": "n,,n=user,r=fyko+d2lbbFgONRv9qkxdawL",
        "server_first": "r=fyko+d2lbbFgONRv9qkxdawL3rfcNHYJY1ZVvWVs7j,s=QSXCR+Q6sek8bf92,i=4096",
        "client_final": "c=biws,r=fyko+d2lbbFgONRv9qkxdawL3rfcNHYJY1ZVvWVs7j,p=v0X8v3Bz2T0CJGbJQyF0X+HI4Ts=",
        "server_final": "v=rmF9pqV8S7suAoZWja4dJRkFsKQ=",
    },
    "SCRAM-SHA-256": {
        "nonce": "rOprNGfwEbeRWgbNEkqO",
        "client_first": "n,,n=user,r=rOprNGfwEbeRWgbNEkqO",
        "server_first": "r=rOprNGfwEbeRWgbNEkqO%hvYDpWUa2RaTCAfuxFIlj)hNlF$k0,s=W22ZaJ0SNY7soEsUEjb6gQ==,i=4096",
        "client_final": "c=biws,r=rOprNGfwEbeRWgbNEkqO%hvYDpWUa2RaTCAfuxFIlj)hNlF$k0,p=dHzbZapWIk4jUhN+Ute9ytag9zjfMHgsqmmiz7AndVQ=",
        "server_final": "v=6rriTRBi23WpRR/wtup+mMhUZUn/dB5nLTJRsjl95G4=",
    },
}


def b64(text: str | bytes) -> str:
    return base64.b64encode(text.encode() if isinstance(text, str) else text).decode("ascii")


@pytest.fixture
def fixed_nonce(monkeypatch):
    """``fixed_nonce(mechanism)`` makes the client choose the nonce of the RFC's example and gives the example."""

    def use(mechanism: str) -> dict[str, str]:
        exchange = EXCHANGES[mechanism]
        monkeypatch.setattr(sasl.secrets, "token_bytes", lambda _count: base64.b64decode(exchange["nonce"]))
        return exchange

    return use


def answered(mechanism: str) -> SaslSession:
    """A session that has sent its first message and its proof."""
    exchange = EXCHANGES[mechanism]
    session = SaslSession(mechanism, "user", "pencil", nonce=exchange["nonce"])
    assert session.initial == exchange["client_first"].encode()
    assert session.respond(exchange["server_first"].encode()) == exchange["client_final"].encode()
    return session


# -- SCRAM ----------------------------------------------------------------------------------------------------------------------


@pytest.mark.parametrize("mechanism", EXCHANGES)
def test_scram_sends_the_messages_of_the_rfc_example_and_accepts_the_servers_proof(mechanism) -> None:
    session = answered(mechanism)
    assert session.respond(EXCHANGES[mechanism]["server_final"].encode()) == b""
    session.complete()


@pytest.mark.parametrize("mechanism", EXCHANGES)
def test_scram_refuses_a_server_that_cannot_prove_it_knows_the_password(mechanism) -> None:
    session = answered(mechanism)
    with pytest.raises(SaslError, match="did not prove"):
        session.respond(b"v=" + base64.b64encode(bytes(32)))


def test_scram_does_not_believe_success_without_the_servers_proof() -> None:
    with pytest.raises(SaslError, match="without proving"):
        answered("SCRAM-SHA-256").complete()


@pytest.mark.parametrize(
    ("server_first", "reason"),
    [
        ("r=somebody-else,s=W22ZaJ0SNY7soEsUEjb6gQ==,i=4096", "nonce"),
        ("r=abc,s=W22ZaJ0SNY7soEsUEjb6gQ==,i=4096", "nonce"),  # nothing of its own added
        ("r=abcdef,s=W22ZaJ0SNY7soEsUEjb6gQ==,i=900000000", "iterations"),
        ("r=abcdef,s=W22ZaJ0SNY7soEsUEjb6gQ==,i=0", "iterations"),
        ("m=new,r=abcdef,s=W22ZaJ0SNY7soEsUEjb6gQ==,i=4096", "extension"),
        ("r=abcdef,i=4096", "malformed"),
        ("r=abcdef,s=***,i=4096", "malformed"),
    ],
)
def test_scram_refuses_a_challenge_it_must_not_answer(server_first, reason) -> None:
    session = SaslSession("SCRAM-SHA-256", "user", "pencil", nonce="abc")
    with pytest.raises(SaslError, match=reason):
        session.respond(server_first.encode())


def test_scram_escapes_the_characters_that_separate_its_fields_in_the_user_name() -> None:
    session = SaslSession("SCRAM-SHA-256", "a=b,c", "x", nonce="abc")
    assert session.initial == b"n,,n=a=3Db=2Cc,r=abc"


def test_each_session_has_its_own_nonce() -> None:
    assert SaslSession("SCRAM-SHA-256", "u", "p").initial != SaslSession("SCRAM-SHA-256", "u", "p").initial


@pytest.mark.parametrize(
    ("given", "prepared"),
    [("I­X", "IX"), ("user", "user"), ("USER", "USER"), ("ª", "a"), ("Ⅸ", "IX"), ("a b", "a b")],
)
def test_names_and_passwords_are_prepared_as_in_the_examples_of_rfc_4013(given, prepared) -> None:
    assert saslprep(given) == prepared


@pytest.mark.parametrize("text", ["\u0007", "ا1"])
def test_a_name_that_saslprep_forbids_is_refused(text) -> None:
    with pytest.raises(SaslError):
        saslprep(text)


# -- OAUTHBEARER ----------------------------------------------------------------------------------------------------------------


def test_oauthbearer_builds_the_message_of_the_rfc_7628_example() -> None:
    token = "vF9dft4qmTc2Nvb3RlckBhbHRhdmlzdGEuY29tCg=="
    expected = f"n,a=user@example.com,\x01host=server.example.com\x01port=143\x01auth=Bearer {token}\x01\x01"
    assert oauthbearer_response("user@example.com", token, "server.example.com", 143) == expected.encode()


def test_a_refused_token_is_acknowledged_and_the_servers_reason_is_reported() -> None:
    session = SaslSession("OAUTHBEARER", "u", "expired")
    assert session.respond(b'{"status":"invalid_token"}') == b"\x01"
    with pytest.raises(SaslError, match="invalid_token"):
        session.complete()


# -- choosing -------------------------------------------------------------------------------------------------------------------


def test_scram_is_preferred_to_the_mechanisms_that_send_the_password() -> None:
    offered = ["PLAIN", "LOGIN", "CRAM-MD5", "SCRAM-SHA-1", "SCRAM-SHA-256"]
    assert select_mechanism(offered, encrypted=True) is SaslMechanism.SCRAM_SHA_256


def test_scram_may_be_used_where_a_clear_password_may_not() -> None:
    chosen = select_mechanism(["PLAIN", "SCRAM-SHA-1"], encrypted=False, require_encryption=True)
    assert chosen is SaslMechanism.SCRAM_SHA_1
    with pytest.raises(SaslError):
        select_mechanism(["PLAIN", "OAUTHBEARER"], encrypted=False, require_encryption=True)


def test_a_token_mechanism_is_not_picked_for_a_password() -> None:
    offered = ["XOAUTH2", "OAUTHBEARER", "PLAIN"]
    assert select_mechanism(offered, encrypted=True, token_available=False) is SaslMechanism.PLAIN


# -- through the clients ----------------------------------------------------------------------------------------------------------


def imap_server(*replies: list[str]) -> tuple[ImapClient, ScriptedSocket]:
    capability = ["* CAPABILITY IMAP4rev1 SASL-IR AUTH=SCRAM-SHA-256 AUTH=PLAIN", "{tag} OK done"]
    sock = ScriptedSocket(["* OK ready"], [capability, *replies, capability])
    return ImapClient.connect("test.local", 143, ssl_mode="none", sock=sock), sock


def test_imap_logs_in_with_scram_over_a_connection_without_encryption(fixed_nonce) -> None:
    exchange = fixed_nonce("SCRAM-SHA-256")
    client, sock = imap_server(
        ["+ " + b64(exchange["server_first"])], ["+ " + b64(exchange["server_final"])], ["{tag} OK logged in"]
    )
    client.authenticate("user", "pencil")
    assert sock.commands[1].split(" ", 1)[1] == "AUTHENTICATE SCRAM-SHA-256 " + b64(exchange["client_first"])
    assert sock.commands[2:4] == [b64(exchange["client_final"]), ""]


def test_imap_cancels_when_the_server_cannot_prove_it_knows_the_password(fixed_nonce) -> None:
    exchange = fixed_nonce("SCRAM-SHA-256")
    client, sock = imap_server(["+ " + b64(exchange["server_first"])], ["+ " + b64("v=AAAA")], ["{tag} BAD cancelled"])
    with pytest.raises(ImapError, match="did not prove"):
        client.authenticate("user", "pencil")
    assert sock.commands[-1] == "*"


def smtp_server(*replies: str) -> tuple[SmtpClient, QueueSocket]:
    sock = QueueSocket("220 mock", "250-mock", "250 AUTH SCRAM-SHA-1 PLAIN", *replies)
    client = SmtpClient("mock.example.com", 25, sock=sock, local_hostname="client.test", ssl_mode="none")
    client.connect()
    return client, sock


def test_smtp_logs_in_with_scram(fixed_nonce) -> None:
    exchange = fixed_nonce("SCRAM-SHA-1")
    client, sock = smtp_server("334 " + b64(exchange["server_first"]), "334 " + b64(exchange["server_final"]), "235 ok")
    client.authenticate("user", "pencil")
    assert (
        f"AUTH SCRAM-SHA-1 {b64(exchange['client_first'])}\r\n{b64(exchange['client_final'])}\r\n\r\n" in sock.written
    )


def test_smtp_rejects_success_that_comes_before_the_servers_proof(fixed_nonce) -> None:
    exchange = fixed_nonce("SCRAM-SHA-1")
    client, _ = smtp_server("334 " + b64(exchange["server_first"]), "235 ok")
    with pytest.raises(SmtpAuthenticationError, match="without proving"):
        client.authenticate("user", "pencil")


def pop3_server(*replies: list[str]) -> tuple[Pop3Client, ScriptedSocket]:
    capability = ["+OK", "SASL SCRAM-SHA-256 OAUTHBEARER", "."]
    sock = ScriptedSocket(["+OK ready"], [capability, *replies])
    return Pop3Client.connect("test.local", 110, ssl_mode="none", sock=sock, allow_plaintext_auth=True), sock


def test_pop3_logs_in_with_scram(fixed_nonce) -> None:
    exchange = fixed_nonce("SCRAM-SHA-256")
    client, sock = pop3_server(["+ " + b64(exchange["server_first"])], ["+ " + b64(exchange["server_final"])], ["+OK"])
    client.authenticate("user", "pencil", use_apop=False)
    assert sock.commands[1:4] == [
        "AUTH SCRAM-SHA-256 " + b64(exchange["client_first"]),
        b64(exchange["client_final"]),
        "",
    ]


def test_pop3_sends_an_access_token_as_oauthbearer_when_that_is_what_the_server_has() -> None:
    client, sock = pop3_server(["+OK"])
    client.authenticate("user@example.com", oauth2_token="token-1")
    mechanism, _, payload = sock.commands[1].removeprefix("AUTH ").partition(" ")
    assert mechanism == "OAUTHBEARER"
    assert base64.b64decode(payload) == oauthbearer_response("user@example.com", "token-1", "test.local", 110)


def test_pop3_reports_a_refused_token() -> None:
    client, _ = pop3_server(["+ " + b64('{"status":"invalid_token"}')], ["-ERR [AUTH] no"])
    with pytest.raises(Pop3AuthenticationError):
        client.authenticate("user@example.com", oauth2_token="expired")
