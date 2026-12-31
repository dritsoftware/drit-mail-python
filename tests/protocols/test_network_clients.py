"""The SMTP, POP3 and IMAP clients against servers on the loopback interface (TLS included)."""

from __future__ import annotations

import ssl
from pathlib import Path

import pytest
from mail_servers import ImapServer, Pop3Server, SmtpServer, make_certificate

from drit_mail import MailFile, MsgMapiMessage
from drit_mail._imap_protocol import ImapMessageSet, ImapSearchCriteria
from drit_mail.imap import ImapClient, ImapError
from drit_mail.mapi import MapiRecipient
from drit_mail.pop3 import Pop3Client, Pop3Error
from drit_mail.smtp import (
    SmtpAuthenticationError,
    SmtpClient,
    SmtpError,
    SmtpRecipientsRefused,
)


@pytest.fixture(scope="module")
def certificate(tmp_path_factory: pytest.TempPathFactory) -> tuple[Path, Path]:
    return make_certificate(tmp_path_factory.mktemp("tls"))


@pytest.fixture(scope="module")
def trust(certificate: tuple[Path, Path]) -> ssl.SSLContext:
    return ssl.create_default_context(cafile=str(certificate[0]))


MESSAGE = b"Subject: Hello\r\nFrom: a@example.test\r\nTo: b@example.test\r\n\r\n.starts with a dot\r\nline two\r\n"


# -- SMTP -------------------------------------------------------------------------------------------------------------------


def _smtp(server: SmtpServer, trust: ssl.SSLContext | None, mode: str = "starttls", **options) -> SmtpClient:
    return SmtpClient(
        "127.0.0.1", server.port, ssl_mode=mode, ssl_context=trust, local_hostname="client.test", **options
    )


def test_smtp_starttls_authenticates_and_delivers_a_message_with_a_dot_line(certificate, trust) -> None:
    with SmtpServer(certificate) as server, _smtp(server, trust) as client:
        assert client.is_encrypted
        client.authenticate("user", "secret")
        result = client.send_raw(MESSAGE, "a@example.test", ["b@example.test"])

    assert result.refused == {}
    assert [(m[0], m[1], m[2]) for m in server.messages] == [("a@example.test", ["b@example.test"], MESSAGE)]


def test_smtp_over_implicit_tls(certificate, trust) -> None:
    with SmtpServer(certificate, implicit_tls=True) as server, _smtp(server, trust, "implicit") as client:
        assert client.is_encrypted
        client.send_raw(MESSAGE, "a@example.test", ["b@example.test"])
    assert len(server.messages) == 1


def test_smtp_stays_in_plain_text_when_asked_to_and_still_refuses_a_password(certificate) -> None:
    with SmtpServer() as server, _smtp(server, None, "none") as client:
        assert not client.is_encrypted
        with pytest.raises(SmtpAuthenticationError, match="not encrypted"):
            client.authenticate("user", "secret")
        assert not any(line.upper().startswith(b"AUTH") for line in server.sessions[0].received)


def test_smtp_does_not_fall_back_to_plain_text_when_starttls_is_missing() -> None:
    with SmtpServer(starttls=False) as server, pytest.raises(SmtpError, match="STARTTLS"):
        _smtp(server, None).connect()


def test_smtp_refuses_a_certificate_it_does_not_trust(certificate) -> None:
    with SmtpServer(certificate) as server, pytest.raises(SmtpError, match="TLS"):
        SmtpClient("127.0.0.1", server.port, ssl_mode="starttls", timeout=5).connect()  # the default context verifies


@pytest.mark.parametrize("mechanism", ["PLAIN", "LOGIN", None])
def test_smtp_authentication_mechanisms(certificate, trust, mechanism) -> None:
    with SmtpServer(certificate) as server, _smtp(server, trust) as client:
        client.authenticate("user", "secret", mechanism)
        client.noop()


def test_smtp_xoauth2_failure_is_an_authentication_error(certificate, trust) -> None:
    with SmtpServer(certificate, mechanisms="PLAIN XOAUTH2") as server, _smtp(server, trust) as client:
        with pytest.raises(SmtpAuthenticationError) as raised:
            client.authenticate("user", "wrong-token", "XOAUTH2")
        assert raised.value.code == 535
        client.authenticate("user", "secret", "XOAUTH2")


def test_smtp_wrong_password_is_an_authentication_error(certificate, trust) -> None:
    with SmtpServer(certificate) as server, _smtp(server, trust) as client:
        with pytest.raises(SmtpAuthenticationError) as raised:
            client.authenticate("user", "nope")
        assert raised.value.code == 535


def test_smtp_reports_the_recipients_the_server_refused_and_sends_to_the_others(certificate, trust) -> None:
    with SmtpServer(certificate) as server, _smtp(server, trust) as client:
        result = client.send_raw(MESSAGE, "a@example.test", ["b@example.test", "bad@example.test"])

    assert list(result.refused) == ["bad@example.test"] and result.refused["bad@example.test"][0] == 550
    assert server.messages[0][1] == ["b@example.test"]


def test_smtp_raises_when_every_recipient_is_refused_and_resets_the_transaction(certificate, trust) -> None:
    with SmtpServer(certificate) as server, _smtp(server, trust) as client:
        with pytest.raises(SmtpRecipientsRefused) as raised:
            client.send_raw(MESSAGE, "a@example.test", ["bad@example.test"])
        client.send_raw(MESSAGE, "a@example.test", ["b@example.test"])  # the connection is still usable

    assert "bad@example.test" in raised.value.refused
    assert any(line == b"RSET" for line in server.sessions[0].received)


@pytest.mark.parametrize("address", ["a@x.test>\r\nRCPT TO:<evil@x.test", "a b@x.test", "a@x.test\n", "<a@x.test>"])
def test_smtp_refuses_an_address_that_could_add_a_command(certificate, trust, address) -> None:
    with SmtpServer(certificate) as server, _smtp(server, trust) as client:
        with pytest.raises(ValueError):
            client.send_raw(MESSAGE, "a@example.test", [address])
        with pytest.raises(ValueError):
            client.send_raw(MESSAGE, address, ["b@example.test"])
        assert not any(line.upper().startswith(b"MAIL") for line in server.sessions[0].received)


def test_smtp_refuses_a_message_larger_than_the_announced_size(certificate, trust) -> None:
    with SmtpServer(certificate, size_limit=100) as server, _smtp(server, trust) as client:
        with pytest.raises(SmtpError, match="larger"):
            client.send_raw(b"Subject: x\r\n\r\n" + b"x" * 200, "a@example.test", ["b@example.test"])
    assert server.messages == []


def test_smtp_refuses_eight_bit_text_when_the_server_has_no_8bitmime(certificate, trust) -> None:
    with SmtpServer(certificate, eight_bit=False) as server, _smtp(server, trust) as client:
        with pytest.raises(SmtpError, match="8BITMIME"):
            client.send_raw("Subject: é\r\n\r\n".encode(), "a@example.test", ["b@example.test"])


def test_smtp_declares_the_body_as_8bit_when_it_is(certificate, trust) -> None:
    with SmtpServer(certificate) as server, _smtp(server, trust) as client:
        client.send_raw("Subject: é\r\n\r\nüzenet\r\n".encode(), "a@example.test", ["b@example.test"])
    assert "BODY=8BITMIME" in server.messages[0][3]
    assert "üzenet" in server.messages[0][2].decode()


def test_smtp_normalises_line_ends_and_ends_the_data_correctly(certificate, trust) -> None:
    with SmtpServer(certificate) as server, _smtp(server, trust) as client:
        client.send_raw(b"Subject: x\n\nline one\nline two\r.dot\r", "a@example.test", ["b@example.test"])
    assert server.messages[0][2] == b"Subject: x\r\n\r\nline one\r\nline two\r\n.dot\r\n"


def test_smtp_send_message_takes_the_envelope_from_the_message_and_leaves_bcc_out_of_the_headers(
    certificate, trust
) -> None:
    message = MsgMapiMessage()
    message.subject = "Via SMTP"
    message.body = "Hello"
    message.sender_email_address = "from@example.test"
    for address, kind in (("to@example.test", 1), ("cc@example.test", 2), ("secret@example.test", 3)):
        message.recipients.append(MapiRecipient(address, address, kind))

    with SmtpServer(certificate) as server, _smtp(server, trust) as client:
        client.send_message(message)

    sender, recipients, data, _ = server.messages[0]
    assert sender == "from@example.test"
    assert sorted(recipients) == ["cc@example.test", "secret@example.test", "to@example.test"]
    assert b"secret@example.test" not in data
    assert MailFile.load(data, format="eml").subject == "Via SMTP"


def test_smtp_reports_a_closed_connection_as_an_error(certificate, trust) -> None:
    with SmtpServer(certificate) as server:
        client = _smtp(server, trust)
        client.connect()
        client._transport.close()  # type: ignore[union-attr]
        client._transport = None
        with pytest.raises(SmtpError, match="not connected"):
            client.noop()


# -- POP3 -------------------------------------------------------------------------------------------------------------------

POP_MESSAGES = [
    b"Subject: One\r\n\r\n.dotted\r\nbody one\r\n",
    b"Subject: Two\r\n\r\nline a\r\nline b\r\nline c\r\n",
]


def _pop(server: Pop3Server, trust, mode: str = "starttls", **options) -> Pop3Client:
    return Pop3Client.connect("127.0.0.1", server.port, ssl_mode=mode, ssl_context=trust, **options)


def test_pop3_reads_every_message_after_starttls_and_a_login(certificate, trust) -> None:
    with Pop3Server(POP_MESSAGES, certificate) as server:
        client = _pop(server, trust)
        assert client.is_encrypted
        client.login("user", "secret")

        assert client.count == 2
        assert client.receive_all() == POP_MESSAGES
        assert client.receive(2) == [POP_MESSAGES[1]]
        client.dispose()


def test_pop3_over_implicit_tls(certificate, trust) -> None:
    with Pop3Server(POP_MESSAGES, certificate, implicit_tls=True) as server:
        client = _pop(server, trust, "implicit")
        client.login("user", "secret")
        assert client.fetch(1) == POP_MESSAGES[0]
        client.dispose()


def test_pop3_has_no_fallback_to_plain_text_and_refuses_a_password_in_the_clear() -> None:
    with Pop3Server(POP_MESSAGES, stls=False) as server:
        with pytest.raises(Pop3Error, match="STLS"):
            _pop(server, None)
        client = _pop(server, None, "none")
        with pytest.raises(Pop3Error, match="not encrypted"):
            client.login("user", "secret")
        assert not any(line.upper().startswith(b"PASS") for line in server.sessions[-1].received)
        client.dispose()


def test_pop3_lists_sizes_and_unique_ids_and_reads_the_top_of_a_message(certificate, trust) -> None:
    with Pop3Server(POP_MESSAGES, certificate) as server:
        client = _pop(server, trust)
        client.login("user", "secret")

        assert client.list_sizes() == {1: len(POP_MESSAGES[0]), 2: len(POP_MESSAGES[1])}
        assert client.unique_ids() == {1: "uid0001", 2: "uid0002"}
        assert client.top(2, 1) == b"Subject: Two\r\n\r\nline a\r\n"
        client.dispose()


def test_pop3_deletes_only_when_the_session_ends_and_reset_cancels_it(certificate, trust) -> None:
    with Pop3Server(POP_MESSAGES, certificate) as server:
        client = _pop(server, trust)
        client.login("user", "secret")
        client.delete(1)
        client.delete(2)
        client.reset()
        client.delete(2)
        client.quit()

    assert server.committed == [2]


def test_pop3_apop_sends_a_digest_and_not_the_password() -> None:
    with Pop3Server(POP_MESSAGES, apop=True) as server:
        client = _pop(server, None, "none")
        client.apop("user", "secret")

        assert client.count == 2
        assert not any(b"secret" in line for line in server.sessions[0].received)
        client.dispose()


def test_pop3_wrong_password_and_missing_message(certificate, trust) -> None:
    with Pop3Server(POP_MESSAGES, certificate) as server:
        client = _pop(server, trust)
        with pytest.raises(Pop3Error, match="invalid"):
            client.login("user", "wrong")
        with pytest.raises(Pop3Error, match="log in"):
            client.count
        client._authenticated = True
        with pytest.raises(IndexError):
            client.fetch(9)
        client.dispose()


def test_pop3_a_dropped_connection_is_an_error_not_an_empty_mailbox(certificate, trust) -> None:
    with Pop3Server(POP_MESSAGES, certificate) as server:
        client = _pop(server, trust)
        client.login("user", "secret")
        client._link.close()  # type: ignore[union-attr]
        client._link = None
        with pytest.raises(Pop3Error):
            client.receive_all()


def test_pop3_messages_go_through_the_mail_file_receive_api(certificate, trust) -> None:
    with Pop3Server(POP_MESSAGES, certificate) as server:
        client = _pop(server, trust)
        client.login("user", "secret")
        assert [m.subject for m in MailFile.receive_pop3(client)] == ["One", "Two"]
        client.dispose()


# -- IMAP -------------------------------------------------------------------------------------------------------------------

IMAP_MESSAGES = [
    b"Subject: First\r\nFrom: alice@example.test\r\n\r\nbody one\r\n",
    b"Subject: Second\r\nFrom: bob@example.test\r\n\r\nbody two with a \xc3\xa9\r\n",
    b"Subject: Third\r\nFrom: alice@example.test\r\n\r\nbody three\r\n",
]


def _imap(server: ImapServer, trust, mode: str = "starttls", **options) -> ImapClient:
    return ImapClient.connect("127.0.0.1", server.port, ssl_mode=mode, ssl_context=trust, **options)


def test_imap_starttls_login_select_and_fetch(certificate, trust) -> None:
    with ImapServer(IMAP_MESSAGES, certificate) as server:
        client = _imap(server, trust)
        assert client.is_encrypted
        client.login("user", 'p"ss w\\rd')  # quotes and backslashes are escaped
        status = client.select("INBOX")

        assert (status.exists, status.uid_validity, status.uid_next, status.read_only) == (3, 3857529045, 104, False)
        assert client.count == 3
        assert client.fetch() == IMAP_MESSAGES
        assert client.fetch(ImapMessageSet.single(2)) == [IMAP_MESSAGES[1]]
        client.dispose()


def test_imap_over_implicit_tls_with_a_plain_authenticate(certificate, trust) -> None:
    with ImapServer(IMAP_MESSAGES, certificate, implicit_tls=True) as server:
        client = _imap(server, trust, "implicit")
        client.authenticate("user", "secret")
        client.select("INBOX", read_only=True)
        assert client.mailbox.read_only
        assert [m.uid for m in client.fetch_messages()] == [101, 102, 103]
        client.dispose()


def test_imap_does_not_send_a_password_in_the_clear_or_fall_back_from_starttls() -> None:
    with ImapServer(IMAP_MESSAGES) as server:
        with pytest.raises(ImapError, match="STARTTLS"):
            _imap(server, None)
        client = _imap(server, None, "none")
        with pytest.raises(ImapError, match="not encrypted"):
            client.login("user", "secret")
        with pytest.raises(ImapError, match="not encrypted"):
            client.authenticate("user", "secret")
        assert not any(b"LOGIN" in line or b"AUTHENTICATE" in line for line in server.sessions[-1].received)
        client.dispose()


def test_imap_wrong_credentials_carry_the_response_code_and_text_with_odd_characters(certificate, trust) -> None:
    with ImapServer(IMAP_MESSAGES, certificate) as server:
        client = _imap(server, trust)
        with pytest.raises(ImapError) as raised:
            client.login("user", "wrong")
        assert raised.value.code == "AUTHENTICATIONFAILED"
        client.dispose()


def test_imap_sends_a_password_with_a_line_break_or_non_ascii_text_as_a_literal(certificate, trust) -> None:
    with ImapServer(IMAP_MESSAGES, certificate) as server:
        client = _imap(server, trust)
        with pytest.raises(ImapError):
            client.login("user", "pässword\r\nA9 DELETE INBOX")
        assert not any(command.startswith("A9") or command.startswith("DELETE") for command in server.commands)
        client.dispose()


def test_imap_fetches_by_uid_and_part_of_a_message(certificate, trust) -> None:
    with ImapServer(IMAP_MESSAGES, certificate) as server:
        client = _imap(server, trust)
        client.login("user", 'p"ss w\\rd')
        client.select("INBOX")

        assert client.fetch(ImapMessageSet.from_uids([102, 103])) == IMAP_MESSAGES[1:]
        assert client.fetch(ImapMessageSet.single(1), partial=(0, 8)) == [IMAP_MESSAGES[0][:8]]
        client.dispose()


def test_imap_search_returns_uids_or_sequence_numbers_and_escapes_the_text(certificate, trust) -> None:
    with ImapServer(IMAP_MESSAGES, certificate) as server:
        client = _imap(server, trust)
        client.login("user", 'p"ss w\\rd')
        client.select("INBOX")

        assert client.search(ImapSearchCriteria.create().from_item("alice")) == [101, 103]
        assert client.search(ImapSearchCriteria.create().subject("second"), uid=False) == [2]
        assert client.search(ImapSearchCriteria.create().subject('nothing "here"')) == []
        client.dispose()


def test_imap_search_text_with_a_line_break_is_sent_as_a_literal_and_cannot_end_the_command(certificate, trust) -> None:
    hostile = "x\r\nA9 DELETE INBOX"
    with ImapServer(IMAP_MESSAGES, certificate) as server:
        client = _imap(server, trust)
        client.login("user", 'p"ss w\\rd')
        client.select("INBOX")

        assert client.search(ImapSearchCriteria.create().subject(hostile)) == []
        client.dispose()

    assert server.search_literals == [hostile.encode("utf-8")]
    assert not any("DELETE" in command for command in server.commands)
    assert any(command.endswith("SEARCH SUBJECT {%d}" % len(hostile)) for command in server.commands)


def test_imap_search_for_non_ascii_text_uses_the_utf8_charset_and_finds_the_message(certificate, trust) -> None:
    messages = IMAP_MESSAGES + [b"Subject: Caf\xc3\xa9 menu\r\nFrom: carol@example.test\r\n\r\nbody\r\n"]
    with ImapServer(messages, certificate) as server:
        client = _imap(server, trust)
        client.login("user", 'p"ss w\\rd')
        client.select("INBOX")

        assert client.search(ImapSearchCriteria.create().subject("Caf\u00e9")) == [104]
        client.dispose()

    assert server.search_literals == ["Caf\u00e9".encode("utf-8")]


def test_imap_lists_folders_with_names_decoded_from_modified_utf7(certificate, trust) -> None:
    with ImapServer(IMAP_MESSAGES, certificate) as server:
        client = _imap(server, trust)
        client.login("user", 'p"ss w\\rd')

        names = [folder.name for folder in client.list_folders()]
        assert names == ["INBOX", "Sent", "été"]
        assert client.list_folders()[0].delimiter == "/"
        client.dispose()


def test_imap_flags_expunge_and_append(certificate, trust) -> None:
    with ImapServer(IMAP_MESSAGES, certificate) as server:
        client = _imap(server, trust)
        client.login("user", 'p"ss w\\rd')
        client.select("INBOX")

        client.store_flags(ImapMessageSet.single(2), ["\\Deleted"])
        assert client.expunge() == [2]
        assert [m for m in server.messages] == [IMAP_MESSAGES[0], IMAP_MESSAGES[2]]

        client.append("Sent", b"Subject: Sent\nline\n", ["\\Seen"])
        assert server.appended == [("Sent", b"Subject: Sent\r\nline\r\n", "\\Seen")]
        client.dispose()


def test_imap_refuses_a_flag_or_message_set_that_could_add_to_the_command(certificate, trust) -> None:
    with ImapServer(IMAP_MESSAGES, certificate) as server:
        client = _imap(server, trust)
        client.login("user", 'p"ss w\\rd')
        client.select("INBOX")

        with pytest.raises(ValueError):
            client.store_flags("1", ["\\Seen) 1 +FLAGS (\\Deleted"])
        with pytest.raises(ValueError):
            client.fetch("1 BODY[]; A2 DELETE INBOX")
        assert not any("DELETE" in command for command in server.commands)
        client.dispose()


def test_imap_idle_returns_what_the_server_pushes(certificate, trust) -> None:
    with ImapServer(IMAP_MESSAGES, certificate) as server:
        server.idle_event = "4 EXISTS"
        client = _imap(server, trust)
        client.login("user", 'p"ss w\\rd')
        client.select("INBOX")

        assert client.idle(timeout=5) == ["4 EXISTS"]
        assert client.count == 4
        client.dispose()


def test_imap_idle_without_news_ends_cleanly_at_the_time_limit(certificate, trust) -> None:
    with ImapServer(IMAP_MESSAGES, certificate) as server:
        client = _imap(server, trust)
        client.login("user", 'p"ss w\\rd')
        client.select("INBOX")

        assert client.idle(timeout=0.3) == []
        client.noop()  # the connection is still in step
        client.dispose()


def test_imap_messages_go_through_the_mail_file_receive_api(certificate, trust) -> None:
    with ImapServer(IMAP_MESSAGES, certificate) as server:
        client = _imap(server, trust)
        client.login("user", 'p"ss w\\rd')
        client.select("INBOX")
        assert [m.subject for m in MailFile.receive_imap(client)] == ["First", "Second", "Third"]
        client.dispose()


def test_imap_commands_before_login_are_refused_by_the_server(certificate, trust) -> None:
    with ImapServer(IMAP_MESSAGES, certificate) as server:
        client = _imap(server, trust)
        with pytest.raises(ImapError, match="BAD"):
            client.select("INBOX")
        client.dispose()


def test_imap_a_dropped_connection_is_an_error_not_an_empty_mailbox(certificate, trust) -> None:
    with ImapServer(IMAP_MESSAGES, certificate) as server:
        client = _imap(server, trust)
        client.login("user", 'p"ss w\\rd')
        client.select("INBOX")
        client._link.close()  # type: ignore[union-attr]
        client._link = None
        with pytest.raises(ImapError):
            client.fetch()
