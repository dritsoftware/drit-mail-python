"""The IMAP client against a scripted server: what it sends for each call and how it reads what the server answers."""

from __future__ import annotations

from datetime import UTC

import pytest
from scripted import ScriptedSocket

from drit_mail._imap_protocol import (
    ImapFetchOptions,
    ImapFolderFlags,
    ImapMessageFlags,
    ImapMessageSet,
    ImapSearchCriteria,
    ImapStatusItems,
)
from drit_mail.imap import (
    ImapClient,
    ImapError,
    ImapMailboxNotSelectedError,
    ImapServerCapabilities,
)
from drit_mail.transport import LineTransport, SslMode

OK = "{tag} OK completed"


def caps(extra: str = "") -> list[str]:
    return ["* CAPABILITY IMAP4rev1" + extra, "{tag} OK CAPABILITY completed"]


def session(
    *replies: list, extra_caps: str = "", selected: bool = False, login: bool = True, hold_open: bool = False
) -> tuple[ImapClient, ScriptedSocket]:
    """A client that has connected (and logged in, and selected INBOX) to a scripted server; ``replies`` answer what the test sends next."""
    script = [caps(extra_caps)]
    if login:
        script += [["{tag} OK LOGIN completed"], caps(extra_caps)]
    if selected:
        script.append(["* 3 EXISTS", "* OK [UIDVALIDITY 100] ok", "{tag} OK [READ-WRITE] SELECT completed"])
    sock = ScriptedSocket(["* OK IMAP mock ready"], script + list(replies), hold_open=hold_open)
    client = ImapClient.connect("test.local", 143, ssl_mode="none", allow_plaintext_auth=True, sock=sock)
    if login:
        client.login("user", "pass")
    if selected:
        client.select("INBOX")
    return client, sock


def sent(sock: ScriptedSocket) -> list[str]:
    """The commands without their tags."""
    return [command.split(" ", 1)[1] if " " in command else command for command in sock.commands]


# -- server capabilities --------------------------------------------------------------------------------------------------------


def test_capabilities_detect_the_protocol_revision_and_starttls() -> None:
    rev1 = ImapServerCapabilities.parse("IMAP4rev1 STARTTLS")
    assert rev1.supports_imap4rev1 and rev1.supports_starttls and not rev1.supports_imap4rev2
    rev2 = ImapServerCapabilities.parse("IMAP4rev2 IDLE MOVE")
    assert rev2.supports_imap4rev2 and rev2.supports_idle and rev2.supports_move


def test_capabilities_list_the_authentication_mechanisms_without_the_prefix() -> None:
    parsed = ImapServerCapabilities.parse("IMAP4rev1 AUTH=PLAIN AUTH=CRAM-MD5 AUTH=XOAUTH2")
    assert parsed.sasl_mechanisms == ("PLAIN", "CRAM-MD5", "XOAUTH2")


def test_capabilities_children_namespace_and_uidplus() -> None:
    parsed = ImapServerCapabilities.parse("IMAP4rev1 CHILDREN NAMESPACE UIDPLUS")
    assert parsed.supports_children and parsed.supports_namespace and parsed.supports_uidplus


def test_capabilities_are_case_insensitive_and_keep_every_word() -> None:
    parsed = ImapServerCapabilities.parse("imap4rev1 starttls Idle")
    assert parsed.all == ("IMAP4REV1", "STARTTLS", "IDLE")
    assert parsed.supports_imap4rev1 and parsed.supports_idle


@pytest.mark.parametrize("text", ["", None])
def test_no_capability_text_means_no_capabilities(text) -> None:
    parsed = ImapServerCapabilities.parse(text)
    assert not parsed.supports_imap4rev1 and not parsed.supports_imap4rev2 and not parsed.supports_starttls
    assert parsed.sasl_mechanisms == () and parsed.all == ()


# -- connecting, logging in, selecting --------------------------------------------------------------------------------------------


def test_connect_reads_the_greeting_and_the_capabilities() -> None:
    client, sock = session(login=False)
    assert client.server_capabilities.supports_imap4rev1
    assert client.is_encrypted is False
    assert sent(sock) == ["CAPABILITY"]


def test_a_greeting_that_is_not_ok_is_refused() -> None:
    sock = ScriptedSocket(["* BYE server down"])
    with pytest.raises(ImapError):
        ImapClient.connect("test.local", 143, ssl_mode="none", sock=sock)
    assert sock.closed


def test_login_sends_the_credentials_and_reads_the_capabilities_again() -> None:
    client, sock = session()
    assert sent(sock) == ["CAPABILITY", "LOGIN user pass", "CAPABILITY"]


def test_a_failed_login_raises_with_the_servers_reason() -> None:
    sock = ScriptedSocket(["* OK ready"], [caps(), ["{tag} NO [AUTHENTICATIONFAILED] invalid credentials"]])
    client = ImapClient.connect("test.local", 143, ssl_mode="none", allow_plaintext_auth=True, sock=sock)
    with pytest.raises(ImapError) as raised:
        client.login("user", "bad")
    assert raised.value.code == "AUTHENTICATIONFAILED"


def test_login_over_a_plain_connection_is_refused_unless_allowed() -> None:
    sock = ScriptedSocket(["* OK ready"], [caps()])
    client = ImapClient.connect("test.local", 143, ssl_mode="none", sock=sock)
    with pytest.raises(ImapError, match="not encrypted"):
        client.login("user", "pass")
    assert sent(sock) == ["CAPABILITY"]


def test_select_reads_the_mailbox_metadata() -> None:
    client, _ = session(
        [
            "* 5 EXISTS",
            "* 0 RECENT",
            "* OK [UIDVALIDITY 12345] ok",
            "* OK [UIDNEXT 6] ok",
            "* FLAGS (\\Answered \\Flagged \\Deleted \\Seen \\Draft)",
            "* OK [UNSEEN 3] ok",
            "{tag} OK [READ-WRITE] SELECT completed",
        ]
    )
    status = client.select("INBOX")
    assert (status.exists, status.recent, status.uid_validity, status.uid_next, status.first_unseen) == (
        5,
        0,
        12345,
        6,
        3,
    )
    assert status.read_only is False
    assert client.mailbox == status
    assert "\\Seen" in status.flags


def test_examine_opens_the_mailbox_read_only() -> None:
    client, sock = session(["* 3 EXISTS", "* OK [UIDVALIDITY 100] ok", "{tag} OK [READ-ONLY] EXAMINE completed"])
    status = client.select("INBOX", read_only=True)
    assert status.read_only is True and status.exists == 3
    assert sent(sock)[-1] == "EXAMINE INBOX"


def test_close_forgets_the_selected_mailbox() -> None:
    client, sock = session([OK], selected=True)
    client.close_mailbox()
    assert client.mailbox.exists == 0
    assert sent(sock)[-1] == "CLOSE"
    with pytest.raises(ImapMailboxNotSelectedError):
        client.search()


def test_noop_updates_the_message_count_from_the_untagged_exists() -> None:
    client, _ = session(["* 4 EXISTS", "{tag} OK NOOP completed"], selected=True)
    client.noop()
    assert client.mailbox.exists == 4


def test_logout_sends_logout_and_closes_the_connection() -> None:
    client, sock = session(["* BYE logging out", "{tag} OK LOGOUT completed"])
    client.logout()
    assert sent(sock)[-1] == "LOGOUT"
    assert sock.closed


def test_a_dropped_connection_is_an_error_not_an_empty_answer() -> None:
    client, _ = session(selected=True)  # the script has no answer for the next command
    with pytest.raises(ImapError):
        client.search()


# -- fetch ---------------------------------------------------------------------------------------------------------------------


def test_fetch_infos_reads_uid_flags_and_size() -> None:
    client, sock = session(["* 1 FETCH (UID 100 FLAGS (\\Seen) RFC822.SIZE 4096)", OK], selected=True)
    infos = client.fetch_infos(
        ImapMessageSet.single(1), ImapFetchOptions.UID | ImapFetchOptions.FLAGS | ImapFetchOptions.SIZE
    )
    assert len(infos) == 1
    assert (infos[0].sequence_number, infos[0].uid, infos[0].size) == (1, 100, 4096)
    assert infos[0].system_flags == ImapMessageFlags.SEEN
    assert sent(sock)[-1] == "FETCH 1 (FLAGS UID RFC822.SIZE)"


def test_fetch_infos_separates_system_flags_from_keywords() -> None:
    client, _ = session(["* 2 FETCH (FLAGS (\\Seen \\Flagged $Junk))", OK], selected=True)
    info = client.fetch_infos(ImapMessageSet.single(2), ImapFetchOptions.FLAGS)[0]
    assert info.system_flags == ImapMessageFlags.SEEN | ImapMessageFlags.FLAGGED
    assert info.keywords == ("$Junk",)


def test_fetch_returns_the_body_bytes_of_the_literal() -> None:
    message = b"From: alice@example.com\r\nTo: bob@example.com\r\nSubject: Test\r\n\r\nHello\r\n"
    client, sock = session(["* 1 FETCH (BODY[] {%d}" % len(message), message, ")", OK], selected=True)
    assert client.fetch(ImapMessageSet.single(1)) == [message]
    assert sent(sock)[-1] == "FETCH 1 (UID BODY.PEEK[])"


def test_a_literal_may_contain_line_breaks_and_a_bare_carriage_return() -> None:
    body = b"a\r\nb\r\n\r"
    client, _ = session(["* 1 FETCH (BODY[] {%d}" % len(body), body, ")", OK], selected=True)
    assert client.fetch(ImapMessageSet.single(1)) == [body]


def test_fetch_message_parses_the_mime_message() -> None:
    message = (
        b"From: alice@example.com\r\nTo: bob@example.com\r\nSubject: Fetch Test\r\nMIME-Version: 1.0\r\n"
        b"Content-Type: text/plain; charset=utf-8\r\n\r\nHello from IMAP!\r\n"
    )
    client, _ = session(["* 1 FETCH (BODY[] {%d}" % len(message), message, ")", OK], selected=True)
    parsed = client.fetch_message(ImapMessageSet.single(1))
    assert parsed.subject == "Fetch Test"
    assert "alice@example.com" in str(parsed.sender)
    assert "bob@example.com" in str(parsed.recipients)


def test_a_no_answer_to_fetch_raises() -> None:
    client, _ = session(["{tag} NO mailbox not found"], selected=True)
    with pytest.raises(ImapError):
        client.fetch_infos(ImapMessageSet.single(1), ImapFetchOptions.UID)


def test_fetch_without_a_selected_mailbox_raises() -> None:
    client, sock = session()
    with pytest.raises(ImapMailboxNotSelectedError):
        client.fetch_infos(ImapMessageSet.all(), ImapFetchOptions.UID)
    with pytest.raises(ImapMailboxNotSelectedError):
        client.fetch(ImapMessageSet.all())
    assert sent(sock) == ["CAPABILITY", "LOGIN user pass", "CAPABILITY"]  # nothing was sent


# -- folders -------------------------------------------------------------------------------------------------------------------


def test_list_reads_names_delimiters_and_flags() -> None:
    client, _ = session(
        [
            '* LIST (\\HasNoChildren) "." "INBOX"',
            '* LIST (\\HasChildren) "." "Projects"',
            '* LIST (\\Noselect \\HasChildren) "." "Archive"',
            "{tag} OK LIST completed",
        ]
    )
    folders = client.list_folders()
    assert [folder.name for folder in folders] == ["INBOX", "Projects", "Archive"]
    assert folders[0].delimiter == "."
    assert folders[0].system_flags == ImapFolderFlags.HAS_NO_CHILDREN | ImapFolderFlags.INBOX
    assert folders[1].system_flags == ImapFolderFlags.HAS_CHILDREN
    assert folders[2].system_flags == ImapFolderFlags.NOSELECT | ImapFolderFlags.HAS_CHILDREN


def test_list_sends_the_reference_and_the_quoted_pattern() -> None:
    client, sock = session(["{tag} OK LIST completed"])
    assert client.list_folders("", "%") == []
    assert sent(sock)[-1] == 'LIST "" "%"'


def test_list_decodes_modified_utf7_names() -> None:
    client, _ = session(['* LIST (\\HasNoChildren) "." "&AOk-"', "{tag} OK LIST completed"])
    assert [folder.name for folder in client.list_folders()] == ["é"]


def test_lsub_lists_the_subscribed_folders() -> None:
    client, sock = session(
        ['* LSUB (\\HasNoChildren) "." "INBOX"', '* LSUB (\\HasChildren) "." "Projects"', "{tag} OK LSUB completed"]
    )
    assert [folder.name for folder in client.list_subscribed_folders()] == ["INBOX", "Projects"]
    assert sent(sock)[-1] == 'LSUB "" "*"'


@pytest.mark.parametrize(
    ("call", "expected"),
    [
        (lambda c: c.create_folder("NewFolder"), "CREATE NewFolder"),
        (lambda c: c.delete_folder("OldFolder"), "DELETE OldFolder"),
        (lambda c: c.rename_folder("OldName", "NewName"), "RENAME OldName NewName"),
        (lambda c: c.subscribe("INBOX"), "SUBSCRIBE INBOX"),
        (lambda c: c.unsubscribe("INBOX"), "UNSUBSCRIBE INBOX"),
        (lambda c: c.create_folder("Sent Items"), 'CREATE "Sent Items"'),
        (lambda c: c.create_folder("été"), "CREATE &AOk-t&AOk-"),
    ],
)
def test_folder_commands(call, expected: str) -> None:
    client, sock = session([OK])
    call(client)
    assert sent(sock)[-1] == expected


@pytest.mark.parametrize(
    "call",
    [
        lambda c: c.create_folder("INBOX"),
        lambda c: c.delete_folder("Projects"),
        lambda c: c.rename_folder("INBOX", "Something"),
    ],
)
def test_a_refused_folder_command_raises(call) -> None:
    client, _ = session(["{tag} NO refused"])
    with pytest.raises(ImapError):
        call(client)


def test_folder_status_reads_every_requested_item() -> None:
    client, sock = session(
        ['* STATUS "INBOX" (MESSAGES 5 RECENT 2 UNSEEN 3 UIDNEXT 6 UIDVALIDITY 12345)', "{tag} OK STATUS completed"]
    )
    status = client.folder_status("INBOX")
    assert (status.messages, status.recent, status.unseen, status.uid_next, status.uid_validity) == (5, 2, 3, 6, 12345)
    assert sent(sock)[-1] == "STATUS INBOX (MESSAGES RECENT UNSEEN UIDNEXT UIDVALIDITY)"


def test_folder_status_leaves_items_that_were_not_asked_for_empty() -> None:
    client, sock = session(['* STATUS "INBOX" (MESSAGES 10 UNSEEN 4)', "{tag} OK STATUS completed"])
    status = client.folder_status("INBOX", "MESSAGES", "UNSEEN")
    assert (status.messages, status.unseen) == (10, 4)
    assert status.recent is None and status.uid_next is None and status.uid_validity is None
    assert sent(sock)[-1] == "STATUS INBOX (MESSAGES UNSEEN)"


def test_folder_status_refuses_an_item_that_is_not_a_status_item() -> None:
    client, sock = session()
    with pytest.raises(ValueError):
        client.folder_status("INBOX", "MESSAGES) (UIDNEXT")
    assert sent(sock)[-1] == "CAPABILITY"


# -- STORE ---------------------------------------------------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("call", "expected"),
    [
        (
            lambda c: c.store_flags(ImapMessageSet.single(1), ["\\Seen", "\\Flagged"], silent=False),
            "STORE 1 +FLAGS (\\Seen \\Flagged)",
        ),
        (
            lambda c: c.store_flags(ImapMessageSet.single(1), ["\\Seen"], "remove", silent=False),
            "STORE 1 -FLAGS (\\Seen)",
        ),
        (
            lambda c: c.store_flags(ImapMessageSet.single(1), ["\\Seen"], "replace", silent=False),
            "STORE 1 FLAGS (\\Seen)",
        ),
        (
            lambda c: c.store_flags(ImapMessageSet.range(1, 5), ["\\Deleted"], silent=False),
            "STORE 1:5 +FLAGS (\\Deleted)",
        ),
        (
            lambda c: c.store_flags(ImapMessageSet.from_uids([10, 11]), ["\\Seen"], silent=False),
            "UID STORE 10:11 +FLAGS (\\Seen)",
        ),
        (
            lambda c: c.store_flags(ImapMessageSet.single(1), ["$Junk", "$Label1"], silent=False),
            "STORE 1 +FLAGS ($Junk $Label1)",
        ),
        (
            lambda c: c.store_flags(ImapMessageSet.single(1), ["$Junk"], "remove", silent=False),
            "STORE 1 -FLAGS ($Junk)",
        ),
        (
            lambda c: c.store_flags(ImapMessageSet.single(1), ["\\Seen", "$Junk"], silent=False),
            "STORE 1 +FLAGS (\\Seen $Junk)",
        ),
        (lambda c: c.store_flags(ImapMessageSet.single(1), ["\\Seen"]), "STORE 1 +FLAGS.SILENT (\\Seen)"),
    ],
)
def test_store_text(call, expected: str) -> None:
    client, sock = session(["* 1 FETCH (FLAGS (\\Seen))", OK], selected=True)
    call(client)
    assert sent(sock)[-1] == expected


@pytest.mark.parametrize("flag", ["bad word", "x)\r\nA2 DELETE INBOX", "a(b", ""])
def test_store_refuses_a_flag_that_is_not_an_atom_and_sends_nothing(flag: str) -> None:
    client, sock = session(selected=True)
    before = len(sock.sent)
    with pytest.raises(ValueError):
        client.store_flags(ImapMessageSet.single(1), [flag])
    assert len(sock.sent) == before


def test_store_without_a_selected_mailbox_raises() -> None:
    client, _ = session()
    with pytest.raises(ImapMailboxNotSelectedError):
        client.store_flags(ImapMessageSet.single(1), ["\\Seen"])


def test_a_refused_store_raises() -> None:
    client, _ = session(["{tag} NO permission denied"], selected=True)
    with pytest.raises(ImapError, match="permission denied"):
        client.store_flags(ImapMessageSet.single(1), ["\\Seen"])


# -- EXPUNGE, COPY and MOVE ----------------------------------------------------------------------------------------------------------


def test_expunge_returns_the_sequence_numbers_in_the_order_reported() -> None:
    client, sock = session(["* 2 EXPUNGE", "* 1 EXPUNGE", "{tag} OK EXPUNGE completed"], selected=True)
    assert client.expunge() == [2, 1]
    assert sent(sock)[-1] == "EXPUNGE"


def test_expunge_with_nothing_deleted_returns_an_empty_list() -> None:
    client, _ = session(["{tag} OK EXPUNGE completed"], selected=True)
    assert client.expunge() == []


def test_expunge_failure_and_no_selection() -> None:
    client, _ = session(["{tag} NO mailbox is read-only"], selected=True)
    with pytest.raises(ImapError):
        client.expunge()
    unselected, _ = session()
    with pytest.raises(ImapMailboxNotSelectedError):
        unselected.expunge()


@pytest.mark.parametrize(
    ("message_set", "expected"),
    [
        (ImapMessageSet.single(1), "COPY 1 Archive"),
        (ImapMessageSet.range(1, 3), "COPY 1:3 Archive"),
        (ImapMessageSet.from_uids([10, 11]), "UID COPY 10:11 Archive"),
    ],
)
def test_copy_text(message_set, expected: str) -> None:
    client, sock = session([OK], selected=True)
    client.copy(message_set, "Archive")
    assert sent(sock)[-1] == expected


def test_a_refused_copy_raises_with_the_trycreate_code() -> None:
    client, _ = session(["{tag} NO [TRYCREATE] mailbox does not exist"], selected=True)
    with pytest.raises(ImapError) as raised:
        client.copy(ImapMessageSet.single(1), "Nonexistent")
    assert raised.value.code == "TRYCREATE"


def test_copy_without_a_selected_mailbox_raises() -> None:
    client, _ = session()
    with pytest.raises(ImapMailboxNotSelectedError):
        client.copy(ImapMessageSet.single(1), "Archive")


def test_move_text_and_uid_move() -> None:
    client, sock = session(["* 1 EXPUNGE", "{tag} OK MOVE completed"], extra_caps=" MOVE", selected=True)
    client.move(ImapMessageSet.single(1), "Trash")
    assert sent(sock)[-1] == "MOVE 1 Trash"
    client2, sock2 = session([OK], extra_caps=" MOVE", selected=True)
    client2.move(ImapMessageSet.from_uids([10, 11]), "Trash")
    assert sent(sock2)[-1] == "UID MOVE 10:11 Trash"


def test_move_needs_the_move_capability_and_sends_nothing_without_it() -> None:
    client, sock = session(selected=True)
    before = len(sock.sent)
    with pytest.raises(ImapError, match="MOVE"):
        client.move(ImapMessageSet.single(1), "Trash")
    assert len(sock.sent) == before


def test_a_refused_move_raises() -> None:
    client, _ = session(["{tag} NO mailbox does not exist"], extra_caps=" MOVE", selected=True)
    with pytest.raises(ImapError):
        client.move(ImapMessageSet.single(1), "Nonexistent")


# -- SEARCH and partial fetch --------------------------------------------------------------------------------------------------------


def test_search_returns_sequence_numbers_or_uids() -> None:
    client, sock = session(["* SEARCH 1 3 5", OK], ["* SEARCH 101 103 105", OK], selected=True)
    criteria = ImapSearchCriteria.create().from_item("alice").unseen()
    assert client.search(criteria, uid=False) == [1, 3, 5]
    assert sent(sock)[-1] == 'SEARCH FROM "alice" UNSEEN'
    assert client.search(criteria) == [101, 103, 105]
    assert sent(sock)[-1] == 'UID SEARCH FROM "alice" UNSEEN'


def test_search_with_no_match_returns_an_empty_list() -> None:
    client, _ = session(["* SEARCH", OK], selected=True)
    assert client.search(ImapSearchCriteria.create().all()) == []


def test_search_commands_for_dates_and_or() -> None:
    from datetime import datetime

    client, sock = session(["* SEARCH 1", OK], ["* SEARCH 1 2", OK], selected=True)
    client.search(ImapSearchCriteria.create().since(datetime(2026, 7, 20, tzinfo=UTC)), uid=False)
    assert sent(sock)[-1] == "SEARCH SINCE 20-Jul-2026"
    client.search(
        ImapSearchCriteria.or_(
            ImapSearchCriteria.create().from_item("alice"), ImapSearchCriteria.create().from_item("bob")
        ),
        uid=False,
    )
    assert sent(sock)[-1] == 'SEARCH OR FROM "alice" FROM "bob"'


def test_a_refused_search_raises_and_no_selection_raises() -> None:
    client, _ = session(["{tag} NO search failed"], selected=True)
    with pytest.raises(ImapError):
        client.search(ImapSearchCriteria.create().all())
    unselected, _ = session()
    with pytest.raises(ImapMailboxNotSelectedError):
        unselected.search(ImapSearchCriteria.create().all())


def test_search_and_fetch_fetches_what_the_search_found() -> None:
    message = b"From: alice@example.com\r\nTo: bob@example.com\r\nSubject: Found\r\n\r\nBody\r\n"
    literal = "* %d FETCH (BODY[] {%d}"
    client, sock = session(
        ["* SEARCH 2 4", OK],
        [literal % (2, len(message)), message, ")", literal % (4, len(message)), message, ")", OK],
        selected=True,
    )
    found = client.search_and_fetch(ImapSearchCriteria.create().from_item("alice"))
    assert [m.subject for m in found] == ["Found", "Found"]
    assert sent(sock)[-1] == "FETCH 2,4 (UID BODY.PEEK[])"


def test_search_and_fetch_with_no_match_fetches_nothing() -> None:
    client, sock = session(["* SEARCH", OK], selected=True)
    assert client.search_and_fetch(ImapSearchCriteria.create().from_item("nobody")) == []
    assert not sent(sock)[-1].startswith("FETCH")


@pytest.mark.parametrize(
    ("message_set", "section", "offset", "length", "command", "reply_key", "data"),
    [
        (ImapMessageSet.single(1), "1", 0, 17, "FETCH 1 BODY.PEEK[1]<0.17>", "BODY[1]<0.17>", b"partial body data"),
        (ImapMessageSet.single(1), "1", 100, 4, "FETCH 1 BODY.PEEK[1]<100.4>", "BODY[1]<100.4>", b"data"),
        (
            ImapMessageSet.single(1),
            "HEADER",
            0,
            30,
            "FETCH 1 BODY.PEEK[HEADER]<0.30>",
            "BODY[HEADER]<0.30>",
            b"From: alice\r\nTo: bob\r\n\r\n",
        ),
        (ImapMessageSet.from_uids([101]), "1", 0, 4, "UID FETCH 101 BODY.PEEK[1]<0.4>", "BODY[1]<0.4>", b"data"),
    ],
)
def test_fetch_body_part_asks_for_a_range_and_returns_the_bytes(
    message_set, section, offset, length, command, reply_key, data
) -> None:
    client, sock = session(["* 1 FETCH (%s {%d}" % (reply_key, len(data)), data, ")", OK], selected=True)
    assert client.fetch_body_part(message_set, section, offset, length) == data
    assert sent(sock)[-1] == command


def test_fetch_body_part_without_a_selected_mailbox_raises() -> None:
    client, _ = session()
    with pytest.raises(ImapMailboxNotSelectedError):
        client.fetch_body_part(ImapMessageSet.single(1), "1", 0, 100)


def test_the_status_items_enum_names_what_the_formatter_sends() -> None:
    assert ImapStatusItems.MESSAGES | ImapStatusItems.UNSEEN  # the flags combine


# -- reading single responses --------------------------------------------------------------------------------------------------------


def read_responses(*lines: str | bytes) -> list[list]:
    sock = ScriptedSocket(list(lines))
    client = ImapClient()
    client._link = LineTransport("test.local", 143, ssl_mode=SslMode.NONE, sock=sock)
    out = []
    while True:
        try:
            out.append(client._read_response()[0])
        except ImapError:
            return out


def test_an_untagged_status_response_has_the_star_status_and_text() -> None:
    assert read_responses("* OK IMAP ready") == [["*", "OK", "IMAP ready"]]


@pytest.mark.parametrize("status", ["OK", "NO", "BAD"])
def test_a_tagged_response_has_the_tag_the_status_and_the_text(status: str) -> None:
    assert read_responses(f"A1 {status} the text") == [["A1", status, "the text"]]


def test_a_continuation_request_starts_with_a_plus() -> None:
    assert read_responses("+ ready for literal") == [["+", "ready for literal"]]


def test_a_response_code_stays_at_the_start_of_the_text() -> None:
    assert read_responses("* OK [READ-WRITE] ok")[0][2].startswith("[READ-WRITE]")
    assert read_responses("* OK [PERMANENTFLAGS (\\Seen \\*)] ok")[0][2].startswith("[PERMANENTFLAGS (\\Seen \\*)]")


def test_untagged_capability_and_exists_responses_are_split_into_words() -> None:
    assert read_responses("* CAPABILITY IMAP4rev1 STARTTLS") == [["*", "CAPABILITY", "IMAP4rev1", "STARTTLS"]]
    assert read_responses("* 5 EXISTS") == [["*", "5", "EXISTS"]]


def test_a_literal_is_read_by_its_byte_count() -> None:
    assert read_responses("* 1 FETCH (BODY[] {5}", b"hello", ")") == [["*", "1", "FETCH", ["BODY[]", b"hello"]]]


def test_several_literals_in_one_response_are_all_read() -> None:
    assert read_responses("* 1 FETCH (BODY[1] {3}", b"abc", " BODY[2] {2}", b"de", ")") == [
        ["*", "1", "FETCH", ["BODY[1]", b"abc", "BODY[2]", b"de"]]
    ]


def test_an_empty_literal_is_empty_bytes() -> None:
    assert read_responses("* 1 FETCH (BODY[] {0}", ")") == [["*", "1", "FETCH", ["BODY[]", b""]]]


def test_a_literal_may_hold_line_breaks() -> None:
    assert read_responses("* 1 FETCH (BODY[] {7}", b"a\r\nb\r\n\r", ")")[0][3] == ["BODY[]", b"a\r\nb\r\n\r"]


def test_a_closed_connection_is_an_error() -> None:
    sock = ScriptedSocket([])
    client = ImapClient()
    client._link = LineTransport("test.local", 143, ssl_mode=SslMode.NONE, sock=sock)
    with pytest.raises(ImapError):
        client._read_response()


# -- IDLE ----------------------------------------------------------------------------------------------------------------------------


IDLING = ["+ idling"]
IDLE_DONE = ["{tag} OK IDLE terminated"]


def test_idle_sends_idle_then_done_and_returns_to_command_mode() -> None:
    client, sock = session(
        IDLING + ["* 4 EXISTS"],
        IDLE_DONE,
        ["{tag} OK NOOP completed"],
        extra_caps=" IDLE",
        selected=True,
        hold_open=True,
    )
    assert client.idle(timeout=0.2) == ["4 EXISTS"]
    assert sent(sock)[-1] == "DONE"
    assert sent(sock)[-2] == "IDLE"
    client.noop()  # the connection takes commands again
    assert sent(sock)[-1] == "NOOP"


def test_idle_reports_a_new_message_and_updates_the_count() -> None:
    client, _ = session(IDLING + ["* 4 EXISTS"], IDLE_DONE, extra_caps=" IDLE", selected=True, hold_open=True)
    client.idle(timeout=0.2)
    assert client.mailbox.exists == 4


def test_idle_reports_an_expunge_and_lowers_the_count() -> None:
    client, _ = session(IDLING + ["* 2 EXPUNGE"], IDLE_DONE, extra_caps=" IDLE", selected=True, hold_open=True)
    assert client.idle(timeout=0.2) == ["2 EXPUNGE"]
    assert client.mailbox.exists == 2


def test_idle_reports_a_recent_change() -> None:
    client, _ = session(IDLING + ["* 1 RECENT"], IDLE_DONE, extra_caps=" IDLE", selected=True, hold_open=True)
    assert client.idle(timeout=0.2) == ["1 RECENT"]
    assert client.mailbox.recent == 1


def test_idle_reports_a_flag_change() -> None:
    client, _ = session(
        IDLING + ["* 3 FETCH (FLAGS (\\Seen))"], IDLE_DONE, extra_caps=" IDLE", selected=True, hold_open=True
    )
    events = client.idle(timeout=0.2)
    assert len(events) == 1 and events[0].startswith("3 FETCH")
    assert client.mailbox.exists == 3  # the count from SELECT is not changed by a flag change


def test_idle_returns_every_event_the_server_pushed_together() -> None:
    client, _ = session(
        IDLING + ["* 5 EXISTS", "* 1 RECENT", "* 2 EXPUNGE"],
        IDLE_DONE,
        extra_caps=" IDLE",
        selected=True,
        hold_open=True,
    )
    events = client.idle(timeout=0.2)
    assert [event.split(" ", 1)[1] for event in events] == ["EXISTS", "RECENT", "EXPUNGE"]


def test_idle_with_nothing_happening_returns_no_events_and_still_sends_done() -> None:
    client, sock = session(IDLING, IDLE_DONE, extra_caps=" IDLE", selected=True, hold_open=True)
    assert client.idle(timeout=0.1) == []
    assert sent(sock)[-1] == "DONE"


def test_idle_needs_the_idle_capability_and_sends_nothing_without_it() -> None:
    client, sock = session(selected=True)
    before = len(sock.sent)
    with pytest.raises(ImapError, match="IDLE"):
        client.idle(timeout=0.1)
    assert len(sock.sent) == before


def test_idle_without_a_selected_mailbox_raises() -> None:
    client, sock = session(extra_caps=" IDLE")
    before = len(sock.sent)
    with pytest.raises(ImapMailboxNotSelectedError):
        client.idle(timeout=0.1)
    assert len(sock.sent) == before


def test_idle_on_a_dropped_connection_raises() -> None:
    client, _ = session(
        IDLING, extra_caps=" IDLE", selected=True
    )  # not held open: the connection closes after '+ idling'
    with pytest.raises(ImapError):
        client.idle(timeout=0.2)


def test_idle_that_the_server_ends_by_itself_is_not_followed_by_done() -> None:
    client, sock = session(
        IDLING + ["* 4 EXISTS", "{tag} OK IDLE terminated by the server"],
        extra_caps=" IDLE",
        selected=True,
        hold_open=True,
    )
    assert client.idle(timeout=0.2) == ["4 EXISTS"]
    assert "DONE" not in sent(sock)


def test_a_refused_idle_raises() -> None:
    client, _ = session(["{tag} NO [CANNOT] not now"], extra_caps=" IDLE", selected=True)
    with pytest.raises(ImapError, match="not now"):
        client.idle(timeout=0.1)
