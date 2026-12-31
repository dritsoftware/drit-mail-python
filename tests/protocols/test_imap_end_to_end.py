"""The IMAP client over a real socket to a stateful loopback server: sessions that combine several commands."""

from __future__ import annotations

import os
from datetime import UTC, datetime

import pytest
from mail_servers import ImapServer

from drit_mail._imap_protocol import (
    ImapFetchOptions,
    ImapFolderFlags,
    ImapMessageFlags,
    ImapMessageSet,
)
from drit_mail._imap_protocol import (
    ImapSearchCriteria as Criteria,
)
from drit_mail.imap import ImapClient, ImapError, ImapMailboxNotSelectedError

PASSWORD = 'p"ss w\\rd'
MESSAGES = [
    b"Subject: First\r\nFrom: alice@example.test\r\nTo: bob@example.test\r\nMIME-Version: 1.0\r\nContent-Type: text/plain\r\n\r\nbody one\r\n",
    b"Subject: Second\r\nFrom: bob@example.test\r\nTo: alice@example.test\r\n\r\nbody two\r\n",
    b"Subject: Third\r\nFrom: alice@example.test\r\nTo: carol@example.test\r\n\r\nbody three\r\n",
    b"Subject: Fourth\r\nFrom: dave@example.test\r\nTo: alice@example.test\r\n\r\nbody four\r\n",
]


def open_session(server: ImapServer, *, select: bool = True) -> ImapClient:
    client = ImapClient.connect("127.0.0.1", server.port, ssl_mode="none", allow_plaintext_auth=True)
    client.login("user", PASSWORD)
    if select:
        client.select("INBOX")
    return client


@pytest.fixture
def server():
    with ImapServer(MESSAGES) as running:
        yield running


def test_connect_login_select_and_fetch_round_trip_a_message(server) -> None:
    client = open_session(server)
    assert client.mailbox.exists == 4
    message = client.fetch_message(ImapMessageSet.single(2))
    assert message.subject == "Second"
    assert client.fetch(ImapMessageSet.single(2)) == [MESSAGES[1]]
    client.dispose()


def test_fetch_infos_reads_flags_uid_and_size(server) -> None:
    server.flags[0].add("\\Seen")
    client = open_session(server)
    infos = client.fetch_infos(
        ImapMessageSet.single(1), ImapFetchOptions.UID | ImapFetchOptions.FLAGS | ImapFetchOptions.SIZE
    )
    assert (infos[0].sequence_number, infos[0].uid, infos[0].size) == (1, 101, len(MESSAGES[0]))
    assert infos[0].system_flags == ImapMessageFlags.SEEN
    client.dispose()


def test_fetch_infos_reads_the_envelope_subject(server) -> None:
    client = open_session(server)
    info = client.fetch_infos(ImapMessageSet.single(3), ImapFetchOptions.ENVELOPE | ImapFetchOptions.UID)[0]
    assert info.envelope[1] == "Third"
    client.dispose()


def test_noop_keeps_the_connection_alive(server) -> None:
    client = open_session(server)
    client.noop()
    client.noop()
    assert client.mailbox.exists == 4
    client.dispose()


def test_examine_opens_read_only(server) -> None:
    client = open_session(server, select=False)
    assert client.select("INBOX", read_only=True).read_only is True
    client.dispose()


def test_a_folder_name_with_spaces_and_accents_round_trips_through_the_quoting(server) -> None:
    client = open_session(server, select=False)
    client.create_folder("Sent Items")
    client.create_folder("Café")
    assert "Sent Items" in server.folders
    assert "Caf&AOk-" in server.folders  # modified UTF-7 on the wire
    assert server.commands[-1].endswith("CREATE Caf&AOk-")
    client.dispose()


def test_close_clears_the_selection(server) -> None:
    client = open_session(server)
    client.close_mailbox()
    with pytest.raises(ImapMailboxNotSelectedError):
        client.search()
    client.dispose()


def test_a_bad_answer_raises(server) -> None:
    server.refuse.add("SEARCH")
    client = open_session(server)
    with pytest.raises(ImapError):
        client.search(Criteria.create().all())
    client.dispose()


def test_list_reads_the_folder_hierarchy(server) -> None:
    client = open_session(server, select=False)
    folders = client.list_folders()
    assert [folder.name for folder in folders] == ["INBOX", "Sent", "été"]
    assert folders[0].system_flags & ImapFolderFlags.INBOX
    assert folders[0].system_flags & ImapFolderFlags.HAS_NO_CHILDREN
    client.dispose()


def test_create_rename_and_delete_a_folder(server) -> None:
    client = open_session(server, select=False)
    client.create_folder("Projects")
    assert "Projects" in server.folders
    client.rename_folder("Projects", "Work")
    assert "Work" in server.folders and "Projects" not in server.folders
    client.delete_folder("Work")
    assert "Work" not in server.folders
    client.dispose()


def test_store_adds_and_removes_flags(server) -> None:
    client = open_session(server)
    client.store_flags(ImapMessageSet.single(1), ["\\Seen", "\\Flagged"])
    assert server.flags[0] == {"\\Seen", "\\Flagged"}
    client.store_flags(ImapMessageSet.single(1), ["\\Seen"], "remove")
    assert server.flags[0] == {"\\Flagged"}
    client.store_flags(ImapMessageSet.single(1), ["\\Answered"], "replace")
    assert server.flags[0] == {"\\Answered"}
    client.dispose()


def test_copy_puts_the_messages_in_the_other_folder_and_keeps_them(server) -> None:
    client = open_session(server)
    client.copy(ImapMessageSet.range(1, 2), "Archive")
    assert server.copied == [("Archive", MESSAGES[:2])]
    assert len(server.messages) == 4
    client.dispose()


def test_move_removes_the_messages_from_the_mailbox_when_the_server_can_move(server) -> None:
    client = open_session(server)
    client.move(ImapMessageSet.single(2), "Trash")
    assert server.copied == [("Trash", [MESSAGES[1]])]
    assert server.messages == [MESSAGES[0], MESSAGES[2], MESSAGES[3]]
    client.dispose()


def test_expunge_removes_what_is_flagged_deleted_and_reports_the_numbers(server) -> None:
    client = open_session(server)
    client.store_flags(ImapMessageSet.from_sequence_numbers([2, 3]), ["\\Deleted"])
    assert client.expunge() == [2, 2]  # each number is the one at that moment
    assert server.messages == [MESSAGES[0], MESSAGES[3]]
    assert client.expunge() == []
    client.dispose()


def test_folder_status_reads_the_counts(server) -> None:
    server.flags[0].add("\\Seen")
    client = open_session(server, select=False)
    status = client.folder_status("INBOX")
    assert (status.messages, status.recent, status.unseen, status.uid_next, status.uid_validity) == (
        4,
        0,
        3,
        105,
        3857529045,
    )
    client.dispose()


def test_a_whole_folder_lifecycle_create_flag_move_delete_expunge(server) -> None:
    client = open_session(server)
    client.create_folder("Done")
    client.store_flags(ImapMessageSet.single(1), ["\\Seen"])
    client.copy(ImapMessageSet.single(1), "Done")
    client.store_flags(ImapMessageSet.single(1), ["\\Deleted"])
    assert client.expunge() == [1]
    client.delete_folder("Done")
    assert server.messages == MESSAGES[1:]
    assert "Done" not in server.folders
    assert server.copied == [("Done", [MESSAGES[0]])]
    client.dispose()


def test_subscribe_and_unsubscribe(server) -> None:
    client = open_session(server, select=False)
    client.subscribe("Sent")
    assert [folder.name for folder in client.list_subscribed_folders()] == ["INBOX", "Sent"]
    client.unsubscribe("Sent")
    assert [folder.name for folder in client.list_subscribed_folders()] == ["INBOX"]
    client.dispose()


def test_search_returns_sequence_numbers_and_uids(server) -> None:
    client = open_session(server)
    criteria = Criteria.create().from_item("alice")
    assert client.search(criteria, uid=False) == [1, 3]
    assert client.search(criteria) == [101, 103]
    client.dispose()


def test_search_and_fetch_returns_the_matching_messages(server) -> None:
    client = open_session(server)
    found = client.search_and_fetch(Criteria.create().from_item("alice"))
    assert [message.subject for message in found] == ["First", "Third"]
    client.dispose()


def test_search_with_a_date_term_reaches_the_server_in_the_imap_form(server) -> None:
    client = open_session(server)
    client.search(Criteria.create().since(datetime(2026, 7, 20, tzinfo=UTC)), uid=False)
    assert server.commands[-1].endswith("SEARCH SINCE 20-Jul-2026")
    client.dispose()


def test_search_with_or_and_not_evaluates_on_the_server(server) -> None:
    client = open_session(server)
    either = Criteria.or_(Criteria.create().from_item("bob"), Criteria.create().from_item("dave"))
    assert client.search(either, uid=False) == [2, 4]
    assert client.search(Criteria.not_(either), uid=False) == [1, 3]
    assert client.search(Criteria.and_(either, Criteria.create().subject("four")), uid=False) == [4]
    client.dispose()


def test_search_for_unseen_follows_the_flags(server) -> None:
    client = open_session(server)
    client.store_flags(ImapMessageSet.from_sequence_numbers([1, 2]), ["\\Seen"])
    assert client.search(Criteria.create().unseen(), uid=False) == [3, 4]
    assert client.search(Criteria.create().seen(), uid=False) == [1, 2]
    client.dispose()


def test_fetch_body_part_returns_the_requested_bytes(server) -> None:
    client = open_session(server)
    assert client.fetch(ImapMessageSet.single(1), partial=(0, 16)) == [MESSAGES[0][:16]]
    client.dispose()


def test_a_search_with_no_match_gives_empty_lists(server) -> None:
    client = open_session(server)
    assert client.search(Criteria.create().from_item("nobody"), uid=False) == []
    assert client.search_and_fetch(Criteria.create().from_item("nobody")) == []
    client.dispose()


def test_idle_over_a_real_connection_reports_the_push(server) -> None:
    server.idle_event = ["5 EXISTS", "1 RECENT"]
    client = open_session(server)
    events = client.idle(timeout=1.0)
    assert events == ["5 EXISTS", "1 RECENT"]
    assert client.mailbox.exists == 5
    client.noop()  # back in command mode
    client.dispose()


# -- a real server (never part of a normal run) ---------------------------------------------------------------------------------------

LIVE = os.environ.get("IMAP_LIVE_TEST") == "1" and all(
    os.environ.get(name) for name in ("IMAP_HOST", "IMAP_USER", "IMAP_PASS")
)


@pytest.mark.skipif(
    not LIVE,
    reason="set IMAP_LIVE_TEST=1 and IMAP_HOST, IMAP_USER, IMAP_PASS (and optionally IMAP_PORT) to run against a real server",
)
def test_live_connect_log_in_list_select_and_fetch() -> None:
    client = ImapClient.connect(os.environ["IMAP_HOST"], int(os.environ.get("IMAP_PORT", "993")), ssl_mode="implicit")
    assert client.is_encrypted
    client.login(os.environ["IMAP_USER"], os.environ["IMAP_PASS"])
    assert client.list_folders()
    mailbox = client.select("INBOX")
    assert mailbox.uid_validity > 0
    if mailbox.exists:
        assert client.fetch_infos(
            ImapMessageSet.range(1, min(mailbox.exists, 10)), ImapFetchOptions.UID | ImapFetchOptions.SIZE
        )
        assert client.fetch_message(ImapMessageSet.single(1)).subject is not None
    client.logout()
