"""IMAP modification sequences (RFC 7162), resynchronisation and watching with IDLE (RFC 2177), against a scripted server."""

from __future__ import annotations

import pytest
from scripted import ScriptedSocket

from drit_mail.imap import ImapClient, ImapError

OK = "{tag} OK completed"


def session(
    *replies: list[str], extensions: str = " CONDSTORE ENABLE QRESYNC IDLE", select: bool = True
) -> tuple[ImapClient, ScriptedSocket]:
    capability = ["* CAPABILITY IMAP4rev1" + extensions, OK]
    script = [capability, [OK], capability]
    if select:
        script.append(["* 3 EXISTS", "* OK [UIDVALIDITY 100] ok", "* OK [HIGHESTMODSEQ 40] ok", OK])
    sock = ScriptedSocket(["* OK ready"], script + list(replies), hold_open=True)
    client = ImapClient.connect("test.local", 143, ssl_mode="none", allow_plaintext_auth=True, sock=sock)
    client.login("user", "pass")
    if select:
        client.select("INBOX")
    return client, sock


def last_command(sock: ScriptedSocket) -> str:
    return sock.commands[-1].split(" ", 1)[1]


def test_select_reads_the_highest_modification_sequence() -> None:
    client, _ = session()
    assert client.mailbox.highest_modseq == 40


def test_changes_since_asks_for_what_changed_and_reads_flags_and_sequence() -> None:
    client, sock = session(["* 2 FETCH (UID 12 MODSEQ (45) FLAGS (\\Seen))", OK])
    changes = client.changes_since(40)
    assert last_command(sock) == "UID FETCH 1:* (UID FLAGS) (CHANGEDSINCE 40)"
    assert [(i.uid, i.flags, i.modseq) for i in changes.changed] == [(12, ("\\Seen",), 45)]
    assert changes.highest_modseq == 45 and changes.vanished == ()


def test_the_last_message_that_a_star_range_always_names_is_not_a_change() -> None:
    client, _ = session(["* 3 FETCH (UID 13 MODSEQ (7) FLAGS ())", OK])
    assert client.changes_since(40).changed == ()


def test_flags_the_server_reports_on_its_own_join_the_message_they_belong_to() -> None:
    client, _ = session(
        [
            "* 1 FETCH (UID 11 MODSEQ (41) FLAGS (\\Flagged))",
            "* 1 FETCH (FLAGS (\\Flagged \\Seen) MODSEQ (42))",  # no UID: not an answer to the command
            "* 2 FETCH (FLAGS (\\Deleted) MODSEQ (43))",  # a message the answer does not name by UID cannot be told apart
            OK,
        ]
    )
    changes = client.changes_since(40)
    assert [(i.uid, i.flags, i.modseq) for i in changes.changed] == [(11, ("\\Flagged", "\\Seen"), 42)]


def test_a_body_fetch_is_not_confused_by_a_report_of_new_flags() -> None:
    client, _ = session(["* 2 FETCH (FLAGS (\\Seen))", "* 1 FETCH (UID 11 BODY[] {5}", "hello)", OK])
    assert [(m.uid, m.data) for m in client.fetch_messages("1")] == [(11, b"hello\r\n"[:5])]


def test_after_enabling_qresync_expunged_messages_are_reported_as_uids() -> None:
    client, sock = session(["* ENABLED QRESYNC", OK], ["* VANISHED (EARLIER) 3:5,9", OK])
    assert client.enable("QRESYNC") == ("QRESYNC",)
    changes = client.changes_since(40)
    assert last_command(sock) == "UID FETCH 1:* (UID FLAGS) (CHANGEDSINCE 40 VANISHED)"
    assert changes.vanished == (3, 4, 5, 9)


def test_select_with_qresync_enables_it_and_returns_what_happened_while_away() -> None:
    client, sock = session(
        ["* ENABLED QRESYNC", OK],
        [
            "* 3 EXISTS",
            "* OK [UIDVALIDITY 100] ok",
            "* OK [HIGHESTMODSEQ 90] ok",
            "* VANISHED (EARLIER) 1,2",
            "* 1 FETCH (UID 11 MODSEQ (80) FLAGS (\\Answered))",
            OK,
        ],
        select=False,
    )
    status = client.select("INBOX", qresync=(100, 40), known_uids="1:11")
    assert sock.commands[-2].endswith("ENABLE QRESYNC")
    assert last_command(sock) == "SELECT INBOX (QRESYNC (100 40 1:11))"
    assert status.vanished == (1, 2) and status.highest_modseq == 90
    assert [(i.uid, i.flags) for i in status.changed] == [(11, ("\\Answered",))]


def test_a_conditional_store_names_the_messages_that_somebody_else_had_changed() -> None:
    client, sock = session(["{tag} OK [MODIFIED 12,14:15] conditional store failed"])
    left = client.store_flags("11:15", ["\\Seen"], unchanged_since=40)
    assert last_command(sock) == "STORE 11:15 (UNCHANGEDSINCE 40) +FLAGS.SILENT (\\Seen)"
    assert left == (12, 14, 15)


@pytest.mark.parametrize(
    "call",
    [
        lambda c: c.changes_since(1),
        lambda c: c.store_flags("1", ["\\Seen"], unchanged_since=1),
        lambda c: c.select("INBOX", condstore=True),
        lambda c: c.select("INBOX", qresync=(100, 1)),
    ],
)
def test_nothing_is_sent_to_a_server_without_the_extension(call) -> None:
    client, sock = session(extensions="")
    written = len(sock.sent)
    with pytest.raises(ImapError, match="does not offer"):
        call(client)
    assert len(sock.sent) == written


def test_watch_hands_out_what_the_server_pushes_between_two_idles() -> None:
    client, sock = session(["+ idling", "* 4 EXISTS"], [OK], ["+ idling", "* 2 EXPUNGE"], [OK])
    seen = []
    for event in client.watch():
        seen.append(event)
        assert sock.commands[-1] == "DONE"  # the client is free to send commands here
        if len(seen) == 2:
            break
    assert seen == ["4 EXISTS", "2 EXPUNGE"]
    assert client.mailbox.exists == 3


def test_watch_issues_idle_again_when_nothing_happens() -> None:
    client, sock = session(["+ idling"], [OK], ["+ idling", "* 4 EXISTS"], [OK])
    for _ in client.watch(renew_after=1):
        break
    assert [c.split(" ")[-1] for c in sock.commands[-4:]] == ["IDLE", "DONE", "IDLE", "DONE"]


def test_watch_stops_after_the_time_asked_for_without_sending_anything_once_it_is_over() -> None:
    client, sock = session()
    written = len(sock.sent)
    assert list(client.watch(duration=0)) == []
    assert len(sock.sent) == written
