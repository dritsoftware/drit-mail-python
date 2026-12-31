"""mbox: the ``From `` line, quoting of body lines, reading the three variants, damaged files, and writing."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta, timezone

import pytest

from drit_mail.mbox import MboxFromLine, MboxMessageCollection, escape_body, from_line, split_messages
from drit_mail.mime import MimeAttachment, MimeMessage

HEADERS = "Content-Type: text/plain; charset=utf-8\r\nFrom: sender@example.com\r\nTo: receiver@example.com\r\nMIME-Version: 1.0\r\n"
FROM1 = "From sender@example.com Thu Feb 22 17:39:32 2018\r\n"
FROM2 = "From sender2@example.com Thu Feb 22 17:40:00 2018\r\n"


def single(subject: str, body: str, *, from_line_text: str = FROM1) -> bytes:
    return (from_line_text + HEADERS + f"Subject: {subject}\r\n\r\n" + body).encode("utf-8")


def load(data: bytes | str, **options) -> MboxMessageCollection:
    return MboxMessageCollection.load(data.encode("utf-8") if isinstance(data, str) else data, **options)


def make(subject: str, body: str, sender: str = "sender@example.com", **fields) -> MimeMessage:
    return MimeMessage(subject=subject, sender=sender, recipients=["receiver@example.com"], text_body=body, **fields)


# -- the From line --------------------------------------------------------------------------------------------------------------


def test_from_line_reads_a_ctime_timestamp_with_an_offset() -> None:
    line = MboxFromLine.parse("From sender@example.com Thu Feb 22 17:39:32 +0000 2018")
    assert line.envelope_sender == "sender@example.com"
    assert line.timestamp == datetime(2018, 2, 22, 17, 39, 32, tzinfo=UTC)


def test_from_line_reads_an_asctime_timestamp_as_utc() -> None:
    line = MboxFromLine.parse("From sender@example.com Wed Apr 16 14:35:04 2008")
    assert line.timestamp == datetime(2008, 4, 16, 14, 35, 4, tzinfo=UTC)
    assert line.timestamp.utcoffset() == timedelta(0)


def test_from_line_reads_an_iso_8601_timestamp_with_its_offset() -> None:
    line = MboxFromLine.parse("From sender@example.com 2008-04-16T14:35:04+02:00")
    assert line.timestamp.utcoffset() == timedelta(hours=2)
    assert line.timestamp.hour == 14


@pytest.mark.parametrize(
    "text",
    [
        "From sender@example.com",
        "From sender@example.com this is not a date",
        "From sender@example.com Foo Xyz 99 99:99:99 2018",
    ],
)
def test_from_line_without_a_usable_timestamp_has_none(text: str) -> None:
    line = MboxFromLine.parse(text)
    assert line.envelope_sender == "sender@example.com"
    assert line.timestamp is None


def test_from_line_strips_angle_brackets_from_the_sender() -> None:
    assert (
        MboxFromLine.parse("From <sender@example.com> Thu Feb 22 17:39:32 2018").envelope_sender == "sender@example.com"
    )
    assert MboxFromLine.parse("From MAILER-DAEMON Thu Feb 22 17:39:32 2018").envelope_sender == "MAILER-DAEMON"


def test_from_line_parse_of_nothing_is_none_and_the_prefix_is_optional() -> None:
    assert MboxFromLine.parse(None) is None
    assert MboxFromLine.parse("") is None
    assert MboxFromLine.parse("sender@example.com Thu Feb 22 17:39:32 2018").envelope_sender == "sender@example.com"
    assert MboxFromLine.parse("From ").envelope_sender == ""


def test_from_line_canonical_string_is_asctime_in_utc() -> None:
    utc = MboxFromLine("sender@example.com", datetime(2008, 4, 16, 14, 35, 4, tzinfo=UTC), "From sender@example.com")
    assert utc.to_canonical_string() == "From sender@example.com Wed Apr 16 14:35:04 2008"
    shifted = MboxFromLine(
        "sender@example.com", datetime(2008, 4, 16, 14, 35, 4, tzinfo=timezone(timedelta(hours=2))), "x"
    )
    assert shifted.to_canonical_string() == "From sender@example.com Wed Apr 16 12:35:04 2008"
    assert MboxFromLine("sender@example.com", None, "x").to_canonical_string() == "From sender@example.com"


def test_from_line_keeps_the_raw_line_it_was_given() -> None:
    raw = "From sender@example.com Thu Feb 22 17:39:32 +0000 2018"
    assert MboxFromLine("sender@example.com", None, raw).raw_line == raw
    assert MboxFromLine.parse(raw).raw_line == raw


def test_a_day_below_ten_is_padded_with_a_space() -> None:
    line = MboxFromLine("a@example.com", datetime(2025, 11, 5, 1, 2, 3, tzinfo=UTC), "")
    assert line.to_canonical_string() == "From a@example.com Wed Nov  5 01:02:03 2025"


# -- quoting of body lines ------------------------------------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("line", "quoted"),
    [
        (b"From someone\n", b">From someone\n"),
        (b">From someone\n", b">>From someone\n"),
        (b">>From someone\n", b">>>From someone\n"),
        (b"Normal line\n", b"Normal line\n"),
        (b">Not a from line\n", b">Not a from line\n"),
        (b"\n", b"\n"),
        (b"Fromage\n", b"Fromage\n"),
        (b"from lower case\n", b"from lower case\n"),
    ],
)
def test_escape_body_quotes_only_lines_that_look_like_a_from_line(line: bytes, quoted: bytes) -> None:
    assert escape_body(line) == quoted


def test_escape_body_quotes_only_the_from_lines_of_several_lines() -> None:
    assert escape_body(b"one\nFrom two\nthree\n>From four\n") == b"one\n>From two\nthree\n>>From four\n"
    assert escape_body(b"") == b""


@pytest.mark.parametrize("text", [b"From a\n", b">From a\n", b">>From a\n", b"From a\nFrom b\n>From c\nplain\n"])
def test_quoting_and_reading_back_is_lossless(text: bytes) -> None:
    quoted = escape_body(text)
    raw = b"From x@example.com Fri Nov 21 10:00:00 2025\nSubject: s\n\n" + quoted + b"\n"
    assert split_messages(raw)[0][1].endswith(b"\n\n" + text)


def test_variant_mboxo_quotes_from_lines_but_not_the_already_quoted_ones() -> None:
    assert escape_body(b"From a\n>From b\n", variant="mboxo") == b">From a\n>From b\n"


# -- reading: one message, several, edge cases ------------------------------------------------------------------------------------


def test_reading_a_single_message_gives_its_fields_and_from_line() -> None:
    messages = load(single("Test", "Body\r\n"))
    assert len(messages) == 1
    assert messages[0].subject == "Test"
    assert "Body" in messages[0].text_body
    assert messages[0].mbox_from == "sender@example.com Thu Feb 22 17:39:32 2018"


def test_reading_two_messages_returns_both_in_order() -> None:
    messages = load(single("First", "One\r\n\r\n") + single("Second", "Two\r\n", from_line_text=FROM2))
    assert [message.subject for message in messages] == ["First", "Second"]
    assert [MboxFromLine.parse("From " + message.mbox_from).envelope_sender for message in messages] == [
        "sender@example.com",
        "sender2@example.com",
    ]


@pytest.mark.parametrize("data", [b"", b"\r\n\r\n\r\n", b"   \n"])
def test_an_empty_file_or_one_of_blank_lines_has_no_messages(data: bytes) -> None:
    assert len(load(data)) == 0


def test_loading_from_nothing_is_an_error() -> None:
    with pytest.raises(TypeError):
        MboxMessageCollection.load(None)
    with pytest.raises(TypeError):
        MboxMessageCollection().save(None)


def test_a_missing_empty_line_after_the_last_message_does_not_matter() -> None:
    assert [m.subject for m in load(single("Last", "Body without a trailing blank line"))] == ["Last"]


def test_a_multipart_message_is_parsed() -> None:
    body = (
        "From sender@example.com Thu Feb 22 17:39:32 2018\r\nFrom: sender@example.com\r\nTo: receiver@example.com\r\nSubject: Multipart\r\n"
        'MIME-Version: 1.0\r\nContent-Type: multipart/alternative; boundary="b1"\r\n\r\n'
        "--b1\r\nContent-Type: text/plain\r\n\r\nPlain part\r\n--b1\r\nContent-Type: text/html\r\n\r\n<p>Html part</p>\r\n--b1--\r\n"
    )
    message = load(body)[0]
    assert "Plain part" in message.text_body
    assert "Html part" in message.html_body


def test_the_empty_line_that_separates_messages_is_not_part_of_the_message() -> None:
    raw = (
        "From x@example.com Fri Nov 21 10:00:00 2025\nFrom: a@example.com\nSubject: s\n\none\ntwo\n\n"
        "From y@example.com Fri Nov 21 10:01:00 2025\nFrom: a@example.com\nSubject: s\n\nthree\n\n"
    )
    first, second = (message.text_body.replace("\r\n", "\n").rstrip("\n") for message in load(raw))
    assert first == "one\ntwo" and second == "three"


# -- the variants ---------------------------------------------------------------------------------------------------------------


def test_quoted_from_lines_of_a_body_lose_one_quote_and_do_not_end_the_message() -> None:
    body = ">From someone in the body\r\nNormal line\r\n>Not a From line\r\n"
    message = load(single("mboxo test", body))[0]
    assert "\nFrom someone in the body" in "\n" + message.text_body
    assert ">Not a From line" in message.text_body


def test_a_double_quoted_from_line_becomes_a_single_quoted_one() -> None:
    message = load(single("mboxrd test", ">From quoted once\r\n>>From double-quoted\r\nNormal line\r\n"))[0]
    assert "\nFrom quoted once" in "\n" + message.text_body
    assert ">From double-quoted" in message.text_body
    assert ">>From double-quoted" not in message.text_body


def test_an_unquoted_from_line_in_the_body_after_a_blank_line_starts_a_new_message() -> None:
    raw = single("one", "text\r\n\r\n") + (FROM2 + HEADERS + "Subject: two\r\n\r\nbody\r\n").encode()
    assert [m.subject for m in load(raw)] == ["one", "two"]


def test_the_strict_mboxo_variant_keeps_quoted_lines_as_they_are() -> None:
    message = load(single("mboxo", ">>From double\r\n"), variant="mboxo")[0]
    assert ">>From double" in message.text_body


def test_an_unknown_variant_is_refused() -> None:
    with pytest.raises(ValueError):
        split_messages(b"", variant="mboxzz")


def content_length_file(body: str, length: int | None = None, header: str = "Content-Length") -> bytes:
    length = len(body) if length is None else length
    return (
        FROM1
        + HEADERS
        + f"Subject: first\r\n{header}: {length}\r\n\r\n"
        + body
        + FROM2
        + HEADERS
        + "Subject: second\r\n\r\nSecond body\r\n"
    ).encode()


def test_content_length_delimits_the_body() -> None:
    messages = load(content_length_file("Body line one\r\nBody line two\r\n"))
    assert [m.subject for m in messages] == ["first", "second"]
    assert "Body line one" in messages[0].text_body and "Body line two" in messages[0].text_body
    assert "Second body" in messages[1].text_body


def test_a_from_line_inside_a_content_length_body_is_not_a_delimiter() -> None:
    messages = load(content_length_file("From in the body\r\nNormal line\r\n"))
    assert [m.subject for m in messages] == ["first", "second"]
    assert "From in the body" in messages[0].text_body
    assert "Normal line" in messages[0].text_body


def test_content_length_zero_means_an_empty_body() -> None:
    messages = load(content_length_file("", 0))
    assert [m.subject for m in messages] == ["first", "second"]
    assert messages[0].text_body.strip() == ""


def test_the_content_length_field_name_is_case_insensitive() -> None:
    assert [m.subject for m in load(content_length_file("Body\r\n", header="content-length"))] == ["first", "second"]


def test_content_length_with_lf_line_ends_reads_the_whole_body() -> None:
    headers = "From: a@example.com\nTo: b@example.net\nSubject: s\nContent-Type: text/plain; charset=us-ascii\n"
    body = "".join(f"line {i}\n" for i in range(200))
    raw = (
        f"From x@example.com Fri Nov 21 10:00:00 2025\n{headers}Content-Length: {len(body)}\n\n{body}\n"
        f"From y@example.com Fri Nov 21 10:01:00 2025\n{headers}Content-Length: 3\n\nok\n\n"
    )
    messages = load(raw)
    assert len(messages) == 2
    assert messages[0].text_body.replace("\r\n", "\n").rstrip("\n") == body.rstrip("\n")
    assert messages[1].text_body.replace("\r\n", "\n").rstrip("\n") == "ok"


def test_content_length_with_crlf_line_ends_reads_the_whole_body() -> None:
    headers = "From: a@example.com\r\nTo: b@example.net\r\nSubject: s\r\nContent-Type: text/plain; charset=us-ascii\r\n"
    body = "".join(f"line {i}\r\n" for i in range(200))
    raw = (
        f"From x@example.com Fri Nov 21 10:00:00 2025\r\n{headers}Content-Length: {len(body)}\r\n\r\n{body}\r\n"
        f"From y@example.com Fri Nov 21 10:01:00 2025\r\n{headers}\r\nsecond\r\n\r\n"
    )
    messages = load(raw)
    assert len(messages) == 2
    assert messages[0].text_body.replace("\r\n", "\n").rstrip("\n") == body.replace("\r\n", "\n").rstrip("\n")


def test_a_content_length_that_is_too_long_stops_at_the_next_message() -> None:
    headers = "From: a@example.com\nTo: b@example.net\nSubject: s\nContent-Type: text/plain; charset=us-ascii\n"
    raw = (
        f"From x@example.com Fri Nov 21 10:00:00 2025\n{headers}Content-Length: 500\n\nfirst\n\n"
        f"From y@example.com Fri Nov 21 10:01:00 2025\n{headers}\nsecond\n\n"
    )
    first, second = load(raw)
    assert first.text_body.strip() == "first" and second.text_body.strip() == "second"


def test_a_content_length_that_is_too_short_keeps_the_rest_of_the_message() -> None:
    headers = "From: a@example.com\nTo: b@example.net\nSubject: s\nContent-Type: text/plain; charset=us-ascii\n"
    raw = (
        f"From x@example.com Fri Nov 21 10:00:00 2025\n{headers}Content-Length: 3\n\nfirst line\nsecond line\n\n"
        f"From y@example.com Fri Nov 21 10:01:00 2025\n{headers}\nnext\n\n"
    )
    messages = load(raw)
    assert len(messages) == 2
    assert "second line" in messages[0].text_body


# -- damaged files --------------------------------------------------------------------------------------------------------------


def test_a_message_cut_off_in_the_body_is_still_read() -> None:
    message = load(FROM1 + HEADERS + "Subject: Truncated\r\n\r\nBody text that is cut o")[0]
    assert message.subject == "Truncated"
    assert "Body text that is cut o" in message.text_body


def test_a_message_cut_off_in_the_headers_is_still_returned() -> None:
    assert len(load(FROM1 + "Content-Type: text/plain\r\nFrom: sender@example.com\r\nSubject: Truncated hea")) == 1


@pytest.mark.parametrize("first_line", ["From \r\n", "From\r\n"])
def test_a_from_line_without_a_sender_is_tolerated(first_line: str) -> None:
    messages = load(first_line + HEADERS + "Subject: No sender on From line\r\n\r\nBody\r\n")
    assert len(messages) == 1 and messages[0].subject == "No sender on From line"


def test_a_from_line_with_no_timestamp_or_a_garbage_one_has_a_sender_and_no_time() -> None:
    for text in ("From sender@example.com\r\n", "From sender@example.com this is not a date\r\n"):
        message = load(text + HEADERS + "Subject: s\r\n\r\nBody\r\n")[0]
        parsed = MboxFromLine.parse("From " + message.mbox_from)
        assert parsed.envelope_sender == "sender@example.com" and parsed.timestamp is None


def test_a_body_with_bare_line_feeds_is_read() -> None:
    message = load(single("Bare LF", "Line one\nLine two\nLine three\r\n"))[0]
    for text in ("Line one", "Line two", "Line three"):
        assert text in message.text_body


def test_a_file_that_does_not_start_with_a_from_line_is_one_message() -> None:
    raw = HEADERS + "Subject: No From line at start\r\n\r\nBody without From line\r\n"
    messages = load(raw)
    assert len(messages) == 1 and messages[0].subject == "No From line at start"


def test_a_file_that_starts_with_a_message_without_a_from_line_and_then_has_one_reads_both() -> None:
    raw = (
        HEADERS
        + "Subject: No initial From line\r\n\r\nFirst body\r\n\r\n"
        + FROM2
        + HEADERS
        + "Subject: Second message\r\n\r\nSecond body\r\n"
    )
    assert [m.subject for m in load(raw)] == ["No initial From line", "Second message"]


def test_only_a_from_line_is_one_message_with_that_sender() -> None:
    message = load("From sender@example.com Thu Feb 22 17:39:32 2018\r\n")
    assert len(message) == 1
    assert message[0].mbox_from.startswith("sender@example.com")
    assert len(load("From \r\n")) == 1


def test_two_from_lines_in_a_row_are_two_messages() -> None:
    raw = (
        single("First", "First body\r\n\r\n")
        + b"From sender2@example.com Thu Feb 22 17:40:00 2018\r\n\r\n"
        + single("Third", "Third body\r\n", from_line_text="From sender3@example.com Thu Feb 22 17:41:00 2018\r\n")
    )
    messages = load(raw)
    assert [m.mbox_from.split()[0] for m in messages] == [
        "sender@example.com",
        "sender2@example.com",
        "sender3@example.com",
    ]
    assert messages[0].subject == "First" and messages[2].subject == "Third"


def test_blank_lines_before_the_first_from_line_are_skipped() -> None:
    assert [m.subject for m in load(b"\r\n\r\n\r\n" + single("After blanks", "Body\r\n"))] == ["After blanks"]


@pytest.mark.parametrize("ending", ["\r", "\n", "\r\n"])
def test_cr_lf_and_crlf_line_ends_all_work(ending: str) -> None:
    text = ending.join(
        [
            "From sender@example.com Thu Feb 22 17:39:32 2018",
            "Content-Type: text/plain; charset=utf-8",
            "From: sender@example.com",
            "To: receiver@example.com",
            "Subject: Line ends",
            "MIME-Version: 1.0",
            "",
            "Body with this line end",
            "",
        ]
    )
    messages = load(text)
    assert len(messages) == 1 and messages[0].subject == "Line ends"


def test_mixed_line_ends_in_one_message_are_read() -> None:
    raw = (
        "From sender@example.com Thu Feb 22 17:39:32 2018\nContent-Type: text/plain; charset=utf-8\r\nFrom: sender@example.com\r"
        "To: receiver@example.com\nSubject: Mixed endings\r\nMIME-Version: 1.0\r\n\r\nBody line 1\nBody line 2\r\nBody line 3\r"
    )
    assert load(raw)[0].subject == "Mixed endings"


def test_two_thousand_messages_are_read_and_written_in_order() -> None:
    collection = MboxMessageCollection(
        make(f"Subject {i}", f"Body {i}", sender=f"sender{i}@example.com") for i in range(2_000)
    )
    again = MboxMessageCollection.load(collection.to_bytes())
    assert len(again) == 2_000
    assert [m.subject for m in again] == [f"Subject {i}" for i in range(2_000)]
    assert again[1_999].sender == "sender1999@example.com"
    assert again[1234].mbox_from.startswith("sender1234@example.com")


# -- writing --------------------------------------------------------------------------------------------------------------------


def written(*messages: MimeMessage, **options) -> str:
    return MboxMessageCollection(messages).to_bytes(**options).decode("utf-8")


def test_a_written_message_starts_with_its_from_line_and_has_its_headers_and_body() -> None:
    text = written(
        make("Test", "Hello, World!", date=datetime(2026, 7, 20, 14, 30, tzinfo=timezone(timedelta(hours=2))))
    )
    assert text.startswith("From sender@example.com Mon Jul 20 12:30:00 2026\n")
    assert "Subject: Test" in text and "Hello, World!" in text


def test_a_message_with_no_sender_is_written_from_mailer_daemon() -> None:
    assert written(MimeMessage(subject="Test", recipients=["receiver@example.com"], text_body="Body")).startswith(
        "From MAILER-DAEMON "
    )


def test_the_from_line_has_the_time_in_asctime_form() -> None:
    message = make("s", "x", sender="a@example.com", date=datetime(2025, 11, 21, 10, 0, 5, tzinfo=UTC))
    assert written(message).startswith("From a@example.com Fri Nov 21 10:00:05 2025\n")
    assert from_line(message) == b"From a@example.com Fri Nov 21 10:00:05 2025"


def test_a_message_keeps_the_from_line_it_was_read_with() -> None:
    message = make("Test", "Body")
    message.mbox_from = "custom-sender@example.com Thu Jan  1 00:00:00 2026"
    assert written(message).startswith("From custom-sender@example.com Thu Jan  1 00:00:00 2026\n")


def test_a_body_line_that_starts_with_from_is_quoted_when_written() -> None:
    text = written(make("Test", "From someone in the body\r\nNormal line"))
    assert "\n>From someone in the body" in text
    assert "\nNormal line" in text


def test_a_body_line_that_is_already_quoted_is_quoted_again() -> None:
    text = written(make("Test", ">From quoted in the body\r\nNormal line"))
    assert "\n>>From quoted in the body" in text


def test_several_messages_are_written_one_after_the_other() -> None:
    text = written(
        make("First", "First body", sender="sender1@example.com"),
        make("Second", "Second body", sender="sender2@example.com"),
    )
    assert (
        text.index("From sender1@example.com")
        < text.index("Subject: First")
        < text.index("From sender2@example.com")
        < text.index("Subject: Second")
    )
    assert "\n\nFrom sender2@example.com" in text  # an empty line separates the messages


# -- round trips ----------------------------------------------------------------------------------------------------------------


def round_trip(*messages: MimeMessage) -> MboxMessageCollection:
    return MboxMessageCollection.load(MboxMessageCollection(messages).to_bytes())


def test_a_message_keeps_its_fields_through_write_and_read() -> None:
    message = make("Round trip", "Hello there", date=datetime(2026, 7, 20, 14, 30, tzinfo=UTC))
    back = round_trip(message)[0]
    assert (back.subject, back.sender, back.recipients) == (
        "Round trip",
        "sender@example.com",
        ["receiver@example.com"],
    )
    assert back.text_body.strip() == "Hello there"
    assert back.date == message.date


def test_two_messages_keep_their_order() -> None:
    assert [m.subject for m in round_trip(make("A", "a"), make("B", "b"))] == ["A", "B"]


@pytest.mark.parametrize(
    "body",
    [
        "From someone\nrest",
        ">From quoted\nrest",
        ">>From twice\nrest",
        "From a\nFrom b\n>From c\nplain",
        "",
        "From at the very start",
    ],
)
def test_a_body_with_from_lines_comes_back_unchanged(body: str) -> None:
    back = round_trip(make("s", body), make("after", "x"))
    assert len(back) == 2
    assert back[0].text_body.replace("\r\n", "\n").strip("\n") == body.strip("\n")
    assert back[1].subject == "after"


def test_an_empty_body_survives() -> None:
    back = round_trip(make("Empty", ""))
    assert back[0].subject == "Empty" and back[0].text_body.strip() == ""


def test_a_message_with_an_attachment_keeps_the_attachment() -> None:
    message = make("With attachment", "see attached")
    message.attachments.append(MimeAttachment("data.bin", bytes(range(256)) * 4, "application/octet-stream"))
    back = round_trip(message)[0]
    assert [(a.filename, a.data) for a in back.attachments] == [("data.bin", bytes(range(256)) * 4)]


def test_a_multipart_message_keeps_both_parts() -> None:
    message = make("Both", "plain text", html_body="<p>html text</p>")
    back = round_trip(message)[0]
    assert "plain text" in back.text_body and "html text" in back.html_body


def test_saving_and_loading_again_and_again_gives_the_same_bytes() -> None:
    raw = (
        "From x@example.com Fri Nov 21 10:00:00 2025\nFrom: a@example.com\nTo: b@example.net\nSubject: s\n\nbody one\n\n"
        "From y@example.com Fri Nov 21 10:01:00 2025\nFrom: a@example.com\nTo: b@example.net\nSubject: s\n\nbody two\n\n"
    )
    first = load(raw).to_bytes()
    second = MboxMessageCollection.load(first).to_bytes()
    third = MboxMessageCollection.load(second).to_bytes()
    assert first == second == third


def test_the_from_lines_of_a_loaded_file_are_kept_when_it_is_saved() -> None:
    raw = single("One", "Body\r\n")
    assert load(raw).to_bytes().startswith(b"From sender@example.com Thu Feb 22 17:39:32 2018\n")


def test_saving_to_a_stream_and_to_a_file(tmp_path) -> None:
    import io

    messages = MboxMessageCollection([make("Stream", "x")])
    stream = io.BytesIO()
    messages.save(stream)
    assert stream.getvalue() == messages.to_bytes()
    path = tmp_path / "out.mbox"
    messages.save(path)
    assert MboxMessageCollection.load(path)[0].subject == "Stream"
    assert MboxMessageCollection.load(io.BytesIO(path.read_bytes()))[0].subject == "Stream"


# -- the collection -------------------------------------------------------------------------------------------------------------


def test_a_new_collection_is_empty_and_add_increases_the_count() -> None:
    collection = MboxMessageCollection()
    assert len(collection) == 0
    collection.append(make("a", "a"))
    assert len(collection) == 1


def test_add_range_adds_all_and_the_indexer_checks_its_range() -> None:
    collection = MboxMessageCollection()
    collection.extend_messages([make("a", "a"), make("b", "b")])
    assert [m.subject for m in collection] == ["a", "b"]
    with pytest.raises(IndexError):
        collection[2]


def test_adding_a_message_with_a_from_line_writes_that_line() -> None:
    message = make("a", "a")
    message.mbox_from = "custom@example.com Thu Jan  1 00:00:00 2026"
    collection = MboxMessageCollection([message])
    assert collection.to_bytes().startswith(b"From custom@example.com Thu Jan  1 00:00:00 2026\n")


def test_load_add_save_adds_exactly_one_message() -> None:
    collection = load(single("One", "Body\r\n"))
    collection.append(make("Two", "Second"))
    again = MboxMessageCollection.load(collection.to_bytes())
    assert [m.subject for m in again] == ["One", "Two"]
