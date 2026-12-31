"""Behaviour of the MIME model, the mbox reader/writer and the MIME <-> MAPI conversion."""

from __future__ import annotations

import io
import mailbox
from datetime import UTC, datetime
from pathlib import Path

import pytest

from drit_mail import MailFile
from drit_mail.mbox import MboxMessageCollection, split_messages
from drit_mail.mime import MimeAttachment, MimeMessage


def _full_message() -> MimeMessage:
    return MimeMessage(
        subject="Jelentés ő",
        sender="a@example.org",
        sender_name="Ä B",
        recipients=["to@example.org"],
        cc=["cc@example.org"],
        bcc=["bcc@example.org"],
        reply_to=["reply@example.org"],
        text_body="plain",
        html_body="<p>html <img src='cid:i1'></p>",
        message_id="<id1@example.org>",
        date=datetime(2026, 1, 2, 3, 4, 5, tzinfo=UTC),
        attachments=[
            MimeAttachment("i.png", b"\x89PNG", "image/png", content_id="i1", inline=True),
            MimeAttachment("f.bin", b"\x00\x01", "application/octet-stream"),
        ],
        header_fields=[("Received", "from a"), ("Received", "from b"), ("X-Custom", "1")],
    )


def test_cc_bcc_reply_to_date_and_message_id_survive_serialisation() -> None:
    parsed = MimeMessage.parse(_full_message().to_bytes())
    assert parsed.cc == ["cc@example.org"]
    assert parsed.bcc == ["bcc@example.org"]
    assert parsed.reply_to == ["reply@example.org"]
    assert parsed.recipients == ["to@example.org"]
    assert parsed.message_id == "<id1@example.org>"
    assert parsed.date == datetime(2026, 1, 2, 3, 4, 5, tzinfo=UTC)
    assert parsed.sender_name == "Ä B"


def test_bcc_is_left_out_when_the_message_is_to_be_sent() -> None:
    parsed = MimeMessage.parse(_full_message().to_bytes(include_bcc=False))
    assert parsed.bcc == []


def test_repeated_fields_are_kept_in_order() -> None:
    parsed = MimeMessage.parse(_full_message().to_bytes())
    received = [value for name, value in parsed.header_fields if name == "Received"]
    assert received == ["from a", "from b"]


def test_inline_image_is_tied_to_the_html_body_and_keeps_its_content_id() -> None:
    raw = _full_message().to_bytes()
    assert b"multipart/related" in raw
    parsed = MimeMessage.parse(raw)
    image = next(a for a in parsed.attachments if a.filename == "i.png")
    assert image.content_id == "i1"
    assert image.inline
    assert image.data == b"\x89PNG"


def test_attached_message_is_returned_as_an_attachment_not_as_the_body() -> None:
    raw = (
        b"From: a@example.org\r\nSubject: outer\r\nMIME-Version: 1.0\r\n"
        b"Content-Type: multipart/mixed; boundary=B\r\n\r\n"
        b"--B\r\nContent-Type: text/plain\r\n\r\nouter body\r\n"
        b"--B\r\nContent-Type: message/rfc822\r\n\r\n"
        b"From: q@example.org\r\nSubject: inner\r\n\r\ninner body\r\n--B--\r\n"
    )
    parsed = MimeMessage.parse(raw)
    assert parsed.text_body == "outer body"
    assert [a.content_type for a in parsed.attachments] == ["message/rfc822"]
    assert b"inner body" in parsed.attachments[0].data


@pytest.mark.parametrize(
    ("charset", "python_codec"),
    [("iso-8859-2", "iso8859_2"), ("windows-1250", "cp1250"), ("utf-8", "utf-8")],
)
def test_text_body_is_decoded_with_its_declared_charset(charset: str, python_codec: str) -> None:
    word = "éőű"
    raw = (
        (
            f"Subject: x\r\nContent-Type: text/plain; charset={charset}\r\nContent-Transfer-Encoding: 8bit\r\n\r\n"
        ).encode("ascii")
        + word.encode(python_codec)
        + b"\r\n"
    )
    assert MimeMessage.parse(raw).text_body == word


def test_unknown_charset_does_not_hide_the_message() -> None:
    raw = b"Subject: x\r\nContent-Type: text/plain; charset=x-no-such-charset\r\n\r\ncaf\xc3\xa9\r\n"
    assert MimeMessage.parse(raw).text_body == "café"


def test_raw_8bit_subject_in_a_legacy_code_page_is_read_as_windows_1252() -> None:
    raw = b"Subject: caf\xe9\r\nFrom: a@example.org\r\n\r\nbody\r\n"
    assert MimeMessage.parse(raw).subject == "café"


@pytest.mark.parametrize("field", ["subject", "sender"])
def test_line_break_in_a_field_value_is_refused_not_written_as_a_new_field(field: str) -> None:
    message = MimeMessage(subject="s", sender="a@example.org", text_body="x")
    setattr(message, field, "evil\r\nBcc: victim@example.org")
    with pytest.raises(ValueError):
        message.to_bytes()


def test_invalid_header_name_is_refused() -> None:
    message = MimeMessage(subject="s", text_body="x", header_fields=[("X-A\r\nBcc", "v")])
    with pytest.raises(ValueError):
        message.to_bytes()


def test_invalid_attachment_content_type_is_refused() -> None:
    message = MimeMessage(subject="s", text_body="x", attachments=[MimeAttachment("f", b"x", "pdf")])
    with pytest.raises(ValueError):
        message.to_bytes()


def test_non_ascii_attachment_name_and_payload_round_trip() -> None:
    message = MimeMessage(
        subject="s",
        sender="a@example.org",
        text_body="Törzs ő",
        attachments=[MimeAttachment("jelentés ő.txt", b"\x00\x01data", "text/plain")],
    )
    parsed = MimeMessage.parse(message.to_bytes())
    assert [(a.filename, a.data) for a in parsed.attachments] == [("jelentés ő.txt", b"\x00\x01data")]
    assert parsed.text_body == "Törzs ő"


# ---------------------------------------------------------------------------- mbox
def test_body_line_starting_with_from_does_not_split_the_message() -> None:
    message = MimeMessage(subject="s", sender="a@example.org", text_body="hello\nFrom the start\nend")
    raw = MboxMessageCollection([message]).to_bytes()
    assert b"\n>From the start\n" in raw
    loaded = MboxMessageCollection.load(raw)
    assert len(loaded) == 1
    assert loaded[0].text_body == "hello\nFrom the start\nend"


def test_mboxrd_escaping_is_undone_exactly_for_already_quoted_lines() -> None:
    message = MimeMessage(subject="s", text_body="a\n>From quoted\n>>From twice\nb")
    loaded = MboxMessageCollection.load(MboxMessageCollection([message]).to_bytes())
    assert loaded[0].text_body == "a\n>From quoted\n>>From twice\nb"


def test_mbox_written_here_is_read_by_the_standard_library(tmp_path: Path) -> None:
    messages = [
        MimeMessage(subject="one", sender="a@example.org", text_body="body one\nFrom here"),
        MimeMessage(subject="two", sender="b@example.org", text_body="body two"),
    ]
    path = tmp_path / "out.mbox"
    path.write_bytes(MboxMessageCollection(messages).to_bytes())
    box = mailbox.mbox(str(path))
    assert [m["Subject"] for m in box] == ["one", "two"]
    box.close()


def test_mbox_with_crlf_line_endings_is_split() -> None:
    raw = (
        b"From a@example.org Fri Nov 21 10:00:05 2025\r\nSubject: one\r\n\r\nbody\r\n\r\n"
        b"From b@example.org Fri Nov 21 10:00:06 2025\r\nSubject: two\r\n\r\nbody2\r\n"
    )
    assert [m.subject for m in MboxMessageCollection.load(raw)] == ["one", "two"]


def test_mboxcl_content_length_keeps_a_from_line_inside_the_body() -> None:
    body = b"line\nFrom inside the body\nend\n"
    raw = (
        b"From a@example.org Fri Nov 21 10:00:05 2025\n"
        b"Subject: one\nContent-Length: " + str(len(body)).encode() + b"\n\n" + body + b"\n"
        b"From b@example.org Fri Nov 21 10:00:06 2025\nSubject: two\n\nx\n"
    )
    pairs = split_messages(raw, variant="mboxcl")
    assert len(pairs) == 2
    assert b"From inside the body" in pairs[0][1]


def test_empty_input_has_no_messages() -> None:
    assert len(MboxMessageCollection.load(b"")) == 0


# ------------------------------------------------------------------- MIME <-> MAPI
def test_conversion_keeps_recipient_kinds_attachments_and_fields_through_a_msg_file() -> None:
    original = _full_message()
    mapi = MailFile.load(original.to_bytes(), format="eml")
    buffer = io.BytesIO()
    MailFile.save(mapi, buffer, format="msg")
    reloaded = MailFile.load(buffer.getvalue(), format="msg")
    result = MimeMessage.parse(MailFile._mapi_to_mime(reloaded).to_bytes())
    assert result.recipients == original.recipients
    assert result.cc == original.cc
    assert result.bcc == original.bcc
    assert result.reply_to == original.reply_to
    assert result.message_id == original.message_id
    assert result.date == original.date
    assert result.subject == original.subject
    assert {(a.filename, a.content_id, a.inline) for a in result.attachments} == {
        ("i.png", "i1", True),
        ("f.bin", None, False),
    }
