"""MIME messages: addresses, dates, encoded words, headers, multipart bodies, parameters, transfer encodings, building and writing.

The Python message model sits on the standard library parser, so the pieces that are classes of their own in DRIT.Mail for .NET
(address, date and header parsers, the base64 / quoted-printable codecs, the multipart splitter, the parameter decoder) are
tested through what a program sees: the fields of a parsed message and the bytes of a written one.
"""

from __future__ import annotations

import base64
from datetime import datetime, timedelta, timezone

import pytest

from drit_mail.mime import MimeAttachment, MimeMessage


def eml(*lines: str, body: str = "") -> bytes:
    return ("\r\n".join(lines) + "\r\n\r\n" + body).encode("utf-8")


# -- addresses ------------------------------------------------------------------------------------------------------------------------


def test_a_bare_address_is_read_without_a_name() -> None:
    message = MimeMessage.parse(eml("From: user@example.com", "To: user@example.com"))
    assert message.sender == "user@example.com" and message.sender_name == ""
    assert message.recipients == ["user@example.com"]


def test_a_display_name_with_angle_brackets_is_split_from_the_address() -> None:
    message = MimeMessage.parse(eml("From: John Doe <john@example.com>"))
    assert (message.sender, message.sender_name) == ("john@example.com", "John Doe")


def test_several_addresses_are_read_in_order() -> None:
    message = MimeMessage.parse(eml("To: alice@example.com, bob@example.com"))
    assert message.recipients == ["alice@example.com", "bob@example.com"]


def test_a_quoted_display_name_may_contain_a_comma() -> None:
    message = MimeMessage.parse(
        eml('From: "Doe, John" <john@example.com>', 'To: "Doe, John" <john@example.com>, other@example.com')
    )
    assert (message.sender, message.sender_name) == ("john@example.com", "Doe, John")
    assert message.recipients == ["john@example.com", "other@example.com"]


def test_an_empty_address_field_has_no_addresses() -> None:
    message = MimeMessage.parse(eml("From: ", "To: ", "Subject: x"))
    assert message.sender == "" and message.recipients == []


def test_cc_bcc_and_reply_to_are_read_apart_from_to() -> None:
    message = MimeMessage.parse(
        eml("To: a@example.com", "Cc: b@example.com", "Bcc: c@example.com", "Reply-To: d@example.com")
    )
    assert (message.recipients, message.cc, message.bcc, message.reply_to) == (
        ["a@example.com"],
        ["b@example.com"],
        ["c@example.com"],
        ["d@example.com"],
    )


# -- dates ----------------------------------------------------------------------------------------------------------------------------


def test_a_standard_date_is_read_with_its_offset() -> None:
    date = MimeMessage.parse(eml("Date: Fri, 18 Jul 2026 14:30:00 +0200")).date
    assert date is not None
    assert (date.year, date.month, date.day, date.hour, date.minute, date.second) == (2026, 7, 18, 14, 30, 0)
    assert date.utcoffset() == timedelta(hours=2)


def test_a_date_without_the_day_of_week_is_read() -> None:
    date = MimeMessage.parse(eml("Date: 18 Jul 2026 14:30:00 +0200")).date
    assert date is not None and date.year == 2026


def test_a_date_in_utc_has_a_zero_offset() -> None:
    date = MimeMessage.parse(eml("Date: Fri, 18 Jul 2026 14:30:00 +0000")).date
    assert date is not None and date.utcoffset() == timedelta(0)


def test_an_obsolete_time_zone_name_is_read() -> None:
    date = MimeMessage.parse(eml("Date: Fri, 18 Jul 2026 14:30:00 UT")).date
    assert date is not None and date.utcoffset() == timedelta(0)


def test_a_missing_date_is_none() -> None:
    assert MimeMessage.parse(eml("Subject: x")).date is None


def test_an_empty_or_unreadable_date_is_none() -> None:
    assert MimeMessage.parse(eml("Date: ", "Subject: x")).date is None
    assert MimeMessage.parse(eml("Date: not a date", "Subject: x")).date is None


# -- encoded words --------------------------------------------------------------------------------------------------------------------


def subject_of(value: str) -> str:
    return MimeMessage.parse(eml(f"Subject: {value}")).subject


def test_a_base64_encoded_word_is_decoded() -> None:
    assert subject_of("=?utf-8?B?SGVsbG8=?=") == "Hello"


def test_a_q_encoded_word_is_decoded() -> None:
    assert subject_of("=?utf-8?Q?Hello_World?=") == "Hello World"


def test_non_ascii_text_in_an_encoded_word_is_decoded() -> None:
    encoded = base64.b64encode("héllo".encode()).decode()
    assert subject_of(f"=?utf-8?B?{encoded}?=") == "héllo"


def test_adjacent_encoded_words_are_joined_without_the_space_between_them() -> None:
    assert subject_of("=?utf-8?B?SGVsbG8=?= =?utf-8?B?V29ybGQ=?=") == "HelloWorld"


def test_plain_text_passes_through() -> None:
    assert subject_of("Plain text") == "Plain text"


def test_an_encoded_word_in_another_charset_is_decoded() -> None:
    assert subject_of("=?iso-8859-2?Q?=E1rv=EDzt=FBr=F5?=") == "árvíztűrő" or subject_of(
        "=?iso-8859-2?Q?=E1rv=EDzt=FBr=F5?="
    ).startswith("árvízt")


def test_a_non_ascii_subject_is_written_as_an_encoded_word_and_read_back() -> None:
    raw = MimeMessage(subject="héllo", sender="a@example.com", recipients=["b@example.com"], text_body="x").to_bytes()
    head = raw.split(b"\r\n\r\n", 1)[0]
    assert head.isascii() and b"=?utf-8?" in head.lower()
    assert MimeMessage.parse(raw).subject == "héllo"


def test_an_ascii_subject_is_written_as_it_is() -> None:
    raw = MimeMessage(subject="Hello", sender="a@example.com", recipients=["b@example.com"], text_body="x").to_bytes()
    assert b"Subject: Hello\r\n" in raw


# -- header fields --------------------------------------------------------------------------------------------------------------------


def test_a_simple_field_is_read() -> None:
    assert MimeMessage.parse(eml("Subject: Test")).headers["Subject"] == "Test"


def test_a_folded_field_is_unfolded() -> None:
    message = MimeMessage.parse(b"Subject: This is a\r\n very long\r\n subject\r\n\r\n")
    assert message.subject == "This is a very long subject"


def test_several_fields_are_read_in_order() -> None:
    message = MimeMessage.parse(eml("From: a@b.com", "To: c@d.com", "Subject: Test"))
    assert [name for name, _ in message.header_fields] == ["From", "To", "Subject"]
    assert (message.sender, message.recipients, message.subject) == ("a@b.com", ["c@d.com"], "Test")


def test_the_parameters_of_a_content_type_are_part_of_the_field() -> None:
    message = MimeMessage.parse(eml("Content-Type: text/plain; charset=utf-8", body="x"))
    assert message.headers["Content-Type"].replace(" ", "").replace('"', "") == "text/plain;charset=utf-8"


def test_a_header_block_without_fields_is_empty() -> None:
    message = MimeMessage.parse(b"\r\n")
    assert message.header_fields == [] and message.headers == {}


def test_a_repeated_field_is_kept_as_often_as_it_was_there() -> None:
    message = MimeMessage.parse(eml("Received: one", "Received: two", "Subject: x"))
    assert [value for name, value in message.header_fields if name == "Received"] == ["one", "two"]


# -- multipart bodies -----------------------------------------------------------------------------------------------------------------


def multipart(subtype: str, *parts: str, boundary: str = "b1", preamble: str = "", epilogue: str = "") -> bytes:
    lines = [
        "From: sender@example.com",
        "To: recipient@example.com",
        "MIME-Version: 1.0",
        f'Content-Type: multipart/{subtype}; boundary="{boundary}"',
    ]
    body = preamble + "".join(f"--{boundary}\r\n{part}\r\n" for part in parts) + f"--{boundary}--\r\n" + epilogue
    return eml(*lines, body=body)


BINARY = "Content-Type: application/octet-stream\r\nContent-Disposition: attachment; filename={name}\r\n\r\n{text}"


def test_two_parts_are_split_and_the_preamble_and_epilogue_are_ignored() -> None:
    raw = multipart(
        "mixed",
        BINARY.format(name="one.bin", text="Part1"),
        BINARY.format(name="two.bin", text="Part2"),
        preamble="preamble\r\n",
        epilogue="epilogue",
    )
    message = MimeMessage.parse(raw)
    assert [(a.filename, a.data.strip()) for a in message.attachments] == [("one.bin", b"Part1"), ("two.bin", b"Part2")]
    assert "preamble" not in message.text_body and "epilogue" not in message.text_body


def test_a_single_part_is_split() -> None:
    message = MimeMessage.parse(multipart("mixed", BINARY.format(name="a.bin", text="Content"), boundary="b"))
    assert [a.data.strip() for a in message.attachments] == [b"Content"]


def test_a_multipart_body_without_the_boundary_has_no_parts_and_its_text_is_the_body() -> None:
    raw = eml(
        "From: a@example.com",
        "MIME-Version: 1.0",
        'Content-Type: multipart/mixed; boundary="nonexistent"',
        body="just some text without boundaries",
    )
    message = MimeMessage.parse(raw)
    assert message.attachments == []
    assert message.text_body == "just some text without boundaries"


def test_a_multipart_alternative_gives_the_text_and_the_html_body() -> None:
    message = MimeMessage.parse(
        multipart(
            "alternative",
            "Content-Type: text/plain; charset=utf-8\r\n\r\nPlain text body",
            "Content-Type: text/html; charset=utf-8\r\n\r\n<p>HTML body</p>",
            boundary="altboundary",
        )
    )
    assert message.text_body.strip() == "Plain text body"
    assert message.html_body.strip() == "<p>HTML body</p>"


def test_a_simple_text_message_has_no_html_body() -> None:
    message = MimeMessage.parse(
        eml(
            "From: sender@example.com",
            "To: recipient@example.com",
            "Subject: Test Subject",
            "Date: Fri, 18 Jul 2026 14:30:00 +0200",
            "Message-ID: <test@example.com>",
            "Content-Type: text/plain; charset=utf-8",
            body="Hello, World!",
        )
    )
    assert message.subject == "Test Subject"
    assert message.message_id == "<test@example.com>"
    assert message.date is not None
    assert message.text_body == "Hello, World!"
    assert message.html_body == ""


def test_a_base64_attachment_is_decoded() -> None:
    message = MimeMessage.parse(
        multipart(
            "mixed",
            "Content-Type: text/plain; charset=utf-8\r\n\r\nBody text",
            'Content-Type: application/octet-stream\r\nContent-Disposition: attachment; filename="test.bin"\r\n'
            "Content-Transfer-Encoding: base64\r\n\r\nSGVsbG8=",
            boundary="mixboundary",
        )
    )
    assert message.text_body.strip() == "Body text"
    assert [(a.filename, a.data) for a in message.attachments] == [("test.bin", b"Hello")]


# -- parameters of a field (RFC 2231) -------------------------------------------------------------------------------------------------


def filename_of(disposition: str) -> str:
    raw = multipart(
        "mixed", f"Content-Type: application/octet-stream\r\nContent-Disposition: {disposition}\r\n\r\ndata"
    )
    return MimeMessage.parse(raw).attachments[0].filename


def test_an_extended_parameter_is_percent_decoded() -> None:
    assert filename_of("attachment; filename*=utf-8''Hello%20World") == "Hello World"


def test_a_parameter_in_continuations_is_joined() -> None:
    assert filename_of('attachment; filename*0="Part1"; filename*1="Part2"') == "Part1Part2"


def test_an_extended_parameter_with_a_language_drops_the_language() -> None:
    assert filename_of("attachment; filename*=utf-8'en'Hello") == "Hello"


def test_a_plain_parameter_is_kept() -> None:
    assert filename_of('attachment; filename="report.pdf"') == "report.pdf"


def test_non_ascii_text_in_an_extended_parameter_is_decoded() -> None:
    assert filename_of("attachment; filename*=utf-8''%C3%A1rv%C3%ADzt%C5%B1r%C5%91.txt") == "árvíztűrő.txt"


# -- transfer encodings ---------------------------------------------------------------------------------------------------------------


def body_of(encoding: str, text: str, charset: str = "utf-8") -> str:
    raw = eml(
        "From: a@example.com",
        f"Content-Type: text/plain; charset={charset}",
        f"Content-Transfer-Encoding: {encoding}",
        body=text,
    )
    return MimeMessage.parse(raw).text_body


def test_base64_text_is_decoded() -> None:
    assert body_of("base64", base64.b64encode(b"Hello, World!").decode()) == "Hello, World!"


def test_base64_text_with_a_line_break_inside_is_decoded() -> None:
    encoded = base64.b64encode(b"Hello, World!").decode()
    assert body_of("base64", encoded[:4] + "\r\n" + encoded[4:]) == "Hello, World!"


def test_an_empty_base64_body_is_empty() -> None:
    assert body_of("base64", "") == ""


def test_quoted_printable_hex_escapes_are_decoded() -> None:
    assert body_of("quoted-printable", "=41=42=43") == "ABC"


def test_a_quoted_printable_soft_line_break_joins_the_lines() -> None:
    assert body_of("quoted-printable", "Hello=\r\nWorld") == "HelloWorld"


def test_quoted_printable_non_ascii_bytes_are_decoded_as_utf8() -> None:
    assert body_of("quoted-printable", "caf=C3=A9") == "café"


def test_non_ascii_body_text_is_written_in_a_transfer_encoding_and_read_back() -> None:
    raw = MimeMessage(sender="a@example.com", recipients=["b@example.com"], text_body="café x=y").to_bytes()
    head, _, body = raw.partition(b"\r\n\r\n")
    assert (
        b"Content-Transfer-Encoding: base64" in head
        or b"Content-Transfer-Encoding: quoted-printable" in head
        or b"8bit" in head
    )
    assert MimeMessage.parse(raw).text_body == "café x=y"


def test_an_equals_sign_in_a_quoted_printable_body_is_written_as_3d() -> None:
    text = "x=y é " + "z" * 80
    raw = MimeMessage(sender="a@example.com", recipients=["b@example.com"], text_body=text).to_bytes()
    parsed = MimeMessage.parse(raw)
    assert parsed.text_body == text
    if b"quoted-printable" in raw.split(b"\r\n\r\n", 1)[0]:
        assert b"=3D" in raw


def test_binary_data_survives_base64_in_an_attachment() -> None:
    data = bytes([0x00, 0x01, 0x02, 0xFF, 0xFE, 0xFD])
    message = MimeMessage(
        sender="a@example.com", recipients=["b@example.com"], text_body="x", attachments=[MimeAttachment("a.bin", data)]
    )
    assert MimeMessage.parse(message.to_bytes()).attachments[0].data == data


# -- building and writing -------------------------------------------------------------------------------------------------------------


def simple() -> MimeMessage:
    return MimeMessage(
        subject="Test",
        sender="sender@example.com",
        sender_name="Sender",
        recipients=["recipient@example.com"],
        date=datetime(2026, 7, 18, 14, 30, tzinfo=timezone(timedelta(hours=2))),
        message_id="<test-id@example.com>",
        text_body="Hello",
    )


def test_a_built_message_keeps_what_it_was_given() -> None:
    message = simple()
    assert (message.subject, message.sender, message.recipients, message.text_body) == (
        "Test",
        "sender@example.com",
        ["recipient@example.com"],
        "Hello",
    )
    assert message.date is not None and message.message_id == "<test-id@example.com>"


def test_a_message_with_text_and_html_keeps_both() -> None:
    message = MimeMessage(sender="s@example.com", subject="Test", text_body="Plain", html_body="<p>HTML</p>")
    parsed = MimeMessage.parse(message.to_bytes())
    assert (parsed.text_body, parsed.html_body.strip()) == ("Plain", "<p>HTML</p>")


def test_a_message_with_an_attachment_keeps_its_name_content_and_type() -> None:
    message = MimeMessage(
        sender="s@example.com",
        subject="Test",
        text_body="Body",
        attachments=[MimeAttachment("file.txt", b"\x01\x02\x03", "text/plain")],
    )
    parsed = MimeMessage.parse(message.to_bytes())
    assert [(a.filename, a.data, a.content_type) for a in parsed.attachments] == [
        ("file.txt", b"\x01\x02\x03", "text/plain")
    ]


def test_an_inline_image_of_an_html_body_keeps_its_content_id() -> None:
    message = MimeMessage(
        sender="s@example.com",
        subject="Test",
        html_body='<img src="cid:image1">',
        attachments=[MimeAttachment("image1.png", b"\xff", "image/png", content_id="image1", inline=True)],
    )
    parsed = MimeMessage.parse(message.to_bytes())
    assert len(parsed.attachments) == 1
    assert parsed.attachments[0].inline and parsed.attachments[0].content_id == "image1"


def test_a_written_message_can_be_read_back() -> None:
    original = MimeMessage(
        subject="Round Trip Test",
        sender="sender@example.com",
        sender_name="Sender",
        recipients=["recipient@example.com"],
        text_body="Round trip body",
    )
    parsed = MimeMessage.parse(original.to_bytes())
    assert (parsed.subject, parsed.sender, parsed.sender_name, parsed.recipients, parsed.text_body) == (
        "Round Trip Test",
        "sender@example.com",
        "Sender",
        ["recipient@example.com"],
        "Round trip body",
    )


def test_a_written_message_has_the_fields_and_the_body() -> None:
    text = simple().to_bytes().decode("ascii")
    assert "Subject: Test\r\n" in text
    assert "From: Sender <sender@example.com>" in text
    assert "To: recipient@example.com" in text
    assert "Message-ID: <test-id@example.com>" in text
    assert "Hello" in text


def test_a_message_with_text_and_html_is_written_as_multipart_alternative() -> None:
    message = MimeMessage(
        sender="s@example.com",
        recipients=["r@example.com"],
        subject="Multipart Test",
        text_body="Plain text",
        html_body="<p>HTML</p>",
    )
    text = message.to_bytes().decode("ascii")
    assert "multipart/alternative" in text
    assert "Plain text" in text and "<p>HTML</p>" in text
    assert "multipart/mixed" not in text


def test_an_attachment_is_written_with_its_disposition_name_and_base64() -> None:
    message = MimeMessage(
        sender="s@example.com",
        recipients=["r@example.com"],
        subject="Attachment Test",
        text_body="Body",
        attachments=[MimeAttachment("test.bin", b"\x01\x02\x03")],
    )
    text = message.to_bytes().decode("ascii")
    assert "multipart/mixed" in text
    assert "Content-Disposition: attachment" in text
    assert "filename=" in text and "test.bin" in text
    assert "Content-Transfer-Encoding: base64" in text


def test_the_bcc_field_can_be_left_out_of_what_is_sent() -> None:
    message = MimeMessage(
        sender="s@example.com", recipients=["r@example.com"], bcc=["secret@example.com"], text_body="x"
    )
    assert b"secret@example.com" in message.to_bytes()
    assert b"secret@example.com" not in message.to_bytes(include_bcc=False)


def test_a_field_name_or_value_that_could_start_another_field_is_refused() -> None:
    with pytest.raises(ValueError):
        MimeMessage(sender="s@example.com", text_body="x", header_fields=[("X-Bad\r\nInjected", "v")]).to_bytes()
    with pytest.raises(ValueError):
        MimeMessage(sender="s@example.com", subject="a\r\nBcc: victim@example.com", text_body="x").to_bytes()
