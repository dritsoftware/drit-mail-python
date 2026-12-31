"""MIME/EML message model built on the standard library parser.

The standard library does the RFC 5322/2045/2047/2231 parsing; this module decides what
a message *is* for a mail program: who it is from and to (also Cc, Bcc and Reply-To),
which part is the body and which parts are attachments (also inline images and attached
messages), and which headers there are (all of them, in order, duplicates included).
"""

from __future__ import annotations

import codecs
import re
from dataclasses import dataclass, field
from datetime import datetime
from email import policy
from email.message import EmailMessage, Message, MIMEPart
from email.parser import BytesParser
from email.utils import format_datetime, formataddr, getaddresses
from typing import cast

# RFC 5322 3.6.8: a field name is printable US-ASCII except the colon.
_FIELD_NAME = re.compile(r"^[\x21-\x39\x3b-\x7e]+$")
_CONTENT_TYPE = re.compile(r"^[A-Za-z0-9!#$&^_.+-]+/[A-Za-z0-9!#$&^_.+-]+$")
# Fields that the message model has a place for; every other field is kept as it came.
_STRUCTURAL = frozenset(
    {
        "subject",
        "from",
        "to",
        "cc",
        "bcc",
        "reply-to",
        "date",
        "message-id",
        "in-reply-to",
        "references",
        "mime-version",
        "content-type",
        "content-transfer-encoding",
        "content-disposition",
        "content-id",
        "content-description",
    }
)


@dataclass
class MimeAttachment:
    filename: str
    data: bytes
    content_type: str = "application/octet-stream"
    content_id: str | None = None
    #: ``True`` when the part is shown in the body (an image of an HTML body, for example).
    inline: bool = False


@dataclass
class MimeMessage:
    subject: str = ""
    sender: str = ""
    #: The addresses of the ``To`` field (what the first version of this class called all recipients).
    recipients: list[str] = field(default_factory=list)
    text_body: str = ""
    html_body: str = ""
    attachments: list[MimeAttachment] = field(default_factory=list)
    #: The fields of the message, the last value of a field that is repeated.
    headers: dict[str, str] = field(default_factory=dict)
    cc: list[str] = field(default_factory=list)
    bcc: list[str] = field(default_factory=list)
    reply_to: list[str] = field(default_factory=list)
    sender_name: str = ""
    #: The display names of the To, Cc, Bcc and Reply-To addresses that have one, by address.
    recipient_names: dict[str, str] = field(default_factory=dict)
    date: datetime | None = None
    message_id: str = ""
    in_reply_to: str = ""
    references: str = ""
    #: Every field of the message in the order it had, a repeated field (``Received``) as often as it was there.
    header_fields: list[tuple[str, str]] = field(default_factory=list)
    #: The envelope sender and date of the ``From`` line of an mbox file, when the message came from one.
    mbox_from: str | None = None

    # ------------------------------------------------------------------ parsing
    @classmethod
    def parse(cls, data: bytes | str) -> MimeMessage:
        raw = data.encode("utf-8") if isinstance(data, str) else bytes(data)
        raw = _normalise_header_encoding(raw)
        message = BytesParser(policy=policy.default).parsebytes(raw)

        def addresses(name: str) -> list[tuple[str, str]]:
            try:
                values = [str(value) for value in message.get_all(name, [])]
                return [(n, a) for n, a in getaddresses(values) if a]
            except Exception:  # a malformed address list must not hide the message
                return []

        sender_name, sender = (addresses("From") or [("", "")])[0]
        result = cls(
            subject=_header_text(message, "Subject"),
            sender=sender,
            sender_name=sender_name,
            recipients=[a for _, a in addresses("To")],
            cc=[a for _, a in addresses("Cc")],
            bcc=[a for _, a in addresses("Bcc")],
            reply_to=[a for _, a in addresses("Reply-To")],
            message_id=_header_text(message, "Message-ID"),
            in_reply_to=_header_text(message, "In-Reply-To"),
            references=_header_text(message, "References"),
        )
        try:
            date_header = message.get("Date")
            result.date = date_header.datetime if date_header is not None else None
        except Exception:
            result.date = None
        result.recipient_names = {
            a: n for field_name in ("Reply-To", "Bcc", "Cc", "To") for n, a in addresses(field_name) if n
        }
        result.header_fields = [(str(k), _safe_str(v)) for k, v in message.items()]
        result.headers = {k: v for k, v in result.header_fields}
        _collect(message, result, top_level=True)
        return result

    # ------------------------------------------------------------------ writing
    def to_bytes(self, *, include_bcc: bool = True) -> bytes:
        """Serialise the message.

        ``include_bcc=False`` leaves the ``Bcc`` field out: a message that is *sent* must
        not tell the other recipients who got a blind copy (the recipients of the envelope
        are not the fields of the message).
        """
        message = EmailMessage(policy=policy.SMTP)
        _set_field(message, "Subject", self.subject)
        if self.sender:
            message["From"] = _address(self.sender_name, self.sender)
        for name, values in (("To", self.recipients), ("Cc", self.cc), ("Reply-To", self.reply_to)):
            if values:
                _set_field(
                    message, name, ", ".join(_address(self.recipient_names.get(value, ""), value) for value in values)
                )
        if self.bcc and include_bcc:
            _set_field(
                message, "Bcc", ", ".join(_address(self.recipient_names.get(value, ""), value) for value in self.bcc)
            )
        if self.date is not None:
            message["Date"] = format_datetime(self.date)
        for name, value in (
            ("Message-ID", self.message_id),
            ("In-Reply-To", self.in_reply_to),
            ("References", self.references),
        ):
            if value:
                _set_field(message, name, value)
        extra = self.header_fields or list(self.headers.items())
        for name, value in extra:
            lowered = name.lower()
            if lowered in _STRUCTURAL or (lowered == "bcc" and not include_bcc):
                continue
            _set_field(message, name, value)
        if self.html_body:
            message.set_content(self.text_body or self.html_body)
            message.add_alternative(self.html_body, subtype="html")
        else:
            message.set_content(self.text_body)
        body = message
        if self.html_body:
            html_part = cast("list[EmailMessage]", message.get_payload())[1]  # the html alternative
        else:
            html_part = None
        for attachment in self.attachments:
            if not _CONTENT_TYPE.match(attachment.content_type):
                raise ValueError(f"invalid attachment content type: {attachment.content_type!r}")
            maintype, subtype = attachment.content_type.split("/", 1)
            if attachment.inline and html_part is not None and maintype == "image":
                # An image of the HTML body belongs to the HTML (multipart/related).
                html_part.add_related(
                    attachment.data,
                    maintype=maintype,
                    subtype=subtype,
                    cid=attachment.content_id,
                    filename=attachment.filename or None,
                    disposition="inline",
                )
            elif attachment.content_type.lower() == "message/rfc822":
                inner = BytesParser(policy=policy.default).parsebytes(attachment.data)
                body.add_attachment(inner, filename=attachment.filename or None)
            else:
                body.add_attachment(
                    attachment.data,
                    maintype=maintype,
                    subtype=subtype,
                    filename=attachment.filename or None,
                    cid=attachment.content_id,
                )
        return body.as_bytes()

    @property
    def from_item(self) -> str:
        return self.sender


# ---------------------------------------------------------------------- helpers
def _safe_str(value: object) -> str:
    try:
        return str(value)
    except Exception:
        return ""


def _header_text(message: Message, name: str) -> str:
    value = message.get(name)
    return "" if value is None else _safe_str(value).strip()


def _address(name: str, address: str) -> str:
    if not name:
        return address
    return formataddr((name, address))


def _set_field(message: EmailMessage, name: str, value: str) -> None:
    """Add a field; a name or a value that could start another field is refused."""
    if not _FIELD_NAME.match(name):
        raise ValueError(f"invalid header field name: {name!r}")
    message[name] = value  # policy.SMTP refuses a CR or LF in the value


def _normalise_header_encoding(raw: bytes) -> bytes:
    """Make the header block of a message with raw 8-bit text UTF-8.

    Mail from Hungarian, Czech or Japanese senders often has the bytes of a code page
    in the header (``Subject: caf\\xe9``). RFC 6532 allows UTF-8 there; the standard
    library reads other bytes as undecodable. A header block that is not UTF-8 is read
    as Windows-1252 and written as UTF-8.
    """
    separator = raw.find(b"\r\n\r\n")
    lf = raw.find(b"\n\n")
    if separator < 0 or (0 <= lf < separator):
        separator, _separator_length = lf, 2
    head = raw if separator < 0 else raw[:separator]
    if head.isascii():
        return raw
    try:
        head.decode("utf-8")
        return raw
    except UnicodeDecodeError:
        converted = head.decode("cp1252", errors="replace").encode("utf-8")
        return converted + (b"" if separator < 0 else raw[separator:])


def _decode_text(part: MIMEPart) -> str:
    """The text of a ``text/*`` part, also when its charset is wrong or unknown."""
    try:
        return str(part.get_content())
    except (LookupError, UnicodeDecodeError, AssertionError, KeyError):
        payload = cast(bytes, part.get_payload(decode=True) or b"")
        charset = part.get_content_charset()
        candidates = [charset] if charset else []
        for name in (*candidates, "utf-8"):
            try:
                codecs.lookup(name)
                return payload.decode(name)
            except (LookupError, UnicodeDecodeError, TypeError):
                continue
        return payload.decode("cp1252", errors="replace")


def _is_attachment(part: MIMEPart) -> bool:
    disposition = part.get_content_disposition()
    if disposition == "attachment":
        return True
    maintype, subtype = part.get_content_type().split("/", 1)
    if maintype == "text" and subtype in ("plain", "html"):
        # a text part is a body unless it is a file with a name that is not shown inline
        return bool(part.get_filename()) and disposition != "inline"
    return True


def _collect(part: MIMEPart, result: MimeMessage, *, top_level: bool = False) -> None:
    content_type = part.get_content_type()
    if part.is_multipart() and content_type != "message/rfc822":
        for sub in part.iter_parts():
            _collect(sub, result)
        return
    if content_type == "message/rfc822":
        inner = part.get_payload()
        embedded = cast(EmailMessage, inner[0]) if isinstance(inner, list) and inner else None
        data = embedded.as_bytes(policy=policy.SMTP) if embedded is not None else b""
        name = part.get_filename()
        if not name and embedded is not None:
            subject = _header_text(embedded, "Subject")
            name = (re.sub(r'[\\/:*?"<>|]+', "_", subject) or "message") + ".eml"
        result.attachments.append(MimeAttachment(name or "message.eml", data, content_type))
        return
    if content_type.startswith("multipart/"):
        # a multipart body without parts (its boundary is missing): the text it has is the body
        payload = part.get_payload(decode=True)
        text = (
            bytes(payload).decode("utf-8", errors="replace")
            if isinstance(payload, (bytes, bytearray))
            else str(payload or "")
        )
        text = text.replace("\r\n", "\n").replace("\r", "\n").strip("\n")
        if text:
            result.text_body = text if not result.text_body else result.text_body + "\n" + text
        return
    if not _is_attachment(part):
        text = _decode_text(part).replace("\r\n", "\n").replace("\r", "\n")
        if content_type == "text/html":
            result.html_body = text if not result.html_body else result.html_body + text
        else:
            if text.endswith("\n"):
                text = text[:-1]
            result.text_body = text if not result.text_body else result.text_body + "\n" + text
        return
    payload = part.get_payload(decode=True)
    if payload is None:
        payload = b""
    content_id = part.get("Content-ID")
    result.attachments.append(
        MimeAttachment(
            part.get_filename() or "attachment",
            bytes(payload),
            content_type,
            content_id=str(content_id).strip().strip("<>") if content_id else None,
            inline=part.get_content_disposition() == "inline" or bool(content_id),
        )
    )


__all__ = ["MimeAttachment", "MimeMessage"]
