"""Mail format dispatch facade."""

from __future__ import annotations

from collections.abc import Sequence
from datetime import UTC, datetime
from email.utils import getaddresses, parsedate_to_datetime
from pathlib import Path
from typing import Any, BinaryIO, Literal, cast, overload

from drit_mail._html import render_message
from drit_mail.mapi import MapiAttachment, MapiMessage, MapiRecipient
from drit_mail.mbox import MboxMessageCollection
from drit_mail.mime import MimeAttachment, MimeMessage

from .msg import MsgFile, MsgMapiMessage
from .pst import PstFile
from .tnef import TnefMessage

# PidTagRecipientType values, PidTagAttachMethod ATTACH_BY_VALUE, and the ATT_MHTML_REF flag of
# PidTagAttachFlags (an attachment that the HTML body refers to).
_TO, _CC, _BCC = 1, 2, 3
_ATTACH_BY_VALUE = 1
_ATT_MHTML_REF = 4


class MailFile:
    @staticmethod
    def detect_format_from_extension(file_name: str | Path) -> str:
        suffix = Path(file_name).suffix.lower().lstrip(".")
        aliases = {
            "oft": "oft",
            "msg": "msg",
            "pst": "pst",
            "ost": "pst",
            "eml": "eml",
            "mbox": "mbox",
            "html": "html",
            "htm": "html",
            "dat": "tnef",
        }
        if suffix not in aliases:
            raise ValueError(f"unsupported mail extension: {suffix}")
        return aliases[suffix]

    @staticmethod
    def open_mbox(source: str | Path | bytes | BinaryIO) -> MboxMessageCollection:
        if source is None:
            raise ValueError("MBOX source is required")
        return MboxMessageCollection.load(source)

    @staticmethod
    def mbox_to_mapi_messages(source: str | Path | bytes | BinaryIO) -> list[MsgMapiMessage]:
        if source is None:
            raise ValueError("MBOX source is required")
        collection = MailFile.open_mbox(source)
        return [MailFile._mime_to_mapi(message) for message in collection]

    @overload
    @staticmethod
    def mapi_messages_to_mbox(messages: Sequence[MapiMessage | None], target: None = None) -> bytes: ...
    @overload
    @staticmethod
    def mapi_messages_to_mbox(messages: Sequence[MapiMessage | None], target: BinaryIO) -> None: ...
    @staticmethod
    def mapi_messages_to_mbox(
        messages: Sequence[MapiMessage | None],
        target: BinaryIO | None = None,
    ) -> bytes | None:
        if messages is None:
            raise ValueError("messages are required")
        collection = MboxMessageCollection(
            [MailFile._mapi_to_mime(message) for message in messages if message is not None]
        )
        raw = collection.to_bytes()
        if target is None:
            return raw
        target.write(raw)
        return None

    @staticmethod
    def _source_bytes(source: bytes | bytearray | memoryview | BinaryIO) -> bytes:
        if isinstance(source, bytes):
            return source
        if isinstance(source, (bytearray, memoryview)):
            return bytes(source)
        return source.read()

    @staticmethod
    def _mime_to_mapi(message: MimeMessage) -> MsgMapiMessage:
        result = MsgMapiMessage()
        result.subject = message.subject
        result.sender_email_address = message.sender
        if message.sender:
            result.set_property("SenderName", message.sender_name or message.sender)
            result.set_property("SenderAddressType", "SMTP")
        result.body = message.text_body
        result.html_body = message.html_body or None
        if message.date is not None:
            moment = message.date if message.date.tzinfo else message.date.replace(tzinfo=UTC)
            result.set_property("ClientSubmitTime", moment)
        if message.message_id:
            result.set_property("InternetMessageId", message.message_id)
        if message.in_reply_to:
            result.set_property("InReplyToId", message.in_reply_to)
        if message.references:
            result.set_property("InternetReferences", message.references)
        for name, value in message.header_fields or message.headers.items():
            result.headers.add(name, value)
        for kind, addresses in (
            (_TO, message.recipients),
            (_CC, message.cc),
            (_BCC, message.bcc),
        ):
            for address in addresses:
                recipient = MapiRecipient(
                    email_address=address, display_name=message.recipient_names.get(address, address)
                )
                recipient.address_type = "SMTP"
                recipient.recipient_type = kind
                result.recipients.append(recipient)
        for attachment in message.attachments:
            item = MapiAttachment()
            item.attach_long_filename = attachment.filename
            item.display_name = attachment.filename
            item.attach_data_binary = attachment.data
            item.attach_method = _ATTACH_BY_VALUE
            item.mime_tag = attachment.content_type
            if attachment.content_id:
                item.attach_content_id = attachment.content_id
            if attachment.inline:
                item.attachment_flags = _ATT_MHTML_REF
                item.attachment_hidden = True
            result.attachments.append(item)
        return result

    @staticmethod
    def _mapi_to_mime(message: MapiMessage) -> MimeMessage:
        attachments = [
            MimeAttachment(
                item.attach_long_filename or item.attach_filename or "attachment",
                item.attach_data_binary or b"",
                item.mime_tag or "application/octet-stream",
                content_id=item.attach_content_id or None,
                inline=bool((item.attachment_flags or 0) & _ATT_MHTML_REF),
            )
            for item in message.attachments
        ]
        by_type: dict[int, list[str]] = {_TO: [], _CC: [], _BCC: []}
        for recipient in message.recipients:
            if recipient.email_address:
                kind = int(recipient.recipient_type or _TO) & 0xF
                by_type.setdefault(kind if kind in by_type else _TO, []).append(recipient.email_address)
        header_fields = [(header.name, header.value) for header in message.headers]

        def header(name: str) -> str:
            folded = name.casefold()
            return next((v for n, v in header_fields if n.casefold() == folded), "")

        def header_addresses(name: str) -> list[str]:
            return [a for _, a in getaddresses([header(name)]) if a] if header(name) else []

        date = message.get_property("ClientSubmitTime")
        if not isinstance(date, datetime):
            try:
                date = parsedate_to_datetime(header("Date")) if header("Date") else None
            except (TypeError, ValueError):
                date = None
        elif date.tzinfo is None:
            date = date.replace(tzinfo=UTC)
        return MimeMessage(
            subject=message.subject or "",
            sender=message.sender_email_address or "",
            recipients=by_type[_TO],
            text_body=message.body or "",
            html_body=message.html_body or "",
            attachments=attachments,
            headers={name: value for name, value in header_fields},
            cc=by_type[_CC],
            bcc=by_type[_BCC],
            reply_to=header_addresses("Reply-To"),
            sender_name=message.get_property("SenderName") or "",
            recipient_names={
                item.email_address: item.display_name
                for item in message.recipients
                if item.email_address and item.display_name and item.display_name != item.email_address
            },
            date=date,
            message_id=message.get_property("InternetMessageId") or header("Message-ID"),
            in_reply_to=message.get_property("InReplyToId") or header("In-Reply-To"),
            references=message.get_property("InternetReferences") or header("References"),
            header_fields=header_fields,
        )

    @staticmethod
    def receive_pop3(client: Any, message_number: int | None = None) -> list[MsgMapiMessage]:
        raw_messages = client.receive_all() if message_number is None else client.receive(message_number)
        return [MailFile.load(raw, format="eml") for raw in raw_messages]

    @staticmethod
    def receive_imap(client: Any, message_set: object = "1:*") -> list[MsgMapiMessage]:
        raw_messages = client.fetch(message_set)
        return [MailFile.load(raw, format="eml") for raw in raw_messages]

    @overload
    @staticmethod
    def load(
        source: str | Path | bytes | bytearray | memoryview | BinaryIO, *, format: Literal["msg", "oft", "eml", "mime"]
    ) -> MsgMapiMessage: ...
    @overload
    @staticmethod
    def load(
        source: str | Path | bytes | bytearray | memoryview | BinaryIO, *, format: Literal["pst", "ost"]
    ) -> PstFile: ...
    @overload
    @staticmethod
    def load(
        source: str | Path | bytes | bytearray | memoryview | BinaryIO, *, format: Literal["tnef"]
    ) -> TnefMessage: ...
    @overload
    @staticmethod
    def load(
        source: str | Path | bytes | bytearray | memoryview | BinaryIO, *, format: Literal["mbox"]
    ) -> MboxMessageCollection: ...
    @overload
    @staticmethod
    def load(source: str | Path | bytes | bytearray | memoryview | BinaryIO, *, format: str | None = None) -> Any: ...
    @staticmethod
    def load(source: str | Path | bytes | bytearray | memoryview | BinaryIO, *, format: str | None = None) -> Any:
        kind = (
            (format or Path(source).suffix if isinstance(source, (str, Path)) else format or "msg").lower().lstrip(".")
        )
        if kind in {"pst", "ost"}:
            return PstFile.load(source)
        if kind in {"tnef", "winmail.dat"} or (
            isinstance(source, (str, Path)) and Path(source).name.lower() == "winmail.dat"
        ):
            return TnefMessage.load(source)
        if kind in {"eml", "mime"}:
            raw = Path(source).read_bytes() if isinstance(source, (str, Path)) else MailFile._source_bytes(source)
            return MailFile._mime_to_mapi(MimeMessage.parse(raw))
        if kind == "mbox":
            raw = Path(source).read_bytes() if isinstance(source, (str, Path)) else MailFile._source_bytes(source)
            return MboxMessageCollection.load(raw)
        if kind not in {"msg", "oft"}:
            raise ValueError(f"unsupported mail format: {kind}")
        return cast(MsgMapiMessage, MsgFile.load(source).message)

    @overload
    @staticmethod
    def save(message: object, target: None = None, *, format: str | None = None) -> bytes: ...
    @overload
    @staticmethod
    def save(message: object, target: str | Path | BinaryIO, *, format: str | None = None) -> None: ...
    @staticmethod
    def save(
        message: object, target: str | Path | BinaryIO | None = None, *, format: str | None = None
    ) -> bytes | None:
        kind = (
            (
                format or Path(target).suffix
                if isinstance(target, (str, Path))
                else format or ("pst" if isinstance(message, PstFile) else "msg")
            )
            .lower()
            .lstrip(".")
        )
        if kind in {"pst", "ost"}:
            if not isinstance(message, PstFile):
                raise TypeError("PST output requires a PstFile instance")
            if target is None:
                return message.to_bytes()
            message.save(target)
            return None
        if kind in {"msg", "oft"}:
            if not isinstance(message, MsgMapiMessage):
                raise TypeError("MSG output requires a MsgMapiMessage instance")
            return MsgFile.create(message).save(target, format=kind)
        if kind in {"eml", "mime"}:
            raw = MailFile._mapi_to_mime(cast(MsgMapiMessage, message)).to_bytes()
        elif kind == "mbox":
            raw = MboxMessageCollection([MailFile._mapi_to_mime(cast(MsgMapiMessage, message))]).to_bytes()
        elif kind in {"html", "htm"}:
            if message is None:
                raise TypeError("HTML output requires a message")
            raw = render_message(message).encode("utf-8")
        else:
            raise ValueError(f"unsupported mail format: {kind}")
        if target is None:
            return raw
        if isinstance(target, (str, Path)):
            Path(target).write_bytes(raw)
        else:
            if not hasattr(target, "write"):
                raise ValueError("target must be a path or writable stream")
            target.write(raw)
        return None


__all__ = [
    "MailFile",
]
