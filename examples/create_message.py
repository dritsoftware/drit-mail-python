"""Build a message with a recipient and an attachment, and save it as MSG (Outlook) and as EML (RFC 5322)."""

from __future__ import annotations

import sys
from pathlib import Path

from drit_mail import MailFile, MsgMapiMessage
from drit_mail.mapi import MapiAttachment, MapiRecipient, RecipientType


def main(out: Path) -> None:
    message = MsgMapiMessage(
        subject="Quarterly report",
        body="The report is attached.",
        sender_name="Alice",
        sender_email_address="alice@example.com",
    )
    message.add_recipient(MapiRecipient("bob@example.com", "Bob", RecipientType.PRIMARY_RECIPIENT))
    message.add_attachment(
        MapiAttachment(attach_long_filename="report.csv", attach_data_binary=b"quarter,total\r\nQ4,42\r\n")
    )

    MailFile.save(message, out / "report.msg", format="msg")
    MailFile.save(message, out / "report.eml", format="eml")

    loaded = MsgMapiMessage.load(out / "report.msg")
    print(loaded.subject, "->", [recipient.email_address for recipient in loaded.recipients])
    print("attachments:", [attachment.attach_long_filename for attachment in loaded.attachments])


if __name__ == "__main__":
    main(Path(sys.argv[1] if len(sys.argv) > 1 else "."))
