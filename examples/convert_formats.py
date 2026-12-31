"""Convert between EML, MSG and mbox."""

from __future__ import annotations

import sys
from pathlib import Path

from drit_mail import MailFile, MimeMessage

EML = b"""From: Alice <alice@example.com>\r
To: Bob <bob@example.com>\r
Subject: Lunch on Friday\r
Date: Thu, 31 Dec 2026 10:00:00 +0100\r
Content-Type: text/plain; charset=utf-8\r
\r
Are you free at noon?\r
"""


def main(out: Path) -> None:
    (out / "lunch.eml").write_bytes(EML)

    # EML to MSG
    message = MailFile.load(out / "lunch.eml")
    MailFile.save(message, out / "lunch.msg", format="msg")

    # MSG back to EML
    again = MailFile.load(out / "lunch.msg")
    MailFile.save(again, out / "lunch-again.eml", format="eml")
    print(MimeMessage.parse((out / "lunch-again.eml").read_bytes()).subject)

    # several messages in one mbox file, and back
    (out / "archive.mbox").write_bytes(MailFile.mapi_messages_to_mbox([message, again]))
    print("messages in the mbox:", len(MailFile.mbox_to_mapi_messages(out / "archive.mbox")))


if __name__ == "__main__":
    main(Path(sys.argv[1] if len(sys.argv) > 1 else "."))
