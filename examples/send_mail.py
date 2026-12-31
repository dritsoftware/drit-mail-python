"""Send a message through an SMTP server.

    python send_mail.py smtp.example.com alice@example.com bob@example.com --user alice@example.com

The password is read from the SMTP_PASSWORD environment variable.
"""

from __future__ import annotations

import argparse
import os

from drit_mail import MimeMessage, SmtpClient, SslMode


def main(arguments: list[str] | None = None) -> None:
    parser = argparse.ArgumentParser(description="Send a test message through an SMTP server.")
    parser.add_argument("host")
    parser.add_argument("sender")
    parser.add_argument("recipient")
    parser.add_argument("--port", type=int, default=587)
    parser.add_argument("--user")
    options = parser.parse_args(arguments)

    message = MimeMessage(
        subject="Hello from drit_mail",
        sender=options.sender,
        recipients=[options.recipient],
        text_body="It works.",
    )
    # STARTTLS fails when the server does not offer it: the password is never sent in clear text.
    with SmtpClient(
        options.host,
        options.port,
        ssl_mode=SslMode.STARTTLS,
        user=options.user,
        password=os.environ.get("SMTP_PASSWORD"),
    ) as client:
        client.send_message(message)
    print("sent")


if __name__ == "__main__":
    main()
