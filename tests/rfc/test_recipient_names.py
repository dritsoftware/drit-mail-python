"""Recipient display names survive MIME and MAPI."""

from __future__ import annotations

import pytest

from drit_mail import MailFile, MimeMessage, MsgMapiMessage
from drit_mail.mapi import MapiRecipient, RecipientType


@pytest.mark.parametrize("name", ["Bob Stone", "Stone, Bob", "Németh Ágnes", 'Bob "B" Stone'])
def test_a_display_name_survives_eml(name: str) -> None:
    message = MsgMapiMessage(subject="s", body="b", sender_email_address="a@example.com")
    message.add_recipient(MapiRecipient("bob@example.com", name, RecipientType.PRIMARY_RECIPIENT))
    loaded = MailFile.load(MailFile.save(message, format="eml"), format="eml")
    assert [(r.display_name, r.email_address) for r in loaded.recipients] == [(name, "bob@example.com")]


def test_a_recipient_without_a_name_is_written_as_the_bare_address() -> None:
    message = MimeMessage(sender="a@example.com", recipients=["bob@example.com"])
    assert b"To: bob@example.com\r\n" in message.to_bytes()
    assert MimeMessage.parse(message.to_bytes()).recipient_names == {}
