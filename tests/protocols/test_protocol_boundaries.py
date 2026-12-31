from __future__ import annotations

import unittest

from drit_mail import MailFile, MsgMapiMessage
from drit_mail._dns import DnsClient, DnsTxtRecord


def _eml(subject: str, body: str = "Body") -> bytes:
    message = MsgMapiMessage()
    message.subject = subject
    message.body = body
    message.sender_email_address = "from@example.test"
    return MailFile.save(message, format="eml") or b""


class _Fetcher:
    """Stands in for a connected client: ``MailFile.receive_imap`` and ``receive_pop3`` only fetch from it."""

    def __init__(self, *messages: bytes) -> None:
        self.messages = list(messages)

    def fetch(self, message_set: object = None) -> list[bytes] | bytes:
        return self.messages[message_set - 1] if isinstance(message_set, int) else self.messages

    def receive(self, number: int) -> list[bytes]:
        return [self.messages[number - 1]]

    def receive_all(self) -> list[bytes]:
        return self.messages


class ReceiveBoundaryTests(unittest.TestCase):
    def test_receives_mailfile_messages_from_imap(self) -> None:
        messages = MailFile.receive_imap(_Fetcher(_eml("One"), _eml("Two")))
        self.assertEqual(["One", "Two"], [item.subject for item in messages])

    def test_slow_imap_server_timeout_is_reported(self) -> None:
        class SlowClient:
            def fetch(self, _message_set: object) -> list[bytes]:
                raise TimeoutError("IMAP server timed out")

        with self.assertRaises(TimeoutError):
            MailFile.receive_imap(SlowClient())

    def test_receives_all_mailfile_messages_from_pop3(self) -> None:
        messages = MailFile.receive_pop3(_Fetcher(_eml("One"), _eml("Two")))
        self.assertEqual(["One", "Two"], [item.subject for item in messages])

    def test_receives_one_mailfile_message_from_pop3(self) -> None:
        messages = MailFile.receive_pop3(_Fetcher(_eml("One"), _eml("Two")), 2)
        self.assertEqual(["Two"], [item.subject for item in messages])


class DnsTxtResolutionBoundaryTests(unittest.TestCase):
    def test_fails_over_to_next_nameserver(self) -> None:
        calls: list[str | None] = []

        def resolver(name: str, record_type: str, nameserver: str | None):
            calls.append(nameserver)
            if nameserver == "192.0.2.1":
                raise OSError("unavailable")
            return [DnsTxtRecord(name, "v=DKIM1; p=abc")]

        client = DnsClient(resolver)
        with self.assertRaises(OSError):
            client.resolve_txt("selector._domainkey.example.test", nameserver="192.0.2.1")
        self.assertEqual(["192.0.2.1"], calls)
        self.assertEqual(
            "v=DKIM1; p=abc",
            client.resolve_txt("selector._domainkey.example.test", nameserver="192.0.2.2")[0].text,
        )

    def test_nonexistent_domain_returns_empty_with_default_resolver(self) -> None:
        client = DnsClient(lambda *_: [])
        self.assertEqual([], client.resolve_txt("nonexistent.example.test"))

    def test_resolves_real_dkim_record_shape(self) -> None:
        client = DnsClient(lambda *_: [DnsTxtRecord("selector._domainkey.example.test", "v=DKIM1; k=rsa; p=public")])
        record = client.resolve_txt("selector._domainkey.example.test")[0]
        self.assertIn("v=DKIM1", record.text)
        self.assertIn("p=public", record.text)

    def test_resolves_txt_record_using_explicit_nameserver(self) -> None:
        observed: list[str | None] = []

        def resolver(name: str, record_type: str, nameserver: str | None):
            observed.append(nameserver)
            return ["v=spf1 -all"]

        client = DnsClient(resolver)
        result = client.resolve_txt("example.test", nameserver="203.0.113.53")
        self.assertEqual("v=spf1 -all", result[0].text)
        self.assertEqual(["203.0.113.53"], observed)


class QuickStartMailBehaviorTests(unittest.TestCase):
    def test_creates_saves_and_reloads_message(self) -> None:
        message = MsgMapiMessage()
        message.subject = "Quick start"
        message.body = "Hello"
        raw = message.to_bytes()
        restored = MsgMapiMessage.load(raw)
        self.assertEqual(("Quick start", "Hello"), (restored.subject, restored.body))
