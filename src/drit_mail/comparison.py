"""Message comparison and search helpers for the public MailFile facade."""

from __future__ import annotations

from dataclasses import dataclass

from drit_mail.mapi import MapiMessage
from drit_mail.msg import MsgMapiMessage


@dataclass(frozen=True)
class MailComparisonResult:
    are_equal: bool
    differences: tuple[str, ...] = ()


class MailMessageComparer:
    def compare(self, first: MapiMessage, second: MapiMessage) -> MailComparisonResult:
        differences: list[str] = []
        if getattr(first, "subject", None) != getattr(second, "subject", None):
            differences.append("Subject differs")
        if getattr(first, "body", None) != getattr(second, "body", None):
            differences.append("Body differs")
        if len(first.attachments) != len(second.attachments):
            differences.append("Attachment count differs")
        return MailComparisonResult(not differences, tuple(differences))


@dataclass
class MailSearchCriteria:
    subject_contains: str | None = None
    has_attachments: bool | None = None


class MailSearcher:
    @staticmethod
    def search(source: str, criteria: MailSearchCriteria) -> list[MsgMapiMessage]:
        message = MsgMapiMessage.load(source)
        if criteria.subject_contains is not None and criteria.subject_contains not in (message.subject or ""):
            return []
        if criteria.has_attachments is not None and bool(message.attachments) != criteria.has_attachments:
            return []
        return [message]


__all__ = [
    "MailComparisonResult",
    "MailMessageComparer",
    "MailSearchCriteria",
    "MailSearcher",
]
