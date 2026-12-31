"""Minimal HTML rendering for supported MAPI messages."""

from __future__ import annotations

import html
from typing import TextIO


def render_message(message: object) -> str:
    subject = html.escape(str(getattr(message, "subject", "") or ""))
    sender = html.escape(str(getattr(message, "sender_email_address", "") or ""))
    recipients = getattr(message, "recipients", ()) or ()
    to_values = ", ".join(str(getattr(item, "email_address", "") or "") for item in recipients)
    metadata = "".join(
        f"<div><strong>{name}:</strong> {value}</div>"
        for name, value in (("From", sender), ("To", html.escape(to_values)))
        if value
    )
    body = getattr(message, "html_body", None) or html.escape(str(getattr(message, "body", "") or "")).replace(
        "\n", "<br>\n"
    )
    return (
        '<!doctype html><html><head><meta charset="utf-8">'
        f"<title>{subject}</title></head><body>{metadata}{body}</body></html>"
    )


def save_html(message: object, target: str | TextIO) -> str | None:
    content = render_message(message)
    if isinstance(target, str):
        with open(target, "w", encoding="utf-8") as stream:
            stream.write(content)
        return None
    target.write(content)
    return content


__all__ = ["render_message", "save_html"]
