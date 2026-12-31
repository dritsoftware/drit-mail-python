# Security Policy

## Reporting a vulnerability

Please **do not** open a public issue. Email **security@dritsoftware.com** with a description of the problem and, if you can,
a proof of concept. You will receive an acknowledgment within 48 hours. Give us a reasonable time to fix it before you
disclose it.

## In scope

- Crashes, hangs or unbounded memory use caused by a crafted file (MSG, PST, MIME, mbox, TNEF, iCalendar, vCard, RTF).
- Flaws in the S/MIME, DKIM, CMS or X.509 handling.
- TLS or authentication weaknesses in the SMTP, IMAP and POP3 clients.
- Command or header injection, and writing files outside the folder the caller named.

Vulnerabilities in the `cryptography` package should be reported to that project.

## Supported versions

Only the latest release receives security fixes.
