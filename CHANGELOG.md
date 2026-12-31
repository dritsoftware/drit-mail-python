# Changelog

Versions are calendar versions (`year.month.patch`), in step with the .NET DRIT.Mail library.

## 26.12.0 (2026-12-31)

First public release.

- Typed: the package ships `py.typed` and is checked with `mypy --strict`.
- MSG and OFT: read and write messages, appointments, contacts and tasks.
- EML / MIME, mbox and TNEF (`winmail.dat`): read, write and convert.
- PST and OST: read. Writing PST files is experimental.
- iCalendar and vCard, including recurrence.
- SMTP, IMAP and POP3 clients with TLS, SASL (including OAuth 2) and proxies.
- S/MIME signing, verification, encryption and decryption; DKIM signing and verification.
