# Getting started

## Install

```bash
pip install drit-mail
```

Python 3.11 or newer is needed. The import name is `drit_mail`.

The package is typed (it ships `py.typed`), so editors and type checkers know the signatures.

## The idea

A message is the same object wherever it is stored. `MsgMapiMessage` reads and writes a MSG file, `PstFile` holds the
messages of a store, and `MailFile` converts between MSG, EML, mbox and TNEF.

| Task | Start with |
| --- | --- |
| Load or save one message | `drit_mail.MailFile` |
| Work with Outlook properties | `drit_mail.MsgMapiMessage`, `drit_mail.mapi` |
| Outlook data files | `drit_mail.PstFile` |
| MIME messages and mbox | `drit_mail.MimeMessage`, `drit_mail.mbox` |
| Calendars and contacts | `drit_mail.Calendar`, `drit_mail.VCard` |
| Send and receive | `drit_mail.SmtpClient`, `drit_mail.ImapClient`, `drit_mail.Pop3Client` |
| Sign and encrypt | `drit_mail.smime`, `drit_mail.dkim` |

## Errors

Every error the library raises on purpose derives from `drit_mail.DritMailError`, so one `except` clause catches what a
damaged file or a refusing server can cause. Errors in your own arguments are the usual `ValueError` and `TypeError`.
