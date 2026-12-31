# DRIT.Mail for Python

[**Documentation**](https://www.dritsoftware.com/docs/pymail/) · [Getting started](https://www.dritsoftware.com/docs/pymail/getting-started.html) ·
[Examples](https://www.dritsoftware.com/docs/pymail/examples/index.html) · [API reference](https://www.dritsoftware.com/docs/pymail/api/index.html)

Read, write and convert **MSG, PST, EML, mbox, TNEF, iCalendar and vCard** files, and send and receive mail with **SMTP,
IMAP and POP3**, with **S/MIME** and **DKIM**. Written in pure Python; no Outlook needed. The main dependency is
[cryptography](https://cryptography.io/).

```bash
pip install drit-mail
```

Python 3.11 or newer. The import name is `drit_mail`. On Windows the `tzdata` package is installed too, because Windows
has no time zone database that Python can use.

## Create a message

```python
from drit_mail import MailFile, MsgMapiMessage
from drit_mail.mapi import MapiAttachment, MapiRecipient, RecipientType

message = MsgMapiMessage(
    subject="Quarterly report",
    body="The report is attached.",
    sender_email_address="alice@example.com",
)
message.add_recipient(MapiRecipient("bob@example.com", "Bob", RecipientType.PRIMARY_RECIPIENT))
message.add_attachment(MapiAttachment(attach_long_filename="report.csv", attach_data_binary=b"quarter,total\r\nQ4,42\r\n"))

MailFile.save(message, "report.msg", format="msg")   # for Outlook
MailFile.save(message, "report.eml", format="eml")   # RFC 5322
```

## Convert

```python
from drit_mail import MailFile

message = MailFile.load("lunch.msg")
MailFile.save(message, "lunch.eml", format="eml")
```

## Read a PST or OST file

```python
from drit_mail import PstFile

for message in PstFile.load("mail.pst").iter_messages():
    print(message.subject)
```

## Send mail

```python
from drit_mail import MimeMessage, SmtpClient, SslMode

message = MimeMessage(subject="Hello", sender="alice@example.com", recipients=["bob@example.com"], text_body="It works.")
with SmtpClient("smtp.example.com", 587, ssl_mode=SslMode.STARTTLS, user="alice@example.com", password=password) as client:
    client.send_message(message)
```

## Examples

- [Create a message](https://www.dritsoftware.com/docs/pymail/examples/create-message.html)
- [Convert between EML, MSG and mbox](https://www.dritsoftware.com/docs/pymail/examples/convert-formats.html)
- [Build a PST store](https://www.dritsoftware.com/docs/pymail/examples/pst-store.html)
- [Calendars and contacts](https://www.dritsoftware.com/docs/pymail/examples/calendar-and-contacts.html)
- [S/MIME and DKIM](https://www.dritsoftware.com/docs/pymail/examples/sign-and-encrypt.html)
- [Send mail](https://www.dritsoftware.com/docs/pymail/examples/send-mail.html)

The same programs are in [examples/](https://github.com/dritsoftware/DRIT.Mail.Python/tree/main/examples).

## Limitations

- **Writing PST files is experimental.** The files are read back by this library and by independent readers, but have not
  been verified with Outlook. Keep your originals. Rewriting a store does not keep Outlook search folders.
- A PST or OST file is held in memory, which takes a few times the file size.
- The protocol clients are tested against scripted and local servers, not against the large hosted mail services.
- The API may still change in a minor release while the library is new; changes are listed in the changelog.

See [limitations](https://www.dritsoftware.com/docs/pymail/limitations.html) in the documentation.

## License

[MIT](https://github.com/dritsoftware/DRIT.Mail.Python/blob/main/LICENSE). See also the
[security policy](https://github.com/dritsoftware/DRIT.Mail.Python/blob/main/SECURITY.md) and
[how to contribute](https://github.com/dritsoftware/DRIT.Mail.Python/blob/main/CONTRIBUTING.md).

DRIT.Mail is also available for .NET: [product page](https://www.dritsoftware.com/drit-mail/),
[documentation](https://www.dritsoftware.com/docs/netmail/), [source](https://github.com/dritsoftware/DRIT.Mail).
