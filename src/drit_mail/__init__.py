"""DRIT.Mail: read, write and convert MSG, PST, EML, mbox, TNEF, iCalendar and vCard, and send and receive mail.

The names most programs need are here; each format and protocol also has a module of its own
(``drit_mail.pst``, ``drit_mail.smtp``, ``drit_mail.smime``, ...).
"""

from ._crypto import CryptoError, X509CertificateInfo, load_certificate, load_private_key
from ._version import __version__
from .calendar import Calendar, CalendarEvent, RecurrenceEvaluator, RecurrencePattern, RecurrenceRule
from .comparison import MailComparisonResult, MailMessageComparer, MailSearchCriteria, MailSearcher
from .compound import CompoundFile
from .dkim import DkimSigner, DkimVerifier
from .errors import DritMailError
from .imap import ImapClient, ImapError
from .mailfile import MailFile
from .mbox import MboxMessageCollection
from .mime import MimeAttachment, MimeMessage
from .msg import MsgFile, MsgMapiAppointment, MsgMapiContact, MsgMapiMessage, MsgMapiTask
from .pop3 import Pop3Client, Pop3Error
from .pst import PstAppointment, PstFile, PstFolder, PstMessage, PstTask
from .smime import SMimeDecryptor, SMimeEncryptor, SMimeError, SMimeSigner, SMimeVerifier
from .smtp import SmtpClient, SmtpError
from .tnef import TnefMessage, parse_tnef
from .transport import Proxy, SslMode
from .vcard import VCard

__all__ = [
    "Calendar",
    "CalendarEvent",
    "CompoundFile",
    "CryptoError",
    "DkimSigner",
    "DkimVerifier",
    "DritMailError",
    "ImapClient",
    "ImapError",
    "MailComparisonResult",
    "MailFile",
    "MailMessageComparer",
    "MailSearchCriteria",
    "MailSearcher",
    "MboxMessageCollection",
    "MimeAttachment",
    "MimeMessage",
    "MsgFile",
    "MsgMapiAppointment",
    "MsgMapiContact",
    "MsgMapiMessage",
    "MsgMapiTask",
    "Pop3Client",
    "Pop3Error",
    "Proxy",
    "PstAppointment",
    "PstFile",
    "PstFolder",
    "PstMessage",
    "PstTask",
    "RecurrenceEvaluator",
    "RecurrencePattern",
    "RecurrenceRule",
    "SMimeDecryptor",
    "SMimeEncryptor",
    "SMimeError",
    "SMimeSigner",
    "SMimeVerifier",
    "SmtpClient",
    "SmtpError",
    "SslMode",
    "TnefMessage",
    "VCard",
    "X509CertificateInfo",
    "__version__",
    "load_certificate",
    "load_private_key",
    "parse_tnef",
]
