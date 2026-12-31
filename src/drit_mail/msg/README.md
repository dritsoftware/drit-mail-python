# MSG/OFT backend

`drit_mail.msg` writes deterministic, compound-file-backed MSG files and loads
simple MSG/OFT items without Outlook. It covers MAPI property streams, Unicode
strings, binary values, recipients, by-value attachments, and nested embedded
messages. OFT is handled as an MSG-compatible compound document; no template
metadata or Outlook form execution is implied.

The backend intentionally does **not** implement PST, RTF compression, rich
Outlook named-property semantics beyond the `__nameid_version1.0` mapping, or
the full set of multi-valued/object property encodings. Unsupported and
malformed structures fail closed with `MsgParseError` or
`MsgUnsupportedFormatError` rather than being silently guessed.
