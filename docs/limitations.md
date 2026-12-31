# Limitations

## PST files

- Writing is experimental: the files are read back by this library and by independent readers, but have not been verified
  with Outlook. Keep your originals.
- Rewriting a store does not keep Outlook search folders.
- A store is held in memory, which takes a few times the file size.

## Protocol clients

The clients are tested against scripted and local servers, not against the large hosted mail services.
