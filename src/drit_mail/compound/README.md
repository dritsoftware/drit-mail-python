# MS-CFB compound engine

`drit_mail.compound` implements a focused standard-library-only OLE Compound
File (MS-CFB) backend for the Python port. It strictly parses the CFB header,
DIFAT/FAT/MiniFAT chains, directory trees, storages, and streams, and writes
canonical v3 files with deterministic directory ordering and sector layout.
Streams below the 4096-byte cutoff use 64-byte MiniFAT sectors; larger streams
use ordinary FAT sectors.

The engine intentionally does not implement transactional/versioned storage,
property-set decoding, legacy non-Unicode directory names, damaged-file repair,
or arbitrary v4 allocation policies. Such inputs are rejected with explicit
format/chain errors rather than silently repaired. `CompoundFile.validate()`
returns structured diagnostics for the mutable in-memory directory model.
