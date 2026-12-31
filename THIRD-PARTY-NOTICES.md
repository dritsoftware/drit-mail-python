# Third-party notices

DRIT.Mail for Python contains no third-party source code. It depends on these packages at run time, which are installed
separately and not redistributed here:

- [cryptography](https://github.com/pyca/cryptography) (Apache License 2.0 or BSD 3-Clause)
- [tzdata](https://github.com/python/tzdata) (Apache License 2.0), on Windows only

## Test data

The files in `tests/fixtures/pst_samples/` are sample data from the Microsoft Open Specification
[[MS-PST]: Outlook Personal Folders (.pst) File Format](https://learn.microsoft.com/openspecs/office_file_formats/ms-pst/),
© Microsoft Corporation, reproduced to test the implementation of that specification.
