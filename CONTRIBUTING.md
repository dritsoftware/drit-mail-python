# Contributing to DRIT.Mail for Python

## Development model

The library is developed internally in Azure DevOps. This GitHub repository is a mirror that is updated at each release.
Issues and pull requests are welcome here; an accepted change is applied to the internal repository and appears with the
next release.

## Reporting a bug

Open an issue with a short code example and what you expected. If a file is needed to reproduce it, attach the smallest one
you can, and check first that it contains no private data: mail files often hold much more than they show.

## Changing code

```bash
python -m venv .venv
. .venv/bin/activate          # Windows: .venv\Scripts\activate
pip install -e ".[dev]"
python -m pytest
```

- Add or update a test for the change.
- Keep public names PEP 8 (`tests/api` checks it).
- Keep examples runnable (`tests/test_examples.py` runs them).

By contributing you agree that your contribution is licensed under the [MIT License](LICENSE).
