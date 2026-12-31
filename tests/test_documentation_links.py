"""The links to the published documentation point at pages that the documentation build makes."""

from __future__ import annotations

import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SITE = "https://www.dritsoftware.com/docs/pymail/"


def test_every_documentation_link_has_a_source_page() -> None:
    texts = [(ROOT / name).read_text(encoding="utf-8") for name in ("README.md", "pyproject.toml")]
    pages = {link for text in texts for link in re.findall(re.escape(SITE) + r"([\w./-]*\.html)", text)}
    generated = {"api/index.html"}  # written by sphinx-autoapi
    assert pages, "the README links to the documentation"
    assert sorted(page for page in pages - generated if not (ROOT / "docs" / page).with_suffix(".md").is_file()) == []
