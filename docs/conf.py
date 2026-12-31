"""Sphinx configuration. Build with: sphinx-build -W docs docs/_build/html"""

from glob import escape
from pathlib import Path

package_dir = Path(__file__).resolve().parents[1] / "src" / "drit_mail"
version_file = package_dir / "_version.py"

project = "DRIT.Mail for Python"
author = "DR-IT Ltd."
copyright = "2026, DR-IT Ltd."
release = version = version_file.read_text(encoding="utf-8").split('"')[1]

extensions = ["myst_parser", "autoapi.extension", "sphinx.ext.intersphinx", "sphinx_sitemap"]
html_theme = "furo"
html_title = f"{project} {release}"
# The pages are published here: canonical links and sitemap.xml point to it.
html_baseurl = "https://www.dritsoftware.com/docs/pymail/"
sitemap_url_scheme = "{link}"
html_theme_options = {
    "source_repository": "https://github.com/dritsoftware/drit-mail-python/",
    "source_branch": "main",
    "source_directory": "docs/",
}
exclude_patterns = ["_build"]

autoapi_dirs = ["../src/drit_mail"]
autoapi_python_class_content = "both"
autoapi_member_order = "groupwise"
autoapi_options = ["members", "show-inheritance", "show-module-summary", "imported-members"]
# Private sub-packages and modules. The patterns match whole paths and "*" crosses "/", so they start at the package:
# "*/_*/*" would hide everything in a checkout under a folder such as "_work".
root = escape(package_dir.as_posix())
autoapi_ignore = [f"{root}/_*/*", f"{root}/*/_*/*", f"{root}/_[!_]*.py", f"{root}/*/_[!_]*.py"]
autoapi_keep_files = False
autoapi_root = "api"

intersphinx_mapping = {
    "python": ("https://docs.python.org/3", None),
    "cryptography": ("https://cryptography.io/en/latest/", None),
}

# The public modules re-export a few names from private ones; autoapi does not read those.
# ref.python: a name that a package re-exports has two addresses, and either is right.
suppress_warnings = ["autoapi.python_import_resolution", "ref.python"]
