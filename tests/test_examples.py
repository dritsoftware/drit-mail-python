"""Every example in ``examples/`` runs, so the code we show stays true."""

from __future__ import annotations

import runpy
from pathlib import Path

import pytest

EXAMPLES = Path(__file__).resolve().parents[1] / "examples"

EXPECTED = {
    "calendar_and_contacts.py": ["2027-01-25T09:00:00+00:00", "Bob Stone"],
    "convert_formats.py": ["Lunch on Friday", "messages in the mbox: 2"],
    "create_message.py": ["Quarterly report -> ['bob@example.com']", "report.csv"],
    "pst_store.py": ["Kick-off"],
    "sign_and_encrypt.py": ["S/MIME signature valid: True", "decrypted: True", "DKIM signature valid: True"],
}


def test_every_example_is_covered() -> None:
    # send_mail.py needs a server; its command line is checked below
    assert sorted(path.name for path in EXAMPLES.glob("*.py")) == sorted([*EXPECTED, "send_mail.py"])


@pytest.mark.parametrize("name", sorted(EXPECTED))
def test_example_runs(name: str, tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    runpy.run_path(str(EXAMPLES / name))["main"](tmp_path)
    output = capsys.readouterr().out
    assert [line for line in EXPECTED[name] if line not in output] == []


def test_send_mail_explains_its_arguments(capsys: pytest.CaptureFixture[str]) -> None:
    with pytest.raises(SystemExit) as exit_info:
        runpy.run_path(str(EXAMPLES / "send_mail.py"))["main"](["--help"])
    assert exit_info.value.code == 0
    assert "SMTP" in capsys.readouterr().out
