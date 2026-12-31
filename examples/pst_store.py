"""Create a PST store with a folder and a message, save it, and read it back.

PST writing is experimental: the files have not been verified with Outlook. Keep your originals.
"""

from __future__ import annotations

import sys
from pathlib import Path

from drit_mail import PstFile, PstMessage


def main(out: Path) -> None:
    store = PstFile.create()
    projects = store.add_folder("Projects", store.find_folder("Inbox"))
    store.add_message(PstMessage(subject="Kick-off", body="Monday at nine."), projects)
    store.save(out / "mail.pst")

    loaded = PstFile.load(out / "mail.pst")
    for message in loaded.iter_messages():
        print(message.subject)


if __name__ == "__main__":
    main(Path(sys.argv[1] if len(sys.argv) > 1 else "."))
