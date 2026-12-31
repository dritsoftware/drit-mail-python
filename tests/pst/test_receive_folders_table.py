"""The receive-folders table says which folder takes the incoming messages of each class."""

from __future__ import annotations

import pytest

from drit_mail.pst import PstFile, PstFormat, PstMessage
from drit_mail.pst.real import PstMessageStoreWriter

_RECEIVE_FOLDER_TABLE = 0x62B
_ROOT_FOLDER = 0x122
_FOLDER_COLUMN = 0x6605


def _rows(raw: bytes) -> list[tuple[int, int, str, int]]:
    """``(row id, row version, message class, folder node id)`` of the table."""
    store = PstMessageStoreWriter.from_bytes(raw)
    entry = next(item for item in store.writer.nbt_entries if item.nid == _RECEIVE_FOLDER_TABLE)
    table = store._read_spec_table_of(entry)
    return [
        (
            row.row_id,
            row.row_version,
            row.properties["MessageClass"],
            next(value for key, value in row.properties.items() if getattr(key, "property_id", 0) == _FOLDER_COLUMN),
        )
        for row in table.rows
    ]


def _store(variant: PstFormat, folder_name: str) -> tuple[bytes, int]:
    store = PstFile(format=variant)
    folder = store.add_folder(folder_name)
    folder.add_message(PstMessage("a", "b"))
    raw = store.to_bytes()
    loaded = PstMessageStoreWriter.from_bytes(raw)
    return raw, loaded.folder_nids[id(loaded.root.subfolders[0])]


@pytest.mark.parametrize("variant", list(PstFormat))
def test_a_store_without_an_inbox_has_one_default_row_that_points_at_the_root_folder(variant: PstFormat) -> None:
    raw, _ = _store(variant, "Archive")

    assert _rows(raw) == [(1, 2, "", _ROOT_FOLDER)]


@pytest.mark.parametrize("variant", list(PstFormat))
def test_a_store_with_an_inbox_delivers_messages_and_reports_to_it_and_keeps_ipc_at_the_root(
    variant: PstFormat,
) -> None:
    raw, inbox = _store(variant, "Inbox")

    assert _rows(raw) == [
        (1, 2, "", inbox),
        (2, 3, "IPM", inbox),
        (3, 4, "Report.IPM", inbox),
        (4, 5, "IPC", _ROOT_FOLDER),
    ]


def test_the_inbox_is_found_whatever_the_case_of_its_name() -> None:
    raw, inbox = _store(PstFormat.UNICODE, "INBOX")

    assert _rows(raw)[0] == (1, 2, "", inbox)
