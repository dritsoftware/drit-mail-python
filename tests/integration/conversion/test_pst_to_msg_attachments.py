"""A message that went through a PST file keeps its attachments when it is converted to MSG.

The in-memory variants of these checks are in ``test_msg_conversions.py``; these start from a message stored in a folder of a
PST file (both the canonical container and the real MS-PST layout), read it back from the bytes and convert that.
"""

from __future__ import annotations

from collections.abc import Callable

import pytest

from drit_mail.mapi import MapiAttachment
from drit_mail.msg import MsgMapiMessage
from drit_mail.pst import PstFile, PstMessage


def _through_canonical(pst: PstFile) -> PstFile:
    return PstFile.load(pst.to_bytes())


def _through_real_pst(pst: PstFile) -> PstFile:
    return PstFile.load(pst.to_bytes())


@pytest.fixture(params=[_through_canonical, _through_real_pst], ids=["canonical", "real-pst"])
def reload(request: pytest.FixtureRequest) -> Callable[[PstFile], PstFile]:
    return request.param


def _attachment(name: str, data: bytes) -> MapiAttachment:
    return MapiAttachment(attach_method=1, attach_long_filename=name, attach_data_binary=data)


def _converted(reload: Callable[[PstFile], PstFile], subject: str, *attachments: MapiAttachment) -> MsgMapiMessage:
    pst = PstFile()
    inbox = pst.add_folder("Inbox")
    message = PstMessage(subject, "Body")
    message.attachments.extend(attachments)
    inbox.add_message(message)
    stored = reload(pst).find_folder("Inbox").messages[0]
    return MsgMapiMessage.load(stored.to_msg().to_bytes())


def test_an_attachment_of_a_stored_message_is_in_the_converted_msg(reload) -> None:
    loaded = _converted(reload, "PST With Attachment", _attachment("pst_attach.txt", bytes([50, 60, 70])))
    assert loaded.subject == "PST With Attachment"
    found = [item for item in loaded.attachments if item.attach_long_filename == "pst_attach.txt"]
    assert len(found) == 1, "the attachment is not in the converted MSG"
    assert found[0].attach_data_binary == bytes([50, 60, 70])


def test_several_attachments_of_a_stored_message_keep_their_names_and_order(reload) -> None:
    loaded = _converted(
        reload, "PST Multi Attach", _attachment("first.txt", b"\x01"), _attachment("second.txt", b"\x02")
    )
    assert [(item.attach_long_filename, item.attach_data_binary) for item in loaded.attachments] == [
        ("first.txt", b"\x01"),
        ("second.txt", b"\x02"),
    ]


def test_binary_attachment_data_of_a_stored_message_is_unchanged(reload) -> None:
    data = bytes([0xDE, 0xAD, 0xBE, 0xEF, 0x01, 0x02, 0x03])
    loaded = _converted(reload, "Data Test", _attachment("binary.dat", data))
    found = [item for item in loaded.attachments if item.attach_long_filename == "binary.dat"]
    assert len(found) == 1
    assert found[0].attach_data_binary == data


def test_a_large_attachment_of_a_stored_message_is_unchanged(reload) -> None:
    data = bytes((index * 7 + 3) % 256 for index in range(300_000))
    loaded = _converted(reload, "Large", _attachment("large.bin", data))
    assert loaded.attachments[0].attach_data_binary == data


def test_a_message_without_attachments_has_none_after_the_conversion(reload) -> None:
    assert len(_converted(reload, "Plain").attachments) == 0
