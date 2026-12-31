"""TNEF streams as Outlook and Exchange write them (sizes of attributes that differ from a naive reading)."""

from __future__ import annotations

import struct
import uuid
from datetime import datetime

from drit_mail.calendar.recurrence import AppointmentRecurrencePattern, RecurrencePattern, RecurrenceRule
from drit_mail.tnef import parse_tnef

ATP_STRING, ATP_TEXT, ATP_DATE, ATP_SHORT, ATP_LONG, ATP_BYTE, ATP_WORD, ATP_DWORD = 1, 2, 3, 4, 5, 6, 7, 8
MESSAGE, ATTACHMENT = 1, 2


def _attribute(level: int, attribute_id: int, data_type: int, payload: bytes) -> bytes:
    header = struct.pack("<BII", level, (data_type << 16) | attribute_id, len(payload))
    return header + payload + struct.pack("<H", sum(payload) & 0xFFFF)


def _stream(*attributes: bytes) -> bytes:
    return struct.pack("<IH", 0x223E9F78, 1) + b"".join(attributes)


def _mapi_named_binary(lid: int, value: bytes, guid: uuid.UUID) -> bytes:
    padding = b"\0" * (-len(value) % 4)
    return (
        struct.pack("<I", 1)
        + struct.pack("<HH", 0x0102, 0x8000)
        + guid.bytes_le
        + struct.pack("<II", 0, lid)
        + struct.pack("<II", 1, len(value))
        + value
        + padding
    )


def test_oem_code_page_of_eight_bytes_priority_short_and_status_byte_are_accepted() -> None:
    stream = _stream(
        _attribute(MESSAGE, 0x9006, ATP_DWORD, struct.pack("<I", 0x10000)),
        _attribute(MESSAGE, 0x9007, ATP_WORD, struct.pack("<II", 1252, 0)),
        _attribute(MESSAGE, 0x800D, ATP_SHORT, struct.pack("<h", 2)),
        _attribute(MESSAGE, 0x8007, ATP_BYTE, b"\x20"),
        _attribute(MESSAGE, 0x8004, ATP_STRING, b"Subject text\0"),
    )
    message = parse_tnef(stream).message
    assert message.subject == "Subject text"
    assert message.priority == 2
    assert message.internet_codepage == 1252


def test_named_property_of_the_appointment_set_gets_its_model_name_and_decodes() -> None:
    start = datetime(2025, 6, 2, 10)
    pattern = RecurrencePattern.from_rule(RecurrenceRule.parse("FREQ=WEEKLY;BYDAY=MO"), start)
    blob = AppointmentRecurrencePattern.create(pattern, start, start).to_bytes()
    guid = uuid.UUID("00062002-0000-0000-c000-000000000046")
    stream = _stream(_attribute(MESSAGE, 0x9003, ATP_BYTE, _mapi_named_binary(0x8216, blob, guid)))
    message = parse_tnef(stream).message
    restored = AppointmentRecurrencePattern.from_bytes(message.get_property("AppointmentRecur"))
    assert restored.pattern.to_rule().by_days[0].weekday == 0
