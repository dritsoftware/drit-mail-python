"""Calendar and task fields are stored as Outlook's named properties, not under private property ids."""

from __future__ import annotations

import uuid
from datetime import UTC, datetime

from drit_mail.calendar.recurrence import RecurrencePattern, RecurrenceRule, TimeZoneDefinition
from drit_mail.mapi import MapiAppointment, MapiTask, catalog
from drit_mail.mapi.property import PropertyTag
from drit_mail.pst import PstFile
from drit_mail.pst.real import PstMessageStoreWriter

START = datetime(2025, 6, 2, 10)
APPOINTMENT_SET = uuid.UUID("00062002-0000-0000-c000-000000000046")
TASK_SET = uuid.UUID("00062003-0000-0000-c000-000000000046")


def _store() -> bytes:
    appointment = MapiAppointment()
    appointment.subject = "Review"
    appointment.start = START
    appointment.end = datetime(2025, 6, 2, 11)
    appointment.location = "Room 1"
    appointment.set_recurrence(
        RecurrencePattern.from_rule(RecurrenceRule("WEEKLY", count=3), START), (), TimeZoneDefinition("UTC")
    )
    task = MapiTask()
    task.subject = "Write"
    task.start_date = START
    task.set_recurrence(RecurrencePattern.from_rule(RecurrenceRule("DAILY", count=2), START))
    store = PstFile()
    store.add_message(appointment)
    store.add_message(task)
    return store.to_bytes()


def _named_ids(raw: bytes) -> dict[tuple[uuid.UUID, int], int]:
    named = PstFile.load(raw)._real_store.named_properties
    return {(uuid.UUID(entry.property_set), entry.name): property_id for entry, property_id in named.items()}


def test_name_id_map_holds_the_outlook_ids_of_the_calendar_and_task_fields() -> None:
    ids = _named_ids(_store())
    for name in ("AppointmentStartWhole", "AppointmentEndWhole", "Location", "AppointmentRecur"):
        guid, lid = catalog.LID_IDS[name]
        assert uuid.UUID(guid) == APPOINTMENT_SET
        assert ids[(APPOINTMENT_SET, lid)] >= 0x8000
    for name in ("TaskStartDate", "TaskRecurrence"):
        guid, lid = catalog.LID_IDS[name]
        assert uuid.UUID(guid) == TASK_SET
        assert ids[(TASK_SET, lid)] >= 0x8000


def test_calendar_and_task_values_come_back_under_their_model_names() -> None:
    restored = PstFile.load(_store())
    appointment, task = _first_two(restored)
    assert appointment.location == "Room 1"
    assert appointment.start == START.replace(tzinfo=UTC)
    assert appointment.recurrence_pattern.to_rule().count == 3
    assert task.start_date == START.replace(tzinfo=UTC)
    assert task.recurrence_pattern.to_rule().count == 2


def test_a_second_write_of_a_read_store_keeps_the_same_ids_for_the_fields() -> None:
    first = _store()
    again = PstFile.load(first).to_bytes()
    assert _named_ids(again) == _named_ids(first)


def _first_two(store: PstFile) -> list:
    messages = list(store.messages)
    assert len(messages) == 2
    return messages


def _legacy_store(properties: dict) -> PstFile:
    from drit_mail.pst import PstMessage

    message = PstMessage("Old", "body")
    for (property_id, property_type), value in properties.items():
        message.properties[PropertyTag(property_id, property_type)] = value
    store = PstFile()
    store.add_folder("Calendar").add_message(message)
    # the first layout of this library (a private schema marker in every node), which no longer is written
    return PstFile.load(PstMessageStoreWriter.from_model(store.root).to_bytes())


def test_fields_written_under_the_old_private_ids_are_still_read_and_saved_as_named_properties() -> None:
    from drit_mail.mapi.enums import PropertyType

    restored = _legacy_store(
        {
            (0x7001, PropertyType.TIME): START.replace(tzinfo=UTC),
            (0x7003, PropertyType.STRING): "Room 1",
            (0x7007, PropertyType.INTEGER32): 2,
        }
    )
    message = restored.root.subfolders[0].messages[0]
    assert message.properties["Location"] == "Room 1"
    assert message.properties["AppointmentStartWhole"] == START.replace(tzinfo=UTC)
    assert message.properties["BusyStatus"] == 2
    migrated = _named_ids(restored.to_bytes())
    assert (APPOINTMENT_SET, catalog.LID_IDS["Location"][1]) in migrated


def test_a_view_descriptor_version_is_not_taken_for_a_busy_status() -> None:
    from drit_mail.mapi.enums import PropertyType

    restored = _legacy_store(
        {
            (0x7006, PropertyType.STRING): "By date",
            (0x7007, PropertyType.INTEGER32): 8,
        }
    )
    properties = restored.root.subfolders[0].messages[0].properties
    assert properties["ViewDescriptorVersion"] == 8
    assert "BusyStatus" not in properties
