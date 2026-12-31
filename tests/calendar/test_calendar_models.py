from __future__ import annotations

from datetime import datetime, timedelta

import pytest

from drit_mail.calendar import (
    Calendar,
    CalendarEvent,
    RecurrenceEvaluator,
    RecurrenceException,
    RecurrencePattern,
    RecurrenceRule,
    TimeZoneDefinition,
    UnsupportedRecurrenceError,
    WeekDay,
    event_to_appointment,
    todo_to_task,
)
from drit_mail.mapi import MapiAppointment, MapiTask
from drit_mail.pst import PstAppointment, PstFile, PstTask

START = datetime(2026, 1, 1, 9, 30)


def test_daily_weekly_monthly_and_yearly_evaluation() -> None:
    assert RecurrenceEvaluator(RecurrenceRule("DAILY", count=3)).evaluate(START) == [
        START,
        START + timedelta(days=1),
        START + timedelta(days=2),
    ]
    weekly = RecurrenceRule("WEEKLY", by_days=("MO", "WE"), count=3)
    assert [value.weekday() for value in RecurrenceEvaluator(weekly).evaluate(START)] == [0, 2, 0]
    monthly = RecurrenceRule("MONTHLY", by_month_days=(15,), count=2)
    assert [value.day for value in RecurrenceEvaluator(monthly).evaluate(START)] == [15, 15]
    yearly = RecurrenceRule("YEARLY", by_months=(1,), by_month_days=(1,), count=2)
    assert [value.year for value in RecurrenceEvaluator(yearly).evaluate(START)] == [2026, 2027]


def test_ordinal_weekday_and_exception() -> None:
    rule = RecurrenceRule("MONTHLY", by_days=(WeekDay.parse("-1FR"),), count=2)
    values = RecurrenceEvaluator(rule).evaluate(START)
    assert [(value.month, value.day) for value in values] == [(1, 30), (2, 27)]
    exception = RecurrenceException(values[0], deleted=True)
    assert RecurrenceEvaluator(rule).evaluate(START, exceptions=[exception]) == [values[1]]


def test_mapi_pattern_and_timezone_binary_round_trip() -> None:
    pattern = RecurrencePattern.from_rule(RecurrenceRule("WEEKLY", by_days=("MO", "WE"), count=4), START)
    restored = RecurrencePattern.from_bytes(pattern.to_bytes())
    assert restored.to_rule().to_ical() == "FREQ=WEEKLY;COUNT=4;BYDAY=MO,WE"
    timezone = TimeZoneDefinition("Europe/Budapest", 60, 120)
    assert TimeZoneDefinition.from_bytes(timezone.to_bytes()) == timezone


def test_mapi_appointment_and_task_persistence_round_trip() -> None:
    appointment = MapiAppointment()
    appointment.start = START
    appointment.subject = "Review"
    appointment.set_recurrence(
        RecurrencePattern.from_rule(RecurrenceRule("DAILY", count=2), START), (), TimeZoneDefinition("UTC")
    )
    task = MapiTask()
    task.start_date = START
    task.set_recurrence(RecurrencePattern.from_rule(RecurrenceRule("WEEKLY", count=2), START))
    store = PstFile()
    store.add_message(appointment)
    store.add_message(task)
    restored = PstFile.load(store.to_bytes()).messages
    assert isinstance(restored[0], PstAppointment)
    assert isinstance(restored[1], PstTask)
    assert restored[0].recurrence_pattern.to_rule().count == 2
    assert restored[1].recurrence_pattern.to_rule().frequency.value == "WEEKLY"


def test_ics_event_mapping_and_round_trip() -> None:
    exception = RecurrenceException(START + timedelta(days=1), START + timedelta(days=1, hours=2), subject="Moved")
    event = CalendarEvent(
        start=START,
        end=START + timedelta(hours=1),
        summary="Review",
        location="Room 1",
        recurrence_rule=RecurrenceRule("DAILY", count=2),
        exceptions=[exception],
    )
    parsed = Calendar.from_ical(Calendar(events=[event]).to_ical()).events[0]
    assert parsed.summary == "Review"
    assert parsed.recurrence_rule is not None
    assert parsed.exceptions[0].modified_start == exception.modified_start
    appointment = event_to_appointment(parsed)
    assert appointment.subject == "Review"
    assert appointment.recurrence_pattern is not None


def test_task_mapping_and_explicit_complex_limitation() -> None:
    from drit_mail.calendar import Todo

    task = MapiTask()
    task.subject = "Task"
    task.start_date = START
    todo = Todo(start=START, summary="Task", recurrence_rule=RecurrenceRule("DAILY", count=2))
    restored = todo_to_task(todo, task)
    assert restored.subject == "Task"
    with pytest.raises(UnsupportedRecurrenceError):
        RecurrenceEvaluator(RecurrenceRule("DAILY", by_week_numbers=(1,))).evaluate(START)
