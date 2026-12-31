"""MS-OXOCAL recurrence and time-zone structures: bytes written by Outlook, and rule round trips."""

from __future__ import annotations

import random
import struct
from calendar import monthrange
from datetime import datetime, timedelta

import pytest

from drit_mail.calendar.recurrence import (
    AppointmentRecurrencePattern,
    RecurrenceEvaluator,
    RecurrenceException,
    RecurrencePattern,
    RecurrenceRule,
    TimeZoneDefinition,
    UnsupportedRecurrenceError,
)
from drit_mail.mapi import MapiAppointment, MapiTask
from drit_mail.msg import MsgFile

# Bytes of recurrences that Outlook wrote (dates only, no text).
DAILY_EVERY_TWO_DAYS_TEN_TIMES = bytes.fromhex(
    "043004300a2000000000a0050000400b000000000000222000000a00000000000000000000000000000020bf040d6024050d"
)
MONTHLY_LAST_DAY_FIVE_TIMES = bytes.fromhex(
    "043004300c20030000000000000001000000000000007f0000000500000022200000050000000000000000000000000000006024050d"
    "40d8070d0630000009300000e0010000fe01000000000000000000000000"
)
WEEKLY_MONDAY_WITH_CHANGED_INSTANCE = bytes.fromhex(
    "043004300b2001000000000000000100000000000000020000002120000008000000010000000300000000bbec0c60e2ec0cc009ed0c"
    "01000000600fed0ca093ec0c40a7ed0c0630000009300000380400009204000001009813ed0cf213ed0c38bfec0c0000000000000400"
    "0000000000000000000000000000"
)
BIWEEKLY_TUESDAY_NO_END = bytes.fromhex(
    "043004300b200100000020490000020000000000000004000000232000000a000000000000000000000000000000a0e7f20cdf80e95a"
    "063000000930000058020000d002000000000000000000000000"
)


def test_daily_pattern_matches_the_bytes_outlook_wrote() -> None:
    pattern = RecurrencePattern.from_bytes(DAILY_EVERY_TWO_DAYS_TEN_TIMES)
    assert (pattern.period, pattern.occurrence_count, pattern.pattern_type_specific) == (2880, 10, b"")
    assert pattern.to_bytes() == DAILY_EVERY_TWO_DAYS_TEN_TIMES
    built = RecurrencePattern.from_rule(
        RecurrenceRule.parse("FREQ=DAILY;INTERVAL=2;COUNT=10"), datetime(2016, 4, 12, 9, 30)
    )
    assert built.to_bytes() == DAILY_EVERY_TWO_DAYS_TEN_TIMES


def test_monthly_last_day_series_matches_the_bytes_outlook_wrote() -> None:
    structure = AppointmentRecurrencePattern.from_bytes(MONTHLY_LAST_DAY_FIVE_TIMES)
    assert structure.to_bytes() == MONTHLY_LAST_DAY_FIVE_TIMES
    rule = RecurrenceRule.parse("FREQ=MONTHLY;COUNT=5;BYDAY=MO,TU,WE,TH,FR,SA,SU;BYSETPOS=-1")
    built = RecurrencePattern.from_rule(rule, datetime(2016, 4, 30))
    assert built.to_bytes() == MONTHLY_LAST_DAY_FIVE_TIMES[: len(built.to_bytes())]
    assert structure.pattern.to_rule() == rule


def test_changed_instance_and_deleted_instances_are_read_from_the_exception_list() -> None:
    structure = AppointmentRecurrencePattern.from_bytes(WEEKLY_MONDAY_WITH_CHANGED_INSTANCE)
    assert structure.to_bytes() == WEEKLY_MONDAY_WITH_CHANGED_INSTANCE
    assert (structure.start_time_offset, structure.end_time_offset) == (18 * 60, 19 * 60 + 30)
    items = structure.to_recurrence_exceptions()
    assert [(i.original_start.isoformat(), i.deleted) for i in items] == [
        ("2013-04-15T18:00:00", False),
        ("2013-04-22T18:00:00", True),
        ("2013-04-29T18:00:00", True),
    ]
    moved = items[0]
    assert (moved.modified_start, moved.modified_end) == (datetime(2013, 4, 30, 18), datetime(2013, 4, 30, 19, 30))


def test_week_pattern_uses_sunday_as_bit_zero_and_first_day_of_week_from_sunday() -> None:
    pattern = AppointmentRecurrencePattern.from_bytes(BIWEEKLY_TUESDAY_NO_END).pattern
    assert struct.unpack("<I", pattern.pattern_type_specific)[0] == 0b100  # Tuesday
    assert pattern.first_day_of_week == 0 and pattern.period == 2
    rule = pattern.to_rule()
    assert rule.to_ical() == "FREQ=WEEKLY;INTERVAL=2;BYDAY=TU;WKST=SU"
    again = RecurrencePattern.from_rule(rule, datetime(2014, 1, 21, 10))
    # Outlook leaves the occurrence count (10) of an unending series in place; everything else is identical
    expected = bytearray(BIWEEKLY_TUESDAY_NO_END[: len(again.to_bytes())])
    struct.pack_into("<I", expected, 30, 0)
    assert again.to_bytes() == bytes(expected)


def test_weekday_series_is_a_weekly_pattern_with_the_five_day_mask() -> None:
    pattern = RecurrencePattern.from_rule(
        RecurrenceRule.parse("FREQ=DAILY;BYDAY=MO,TU,WE,TH,FR"), datetime(2025, 3, 3, 9)
    )
    assert (pattern.frequency.value, int(pattern.pattern_type)) == ("WEEKLY", 1)
    assert struct.unpack("<I", pattern.pattern_type_specific)[0] == 0b0111110
    assert pattern.to_rule().to_ical() == "FREQ=WEEKLY;BYDAY=MO,TU,WE,TH,FR"


@pytest.mark.parametrize(
    "rule",
    [
        "FREQ=DAILY;BYHOUR=9",
        "FREQ=MONTHLY;BYMONTHDAY=1,15",
        "FREQ=YEARLY;BYMONTH=2",
        "FREQ=MONTHLY;BYDAY=1MO,2TU",
        "FREQ=YEARLY;BYWEEKNO=20;BYDAY=MO",
    ],
)
def test_rule_that_outlook_cannot_express_is_refused_not_approximated(rule: str) -> None:
    with pytest.raises(UnsupportedRecurrenceError):
        RecurrencePattern.from_rule(RecurrenceRule.parse(rule), datetime(2025, 3, 3, 9))


def test_series_end_date_is_the_last_occurrence_and_never_ending_series_has_the_far_date() -> None:
    counted = RecurrencePattern.from_rule(RecurrenceRule.parse("FREQ=WEEKLY;COUNT=3;BYDAY=MO"), datetime(2025, 3, 3, 9))
    assert counted.end_date == datetime(2025, 3, 17)
    unending = RecurrencePattern.from_rule(RecurrenceRule.parse("FREQ=WEEKLY;BYDAY=MO"), datetime(2025, 3, 3, 9))
    assert struct.unpack_from("<I", unending.to_bytes(), len(unending.to_bytes()) - 4)[0] == 0x5AE980DF


def test_truncated_or_inconsistent_structures_are_rejected() -> None:
    for size in (0, 10, 21, 30, len(DAILY_EVERY_TWO_DAYS_TEN_TIMES) - 1):
        with pytest.raises(ValueError):
            RecurrencePattern.from_bytes(DAILY_EVERY_TWO_DAYS_TEN_TIMES[:size])
    with pytest.raises(ValueError):
        RecurrencePattern.from_bytes(DAILY_EVERY_TWO_DAYS_TEN_TIMES + b"\0")
    with pytest.raises(ValueError):
        AppointmentRecurrencePattern.from_bytes(MONTHLY_LAST_DAY_FIVE_TIMES[:-3])
    huge = bytearray(DAILY_EVERY_TWO_DAYS_TEN_TIMES)
    struct.pack_into("<I", huge, 34, 0xFFFFFFF0)  # DeletedInstanceCount
    with pytest.raises(ValueError):
        RecurrencePattern.from_bytes(bytes(huge))


def test_changed_instances_keep_their_subject_and_location_through_the_wire() -> None:
    rule = RecurrenceRule.parse("FREQ=DAILY;COUNT=5")
    start = datetime(2025, 6, 2, 10)
    items = [
        RecurrenceException(datetime(2025, 6, 3, 10), deleted=True),
        RecurrenceException(
            datetime(2025, 6, 4, 10), datetime(2025, 6, 4, 12), datetime(2025, 6, 4, 13), "Šmoved, ünïcode", "Room 7"
        ),
    ]
    pattern = RecurrencePattern.from_rule(rule, start)
    structure = AppointmentRecurrencePattern.create(pattern, start, start + timedelta(hours=1), items)
    again = AppointmentRecurrencePattern.from_bytes(structure.to_bytes())
    assert again.to_recurrence_exceptions() == items
    assert (again.start_time_offset, again.end_time_offset) == (600, 660)
    assert [d.day for d in again.pattern.deleted_instance_dates] == [3, 4]
    assert [d.day for d in again.pattern.modified_instance_dates] == [4]


def _random_rule(rng: random.Random) -> str:
    days = ["MO", "TU", "WE", "TH", "FR", "SA", "SU"]
    kind = rng.choice(["day", "week", "month", "nth", "year", "last"])
    interval = f";INTERVAL={rng.randint(2, 4)}" if rng.random() < 0.4 else ""
    end = rng.choice([f";COUNT={rng.randint(1, 12)}", "", ";UNTIL=20271231T000000"])
    if kind == "day":
        text = f"FREQ=DAILY{interval}"
    elif kind == "week":
        text = (
            f"FREQ=WEEKLY{interval};BYDAY="
            + ",".join(rng.sample(days, rng.randint(1, 4)))
            + (";WKST=" + rng.choice(days) if rng.random() < 0.3 else "")
        )
    elif kind == "month":
        text = f"FREQ=MONTHLY{interval};BYMONTHDAY={rng.choice([1, 5, 15, 28])}"
    elif kind == "nth":
        text = f"FREQ=MONTHLY{interval};BYDAY={rng.choice(['1', '2', '3', '4', '-1'])}{rng.choice(days)}"
    elif kind == "last":
        text = f"FREQ=MONTHLY{interval};BYDAY=MO,TU,WE,TH,FR;BYSETPOS={rng.choice(['1', '-1'])}"
    else:
        text = f"FREQ=YEARLY{interval};BYMONTHDAY={rng.choice([1, 15, 28])}"
    return text + end


def test_rules_keep_their_dates_through_the_mapi_form() -> None:
    rng = random.Random(77)
    checked = 0
    for _ in range(300):
        start = datetime(2024, 1, 1, 9, 30) + timedelta(days=rng.randint(0, 900))
        text = _random_rule(rng)
        rule = RecurrenceRule.parse(text)
        if "FREQ=YEARLY" in text:
            rule = RecurrenceRule.parse(text + f";BYMONTH={start.month}")
        try:
            pattern = RecurrencePattern.from_rule(rule, start)
        except UnsupportedRecurrenceError:
            continue
        restored = RecurrencePattern.from_bytes(pattern.to_bytes()).to_rule()
        expected = RecurrenceEvaluator.evaluate_rule(start, rule, max_occurrences=40)
        got = RecurrenceEvaluator.evaluate_rule(start, restored, max_occurrences=40)
        assert got == expected, (text, start)
        checked += 1
    assert checked > 200


def test_time_zone_definition_is_the_documented_structure() -> None:
    zone = TimeZoneDefinition("Europe/Budapest", 60, 120)
    raw = zone.to_bytes()
    major, minor, header, _reserved, key_length = struct.unpack_from("<BBHHH", raw)
    assert (major, minor, key_length) == (2, 1, len("Europe/Budapest"))
    assert header == 2 + 2 + key_length * 2 + 2
    name_end = 8 + key_length * 2
    assert raw[8:name_end].decode("utf-16-le") == "Europe/Budapest"
    assert struct.unpack_from("<H", raw, name_end)[0] == 1 and len(raw) == name_end + 2 + 66
    restored = TimeZoneDefinition.from_bytes(raw)
    assert restored == zone
    rule = restored.rules[0]
    assert (rule["bias"], rule["daylight_bias"]) == (-60, -60)
    assert rule["daylight_date"] == {"month": 3, "day_of_week": 0, "day": 5, "hour": 2, "minute": 0}
    assert rule["standard_date"] == {"month": 10, "day_of_week": 0, "day": 5, "hour": 3, "minute": 0}


def test_time_zone_without_daylight_saving_has_no_transitions() -> None:
    restored = TimeZoneDefinition.from_bytes(TimeZoneDefinition("UTC").to_bytes())
    assert restored.daylight_offset is None and restored.standard_offset == 0
    assert restored.rules[0]["daylight_date"]["month"] == 0


def test_appointment_stores_recurrence_in_the_outlook_properties_and_survives_msg() -> None:
    start = datetime(2025, 6, 2, 10)
    appointment = MapiAppointment()
    appointment.start, appointment.end = start, start + timedelta(hours=1)
    exceptions = [RecurrenceException(datetime(2025, 6, 3, 10), deleted=True)]
    appointment.set_recurrence(
        RecurrencePattern.from_rule(RecurrenceRule.parse("FREQ=DAILY;COUNT=5"), start),
        exceptions,
        TimeZoneDefinition("Europe/Budapest", 60, 120),
    )
    assert isinstance(appointment.get_property("AppointmentRecur"), bytes)
    reloaded = MsgFile.load(MsgFile.create(appointment).to_bytes()).message
    loaded = MapiAppointment(properties=reloaded.properties.as_dict())
    assert loaded.recurrence_pattern.to_rule().to_ical() == "FREQ=DAILY;COUNT=5"
    assert loaded.recurrence_exceptions == exceptions
    assert loaded.timezone_definition.tzid == "Europe/Budapest"


def test_task_stores_a_plain_recurrence_pattern() -> None:
    task = MapiTask()
    task.set_recurrence(
        RecurrencePattern.from_rule(RecurrenceRule.parse("FREQ=WEEKLY;BYDAY=FR"), datetime(2025, 6, 6, 8)),
        [RecurrenceException(datetime(2025, 6, 13), deleted=True)],
    )
    raw = task.get_property("TaskRecurrence")
    assert RecurrencePattern.from_bytes(raw).deleted_instance_dates == (datetime(2025, 6, 13),)
    assert [e.original_start for e in task.recurrence_exceptions] == [datetime(2025, 6, 13)]


@pytest.mark.parametrize(
    ("rule", "start", "period"),
    [
        ("FREQ=MONTHLY;INTERVAL=3", datetime(2026, 5, 12), 3),
        ("FREQ=MONTHLY;INTERVAL=18;BYMONTHDAY=7", datetime(2026, 12, 7), 18),
        ("FREQ=YEARLY;INTERVAL=2", datetime(2027, 3, 3), 24),
        ("FREQ=MONTHLY;INTERVAL=99", datetime(2030, 11, 1), 99),
    ],
)
def test_the_first_date_time_of_a_monthly_series_counts_whole_months_within_its_period(rule, start, period) -> None:
    """The months from January 1601 to the start, modulo the period, as days from 1601 - also for periods above a year."""
    months = ((start.year - 1601) * 12 + start.month - 1) % period
    days = sum(monthrange(1601 + month // 12, month % 12 + 1)[1] for month in range(months))

    built = RecurrencePattern.from_rule(RecurrenceRule.parse(rule), start)

    assert built.period == period
    assert struct.unpack_from("<I", built.to_bytes(), 10)[0] == days * 1440
    assert built.to_rule() == RecurrencePattern.from_bytes(built.to_bytes()).to_rule()
