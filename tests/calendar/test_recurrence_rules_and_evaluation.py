"""RFC 5545 recurrence rules: parsing and writing the rule text, and the instances the evaluator produces."""

from __future__ import annotations

from datetime import UTC, date, datetime

import pytest

from drit_mail.calendar.ical import CalendarEvent
from drit_mail.calendar.recurrence import (
    RecurrenceEvaluator,
    RecurrenceException,
    RecurrenceFrequency,
    RecurrenceRule,
    WeekDay,
)

MON, TUE, WED, THU, FRI, SAT, SUN = range(7)


def at(year: int, month: int, day: int, hour: int = 10, minute: int = 0, second: int = 0) -> datetime:
    return datetime(year, month, day, hour, minute, second)


def occurrences(text: str, start: datetime | date, **options):
    return RecurrenceEvaluator.evaluate_rule(start, RecurrenceRule.parse(text), **options)


# -- parsing and writing the rule ---------------------------------------------------------------------------------------------------


def test_daily_with_count_has_interval_one() -> None:
    rule = RecurrenceRule.parse("FREQ=DAILY;COUNT=10")
    assert (rule.frequency, rule.count, rule.interval) == (RecurrenceFrequency.DAILY, 10, 1)


def test_weekly_with_interval_and_days() -> None:
    rule = RecurrenceRule.parse("FREQ=WEEKLY;INTERVAL=2;BYDAY=MO,WE,FR;COUNT=10")
    assert (rule.frequency, rule.interval, rule.count) == (RecurrenceFrequency.WEEKLY, 2, 10)
    assert [day.weekday for day in rule.by_days] == [MON, WED, FRI]


def test_until_in_utc_is_kept_as_a_utc_time() -> None:
    rule = RecurrenceRule.parse("FREQ=DAILY;UNTIL=20251231T235959Z")
    assert rule.until == datetime(2025, 12, 31, 23, 59, 59, tzinfo=UTC)


def test_month_day_and_month_parts() -> None:
    assert RecurrenceRule.parse("FREQ=MONTHLY;BYMONTHDAY=15").by_month_days == (15,)
    yearly = RecurrenceRule.parse("FREQ=YEARLY;BYMONTH=11;BYMONTHDAY=2")
    assert (yearly.by_months, yearly.by_month_days) == ((11,), (2,))


@pytest.mark.parametrize(
    ("text", "weekday", "ordinal"),
    [("1MO", MON, 1), ("-1FR", FRI, -1), ("MO", MON, None), ("3FR", FRI, 3), ("+2TU", TUE, 2), ("20MO", MON, 20)],
)
def test_a_week_day_with_an_optional_ordinal(text: str, weekday: int, ordinal) -> None:
    parsed = WeekDay.parse(text)
    assert (parsed.weekday, parsed.ordinal) == (weekday, ordinal)
    assert RecurrenceRule.parse("FREQ=MONTHLY;BYDAY=" + text).by_days == (parsed,)


def test_a_week_day_is_written_with_its_ordinal() -> None:
    assert str(WeekDay(TUE)) == "TU"
    assert str(WeekDay(FRI, -1)) == "-1FR"


@pytest.mark.parametrize("text", ["XX", "1", "MOO", "0MO", "54MO", ""])
def test_a_week_day_that_is_not_one_is_refused(text: str) -> None:
    with pytest.raises(ValueError):
        WeekDay.parse(text)


def test_week_start_and_set_positions() -> None:
    assert RecurrenceRule.parse("FREQ=WEEKLY;WKST=SU").week_start == SUN
    assert RecurrenceRule.parse("FREQ=MONTHLY;BYDAY=MO,TU,WE,TH,FR;BYSETPOS=-1").by_set_positions == (-1,)


def test_a_rule_is_written_in_the_standard_order() -> None:
    assert RecurrenceRule(RecurrenceFrequency.DAILY, count=10).to_ical() == "FREQ=DAILY;COUNT=10"
    weekly = RecurrenceRule(
        RecurrenceFrequency.WEEKLY, interval=2, count=10, by_days=(WeekDay(MON), WeekDay(WED), WeekDay(FRI))
    )
    assert weekly.to_ical() == "FREQ=WEEKLY;INTERVAL=2;COUNT=10;BYDAY=MO,WE,FR"


@pytest.mark.parametrize(
    "text",
    [
        "FREQ=WEEKLY;INTERVAL=2;COUNT=10;BYDAY=MO,WE,FR",
        "FREQ=MONTHLY;COUNT=3;BYDAY=-1FR",
        "FREQ=YEARLY;BYMONTH=11;BYMONTHDAY=2",
        "FREQ=MONTHLY;BYDAY=MO,TU,WE,TH,FR;BYSETPOS=-1",
        "FREQ=WEEKLY;WKST=SU",
        "FREQ=DAILY;UNTIL=20251231T235959Z",
    ],
)
def test_a_rule_written_again_is_the_same_text(text: str) -> None:
    assert RecurrenceRule.parse(text).to_ical() == text


@pytest.mark.parametrize(
    "text",
    [
        "COUNT=3",
        "FREQ=SOMETIMES",
        "FREQ=DAILY;INTERVAL=0",
        "FREQ=DAILY;COUNT=0",
        "FREQ=DAILY;BYMONTH=13",
        "FREQ=DAILY;nonsense",
    ],
)
def test_a_rule_that_is_not_valid_is_refused(text: str) -> None:
    with pytest.raises(ValueError):
        RecurrenceRule.parse(text)


# -- the instances ------------------------------------------------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("rule", "start", "expected"),
    [
        ("FREQ=DAILY;COUNT=5", at(2026, 1, 1), [at(2026, 1, d) for d in (1, 2, 3, 4, 5)]),
        ("FREQ=DAILY;INTERVAL=2;COUNT=5", at(2026, 1, 1), [at(2026, 1, d) for d in (1, 3, 5, 7, 9)]),
        ("FREQ=DAILY;UNTIL=20260105T235959Z", at(2026, 1, 1), [at(2026, 1, d) for d in (1, 2, 3, 4, 5)]),
        (
            "FREQ=WEEKLY;BYDAY=MO,WE,FR;COUNT=6",
            at(2026, 1, 5),
            [at(2026, 1, 5), at(2026, 1, 7), at(2026, 1, 9), at(2026, 1, 12), at(2026, 1, 14), at(2026, 1, 16)],
        ),
        ("FREQ=WEEKLY;INTERVAL=2;COUNT=3", at(2026, 1, 5), [at(2026, 1, 5), at(2026, 1, 19), at(2026, 2, 2)]),
        ("FREQ=WEEKLY;COUNT=3", at(2026, 1, 7), [at(2026, 1, 7), at(2026, 1, 14), at(2026, 1, 21)]),
        ("FREQ=MONTHLY;BYMONTHDAY=15;COUNT=3", at(2026, 1, 15), [at(2026, 1, 15), at(2026, 2, 15), at(2026, 3, 15)]),
        ("FREQ=MONTHLY;BYDAY=1MO;COUNT=3", at(2026, 1, 5), [at(2026, 1, 5), at(2026, 2, 2), at(2026, 3, 2)]),
        ("FREQ=MONTHLY;COUNT=3;BYDAY=-1FR", at(2026, 1, 30), [at(2026, 1, 30), at(2026, 2, 27), at(2026, 3, 27)]),
        ("FREQ=MONTHLY;BYMONTHDAY=-1;COUNT=3", at(2026, 1, 31), [at(2026, 1, 31), at(2026, 2, 28), at(2026, 3, 31)]),
        ("FREQ=MONTHLY;COUNT=3", at(2026, 1, 20), [at(2026, 1, 20), at(2026, 2, 20), at(2026, 3, 20)]),
        (
            "FREQ=MONTHLY;COUNT=2",
            at(2026, 1, 31),
            [at(2026, 1, 31), at(2026, 3, 31)],
        ),  # February has no 31st: that month is skipped
        (
            "FREQ=MONTHLY;BYMONTHDAY=1,15;COUNT=4",
            at(2026, 1, 1),
            [at(2026, 1, 1), at(2026, 1, 15), at(2026, 2, 1), at(2026, 2, 15)],
        ),
        (
            "FREQ=YEARLY;BYMONTH=11;BYMONTHDAY=2;COUNT=3",
            at(2026, 11, 2),
            [at(2026, 11, 2), at(2027, 11, 2), at(2028, 11, 2)],
        ),
        ("FREQ=YEARLY;COUNT=3", at(2026, 7, 19), [at(2026, 7, 19), at(2027, 7, 19), at(2028, 7, 19)]),
        (
            "FREQ=YEARLY;BYDAY=20MO;COUNT=2",
            at(2026, 5, 18),
            [at(2026, 5, 18), at(2027, 5, 17)],
        ),  # the 20th Monday of the year
        ("FREQ=HOURLY;COUNT=4", at(2026, 1, 1, 9), [at(2026, 1, 1, h) for h in (9, 10, 11, 12)]),
        ("FREQ=MINUTELY;COUNT=3", at(2026, 1, 1, 9), [at(2026, 1, 1, 9, m) for m in (0, 1, 2)]),
        (
            "FREQ=DAILY;BYHOUR=9,17;COUNT=4",
            at(2026, 1, 1, 9),
            [at(2026, 1, 1, 9), at(2026, 1, 1, 17), at(2026, 1, 2, 9), at(2026, 1, 2, 17)],
        ),
    ],
)
def test_instances_of_a_rule(rule: str, start: datetime, expected: list[datetime]) -> None:
    assert occurrences(rule, start) == expected


@pytest.mark.parametrize(
    ("rule", "start", "expected"),
    [
        (
            "FREQ=MONTHLY;BYDAY=MO,TU,WE,TH,FR;BYSETPOS=-1;COUNT=3",
            at(2026, 1, 30),
            [at(2026, 1, 30), at(2026, 2, 27), at(2026, 3, 31)],
        ),
        (
            "FREQ=MONTHLY;BYDAY=MO,TU,WE,TH,FR;BYSETPOS=1,-1;COUNT=4",
            at(2026, 1, 1),
            [
                at(2026, 1, 1),
                at(2026, 1, 30),
                at(2026, 2, 2),
                at(2026, 2, 27),
            ],  # first and last weekday of January and February
        ),
    ],
)
def test_set_positions_pick_from_the_days_of_the_period(rule: str, start: datetime, expected: list[datetime]) -> None:
    assert occurrences(rule, start) == expected


def test_the_week_start_decides_which_days_belong_to_the_same_week_of_an_interval() -> None:
    monday_first = occurrences("FREQ=WEEKLY;INTERVAL=2;BYDAY=SU,MO;WKST=MO;COUNT=4", at(2026, 1, 5))
    assert monday_first == [at(2026, 1, 5), at(2026, 1, 11), at(2026, 1, 19), at(2026, 1, 25)]
    sunday_first = occurrences("FREQ=WEEKLY;INTERVAL=2;BYDAY=SU,MO;WKST=SU;COUNT=3", at(2026, 1, 5))
    assert sunday_first == [at(2026, 1, 5), at(2026, 1, 18), at(2026, 1, 19)]


def test_a_range_returns_only_the_instances_inside_it_but_counts_from_the_start() -> None:
    result = occurrences(
        "FREQ=DAILY;COUNT=100", at(2026, 1, 1), range_start=at(2026, 1, 5, 0), range_end=at(2026, 1, 7, 23, 59, 59)
    )
    assert result == [at(2026, 1, 5), at(2026, 1, 6), at(2026, 1, 7)]
    ended = occurrences("FREQ=DAILY;COUNT=3", at(2026, 1, 1), range_start=at(2026, 1, 5, 0), range_end=at(2026, 1, 9))
    assert ended == []  # the series is over before the range starts


def test_a_range_far_in_the_future_of_an_endless_series_is_reached() -> None:
    result = occurrences(
        "FREQ=DAILY", at(2026, 1, 1), range_start=at(2036, 1, 1, 0), range_end=at(2036, 1, 3, 23), max_occurrences=10
    )
    assert result == [at(2036, 1, 1), at(2036, 1, 2), at(2036, 1, 3)]


def test_an_all_day_event_gives_dates() -> None:
    assert occurrences("FREQ=DAILY;COUNT=3", date(2026, 1, 1)) == [date(2026, 1, 1), date(2026, 1, 2), date(2026, 1, 3)]


def test_the_maximum_number_of_occurrences_limits_an_endless_series() -> None:
    assert len(occurrences("FREQ=DAILY", at(2026, 1, 1), max_occurrences=7)) == 7
    assert occurrences("FREQ=DAILY", at(2026, 1, 1), max_occurrences=0) == []


def test_a_deleted_instance_leaves_a_gap_and_a_moved_one_changes_its_time() -> None:
    exceptions = [
        RecurrenceException(at(2026, 1, 3), deleted=True),
        RecurrenceException(at(2026, 1, 4), modified_start=at(2026, 1, 4, 15)),
    ]
    result = occurrences("FREQ=DAILY;COUNT=5", at(2026, 1, 1), exceptions=exceptions)
    assert result == [at(2026, 1, 1), at(2026, 1, 2), at(2026, 1, 4, 15), at(2026, 1, 5)]


def test_by_week_number_is_only_valid_for_yearly_rules() -> None:
    from drit_mail.calendar.recurrence import UnsupportedRecurrenceError

    with pytest.raises(UnsupportedRecurrenceError):
        occurrences("FREQ=MONTHLY;BYWEEKNO=3", at(2026, 1, 1))


# -- an event with a recurrence ---------------------------------------------------------------------------------------------------


def event(text: str | None = None, **fields) -> CalendarEvent:
    return CalendarEvent(
        uid="test", start=at(2026, 1, 1), recurrence_rule=RecurrenceRule.parse(text) if text else None, **fields
    )


def test_an_event_without_a_recurrence_has_one_occurrence() -> None:
    assert event(summary="Single event").get_occurrences() == [at(2026, 1, 1)]


def test_an_extra_date_adds_an_occurrence() -> None:
    result = event("FREQ=DAILY;COUNT=2", recurrence_dates=[at(2026, 1, 10)]).get_occurrences()
    assert result == [at(2026, 1, 1), at(2026, 1, 2), at(2026, 1, 10)]


def test_an_excluded_date_removes_an_occurrence() -> None:
    result = event(
        "FREQ=DAILY;COUNT=5", exceptions=[RecurrenceException(at(2026, 1, 3), deleted=True)]
    ).get_occurrences()
    assert result == [at(2026, 1, 1), at(2026, 1, 2), at(2026, 1, 4), at(2026, 1, 5)]


def test_an_event_can_be_asked_for_the_occurrences_in_a_range() -> None:
    result = event("FREQ=DAILY;COUNT=100").get_occurrences(at(2026, 1, 5, 0), at(2026, 1, 7, 23, 59, 59))
    assert [value.day for value in result] == [5, 6, 7]


# -- repeating more often than daily ------------------------------------------------------------------------------------------------


def test_hourly_by_hour_limits_the_hours_of_the_day() -> None:
    result = occurrences("FREQ=HOURLY;BYHOUR=4,9;COUNT=4", at(2026, 3, 9, 4, 30))
    assert result == [at(2026, 3, 9, 4, 30), at(2026, 3, 9, 9, 30), at(2026, 3, 10, 4, 30), at(2026, 3, 10, 9, 30)]


def test_hourly_by_minute_expands_each_hour() -> None:
    result = occurrences("FREQ=HOURLY;INTERVAL=2;BYMINUTE=0,45;COUNT=4", at(2026, 3, 9, 8, 0))
    assert result == [at(2026, 3, 9, 8, 0), at(2026, 3, 9, 8, 45), at(2026, 3, 9, 10, 0), at(2026, 3, 9, 10, 45)]


def test_hourly_by_day_limits_the_days() -> None:
    result = occurrences("FREQ=HOURLY;INTERVAL=12;BYDAY=MO;COUNT=3", at(2026, 3, 9, 0, 0))  # a Monday
    assert result == [at(2026, 3, 9, 0, 0), at(2026, 3, 9, 12, 0), at(2026, 3, 16, 0, 0)]


def test_minutely_with_interval_and_until() -> None:
    result = occurrences("FREQ=MINUTELY;INTERVAL=20;UNTIL=20260309T110000", at(2026, 3, 9, 10, 0))
    assert result == [at(2026, 3, 9, 10, 0), at(2026, 3, 9, 10, 20), at(2026, 3, 9, 10, 40), at(2026, 3, 9, 11, 0)]


def test_secondly_with_count() -> None:
    result = occurrences("FREQ=SECONDLY;INTERVAL=30;COUNT=3", at(2026, 3, 9, 10, 0, 15))
    assert result == [at(2026, 3, 9, 10, 0, 15), at(2026, 3, 9, 10, 0, 45), at(2026, 3, 9, 10, 1, 15)]


def test_an_impossible_hourly_rule_ends_instead_of_looping_forever() -> None:
    assert occurrences("FREQ=HOURLY;BYMONTH=2;BYMONTHDAY=30", at(2026, 1, 1, 0, 0)) == []


def test_a_rule_more_frequent_than_daily_cannot_be_written_as_a_mapi_pattern() -> None:
    from drit_mail.calendar.recurrence import RecurrencePattern, UnsupportedRecurrenceError

    with pytest.raises(UnsupportedRecurrenceError):
        RecurrencePattern.from_rule(RecurrenceRule.parse("FREQ=HOURLY;COUNT=3"), at(2026, 3, 9, 8, 0))


def test_sub_daily_rules_agree_with_dateutil() -> None:
    rrule = pytest.importorskip("dateutil.rrule")
    start = at(2026, 5, 25, 20, 30)
    for text in (
        "FREQ=HOURLY;INTERVAL=4;BYHOUR=13,20,21;BYDAY=TU,SU;COUNT=28",
        "FREQ=HOURLY;BYHOUR=6,8;BYDAY=FR;BYMINUTE=30,45;COUNT=28",
        "FREQ=HOURLY;INTERVAL=4;BYHOUR=11,16;COUNT=10",
        "FREQ=MINUTELY;INTERVAL=7;BYHOUR=9,10;COUNT=30",
        "FREQ=MINUTELY;BYSECOND=0,30;COUNT=9",
    ):
        assert occurrences(text, start, max_occurrences=100) == list(rrule.rrulestr(text, dtstart=start)), text
