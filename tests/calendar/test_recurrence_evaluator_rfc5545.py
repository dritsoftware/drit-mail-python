"""The recurrence evaluator against the examples of RFC 5545 3.8.5.3 and against dateutil."""

from __future__ import annotations

import random
from datetime import date, datetime, timedelta

import pytest

from drit_mail.calendar.recurrence import (
    RecurrenceEvaluator,
    RecurrenceException,
    RecurrenceRule,
    UnsupportedRecurrenceError,
)


def _days(start: datetime, rule: str, limit: int = 20) -> list[str]:
    values = RecurrenceEvaluator.evaluate_rule(start, RecurrenceRule.parse(rule), max_occurrences=limit)
    return [value.strftime("%Y-%m-%d") for value in values]


NINE = datetime(1997, 9, 2, 9, 0)


@pytest.mark.parametrize(
    ("start", "rule", "expected"),
    [
        (NINE, "FREQ=DAILY;COUNT=3", ["1997-09-02", "1997-09-03", "1997-09-04"]),
        (
            datetime(1997, 9, 5, 9, 0),
            "FREQ=MONTHLY;COUNT=5;BYDAY=1FR",
            ["1997-09-05", "1997-10-03", "1997-11-07", "1997-12-05", "1998-01-02"],
        ),
        (
            datetime(1997, 9, 4, 9, 0),
            "FREQ=MONTHLY;COUNT=3;BYDAY=TU,WE,TH;BYSETPOS=3",
            ["1997-09-04", "1997-10-07", "1997-11-06"],
        ),
        (
            NINE,
            "FREQ=MONTHLY;COUNT=5;BYDAY=FR;BYMONTHDAY=13",
            ["1998-02-13", "1998-03-13", "1998-11-13", "1999-08-13", "2000-10-13"],
        ),
        (
            datetime(1997, 9, 30, 9, 0),
            "FREQ=MONTHLY;COUNT=3;BYDAY=MO,TU,WE,TH,FR;BYSETPOS=-1",
            ["1997-09-30", "1997-10-31", "1997-11-28"],
        ),
        (
            datetime(1997, 3, 10, 9, 0),
            "FREQ=YEARLY;INTERVAL=2;COUNT=5;BYMONTH=1,2,3",
            ["1997-03-10", "1999-01-10", "1999-02-10", "1999-03-10", "2001-01-10"],
        ),
        (
            datetime(1997, 5, 19, 9, 0),
            "FREQ=YEARLY;COUNT=3;BYDAY=20MO",
            ["1997-05-19", "1998-05-18", "1999-05-17"],
        ),
        (
            datetime(1997, 5, 12, 9, 0),
            "FREQ=YEARLY;COUNT=3;BYWEEKNO=20;BYDAY=MO",
            ["1997-05-12", "1998-05-11", "1999-05-17"],
        ),
        (
            datetime(2024, 2, 29, 9, 0),
            "FREQ=YEARLY;COUNT=3",
            ["2024-02-29", "2028-02-29", "2032-02-29"],
        ),
        (
            datetime(2025, 1, 31, 9, 0),
            "FREQ=MONTHLY;COUNT=4",
            ["2025-01-31", "2025-03-31", "2025-05-31", "2025-07-31"],
        ),
        (
            datetime(1997, 8, 5, 9, 0),
            "FREQ=WEEKLY;INTERVAL=2;COUNT=4;WKST=MO;BYDAY=TU,SU",
            ["1997-08-05", "1997-08-10", "1997-08-19", "1997-08-24"],
        ),
        (
            datetime(1997, 8, 5, 9, 0),
            "FREQ=WEEKLY;INTERVAL=2;COUNT=4;WKST=SU;BYDAY=TU,SU",
            ["1997-08-05", "1997-08-17", "1997-08-19", "1997-08-31"],
        ),
    ],
    ids=[
        "daily",
        "first-friday",
        "third-of-three-weekdays",
        "friday-the-13th",
        "last-weekday",
        "every-other-year-in-three-months",
        "20th-monday-of-the-year",
        "monday-of-week-20",
        "leap-day",
        "31st-skips-short-months",
        "weekly-week-starts-monday",
        "weekly-week-starts-sunday",
    ],
)
def test_rfc_5545_examples(start: datetime, rule: str, expected: list[str]) -> None:
    assert _days(start, rule) == expected


def test_times_of_the_day_expand_with_byhour_and_byminute() -> None:
    values = RecurrenceEvaluator.evaluate_rule(
        datetime(1997, 9, 2, 9, 0),
        RecurrenceRule.parse("FREQ=DAILY;COUNT=4;BYHOUR=9,17;BYMINUTE=0,30"),
    )
    assert [value.strftime("%d %H:%M") for value in values] == ["02 09:00", "02 09:30", "02 17:00", "02 17:30"]


def test_until_ends_the_series_at_that_instant_inclusive() -> None:
    values = _days(NINE, "FREQ=DAILY;UNTIL=19970905T090000")
    assert values == ["1997-09-02", "1997-09-03", "1997-09-04", "1997-09-05"]
    assert _days(NINE, "FREQ=DAILY;UNTIL=19970905T085959") == ["1997-09-02", "1997-09-03", "1997-09-04"]


def test_all_day_series_returns_dates() -> None:
    values = RecurrenceEvaluator.evaluate_rule(date(2025, 3, 1), RecurrenceRule.parse("FREQ=WEEKLY;COUNT=2"))
    assert values == [date(2025, 3, 1), date(2025, 3, 8)]  # type: ignore[comparison-overlap]


def test_rule_that_never_matches_ends_instead_of_looping() -> None:
    assert _days(datetime(2025, 1, 1, 9, 0), "FREQ=MONTHLY;BYMONTHDAY=31;BYMONTH=2") == []


def test_deleted_instance_still_counts_toward_count() -> None:
    rule = RecurrenceRule.parse("FREQ=DAILY;COUNT=3")
    removed = RecurrenceException(NINE + timedelta(days=1), deleted=True)
    values = RecurrenceEvaluator.evaluate_rule(NINE, rule, exceptions=[removed])
    assert [value.day for value in values] == [2, 4]


def test_moved_instance_takes_its_new_start() -> None:
    rule = RecurrenceRule.parse("FREQ=DAILY;COUNT=2")
    moved = RecurrenceException(NINE + timedelta(days=1), modified_start=NINE + timedelta(days=1, hours=3))
    values = RecurrenceEvaluator.evaluate_rule(NINE, rule, exceptions=[moved])
    assert values[1] == NINE + timedelta(days=1, hours=3)


def test_week_numbers_are_refused_outside_yearly_rules() -> None:
    with pytest.raises(UnsupportedRecurrenceError):
        RecurrenceEvaluator.evaluate_rule(NINE, RecurrenceRule.parse("FREQ=MONTHLY;BYWEEKNO=3"))


def test_rule_with_count_and_until_stops_at_whichever_comes_first() -> None:
    assert _days(NINE, "FREQ=DAILY;COUNT=10;UNTIL=19970904T090000") == ["1997-09-02", "1997-09-03", "1997-09-04"]


# ------------------------------------------------------------------------ dateutil
def _random_rule(rng: random.Random) -> str:
    names = ["MO", "TU", "WE", "TH", "FR", "SA", "SU"]
    frequency = rng.choice(["DAILY", "WEEKLY", "MONTHLY", "YEARLY"])
    parts = [f"FREQ={frequency}"]
    if rng.random() < 0.4:
        parts.append(f"INTERVAL={rng.randint(2, 4)}")
    if rng.random() < 0.55:
        days = rng.sample(names, rng.randint(1, 3))
        if frequency in ("MONTHLY", "YEARLY") and rng.random() < 0.6:
            days = [rng.choice(["1", "2", "3", "-1", "-2"]) + day for day in days]
        parts.append("BYDAY=" + ",".join(days))
    if rng.random() < 0.3 and frequency in ("MONTHLY", "YEARLY"):
        parts.append("BYMONTHDAY=" + ",".join(str(v) for v in rng.sample([1, 5, 10, 15, 28, 31, -1, -2], 2)))
    if rng.random() < 0.3 and frequency != "WEEKLY":
        parts.append("BYMONTH=" + ",".join(str(v) for v in rng.sample(range(1, 13), rng.randint(1, 3))))
    if rng.random() < 0.12 and frequency in ("MONTHLY", "YEARLY"):
        parts.append("BYSETPOS=" + rng.choice(["1", "-1", "2"]))
    if rng.random() < 0.15:
        parts.append("WKST=" + rng.choice(names))
    parts.append(f"COUNT={rng.randint(1, 25)}" if rng.random() < 0.6 else "UNTIL=20271231T000000")
    return ";".join(parts)


def test_evaluator_agrees_with_dateutil_on_random_rules() -> None:
    rrule = pytest.importorskip("dateutil.rrule")
    rng = random.Random(20261206)
    for _ in range(400):
        start = datetime(2024, 1, 1, 9, 30) + timedelta(days=rng.randint(0, 1500))
        text = _random_rule(rng)
        expected = list(rrule.rrulestr("RRULE:" + text, dtstart=start)[:30])
        got = RecurrenceEvaluator.evaluate_rule(start, RecurrenceRule.parse(text), max_occurrences=30)
        assert got == expected, (text, start)
