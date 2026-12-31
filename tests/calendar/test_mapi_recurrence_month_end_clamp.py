"""Day 29 and 30 of a month: Outlook moves them into a shorter month, RFC 5545 skips the month."""

from __future__ import annotations

from datetime import datetime

import pytest

from drit_mail.calendar.recurrence import (
    RecurrenceEvaluator,
    RecurrenceFrequency,
    RecurrencePattern,
    RecurrenceRule,
    UnsupportedRecurrenceError,
)


def _dates(rule: RecurrenceRule, start: datetime, count: int = 15) -> list[str]:
    return [item.date().isoformat() for item in RecurrenceEvaluator().evaluate(start, rule, max_occurrences=count)]


def _clamp_rule(day: int) -> RecurrenceRule:
    return RecurrenceRule(
        RecurrenceFrequency.MONTHLY, 1, by_month_days=tuple(range(28, day + 1)), by_set_positions=(-1,)
    )


@pytest.mark.parametrize("day", [29, 30])
def test_the_pattern_of_outlook_gives_the_day_moved_into_a_shorter_month(day: int) -> None:
    pattern = RecurrencePattern.from_rule(_clamp_rule(day), datetime(2023, 12, day))

    dates = _dates(pattern.to_rule(), datetime(2023, 12, day))

    assert dates[0] == f"2023-12-{day}"
    assert dates[2] == "2024-02-29"  # leap year
    assert dates[4] == f"2024-04-{min(day, 30)}"
    assert dates[-2] == "2025-01-%d" % day
    assert dates[-1] == "2025-02-28"


@pytest.mark.parametrize("day", [29, 30])
def test_a_clamped_rule_survives_a_round_trip_through_the_pattern(day: int) -> None:
    rule = _clamp_rule(day)

    pattern = RecurrencePattern.from_bytes(RecurrencePattern.from_rule(rule, datetime(2024, 3, day)).to_bytes())

    assert pattern.to_rule().by_month_days == rule.by_month_days
    assert pattern.to_rule().by_set_positions == (-1,)


@pytest.mark.parametrize("day", [29, 30])
def test_a_plain_day_29_or_30_is_refused_because_the_two_calendars_disagree(day: int) -> None:
    rule = RecurrenceRule(RecurrenceFrequency.MONTHLY, 1, by_month_days=(day,))

    with pytest.raises(UnsupportedRecurrenceError, match="BYSETPOS"):
        RecurrencePattern.from_rule(rule, datetime(2024, 1, day))


def test_the_last_day_and_the_days_up_to_28_keep_their_plain_form() -> None:
    for day in (1, 15, 28, -1):
        rule = RecurrenceRule(RecurrenceFrequency.MONTHLY, 1, by_month_days=(day,))
        assert RecurrencePattern.from_rule(rule, datetime(2024, 1, 28)).to_rule().by_month_days == (day,)
