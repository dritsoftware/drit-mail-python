"""Standard-library recurrence, OXOCAL, exception, and time-zone models.

The evaluator intentionally implements the interoperable subset shared by MAPI and
RFC 5545.  Parsed but unsupported BY* combinations raise
:class:`UnsupportedRecurrenceError` instead of silently producing wrong dates.
"""

from __future__ import annotations

import calendar as _calendar
import struct
from collections.abc import Iterable, Iterator, Sequence
from dataclasses import dataclass, field
from datetime import UTC, date, datetime, time, timedelta, tzinfo
from enum import IntEnum, StrEnum
from typing import Any

from drit_mail.errors import DritMailError


class UnsupportedRecurrenceError(DritMailError, NotImplementedError, ValueError):
    """A valid recurrence construct outside the supported evaluation subset."""


class RecurrenceFrequency(StrEnum):
    DAILY = "DAILY"
    WEEKLY = "WEEKLY"
    MONTHLY = "MONTHLY"
    YEARLY = "YEARLY"
    HOURLY = "HOURLY"
    MINUTELY = "MINUTELY"
    SECONDLY = "SECONDLY"

    @classmethod
    def coerce(cls, value: RecurrenceFrequency | str) -> RecurrenceFrequency:
        if isinstance(value, cls):
            return value
        try:
            return cls(str(value).upper())
        except ValueError as exc:
            raise ValueError(f"unsupported recurrence frequency {value!r}") from exc


class PatternType(IntEnum):
    DAY = 0
    WEEK = 1
    MONTH = 2
    MONTH_NTH = 3
    MONTH_END = 4
    HIJRI_MONTH = 0x0A
    HIJRI_MONTH_NTH = 0x0B
    HIJRI_MONTH_END = 0x0C


class EndType(IntEnum):
    DATE = 0x2021
    OCCURRENCES = 0x2022
    NEVER = 0x2023
    NEVER_ALTERNATE = 0xFFFFFFFF


_WEEKDAY_NAMES = ("MO", "TU", "WE", "TH", "FR", "SA", "SU")
_MAPI_NEVER_END_MINUTES = 0x5AE980DF
_WEEKDAY_BY_NAME = {name: index for index, name in enumerate(_WEEKDAY_NAMES)}


@dataclass(frozen=True, slots=True)
class WeekDay:
    """RFC 5545 weekday, optionally constrained to an ordinal occurrence."""

    weekday: int
    ordinal: int | None = None

    def __post_init__(self) -> None:
        if not 0 <= self.weekday <= 6:
            raise ValueError("weekday must be in the range 0 (Monday) through 6 (Sunday)")
        if self.ordinal == 0 or (self.ordinal is not None and not -53 <= self.ordinal <= 53):
            raise ValueError("weekday ordinal must be between -53 and 53, excluding zero")

    @classmethod
    def parse(cls, value: WeekDay | str | int) -> WeekDay:
        if isinstance(value, cls):
            return value
        if isinstance(value, int):
            return cls(value)
        token = str(value).strip().upper()
        ordinal = None
        for width in (2, 1):
            if len(token) > width and token[:-width].lstrip("+-").isdigit():
                ordinal = int(token[:-width])
                token = token[-width:]
                break
        if token not in _WEEKDAY_BY_NAME:
            raise ValueError(f"invalid RFC 5545 weekday {value!r}")
        return cls(_WEEKDAY_BY_NAME[token], ordinal)

    def __str__(self) -> str:
        return ("" if self.ordinal is None else str(self.ordinal)) + _WEEKDAY_NAMES[self.weekday]

    @property
    def day(self) -> int:
        return self.weekday


@dataclass(frozen=True, slots=True)
class RecurrenceRule:
    frequency: RecurrenceFrequency | str
    interval: int = 1
    count: int | None = None
    until: date | datetime | None = None
    by_days: tuple[WeekDay, ...] = ()
    by_months: tuple[int, ...] = ()
    by_month_days: tuple[int, ...] = ()
    by_week_numbers: tuple[int, ...] = ()
    by_year_days: tuple[int, ...] = ()
    by_hours: tuple[int, ...] = ()
    by_minutes: tuple[int, ...] = ()
    by_seconds: tuple[int, ...] = ()
    by_set_positions: tuple[int, ...] = ()
    week_start: int = 0

    def __post_init__(self) -> None:
        object.__setattr__(self, "frequency", RecurrenceFrequency.coerce(self.frequency))
        if self.interval < 1:
            raise ValueError("recurrence interval must be positive")
        if self.count is not None and self.count < 1:
            raise ValueError("recurrence count must be positive")
        object.__setattr__(self, "by_days", tuple(WeekDay.parse(v) for v in self.by_days))
        for name, low, high in (
            ("by_months", 1, 12),
            ("by_hours", 0, 23),
            ("by_minutes", 0, 59),
            ("by_seconds", 0, 60),
        ):
            values = tuple(int(v) for v in getattr(self, name))
            if any(v < low or v > high for v in values):
                raise ValueError(f"{name} contains a value outside {low}..{high}")
            object.__setattr__(self, name, values)
        for name in ("by_month_days", "by_week_numbers", "by_year_days", "by_set_positions"):
            object.__setattr__(self, name, tuple(int(v) for v in getattr(self, name)))
        if not 0 <= self.week_start <= 6:
            raise ValueError("week_start must be in the range 0..6")

    @classmethod
    def parse(cls, value: str) -> RecurrenceRule:
        fields: dict[str, Any] = {}
        for part in value.strip().split(";"):
            if not part:
                continue
            if "=" not in part:
                raise ValueError(f"invalid RRULE component {part!r}")
            key, raw = part.split("=", 1)
            key = key.upper()
            values = raw.split(",")
            if key == "FREQ":
                fields["frequency"] = values[0]
            elif key == "INTERVAL":
                fields["interval"] = int(values[0])
            elif key == "COUNT":
                fields["count"] = int(values[0])
            elif key == "UNTIL":
                fields["until"] = _parse_ical_temporal(values[0])
            elif key == "BYDAY":
                fields["by_days"] = tuple(WeekDay.parse(v) for v in values)
            elif key == "BYMONTH":
                fields["by_months"] = tuple(int(v) for v in values)
            elif key == "BYMONTHDAY":
                fields["by_month_days"] = tuple(int(v) for v in values)
            elif key == "BYWEEKNO":
                fields["by_week_numbers"] = tuple(int(v) for v in values)
            elif key == "BYYEARDAY":
                fields["by_year_days"] = tuple(int(v) for v in values)
            elif key == "BYHOUR":
                fields["by_hours"] = tuple(int(v) for v in values)
            elif key == "BYMINUTE":
                fields["by_minutes"] = tuple(int(v) for v in values)
            elif key == "BYSECOND":
                fields["by_seconds"] = tuple(int(v) for v in values)
            elif key == "BYSETPOS":
                fields["by_set_positions"] = tuple(int(v) for v in values)
            elif key == "WKST":
                fields["week_start"] = WeekDay.parse(values[0]).weekday
            else:
                raise UnsupportedRecurrenceError(f"RRULE component {key} is not supported")
        if "frequency" not in fields:
            raise ValueError("RRULE requires FREQ")
        return cls(**fields)

    from_ical = parse

    def to_ical(self) -> str:
        parts = [f"FREQ={RecurrenceFrequency.coerce(self.frequency).value}"]
        if self.interval != 1:
            parts.append(f"INTERVAL={self.interval}")
        if self.count is not None:
            parts.append(f"COUNT={self.count}")
        if self.until is not None:
            parts.append(f"UNTIL={_format_ical_temporal(self.until)}")
        if self.by_days:
            parts.append("BYDAY=" + ",".join(map(str, self.by_days)))
        for key, values in (
            ("BYMONTH", self.by_months),
            ("BYMONTHDAY", self.by_month_days),
            ("BYWEEKNO", self.by_week_numbers),
            ("BYYEARDAY", self.by_year_days),
            ("BYHOUR", self.by_hours),
            ("BYMINUTE", self.by_minutes),
            ("BYSECOND", self.by_seconds),
            ("BYSETPOS", self.by_set_positions),
        ):
            if values:
                parts.append(key + "=" + ",".join(str(v) for v in values))
        if self.week_start != 0:
            parts.append("WKST=" + _WEEKDAY_NAMES[self.week_start])
        return ";".join(parts)

    serialize = to_ical


@dataclass(frozen=True, slots=True)
class RecurrenceException:
    original_start: datetime
    modified_start: datetime | None = None
    modified_end: datetime | None = None
    subject: str | None = None
    location: str | None = None
    deleted: bool = False
    extended_properties: dict[str, Any] = field(default_factory=dict)

    @property
    def is_deleted(self) -> bool:
        return self.deleted or self.modified_start is None

    def to_dict(self) -> dict[str, Any]:
        return {
            "original_start": self.original_start.isoformat(),
            "modified_start": self.modified_start.isoformat() if self.modified_start else None,
            "modified_end": self.modified_end.isoformat() if self.modified_end else None,
            "subject": self.subject,
            "location": self.location,
            "deleted": self.deleted,
            "extended_properties": self.extended_properties,
        }

    @classmethod
    def from_dict(cls, value: dict[str, Any]) -> RecurrenceException:
        return cls(
            datetime.fromisoformat(value["original_start"]),
            datetime.fromisoformat(value["modified_start"]) if value.get("modified_start") else None,
            datetime.fromisoformat(value["modified_end"]) if value.get("modified_end") else None,
            value.get("subject"),
            value.get("location"),
            bool(value.get("deleted", False)),
            dict(value.get("extended_properties", {})),
        )


ExceptionInfo = RecurrenceException


def _no_transition() -> dict[str, int]:
    return {"month": 0, "day_of_week": 0, "day": 0, "hour": 0, "minute": 0}


def _system_time(value: dict[str, int]) -> bytes:
    return struct.pack(
        "<8H", 0, value["month"], value["day_of_week"], value["day"], value["hour"], value["minute"], 0, 0
    )


def _rule_to_bytes(rule: dict[str, Any]) -> bytes:
    return (
        struct.pack("<BBHHH", 2, 1, 0x003E, rule.get("flags", 2), rule.get("year", 1601))
        + b"\x00" * 14
        + struct.pack("<iii", rule["bias"], rule.get("standard_bias", 0), rule.get("daylight_bias", 0))
        + _system_time(rule["standard_date"])
        + _system_time(rule["daylight_date"])
    )


def _rule_from_bytes(raw: bytes) -> dict[str, Any]:
    _major, _minor, _reserved, flags, year = struct.unpack_from("<BBHHH", raw)
    bias, standard_bias, daylight_bias = struct.unpack_from("<iii", raw, 22)

    def system_time(offset: int) -> dict[str, int]:
        _y, month, dow, day, hour, minute, _s, _ms = struct.unpack_from("<8H", raw, offset)
        return {"month": month, "day_of_week": dow, "day": day, "hour": hour, "minute": minute}

    return {
        "year": year,
        "flags": flags,
        "bias": bias,
        "standard_bias": standard_bias,
        "daylight_bias": daylight_bias,
        "standard_date": system_time(34),
        "daylight_date": system_time(50),
    }


def _zone_transitions(tzid: str, year: int = 2024) -> tuple[dict[str, int], dict[str, int]] | None:
    """The (daylight start, standard start) rules of a zone as ``month, weekday, nth, wall time``; ``None`` if unknown."""
    try:
        from zoneinfo import ZoneInfo

        zone = ZoneInfo(tzid)
    except Exception:
        return None

    found: list[tuple[datetime, bool]] = []
    previous = datetime(year, 1, 1, tzinfo=UTC).astimezone(zone).utcoffset()
    moment = datetime(year, 1, 1, tzinfo=UTC)
    while moment.year == year:
        moment += timedelta(hours=1)
        offset = moment.astimezone(zone).utcoffset()
        if offset != previous:
            wall = (moment - timedelta(hours=1)).astimezone(zone).replace(tzinfo=None) + timedelta(hours=1)
            found.append((wall, bool(offset and previous and offset > previous)))
            previous = offset
    starts = [wall for wall, to_daylight in found if to_daylight]
    ends = [wall for wall, to_daylight in found if not to_daylight]
    if len(starts) != 1 or len(ends) != 1:
        return None

    def as_rule(wall: datetime) -> dict[str, int]:
        nth = (wall.day - 1) // 7 + 1
        if wall.day + 7 > _calendar.monthrange(wall.year, wall.month)[1]:
            nth = 5
        return {
            "month": wall.month,
            "day_of_week": (wall.weekday() + 1) % 7,
            "day": nth,
            "hour": wall.hour,
            "minute": wall.minute,
        }

    return as_rule(starts[0]), as_rule(ends[0])


@dataclass(frozen=True, slots=True)
class TimeZoneDefinition:
    """A portable definition for a MAPI appointment time zone.

    ``tzid`` is used with :mod:`zoneinfo` when available; offsets preserve the
    original MAPI local-time meaning even when no IANA zone is installed.
    """

    tzid: str = "UTC"
    standard_offset: int = 0
    daylight_offset: int | None = None
    standard_name: str = "STD"
    daylight_name: str = "DST"
    rules: tuple[dict[str, Any], ...] = field(default=(), compare=False)

    def __post_init__(self) -> None:
        if not -24 * 60 <= self.standard_offset <= 24 * 60:
            raise ValueError("standard_offset must be minutes in the range -1440..1440")
        if self.daylight_offset is not None and not -24 * 60 <= self.daylight_offset <= 24 * 60:
            raise ValueError("daylight_offset must be minutes in the range -1440..1440")

    def to_dict(self) -> dict[str, Any]:
        return {
            "tzid": self.tzid,
            "standard_offset": self.standard_offset,
            "daylight_offset": self.daylight_offset,
            "standard_name": self.standard_name,
            "daylight_name": self.daylight_name,
            "rules": list(self.rules),
        }

    @classmethod
    def from_dict(cls, value: dict[str, Any]) -> TimeZoneDefinition:
        return cls(
            str(value.get("tzid", "UTC")),
            int(value.get("standard_offset", 0)),
            value.get("daylight_offset"),
            str(value.get("standard_name", "STD")),
            str(value.get("daylight_name", "DST")),
            tuple(value.get("rules", ())),
        )

    def to_bytes(self) -> bytes:
        """The MS-OXOCAL ``TimeZoneDefinition`` (2.2.1.39, ``PidLidAppointmentTimeZoneDefinitionRecur``)."""
        name = self.tzid.encode("utf-16-le")
        if len(name) > 2 * 0xFF:
            raise ValueError("the time-zone key name is too long")
        rules = [_rule_to_bytes(rule) for rule in (self.rules or self._derive_rules())]
        header = 2 + 2 + len(name) + 2
        return (
            struct.pack("<BBHHH", 2, 1, header, 2, len(self.tzid))
            + name
            + struct.pack("<H", len(rules))
            + b"".join(rules)
        )

    @classmethod
    def from_bytes(cls, value: bytes | bytearray | memoryview) -> TimeZoneDefinition:
        raw = bytes(value)
        if len(raw) < 8:
            raise ValueError("truncated time-zone definition")
        major, _minor, header, _reserved, key_length = struct.unpack_from("<BBHHH", raw)
        if major != 2:
            raise ValueError(f"unsupported time-zone definition version {major}")
        end = 8 + key_length * 2
        if len(raw) < end + 2:
            raise ValueError("truncated time-zone definition")
        tzid = raw[8:end].decode("utf-16-le", "replace")
        count = struct.unpack_from("<H", raw, end)[0]
        offset = end + 2
        if len(raw) < offset + 66 * count:
            raise ValueError("truncated time-zone definition rules")
        rules = tuple(_rule_from_bytes(raw[offset + 66 * index : offset + 66 * (index + 1)]) for index in range(count))
        if not rules:
            return cls(tzid)
        current = next((rule for rule in rules if rule["flags"] & 2), rules[-1])
        standard = -(current["bias"] + current["standard_bias"])
        daylight = (
            -(current["bias"] + current["daylight_bias"])
            if current["daylight_bias"] != current["standard_bias"]
            else None
        )
        return cls(tzid, standard, daylight, rules=rules)

    def _derive_rules(self) -> tuple[dict[str, Any], ...]:
        """One rule of the model; the transitions of a daylight-saving zone come from the installed zone data."""
        rule: dict[str, Any] = {
            "year": 1601,
            "flags": 2,
            "bias": -self.standard_offset,
            "standard_bias": 0,
            "daylight_bias": -(self.daylight_offset - self.standard_offset) if self.daylight_offset is not None else 0,
            "standard_date": _no_transition(),
            "daylight_date": _no_transition(),
        }
        if self.daylight_offset is not None:
            found = _zone_transitions(self.tzid)
            if found is not None:
                rule["daylight_date"], rule["standard_date"] = found
        return (rule,)

    def tzinfo(self) -> tzinfo:
        if self.tzid:
            try:
                from zoneinfo import ZoneInfo

                return ZoneInfo(self.tzid)
            except (ImportError, KeyError):
                pass
        from datetime import timezone

        return timezone(timedelta(minutes=self.standard_offset), name=self.tzid or "MAPI")


_EPOCH_1601 = datetime(1601, 1, 1)
_NEVER_END_DATE = 0x5AE980DF
_DAY_MASK_WEEKDAYS = 0b0111110  # Monday..Friday (bit 0 is Sunday)


def _to_minutes(value: datetime | date) -> int:
    """Minutes since 1601-01-01 of a local date or date and time (MS-OXOCAL 2.2.1.44.1)."""
    current = datetime.combine(value, time()) if not isinstance(value, datetime) else value.replace(tzinfo=None)
    return int((current - _EPOCH_1601).total_seconds() // 60)


def _from_minutes(value: int) -> datetime:
    return _EPOCH_1601 + timedelta(minutes=value)


def _mapi_day_bit(weekday: int) -> int:
    """Bit of a (Monday = 0) weekday in the day mask of the structures (bit 0 is Sunday)."""
    return 1 << ((weekday + 1) % 7)


def _month_index(value: datetime | date) -> int:
    return (value.year - 1601) * 12 + value.month - 1


def _clamped_days(day: int) -> tuple[int, ...]:
    """The month days of the RFC 5545 form of "day 29 or 30, or the last day of a shorter month" (what Outlook does).

    With ``BYSETPOS=-1`` the last of these days that the month has is taken.
    """
    return tuple(range(28, day + 1))


def _clamped_day(rule: RecurrenceRule) -> int | None:
    """The day (29 or 30) of a rule in the form of :func:`_clamped_days`, ``None`` for any other rule."""
    days = tuple(rule.by_month_days)
    if (
        tuple(rule.by_set_positions) == (-1,)
        and days
        and days == tuple(range(28, days[-1] + 1))
        and days[-1] in (29, 30)
    ):
        return days[-1]
    return None


def _first_date_time(
    frequency: RecurrenceFrequency, pattern: PatternType, period: int, start: datetime, first_dow: int
) -> int:
    """``FirstDateTime`` as Outlook writes it: the position of the series in its own period (MS-OXOCAL 2.2.1.44.1)."""
    midnight = datetime.combine(start.date(), time())
    if pattern is PatternType.DAY:
        return _to_minutes(midnight) % period
    if pattern is PatternType.WEEK:
        back = ((midnight.weekday() + 1) % 7 - first_dow) % 7  # days since the first day of the week (0 = Sunday)
        return _to_minutes(midnight - timedelta(days=back)) % (10080 * period)
    index = _month_index(midnight) % period
    return _to_minutes(datetime(1601 + index // 12, 1 + index % 12, 1)) if index < 99 * 12 else 0


@dataclass(frozen=True, slots=True)
class RecurrencePattern:
    """MS-OXOCAL ``RecurrencePattern`` (2.2.1.44.1) as it is stored in a task (``PidLidTaskRecurrence``).

    ``period`` is in the unit of the wire format: minutes for ``DAILY`` (1440 per day), weeks for
    ``WEEKLY``, months for ``MONTHLY`` and ``YEARLY`` (12 per year); ``interval`` gives days, weeks, months
    or years. Dates are local dates (midnight) of minutes since 1601; ``end_date`` is the date of the last
    occurrence (a far date for a series without an end).
    """

    frequency: RecurrenceFrequency | str
    pattern_type: PatternType | int = PatternType.DAY
    calendar_type: int = 0
    period: int = 1440
    start_date: datetime | date | None = None
    end_date: datetime | date | None = None
    end_type: EndType | int = EndType.NEVER
    occurrence_count: int = 0
    first_day_of_week: int = 0
    pattern_type_specific: bytes = b""
    deleted_instance_dates: tuple[datetime | date, ...] = ()
    modified_instance_dates: tuple[datetime | date, ...] = ()
    reader_version: int = 0x3004
    writer_version: int = 0x3004
    sliding_flag: int = 0
    first_date_time: datetime | date | None = None

    def __post_init__(self) -> None:
        object.__setattr__(self, "frequency", RecurrenceFrequency.coerce(self.frequency))
        try:
            object.__setattr__(self, "pattern_type", PatternType(int(self.pattern_type)))
            object.__setattr__(self, "end_type", EndType(int(self.end_type)))
        except ValueError as exc:
            raise ValueError(f"invalid MAPI recurrence enumeration value: {exc}") from exc
        if self.period < 1 or self.occurrence_count < 0 or not 0 <= self.first_day_of_week <= 6:
            raise ValueError("invalid recurrence period, occurrence count, or first day of week")
        specific = bytes(self.pattern_type_specific)
        size = _specific_size(PatternType(self.pattern_type))
        if self.pattern_type is PatternType.DAY and specific in (b"\x00\x00\x00\x00",):
            specific = b""  # older callers passed four zero bytes for a daily pattern
        if len(specific) != size:
            raise ValueError(
                f"pattern_type_specific requires {size} bytes for {PatternType(int(self.pattern_type)).name}"
            )
        object.__setattr__(self, "pattern_type_specific", specific)
        deleted = tuple(self.deleted_instance_dates)
        modified = tuple(self.modified_instance_dates)
        if len(modified) > len(deleted):
            raise ValueError("modified instance count cannot exceed deleted instance count")
        object.__setattr__(self, "deleted_instance_dates", deleted)
        object.__setattr__(self, "modified_instance_dates", modified)

    # ---------------------------------------------------------------- derived values
    @property
    def interval(self) -> int:
        """The period in days (``DAILY``), weeks, months or years (``YEARLY``)."""
        if self.frequency is RecurrenceFrequency.DAILY:
            return max(1, self.period // 1440)
        if self.frequency is RecurrenceFrequency.YEARLY:
            return max(1, self.period // 12)
        return self.period

    # ------------------------------------------------------------------------ wire
    @staticmethod
    def _minute(value: datetime | date) -> int:
        return _to_minutes(value)

    @staticmethod
    def _from_minute(value: int) -> datetime:
        return _from_minutes(value)

    def to_bytes(self) -> bytes:
        def u32(value: int) -> bytes:
            if not 0 <= value <= 0xFFFFFFFF:
                raise ValueError("MAPI recurrence field does not fit uint32")
            return struct.pack("<I", value)

        start = self.start_date or _EPOCH_1601
        first = self.first_date_time
        first_minutes = (
            _to_minutes(first)
            if first is not None
            else _first_date_time(
                RecurrenceFrequency.coerce(self.frequency),
                PatternType(self.pattern_type),
                self.period,
                _midnight_of(start),
                self.first_day_of_week,
            )
        )
        result = struct.pack(
            "<HHHHH",
            self.reader_version,
            self.writer_version,
            _frequency_value(self.frequency),
            int(self.pattern_type),
            self.calendar_type,
        )
        result += u32(first_minutes) + u32(self.period) + u32(self.sliding_flag) + self.pattern_type_specific
        result += u32(int(self.end_type)) + u32(self.occurrence_count) + u32(self.first_day_of_week)
        result += u32(len(self.deleted_instance_dates)) + b"".join(
            u32(_to_minutes(v)) for v in self.deleted_instance_dates
        )
        result += u32(len(self.modified_instance_dates)) + b"".join(
            u32(_to_minutes(v)) for v in self.modified_instance_dates
        )
        result += u32(_to_minutes(start))
        if self.end_type in (EndType.NEVER, EndType.NEVER_ALTERNATE) and self.end_date is None:
            result += u32(_NEVER_END_DATE)
        else:
            result += u32(_to_minutes(self.end_date or start))
        return result

    @classmethod
    def _read(cls, raw: bytes, offset: int = 0) -> tuple[RecurrencePattern, int]:
        def need(count: int) -> None:
            if offset + count > len(raw):
                raise ValueError("truncated MAPI recurrence pattern")

        need(22)
        reader, writer, freq_value, pattern_value, calendar_type, first, period, sliding = struct.unpack_from(
            "<HHHHHIII", raw, offset
        )
        offset += 22
        try:
            pattern = PatternType(pattern_value)
        except ValueError as exc:
            raise ValueError(f"unknown recurrence pattern type 0x{pattern_value:04X}") from exc
        size = _specific_size(pattern)
        need(size)
        specific = raw[offset : offset + size]
        offset += size
        need(16)
        end_type, count, first_dow, deleted_count = struct.unpack_from("<4I", raw, offset)
        offset += 16
        need(deleted_count * 4 + 4)
        deleted = tuple(_from_minutes(v) for v in struct.unpack_from(f"<{deleted_count}I", raw, offset))
        offset += deleted_count * 4
        modified_count = struct.unpack_from("<I", raw, offset)[0]
        offset += 4
        need(modified_count * 4 + 8)
        modified = tuple(_from_minutes(v) for v in struct.unpack_from(f"<{modified_count}I", raw, offset))
        offset += modified_count * 4
        start_minute, end_minute = struct.unpack_from("<II", raw, offset)
        offset += 8
        if first_dow > 6:
            raise ValueError("recurrence first day of week is out of range")
        try:
            result = cls(
                _frequency_from_value(freq_value),
                pattern,
                calendar_type,
                period or 1,
                _from_minutes(start_minute),
                _from_minutes(end_minute),
                EndType(end_type),
                count,
                first_dow,
                specific,
                deleted,
                modified,
                reader,
                writer,
                sliding,
                _from_minutes(first),
            )
        except ValueError as exc:
            raise ValueError(f"invalid MAPI recurrence pattern: {exc}") from exc
        return result, offset

    @classmethod
    def from_bytes(cls, data: bytes | bytearray | memoryview) -> RecurrencePattern:
        raw = bytes(data)
        result, offset = cls._read(raw)
        if offset != len(raw):
            raise ValueError("trailing bytes in MAPI recurrence pattern")
        return result

    read = from_bytes

    # ------------------------------------------------------------- RFC 5545 mapping
    @classmethod
    def from_rule(
        cls,
        rule: RecurrenceRule,
        start: datetime,
        *,
        duration: timedelta | None = None,
        exceptions: Iterable[RecurrenceException] = (),
    ) -> RecurrencePattern:
        """The MAPI form of a rule; a rule that Outlook cannot express raises :class:`UnsupportedRecurrenceError`."""
        frequency = RecurrenceFrequency.coerce(rule.frequency)
        if frequency in _SUB_DAILY:
            raise UnsupportedRecurrenceError(
                "a rule that repeats more often than daily cannot be represented by MAPI recurrence"
            )
        if rule.by_week_numbers or rule.by_year_days or rule.by_hours or rule.by_minutes or rule.by_seconds:
            raise UnsupportedRecurrenceError("the requested RRULE filters cannot be represented by MAPI recurrence")
        start = _midnight_of(start)
        days = rule.by_days
        wire_frequency = frequency
        specific = b""
        if frequency is RecurrenceFrequency.DAILY:
            if days or rule.by_months or rule.by_month_days or rule.by_set_positions:
                if (
                    rule.interval == 1
                    and not rule.by_months
                    and not rule.by_month_days
                    and not rule.by_set_positions
                    and all(d.ordinal is None for d in days)
                    and {d.weekday for d in days} == {0, 1, 2, 3, 4}
                ):
                    pattern_type, period, wire_frequency = PatternType.WEEK, 1, RecurrenceFrequency.WEEKLY
                    specific = struct.pack("<I", _DAY_MASK_WEEKDAYS)
                else:
                    raise UnsupportedRecurrenceError(
                        "a daily RRULE with BY* parts other than the weekdays cannot be represented by MAPI recurrence"
                    )
            else:
                pattern_type, period = PatternType.DAY, rule.interval * 1440
        elif frequency is RecurrenceFrequency.WEEKLY:
            if (
                rule.by_months
                or rule.by_month_days
                or rule.by_set_positions
                or any(d.ordinal is not None for d in days)
            ):
                raise UnsupportedRecurrenceError(
                    "a weekly RRULE with BY* parts other than BYDAY cannot be represented by MAPI recurrence"
                )
            mask = 0
            for entry in days or (WeekDay(start.weekday()),):
                mask |= _mapi_day_bit(entry.weekday)
            pattern_type, period, specific = PatternType.WEEK, rule.interval, struct.pack("<I", mask)
        else:
            monthly = frequency is RecurrenceFrequency.MONTHLY
            period = rule.interval if monthly else rule.interval * 12
            if not monthly and rule.by_months and tuple(rule.by_months) != (start.month,):
                raise UnsupportedRecurrenceError(
                    "a yearly RRULE must recur in the month of its start to be represented by MAPI recurrence"
                )
            if monthly and rule.by_months:
                raise UnsupportedRecurrenceError("BYMONTH in a monthly RRULE cannot be represented by MAPI recurrence")
            if days:
                ordinals = {d.ordinal for d in days}
                if len(ordinals) != 1 or rule.by_month_days:
                    raise UnsupportedRecurrenceError("this BYDAY combination cannot be represented by MAPI recurrence")
                ordinal = next(iter(ordinals))
                if ordinal is None:
                    if len(rule.by_set_positions) != 1:
                        raise UnsupportedRecurrenceError(
                            "BYDAY without an ordinal needs one BYSETPOS to be represented by MAPI recurrence"
                        )
                    ordinal = rule.by_set_positions[0]
                elif rule.by_set_positions:
                    raise UnsupportedRecurrenceError(
                        "BYSETPOS with ordinal BYDAY cannot be represented by MAPI recurrence"
                    )
                if ordinal == -1:
                    ordinal = 5
                if not 1 <= ordinal <= 5:
                    raise UnsupportedRecurrenceError(
                        "only the first to fourth and the last weekday of a month can be represented by MAPI recurrence"
                    )
                mask = 0
                for entry in days:
                    mask |= _mapi_day_bit(entry.weekday)
                pattern_type, specific = PatternType.MONTH_NTH, struct.pack("<II", mask, ordinal)
            else:
                clamped = _clamped_day(rule)
                if clamped is None and (rule.by_set_positions or len(rule.by_month_days) > 1):
                    raise UnsupportedRecurrenceError(
                        "several days of the month cannot be represented by MAPI recurrence"
                    )
                day = clamped or (rule.by_month_days[0] if rule.by_month_days else start.day)
                if clamped is None and day in (29, 30):
                    raise UnsupportedRecurrenceError(
                        "Outlook moves day 29 and 30 into a shorter month, RFC 5545 skips the month: write the rule as "
                        "BYMONTHDAY=28,29(,30);BYSETPOS=-1 to ask for Outlook's behaviour"
                    )
                if day == -1:
                    day = 31  # the last day of the month (a day beyond the month's length is clamped)
                if not 1 <= day <= 31:
                    raise UnsupportedRecurrenceError("this day of the month cannot be represented by MAPI recurrence")
                pattern_type, specific = PatternType.MONTH, struct.pack("<I", day)
        first_dow = _mapi_first_dow(rule.week_start, inverse=True) if pattern_type is PatternType.WEEK else 0
        if rule.count is not None:
            end_type, end_date = EndType.OCCURRENCES, _series_end(rule, start, frequency)
        elif rule.until is not None:
            until = rule.until if isinstance(rule.until, datetime) else datetime.combine(rule.until, time())
            end_type, end_date = EndType.DATE, datetime.combine(until.replace(tzinfo=None).date(), time())
        else:
            end_type, end_date = EndType.NEVER, None
        first = _first_date_time(wire_frequency, pattern_type, period, start, first_dow)
        deleted, modified = _instance_dates(exceptions)
        return cls(
            wire_frequency,
            pattern_type,
            0,
            period,
            start,
            end_date,
            end_type,
            rule.count or 0,
            first_dow,
            specific,
            deleted,
            modified,
            0x3004,
            0x3004,
            0,
            _from_minutes(first),
        )

    def to_rule(self) -> RecurrenceRule:
        """The RFC 5545 rule of the pattern (``UnsupportedRecurrenceError`` for a Hijri or lunar pattern)."""
        if self.calendar_type not in (0, 1) or self.pattern_type in (
            PatternType.HIJRI_MONTH,
            PatternType.HIJRI_MONTH_NTH,
            PatternType.HIJRI_MONTH_END,
        ):
            raise UnsupportedRecurrenceError("recurrence in a non-Gregorian calendar is not supported")
        count = self.occurrence_count if self.end_type is EndType.OCCURRENCES and self.occurrence_count else None
        until = None
        if self.end_type is EndType.DATE and self.end_date is not None:
            until = datetime.combine(
                self.end_date.date() if isinstance(self.end_date, datetime) else self.end_date, time(23, 59, 59)
            )
        week_start = _mapi_first_dow(self.first_day_of_week)
        if self.pattern_type is PatternType.DAY:
            if self.period % 1440:
                raise UnsupportedRecurrenceError("a daily recurrence period that is not whole days is not supported")
            return RecurrenceRule(RecurrenceFrequency.DAILY, self.period // 1440, count=count, until=until)
        if self.pattern_type is PatternType.WEEK:
            mask = struct.unpack("<I", self.pattern_type_specific)[0]
            weekdays = tuple(WeekDay(w) for w in range(7) if mask & _mapi_day_bit(w))
            return RecurrenceRule(
                RecurrenceFrequency.WEEKLY,
                self.period,
                by_days=weekdays,
                week_start=week_start,
                count=count,
                until=until,
            )
        yearly = self.frequency is RecurrenceFrequency.YEARLY
        interval = self.period // 12 if yearly else self.period
        if yearly and self.period % 12:
            raise UnsupportedRecurrenceError("a yearly recurrence period that is not whole years is not supported")
        months = (self.start_date.month,) if yearly and self.start_date is not None else ()
        frequency = RecurrenceFrequency.YEARLY if yearly else RecurrenceFrequency.MONTHLY
        if self.pattern_type is PatternType.MONTH_END:
            return RecurrenceRule(frequency, interval, by_months=months, by_month_days=(-1,), count=count, until=until)
        if self.pattern_type is PatternType.MONTH:
            day = struct.unpack("<I", self.pattern_type_specific)[0]
            if day in (29, 30):
                return RecurrenceRule(
                    frequency,
                    interval,
                    by_months=months,
                    by_month_days=_clamped_days(day),
                    by_set_positions=(-1,),
                    count=count,
                    until=until,
                )
            return RecurrenceRule(
                frequency,
                interval,
                by_months=months,
                by_month_days=(-1 if day >= 31 else day,),
                count=count,
                until=until,
            )
        mask, ordinal = struct.unpack("<II", self.pattern_type_specific)
        numbers = tuple(w for w in range(7) if mask & _mapi_day_bit(w))
        if len(numbers) == 1:
            return RecurrenceRule(
                frequency,
                interval,
                by_months=months,
                by_days=(WeekDay(numbers[0], -1 if ordinal >= 5 else ordinal),),
                count=count,
                until=until,
            )
        return RecurrenceRule(
            frequency,
            interval,
            by_months=months,
            by_days=tuple(WeekDay(w) for w in numbers),
            by_set_positions=(-1 if ordinal >= 5 else ordinal,),
            count=count,
            until=until,
        )

    recur_frequency = property(lambda self: _frequency_value(self.frequency))
    first_dow = property(lambda self: self.first_day_of_week)


def _specific_size(pattern: PatternType) -> int:
    if pattern is PatternType.DAY:
        return 0
    return 8 if pattern in (PatternType.MONTH_NTH, PatternType.HIJRI_MONTH_NTH) else 4


def _midnight_of(value: datetime | date) -> datetime:
    return datetime.combine(value.date() if isinstance(value, datetime) else value, time())


def _mapi_first_dow(value: int, inverse: bool = False) -> int:
    """``FirstDOW`` counts from Sunday = 0; Python (and ``WKST``) from Monday = 0. Converts either way."""
    return (value + 1) % 7 if inverse else (value - 1) % 7


def _instance_dates(exceptions: Iterable[RecurrenceException]) -> tuple[tuple[datetime, ...], tuple[datetime, ...]]:
    """``DeletedInstanceDates`` (deleted and moved instances) and ``ModifiedInstanceDates`` (the new dates), ascending."""
    deleted: list[datetime] = []
    modified: list[datetime] = []
    for item in exceptions:
        deleted.append(_midnight_of(item.original_start))
        if not item.deleted and item.modified_start is not None:
            modified.append(_midnight_of(item.modified_start))
    return tuple(sorted(deleted)), tuple(sorted(modified))


def _series_end(rule: RecurrenceRule, start: datetime, frequency: RecurrenceFrequency) -> datetime:
    """The date of the last occurrence of a series that ends after a number of occurrences."""
    try:
        last = RecurrenceEvaluator.evaluate_rule(start, rule, max_occurrences=rule.count or 1)
        return _midnight_of(last[-1]) if last else start
    except (ValueError, UnsupportedRecurrenceError):
        return start


# ------------------------------------------------------------------- exceptions (OXOCAL)
class OverrideFlags(IntEnum):
    SUBJECT = 0x0001
    MEETING_TYPE = 0x0002
    REMINDER_DELTA = 0x0004
    REMINDER = 0x0008
    LOCATION = 0x0010
    BUSY_STATUS = 0x0020
    ATTACHMENT = 0x0040
    SUB_TYPE = 0x0080
    APPOINTMENT_COLOR = 0x0100
    EXCEPTIONAL_BODY = 0x0200


def _decode_ansi(value: bytes) -> str:
    try:
        return value.decode("cp1252")
    except UnicodeDecodeError:
        return value.decode("latin-1")


@dataclass(slots=True)
class ExceptionRecord:
    """``ExceptionInfo`` and ``ExtendedException`` (MS-OXOCAL 2.2.1.44.2 and 2.2.1.44.3) of one changed instance."""

    start: datetime
    end: datetime
    original_start: datetime
    override_flags: int = 0
    subject: str | None = None
    meeting_type: int | None = None
    reminder_delta: int | None = None
    reminder_set: int | None = None
    location: str | None = None
    busy_status: int | None = None
    attachment: int | None = None
    sub_type: int | None = None
    appointment_color: int | None = None
    #: The flags of the properties that changed (writer version 0x3009 and later); ``None`` when absent.
    change_highlight: int | None = None
    reserved_block_ee1: bytes = b""
    extended_start: datetime | None = None
    extended_end: datetime | None = None
    extended_original_start: datetime | None = None
    wide_subject: str | None = None
    wide_location: str | None = None
    reserved_block_ee2: bytes = b""

    def to_recurrence_exception(self) -> RecurrenceException:
        return RecurrenceException(
            self.original_start,
            self.start,
            self.end,
            self.wide_subject if self.wide_subject is not None else self.subject,
            self.wide_location if self.wide_location is not None else self.location,
        )

    @classmethod
    def from_recurrence_exception(cls, item: RecurrenceException, *, writer_version: int = 0x3009) -> ExceptionRecord:
        flags = 0
        if item.subject is not None:
            flags |= OverrideFlags.SUBJECT
        if item.location is not None:
            flags |= OverrideFlags.LOCATION
        start = item.modified_start or item.original_start
        end = item.modified_end or start
        record = cls(start, end, item.original_start, flags, item.subject, location=item.location)
        if writer_version >= 0x3009:
            record.change_highlight = 0
        if item.subject is not None or item.location is not None:
            record.extended_start, record.extended_end, record.extended_original_start = start, end, item.original_start
            record.wide_subject, record.wide_location = item.subject, item.location
        return record


class _Cursor:
    def __init__(self, raw: bytes, offset: int = 0) -> None:
        self.raw, self.offset = raw, offset

    def take(self, count: int) -> bytes:
        if count < 0 or self.offset + count > len(self.raw):
            raise ValueError("truncated MAPI appointment recurrence pattern")
        value = self.raw[self.offset : self.offset + count]
        self.offset += count
        return value

    def unpack(self, fmt: str) -> tuple[Any, ...]:
        return struct.unpack(fmt, self.take(struct.calcsize(fmt)))

    @property
    def remaining(self) -> int:
        return len(self.raw) - self.offset


@dataclass
class AppointmentRecurrencePattern:
    """MS-OXOCAL ``AppointmentRecurrencePattern`` (2.2.1.44.5): the recurrence of an appointment with its changed instances."""

    pattern: RecurrencePattern
    reader_version2: int = 0x3006
    writer_version2: int = 0x3009
    start_time_offset: int = 0
    end_time_offset: int = 0
    exceptions: list[ExceptionRecord] = field(default_factory=list)
    reserved_block1: bytes = b""
    #: ``None`` when the structure ends after the extended exceptions (older writers).
    reserved_block2: bytes | None = b""

    # ------------------------------------------------------------------ building
    @classmethod
    def create(
        cls,
        pattern: RecurrencePattern,
        start: datetime | None = None,
        end: datetime | None = None,
        exceptions: Iterable[RecurrenceException] = (),
    ) -> AppointmentRecurrencePattern:
        """Combine a pattern with the time of day of the series and its deleted and moved instances."""
        items = list(exceptions)
        deleted, modified = _instance_dates(items)
        pattern = replace_pattern(
            pattern, deleted_instance_dates=deleted, modified_instance_dates=modified, writer_version=0x3004
        )
        start_offset = start.hour * 60 + start.minute if isinstance(start, datetime) else 0
        length = (
            int((end - start).total_seconds() // 60) if isinstance(start, datetime) and isinstance(end, datetime) else 0
        )
        records = [
            ExceptionRecord.from_recurrence_exception(item)
            for item in items
            if not item.deleted and item.modified_start is not None
        ]
        records.sort(key=lambda record: record.original_start)
        return cls(pattern, 0x3006, 0x3009, start_offset, start_offset + max(length, 0), records)

    def to_recurrence_exceptions(self) -> list[RecurrenceException]:
        """Deleted instances (the deleted dates without a changed instance) and the changed ones."""
        changed = {record.original_start.date() for record in self.exceptions}
        result = [
            RecurrenceException(_midnight_of(value) + timedelta(minutes=self.start_time_offset), deleted=True)
            for value in self.pattern.deleted_instance_dates
            if (value.date() if isinstance(value, datetime) else value) not in changed
        ]
        result.extend(record.to_recurrence_exception() for record in self.exceptions)
        return sorted(result, key=lambda item: item.original_start)

    # ---------------------------------------------------------------------- wire
    def to_bytes(self) -> bytes:
        count = len(self.exceptions)
        if count > 0xFFFF:
            raise ValueError("too many exceptions")
        out = bytearray(self.pattern.to_bytes())
        out += struct.pack(
            "<IIIIH", self.reader_version2, self.writer_version2, self.start_time_offset, self.end_time_offset, count
        )
        for record in self.exceptions:
            out += struct.pack(
                "<III", _to_minutes(record.start), _to_minutes(record.end), _to_minutes(record.original_start)
            )
            flags = record.override_flags
            out += struct.pack("<H", flags)
            if flags & OverrideFlags.SUBJECT:
                encoded = (record.subject or "").encode("cp1252", "replace")
                out += struct.pack("<HH", len(encoded) + 1, len(encoded)) + encoded
            for flag, value in (
                (OverrideFlags.MEETING_TYPE, record.meeting_type),
                (OverrideFlags.REMINDER_DELTA, record.reminder_delta),
                (OverrideFlags.REMINDER, record.reminder_set),
            ):
                if flags & flag:
                    out += struct.pack("<I", value or 0)
            if flags & OverrideFlags.LOCATION:
                encoded = (record.location or "").encode("cp1252", "replace")
                out += struct.pack("<HH", len(encoded) + 1, len(encoded)) + encoded
            for flag, value in (
                (OverrideFlags.BUSY_STATUS, record.busy_status),
                (OverrideFlags.ATTACHMENT, record.attachment),
                (OverrideFlags.SUB_TYPE, record.sub_type),
                (OverrideFlags.APPOINTMENT_COLOR, record.appointment_color),
            ):
                if flags & flag:
                    out += struct.pack("<I", value or 0)
        out += struct.pack("<I", len(self.reserved_block1)) + self.reserved_block1
        for record in self.exceptions:
            if self.writer_version2 >= 0x3009:
                out += struct.pack("<II", 4, record.change_highlight or 0)
            out += struct.pack("<I", len(record.reserved_block_ee1)) + record.reserved_block_ee1
            has_subject = bool(record.override_flags & OverrideFlags.SUBJECT)
            has_location = bool(record.override_flags & OverrideFlags.LOCATION)
            if has_subject or has_location:
                out += struct.pack(
                    "<III",
                    _to_minutes(record.extended_start or record.start),
                    _to_minutes(record.extended_end or record.end),
                    _to_minutes(record.extended_original_start or record.original_start),
                )
            if has_subject:
                text = record.wide_subject if record.wide_subject is not None else (record.subject or "")
                out += struct.pack("<H", len(text)) + text.encode("utf-16-le")
            if has_location:
                text = record.wide_location if record.wide_location is not None else (record.location or "")
                out += struct.pack("<H", len(text)) + text.encode("utf-16-le")
            if has_subject or has_location:
                out += struct.pack("<I", len(record.reserved_block_ee2)) + record.reserved_block_ee2
        if self.reserved_block2 is not None:
            out += struct.pack("<I", len(self.reserved_block2)) + self.reserved_block2
        return bytes(out)

    @classmethod
    def from_bytes(cls, data: bytes | bytearray | memoryview) -> AppointmentRecurrencePattern:
        raw = bytes(data)
        pattern, offset = RecurrencePattern._read(raw)
        cursor = _Cursor(raw, offset)
        reader2, writer2, start_offset, end_offset, count = cursor.unpack("<IIIIH")
        records: list[ExceptionRecord] = []
        for _ in range(count):
            start, end, original, flags = cursor.unpack("<IIIH")
            record = ExceptionRecord(_from_minutes(start), _from_minutes(end), _from_minutes(original), flags)
            if flags & OverrideFlags.SUBJECT:
                _, length = cursor.unpack("<HH")
                record.subject = _decode_ansi(cursor.take(length))
            if flags & OverrideFlags.MEETING_TYPE:
                record.meeting_type = cursor.unpack("<I")[0]
            if flags & OverrideFlags.REMINDER_DELTA:
                record.reminder_delta = cursor.unpack("<I")[0]
            if flags & OverrideFlags.REMINDER:
                record.reminder_set = cursor.unpack("<I")[0]
            if flags & OverrideFlags.LOCATION:
                _, length = cursor.unpack("<HH")
                record.location = _decode_ansi(cursor.take(length))
            if flags & OverrideFlags.BUSY_STATUS:
                record.busy_status = cursor.unpack("<I")[0]
            if flags & OverrideFlags.ATTACHMENT:
                record.attachment = cursor.unpack("<I")[0]
            if flags & OverrideFlags.SUB_TYPE:
                record.sub_type = cursor.unpack("<I")[0]
            if flags & OverrideFlags.APPOINTMENT_COLOR:
                record.appointment_color = cursor.unpack("<I")[0]
            records.append(record)
        reserved1 = cursor.take(cursor.unpack("<I")[0])
        for record in records:
            if writer2 >= 0x3009:
                size = cursor.unpack("<I")[0]
                block = cursor.take(size)
                record.change_highlight = struct.unpack_from("<I", block)[0] if len(block) >= 4 else 0
            record.reserved_block_ee1 = cursor.take(cursor.unpack("<I")[0])
            has_subject = bool(record.override_flags & OverrideFlags.SUBJECT)
            has_location = bool(record.override_flags & OverrideFlags.LOCATION)
            if has_subject or has_location:
                start, end, original = cursor.unpack("<III")
                record.extended_start, record.extended_end, record.extended_original_start = (
                    _from_minutes(start),
                    _from_minutes(end),
                    _from_minutes(original),
                )
            if has_subject:
                record.wide_subject = cursor.take(cursor.unpack("<H")[0] * 2).decode("utf-16-le", "replace")
            if has_location:
                record.wide_location = cursor.take(cursor.unpack("<H")[0] * 2).decode("utf-16-le", "replace")
            if has_subject or has_location:
                record.reserved_block_ee2 = cursor.take(cursor.unpack("<I")[0])
        reserved2: bytes | None = None
        if cursor.remaining:
            reserved2 = cursor.take(cursor.unpack("<I")[0])
        if cursor.remaining:
            raise ValueError("trailing bytes in MAPI appointment recurrence pattern")
        return cls(pattern, reader2, writer2, start_offset, end_offset, records, reserved1, reserved2)

    read = from_bytes


def replace_pattern(pattern: RecurrencePattern, **changes: Any) -> RecurrencePattern:
    """A copy of ``pattern`` with some fields replaced (the dataclass is frozen)."""
    from dataclasses import replace as _replace

    return _replace(pattern, **changes)


_SUB_DAILY = {
    RecurrenceFrequency.HOURLY: timedelta(hours=1),
    RecurrenceFrequency.MINUTELY: timedelta(minutes=1),
    RecurrenceFrequency.SECONDLY: timedelta(seconds=1),
}
# how many periods in a row may select nothing before the rule is taken to be empty (about a year)
_SUB_DAILY_EMPTY_LIMIT = {
    RecurrenceFrequency.HOURLY: 24 * 366 * 8,
    RecurrenceFrequency.MINUTELY: 1440 * 366,
    RecurrenceFrequency.SECONDLY: 86400 * 40,
}


class RecurrenceEvaluator:
    """Generate the occurrence starts of an RFC 5545 recurrence rule.

    The rule is expanded period by period (RFC 5545 3.3.10): every ``INTERVAL``-th day,
    week, month or year is one period; the ``BY...`` parts of the rule select (or, for the
    parts that expand, add) the days of the period and the ``BYHOUR``/``BYMINUTE``/
    ``BYSECOND`` parts the times of the day; ``BYSETPOS`` then picks from the period's
    set. Instances before ``start`` are dropped; ``COUNT`` and ``UNTIL`` end the series.
    """

    def __init__(self, rule: RecurrenceRule | None = None) -> None:
        self.rule = rule

    def evaluate(
        self,
        start: datetime | date,
        rule: RecurrenceRule | None = None,
        *,
        max_occurrences: int = 1000,
        exceptions: Iterable[RecurrenceException] = (),
        range_start: datetime | date | None = None,
        range_end: datetime | date | None = None,
    ) -> list[datetime]:
        """The instances of the series; with ``range_start``/``range_end`` only those inside the range (both ends included).
        ``COUNT`` still counts from the first instance of the series, and ``max_occurrences`` limits what is returned."""
        active = rule or self.rule
        if active is None:
            raise ValueError("a recurrence rule is required")
        if RecurrenceFrequency.coerce(active.frequency) is not RecurrenceFrequency.YEARLY and active.by_week_numbers:
            raise UnsupportedRecurrenceError("BYWEEKNO is only valid with FREQ=YEARLY (RFC 5545 3.3.10)")
        if max_occurrences < 1:
            return []
        all_day = isinstance(start, date) and not isinstance(start, datetime)
        first = start if isinstance(start, datetime) else datetime.combine(start, datetime.min.time())
        exc_by_start = {_exception_key(item.original_start): item for item in exceptions}
        results: list[datetime] = []
        generated = 0
        for candidate in self._candidates(first, active):
            if active.until is not None and _compare_temporal(candidate, active.until) > 0:
                break
            if range_end is not None and _compare_temporal(candidate, range_end) > 0:
                break
            generated += 1
            exception = exc_by_start.get(_exception_key(candidate))
            if exception is not None:
                if exception.is_deleted:
                    if active.count is not None and generated >= active.count:
                        break
                    continue
                candidate = exception.modified_start or candidate
            if range_start is None or _compare_temporal(candidate, range_start) >= 0:
                results.append(candidate)
            if active.count is not None and generated >= active.count:
                break
            if len(results) >= max_occurrences:
                break
        return [item.date() for item in results] if all_day else results  # type: ignore[misc]

    occurrences = evaluate
    generate = evaluate

    @staticmethod
    def evaluate_rule(
        start: datetime | date,
        rule: RecurrenceRule,
        *,
        max_occurrences: int = 1000,
        exceptions: Iterable[RecurrenceException] = (),
        range_start: datetime | date | None = None,
        range_end: datetime | date | None = None,
    ) -> list[datetime]:
        return RecurrenceEvaluator(rule).evaluate(
            start, max_occurrences=max_occurrences, exceptions=exceptions, range_start=range_start, range_end=range_end
        )

    # ------------------------------------------------------------------ expansion
    def _candidates(self, start: datetime, rule: RecurrenceRule) -> Iterator[datetime]:
        """All instances of the rule from ``start`` on, in order (an infinite series is a generator)."""
        if RecurrenceFrequency.coerce(rule.frequency) in _SUB_DAILY:
            yield from self._sub_daily(start, rule)
            return
        times = _time_set(start, rule)
        for dates in self._periods(start, rule):
            instances = [datetime.combine(day, clock, tzinfo=start.tzinfo) for day in dates for clock in times]
            if rule.by_set_positions:
                instances = _pick_positions(instances, rule.by_set_positions)
            for instance in instances:
                if instance >= start:
                    yield instance

    @staticmethod
    def _sub_daily(start: datetime, rule: RecurrenceRule) -> Iterator[datetime]:
        """``HOURLY``, ``MINUTELY`` and ``SECONDLY``: every ``INTERVAL``-th hour, minute or second is one period.
        The ``BY...`` parts that are larger than the frequency limit the period; the smaller ones expand it (RFC 5545 3.3.10)."""
        freq = RecurrenceFrequency.coerce(rule.frequency)
        step = _SUB_DAILY[freq] * rule.interval
        empty_limit = _SUB_DAILY_EMPTY_LIMIT[freq]
        cursor = start
        empty = 0
        while True:
            instances: list[datetime] = []
            day = cursor.date()
            if (
                (not rule.by_months or day.month in rule.by_months)
                and (not rule.by_year_days or _year_day_matches(day, rule.by_year_days))
                and (not rule.by_month_days or _month_day_matches(day, rule.by_month_days))
                and (not rule.by_days or _weekday_matches(day, rule.by_days, None))
                and (not rule.by_hours or cursor.hour in rule.by_hours)
                and (freq is RecurrenceFrequency.HOURLY or not rule.by_minutes or cursor.minute in rule.by_minutes)
                and (
                    freq is not RecurrenceFrequency.SECONDLY or not rule.by_seconds or cursor.second in rule.by_seconds
                )
            ):
                minutes: tuple[int, ...] = (cursor.minute,)
                seconds: tuple[int, ...] = (cursor.second,)
                if freq is RecurrenceFrequency.HOURLY and rule.by_minutes:
                    minutes = tuple(sorted(set(rule.by_minutes)))
                if freq is not RecurrenceFrequency.SECONDLY and rule.by_seconds:
                    seconds = tuple(sorted({min(v, 59) for v in rule.by_seconds}))
                instances = [cursor.replace(minute=m, second=s) for m in minutes for s in seconds]
                if rule.by_set_positions:
                    instances = _pick_positions(instances, rule.by_set_positions)
            empty = 0 if instances else empty + 1
            if empty > empty_limit:
                return
            for instance in instances:
                if instance >= start:
                    yield instance
            try:
                cursor = cursor + step
            except OverflowError:
                return

    def _periods(self, start: datetime, rule: RecurrenceRule) -> Iterator[list[date]]:
        freq = RecurrenceFrequency.coerce(rule.frequency)
        anchor = start.date()
        empty_limit = {
            RecurrenceFrequency.DAILY: 4000,
            RecurrenceFrequency.WEEKLY: 1500,
            RecurrenceFrequency.MONTHLY: 1200,
            RecurrenceFrequency.YEARLY: 120,
        }[freq]
        step = 0
        empty = 0
        while True:
            try:
                dates = self._period_dates(freq, anchor, step * rule.interval, start, rule)
            except (OverflowError, ValueError):  # past the year 9999
                return
            step += 1
            empty = 0 if dates else empty + 1
            if empty > empty_limit:
                return
            yield dates

    @staticmethod
    def _period_dates(
        freq: RecurrenceFrequency, anchor: date, offset: int, start: datetime, rule: RecurrenceRule
    ) -> list[date]:
        weekdays = rule.by_days
        if freq is RecurrenceFrequency.DAILY:
            days = [anchor + timedelta(days=offset)]
            scope = None
        elif freq is RecurrenceFrequency.WEEKLY:
            first = anchor - timedelta(days=(anchor.weekday() - rule.week_start) % 7) + timedelta(weeks=offset)
            days = [first + timedelta(days=index) for index in range(7)]
            scope = None
            if not weekdays and not (rule.by_month_days or rule.by_year_days):
                weekdays = (WeekDay(start.weekday()),)
        elif freq is RecurrenceFrequency.MONTHLY:
            index = anchor.year * 12 + anchor.month - 1 + offset
            year, month = divmod(index, 12)
            first = date(year, month + 1, 1)
            days = [first + timedelta(days=n) for n in range(_calendar.monthrange(year, month + 1)[1])]
            scope = "month"
        else:
            year = anchor.year + offset
            if rule.by_week_numbers:
                first, last = _week_year_bounds(year, rule.week_start)
            else:
                first, last = date(year, 1, 1), date(year, 12, 31)
            days = [first + timedelta(days=n) for n in range((last - first).days + 1)]
            scope = "month" if rule.by_months else "year"
        month_days = rule.by_month_days
        months = rule.by_months
        # the defaults that come from DTSTART when no part of the rule says which day
        if not (rule.by_days or rule.by_month_days or rule.by_year_days or rule.by_week_numbers):
            if freq is RecurrenceFrequency.YEARLY:
                if not months:
                    months = (start.month,)
                month_days = (start.day,)
            elif freq is RecurrenceFrequency.MONTHLY:
                month_days = (start.day,)
        selected: list[date] = []
        for day in days:
            if months and day.month not in months:
                continue
            if rule.by_week_numbers and not _week_matches(day, rule.by_week_numbers, rule.week_start):
                continue
            if rule.by_year_days and not _year_day_matches(day, rule.by_year_days):
                continue
            if month_days and not _month_day_matches(day, month_days):
                continue
            if weekdays and not _weekday_matches(day, weekdays, scope):
                continue
            selected.append(day)
        return selected


def _exception_key(value: datetime | date) -> datetime:
    """The key under which an exception is found: the original start without its time zone."""
    if isinstance(value, datetime):
        return value.replace(tzinfo=None)
    return datetime.combine(value, datetime.min.time())


def _time_set(start: datetime, rule: RecurrenceRule) -> list[time]:
    hours = rule.by_hours or (start.hour,)
    minutes = rule.by_minutes or (start.minute,)
    seconds = tuple(min(value, 59) for value in rule.by_seconds) or (start.second,)
    return sorted({time(h, m, s, start.microsecond) for h in hours for m in minutes for s in seconds})


def _pick_positions(instances: list[datetime], positions: Sequence[int]) -> list[datetime]:
    picked: set[int] = set()
    for position in positions:
        index = position - 1 if position > 0 else len(instances) + position
        if 0 <= index < len(instances):
            picked.add(index)
    return [instances[index] for index in sorted(picked)]


def _month_day_matches(day: date, month_days: Sequence[int]) -> bool:
    length = _calendar.monthrange(day.year, day.month)[1]
    return any((value if value > 0 else length + value + 1) == day.day for value in month_days)


def _year_day_matches(day: date, year_days: Sequence[int]) -> bool:
    ordinal = day.timetuple().tm_yday
    length = 366 if _calendar.isleap(day.year) else 365
    return any((value if value > 0 else length + value + 1) == ordinal for value in year_days)


def _weekday_matches(day: date, weekdays: Sequence[WeekDay], scope: str | None) -> bool:
    """``scope`` is what an ordinal counts in: ``"month"``, ``"year"`` or ``None`` (an ordinal is ignored)."""
    for weekday in weekdays:
        if day.weekday() != weekday.weekday:
            continue
        if weekday.ordinal is None or scope is None:
            return True
        if scope == "month":
            index = day.day - 1
            length = _calendar.monthrange(day.year, day.month)[1]
        else:
            index = day.timetuple().tm_yday - 1
            length = 366 if _calendar.isleap(day.year) else 365
        if weekday.ordinal in (index // 7 + 1, -((length - 1 - index) // 7 + 1)):
            return True
    return False


def _first_week_start(year: int, week_start: int) -> date:
    """The first day of week 1 of ``year``: the first week that has at least four days in the year (RFC 5545 3.3.10)."""
    january_first = date(year, 1, 1)
    offset = (january_first.weekday() - week_start) % 7
    return january_first - timedelta(days=offset) if 7 - offset >= 4 else january_first + timedelta(days=7 - offset)


def _week_year_bounds(year: int, week_start: int) -> tuple[date, date]:
    """The first and last day of the weeks that are numbered in ``year``."""
    return _first_week_start(year, week_start), _first_week_start(year + 1, week_start) - timedelta(days=1)


def _week_matches(day: date, week_numbers: Sequence[int], week_start: int) -> bool:
    for year in (day.year - 1, day.year, day.year + 1):
        first, last = _week_year_bounds(year, week_start)
        if first <= day <= last:
            number = (day - first).days // 7 + 1
            total = ((last - first).days + 1) // 7
            return any((value if value > 0 else total + value + 1) == number for value in week_numbers)
    return False


def _frequency_value(value: RecurrenceFrequency | str) -> int:
    return {
        RecurrenceFrequency.DAILY: 0x200A,
        RecurrenceFrequency.WEEKLY: 0x200B,
        RecurrenceFrequency.MONTHLY: 0x200C,
        RecurrenceFrequency.YEARLY: 0x200D,
    }[RecurrenceFrequency.coerce(value)]


def _frequency_from_value(value: int) -> RecurrenceFrequency:
    try:
        return {
            0x200A: RecurrenceFrequency.DAILY,
            0x200B: RecurrenceFrequency.WEEKLY,
            0x200C: RecurrenceFrequency.MONTHLY,
            0x200D: RecurrenceFrequency.YEARLY,
        }[value]
    except KeyError as exc:
        raise UnsupportedRecurrenceError(f"MAPI recurrence frequency 0x{value:04X} is unsupported") from exc


def _parse_ical_temporal(value: str) -> date | datetime:
    if value.endswith("Z"):
        return datetime.strptime(value[:-1], "%Y%m%dT%H%M%S").replace(tzinfo=__import__("datetime").UTC)
    if "T" in value:
        return datetime.strptime(value, "%Y%m%dT%H%M%S")
    return datetime.strptime(value, "%Y%m%d").date()


def _format_ical_temporal(value: date | datetime) -> str:
    if isinstance(value, datetime):
        raw = (
            value.astimezone(__import__("datetime").UTC).strftime("%Y%m%dT%H%M%SZ")
            if value.tzinfo
            else value.strftime("%Y%m%dT%H%M%S")
        )
        return raw
    return value.strftime("%Y%m%d")


RecurrencePatternStructure = RecurrencePattern
TimezoneDefinitionStructure = TimeZoneDefinition


def _compare_temporal(left: datetime, right: date | datetime) -> int:
    if isinstance(right, datetime):
        if left.tzinfo is not None and right.tzinfo is None:
            right = right.replace(tzinfo=left.tzinfo)
        if left.tzinfo is None and right.tzinfo is not None:
            right = right.replace(tzinfo=None)
        return (left > right) - (left < right)
    return (left.date() > right) - (left.date() < right)
