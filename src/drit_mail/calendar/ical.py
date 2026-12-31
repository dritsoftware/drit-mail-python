"""RFC 5545 iCalendar reader and writer, and the mapping to MAPI appointments and tasks.

The reader builds the component tree first (``VEVENT`` with its ``VALARM``, ``VTIMEZONE``
with its ``STANDARD``/``DAYLIGHT``), so a nested component never hides the properties that
follow it. A property that cannot be read is reported in ``Calendar.problems`` and kept
as it was (``other_properties``) instead of discarding the calendar; ``strict=True``
raises instead. ``EXDATE`` becomes a deleted ``RecurrenceException``, and an override
(``VEVENT`` with ``RECURRENCE-ID``) the modified exception of the series with its UID; the
writer produces the same forms, so other programs read the series back as it is.
"""

from __future__ import annotations

import re
import uuid
from collections.abc import Iterable
from dataclasses import dataclass, field, replace
from datetime import UTC, date, datetime, time, timedelta
from typing import Any

from drit_mail._contentlines import (
    ContentLine,
    ContentLineError,
    escape_text,
    format_line,
    join_lines,
    parse_lines,
    split_unescaped,
    unescape_text,
)

from .recurrence import (
    RecurrenceEvaluator,
    RecurrenceException,
    RecurrencePattern,
    RecurrenceRule,
    TimeZoneDefinition,
    UnsupportedRecurrenceError,
)

_DATE_TIME = re.compile(r"^(\d{4})-?(\d\d)-?(\d\d)(?:[Tt ](\d\d):?(\d\d):?(\d\d)?)?([Zz])?$")


# ---------------------------------------------------------------------- values
def _escape(value: str) -> str:
    return escape_text(value)


def _unescape(value: str) -> str:
    return unescape_text(value)


def _parse_datetime(value: str, params: dict[str, str] | None = None) -> datetime | date:
    """A DATE or DATE-TIME value: a ``date``, a floating or time-zone ``datetime`` or a UTC (aware) one."""
    params = params or {}
    match = _DATE_TIME.match(value.strip())
    if not match:
        raise ValueError(f"invalid iCalendar date or date-time: {value!r}")
    year, month, day, hour, minute, second, zulu = match.groups()
    if hour is None or params.get("VALUE", "").upper() == "DATE":
        return date(int(year), int(month), int(day))
    result = datetime(int(year), int(month), int(day), int(hour), int(minute), min(int(second or 0), 59))
    return result.replace(tzinfo=UTC) if zulu else result


def _format_datetime(value: datetime | date, *, tzid: str | None = None) -> tuple[str, str]:
    """``(parameter text, value)`` of a DATE or DATE-TIME property."""
    if isinstance(value, datetime):
        if value.tzinfo is not None:
            return "VALUE=DATE-TIME", value.astimezone(UTC).strftime("%Y%m%dT%H%M%SZ")
        if tzid:
            return f"TZID={tzid}", value.strftime("%Y%m%dT%H%M%S")
        return "VALUE=DATE-TIME", value.strftime("%Y%m%dT%H%M%S")
    return "VALUE=DATE", value.strftime("%Y%m%d")


def _date_params(value: datetime | date, tzid: str | None) -> tuple[dict[str, str], str]:
    text_params, text = _format_datetime(value, tzid=tzid)
    params: dict[str, str] = {}
    for item in text_params.split(";"):
        key, _, parameter = item.partition("=")
        if key == "VALUE" and parameter == "DATE-TIME":
            continue  # the default value type
        params[key] = parameter
    return params, text


def parse_ical_datetime(value: str) -> datetime | date:
    """The value of a DATE or DATE-TIME property: ``20260719`` is a ``date``, ``20260719T143000`` a floating ``datetime`` and
    ``20260719T143000Z`` an aware UTC ``datetime``. (The ``TZID`` parameter of the property names the zone of a floating value.)"""
    return _parse_datetime(value, None)


def format_ical_datetime(value: datetime | date) -> str:
    """The text of a DATE or DATE-TIME value: an aware ``datetime`` in UTC with ``Z``, a naive one as written, a ``date`` as a date."""
    return _format_datetime(value)[1]


def parse_ical_duration(value: str) -> timedelta:
    """A DURATION (``P1D``, ``PT1H30M``, ``-PT15M``, ``P1W``)."""
    return _parse_duration(value)


def format_ical_duration(value: timedelta) -> str:
    """The text of a DURATION: ``P1DT2H30M``, ``-PT15M``."""
    return _format_duration(value)


def _property(line: str) -> tuple[str, dict[str, str], str]:
    from drit_mail._contentlines import parse_line

    item = parse_line(line)
    return item.name, item.parameters, _unescape(item.value)


def _offset(minutes: int) -> str:
    sign = "+" if minutes >= 0 else "-"
    minutes = abs(minutes)
    return f"{sign}{minutes // 60:02d}{minutes % 60:02d}"


def _parse_offset(value: str) -> int:
    match = re.fullmatch(r"([+-])(\d\d)(\d\d)(\d\d)?", value.strip())
    if not match:
        raise ValueError(f"invalid UTC offset: {value!r}")
    minutes = int(match.group(2)) * 60 + int(match.group(3))
    return -minutes if match.group(1) == "-" else minutes


def _format_duration(value: timedelta) -> str:
    seconds = int(value.total_seconds())
    sign = "-" if seconds < 0 else ""
    seconds = abs(seconds)
    days, seconds = divmod(seconds, 86400)
    hours, seconds = divmod(seconds, 3600)
    minutes, seconds = divmod(seconds, 60)
    text = sign + "P" + (f"{days}D" if days else "")
    if hours or minutes or seconds or not days:
        text += "T" + (f"{hours}H" if hours else "") + (f"{minutes}M" if minutes else "")
        text += f"{seconds}S" if seconds or not (hours or minutes) else ""
    return text


def _parse_duration(value: str) -> timedelta:
    match = re.fullmatch(
        r"([+-])?P(?:(\d+)W)?(?:(\d+)D)?(?:T(?:(\d+)H)?(?:(\d+)M)?(?:(\d+)S)?)?", value.strip().upper()
    )
    if not match or not any(match.groups()[1:]):
        raise ValueError(f"unsupported iCalendar duration {value!r}")
    total = (
        int(match.group(2) or 0) * 604800
        + int(match.group(3) or 0) * 86400
        + int(match.group(4) or 0) * 3600
        + int(match.group(5) or 0) * 60
        + int(match.group(6) or 0)
    )
    return timedelta(seconds=-total if match.group(1) == "-" else total)


def _midnight(value: datetime | date) -> datetime:
    return value if isinstance(value, datetime) else datetime.combine(value, time())


def _address(value: str) -> str:
    return value[7:] if value.lower().startswith("mailto:") else value


def _cal_address(value: str) -> str:
    return value if re.match(r"^[A-Za-z][A-Za-z0-9+.-]*:", value) else "mailto:" + value


# ---------------------------------------------------------------- component tree
@dataclass
class _Component:
    name: str
    lines: list[ContentLine] = field(default_factory=list)
    children: list[_Component] = field(default_factory=list)


def _parse_tree(text: str) -> list[_Component]:
    """The top-level components of ``text`` (a file may hold several ``VCALENDAR``)."""
    roots: list[_Component] = []
    stack: list[_Component] = []
    for line in parse_lines(text):
        if line.name == "BEGIN":
            component = _Component(line.value.strip().upper())
            (stack[-1].children if stack else roots).append(component)
            stack.append(component)
        elif line.name == "END":
            name = line.value.strip().upper()
            while stack and stack[-1].name != name and any(c.name == name for c in stack):
                stack.pop()  # a missing END of an inner component
            if stack and stack[-1].name == name:
                stack.pop()
        elif stack:
            stack[-1].lines.append(line)
    return roots


def _lines(component: _Component, name: str) -> list[ContentLine]:
    return [line for line in component.lines if line.name == name]


# ------------------------------------------------------------------------ zones
@dataclass(slots=True)
class TimeZoneComponent:
    """``STANDARD`` or ``DAYLIGHT`` of a ``VTIMEZONE``."""

    kind: str
    start: datetime
    offset_from: int
    offset_to: int
    name: str | None = None
    rrule: str | None = None
    rdates: tuple[datetime, ...] = ()

    def onsets(self, until: datetime) -> list[datetime]:
        """The local times (up to ``until``) at which this component takes effect."""
        result = [self.start] if self.start <= until else []
        if self.rrule:
            try:
                rule = RecurrenceRule.parse(self.rrule)
                rule = replace(
                    rule,
                    until=until
                    if rule.until is None
                    else min(
                        rule.until.replace(tzinfo=None) if isinstance(rule.until, datetime) else _midnight(rule.until),
                        until,
                    ),
                )
                result = RecurrenceEvaluator.evaluate_rule(self.start, rule, max_occurrences=3000)
            except (ValueError, UnsupportedRecurrenceError):
                pass
        result.extend(item for item in self.rdates if item <= until)
        return sorted(result)


@dataclass(slots=True)
class VTimeZone:
    tzid: str
    definition: TimeZoneDefinition | None = None
    components: list[TimeZoneComponent] = field(default_factory=list)

    def offset_at(self, local: datetime) -> timedelta:
        """The UTC offset in force at the local (floating) time."""
        local = local.replace(tzinfo=None)
        best: tuple[datetime, int] | None = None
        for component in self.components:
            for onset in component.onsets(local):
                if best is None or onset > best[0]:
                    best = (onset, component.offset_to)
        if best is not None:
            return timedelta(minutes=best[1])
        if self.components:
            return timedelta(minutes=min(self.components, key=lambda item: item.start).offset_from)
        try:
            from zoneinfo import ZoneInfo

            return ZoneInfo(self.tzid).utcoffset(local.replace(tzinfo=ZoneInfo(self.tzid))) or timedelta(0)
        except Exception:
            pass
        if self.definition is not None:
            return timedelta(minutes=self.definition.standard_offset)
        return timedelta(0)

    def to_utc(self, local: datetime) -> datetime:
        return (local.replace(tzinfo=None) - self.offset_at(local)).replace(tzinfo=UTC)

    def to_local(self, utc: datetime) -> datetime:
        utc = utc.astimezone(UTC).replace(tzinfo=None)
        guess = utc + self.offset_at(utc)
        return utc + self.offset_at(guess)

    def to_ical(self) -> str:
        lines = ["BEGIN:VTIMEZONE", format_line("TZID", escape_text(self.tzid))]
        if self.components:
            for item in self.components:
                lines.append(f"BEGIN:{item.kind}")
                lines.append(format_line("DTSTART", item.start.strftime("%Y%m%dT%H%M%S")))
                lines.append(format_line("TZOFFSETFROM", _offset(item.offset_from)))
                lines.append(format_line("TZOFFSETTO", _offset(item.offset_to)))
                if item.name:
                    lines.append(format_line("TZNAME", escape_text(item.name)))
                if item.rrule:
                    lines.append(format_line("RRULE", item.rrule))
                for extra in item.rdates:
                    lines.append(format_line("RDATE", extra.strftime("%Y%m%dT%H%M%S")))
                lines.append(f"END:{item.kind}")
        else:
            definition = self.definition or TimeZoneDefinition(self.tzid)
            lines.extend(
                (
                    "BEGIN:STANDARD",
                    "DTSTART:19700101T000000",
                    f"TZOFFSETFROM:{_offset(definition.standard_offset)}",
                    f"TZOFFSETTO:{_offset(definition.standard_offset)}",
                    format_line("TZNAME", escape_text(definition.standard_name)),
                    "END:STANDARD",
                )
            )
        lines.append("END:VTIMEZONE")
        return join_lines(lines)

    @classmethod
    def _from_component(cls, component: _Component) -> VTimeZone:
        tzid_lines = _lines(component, "TZID")
        tzid = unescape_text(tzid_lines[0].value) if tzid_lines else "UTC"
        items: list[TimeZoneComponent] = []
        for child in component.children:
            if child.name not in ("STANDARD", "DAYLIGHT"):
                continue
            try:
                start = _parse_datetime(_lines(child, "DTSTART")[0].value)
                names = _lines(child, "TZNAME")
                rrules = _lines(child, "RRULE")
                rdates = tuple(
                    _midnight(_parse_datetime(piece))
                    for line in _lines(child, "RDATE")
                    for piece in line.value.split(",")
                    if piece.strip()
                )
                items.append(
                    TimeZoneComponent(
                        child.name,
                        _midnight(start).replace(tzinfo=None),
                        _parse_offset(_lines(child, "TZOFFSETFROM")[0].value),
                        _parse_offset(_lines(child, "TZOFFSETTO")[0].value),
                        unescape_text(names[0].value) if names else None,
                        rrules[0].value if rrules else None,
                        rdates,
                    )
                )
            except (IndexError, ValueError):
                continue  # a component that cannot be read is left out
        standard = [item for item in items if item.kind == "STANDARD"]
        daylight = [item for item in items if item.kind == "DAYLIGHT"]
        latest_standard = max(standard, key=lambda item: item.start) if standard else None
        latest_daylight = max(daylight, key=lambda item: item.start) if daylight else None
        definition = TimeZoneDefinition(
            tzid,
            latest_standard.offset_to if latest_standard else 0,
            latest_daylight.offset_to if latest_daylight else None,
            (latest_standard.name if latest_standard and latest_standard.name else "STD"),
            (latest_daylight.name if latest_daylight and latest_daylight.name else "DST"),
        )
        return cls(tzid, definition, items)

    @classmethod
    def from_ical(cls, text: str) -> VTimeZone:
        for component in _flatten(_parse_tree(text)):
            if component.name == "VTIMEZONE":
                return cls._from_component(component)
        # a text that holds only the properties of the zone (no BEGIN/END lines)
        wrapper = _Component("VTIMEZONE", parse_lines(text))
        return cls._from_component(wrapper)

    to_bytes = to_ical


def _flatten(components: Iterable[_Component]) -> Iterable[_Component]:
    for component in components:
        yield component
        yield from _flatten(component.children)


# ---------------------------------------------------------------------- alarms
@dataclass(slots=True)
class Alarm:
    """``VALARM``: a reminder before (negative trigger) or after the start or end of the item."""

    action: str = "DISPLAY"
    trigger: timedelta | datetime | None = timedelta(0)
    related: str = "START"
    description: str | None = None
    summary: str | None = None
    repeat: int | None = None
    duration: timedelta | None = None

    def to_lines(self) -> list[str]:
        lines = ["BEGIN:VALARM", format_line("ACTION", self.action.upper())]
        if isinstance(self.trigger, datetime):
            lines.append(
                format_line(
                    "TRIGGER",
                    self.trigger.astimezone(UTC).strftime("%Y%m%dT%H%M%SZ")
                    if self.trigger.tzinfo
                    else self.trigger.strftime("%Y%m%dT%H%M%S"),
                    {"VALUE": "DATE-TIME"},
                )
            )
        elif self.trigger is not None:
            params = {"RELATED": "END"} if self.related.upper() == "END" else {}
            lines.append(format_line("TRIGGER", _format_duration(self.trigger), params))
        if self.action.upper() == "DISPLAY" or self.description is not None:
            lines.append(format_line("DESCRIPTION", escape_text(self.description or "Reminder")))
        if self.summary is not None:
            lines.append(format_line("SUMMARY", escape_text(self.summary)))
        if self.repeat is not None and self.duration is not None:
            lines.append(format_line("REPEAT", str(self.repeat)))
            lines.append(format_line("DURATION", _format_duration(self.duration)))
        lines.append("END:VALARM")
        return lines

    @classmethod
    def _from_component(cls, component: _Component) -> Alarm:
        alarm = cls()
        for line in component.lines:
            if line.name == "ACTION":
                alarm.action = line.value.strip().upper()
            elif line.name == "TRIGGER":
                if (line.parameter("VALUE") or "").upper() == "DATE-TIME":
                    parsed = _parse_datetime(line.value)
                    alarm.trigger = _midnight(parsed)
                else:
                    alarm.trigger = _parse_duration(line.value)
                alarm.related = (line.parameter("RELATED", "START") or "START").upper()
            elif line.name == "DESCRIPTION":
                alarm.description = unescape_text(line.value)
            elif line.name == "SUMMARY":
                alarm.summary = unescape_text(line.value)
            elif line.name == "REPEAT":
                alarm.repeat = int(line.value)
            elif line.name == "DURATION":
                alarm.duration = _parse_duration(line.value)
        return alarm


# ------------------------------------------------------------ shared item reading
def _zone_for(tzid: str | None, zones: dict[str, VTimeZone]) -> VTimeZone | None:
    if not tzid:
        return None
    return zones.get(tzid) or VTimeZone(tzid)


def _to_series_frame(value: datetime | date, zone: VTimeZone | None, start: datetime | date | None) -> datetime | date:
    """A date of EXDATE, RDATE or RECURRENCE-ID in the frame of DTSTART (zone local time)."""
    if isinstance(value, datetime) and value.tzinfo is not None and zone is not None:
        return zone.to_local(value)
    if isinstance(value, date) and not isinstance(value, datetime) and isinstance(start, datetime):
        return datetime.combine(value, start.time())
    return value


def _read_common(
    item: Any, component: _Component, zones: dict[str, VTimeZone], problems: list[str], *, todo: bool
) -> dict[str, Any]:
    """Read the properties that events and to-dos share into ``item``; return the leftovers."""
    seen: dict[str, Any] = {"exdates": [], "rdates": [], "tzid": None}
    for line in component.lines:
        name, params = line.name, line.parameters
        try:
            if name == "UID":
                item.uid = unescape_text(line.value)
            elif name == "DTSTART":
                item.start = _parse_datetime(line.value, params)
                seen["tzid"] = seen["tzid"] or params.get("TZID")
            elif name in ("DTEND", "DUE"):
                value = _parse_datetime(line.value, params)
                seen["tzid"] = seen["tzid"] or params.get("TZID")
                if todo:
                    item.due = value
                else:
                    item.end = value
            elif name == "DURATION":
                item.duration = _parse_duration(line.value)
            elif name == "SUMMARY":
                item.summary = unescape_text(line.value)
            elif name == "DESCRIPTION":
                item.description = unescape_text(line.value)
            elif name == "LOCATION":
                item.location = unescape_text(line.value)
            elif name == "STATUS":
                item.status = line.value.strip()
            elif name == "SEQUENCE":
                item.sequence = int(line.value)
            elif name == "PRIORITY":
                item.priority = int(line.value)
            elif name == "CATEGORIES":
                item.categories.extend(unescape_text(piece) for piece in split_unescaped(line.value, ",") if piece)
            elif name == "DTSTAMP":
                item.dtstamp = _midnight(_parse_datetime(line.value, params))
            elif name == "RRULE":
                item.recurrence_rule = RecurrenceRule.parse(line.value)
            elif name == "EXDATE":
                seen["tzid"] = seen["tzid"] or params.get("TZID")
                seen["exdates"].extend(
                    _parse_datetime(piece, params) for piece in line.value.split(",") if piece.strip()
                )
            elif name == "RDATE":
                seen["tzid"] = seen["tzid"] or params.get("TZID")
                seen["rdates"].extend(
                    _parse_datetime(piece.split("/", 1)[0], params) for piece in line.value.split(",") if piece.strip()
                )
            elif name == "RECURRENCE-ID":
                seen["recurrence_id"] = _parse_datetime(line.value, params)
                seen["tzid"] = seen["tzid"] or params.get("TZID")
            elif name == "COMPLETED" and todo:
                item.completed = _midnight(_parse_datetime(line.value, params))
            elif name == "PERCENT-COMPLETE" and todo:
                item.percent_complete = int(line.value)
            elif name == "COMPLETED" or name == "PERCENT-COMPLETE":
                item.other_properties.append((name, dict(params), line.value))
            elif name == "ORGANIZER" and not todo:
                item.organizer = line.value.strip()
                item.organizer_name = params.get("CN")
            elif name == "ATTENDEE" and not todo:
                item.attendees.append(line.value.strip())
                item.attendee_parameters.append({k: v for k, v in params.items()})
            elif name == "CLASS" and not todo:
                item.classification = line.value.strip()
            elif name == "TRANSP" and not todo:
                item.transparency = line.value.strip()
            elif name == "URL" and not todo:
                item.url = line.value.strip()
            elif name in ("CREATED", "LAST-MODIFIED") and not todo:
                setattr(
                    item,
                    "created" if name == "CREATED" else "last_modified",
                    _midnight(_parse_datetime(line.value, params)),
                )
            elif name.startswith("X-"):
                item.extended_properties[name] = unescape_text(line.value)
            else:
                item.other_properties.append((name, dict(params), line.value))
        except (ValueError, UnsupportedRecurrenceError) as exc:
            problems.append(f"{component.name} {name}: {exc}")
            item.other_properties.append((name, dict(params), line.value))
    for child in component.children:
        if child.name == "VALARM":
            try:
                item.alarms.append(Alarm._from_component(child))
            except ValueError as exc:
                problems.append(f"VALARM: {exc}")
    zone = _zone_for(seen["tzid"], zones)
    if zone is not None:
        item.timezone = zone
    if not todo and item.end is None and item.duration is not None and item.start is not None:
        item.end = item.start + item.duration
    if todo and item.due is None and item.duration is not None and item.start is not None:
        item.due = item.start + item.duration
    for value in seen["exdates"]:
        original = _to_series_frame(value, zone, item.start)
        item.exceptions.append(RecurrenceException(_midnight(original), deleted=True))
    item.recurrence_dates.extend(_midnight(_to_series_frame(value, zone, item.start)) for value in seen["rdates"])
    return seen


def _write_dates(lines: list[str], item: Any, tzid: str | None) -> None:
    for name, value in (("DTSTART", item.start),):
        if value is not None:
            params, text = _date_params(value, tzid)
            lines.append(format_line(name, text, params))


def _write_series(lines: list[str], item: Any, tzid: str | None, series_start: datetime | date | None) -> None:
    if item.recurrence_rule:
        lines.append(format_line("RRULE", item.recurrence_rule.to_ical()))
    deleted = [exc for exc in item.exceptions if exc.deleted]
    if deleted:
        values = []
        for exc in deleted:
            original = exc.original_start
            if isinstance(series_start, date) and not isinstance(series_start, datetime):
                values.append(original.date() if isinstance(original, datetime) else original)
            else:
                values.append(original)
        for value in values:
            params, text = _date_params(value, tzid)
            lines.append(format_line("EXDATE", text, params))
    for value in item.recurrence_dates:
        params, text = _date_params(value, tzid)
        lines.append(format_line("RDATE", text, params))


def _write_other(lines: list[str], item: Any) -> None:
    for key, value in item.extended_properties.items():
        lines.append(format_line(key.upper(), escape_text(str(value))))
    for name, params, raw in item.other_properties:
        try:
            lines.append(format_line(name, raw, params))
        except ContentLineError:
            continue


def _tzid_of(item: Any) -> str | None:
    return item.timezone.tzid if item.timezone is not None else None


# ---------------------------------------------------------------------- event
@dataclass(slots=True)
class CalendarEvent:
    uid: str = field(default_factory=lambda: str(uuid.uuid4()))
    start: datetime | date | None = None
    end: datetime | date | None = None
    summary: str | None = None
    description: str | None = None
    location: str | None = None
    recurrence_rule: RecurrenceRule | None = None
    exceptions: list[RecurrenceException] = field(default_factory=list)
    timezone: VTimeZone | None = None
    status: str | None = None
    sequence: int = 0
    organizer: str | None = None
    attendees: list[str] = field(default_factory=list)
    extended_properties: dict[str, str] = field(default_factory=dict)
    organizer_name: str | None = None
    attendee_parameters: list[dict[str, str]] = field(default_factory=list)
    duration: timedelta | None = None
    dtstamp: datetime | None = None
    created: datetime | None = None
    last_modified: datetime | None = None
    priority: int | None = None
    transparency: str | None = None
    classification: str | None = None
    url: str | None = None
    categories: list[str] = field(default_factory=list)
    alarms: list[Alarm] = field(default_factory=list)
    recurrence_dates: list[datetime] = field(default_factory=list)
    #: ``RECURRENCE-ID`` of an override whose series is not in the file.
    recurrence_id: datetime | date | None = None
    #: Properties without a field of their own, as ``(name, parameters, escaped value)``.
    other_properties: list[tuple[str, dict[str, str], str]] = field(default_factory=list)

    @property
    def dtstart(self) -> datetime | date | None:
        return self.start

    @dtstart.setter
    def dtstart(self, value: datetime | date | None) -> None:
        self.start = value

    def start_utc(self) -> datetime | None:
        """The start in UTC (a floating time is taken as UTC); ``None`` for an all-day event."""
        return _to_utc(self.start, self.timezone)

    def end_utc(self) -> datetime | None:
        return _to_utc(self.end, self.timezone)

    def get_occurrences(
        self,
        range_start: datetime | date | None = None,
        range_end: datetime | date | None = None,
        *,
        max_occurrences: int = 1000,
    ) -> list[datetime | date]:
        """The starts of the series: the rule and ``RDATE`` less the deleted and moved instances (inside the range, when one is given)."""
        if self.start is None:
            return []
        values: list[datetime | date] = [self.start]
        if self.recurrence_rule is not None:
            values = list(
                RecurrenceEvaluator.evaluate_rule(
                    self.start,
                    self.recurrence_rule,
                    max_occurrences=max_occurrences,
                    exceptions=self.exceptions,
                    range_start=range_start,
                    range_end=range_end,
                )
            )
        else:
            deleted = {_midnight(e.original_start) for e in self.exceptions if e.deleted}
            values = [v for v in values if _midnight(v) not in deleted]
        values.extend(self.recurrence_dates)
        if range_start is not None:
            values = [v for v in values if _midnight(v) >= _midnight(range_start)]
        if range_end is not None:
            values = [v for v in values if _midnight(v) <= _midnight(range_end)]
        return sorted(set(values), key=_midnight)[:max_occurrences]

    def to_lines(self) -> list[str]:
        tzid = _tzid_of(self)
        lines = ["BEGIN:VEVENT", format_line("UID", escape_text(self.uid))]
        stamp = self.dtstamp or datetime.now(UTC)
        lines.append(
            format_line(
                "DTSTAMP", _date_params(stamp.astimezone(UTC) if stamp.tzinfo else stamp.replace(tzinfo=UTC), None)[1]
            )
        )
        _write_dates(lines, self, tzid)
        if self.end is not None:
            params, text = _date_params(self.end, tzid)
            lines.append(format_line("DTEND", text, params))
        elif self.duration is not None:
            lines.append(format_line("DURATION", _format_duration(self.duration)))
        for key, text_value in (
            ("SUMMARY", self.summary),
            ("DESCRIPTION", self.description),
            ("LOCATION", self.location),
            ("STATUS", self.status),
        ):
            if text_value is not None:
                lines.append(format_line(key, escape_text(str(text_value)) if key != "STATUS" else str(text_value)))
        if self.sequence:
            lines.append(format_line("SEQUENCE", str(self.sequence)))
        if self.priority is not None:
            lines.append(format_line("PRIORITY", str(self.priority)))
        for name, value in (("CLASS", self.classification), ("TRANSP", self.transparency), ("URL", self.url)):
            if value:
                lines.append(format_line(name, value if name != "CLASS" and name != "TRANSP" else value))
        if self.categories:
            lines.append(format_line("CATEGORIES", ",".join(escape_text(c) for c in self.categories)))
        for stamp_name, stamp_value in (("CREATED", self.created), ("LAST-MODIFIED", self.last_modified)):
            if stamp_value is not None:
                lines.append(
                    format_line(
                        stamp_name,
                        _date_params(stamp_value if stamp_value.tzinfo else stamp_value.replace(tzinfo=UTC), None)[1],
                    )
                )
        if self.organizer:
            lines.append(
                format_line(
                    "ORGANIZER",
                    _cal_address(self.organizer),
                    {"CN": self.organizer_name} if self.organizer_name else {},
                )
            )
        for index, attendee in enumerate(self.attendees):
            params = self.attendee_parameters[index] if index < len(self.attendee_parameters) else {}
            lines.append(format_line("ATTENDEE", _cal_address(attendee), params))
        _write_series(lines, self, tzid, self.start)
        _write_other(lines, self)
        for alarm in self.alarms:
            lines.extend(alarm.to_lines())
        lines.append("END:VEVENT")
        return lines

    def override_lines(self) -> list[list[str]]:
        """One ``VEVENT`` for every instance of the series that was changed (``RECURRENCE-ID``)."""
        result: list[list[str]] = []
        tzid = _tzid_of(self)
        length = (self.end - self.start) if self.start is not None and self.end is not None else None
        for exc in self.exceptions:
            if exc.deleted or exc.modified_start is None:
                continue
            params, rid = _date_params(exc.original_start, tzid)
            lines = [
                "BEGIN:VEVENT",
                format_line("UID", escape_text(self.uid)),
                format_line("DTSTAMP", (self.dtstamp or datetime.now(UTC)).astimezone(UTC).strftime("%Y%m%dT%H%M%SZ")),
            ]
            lines.append(format_line("RECURRENCE-ID", rid, params))
            sp, st = _date_params(exc.modified_start, tzid)
            lines.append(format_line("DTSTART", st, sp))
            end = exc.modified_end or (
                exc.modified_start + length
                if length is not None and isinstance(exc.modified_start, datetime) and isinstance(length, timedelta)
                else None
            )
            if end is not None:
                ep, et = _date_params(end, tzid)
                lines.append(format_line("DTEND", et, ep))
            subject = exc.subject if exc.subject is not None else self.summary
            if subject is not None:
                lines.append(format_line("SUMMARY", escape_text(subject)))
            location = exc.location if exc.location is not None else self.location
            if location is not None:
                lines.append(format_line("LOCATION", escape_text(location)))
            if self.sequence:
                lines.append(format_line("SEQUENCE", str(self.sequence)))
            lines.append("END:VEVENT")
            result.append(lines)
        return result

    def to_ical(self) -> str:
        blocks = [self.to_lines(), *self.override_lines()]
        return "".join(join_lines(block) for block in blocks)

    @classmethod
    def _from_component(
        cls, component: _Component, zones: dict[str, VTimeZone], problems: list[str]
    ) -> tuple[CalendarEvent, Any]:
        event = cls(uid="")
        seen = _read_common(event, component, zones, problems, todo=False)
        if not event.uid:
            event.uid = str(uuid.uuid4())
        return event, seen.get("recurrence_id")

    @classmethod
    def from_ical(cls, text: str) -> CalendarEvent:
        calendar = Calendar.from_ical(
            text
            if "BEGIN:" in text.upper()
            else "BEGIN:VCALENDAR\r\nBEGIN:VEVENT\r\n" + text + "\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n"
        )
        if not calendar.events:
            raise ValueError("no VEVENT in the text")
        return calendar.events[0]


# ------------------------------------------------------------------------ todo
@dataclass(slots=True)
class Todo:
    uid: str = field(default_factory=lambda: str(uuid.uuid4()))
    start: datetime | date | None = None
    due: datetime | date | None = None
    duration: timedelta | None = None
    summary: str | None = None
    description: str | None = None
    status: str | None = None
    completed: datetime | None = None
    recurrence_rule: RecurrenceRule | None = None
    exceptions: list[RecurrenceException] = field(default_factory=list)
    timezone: VTimeZone | None = None
    extended_properties: dict[str, str] = field(default_factory=dict)
    location: str | None = None
    priority: int | None = None
    percent_complete: int | None = None
    sequence: int = 0
    dtstamp: datetime | None = None
    categories: list[str] = field(default_factory=list)
    alarms: list[Alarm] = field(default_factory=list)
    recurrence_dates: list[datetime] = field(default_factory=list)
    other_properties: list[tuple[str, dict[str, str], str]] = field(default_factory=list)

    def to_lines(self) -> list[str]:
        tzid = _tzid_of(self)
        lines = ["BEGIN:VTODO", format_line("UID", escape_text(self.uid))]
        stamp = self.dtstamp or datetime.now(UTC)
        lines.append(
            format_line(
                "DTSTAMP",
                (stamp if stamp.tzinfo else stamp.replace(tzinfo=UTC)).astimezone(UTC).strftime("%Y%m%dT%H%M%SZ"),
            )
        )
        _write_dates(lines, self, tzid)
        if self.due is not None:
            params, text = _date_params(self.due, tzid)
            lines.append(format_line("DUE", text, params))
        elif self.duration is not None:
            lines.append(format_line("DURATION", _format_duration(self.duration)))
        for key, text_value in (
            ("SUMMARY", self.summary),
            ("DESCRIPTION", self.description),
            ("LOCATION", self.location),
        ):
            if text_value is not None:
                lines.append(format_line(key, escape_text(str(text_value))))
        if self.status is not None:
            lines.append(format_line("STATUS", str(self.status)))
        if self.completed is not None:
            moment = self.completed if self.completed.tzinfo else self.completed.replace(tzinfo=UTC)
            lines.append(format_line("COMPLETED", moment.astimezone(UTC).strftime("%Y%m%dT%H%M%SZ")))
        if self.percent_complete is not None:
            lines.append(format_line("PERCENT-COMPLETE", str(self.percent_complete)))
        if self.priority is not None:
            lines.append(format_line("PRIORITY", str(self.priority)))
        if self.sequence:
            lines.append(format_line("SEQUENCE", str(self.sequence)))
        if self.categories:
            lines.append(format_line("CATEGORIES", ",".join(escape_text(c) for c in self.categories)))
        _write_series(lines, self, tzid, self.start)
        _write_other(lines, self)
        for alarm in self.alarms:
            lines.extend(alarm.to_lines())
        lines.append("END:VTODO")
        return lines

    def to_ical(self) -> str:
        return join_lines(self.to_lines())

    @classmethod
    def _from_component(cls, component: _Component, zones: dict[str, VTimeZone], problems: list[str]) -> Todo:
        todo = cls(uid="")
        _read_common(todo, component, zones, problems, todo=True)
        if not todo.uid:
            todo.uid = str(uuid.uuid4())
        return todo

    @classmethod
    def from_ical(cls, text: str) -> Todo:
        calendar = Calendar.from_ical(
            text
            if "BEGIN:" in text.upper()
            else "BEGIN:VCALENDAR\r\nBEGIN:VTODO\r\n" + text + "\r\nEND:VTODO\r\nEND:VCALENDAR\r\n"
        )
        if not calendar.todos:
            raise ValueError("no VTODO in the text")
        return calendar.todos[0]


def _to_utc(value: datetime | date | None, zone: VTimeZone | None) -> datetime | None:
    if value is None or not isinstance(value, datetime):
        return None
    if value.tzinfo is not None:
        return value.astimezone(UTC)
    if zone is not None:
        return zone.to_utc(value)
    return value.replace(tzinfo=UTC)


# -------------------------------------------------------------------- calendar
@dataclass(slots=True)
class Calendar:
    events: list[CalendarEvent] = field(default_factory=list)
    todos: list[Todo] = field(default_factory=list)
    timezones: list[VTimeZone] = field(default_factory=list)
    product_id: str = "-//DRIT.Mail Python//EN"
    method: str | None = None
    #: What the reader could not understand (properties that were kept, not dropped).
    problems: list[str] = field(default_factory=list)
    #: Calendar properties without a field of their own, and components that are not read (``VJOURNAL``, ``VFREEBUSY``).
    other_properties: list[tuple[str, dict[str, str], str]] = field(default_factory=list)
    other_components: list[str] = field(default_factory=list)

    def to_ical(self) -> str:
        lines = [
            "BEGIN:VCALENDAR",
            "VERSION:2.0",
            format_line("PRODID", escape_text(self.product_id)),
            "CALSCALE:GREGORIAN",
        ]
        if self.method:
            lines.append(format_line("METHOD", self.method))
        for name, params, raw in self.other_properties:
            try:
                lines.append(format_line(name, raw, params))
            except ContentLineError:
                continue
        zones = {zone.tzid: zone for zone in self.timezones}
        items: list[CalendarEvent | Todo] = [*self.events, *self.todos]
        for item in items:
            if (
                item.timezone is not None
                and item.timezone.tzid not in zones
                and (item.timezone.components or item.timezone.definition)
            ):
                zones[item.timezone.tzid] = item.timezone
        for zone in zones.values():
            lines.extend(_unjoin(zone.to_ical()))
        for event in self.events:
            lines.extend(event.to_lines())
            for block in event.override_lines():
                lines.extend(block)
        for todo in self.todos:
            lines.extend(todo.to_lines())
        lines.extend(self.other_components)
        lines.append("END:VCALENDAR")
        return join_lines(lines)

    @classmethod
    def _from_component(cls, root: _Component, strict: bool) -> Calendar:
        calendar = cls()
        zones: dict[str, VTimeZone] = {}
        for child in root.children:
            if child.name == "VTIMEZONE":
                zone = VTimeZone._from_component(child)
                zones[zone.tzid] = zone
                calendar.timezones.append(zone)
        masters: dict[str, CalendarEvent] = {}
        overrides: list[tuple[CalendarEvent, datetime | date]] = []
        for child in root.children:
            if child.name == "VEVENT":
                event, recurrence_id = CalendarEvent._from_component(child, zones, calendar.problems)
                if recurrence_id is not None:
                    overrides.append((event, recurrence_id))
                else:
                    calendar.events.append(event)
                    masters.setdefault(event.uid, event)
            elif child.name == "VTODO":
                calendar.todos.append(Todo._from_component(child, zones, calendar.problems))
            elif child.name != "VTIMEZONE":
                calendar.other_components.extend(_component_lines(child))
        for event, recurrence_id in overrides:
            master = masters.get(event.uid)
            if master is None:
                event.recurrence_id = recurrence_id
                calendar.events.append(event)
                continue
            original = _midnight(_to_series_frame(recurrence_id, master.timezone, master.start))
            master.exceptions = [
                e for e in master.exceptions if not (e.deleted and _midnight(e.original_start) == original)
            ]
            master.exceptions.append(
                RecurrenceException(
                    original,
                    _midnight(event.start) if event.start is not None else original,
                    _midnight(event.end) if event.end is not None else None,
                    event.summary if event.summary != master.summary else None,
                    event.location if event.location != master.location else None,
                )
            )
        for line in root.lines:
            if line.name == "PRODID":
                calendar.product_id = unescape_text(line.value)
            elif line.name == "METHOD":
                calendar.method = line.value.strip()
            elif line.name not in ("VERSION", "CALSCALE"):
                calendar.other_properties.append((line.name, dict(line.parameters), line.value))
        if strict and calendar.problems:
            raise ValueError("; ".join(calendar.problems))
        return calendar

    @classmethod
    def parse_all(cls, text: str, *, strict: bool = False) -> list[Calendar]:
        """Every ``VCALENDAR`` of a file."""
        return [cls._from_component(root, strict) for root in _parse_tree(text) if root.name == "VCALENDAR"]

    @classmethod
    def from_ical(cls, text: str, *, strict: bool = False) -> Calendar:
        calendars = cls.parse_all(text, strict=strict)
        if calendars:
            return calendars[0]
        # no VCALENDAR wrapper: a bare VEVENT or VTODO
        wrapper = _Component(
            "VCALENDAR", [], [r for r in _parse_tree(text) if r.name in ("VEVENT", "VTODO", "VTIMEZONE")]
        )
        return cls._from_component(wrapper, strict)

    @property
    def components(self) -> list[CalendarEvent | Todo]:
        return [*self.events, *self.todos]


def _unjoin(text: str) -> list[str]:
    """The logical lines of text that was folded (to fold it again as part of the calendar)."""
    from drit_mail._contentlines import unfold

    return unfold(text)


def _component_lines(component: _Component) -> list[str]:
    lines = [f"BEGIN:{component.name}"]
    for line in component.lines:
        try:
            lines.append(format_line(line.name, line.value, line.parameters, line.group))
        except ContentLineError:
            continue
    for child in component.children:
        lines.extend(_component_lines(child))
    lines.append(f"END:{component.name}")
    return lines


class CalendarBuilder:
    def __init__(self) -> None:
        self._calendar = Calendar()

    def event(self, event: CalendarEvent | None = None) -> CalendarEvent:
        result = event or CalendarEvent()
        self._calendar.events.append(result)
        return result

    def todo(self, todo: Todo | None = None) -> Todo:
        result = todo or Todo()
        self._calendar.todos.append(result)
        return result

    def timezone(self, item: VTimeZone) -> CalendarBuilder:
        self._calendar.timezones.append(item)
        return self

    def build(self) -> Calendar:
        return self._calendar


class CalendarEventBuilder:
    def __init__(self) -> None:
        self._event = CalendarEvent()

    def start(self, value: datetime | date) -> CalendarEventBuilder:
        self._event.start = value
        return self

    def end(self, value: datetime | date) -> CalendarEventBuilder:
        self._event.end = value
        return self

    def summary(self, value: str) -> CalendarEventBuilder:
        self._event.summary = value
        return self

    def location(self, value: str) -> CalendarEventBuilder:
        self._event.location = value
        return self

    def recurrence(self, value: RecurrenceRule) -> CalendarEventBuilder:
        self._event.recurrence_rule = value
        return self

    def build(self) -> CalendarEvent:
        return self._event


class TodoBuilder:
    def __init__(self) -> None:
        self._todo = Todo()

    def start(self, value: datetime | date) -> TodoBuilder:
        self._todo.start = value
        return self

    def due(self, value: datetime | date) -> TodoBuilder:
        self._todo.due = value
        return self

    def summary(self, value: str) -> TodoBuilder:
        self._todo.summary = value
        return self

    def recurrence(self, value: RecurrenceRule) -> TodoBuilder:
        self._todo.recurrence_rule = value
        return self

    def build(self) -> Todo:
        return self._todo


class VTimeZoneBuilder:
    def __init__(self, tzid: str = "UTC") -> None:
        self._zone = VTimeZone(tzid)

    def definition(self, value: TimeZoneDefinition) -> VTimeZoneBuilder:
        self._zone.definition = value
        return self

    def build(self) -> VTimeZone:
        return self._zone


class CalendarReader:
    @staticmethod
    def read(source: str | bytes, *, strict: bool = False) -> Calendar:
        text = source.decode("utf-8-sig", errors="replace") if isinstance(source, bytes) else source
        return Calendar.from_ical(text, strict=strict)


class CalendarWriter:
    @staticmethod
    def write(calendar: Calendar) -> str:
        return calendar.to_ical()


# ------------------------------------------------------------------- MAPI mapping
def appointment_to_event(appointment: Any) -> CalendarEvent:
    event = CalendarEvent(
        start=appointment.start,
        end=appointment.end,
        summary=appointment.subject,
        description=appointment.body,
        location=appointment.location,
        sequence=int(appointment.sequence or 0),
        uid=str(appointment.get_property("GlobalObjectId", uuid.uuid4())),
    )
    if getattr(appointment, "recurrence_pattern", None):
        event.recurrence_rule = appointment.recurrence_pattern.to_rule()
    event.exceptions = list(getattr(appointment, "recurrence_exceptions", ()))
    if getattr(appointment, "timezone_definition", None):
        event.timezone = VTimeZone(appointment.timezone_definition.tzid, appointment.timezone_definition)
    return event


def event_to_appointment(event: CalendarEvent, appointment: Any | None = None) -> Any:
    from drit_mail.mapi.models import MapiAppointment

    result = appointment or MapiAppointment()
    result.start = event.start
    result.end = event.end
    result.subject = event.summary
    result.body = event.description
    result.location = event.location
    result.sequence = event.sequence
    if event.recurrence_rule and event.start is not None and isinstance(event.start, datetime):
        result.set_recurrence(
            RecurrencePattern.from_rule(event.recurrence_rule, event.start),
            event.exceptions,
            event.timezone.definition if event.timezone else None,
        )
    return result


def task_to_todo(task: Any) -> Todo:
    result = Todo(
        start=task.start_date,
        due=task.due_date,
        summary=task.subject,
        description=task.body,
        status=str(task.status) if task.status is not None else None,
    )
    if getattr(task, "recurrence_pattern", None):
        result.recurrence_rule = task.recurrence_pattern.to_rule()
    result.exceptions = list(getattr(task, "recurrence_exceptions", ()))
    return result


def todo_to_task(todo: Todo, task: Any | None = None) -> Any:
    from drit_mail.mapi.models import MapiTask

    result = task or MapiTask()
    result.start_date = todo.start
    result.due_date = todo.due
    result.subject = todo.summary
    result.body = todo.description
    if todo.recurrence_rule and todo.start is not None and isinstance(todo.start, datetime):
        result.set_recurrence(
            RecurrencePattern.from_rule(todo.recurrence_rule, todo.start),
            todo.exceptions,
            todo.timezone.definition if todo.timezone else None,
        )
    return result
