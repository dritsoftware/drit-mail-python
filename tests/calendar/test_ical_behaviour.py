"""iCalendar: date, date-time and duration values, reading a calendar, writing it, building one and reading back what was written."""

from __future__ import annotations

from datetime import UTC, date, datetime, timedelta

import pytest

from drit_mail.calendar import (
    Calendar,
    CalendarBuilder,
    CalendarEvent,
    CalendarEventBuilder,
    CalendarReader,
    CalendarWriter,
    RecurrenceFrequency,
    RecurrenceRule,
    TodoBuilder,
    VTimeZone,
    WeekDay,
    format_ical_datetime,
    format_ical_duration,
    parse_ical_datetime,
    parse_ical_duration,
)
from drit_mail.calendar.ical import Alarm, TimeZoneComponent, Todo

# -- date and date-time values ------------------------------------------------------------------------------------------------------


def test_a_utc_date_time_is_read_as_an_aware_utc_value() -> None:
    value = parse_ical_datetime("20260719T143000Z")
    assert value == datetime(2026, 7, 19, 14, 30, 0, tzinfo=UTC) and value.utcoffset() == timedelta(0)


def test_a_date_time_without_z_is_read_as_a_floating_value() -> None:
    value = parse_ical_datetime("20260719T143000")
    assert value == datetime(2026, 7, 19, 14, 30, 0) and value.tzinfo is None


def test_a_date_is_read_as_a_date_and_not_as_a_date_time() -> None:
    value = parse_ical_datetime("20260719")
    assert value == date(2026, 7, 19) and not isinstance(value, datetime)


@pytest.mark.parametrize(
    ("value", "text"),
    [
        (datetime(2026, 7, 19, 14, 30, tzinfo=UTC), "20260719T143000Z"),
        (datetime(2026, 7, 19, 14, 30), "20260719T143000"),
        (date(2026, 7, 19), "20260719"),
    ],
)
def test_a_date_or_date_time_is_written_in_its_form(value: date | datetime, text: str) -> None:
    assert format_ical_datetime(value) == text


def test_a_time_with_an_offset_is_written_in_utc() -> None:
    from datetime import timezone

    assert (
        format_ical_datetime(datetime(2026, 7, 19, 16, 30, tzinfo=timezone(timedelta(hours=2)))) == "20260719T143000Z"
    )


@pytest.mark.parametrize(
    "text", ["20260719T143000Z", "20260719T143000", "20260719", "20241231T235959Z", "20240229T000000"]
)
def test_a_date_or_date_time_survives_reading_and_writing(text: str) -> None:
    assert format_ical_datetime(parse_ical_datetime(text)) == text


@pytest.mark.parametrize("text", ["", "2026", "20261301", "20260719T2500", "not a date", "2026-07-19T14:30:00Zjunk"])
def test_text_that_is_not_a_date_is_refused(text: str) -> None:
    with pytest.raises(ValueError):
        parse_ical_datetime(text)


# -- durations ----------------------------------------------------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("text", "value"),
    [
        ("P1D", timedelta(days=1)),
        ("P1W", timedelta(days=7)),
        ("PT1H30M", timedelta(hours=1, minutes=30)),
        ("P1DT2H30M", timedelta(days=1, hours=2, minutes=30)),
        ("-P1D", timedelta(days=-1)),
        ("PT45S", timedelta(seconds=45)),
        ("+PT10M", timedelta(minutes=10)),
        ("P2W", timedelta(days=14)),
    ],
)
def test_a_duration_is_read(text: str, value: timedelta) -> None:
    assert parse_ical_duration(text) == value


@pytest.mark.parametrize(
    ("value", "text"),
    [
        (timedelta(days=1), "P1D"),
        (timedelta(days=1, hours=2, minutes=30), "P1DT2H30M"),
        (timedelta(days=-1), "-P1D"),
        (timedelta(hours=1, minutes=30), "PT1H30M"),
        (timedelta(minutes=-15), "-PT15M"),
        (timedelta(seconds=45), "PT45S"),
        (timedelta(0), "PT0S"),
    ],
)
def test_a_duration_is_written(value: timedelta, text: str) -> None:
    assert format_ical_duration(value) == text


@pytest.mark.parametrize("text", ["P1DT2H30M", "-PT15M", "PT1H", "P3D", "-P2DT4H", "PT0S"])
def test_a_duration_survives_reading_and_writing(text: str) -> None:
    assert format_ical_duration(parse_ical_duration(text)) == text


@pytest.mark.parametrize("text", ["", "P", "PT", "1D", "P1X", "PT1.5H", "P-1D"])
def test_text_that_is_not_a_duration_is_refused(text: str) -> None:
    with pytest.raises(ValueError):
        parse_ical_duration(text)


# -- reading ------------------------------------------------------------------------------------------------------------------------


def calendar_text(*body: str, header: tuple[str, ...] = ("VERSION:2.0", "PRODID:-//Test//Test//EN")) -> str:
    return "\r\n".join(["BEGIN:VCALENDAR", *header, *body, "END:VCALENDAR"]) + "\r\n"


def read_event(*lines: str) -> CalendarEvent:
    calendar = Calendar.from_ical(calendar_text("BEGIN:VEVENT", "UID:test-uid@example.com", *lines, "END:VEVENT"))
    assert len(calendar.events) == 1 and calendar.problems == []
    return calendar.events[0]


def test_a_simple_event_is_read() -> None:
    calendar = Calendar.from_ical(
        calendar_text(
            "BEGIN:VEVENT",
            "UID:test-uid@example.com",
            "DTSTAMP:20260719T120000Z",
            "DTSTART:20260719T140000Z",
            "DTEND:20260719T150000Z",
            "SUMMARY:Test Meeting",
            "DESCRIPTION:A test meeting",
            "LOCATION:Conference Room",
            "END:VEVENT",
        )
    )
    (event,) = calendar.events
    assert calendar.product_id == "-//Test//Test//EN"
    assert event.uid == "test-uid@example.com" and event.dtstamp is not None
    assert event.start == datetime(2026, 7, 19, 14, 0, tzinfo=UTC) and event.end == datetime(
        2026, 7, 19, 15, 0, tzinfo=UTC
    )
    assert (event.summary, event.description, event.location) == ("Test Meeting", "A test meeting", "Conference Room")


def test_an_all_day_event_has_dates() -> None:
    event = read_event("DTSTART;VALUE=DATE:20260719", "DTEND;VALUE=DATE:20260720", "SUMMARY:All Day Event")
    assert event.start == date(2026, 7, 19) and not isinstance(event.start, datetime)
    assert event.end == date(2026, 7, 20) and not isinstance(event.end, datetime)


def test_an_event_in_a_time_zone_keeps_the_local_time_and_the_zone() -> None:
    event = read_event(
        "DTSTART;TZID=America/New_York:20260719T140000",
        "DTEND;TZID=America/New_York:20260719T150000",
        "SUMMARY:Local Meeting",
    )
    assert event.start == datetime(2026, 7, 19, 14, 0) and event.start.tzinfo is None
    assert event.timezone is not None and event.timezone.tzid == "America/New_York"


def test_a_recurrence_rule_is_read() -> None:
    event = read_event(
        "DTSTART:20260719T140000Z", "RRULE:FREQ=WEEKLY;BYDAY=MO,WE,FR;COUNT=10", "SUMMARY:Recurring Meeting"
    )
    rule = event.recurrence_rule
    assert (
        rule is not None
        and rule.frequency is RecurrenceFrequency.WEEKLY
        and rule.count == 10
        and len(rule.by_days) == 3
    )


def test_the_organizer_and_the_attendees_are_read_with_their_parameters() -> None:
    event = read_event(
        "ORGANIZER;CN=Organizer:mailto:organizer@example.com",
        "ATTENDEE;CN=Attendee 1;ROLE=REQ-PARTICIPANT;PARTSTAT=ACCEPTED:mailto:attendee1@example.com",
        "ATTENDEE;CN=Attendee 2;ROLE=OPT-PARTICIPANT;PARTSTAT=NEEDS-ACTION:mailto:attendee2@example.com",
        "SUMMARY:Meeting",
    )
    assert event.organizer == "mailto:organizer@example.com" and event.organizer_name == "Organizer"
    assert event.attendees == ["mailto:attendee1@example.com", "mailto:attendee2@example.com"]
    assert [(item["CN"], item["ROLE"], item["PARTSTAT"]) for item in event.attendee_parameters] == [
        ("Attendee 1", "REQ-PARTICIPANT", "ACCEPTED"),
        ("Attendee 2", "OPT-PARTICIPANT", "NEEDS-ACTION"),
    ]


def test_an_alarm_is_read() -> None:
    event = read_event(
        "DTSTART:20260719T140000Z",
        "SUMMARY:Meeting with Alarm",
        "BEGIN:VALARM",
        "ACTION:DISPLAY",
        "TRIGGER:-PT15M",
        "DESCRIPTION:Reminder",
        "END:VALARM",
    )
    (alarm,) = event.alarms
    assert (alarm.action, alarm.trigger, alarm.description, alarm.related) == (
        "DISPLAY",
        timedelta(minutes=-15),
        "Reminder",
        "START",
    )


def test_a_time_zone_is_read_with_its_standard_and_daylight_parts() -> None:
    calendar = Calendar.from_ical(
        calendar_text(
            "BEGIN:VTIMEZONE",
            "TZID:America/New_York",
            "BEGIN:STANDARD",
            "DTSTART:19701101T020000",
            "TZOFFSETFROM:-0400",
            "TZOFFSETTO:-0500",
            "RRULE:FREQ=YEARLY;BYMONTH=11;BYDAY=1SU",
            "TZNAME:EST",
            "END:STANDARD",
            "BEGIN:DAYLIGHT",
            "DTSTART:19700308T020000",
            "TZOFFSETFROM:-0500",
            "TZOFFSETTO:-0400",
            "RRULE:FREQ=YEARLY;BYMONTH=3;BYDAY=2SU",
            "TZNAME:EDT",
            "END:DAYLIGHT",
            "END:VTIMEZONE",
        )
    )
    (zone,) = calendar.timezones
    assert zone.tzid == "America/New_York" and [item.kind for item in zone.components] == ["STANDARD", "DAYLIGHT"]
    assert [item.name for item in zone.components] == ["EST", "EDT"]
    assert zone.components[0].rrule == "FREQ=YEARLY;BYMONTH=11;BYDAY=1SU" and (
        zone.components[0].offset_from,
        zone.components[0].offset_to,
    ) == (-240, -300)
    assert zone.offset_at(datetime(2026, 7, 19, 12)) == timedelta(hours=-4) and zone.offset_at(
        datetime(2026, 1, 19, 12)
    ) == timedelta(hours=-5)


def test_escaped_text_is_unescaped() -> None:
    event = read_event("SUMMARY:Meeting\\, with comma", "DESCRIPTION:Line one\\nLine two\\nSemi\\;colon")
    assert event.summary == "Meeting, with comma" and event.description == "Line one\nLine two\nSemi;colon"


def test_a_folded_long_line_is_unfolded() -> None:
    long_summary = "This is a very long summary that exceeds the 75 octet folding limit and must be unfolded"
    event = read_event(f"SUMMARY:{long_summary[:50]}\r\n {long_summary[50:]}")
    assert event.summary == long_summary


def test_several_calendars_in_one_text_are_read() -> None:
    text = "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//A//EN\r\nEND:VCALENDAR\r\nBEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//B//EN\r\nEND:VCALENDAR\r\n"
    assert [item.product_id for item in Calendar.parse_all(text)] == ["-//A//EN", "-//B//EN"]


def test_an_empty_text_has_no_calendars() -> None:
    assert Calendar.parse_all("") == []


def test_extended_properties_are_read_in_order() -> None:
    event = read_event("X-MICROSOFT-CDO-BUSYSTATUS:BUSY", "X-MICROSOFT-CDO-IMPORTANCE:1", "SUMMARY:Test")
    assert list(event.extended_properties.items()) == [
        ("X-MICROSOFT-CDO-BUSYSTATUS", "BUSY"),
        ("X-MICROSOFT-CDO-IMPORTANCE", "1"),
    ]


def test_status_priority_transparency_classification_and_sequence_are_read() -> None:
    event = read_event("STATUS:CONFIRMED", "PRIORITY:5", "TRANSP:OPAQUE", "CLASS:PUBLIC", "SEQUENCE:0", "SUMMARY:Test")
    assert (event.status, event.priority, event.transparency, event.classification, event.sequence) == (
        "CONFIRMED",
        5,
        "OPAQUE",
        "PUBLIC",
        0,
    )


def test_categories_are_read() -> None:
    assert read_event("CATEGORIES:work,important", "SUMMARY:Test").categories == ["work", "important"]


def test_the_method_is_read() -> None:
    calendar = Calendar.from_ical(
        calendar_text("METHOD:REQUEST", "BEGIN:VEVENT", "UID:test-uid@example.com", "SUMMARY:Test", "END:VEVENT")
    )
    assert calendar.method == "REQUEST"


def test_a_to_do_is_read() -> None:
    calendar = Calendar.from_ical(
        calendar_text(
            "BEGIN:VTODO",
            "UID:todo-uid@example.com",
            "DTSTART:20260719T140000Z",
            "DUE:20260720T140000Z",
            "SUMMARY:Test Todo",
            "STATUS:NEEDS-ACTION",
            "PRIORITY:3",
            "PERCENT-COMPLETE:0",
            "END:VTODO",
        )
    )
    (todo,) = calendar.todos
    assert (todo.uid, todo.summary, todo.status, todo.priority, todo.percent_complete) == (
        "todo-uid@example.com",
        "Test Todo",
        "NEEDS-ACTION",
        3,
        0,
    )
    assert todo.start == datetime(2026, 7, 19, 14, tzinfo=UTC) and todo.due == datetime(2026, 7, 20, 14, tzinfo=UTC)


def test_a_property_that_cannot_be_read_is_reported_and_kept() -> None:
    calendar = Calendar.from_ical(
        calendar_text("BEGIN:VEVENT", "UID:u", "DTSTART:not a date", "SUMMARY:Kept", "END:VEVENT")
    )
    assert calendar.events[0].summary == "Kept" and len(calendar.problems) == 1
    assert ("DTSTART", {}, "not a date") in calendar.events[0].other_properties


def test_a_property_that_cannot_be_read_is_an_error_in_strict_mode() -> None:
    with pytest.raises(ValueError):
        Calendar.from_ical(calendar_text("BEGIN:VEVENT", "UID:u", "DTSTART:not a date", "END:VEVENT"), strict=True)


def test_the_reader_accepts_bytes_with_a_byte_order_mark() -> None:
    text = calendar_text("BEGIN:VEVENT", "UID:u", "SUMMARY:Bom", "END:VEVENT")
    assert CalendarReader.read(b"\xef\xbb\xbf" + text.encode()).events[0].summary == "Bom"


def test_calendar_properties_without_a_field_are_kept() -> None:
    calendar = Calendar.from_ical(calendar_text("X-WR-CALNAME:My Calendar", "BEGIN:VEVENT", "UID:u", "END:VEVENT"))
    assert ("X-WR-CALNAME", {}, "My Calendar") in calendar.other_properties


# -- writing ------------------------------------------------------------------------------------------------------------------------


def written(calendar: Calendar) -> str:
    return CalendarWriter.write(calendar)


def unfolded(text: str) -> str:
    return text.replace("\r\n ", "")


def test_a_simple_calendar_is_written() -> None:
    event = CalendarEvent(
        uid="test-uid@example.com",
        dtstamp=datetime(2026, 7, 19, 12, tzinfo=UTC),
        start=datetime(2026, 7, 19, 14, tzinfo=UTC),
        end=datetime(2026, 7, 19, 15, tzinfo=UTC),
        summary="Test Meeting",
    )
    text = written(Calendar(events=[event], product_id="-//Test//Test//EN"))
    assert text.startswith("BEGIN:VCALENDAR\r\n") and text.rstrip().endswith("END:VCALENDAR")
    for line in (
        "VERSION:2.0",
        "PRODID:-//Test//Test//EN",
        "BEGIN:VEVENT",
        "UID:test-uid@example.com",
        "DTSTAMP:20260719T120000Z",
        "DTSTART:20260719T140000Z",
        "DTEND:20260719T150000Z",
        "SUMMARY:Test Meeting",
        "END:VEVENT",
    ):
        assert line in text.splitlines(), line


def test_special_characters_are_escaped() -> None:
    text = written(
        Calendar(events=[CalendarEvent(uid="u", summary="Meeting, with comma", description="Line one\nLine two")])
    )
    assert "SUMMARY:Meeting\\, with comma" in text and "DESCRIPTION:Line one\\nLine two" in text


def test_an_all_day_event_is_written_with_the_date_value_type() -> None:
    text = written(
        Calendar(
            events=[CalendarEvent(uid="u", start=date(2026, 7, 19), end=date(2026, 7, 20), summary="All Day Event")]
        )
    )
    assert "DTSTART;VALUE=DATE:20260719" in text and "DTEND;VALUE=DATE:20260720" in text


def test_an_event_in_a_time_zone_is_written_with_its_tzid() -> None:
    event = CalendarEvent(
        uid="u",
        start=datetime(2026, 7, 19, 14),
        end=datetime(2026, 7, 19, 15),
        summary="Local Meeting",
        timezone=VTimeZone("America/New_York"),
    )
    text = written(Calendar(events=[event]))
    assert (
        "DTSTART;TZID=America/New_York:20260719T140000" in text
        and "DTEND;TZID=America/New_York:20260719T150000" in text
    )


def test_a_recurrence_rule_is_written() -> None:
    rule = RecurrenceRule(
        RecurrenceFrequency.WEEKLY, interval=2, count=10, by_days=(WeekDay(0), WeekDay(2), WeekDay(4))
    )
    text = written(
        Calendar(
            events=[
                CalendarEvent(
                    uid="u",
                    start=datetime(2026, 7, 19, 14, tzinfo=UTC),
                    recurrence_rule=rule,
                    summary="Recurring Meeting",
                )
            ]
        )
    )
    assert "RRULE:FREQ=WEEKLY;INTERVAL=2;COUNT=10;BYDAY=MO,WE,FR" in text.splitlines()


def test_the_organizer_and_an_attendee_are_written_with_their_parameters() -> None:
    event = CalendarEvent(
        uid="u",
        summary="Meeting",
        organizer="mailto:organizer@example.com",
        organizer_name="The Organizer",
        attendees=["mailto:attendee1@example.com"],
        attendee_parameters=[{"CN": "Attendee 1", "ROLE": "REQ-PARTICIPANT", "PARTSTAT": "ACCEPTED"}],
    )
    text = unfolded(written(Calendar(events=[event])))
    assert "ORGANIZER;CN=The Organizer:mailto:organizer@example.com" in text
    assert "ATTENDEE;CN=Attendee 1;ROLE=REQ-PARTICIPANT;PARTSTAT=ACCEPTED:mailto:attendee1@example.com" in text


def test_an_alarm_is_written() -> None:
    event = CalendarEvent(
        uid="u",
        start=datetime(2026, 7, 19, 14, tzinfo=UTC),
        summary="Meeting with Alarm",
        alarms=[Alarm("DISPLAY", timedelta(minutes=-15), description="Reminder")],
    )
    lines = written(Calendar(events=[event])).splitlines()
    for line in ("BEGIN:VALARM", "ACTION:DISPLAY", "TRIGGER:-PT15M", "DESCRIPTION:Reminder", "END:VALARM"):
        assert line in lines, line


def test_a_long_line_is_folded_at_75_octets() -> None:
    long_summary = "This is a very long summary that definitely exceeds the 75 octet folding limit imposed by iCalendar"
    lines = written(Calendar(events=[CalendarEvent(uid="u", summary=long_summary)])).split("\r\n")
    index = next(position for position, line in enumerate(lines) if line.startswith("SUMMARY:"))
    assert len(lines[index].encode()) <= 75 and lines[index + 1].startswith(" ")
    assert all(len(line.encode()) <= 75 for line in lines)


def test_a_long_line_with_non_ascii_text_is_not_folded_inside_a_character() -> None:
    text = written(Calendar(events=[CalendarEvent(uid="u", summary="Ünïcödé " * 20)]))
    assert all(len(line.encode()) <= 75 for line in text.split("\r\n"))
    assert Calendar.from_ical(text).events[0].summary == "Ünïcödé " * 20


def test_extended_properties_are_written() -> None:
    event = CalendarEvent(
        uid="u",
        summary="Test",
        extended_properties={"X-MICROSOFT-CDO-BUSYSTATUS": "BUSY", "X-MICROSOFT-CDO-IMPORTANCE": "1"},
    )
    lines = written(Calendar(events=[event])).splitlines()
    assert "X-MICROSOFT-CDO-BUSYSTATUS:BUSY" in lines and "X-MICROSOFT-CDO-IMPORTANCE:1" in lines


def test_status_priority_transparency_classification_and_sequence_are_written() -> None:
    event = CalendarEvent(
        uid="u",
        summary="Test",
        status="CONFIRMED",
        priority=5,
        transparency="OPAQUE",
        classification="PUBLIC",
        sequence=2,
    )
    lines = written(Calendar(events=[event])).splitlines()
    for line in ("STATUS:CONFIRMED", "PRIORITY:5", "TRANSP:OPAQUE", "CLASS:PUBLIC", "SEQUENCE:2"):
        assert line in lines, line


def test_the_default_sequence_number_is_left_out() -> None:
    # RFC 5545 3.8.7.4: a missing SEQUENCE is 0, so the writer does not repeat the default
    assert not any(
        line.startswith("SEQUENCE")
        for line in written(Calendar(events=[CalendarEvent(uid="u", sequence=0)])).splitlines()
    )


def test_categories_are_written() -> None:
    assert (
        "CATEGORIES:work,important"
        in written(
            Calendar(events=[CalendarEvent(uid="u", summary="Test", categories=["work", "important"])])
        ).splitlines()
    )


def test_the_method_is_written() -> None:
    assert (
        "METHOD:REQUEST"
        in written(Calendar(events=[CalendarEvent(uid="u", summary="Test")], method="REQUEST")).splitlines()
    )


def new_york() -> VTimeZone:
    return VTimeZone(
        "America/New_York",
        components=[
            TimeZoneComponent(
                "STANDARD", datetime(1970, 11, 1, 2), -240, -300, "EST", "FREQ=YEARLY;BYMONTH=11;BYDAY=1SU"
            ),
            TimeZoneComponent(
                "DAYLIGHT", datetime(1970, 3, 8, 2), -300, -240, "EDT", "FREQ=YEARLY;BYMONTH=3;BYDAY=2SU"
            ),
        ],
    )


def test_a_time_zone_is_written_with_its_parts() -> None:
    lines = written(Calendar(timezones=[new_york()])).splitlines()
    for line in (
        "BEGIN:VTIMEZONE",
        "TZID:America/New_York",
        "BEGIN:STANDARD",
        "TZOFFSETFROM:-0400",
        "TZOFFSETTO:-0500",
        "TZNAME:EST",
        "BEGIN:DAYLIGHT",
        "TZNAME:EDT",
        "END:VTIMEZONE",
    ):
        assert line in lines, line


# -- building -----------------------------------------------------------------------------------------------------------------------


def test_a_simple_calendar_is_built() -> None:
    builder = CalendarBuilder()
    event = builder.event()
    event.uid, event.summary = "test-uid@example.com", "Test Meeting"
    event.start, event.end = datetime(2026, 7, 19, 14, tzinfo=UTC), datetime(2026, 7, 19, 15, tzinfo=UTC)
    calendar = builder.build()
    assert (
        len(calendar.events) == 1
        and calendar.events[0].uid == "test-uid@example.com"
        and calendar.events[0].summary == "Test Meeting"
    )
    assert "VERSION:2.0" in written(calendar).splitlines()


def test_several_events_are_built_in_order() -> None:
    builder = CalendarBuilder()
    for uid, summary in (("event1", "First"), ("event2", "Second"), ("event3", "Third")):
        event = builder.event()
        event.uid, event.summary = uid, summary
    calendar = builder.build()
    assert [item.summary for item in calendar.events] == ["First", "Second", "Third"]


def test_the_event_builder_sets_the_fields_in_a_chain() -> None:
    rule = RecurrenceRule(RecurrenceFrequency.DAILY, count=3)
    event = (
        CalendarEventBuilder()
        .start(datetime(2026, 7, 19, 14, tzinfo=UTC))
        .end(datetime(2026, 7, 19, 15, tzinfo=UTC))
        .summary("Chained")
        .location("Room 1")
        .recurrence(rule)
        .build()
    )
    assert (event.summary, event.location, event.recurrence_rule, event.start.hour, event.end.hour) == (
        "Chained",
        "Room 1",
        rule,
        14,
        15,
    )


def test_a_to_do_is_built() -> None:
    todo = TodoBuilder().summary("Test Todo").due(datetime(2026, 7, 20, 14, tzinfo=UTC)).build()
    todo.uid, todo.priority, todo.status = "todo1", 1, "NEEDS-ACTION"
    builder = CalendarBuilder()
    builder.todo(todo)
    (built,) = builder.build().todos
    assert (built.summary, built.priority, built.status) == ("Test Todo", 1, "NEEDS-ACTION")


def test_calendar_and_event_extended_properties_are_built() -> None:
    builder = CalendarBuilder()
    event = builder.event()
    event.uid, event.summary = "test", "Test"
    event.extended_properties["X-MICROSOFT-CDO-BUSYSTATUS"] = "BUSY"
    calendar = builder.build()
    calendar.other_properties.append(("X-WR-CALNAME", {}, "My Calendar"))
    lines = written(calendar).splitlines()
    assert "X-WR-CALNAME:My Calendar" in lines and "X-MICROSOFT-CDO-BUSYSTATUS:BUSY" in lines


# -- writing and reading again ------------------------------------------------------------------------------------------------------


def round_trip(calendar: Calendar) -> Calendar:
    return Calendar.from_ical(written(calendar))


def test_a_full_event_survives_writing_and_reading() -> None:
    event = CalendarEvent(
        uid="test-uid@example.com",
        dtstamp=datetime(2026, 7, 19, 12, tzinfo=UTC),
        start=datetime(2026, 7, 19, 14, tzinfo=UTC),
        end=datetime(2026, 7, 19, 15, tzinfo=UTC),
        summary="Test Meeting",
        description="A description",
        location="Room 1",
        status="CONFIRMED",
        priority=5,
        categories=["work", "important"],
        organizer="mailto:organizer@example.com",
        organizer_name="Organizer",
        attendees=["mailto:attendee@example.com"],
        attendee_parameters=[{"CN": "Attendee", "ROLE": "REQ-PARTICIPANT", "PARTSTAT": "ACCEPTED"}],
        extended_properties={"X-MICROSOFT-CDO-BUSYSTATUS": "BUSY"},
    )
    again = round_trip(Calendar(events=[event], product_id="-//Test//Test//EN", method="REQUEST"))
    assert (again.product_id, again.method, again.problems) == ("-//Test//Test//EN", "REQUEST", [])
    (read,) = again.events
    for name in (
        "uid",
        "dtstamp",
        "start",
        "end",
        "summary",
        "description",
        "location",
        "status",
        "priority",
        "categories",
        "organizer",
        "organizer_name",
        "attendees",
        "extended_properties",
    ):
        assert getattr(read, name) == getattr(event, name), name
    assert read.attendee_parameters == event.attendee_parameters


def test_an_all_day_event_survives_writing_and_reading() -> None:
    (event,) = round_trip(
        Calendar(
            events=[CalendarEvent(uid="u", start=date(2026, 7, 19), end=date(2026, 7, 20), summary="All Day Event")]
        )
    ).events
    assert (
        event.start == date(2026, 7, 19)
        and not isinstance(event.start, datetime)
        and format_ical_datetime(event.start) == "20260719"
    )


def test_a_recurrence_rule_survives_writing_and_reading() -> None:
    rule = RecurrenceRule(
        RecurrenceFrequency.WEEKLY, interval=2, count=10, by_days=(WeekDay(0), WeekDay(2), WeekDay(4))
    )
    (event,) = round_trip(
        Calendar(
            events=[
                CalendarEvent(
                    uid="u", start=datetime(2026, 7, 19, 14, tzinfo=UTC), recurrence_rule=rule, summary="Recurring"
                )
            ]
        )
    ).events
    read = event.recurrence_rule
    assert read is not None and (read.frequency, read.interval, read.count, len(read.by_days)) == (
        RecurrenceFrequency.WEEKLY,
        2,
        10,
        3,
    )


def test_an_alarm_survives_writing_and_reading() -> None:
    event = CalendarEvent(
        uid="u",
        start=datetime(2026, 7, 19, 14, tzinfo=UTC),
        summary="Meeting",
        alarms=[Alarm("DISPLAY", timedelta(minutes=-15), description="Reminder")],
    )
    (read,) = round_trip(Calendar(events=[event])).events[0].alarms
    assert (read.action, read.description, read.trigger, format_ical_duration(read.trigger)) == (
        "DISPLAY",
        "Reminder",
        timedelta(minutes=-15),
        "-PT15M",
    )


def test_a_time_zone_survives_writing_and_reading() -> None:
    (zone,) = round_trip(Calendar(timezones=[new_york()])).timezones
    assert zone.tzid == "America/New_York" and [item.kind for item in zone.components] == ["STANDARD", "DAYLIGHT"]
    assert (zone.components[0].name, zone.components[0].offset_to) == ("EST", -300) and zone.components[
        0
    ].rrule is not None


def test_several_calendars_survive_writing_and_reading() -> None:
    first = Calendar(events=[CalendarEvent(uid="event1", summary="First")], product_id="-//A//EN")
    second = Calendar(events=[CalendarEvent(uid="event2", summary="Second")], product_id="-//B//EN")
    read = Calendar.parse_all(written(first) + written(second))
    assert [(item.product_id, item.events[0].summary) for item in read] == [
        ("-//A//EN", "First"),
        ("-//B//EN", "Second"),
    ]


def test_escaped_text_survives_writing_and_reading() -> None:
    event = CalendarEvent(
        uid="u", summary="Meeting, with comma; and semicolon", description="Line one\nLine two\\and a backslash"
    )
    (read,) = round_trip(Calendar(events=[event])).events
    assert (read.summary, read.description) == (event.summary, event.description)


def test_a_to_do_survives_writing_and_reading() -> None:
    todo = Todo(
        uid="todo1",
        summary="Test Todo",
        due=datetime(2026, 7, 20, 14, tzinfo=UTC),
        priority=1,
        status="NEEDS-ACTION",
        percent_complete=25,
    )
    (read,) = round_trip(Calendar(todos=[todo])).todos
    assert (read.uid, read.summary, read.due, read.priority, read.status, read.percent_complete) == (
        "todo1",
        "Test Todo",
        todo.due,
        1,
        "NEEDS-ACTION",
        25,
    )
