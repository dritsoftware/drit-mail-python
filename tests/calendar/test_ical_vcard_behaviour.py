"""iCalendar and vCard reading and writing: nesting, escaping, folding, injection, interop."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta

import pytest

from drit_mail.calendar.ical import Alarm, Calendar, CalendarEvent, Todo
from drit_mail.calendar.recurrence import RecurrenceException, RecurrenceRule
from drit_mail.vcard import VCard, VCardBuilder

CRLF = "\r\n"


def _ics(*lines: str) -> str:
    return CRLF.join(["BEGIN:VCALENDAR", "VERSION:2.0", "PRODID:-//t//EN", *lines, "END:VCALENDAR", ""])


EVENT_WITH_ALARM = _ics(
    "BEGIN:VEVENT",
    "UID:abc-1",
    "DTSTART:20251201T100000",
    "DTEND:20251201T110000",
    "SUMMARY:Planning\\, with comma",
    "BEGIN:VALARM",
    "ACTION:DISPLAY",
    "TRIGGER:-PT15M",
    "DESCRIPTION:Reminder",
    "END:VALARM",
    "LOCATION:Room 1",
    "RRULE:FREQ=DAILY;COUNT=5",
    "EXDATE:20251202T100000,20251203T100000",
    'ATTENDEE;CN="Doe, John: Jr.";ROLE=REQ-PARTICIPANT:mailto:john@example.com',
    "END:VEVENT",
)


def test_properties_after_a_nested_alarm_still_belong_to_the_event() -> None:
    event = Calendar.from_ical(EVENT_WITH_ALARM).events[0]
    assert event.location == "Room 1"
    assert event.summary == "Planning, with comma"
    assert event.alarms[0].trigger == timedelta(minutes=-15)


def test_exdate_values_become_deleted_instances() -> None:
    event = Calendar.from_ical(EVENT_WITH_ALARM).events[0]
    deleted = sorted(e.original_start for e in event.exceptions if e.deleted)
    assert deleted == [datetime(2025, 12, 2, 10), datetime(2025, 12, 3, 10)]
    assert [value.day for value in event.get_occurrences()] == [1, 4, 5]


def test_attendee_parameter_with_colon_and_comma_survives_a_round_trip() -> None:
    calendar = Calendar.from_ical(EVENT_WITH_ALARM)
    again = Calendar.from_ical(calendar.to_ical()).events[0]
    assert again.attendees == ["mailto:john@example.com"]
    assert again.attendee_parameters[0]["CN"] == "Doe, John: Jr."


def test_moved_instance_is_written_as_override_and_read_back_as_exception() -> None:
    event = CalendarEvent(
        uid="series-1",
        start=datetime(2025, 12, 1, 10),
        end=datetime(2025, 12, 1, 11),
        summary="Standup",
        recurrence_rule=RecurrenceRule.parse("FREQ=DAILY;COUNT=5"),
        exceptions=[
            RecurrenceException(datetime(2025, 12, 2, 10), deleted=True),
            RecurrenceException(datetime(2025, 12, 4, 10), modified_start=datetime(2025, 12, 4, 12), subject="Moved"),
        ],
    )
    text = Calendar(events=[event]).to_ical()
    assert text.count("BEGIN:VEVENT") == 2
    assert "RECURRENCE-ID:20251204T100000" in text
    again = Calendar.from_ical(text)
    assert len(again.events) == 1
    moved = [e for e in again.events[0].exceptions if not e.deleted]
    assert moved[0].original_start == datetime(2025, 12, 4, 10)
    assert moved[0].modified_start == datetime(2025, 12, 4, 12)
    assert moved[0].subject == "Moved"


def test_text_with_separators_backslash_and_line_breaks_round_trips() -> None:
    event = CalendarEvent(start=datetime(2025, 1, 1, 9), summary="a,b;c\\d", description="x\r\ny\nz")
    again = Calendar.from_ical(Calendar(events=[event]).to_ical()).events[0]
    assert again.summary == "a,b;c\\d"
    assert again.description == "x\ny\nz"


def test_line_break_in_a_value_cannot_start_a_new_property_or_component() -> None:
    event = CalendarEvent(start=datetime(2025, 1, 1, 9), summary="x", description="y\r\nBEGIN:VEVENT\r\nSUMMARY:evil")
    text = Calendar(events=[event]).to_ical()
    lines = text.split(CRLF)
    assert lines.count("BEGIN:VEVENT") == 1
    assert [line for line in lines if line.startswith("SUMMARY")] == ["SUMMARY:x"]
    assert Calendar.from_ical(text).events[0].description == "y\nBEGIN:VEVENT\nSUMMARY:evil"


def test_long_lines_fold_at_75_octets_without_cutting_a_character() -> None:
    event = CalendarEvent(start=datetime(2025, 1, 1, 9), summary="é" * 120 + "日本" * 40)
    text = Calendar(events=[event]).to_ical()
    assert max(len(line.encode()) for line in text.split(CRLF)) <= 75
    assert Calendar.from_ical(text).events[0].summary == event.summary


@pytest.mark.parametrize(
    "transform", [lambda t: "﻿" + t, lambda t: t.replace(CRLF, "\n"), lambda t: t.replace(CRLF, "\r")]
)
def test_byte_order_mark_and_bare_line_ends_are_accepted(transform) -> None:
    assert len(Calendar.from_ical(transform(EVENT_WITH_ALARM)).events) == 1


def test_unreadable_property_is_reported_and_kept_not_fatal() -> None:
    text = _ics("BEGIN:VEVENT", "UID:u", "DTSTART:garbage", "SUMMARY:ok", "END:VEVENT")
    calendar = Calendar.from_ical(text)
    assert calendar.events[0].summary == "ok"
    assert calendar.problems and "DTSTART" in calendar.problems[0]
    assert ("DTSTART", {}, "garbage") in calendar.events[0].other_properties
    with pytest.raises(ValueError):
        Calendar.from_ical(text, strict=True)


def test_duration_gives_the_end_including_weeks_and_days() -> None:
    text = _ics("BEGIN:VEVENT", "UID:u", "DTSTART:20251201T100000Z", "DURATION:P1W2DT3H", "END:VEVENT")
    event = Calendar.from_ical(text).events[0]
    assert event.end == datetime(2025, 12, 1, 10, tzinfo=UTC) + timedelta(days=9, hours=3)


def test_all_day_event_keeps_dates() -> None:
    text = _ics("BEGIN:VEVENT", "UID:u", "DTSTART;VALUE=DATE:20251201", "DTEND;VALUE=DATE:20251202", "END:VEVENT")
    event = Calendar.from_ical(text).events[0]
    assert event.start.isoformat() == "2025-12-01" and event.end.isoformat() == "2025-12-02"
    assert "DTSTART;VALUE=DATE:20251201" in Calendar(events=[event]).to_ical()


ZONE = (
    "BEGIN:VTIMEZONE",
    "TZID:Test/Zone",
    "BEGIN:STANDARD",
    "DTSTART:19701025T030000",
    "TZOFFSETFROM:+0200",
    "TZOFFSETTO:+0100",
    "RRULE:FREQ=YEARLY;BYMONTH=10;BYDAY=-1SU",
    "END:STANDARD",
    "BEGIN:DAYLIGHT",
    "DTSTART:19700329T020000",
    "TZOFFSETFROM:+0100",
    "TZOFFSETTO:+0200",
    "RRULE:FREQ=YEARLY;BYMONTH=3;BYDAY=-1SU",
    "END:DAYLIGHT",
    "END:VTIMEZONE",
)


def test_zone_offset_follows_the_daylight_rules() -> None:
    calendar = Calendar.from_ical(
        _ics(*ZONE, "BEGIN:VEVENT", "UID:u", "DTSTART;TZID=Test/Zone:20250715T100000", "END:VEVENT")
    )
    zone = calendar.timezones[0]
    assert zone.offset_at(datetime(2025, 7, 15, 10)) == timedelta(hours=2)
    assert zone.offset_at(datetime(2025, 12, 15, 10)) == timedelta(hours=1)
    assert calendar.events[0].start_utc() == datetime(2025, 7, 15, 8, tzinfo=UTC)


def test_every_calendar_of_a_file_can_be_read() -> None:
    both = EVENT_WITH_ALARM + _ics("BEGIN:VTODO", "UID:t", "SUMMARY:Task", "END:VTODO")
    calendars = Calendar.parse_all(both)
    assert [len(c.events) for c in calendars] == [1, 0] and calendars[1].todos[0].summary == "Task"


def test_alarm_and_todo_round_trip() -> None:
    todo = Todo(
        summary="Pay", due=datetime(2025, 5, 1, 12), alarms=[Alarm(trigger=timedelta(hours=-1), description="Soon")]
    )
    again = Calendar.from_ical(Calendar(todos=[todo]).to_ical()).todos[0]
    assert again.summary == "Pay" and again.due == datetime(2025, 5, 1, 12)
    assert again.alarms[0].trigger == timedelta(hours=-1)


def test_icalendar_library_reads_what_the_writer_produces() -> None:
    icalendar = pytest.importorskip("icalendar")
    event = Calendar.from_ical(EVENT_WITH_ALARM).events[0]
    parsed = icalendar.Calendar.from_ical(Calendar(events=[event]).to_ical())
    vevent = [c for c in parsed.walk("VEVENT")][0]
    assert str(vevent["SUMMARY"]) == "Planning, with comma"
    assert str(vevent["LOCATION"]) == "Room 1"
    assert len(list(vevent.walk("VALARM"))) == 1
    exdates = vevent["EXDATE"] if isinstance(vevent["EXDATE"], list) else [vevent["EXDATE"]]
    assert sum(len(item.dts) for item in exdates) == 2


# ---------------------------------------------------------------------------- vCard
CARD = (
    b"\xef\xbb\xbfBEGIN:VCARD\r\nVERSION:3.0\r\nN:Doe;John;Q.;Dr.;Jr.\r\nFN:Dr. John Q. Doe Jr.\r\n"
    b"item1.EMAIL;type=INTERNET:john@example.com\r\nitem1.X-ABLabel:Work\r\n"
    b'ADR;TYPE=HOME;LABEL="1 Main St:Apt 2":;;1 Main St;Budapest;;1011;HU\r\n'
    b"NOTE;ENCODING=QUOTED-PRINTABLE;CHARSET=UTF-8:Line one=0ALine =\r\ntwo =C3=A9\r\n"
    b"ORG:ACME\\, Inc.;Sales;EMEA\r\nTEL;WORK;VOICE:+36-1-234\r\nEND:VCARD\r\n"
    b"BEGIN:VCARD\r\nVERSION:3.0\r\nFN:Second\r\nEND:VCARD\r\n"
)


def test_grouped_property_is_found_by_its_plain_name() -> None:
    card = VCard.load(CARD)
    assert card.email == "john@example.com"
    assert card.get_properties("EMAIL")[0].group == "item1"


def test_every_card_of_a_file_is_read() -> None:
    cards = VCard.load_all(CARD)
    assert [c.full_name for c in cards] == ["Dr. John Q. Doe Jr.", "Second"]


def test_structured_values_keep_their_components() -> None:
    card = VCard.load(CARD)
    assert card.name_parts == {"family": "Doe", "given": "John", "additional": "Q.", "prefix": "Dr.", "suffix": "Jr."}
    assert card.get_properties("ORG")[0].components == ["ACME, Inc.", "Sales", "EMEA"]
    assert card.get_properties("ADR")[0].components[2:4] == ["1 Main St", "Budapest"]


def test_quoted_parameter_value_and_bare_types_and_quoted_printable() -> None:
    card = VCard.load(CARD)
    assert card.get_properties("ADR")[0].parameters["LABEL"] == "1 Main St:Apt 2"
    assert card.get_properties("TEL")[0].types == ["work", "voice"]
    assert card.get("NOTE") == "Line one\nLine two é"


def test_written_card_keeps_component_separators_and_escapes_text() -> None:
    card = VCardBuilder().structured_name("Doe;Sr", "John, Jr").full_name("John\r\nDoe").build()
    text = card.to_ical()
    assert "N:Doe\\;Sr;John\\, Jr;;;" in text
    assert "FN:John\\nDoe" in text
    again = VCard.load(text)
    assert again.name_parts["family"] == "Doe;Sr" and again.name_parts["given"] == "John, Jr"
    assert again.full_name == "John\nDoe"


def test_parameter_value_cannot_inject_a_property() -> None:
    text = VCard().add("TEL", "1", type="a;b:c").to_ical()
    assert 'TEL;TYPE="a;b:c":1' in text
    assert VCard.load(text).telephones == ["1"]
    with pytest.raises(ValueError):
        VCard().add("TEL", "1", **{"X-A:B": "c"}).to_ical()


def test_long_card_lines_fold_at_75_octets() -> None:
    text = VCard().add("NOTE", "x" * 200 + "é" * 50).to_ical()
    assert max(len(line.encode()) for line in text.split(CRLF)) <= 75
    assert VCard.load(text).get("NOTE") == "x" * 200 + "é" * 50


def test_vcard_21_text_in_a_legacy_charset_is_decoded() -> None:
    raw = "BEGIN:VCARD\r\nVERSION:2.1\r\nFN:Árpád\r\nEND:VCARD\r\n".encode("cp1252")
    assert VCard.load(raw).full_name == "Árpád"
