"""A recurring meeting as iCalendar (with its occurrences) and a contact as vCard."""

from __future__ import annotations

import sys
from datetime import UTC, datetime, timedelta
from pathlib import Path

from drit_mail import Calendar, CalendarEvent, RecurrenceRule, VCard


def main(out: Path) -> None:
    start = datetime(2027, 1, 4, 9, 0, tzinfo=UTC)
    meeting = CalendarEvent(
        summary="Weekly review",
        location="Room 1",
        start=start,
        end=start + timedelta(minutes=30),
        recurrence_rule=RecurrenceRule("WEEKLY", count=4),
    )
    (out / "review.ics").write_text(Calendar(events=[meeting]).to_ical(), encoding="utf-8", newline="")

    loaded = Calendar.from_ical((out / "review.ics").read_text(encoding="utf-8"))
    for moment in loaded.events[0].get_occurrences():
        print(moment.isoformat())

    card = VCard()
    card.add("FN", "Bob Stone")
    card.add("EMAIL", "bob@example.com", TYPE="work")
    card.save(str(out / "bob.vcf"))
    print(VCard.load((out / "bob.vcf").read_bytes()).get("FN"))


if __name__ == "__main__":
    main(Path(sys.argv[1] if len(sys.argv) > 1 else "."))
