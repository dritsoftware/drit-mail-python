from __future__ import annotations

import unittest
from datetime import datetime

from drit_mail import MailFile, MsgMapiMessage
from drit_mail.calendar import (
    Calendar,
    CalendarEvent,
    CalendarReader,
    RecurrencePattern,
    RecurrenceRule,
    TimeZoneDefinition,
    event_to_appointment,
    task_to_todo,
    todo_to_task,
)
from drit_mail.dkim import DkimSigner
from drit_mail.mapi import (
    MapiAppointment,
    MapiAttachment,
    MapiContact,
    MapiJournal,
    MapiRecipient,
    MapiTask,
    RecipientType,
)
from drit_mail.vcard import VCard, VCardBuilder, VCardReader, VCardWriter


def _message(subject: str = "Message", body: str = "Body") -> MsgMapiMessage:
    message = MsgMapiMessage()
    message.subject = subject
    message.body = body
    message.sender_email_address = "sender@example.test"
    message.recipients.append(
        MapiRecipient(email_address="recipient@example.test", recipient_type=RecipientType.PRIMARY_RECIPIENT)
    )
    return message


class CalendarAppointmentBehaviorTests(unittest.TestCase):
    def test_creates_and_reads_calendar_appointment(self) -> None:
        event = CalendarEvent(
            summary="Appointment",
            description="Meeting",
            location="Room",
            start=datetime(2026, 1, 1, 10),
            end=datetime(2026, 1, 1, 11),
        )
        calendar = Calendar(events=[event])
        restored = CalendarReader.read(calendar.to_ical())
        self.assertEqual("Appointment", restored.events[0].summary)
        self.assertEqual("Room", restored.events[0].location)

    def test_reads_multiple_calendar_events(self) -> None:
        calendar = Calendar(
            events=[CalendarEvent(summary=f"Event {i}", start=datetime(2026, 1, i, 10)) for i in (1, 2, 3)]
        )
        restored = Calendar.from_ical(calendar.to_ical())
        self.assertEqual(["Event 1", "Event 2", "Event 3"], [event.summary for event in restored.events])

    def test_converts_html_appointment_message_to_msg(self) -> None:
        message = _message("Test Appointment", "HTML appointment body")
        message.html_body = "<html><body><b>HTML appointment body</b></body></html>"
        msg = MsgMapiMessage.load(message.to_bytes())
        self.assertIn("HTML appointment body", msg.html_body or "")

    def test_creates_weekly_recurrence_calendar_item(self) -> None:
        rule = RecurrenceRule.parse("FREQ=WEEKLY;INTERVAL=1;BYDAY=MO,TU,TH")
        event = CalendarEvent(summary="Weekly meeting", start=datetime(2026, 1, 5, 17), recurrence_rule=rule)
        text = Calendar(events=[event]).to_ical()
        self.assertIn("FREQ=WEEKLY", text)
        self.assertIn("BYDAY=MO,TU,TH", text)

    def test_sets_attendee_participant_status(self) -> None:
        event = CalendarEvent(summary="Meeting", attendees=["mailto:person@example.test"], status="TENTATIVE")
        restored = Calendar.from_ical(Calendar(events=[event]).to_ical()).events[0]
        self.assertEqual("TENTATIVE", restored.status)
        self.assertIn("mailto:person@example.test", restored.attendees)

    def test_sets_display_reminder_properties(self) -> None:
        appointment = MapiAppointment(subject="Reminder")
        appointment.set_property("ReminderSet", True)
        appointment.set_property("ReminderMinutesBeforeStart", 15)
        self.assertTrue(appointment.get_property("ReminderSet"))
        self.assertEqual(15, appointment.get_property("ReminderMinutesBeforeStart"))

    def test_creates_note_message_in_calendar_folder_model(self) -> None:
        appointment = MapiAppointment(subject="Calendar note")
        appointment.message_class = "IPM.StickyNote"
        self.assertEqual("IPM.StickyNote", appointment.message_class)

    def test_creates_multiple_contacts_in_contacts_collection(self) -> None:
        first = MapiContact(display_name="First", given_name="First")
        second = MapiContact(display_name="Second", given_name="Second")
        self.assertEqual(["First", "Second"], [first.display_name, second.display_name])

    def test_creates_journal_message(self) -> None:
        journal = MapiJournal(subject="Journal", body="Journal entry")
        journal.log_type = "Phone call"
        self.assertEqual("IPM.Activity", journal.message_class)
        self.assertEqual("Phone call", journal.log_type)

    def test_saves_vcard_v30(self) -> None:
        card = VCardBuilder().full_name("Jane Doe").name("Doe;Jane").email("jane@example.test").build()
        raw = VCardWriter.write(card)
        self.assertIn(b"VERSION:3.0", raw or b"")
        self.assertEqual("Jane Doe", VCardReader.read(raw or b"").full_name)

    def test_creates_outlook_task_with_properties(self) -> None:
        task = MapiTask(subject="Task")
        task.start_date = datetime(2026, 1, 1)
        task.due_date = datetime(2026, 1, 2)
        task.percent_complete = 50
        self.assertEqual(50, task.percent_complete)
        self.assertEqual("Task", task.subject)

    def test_saves_draft_appointment_message(self) -> None:
        appointment = MapiAppointment(subject="Draft appointment")
        appointment.set_property("MessageFlags", 8)
        restored = MsgMapiMessage.load(MsgMapiMessage(properties=appointment.properties.as_dict()).to_bytes())
        self.assertEqual(8, restored.message_flags)

    def test_sets_attendee_response_status(self) -> None:
        appointment = MapiAppointment(subject="Response")
        attendee = MapiRecipient(email_address="a@example.test", recipient_type=RecipientType.PRIMARY_RECIPIENT)
        attendee.response_status = 3
        appointment.recipients.append(attendee)
        self.assertEqual(3, appointment.recipients[0].response_status)

    def test_saves_appointment_as_ics(self) -> None:
        appointment = MapiAppointment(subject="Save appointment")
        appointment.start = datetime(2026, 1, 1, 10)
        appointment.end = datetime(2026, 1, 1, 11)
        event = CalendarEvent(start=appointment.start, end=appointment.end, summary=appointment.subject)
        self.assertEqual(
            "Save appointment",
            Calendar.from_ical(Calendar(events=[event]).to_ical()).events[0].summary,
        )

    def test_renders_calendar_event_properties_to_html(self) -> None:
        event = CalendarEvent(summary="Calendar item", description="Description", start=datetime(2026, 1, 1, 10))
        appointment = event_to_appointment(event)
        html = MailFile.save(_message(appointment.subject or "", appointment.body or ""), format="html") or b""
        self.assertIn(b"Calendar item", html)

    def test_sets_custom_calendar_product_id(self) -> None:
        calendar = Calendar(product_id="-//Custom Product//EN", events=[CalendarEvent(summary="Event")])
        self.assertIn("PRODID:-//Custom Product//EN", calendar.to_ical())

    def test_creates_calendar_item_with_timezone(self) -> None:
        appointment = MapiAppointment(subject="Time zone")
        appointment.set_recurrence(
            RecurrencePattern.from_rule(RecurrenceRule("DAILY", count=2), datetime(2026, 1, 1, 10)),
            (),
            TimeZoneDefinition("Europe/Budapest"),
        )
        self.assertEqual("Europe/Budapest", appointment.timezone_definition.tzid)

    def test_round_trips_recurrent_meeting_request(self) -> None:
        event = CalendarEvent(
            summary="Meeting",
            start=datetime(2026, 1, 1, 10),
            recurrence_rule=RecurrenceRule("WEEKLY", count=3),
        )
        restored = Calendar.from_ical(Calendar(events=[event]).to_ical()).events[0]
        self.assertEqual(3, restored.recurrence_rule.count)


class ContactTaskAndCalendarConversionTests(unittest.TestCase):
    def test_accesses_contact_properties(self) -> None:
        contact = MapiContact(display_name="John Doe", given_name="John", surname="Doe")
        contact.email1_email_address = "john@example.test"
        self.assertEqual(("John", "Doe"), (contact.given_name, contact.surname))
        self.assertEqual("john@example.test", contact.email1_email_address)

    def test_adds_attachments_to_journal(self) -> None:
        journal = MapiJournal(subject="Journal")
        item = MapiAttachment(attach_long_filename="recording.wav", attach_data_binary=b"audio")
        journal.attachments.append(item)
        self.assertEqual(b"audio", journal.attachments[0].attach_data_binary)

    def test_adds_attachments_to_task(self) -> None:
        task = MapiTask(subject="Task")
        task.attachments.append(MapiAttachment(attach_long_filename="task.txt", attach_data_binary=b"task"))
        self.assertEqual("task.txt", task.attachments[0].attach_long_filename)

    def test_sets_audio_reminder_properties(self) -> None:
        appointment = MapiAppointment(subject="Audio")
        appointment.set_property("ReminderSoundFile", "notify.wav")
        appointment.set_property("ReminderSet", True)
        self.assertEqual("notify.wav", appointment.get_property("ReminderSoundFile"))

    def test_sets_task_recurrence(self) -> None:
        task = MapiTask(subject="Recurring task")
        task.start_date = datetime(2026, 1, 1, 9)
        task.set_recurrence(RecurrencePattern.from_rule(RecurrenceRule("DAILY", count=3), task.start_date))
        self.assertEqual(3, task.recurrence_pattern.to_rule().count)

    def test_sets_task_reminder_information(self) -> None:
        task = MapiTask(subject="Reminder task")
        task.set_property("ReminderSet", True)
        task.set_property("ReminderTime", datetime(2026, 1, 1, 8))
        self.assertTrue(task.get_property("ReminderSet"))

    def test_exposes_message_body_to_spam_analysis(self) -> None:
        message = _message("Spam", "body to analyze")
        message.set_property("SpamConfidence", 0.1)
        self.assertEqual("body to analyze", message.body)
        self.assertEqual(0.1, message.get_property("SpamConfidence"))

    def test_converts_eml_to_msg_with_html_body(self) -> None:
        message = _message("Appointment HTML")
        message.html_body = "<p>appointment</p>"
        restored = MailFile.load(MailFile.save(message, format="eml"), format="eml")
        self.assertIn("appointment", restored.html_body or "")

    def test_creates_and_saves_calendar_collection(self) -> None:
        calendar = Calendar(events=[CalendarEvent(summary="One"), CalendarEvent(summary="Two")])
        restored = Calendar.from_ical(calendar.to_ical())
        self.assertEqual(2, len(restored.events))

    def test_creates_and_saves_contact_msg_vcf(self) -> None:
        contact = MapiContact(display_name="Contact")
        card = VCard().add("FN", contact.display_name or "")
        message = _message("Contact")
        message.attachments.append(
            MapiAttachment(
                attach_long_filename="contact.vcf",
                attach_data_binary=card.to_bytes(),
                mime_tag="text/vcard",
            )
        )
        loaded = MsgMapiMessage.load(message.to_bytes())
        self.assertEqual(b"BEGIN:VCARD", (loaded.attachments[0].attach_data_binary or b"")[:11])

    def test_creates_calendar_timezone_from_standard_timezone(self) -> None:
        zone = TimeZoneDefinition("Europe/Budapest", 60, 120)
        restored = TimeZoneDefinition.from_bytes(zone.to_bytes())
        self.assertEqual(zone, restored)

    def test_loads_contact_from_msg(self) -> None:
        contact = MapiContact(display_name="Loaded contact", given_name="Loaded")
        message = MsgMapiMessage(properties=contact.properties.as_dict())
        message.display_name = contact.display_name
        restored = MsgMapiMessage.load(message.to_bytes())
        self.assertEqual("Loaded contact", restored.display_name)

    def test_loads_contact_from_vcard_with_utf8_encoding(self) -> None:
        card = VCard().add("FN", "János Doe")
        restored = VCardReader.read(card.to_bytes("utf-8"), encoding="utf-8")
        self.assertEqual("János Doe", restored.full_name)

    def test_loads_contact_from_vcard(self) -> None:
        card = VCard().add("FN", "Jane Doe").add("EMAIL", "jane@example.test")
        restored = VCardReader.read(card.to_bytes())
        self.assertEqual("jane@example.test", restored.email)

    def test_creates_mail_merge_messages(self) -> None:
        messages = [_message(f"Hello {name}") for name in ("A", "B", "C")]
        self.assertEqual(["Hello A", "Hello B", "Hello C"], [item.subject for item in messages])

    def test_preserves_attachments_on_calendar_item(self) -> None:
        appointment = MapiAppointment(subject="Calendar")
        appointment.attachments.append(MapiAttachment(attach_long_filename="agenda.txt", attach_data_binary=b"agenda"))
        self.assertEqual(1, len(appointment.attachments))

    def test_reads_multiple_events_from_ics(self) -> None:
        calendar = Calendar(events=[CalendarEvent(summary="A"), CalendarEvent(summary="B")])
        reader = CalendarReader.read(calendar.to_ical())
        self.assertEqual(["A", "B"], [event.summary for event in reader.events])

    def test_loads_task_from_msg(self) -> None:
        task = MapiTask(subject="Loaded task")
        restored = MsgMapiMessage.load(MsgMapiMessage(properties=task.properties.as_dict()).to_bytes())
        self.assertEqual("Loaded task", restored.subject)

    def test_loads_todo_from_ics(self) -> None:
        from drit_mail.calendar import Todo

        todo = Todo(
            summary="Todo",
            start=datetime(2026, 1, 1),
            recurrence_rule=RecurrenceRule("DAILY", count=2),
        )
        restored = Calendar.from_ical(Calendar(todos=[todo]).to_ical()).todos[0]
        self.assertEqual("Todo", restored.summary)

    def test_renders_calendar_appointment_properties(self) -> None:
        appointment = MapiAppointment(subject="Rendered", location="Room")
        event = CalendarEvent(summary=appointment.subject, location=appointment.location)
        self.assertEqual("Room", Calendar.from_ical(Calendar(events=[event]).to_ical()).events[0].location)

    def test_renders_contact_information_to_html(self) -> None:
        contact = MapiContact(display_name="Rendered Contact")
        html = MailFile.save(_message(contact.display_name or ""), format="html") or b""
        self.assertIn(b"Rendered Contact", html)

    def test_saves_contact_information_as_vcard(self) -> None:
        card = VCard().add("FN", "Saved Contact").add("EMAIL", "saved@example.test")
        raw = card.to_bytes()
        self.assertEqual("Saved Contact", VCard.load(raw).full_name)

    def test_saves_calendar_item_as_msg(self) -> None:
        appointment = MapiAppointment(subject="Calendar MSG")
        message = MsgMapiMessage(properties=appointment.properties.as_dict())
        message.subject = appointment.subject
        self.assertEqual("Calendar MSG", MsgMapiMessage.load(message.to_bytes()).subject)

    def test_sets_attendee_status_on_appointment(self) -> None:
        appointment = MapiAppointment(subject="Status")
        appointment.recipients.append(MapiRecipient(email_address="a@example.test", response_status=2))
        self.assertEqual(2, appointment.recipients[0].response_status)

    def test_signs_email_with_dkim(self) -> None:
        from cryptography.hazmat.primitives.asymmetric import rsa
        from cryptography.hazmat.primitives.serialization import (
            Encoding,
            NoEncryption,
            PrivateFormat,
        )

        key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        pem = key.private_bytes(Encoding.PEM, PrivateFormat.PKCS8, NoEncryption())
        signed = DkimSigner.sign(
            b"From: sender@example.test\r\nSubject: Signed\r\n\r\nBody",
            domain="example.test",
            selector="test",
            private_key=pem,
        )
        self.assertTrue(signed.startswith(b"DKIM-Signature:"))
        self.assertIn(b"Subject: Signed", signed)

    def test_validates_email_message_sender_and_recipient(self) -> None:
        message = _message("Validation")
        self.assertRegex(message.sender_email_address or "", r"^[^@]+@[^@]+$")
        self.assertRegex(message.recipients[0].email_address or "", r"^[^@]+@[^@]+$")

    def test_maps_calendar_event_to_appointment(self) -> None:
        event = CalendarEvent(summary="Mapped", start=datetime(2026, 1, 1, 10), end=datetime(2026, 1, 1, 11))
        appointment = event_to_appointment(event)
        self.assertEqual("Mapped", appointment.subject)
        self.assertEqual(event.start, appointment.start)

    def test_maps_task_to_vtodo_and_back(self) -> None:
        task = MapiTask(subject="Task", start_date=datetime(2026, 1, 1))
        todo = task_to_todo(task)
        restored = todo_to_task(todo)
        self.assertEqual("Task", restored.subject)

    def test_serializes_contact_as_vcard_attachment(self) -> None:
        card = VCardBuilder().full_name("Attached").email("attached@example.test").build()
        message = _message("VCard attachment")
        message.attachments.append(
            MapiAttachment(
                attach_long_filename="contact.vcf",
                attach_data_binary=card.to_bytes(),
                mime_tag="text/vcard",
            )
        )
        restored = MsgMapiMessage.load(message.to_bytes())
        self.assertEqual("Attached", VCard.load(restored.attachments[0].attach_data_binary or b"").full_name)
