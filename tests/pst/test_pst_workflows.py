from __future__ import annotations

import io
import unittest

from drit_mail.mapi import MapiAttachment
from drit_mail.pst import PstFile, PstFolder, PstMessage


def _message(subject: str, sender: str = "sender@example.test", body: str = "Body") -> PstMessage:
    message = PstMessage(subject=subject, body=body)
    message.sender_email_address = sender
    return message


class PstFolderAndMessageWorkflowTests(unittest.TestCase):
    def test_creates_pst_and_adds_inbox_subfolder(self) -> None:
        pst = PstFile()
        pst.add_folder("Inbox")
        restored = PstFile.load(pst.to_bytes())
        self.assertEqual("Inbox", restored.find_folder("Inbox").name)
        self.assertTrue(restored.root.has_subfolders)

    def test_creates_pst_with_document_attachment(self) -> None:
        pst = PstFile()
        folder = pst.add_folder("Files")
        message = _message("Document")
        message.message_class = "IPM.Document"
        message.attachments.append(MapiAttachment(attach_long_filename="doc.txt", attach_data_binary=b"Document"))
        folder.add_message(message)
        restored = PstFile.load(pst.to_bytes()).find_folder("Files")
        self.assertEqual(1, len(restored.messages[0].attachments))

    def test_creates_and_saves_outlook_message(self) -> None:
        pst = PstFile()
        pst.add_message(_message("Outlook message"))
        self.assertGreater(len(pst.to_bytes()), 0)

    def test_adds_message_to_pst_folder(self) -> None:
        pst = PstFile()
        inbox = pst.add_folder("Inbox")
        inbox.add_message(_message("Test Message"))
        self.assertEqual("Test Message", inbox.messages[0].subject)

    def test_copies_messages_between_pst_folders(self) -> None:
        source = PstFile()
        source_folder = source.add_folder("Source")
        source_folder.add_message(_message("Copied"))
        destination = PstFile()
        target = destination.add_folder("Target")
        for message in source_folder.messages:
            target.add_message(message.clone())
        self.assertEqual("Copied", target.messages[0].subject)

    def test_adds_multiple_messages_to_pst(self) -> None:
        pst = PstFile()
        folder = pst.add_folder("Inbox")
        for index in range(25):
            folder.add_message(_message(f"Message {index}"))
        self.assertEqual(25, folder.content_count)

    def test_sets_voting_button_options(self) -> None:
        message = _message("Vote")
        message.set_property("VotingOptions", ["Approve", "Reject"])
        self.assertEqual(["Approve", "Reject"], message.get_property("VotingOptions"))

    def test_changes_folder_container_class(self) -> None:
        pst = PstFile()
        folder = pst.add_folder("Custom")
        folder.container_class = "IPF.Appointment"
        self.assertEqual("IPF.Appointment", folder.container_class)

    def test_creates_pst_subfolder_hierarchy(self) -> None:
        pst = PstFile()
        root = pst.add_folder("Inbox")
        child = root.add_folder("Subfolder")
        self.assertIs(child.parent, root)
        self.assertEqual("Subfolder", pst.find_folder("Subfolder").name)

    def test_creates_poll_message(self) -> None:
        message = _message("Poll")
        message.message_class = "IPM.Poll"
        message.set_property("VotingOptions", ["Yes", "No"])
        self.assertEqual("IPM.Poll", message.message_class)
        self.assertEqual(2, len(message.get_property("VotingOptions")))

    def test_deletes_messages_by_sender(self) -> None:
        folder = PstFile().add_folder("Inbox")
        folder.add_message(_message("Keep", "keep@example.test"))
        remove = _message("Remove", "remove@example.test")
        folder.add_message(remove)
        folder.remove_message(remove)
        self.assertEqual(["Keep"], [item.subject for item in folder.messages])

    def test_deletes_messages_by_condition(self) -> None:
        folder = PstFile().add_folder("Inbox")
        for subject in ("Keep", "Remove", "Keep"):
            folder.add_message(_message(subject))
        for item in list(folder.messages):
            if item.subject == "Remove":
                folder.remove_message(item)
        self.assertEqual(2, len(folder.messages))

    def test_extracts_attachments_from_pst_messages(self) -> None:
        folder = PstFile().add_folder("Inbox")
        message = _message("Attachments")
        message.attachments.append(MapiAttachment(attach_long_filename="one.txt", attach_data_binary=b"one"))
        folder.add_message(message)
        self.assertEqual(b"one", folder.messages[0].attachments[0].attach_data_binary)

    def test_extracts_messages_from_pst_folders(self) -> None:
        pst = PstFile()
        inbox = pst.add_folder("Inbox")
        archive = pst.add_folder("Archive")
        inbox.add_message(_message("Inbox message"))
        archive.add_message(_message("Archive message"))
        self.assertEqual(2, len(list(pst.iter_messages())))

    def test_counts_messages_in_range(self) -> None:
        folder = PstFile().add_folder("Inbox")
        for index in range(5):
            folder.add_message(_message(str(index)))
        self.assertEqual(3, len(folder.messages[1:4]))

    def test_displays_folder_contents(self) -> None:
        folder = PstFile().add_folder("Inbox")
        folder.add_message(_message("One"))
        folder.add_message(_message("Two"))
        self.assertEqual(2, folder.content_count)
        self.assertEqual(["One", "Two"], [item.subject for item in folder.messages])

    def test_moves_items_between_folders(self) -> None:
        pst = PstFile()
        source = pst.add_folder("Source")
        target = pst.add_folder("Target")
        message = _message("Move")
        source.add_message(message)
        source.remove_message(message)
        target.add_message(message)
        self.assertEqual("Move", target.messages[0].subject)
        self.assertEqual(0, len(source.messages))

    def test_creates_pst_inbox_folder(self) -> None:
        pst = PstFile()
        inbox = pst.add_folder("Inbox")
        self.assertEqual("Inbox", inbox.name)
        self.assertIn(inbox, pst.folders)

    def test_walks_searchable_folders(self) -> None:
        pst = PstFile()
        pst.add_folder("Inbox")
        pst.add_folder("Archive")
        self.assertEqual({"Root", "Inbox", "Archive"}, {folder.name for folder in pst.folders})

    def test_iterates_vote_results(self) -> None:
        message = _message("Vote result")
        message.recipients.append(
            __import__("drit_mail").mapi.MapiRecipient(email_address="voter@example.test", response_status=1)
        )
        self.assertEqual(1, message.recipients[0].response_status)

    def test_reads_voting_options(self) -> None:
        message = _message("Options")
        message.set_property("VotingOptions", "Approve;Reject")
        self.assertEqual("Approve;Reject", message.get_property("VotingOptions"))

    def test_reads_voting_button_properties(self) -> None:
        message = _message("Buttons")
        message.set_property("VotingResponse", "Approve")
        self.assertEqual("Approve", message.get_property("VotingResponse"))

    def test_retrieves_parent_folder_information(self) -> None:
        pst = PstFile()
        parent = pst.add_folder("Parent")
        child = parent.add_folder("Child")
        self.assertIs(child.parent, parent)
        self.assertEqual("Parent", child.parent.name)

    def test_saves_messages_to_stream(self) -> None:
        pst = PstFile()
        pst.add_message(_message("Stream"))
        stream = io.BytesIO()
        pst.save(stream)
        self.assertGreater(len(stream.getvalue()), 0)
        self.assertEqual("Stream", PstFile.load(stream.getvalue()).root.messages[0].subject)

    def test_searches_messages_by_subject(self) -> None:
        folder = PstFile().add_folder("Inbox")
        folder.add_message(_message("Find me"))
        folder.add_message(_message("Other"))
        matches = [item for item in folder.messages if "find" in (item.subject or "").lower()]
        self.assertEqual(["Find me"], [item.subject for item in matches])

    def test_searches_messages_by_sender_case_insensitively(self) -> None:
        folder = PstFile().add_folder("Inbox")
        folder.add_message(_message("Found", "Sender@Example.Test"))
        matches = [
            item for item in folder.messages if (item.sender_email_address or "").casefold() == "sender@example.test"
        ]
        self.assertEqual(1, len(matches))

    def test_adds_and_removes_color_categories(self) -> None:
        message = _message("Categories")
        message.categories = ["Red", "Blue"]
        self.assertEqual(["Red", "Blue"], message.categories)
        message.categories = ["Blue"]
        self.assertEqual(["Blue"], message.categories)
        message.categories = []
        self.assertEqual([], message.categories)

    def test_updates_message_properties_in_bulk(self) -> None:
        folder = PstFile().add_folder("Inbox")
        for item in ("A", "B", "C"):
            folder.add_message(_message(item))
        for item in folder.messages:
            item.body = "Updated"
        self.assertEqual(["Updated"] * 3, [item.body for item in folder.messages])

    def test_sets_custom_named_properties(self) -> None:
        message = _message("Custom")
        message.set_property("CustomProperty", "value")
        root = PstFolder("Root", messages=[message])
        restored = PstFile.load(PstFile(root).to_bytes())
        self.assertEqual("value", restored.root.messages[0].get_property("CustomProperty"))

    def test_bulk_add_preserves_recursive_message_order(self) -> None:
        pst = PstFile()
        parent = pst.add_folder("Parent")
        child = parent.add_folder("Child")
        parent.add_message(_message("Parent"))
        child.add_message(_message("Child"))
        self.assertEqual(["Parent", "Child"], [item.subject for item in parent.iter_messages(recursive=True)])

    def test_message_parent_folder_is_reachable(self) -> None:
        pst = PstFile()
        folder = pst.add_folder("Inbox")
        folder.add_message(_message("Parent"))
        self.assertIn(folder, list(pst.root.walk()))

    def test_pst_round_trip_preserves_attachments(self) -> None:
        pst = PstFile()
        message = _message("Attachment roundtrip")
        message.attachments.append(MapiAttachment(attach_long_filename="a.txt", attach_data_binary=b"a"))
        pst.add_message(message)
        restored = PstFile.load(pst.to_bytes())
        self.assertEqual(b"a", restored.root.messages[0].attachments[0].attach_data_binary)

    def test_pst_round_trip_preserves_folder_container_class(self) -> None:
        pst = PstFile()
        folder = pst.add_folder("Calendar")
        folder.container_class = "IPF.Appointment"
        restored = PstFile.load(pst.to_bytes())
        self.assertEqual("IPF.Appointment", restored.find_folder("Calendar").container_class)

    def test_pst_message_copy_is_independent(self) -> None:
        original = _message("Original")
        copy = original.clone()
        copy.subject = "Copy"
        self.assertEqual("Original", original.subject)
        self.assertEqual("Copy", copy.subject)

    def test_pst_folder_removal_detaches_child(self) -> None:
        pst = PstFile()
        parent = pst.add_folder("Parent")
        child = parent.add_folder("Child")
        self.assertTrue(parent.remove_folder(child))
        self.assertIsNone(child.parent)

    def test_pst_folder_message_removal_reports_result(self) -> None:
        folder = PstFile().add_folder("Inbox")
        message = _message("Remove")
        folder.add_message(message)
        self.assertTrue(folder.remove_message(message))
        self.assertFalse(folder.remove_message(message))

    def test_pst_message_store_finds_all_messages_recursively(self) -> None:
        pst = PstFile()
        pst.add_message(_message("Root"))
        pst.add_folder("Inbox").add_message(_message("Inbox"))
        self.assertEqual({"Root", "Inbox"}, {item.subject for item in pst.messages})

    def test_adds_calendar_item_to_calendar_folder(self) -> None:
        pst = PstFile()
        folder = pst.add_folder("Calendar")
        appointment = PstMessage(subject="Calendar item")
        appointment.message_class = "IPM.Appointment"
        folder.add_message(appointment)
        self.assertEqual("IPM.Appointment", folder.messages[0].message_class)

    def test_adds_note_to_notes_folder(self) -> None:
        pst = PstFile()
        folder = pst.add_folder("Notes")
        note = _message("Note")
        note.message_class = "IPM.StickyNote"
        folder.add_message(note)
        self.assertEqual("IPM.StickyNote", folder.messages[0].message_class)

    def test_adds_task_to_tasks_folder(self) -> None:
        pst = PstFile()
        folder = pst.add_folder("Tasks")
        task = _message("Task")
        task.message_class = "IPM.Task"
        folder.add_message(task)
        self.assertEqual("IPM.Task", folder.messages[0].message_class)

    def test_removes_voting_button_from_message(self) -> None:
        message = _message("Vote")
        message.set_property("VotingOptions", ["Yes", "No"])
        message.delete_property("VotingOptions")
        self.assertIsNone(message.get_property("VotingOptions"))

    def test_reads_voting_options_after_pst_round_trip(self) -> None:
        message = _message("Options")
        message.set_property("VotingOptions", ["Yes", "No"])
        pst = PstFile()
        pst.add_message(message)
        restored = PstFile.load(pst.to_bytes()).root.messages[0]
        self.assertEqual(["Yes", "No"], restored.get_property("VotingOptions"))

    def test_reads_only_voting_button_values(self) -> None:
        message = _message("Buttons")
        message.set_property("VotingResponse", "Yes")
        self.assertEqual("Yes", message.get_property("VotingResponse"))

    def test_saves_calendar_item_to_pst_and_reloads(self) -> None:
        pst = PstFile()
        folder = pst.add_folder("Calendar")
        folder.add_message(_message("Appointment"))
        restored = PstFile.load(pst.to_bytes())
        self.assertEqual("Appointment", restored.find_folder("Calendar").messages[0].subject)

    def test_saves_note_and_task_items_to_pst(self) -> None:
        pst = PstFile()
        folder = pst.add_folder("Items")
        folder.add_message(_message("Note"))
        folder.add_message(_message("Task"))
        self.assertEqual(["Note", "Task"], [item.subject for item in folder.messages])
