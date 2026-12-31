from __future__ import annotations

import uuid

from drit_mail.mapi import MapiAttachment, NamedProperty, PropertyType
from drit_mail.msg import MsgMapiMessage


def test_reference_and_storage_attachment_methods_preserve_metadata() -> None:
    message = MsgMapiMessage()
    for method in (2, 6):
        attachment = MapiAttachment()
        attachment.attach_method = method
        attachment.attach_pathname = f"C:/attachments/reference-{method}.bin"
        attachment.attach_long_pathname = attachment.attach_pathname
        attachment.attach_filename = f"reference-{method}.bin"
        attachment.attach_extension = ".bin"
        attachment.attach_mime_tag = "application/octet-stream"
        attachment.attach_content_base = "https://example.test/"
        attachment.attach_content_location = f"reference-{method}.bin"
        attachment.attach_content_id = f"cid-{method}"
        attachment.attachment_flags = 1
        attachment.attachment_hidden = 0
        attachment.attachment_link_id = method
        attachment.rendering_position = method * 10
        message.attachments.append(attachment)
    restored = MsgMapiMessage.load(message.to_bytes())
    assert [item.attach_method for item in restored.attachments] == [2, 6]
    assert restored.attachments[0].attach_pathname.endswith("reference-2.bin")
    assert restored.attachments[1].attach_content_id == "cid-6"
    assert restored.attachments[1].rendering_position == 60
    assert restored.attachments[1].attachment_link_id == 6


def test_msg_multi_value_guid_and_complex_object_properties_round_trip() -> None:
    message = MsgMapiMessage()
    values = {
        NamedProperty.by_name(
            uuid.UUID("12345678-1234-5678-1234-567812345678"),
            "Keywords",
            PropertyType.MULTIPLE_STRING,
        ): ["one", "two"],
        NamedProperty.by_id(uuid.UUID("12345678-1234-5678-1234-567812345678"), 0x44, PropertyType.MULTIPLE_GUID): [
            uuid.UUID(int=1),
            uuid.UUID(int=2),
        ],
        NamedProperty.by_id(
            uuid.UUID("12345678-1234-5678-1234-567812345678"), 0x45, PropertyType.OBJECT
        ): b"object payload",
        NamedProperty.by_id(
            uuid.UUID("12345678-1234-5678-1234-567812345678"), 0x46, PropertyType.SERVER_ID
        ): b"server payload",
    }
    for key, value in values.items():
        message.set_property(key, value)
    restored = MsgMapiMessage.load(message.to_bytes())
    for key, value in values.items():
        assert restored.get_property(key) == value


def test_msg_named_classification_property_projects_from_embedded_message() -> None:
    classification = NamedProperty.by_name(
        uuid.UUID("12345678-1234-5678-1234-567812345678"),
        "Classification",
        PropertyType.STRING,
    )
    child = MsgMapiMessage()
    child.set_property(classification, "Confidential")
    attachment = MapiAttachment()
    attachment.attach_method = 5
    attachment.embedded_message = child
    parent = MsgMapiMessage()
    parent.attachments.append(attachment)
    restored = MsgMapiMessage.load(parent.to_bytes())
    assert restored.get_property(classification) == "Confidential"
