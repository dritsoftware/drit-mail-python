from __future__ import annotations

import struct

from drit_mail.mapi import PropertyType
from drit_mail.tnef import TnefAttributeType, TnefDataType, parse_tnef


def _attribute(level: int, attr: int, data_type: int, payload: bytes) -> bytes:
    code = (data_type << 16) | attr
    return struct.pack("<BII", level, code, len(payload)) + payload + struct.pack("<H", sum(payload) & 0xFFFF)


def _binary(value: bytes) -> bytes:
    return struct.pack("<II", 1, len(value)) + value + b"\0" * ((-len(value)) % 4)


def test_embedded_tnef_data_is_projected_to_embedded_mapi_message() -> None:
    nested = struct.pack("<IH", 0x223E9F78, 7) + _attribute(
        1, TnefAttributeType.SUBJECT, TnefDataType.STRING, b"nested"
    )
    props = struct.pack("<I", 2)
    props += struct.pack("<HH", int(PropertyType.INTEGER32), 0x3705) + struct.pack("<i", 5)
    props += struct.pack("<HH", int(PropertyType.OBJECT), 0x3701) + _binary(nested)
    source = struct.pack("<IH", 0x223E9F78, 1)
    source += _attribute(2, TnefAttributeType.ATTACHMENT, TnefDataType.TRIPLES, props)

    parsed = parse_tnef(source)
    assert parsed.attachments[0].is_embedded_message
    assert parsed.attachments[0].embedded_message is not None
    assert parsed.attachments[0].embedded_message.subject == "nested"
    assert parsed.attachments[0].get_property("EmbeddedData") == nested
