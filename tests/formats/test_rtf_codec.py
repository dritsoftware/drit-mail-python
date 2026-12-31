from __future__ import annotations

import struct

import pytest

from drit_mail.mapi.models import MapiEmailMessage
from drit_mail.msg import MsgFile
from drit_mail.pst import PstFile
from drit_mail.rtf import RtfParseError, RtfUnsupportedError, compress_rtf, decompress_rtf, rtf_to_text, text_to_rtf


def test_compressed_and_uncompressed_rtf_round_trip() -> None:
    rtf = r"{\rtf1\ansi Hello \u233? and \u-10179?\u-8704?\par next}"
    compressed = compress_rtf(rtf)
    uncompressed = compress_rtf(rtf, uncompressed=True)

    assert decompress_rtf(compressed) == rtf.encode("utf-8")
    assert decompress_rtf(uncompressed) == rtf.encode("utf-8")
    assert rtf_to_text(decompress_rtf(compressed)) == "Hello é and 😀\nnext"


def test_rtf_literal_compressor_is_valid_for_empty_and_unicode_bodies() -> None:
    for value in (b"", text_to_rtf("árvíztűrő tükörfúrógép 😀").encode("utf-8")):
        assert decompress_rtf(compress_rtf(value)) == value


def test_malformed_compressed_rtf_is_rejected() -> None:
    with pytest.raises(RtfParseError, match="header"):
        decompress_rtf(None)
    with pytest.raises(RtfParseError, match="header"):
        decompress_rtf(b"short")

    encoded = bytearray(compress_rtf(b"{\\rtf1 x}"))
    encoded[-1] ^= 0x01
    with pytest.raises(RtfParseError, match="CRC"):
        decompress_rtf(encoded)

    bad_size = struct.pack("<IIII", 16, 5, 0x414C454D, 0) + b"x"
    with pytest.raises(RtfParseError, match="size mismatch"):
        decompress_rtf(bad_size)


def test_strict_mode_reports_a_picture_instead_of_dropping_it() -> None:
    with pytest.raises(RtfUnsupportedError, match="pict"):
        rtf_to_text(r"{\rtf1{\pict\pngblip binary}}", strict=True)


def test_default_mode_skips_a_picture_and_keeps_the_text_around_it() -> None:
    assert rtf_to_text(r"{\rtf1 before {\pict\pngblip 89504e47}after}") == "before after"


def test_rtf_body_synchronizes_plain_and_html_fallbacks() -> None:
    message = MapiEmailMessage()
    message.rtf_body = r"{\rtf1\ansi\b Hello\b0\par Unicode: \u233?}"

    assert message.body == "Hello\nUnicode: é"
    assert message.html_body == "Hello<br>\nUnicode: é"
    assert message.rtf_in_sync is True
    assert message.body_format.value == 2

    message.body = "edited plain text"
    assert message.rtf_in_sync is False
    assert message.body == "edited plain text"


def test_plain_and_html_fallbacks_are_created_without_rtf() -> None:
    message = MapiEmailMessage()
    message.html_body = "<p>Hello &amp; <b>world</b></p>"
    assert message.body == "Hello & world"
    assert message.body_format.value == 3


def test_msg_rtf_round_trip_preserves_compressed_property() -> None:
    message = MapiEmailMessage(subject="RTF")
    message.rtf_body = text_to_rtf("MSG 😀")
    raw = message.rtf_compressed
    assert raw is not None

    loaded = MsgFile.load(MsgFile.create(message).to_bytes()).message
    assert loaded.rtf_compressed == raw
    assert loaded.body == "MSG 😀"
    assert loaded.html_body == "MSG 😀"
    assert loaded.rtf_in_sync is True


def test_pst_rtf_round_trip_uses_canonical_and_real_supported_schemas() -> None:
    message = MapiEmailMessage(subject="PST")
    message.rtf_body = text_to_rtf("PST rich body")

    canonical = PstFile()
    canonical.add_message(message)
    loaded = next(PstFile.load(canonical.to_bytes()).iter_messages())
    assert loaded.body == "PST rich body"
    assert loaded.rtf_in_sync is True

    real = PstFile()
    real.add_message(message)
    loaded_real = next(PstFile.load(real.to_bytes()).iter_messages())
    assert loaded_real.body == "PST rich body"
    assert loaded_real.html_body == "PST rich body"
    assert loaded_real.rtf_in_sync is True
