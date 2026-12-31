"""vCard reading, building, writing, line unfolding, property parsing and text escaping."""

from __future__ import annotations

import base64
from datetime import UTC, date, datetime, timedelta, timezone

import pytest

from drit_mail._contentlines import (
    ContentLineError,
    escape_text,
    parse_line,
    parse_lines,
    split_unescaped,
    unescape_text,
    unfold,
)
from drit_mail.vcard import VCard, VCardAddress, VCardBuilder, VCardGeo, VCardPhoneNumber, VCardReader, VCardWriter

PNG_HEAD = bytes([0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A])


def card_text(*lines: str) -> str:
    return "".join(line + "\r\n" for line in ("BEGIN:VCARD", *lines, "END:VCARD"))


def written(card: VCard, version: str | None = None) -> str:
    return card.to_bytes(version=version).decode("utf-8")


def reread(card: VCard, version: str | None = None) -> VCard:
    return VCard.load(card.to_bytes(version=version))


# ---------------------------------------------------------------- line unfolding
def test_lines_are_returned_without_their_line_ends() -> None:
    assert unfold("BEGIN:VCARD\r\nVERSION:3.0\r\nEND:VCARD\r\n") == ["BEGIN:VCARD", "VERSION:3.0", "END:VCARD"]


def test_a_continuation_starting_with_a_space_is_joined_without_that_space() -> None:
    assert unfold("NOTE:This is a\r\n folded line\r\nVERSION:3.0\r\n") == ["NOTE:This is afolded line", "VERSION:3.0"]


def test_a_continuation_starting_with_a_tab_is_joined() -> None:
    assert unfold("NOTE:Line one\r\n\tcontinued\r\n") == ["NOTE:Line onecontinued"]


def test_several_continuations_are_joined_in_order() -> None:
    assert unfold("NOTE:A\r\n B\r\n C\r\n") == ["NOTE:ABC"]


@pytest.mark.parametrize("ending", ["\n", "\r", "\r\n"])
def test_every_kind_of_line_end_is_accepted(ending: str) -> None:
    assert unfold(ending.join(["BEGIN:VCARD", "VERSION:3.0", "END:VCARD", ""])) == [
        "BEGIN:VCARD",
        "VERSION:3.0",
        "END:VCARD",
    ]


def test_all_lines_are_returned() -> None:
    lines = unfold("A:1\r\nB:2\r\nC:3\r\n")
    assert len(lines) == 3
    assert lines[0] == "A:1" and lines[2] == "C:3"


def test_nothing_gives_no_lines() -> None:
    assert unfold("") == []


def test_blank_lines_are_not_content() -> None:
    assert unfold("A:1\r\n\r\n\r\nB:2\r\n") == ["A:1", "B:2"]


def test_a_byte_order_mark_in_front_of_the_first_line_is_dropped() -> None:
    assert unfold("﻿BEGIN:VCARD\r\nEND:VCARD\r\n")[0] == "BEGIN:VCARD"


def test_a_quoted_printable_soft_line_break_continues_the_value() -> None:
    lines = unfold("NOTE;ENCODING=QUOTED-PRINTABLE:abc=\r\ndef\r\nFN:x\r\n")
    assert lines == ["NOTE;ENCODING=QUOTED-PRINTABLE:abcdef", "FN:x"]


# ------------------------------------------------------------- property parsing
def test_a_simple_property_has_a_name_a_value_and_no_parameters() -> None:
    line = parse_line("FN:John Doe")
    assert (line.name, line.value, line.parameters) == ("FN", "John Doe", {})


def test_a_property_with_one_parameter() -> None:
    line = parse_line("TEL;TYPE=work:+1-555-1234")
    assert line.name == "TEL" and line.value == "+1-555-1234"
    assert line.parameters == {"TYPE": "work"}


def test_a_property_with_several_parameters_keeps_them_in_order() -> None:
    line = parse_line("ADR;TYPE=work;PREF=1:;;123 Main St;Springfield;IL;62701;USA")
    assert line.name == "ADR"
    assert list(line.parameters.items()) == [("TYPE", "work"), ("PREF", "1")]


def test_a_quoted_parameter_value_loses_its_quotes_and_keeps_its_escapes() -> None:
    line = parse_line('ADR;LABEL="123 Main St\\nSpringfield":;;123 Main St;Springfield;;;')
    assert line.name == "ADR"
    assert line.parameters == {"LABEL": "123 Main St\\nSpringfield"}


def test_comma_separated_type_values_stay_together_in_one_parameter() -> None:
    line = parse_line("TEL;TYPE=work,voice:+1-555-1234")
    assert line.parameters == {"TYPE": "work,voice"}


def test_vcard_21_bare_parameters_become_types() -> None:
    line = parse_line("TEL;WORK;VOICE:+1-555-1234")
    assert line.name == "TEL"
    assert line.parameters == {"TYPE": "WORK,VOICE"}


def test_a_bare_encoding_is_an_encoding_not_a_type() -> None:
    line = parse_line("PHOTO;JPEG;BASE64:AAAA")
    assert line.parameters == {"TYPE": "JPEG", "ENCODING": "BASE64"}


def test_a_line_without_a_colon_is_not_a_content_line() -> None:
    with pytest.raises(ContentLineError):
        parse_line("VERSION")


def test_such_a_line_is_skipped_when_reading_a_whole_text() -> None:
    assert [line.name for line in parse_lines("VERSION\r\nFN:A\r\n")] == ["FN"]


def test_a_colon_in_the_value_belongs_to_the_value() -> None:
    line = parse_line("URL:http://example.com:8080/path")
    assert (line.name, line.value) == ("URL", "http://example.com:8080/path")


def test_a_semicolon_in_a_quoted_parameter_does_not_start_a_parameter() -> None:
    line = parse_line('ADR;LABEL="a;b;c":value')
    assert line.parameters == {"LABEL": "a;b;c"}
    assert line.value == "value"


def test_a_colon_in_a_quoted_parameter_does_not_start_the_value() -> None:
    line = parse_line('ADR;LABEL="a:b":value')
    assert line.parameters == {"LABEL": "a:b"} and line.value == "value"


def test_names_are_upper_case_and_a_group_is_split_off() -> None:
    line = parse_line("item1.email;type=internet:a@example.com")
    assert (line.group, line.name, line.parameters) == ("item1", "EMAIL", {"TYPE": "internet"})


def test_a_name_with_forbidden_characters_is_rejected() -> None:
    with pytest.raises(ContentLineError):
        parse_line("F N:x")


def test_the_types_of_an_explicit_parameter() -> None:
    card = VCard.load(card_text("TEL;TYPE=work,voice:+1-555-1234"))
    assert card.get_properties("TEL")[0].types == ["work", "voice"]


def test_the_types_of_vcard_21_bare_parameters() -> None:
    card = VCard.load(card_text("VERSION:2.1", "TEL;WORK;VOICE:+1-555-1234"))
    assert card.get_properties("TEL")[0].types == ["work", "voice"]


def test_splitting_respects_an_escaped_separator() -> None:
    assert split_unescaped("a\\;b;c", ";") == ["a\\;b", "c"]


def test_splitting_keeps_empty_components() -> None:
    assert split_unescaped("a;;c", ";") == ["a", "", "c"]


def test_splitting_an_empty_text_gives_one_empty_component() -> None:
    assert split_unescaped("", ";") == [""]


def test_an_escaped_backslash_in_front_of_a_separator_does_not_protect_it() -> None:
    assert split_unescaped("a\\\\;b", ";") == ["a\\\\", "b"]


# ------------------------------------------------------------------ text escapes
@pytest.mark.parametrize(
    ("text", "escaped"),
    [
        ("a,b", "a\\,b"),
        ("a;b", "a\\;b"),
        ("a\\b", "a\\\\b"),
        ("a\nb", "a\\nb"),
        ("a\r\nb", "a\\nb"),
        ("a\rb", "a\\nb"),
        ("", ""),
    ],
)
def test_text_is_escaped(text: str, escaped: str) -> None:
    assert escape_text(text) == escaped


@pytest.mark.parametrize(
    ("escaped", "text"),
    [
        ("a\\,b", "a,b"),
        ("a\\;b", "a;b"),
        ("a\\\\b", "a\\b"),
        ("a\\nb", "a\nb"),
        ("a\\Nb", "a\nb"),
        ("", ""),
        ("plain", "plain"),
    ],
)
def test_text_is_unescaped(escaped: str, text: str) -> None:
    assert unescape_text(escaped) == text


def test_a_lone_trailing_backslash_is_kept() -> None:
    assert unescape_text("a\\") == "a\\"


def test_escaping_and_unescaping_round_trips() -> None:
    text = "Hello, World; with \\ backslash and\nnewline"
    assert unescape_text(escape_text(text)) == text


# ---------------------------------------------------------------------- reading
def test_a_whole_version_3_card_is_read() -> None:
    card = VCard.load(
        card_text(
            "VERSION:3.0",
            "FN:John Doe",
            "N:Doe;John;Quincy;Mr.;Jr.",
            "ORG:Example Corp",
            "TITLE:Engineer",
            "TEL;TYPE=work:+1-555-1234",
            "EMAIL;TYPE=internet:john@example.com",
        )
    )
    assert card.version == "3.0"
    assert card.full_name == "John Doe"
    assert card.name_parts == {
        "family": "Doe",
        "given": "John",
        "additional": "Quincy",
        "prefix": "Mr.",
        "suffix": "Jr.",
    }
    assert card.organization == "Example Corp"
    assert card.title == "Engineer"
    assert card.phone_numbers == [VCardPhoneNumber("+1-555-1234", ("work",), False)]
    assert [(entry.address, entry.types) for entry in card.email_addresses] == [("john@example.com", ("internet",))]


def test_a_version_4_card_with_a_preferred_cell_number() -> None:
    card = VCard.load(
        card_text("VERSION:4.0", "FN:Jane Smith", "TEL;TYPE=cell,pref:+1-555-9876", "EMAIL;TYPE=work:jane@example.com")
    )
    assert card.version == "4.0"
    assert card.full_name == "Jane Smith"
    assert len(card.phone_numbers) == 1
    assert card.phone_numbers[0].preferred
    assert "cell" in card.phone_numbers[0].types


def test_a_version_4_preference_parameter_marks_the_preferred_entry() -> None:
    card = VCard.load(card_text("VERSION:4.0", "TEL;PREF=1:1", "TEL:2"))
    assert [entry.preferred for entry in card.phone_numbers] == [True, False]


def test_a_version_21_card_with_bare_types() -> None:
    card = VCard.load(
        card_text("VERSION:2.1", "FN:Bob", "TEL;WORK;VOICE:+1-555-1111", "EMAIL;INTERNET:bob@example.com")
    )
    assert card.version == "2.1"
    assert len(card.phone_numbers) == 1
    assert {"work", "voice"} <= set(card.phone_numbers[0].types)
    assert len(card.email_addresses) == 1
    assert "internet" in card.email_addresses[0].types


def test_an_address_is_read_component_by_component() -> None:
    card = VCard.load(
        card_text("VERSION:3.0", "FN:Test", "ADR;TYPE=work:PO Box 1;Suite 2;123 Main St;Springfield;IL;62701;USA")
    )
    assert card.addresses == [
        VCardAddress("PO Box 1", "Suite 2", "123 Main St", "Springfield", "IL", "62701", "USA", ("work",), False)
    ]


def test_an_address_with_missing_components_is_padded() -> None:
    card = VCard.load(card_text("ADR:;;1 Main St"))
    assert card.addresses[0].street == "1 Main St"
    assert card.addresses[0].country == ""


def test_escaped_text_is_unescaped_when_read() -> None:
    card = VCard.load(card_text("VERSION:3.0", "FN:John\\, Jr.", "NOTE:Line one\\nLine two"))
    assert card.full_name == "John, Jr."
    assert card.note == "Line one\nLine two"


def test_a_file_with_two_cards_gives_two_cards() -> None:
    cards = VCard.load_all(card_text("VERSION:3.0", "FN:First") + card_text("VERSION:3.0", "FN:Second"))
    assert [card.full_name for card in cards] == ["First", "Second"]


def test_a_stream_without_a_card_gives_no_cards() -> None:
    assert VCard.load_all(b"") == []
    assert VCard.load_all("") == []


def test_the_reader_class_reads_one_or_all_cards() -> None:
    text = card_text("FN:A") + card_text("FN:B")
    assert VCardReader.read(text).full_name == "A"
    assert [card.full_name for card in VCardReader.read_all(text)] == ["A", "B"]


def test_a_folded_long_line_is_unfolded_when_read() -> None:
    note = "This is a very long note that exceeds the 75 octet folding limit and must be unfolded on read."
    text = card_text("VERSION:3.0", "FN:Test", "NOTE:" + note[:60] + "\r\n " + note[60:])
    assert VCard.load(text).note == note


def test_a_base64_photo_of_version_3_is_decoded_and_typed() -> None:
    card = VCard.load(
        card_text("VERSION:3.0", "FN:Test", "PHOTO;ENCODING=base64;TYPE=JPEG:" + base64.b64encode(PNG_HEAD).decode())
    )
    assert card.photo == PNG_HEAD
    assert card.photo_media_type == "image/jpeg"


def test_a_base64_photo_folded_over_several_lines_is_decoded() -> None:
    payload = base64.b64encode(bytes(range(256)) * 3).decode()
    folded = "\r\n ".join(payload[i : i + 60] for i in range(0, len(payload), 60))
    card = VCard.load(card_text("VERSION:3.0", "PHOTO;ENCODING=b;TYPE=PNG:" + folded))
    assert card.photo == bytes(range(256)) * 3


def test_a_data_uri_photo_of_version_4_is_decoded_and_typed() -> None:
    uri = "data:image/png;base64," + base64.b64encode(PNG_HEAD).decode()
    card = VCard.load(card_text("VERSION:4.0", "FN:Test", "PHOTO;MEDIATYPE=image/png:" + uri))
    assert card.photo == PNG_HEAD
    assert card.photo_media_type == "image/png"


def test_a_photo_that_is_a_link_has_no_embedded_data() -> None:
    card = VCard.load(card_text("VERSION:4.0", "PHOTO:http://example.com/a.png"))
    assert card.photo is None and card.photo_media_type is None


def test_damaged_photo_data_is_not_embedded_data() -> None:
    assert VCard.load(card_text("PHOTO;ENCODING=b:!!!not base64!!!")).photo is None


def test_a_card_without_a_photo_has_none() -> None:
    assert VCard.load(card_text("FN:A")).photo is None


@pytest.mark.parametrize("text", ["1985-06-15", "19850615"])
def test_a_birthday_in_either_notation_is_a_date(text: str) -> None:
    assert VCard.load(card_text("FN:Test", "BDAY:" + text)).birthday == date(1985, 6, 15)


def test_a_birthday_with_a_time_is_a_date_time() -> None:
    assert VCard.load(card_text("BDAY:19850615T101500Z")).birthday == datetime(1985, 6, 15, 10, 15, tzinfo=UTC)


@pytest.mark.parametrize("text", ["--0615", "yesterday", "1985-13-45", ""])
def test_a_birthday_that_is_not_a_date_is_none(text: str) -> None:
    assert VCard.load(card_text("BDAY:" + text)).birthday is None


def test_extended_properties_keep_their_order_and_values() -> None:
    card = VCard.load(card_text("VERSION:3.0", "FN:Test", "X-MS-SPOUSE:Jane", "X-MS-ANNIVERSARY:2010-09-22"))
    assert [(item.name, item.value) for item in card.extended_properties] == [
        ("X-MS-SPOUSE", "Jane"),
        ("X-MS-ANNIVERSARY", "2010-09-22"),
    ]


def test_a_grouped_extended_property_is_found() -> None:
    card = VCard.load(card_text("item1.EMAIL:a@example.com", "item1.X-ABLabel:Other"))
    label = card.extended_properties[0]
    assert (label.group, label.name, label.value) == ("item1", "X-ABLABEL", "Other")
    assert card.email_addresses[0].address == "a@example.com"


def test_a_version_3_geo_is_read() -> None:
    geo = VCard.load(card_text("GEO:37.386013;-122.082932")).geo
    assert geo == VCardGeo(37.386013, -122.082932)


def test_a_version_4_geo_uri_is_read() -> None:
    geo = VCard.load(card_text("VERSION:4.0", "GEO:geo:37.386013,-122.082932")).geo
    assert geo is not None
    assert geo.latitude == pytest.approx(37.386013, abs=1e-6)
    assert geo.longitude == pytest.approx(-122.082932, abs=1e-6)


@pytest.mark.parametrize("text", ["", "north;east", "1"])
def test_a_geo_that_is_not_two_numbers_is_none(text: str) -> None:
    assert VCard.load(card_text("GEO:" + text)).geo is None


@pytest.mark.parametrize("text", ["PRIVATE", "private", "Private"])
def test_the_classification_is_upper_case(text: str) -> None:
    assert VCard.load(card_text("CLASS:" + text)).classification == "PRIVATE"


def test_a_missing_classification_is_none() -> None:
    assert VCard.load(card_text("FN:A")).classification is None


def test_a_revision_in_utc_is_read() -> None:
    assert VCard.load(card_text("REV:20260718T143000Z")).revision == datetime(2026, 7, 18, 14, 30, tzinfo=UTC)


def test_a_revision_with_an_offset_is_read_with_it() -> None:
    revision = VCard.load(card_text("REV:2026-07-18T14:30:00+02:00")).revision
    assert revision == datetime(2026, 7, 18, 12, 30, tzinfo=UTC)
    assert revision.utcoffset() == timedelta(hours=2)


def test_categories_are_split_at_commas() -> None:
    assert VCard.load(card_text("CATEGORIES:work,friends")).categories == ["work", "friends"]


def test_categories_over_several_properties_are_joined() -> None:
    assert VCard.load(card_text("CATEGORIES:a,b", "CATEGORIES:c")).categories == ["a", "b", "c"]


def test_a_comma_inside_a_category_stays_in_it() -> None:
    assert VCard.load(card_text("CATEGORIES:a\\,b,c")).categories == ["a,b", "c"]


def test_without_any_category_the_list_is_empty() -> None:
    assert VCard.load(card_text("FN:A")).categories == []


def test_text_without_begin_and_end_is_one_card() -> None:
    assert VCard.load("FN:Loose\r\nEMAIL:a@example.com\r\n").email == "a@example.com"


def test_a_card_without_end_is_still_read() -> None:
    assert VCard.load("BEGIN:VCARD\r\nVERSION:3.0\r\nFN:Open\r\n").full_name == "Open"


def test_the_byte_order_mark_of_a_file_is_ignored() -> None:
    assert VCard.load(b"\xef\xbb\xbf" + card_text("FN:Has Bom").encode()).full_name == "Has Bom"


def test_quoted_printable_values_of_version_21_are_decoded_with_the_charset() -> None:
    card = VCard.load(
        card_text(
            "VERSION:2.1",
            "N;CHARSET=UTF-8;ENCODING=QUOTED-PRINTABLE:=C3=81rv=C3=ADzt=C5=B1r=C5=91;Gy=C3=B6rgy;;;",
            "FN;CHARSET=UTF-8;ENCODING=QUOTED-PRINTABLE:Gy=C3=B6rgy =C3=81rv=C3=ADzt=C5=B1r=C5=91",
        )
    )
    assert card.full_name == "György Árvíztűrő"
    assert card.name_parts["family"] == "Árvíztűrő" and card.name_parts["given"] == "György"


def test_quoted_printable_with_soft_line_breaks_and_another_charset_is_joined_and_decoded() -> None:
    card = VCard.load(
        card_text("VERSION:2.1", "NOTE;CHARSET=ISO-8859-2;ENCODING=QUOTED-PRINTABLE:Ez egy =F5 bet=\r\n=FB")
    )
    assert card.note == "Ez egy ő betű"


# --------------------------------------------------------------------- building
def test_a_built_card_has_what_it_was_given() -> None:
    card = (
        VCardBuilder()
        .version("3.0")
        .full_name("John Doe")
        .structured_name("Doe", "John")
        .email("john@example.com")
        .build()
    )
    assert card.version == "3.0"
    assert card.full_name == "John Doe"
    assert card.name_parts["family"] == "Doe" and card.name_parts["given"] == "John"
    assert [entry.address for entry in card.email_addresses] == ["john@example.com"]


def test_the_builder_refuses_a_version_it_cannot_write() -> None:
    with pytest.raises(ValueError):
        VCardBuilder().version("5.0")


def test_a_built_address_has_all_its_parts_and_marks() -> None:
    card = (
        VCardBuilder().full_name("Test").address("123 Main St", "Springfield", "IL", "62701", type="home,pref").build()
    )
    address = card.addresses[0]
    assert (address.street, address.locality, address.region, address.postal_code) == (
        "123 Main St",
        "Springfield",
        "IL",
        "62701",
    )
    assert address.preferred
    assert address.types == ("home",)


def test_several_phone_numbers_keep_their_order() -> None:
    card = (
        VCardBuilder()
        .full_name("Test")
        .telephone("+1-555-1111", type="home")
        .telephone("+1-555-2222", type="work,voice")
        .telephone("+1-555-3333", type="cell")
        .build()
    )
    assert [entry.number for entry in card.phone_numbers] == ["+1-555-1111", "+1-555-2222", "+1-555-3333"]
    assert card.phone_numbers[1].types == ("work", "voice")


def test_extended_properties_are_built_in_order() -> None:
    card = (
        VCardBuilder().extended_property("X-MS-SPOUSE", "Jane").extended_property("X-MS-MANAGER", "Bob Smith").build()
    )
    assert [(item.name, item.value) for item in card.extended_properties] == [
        ("X-MS-SPOUSE", "Jane"),
        ("X-MS-MANAGER", "Bob Smith"),
    ]


def test_an_extended_property_has_to_start_with_x_dash() -> None:
    with pytest.raises(ValueError):
        VCardBuilder().extended_property("SPOUSE", "Jane")


def test_a_naive_revision_is_taken_as_utc_and_an_offset_is_converted() -> None:
    naive = VCardBuilder().revision(datetime(2026, 7, 18, 14, 30)).build()
    offset = VCardBuilder().revision(datetime(2026, 7, 18, 16, 30, tzinfo=timezone(timedelta(hours=2)))).build()
    assert naive.get("REV") == offset.get("REV") == "20260718T143000Z"


def test_a_date_time_birthday_is_written_as_its_date() -> None:
    assert VCardBuilder().birthday(datetime(1985, 6, 15, 23, 59)).build().get("BDAY") == "19850615"


# ------------------------------------------------------- build, write, read again
def test_every_simple_field_survives_writing_and_reading() -> None:
    original = (
        VCardBuilder()
        .version("3.0")
        .full_name("John Doe")
        .structured_name("Doe", "John", "Q", "Mr.", "Jr.")
        .organization("Example Corp")
        .title("Engineer")
        .telephone("+1-555-1234", type="work")
        .email("john@example.com", type="internet")
        .url("http://example.com")
        .note("A note\nwith newline")
        .categories("work", "friends")
        .birthday(date(1985, 6, 15))
        .extended_property("X-MS-SPOUSE", "Jane")
        .build()
    )
    again = reread(original)
    assert again.version == original.version
    assert again.full_name == original.full_name
    assert again.name_parts == original.name_parts
    assert again.organization == "Example Corp"
    assert again.title == "Engineer"
    assert [entry.number for entry in again.phone_numbers] == ["+1-555-1234"]
    assert [entry.address for entry in again.email_addresses] == ["john@example.com"]
    assert again.url == "http://example.com"
    assert again.note == "A note\nwith newline"
    assert again.categories == ["work", "friends"]
    assert again.birthday == date(1985, 6, 15)
    assert [(item.name, item.value) for item in again.extended_properties] == [("X-MS-SPOUSE", "Jane")]


def test_an_address_with_all_fields_survives_writing_and_reading() -> None:
    original = (
        VCardBuilder()
        .full_name("Test")
        .address(
            "123 Main St",
            "Springfield",
            "IL",
            "62701",
            "USA",
            post_office_box="PO Box 1",
            extended_address="Suite 2",
            type="work,postal,pref",
        )
        .build()
    )
    address = reread(original).addresses[0]
    assert address == VCardAddress(
        "PO Box 1", "Suite 2", "123 Main St", "Springfield", "IL", "62701", "USA", ("work", "postal"), True
    )


@pytest.mark.parametrize("version", ["2.1", "3.0", "4.0"])
def test_a_photo_survives_writing_and_reading_in_every_version(version: str) -> None:
    data = PNG_HEAD + bytes([1, 2, 3])
    again = reread(VCardBuilder().version(version).full_name("Test").photo(data, "image/png").build())
    assert again.photo == data
    assert again.photo_media_type == "image/png"
    assert again.version == version


def test_a_geo_survives_writing_and_reading() -> None:
    geo = reread(VCardBuilder().full_name("Test").geo(37.386013, -122.082932).build()).geo
    assert geo is not None
    assert geo.latitude == pytest.approx(37.386013, abs=1e-6) and geo.longitude == pytest.approx(-122.082932, abs=1e-6)


def test_a_classification_survives_writing_and_reading() -> None:
    assert reread(VCardBuilder().full_name("Test").classification("private").build()).classification == "PRIVATE"


def test_a_revision_survives_writing_and_reading() -> None:
    again = reread(VCardBuilder().full_name("Test").revision(datetime(2026, 7, 18, 14, 30, tzinfo=UTC)).build())
    assert again.revision == datetime(2026, 7, 18, 14, 30, tzinfo=UTC)


def test_two_cards_written_one_after_the_other_are_read_as_two() -> None:
    first = VCardBuilder().full_name("First Contact").email("first@example.com").build()
    second = VCardBuilder().full_name("Second Contact").email("second@example.com").build()
    cards = VCard.load_all(first.to_bytes() + second.to_bytes())
    assert [card.full_name for card in cards] == ["First Contact", "Second Contact"]
    assert [card.email for card in cards] == ["first@example.com", "second@example.com"]


# ---------------------------------------------------------------------- writing
def test_a_version_3_card_is_written_in_the_form_other_programs_read() -> None:
    card = (
        VCardBuilder()
        .version("3.0")
        .full_name("John Doe")
        .structured_name("Doe", "John", "Q", "Mr.", "Jr.")
        .organization("Example Corp")
        .title("Engineer")
        .telephone("+1-555-1234", type="work")
        .email("john@example.com", type="internet")
        .build()
    )
    text = written(card)
    assert text.startswith("BEGIN:VCARD\r\n")
    for line in (
        "VERSION:3.0",
        "FN:John Doe",
        "N:Doe;John;Q;Mr.;Jr.",
        "ORG:Example Corp",
        "TITLE:Engineer",
        "TEL;TYPE=work:+1-555-1234",
        "EMAIL;TYPE=internet:john@example.com",
    ):
        assert line in text.split("\r\n"), line
    assert text.rstrip().endswith("END:VCARD")


def test_the_version_of_a_card_is_written() -> None:
    assert "VERSION:4.0" in written(VCardBuilder().version("4.0").full_name("Jane").build()).split("\r\n")


def test_writing_in_another_version_changes_the_version_line_only_for_the_output() -> None:
    card = VCardBuilder().version("3.0").full_name("A").build()
    assert "VERSION:2.1" in written(card, "2.1").split("\r\n")
    assert card.version == "3.0"


def test_a_comma_and_a_line_break_are_escaped() -> None:
    lines = written(VCardBuilder().full_name("Doe, John").note("Line one\nLine two").build()).split("\r\n")
    assert "FN:Doe\\, John" in lines
    assert "NOTE:Line one\\nLine two" in lines


def test_an_address_is_written_with_its_seven_components() -> None:
    card = (
        VCardBuilder()
        .full_name("Test")
        .address(
            "123 Main St",
            "Springfield",
            "IL",
            "62701",
            "USA",
            post_office_box="PO Box 1",
            extended_address="Suite 2",
            type="work",
        )
        .build()
    )
    assert "ADR;TYPE=work:PO Box 1;Suite 2;123 Main St;Springfield;IL;62701;USA" in written(card).split("\r\n")


def test_the_preferred_type_is_written_as_given() -> None:
    card = VCardBuilder().full_name("Test").telephone("+1-555-9876", type="pref,cell").build()
    assert "TEL;TYPE=pref,cell:+1-555-9876" in written(card).split("\r\n")


def test_version_21_writes_the_types_as_bare_parameters() -> None:
    card = VCardBuilder().version("2.1").full_name("Test").telephone("+1-555-1111", type="work,voice").build()
    text = written(card)
    assert "VERSION:2.1" in text.split("\r\n")
    assert "TEL;work;voice:+1-555-1111" in text.split("\r\n")


def test_version_21_bare_parameters_are_read_back_as_types() -> None:
    card = VCardBuilder().version("2.1").full_name("Test").telephone("+1-555-1111", type="work,voice").build()
    assert reread(card).phone_numbers[0].types == ("work", "voice")


def test_version_21_marks_text_that_is_not_ascii_with_its_charset() -> None:
    text = written(VCardBuilder().version("2.1").full_name("Árpád").build())
    assert "FN;CHARSET=UTF-8:Árpád" in text.split("\r\n")


def test_a_version_3_photo_is_written_as_base64_with_its_type() -> None:
    card = VCardBuilder().version("3.0").full_name("Test").photo(PNG_HEAD, "image/png").build()
    text = written(card)
    assert "PHOTO;ENCODING=base64;TYPE=PNG:" in text
    assert base64.b64encode(PNG_HEAD).decode() in text


def test_a_version_4_photo_is_written_as_a_data_uri() -> None:
    card = VCardBuilder().version("4.0").full_name("Test").photo(PNG_HEAD, "image/png").build()
    assert "PHOTO;MEDIATYPE=image/png:data:image/png;base64," + base64.b64encode(PNG_HEAD).decode() in written(card)


def test_a_photo_without_a_media_type_is_written_without_one() -> None:
    card = VCardBuilder().full_name("Test").photo(PNG_HEAD).build()
    assert "PHOTO;ENCODING=base64:" in written(card)
    assert "PHOTO:data:application/octet-stream;base64," in written(card, "4.0")


def test_a_photo_read_from_one_version_is_rewritten_for_another() -> None:
    card = VCard.load(card_text("VERSION:3.0", "PHOTO;ENCODING=b;TYPE=JPEG:" + base64.b64encode(PNG_HEAD).decode()))
    text = written(card, "4.0")
    assert "PHOTO;MEDIATYPE=image/jpeg:data:image/jpeg;base64," in text
    assert VCard.load(text).photo == PNG_HEAD


def test_a_photo_that_is_a_link_is_written_as_it_is() -> None:
    card = VCard.load(card_text("VERSION:4.0", "PHOTO;MEDIATYPE=image/png:http://example.com/a.png"))
    assert "PHOTO;MEDIATYPE=image/png:http://example.com/a.png" in written(card).split("\r\n")


def test_a_long_line_is_folded_at_75_octets_with_a_leading_space() -> None:
    note = "This is a very long note that definitely exceeds the 75 octet folding limit imposed by the vCard specification."
    lines = written(VCardBuilder().full_name("Test").note(note).build()).split("\r\n")
    index = next(i for i, line in enumerate(lines) if line.startswith("NOTE:"))
    assert len(lines[index].encode()) <= 75
    assert lines[index + 1].startswith(" ")


def test_folding_never_splits_a_multibyte_character() -> None:
    note = "A" * 70 + "ÄÖÜ" + "ő" * 40
    data = VCardBuilder().full_name("Test").note(note).build().to_bytes()
    for physical in data.split(b"\r\n"):
        assert len(physical) <= 75
        physical.decode("utf-8")  # every physical line is complete UTF-8
    assert VCard.load(data).note == note


def test_extended_properties_are_written_as_given() -> None:
    lines = written(
        VCardBuilder()
        .full_name("Test")
        .extended_property("X-MS-SPOUSE", "Jane")
        .extended_property("X-MS-ANNIVERSARY", "2010-09-22")
        .build()
    ).split("\r\n")
    assert "X-MS-SPOUSE:Jane" in lines
    assert "X-MS-ANNIVERSARY:2010-09-22" in lines


def test_the_classification_is_written() -> None:
    assert "CLASS:CONFIDENTIAL" in written(
        VCardBuilder().full_name("Test").classification("confidential").build()
    ).split("\r\n")


def test_a_birthday_is_written_in_the_notation_of_the_version() -> None:
    card = VCardBuilder().full_name("Test").birthday(date(1985, 6, 15)).build()
    assert "BDAY:19850615" in written(card, "3.0").split("\r\n")
    assert "BDAY:1985-06-15" in written(card, "4.0").split("\r\n")


def test_a_birthday_that_is_not_a_date_is_written_as_it_is() -> None:
    card = VCard.load(card_text("VERSION:4.0", "BDAY:--0615"))
    assert "BDAY:--0615" in written(card).split("\r\n")


def test_the_revision_is_written_in_basic_utc_notation() -> None:
    card = VCardBuilder().full_name("Test").revision(datetime(2026, 7, 18, 14, 30, tzinfo=UTC)).build()
    assert "REV:20260718T143000Z" in written(card).split("\r\n")


def test_the_geo_is_written_as_latitude_and_longitude() -> None:
    assert "GEO:37.386013;-122.082932" in written(
        VCardBuilder().full_name("Test").geo(37.386013, -122.082932).build()
    ).split("\r\n")


def test_categories_are_written_comma_separated_and_escaped() -> None:
    lines = written(VCardBuilder().full_name("Test").categories("work", "friends", "a,b").build()).split("\r\n")
    assert "CATEGORIES:work,friends,a\\,b" in lines


def test_the_writer_class_and_the_function_write_the_same_bytes() -> None:
    from drit_mail.vcard import render_vcard

    card = VCardBuilder().full_name("Test").build()
    assert VCardWriter.write(card) == card.to_bytes() == render_vcard(card)
    assert VCardWriter.write(card, version="2.1") == render_vcard(card, version="2.1")


def test_a_card_is_saved_to_a_file_and_loaded_again(tmp_path) -> None:
    card = VCardBuilder().full_name("Doe, John").email("john@example.com").build()
    target = str(tmp_path / "john.vcf")
    assert card.save(target) is None
    assert VCard.load((tmp_path / "john.vcf").read_bytes()).full_name == "Doe, John"


def test_a_property_name_with_a_line_break_cannot_be_written() -> None:
    with pytest.raises(ValueError):
        VCard().add("FN\r\nTEL", "x").to_ical()
