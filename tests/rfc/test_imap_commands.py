"""IMAP command text: modified UTF-7 folder names, message sets, SEARCH expressions and the command formatter."""

from __future__ import annotations

from datetime import UTC, date, datetime

import pytest

from drit_mail._imap_protocol import (
    ImapCommandFormatter as F,
)
from drit_mail._imap_protocol import (
    ImapFetchOptions,
    ImapFlagOperation,
    ImapMessageFlags,
    ImapMessageSet,
    ImapStatusItems,
    ModifiedUtf7,
)
from drit_mail._imap_protocol import (
    ImapSearchCriteria as Criteria,
)

# -- modified UTF-7 -------------------------------------------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("plain", "encoded"),
    [
        ("INBOX", "INBOX"),
        ("Sent.Items", "Sent.Items"),
        ("&", "&-"),
        ("A&B", "A&-B"),
        ("日本語", "&ZeVnLIqe-"),
        ("é", "&AOk-"),
        ("", ""),
    ],
)
def test_modified_utf7_encodes_and_decodes_the_documented_examples(plain: str, encoded: str) -> None:
    assert ModifiedUtf7.Encode(plain) == encoded
    assert ModifiedUtf7.Decode(encoded) == plain


@pytest.mark.parametrize("name", ["Test/日本語/Folder", "A&Bé", "é日本語ö", "\U0001f600 emoji", "a&&b"])
def test_modified_utf7_round_trips_mixed_text(name: str) -> None:
    assert ModifiedUtf7.Decode(ModifiedUtf7.Encode(name)) == name


def test_modified_utf7_never_emits_non_ascii_or_slash_in_the_base64() -> None:
    encoded = ModifiedUtf7.Encode("¿¿¿???日本語???")
    assert encoded.isascii()
    assert "/" not in encoded[encoded.index("&") :]


def test_modified_utf7_rejects_an_unterminated_shift_sequence() -> None:
    with pytest.raises(ValueError):
        ModifiedUtf7.Decode("&AOk")


# -- message sets ---------------------------------------------------------------------------------------------------------------


def test_message_set_all_single_and_range() -> None:
    assert ImapMessageSet.all().to_command_string() == "1:*"
    assert ImapMessageSet.single(1).to_command_string() == "1"
    assert ImapMessageSet.single(42).to_command_string() == "42"
    assert ImapMessageSet.range(1, 5).to_command_string() == "1:5"


@pytest.mark.parametrize(
    ("numbers", "expected"),
    [
        ([1, 2, 3, 5, 7, 8], "1:3,5,7:8"),
        ([5], "5"),
        ([1, 3, 5, 7], "1,3,5,7"),
        ([200, 100, 101, 102], "100:102,200"),
        ([5, 5, 3, 3, 1], "1,3,5"),
    ],
)
def test_message_set_collapses_sorts_and_deduplicates(numbers: list[int], expected: str) -> None:
    assert ImapMessageSet.from_sequence_numbers(numbers).to_command_string() == expected
    assert ImapMessageSet.from_uids(numbers).to_command_string() == expected


def test_message_set_remembers_whether_it_holds_uids() -> None:
    assert ImapMessageSet.from_uids([100, 200]).is_uid is True
    assert ImapMessageSet.from_sequence_numbers([1, 2]).is_uid is False


@pytest.mark.parametrize(
    "build",
    [lambda: ImapMessageSet.single(0), lambda: ImapMessageSet.from_uids([0, 1]), lambda: ImapMessageSet.range(0, 3)],
)
def test_message_set_refuses_numbers_below_one(build) -> None:
    with pytest.raises(ValueError):
        build()


# -- SEARCH criteria ------------------------------------------------------------------------------------------------------------


def test_empty_criteria_search_everything() -> None:
    assert Criteria.create().to_command_string() == "ALL"
    assert Criteria.create().all().to_command_string() == "ALL"


@pytest.mark.parametrize(
    ("build", "expected"),
    [
        (lambda c: c.from_item("alice@example.com"), 'FROM "alice@example.com"'),
        (lambda c: c.to("bob@example.com"), 'TO "bob@example.com"'),
        (lambda c: c.cc("cc@example.com"), 'CC "cc@example.com"'),
        (lambda c: c.bcc("bcc@example.com"), 'BCC "bcc@example.com"'),
        (lambda c: c.subject("hello world"), 'SUBJECT "hello world"'),
        (lambda c: c.body("search term"), 'BODY "search term"'),
        (lambda c: c.text("anywhere"), 'TEXT "anywhere"'),
        (lambda c: c.header("Message-ID", "<abc@def>"), 'HEADER "Message-ID" "<abc@def>"'),
        (lambda c: c.subject('say "hi"'), 'SUBJECT "say \\"hi\\""'),
        (lambda c: c.subject("path\\to\\file"), 'SUBJECT "path\\\\to\\\\file"'),
        (lambda c: c.seen(), "SEEN"),
        (lambda c: c.unseen(), "UNSEEN"),
        (lambda c: c.answered(), "ANSWERED"),
        (lambda c: c.unanswered(), "UNANSWERED"),
        (lambda c: c.flagged(), "FLAGGED"),
        (lambda c: c.unflagged(), "UNFLAGGED"),
        (lambda c: c.deleted(), "DELETED"),
        (lambda c: c.undeleted(), "UNDELETED"),
        (lambda c: c.draft(), "DRAFT"),
        (lambda c: c.new(), "NEW"),
        (lambda c: c.old(), "OLD"),
        (lambda c: c.recent(), "RECENT"),
        (lambda c: c.keyword("$Junk"), "KEYWORD $Junk"),
        (lambda c: c.unkeyword("$Junk"), "UNKEYWORD $Junk"),
        (lambda c: c.larger(1024), "LARGER 1024"),
        (lambda c: c.smaller(4096), "SMALLER 4096"),
        (lambda c: c.uid(ImapMessageSet.from_uids([10, 11])), "UID 10:11"),
    ],
)
def test_search_term_text(build, expected: str) -> None:
    assert build(Criteria.create()).to_command_string() == expected


@pytest.mark.parametrize(
    ("method", "when", "expected"),
    [
        ("since", datetime(2026, 7, 20, 10, tzinfo=UTC), "SINCE 20-Jul-2026"),
        ("before", datetime(2026, 1, 15, tzinfo=UTC), "BEFORE 15-Jan-2026"),
        ("on", datetime(2026, 12, 31, 23, 59, tzinfo=UTC), "ON 31-Dec-2026"),
        ("sent_since", datetime(2026, 3, 1, tzinfo=UTC), "SENTSINCE 01-Mar-2026"),
        ("sent_before", datetime(2026, 3, 1, tzinfo=UTC), "SENTBEFORE 01-Mar-2026"),
        ("sent_on", date(2026, 3, 1), "SENTON 01-Mar-2026"),
    ],
)
def test_search_dates_use_the_imap_day_month_year_form_in_english(method: str, when, expected: str) -> None:
    assert getattr(Criteria.create(), method)(when).to_command_string() == expected


def test_chained_terms_are_joined_by_spaces() -> None:
    criteria = Criteria.create().from_item("alice@example.com").unseen().since(datetime(2026, 7, 20, tzinfo=UTC))
    assert criteria.to_command_string() == 'FROM "alice@example.com" UNSEEN SINCE 20-Jul-2026'


def test_criteria_are_immutable_so_a_shared_base_is_not_changed_by_extending_it() -> None:
    base = Criteria.create().unseen()
    base.from_item("alice")
    assert base.to_command_string() == "UNSEEN"


def test_and_concatenates_the_terms() -> None:
    combined = Criteria.and_(Criteria.create().from_item("alice@example.com"), Criteria.create().unseen())
    assert combined.to_command_string() == 'FROM "alice@example.com" UNSEEN'


def test_or_of_single_terms_has_no_parentheses() -> None:
    combined = Criteria.or_(
        Criteria.create().from_item("alice@example.com"), Criteria.create().from_item("bob@example.com")
    )
    assert combined.to_command_string() == 'OR FROM "alice@example.com" FROM "bob@example.com"'


def test_or_puts_a_multi_term_operand_in_parentheses() -> None:
    combined = Criteria.or_(
        Criteria.create().from_item("alice@example.com").unseen(), Criteria.create().from_item("bob@example.com")
    )
    assert combined.to_command_string() == 'OR (FROM "alice@example.com" UNSEEN) FROM "bob@example.com"'


def test_not_wraps_only_a_multi_term_operand() -> None:
    assert (
        Criteria.not_(Criteria.create().from_item("alice@example.com")).to_command_string()
        == 'NOT FROM "alice@example.com"'
    )
    assert (
        Criteria.not_(Criteria.create().from_item("alice@example.com").unseen()).to_command_string()
        == 'NOT (FROM "alice@example.com" UNSEEN)'
    )


def test_an_or_inside_an_and_is_one_term() -> None:
    either = Criteria.or_(
        Criteria.create().from_item("alice@example.com"), Criteria.create().from_item("bob@example.com")
    )
    combined = Criteria.and_(either, Criteria.create().unseen())
    assert combined.to_command_string() == 'OR FROM "alice@example.com" FROM "bob@example.com" UNSEEN'
    assert Criteria.not_(combined).to_command_string().startswith("NOT (OR ")


def test_search_text_a_quoted_string_cannot_hold_travels_as_a_literal() -> None:
    criteria = Criteria.create().subject("a\r\nb")
    assert criteria.to_command_string() == "SUBJECT {4}"
    assert criteria.literals == (b"a\r\nb",)
    assert criteria.needs_utf8_charset is False


def test_non_ascii_search_text_travels_as_utf8_and_asks_for_that_charset() -> None:
    criteria = Criteria.create().from_item("alice").subject("Café")
    assert criteria.to_command_string() == 'FROM "alice" SUBJECT {5}'
    assert criteria.literals == ("Café".encode(),)
    assert criteria.needs_utf8_charset is True
    assert F.search(criteria).text == 'SEARCH CHARSET UTF-8 FROM "alice" SUBJECT {5}'


def test_literals_keep_their_order_through_or_and_not() -> None:
    either = Criteria.or_(Criteria.create().subject("é").unseen(), Criteria.not_(Criteria.create().body("ü")))
    assert either.to_command_string() == "OR (SUBJECT {2} UNSEEN) NOT BODY {2}"
    assert either.literals == ("é".encode(), "ü".encode())


@pytest.mark.parametrize("value", [None])
def test_search_text_refuses_none(value) -> None:
    with pytest.raises(TypeError):
        Criteria.create().subject(value)


@pytest.mark.parametrize("keyword", ["a b", "a(b", 'a"b', "a\r\nb", ""])
def test_a_keyword_is_an_atom(keyword: str) -> None:
    with pytest.raises(ValueError):
        Criteria.create().keyword(keyword)


# -- command formatter ----------------------------------------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("command", "text"),
    [
        (F.capability(), "CAPABILITY"),
        (F.noop(), "NOOP"),
        (F.start_tls(), "STARTTLS"),
        (F.logout(), "LOGOUT"),
        (F.close(), "CLOSE"),
        (F.expunge(), "EXPUNGE"),
        (F.idle(), "IDLE"),
    ],
)
def test_commands_without_arguments(command, text: str) -> None:
    assert command.text == text
    assert command.literals == ()


def test_login_uses_atoms_when_it_can_and_quotes_otherwise() -> None:
    assert F.login("user", "pass").text == "LOGIN user pass"
    assert F.login("user", "p@ss word").text == 'LOGIN user "p@ss word"'
    assert F.login('us"er', "back\\slash").text == 'LOGIN "us\\"er" "back\\\\slash"'
    assert F.login("user", "").text == 'LOGIN user ""'


def test_login_sends_a_password_with_a_line_break_as_a_literal() -> None:
    command = F.login("user", "pass\nword")
    assert "{9}" in command.text
    assert command.literals == (b"pass\nword",)
    assert "\n" not in command.text


def test_select_and_examine_quote_and_encode_the_folder_name() -> None:
    assert F.select("INBOX").text == "SELECT INBOX"
    assert F.select("Sent Items").text == 'SELECT "Sent Items"'
    assert F.examine("INBOX").text == "EXAMINE INBOX"
    assert F.select("été").text == "SELECT &AOk-t&AOk-"


def test_authenticate_with_and_without_an_initial_response() -> None:
    assert F.authenticate("PLAIN", "dXNlcg==").text == "AUTHENTICATE PLAIN dXNlcg=="
    assert F.authenticate("CRAM-MD5", None).text == "AUTHENTICATE CRAM-MD5"


@pytest.mark.parametrize(
    "build", [lambda: F.authenticate("PLAIN\r\nA2 DELETE INBOX"), lambda: F.authenticate("PLAIN", "x\r\ny")]
)
def test_authenticate_cannot_carry_a_second_command(build) -> None:
    with pytest.raises(ValueError):
        build()


def test_fetch_lists_the_requested_items() -> None:
    assert (
        F.fetch(ImapMessageSet.single(1), ImapFetchOptions.ALL).text
        == "FETCH 1 (ENVELOPE FLAGS INTERNALDATE UID RFC822.SIZE)"
    )
    assert (
        F.fetch(ImapMessageSet.from_uids([1, 2]), ImapFetchOptions.UID | ImapFetchOptions.FLAGS).text
        == "UID FETCH 1:2 (FLAGS UID)"
    )
    assert "BODY.PEEK[]" in F.fetch(ImapMessageSet.single(1), ImapFetchOptions.BODY).text
    assert "BODY.PEEK[HEADER]" in F.fetch(ImapMessageSet.single(1), ImapFetchOptions.HEADERS).text
    assert F.fetch(ImapMessageSet.single(1), ImapFetchOptions.STRUCTURE).text == "FETCH 1 BODYSTRUCTURE"


def test_fetch_with_no_options_asks_for_the_uid() -> None:
    assert F.build_fetch_items(ImapFetchOptions.NONE) == "UID"


def test_list_and_lsub_always_quote_the_pattern() -> None:
    assert F.list_mailboxes("", "*").text == 'LIST "" "*"'
    assert F.list_mailboxes("INBOX", "Sub*").text == 'LIST INBOX "Sub*"'
    assert F.lsub("", "*").text == 'LSUB "" "*"'
    assert F.list_mailboxes("", "%").text == 'LIST "" "%"'


def test_folder_management_commands() -> None:
    assert F.create("NewFolder").text == "CREATE NewFolder"
    assert F.create("Sent Items").text == 'CREATE "Sent Items"'
    assert F.delete("OldFolder").text == "DELETE OldFolder"
    assert F.rename("Old", "New").text == "RENAME Old New"
    assert F.subscribe("INBOX").text == "SUBSCRIBE INBOX"
    assert F.unsubscribe("INBOX").text == "UNSUBSCRIBE INBOX"


def test_a_folder_name_with_a_line_break_is_shifted_into_base64_so_it_cannot_add_a_command() -> None:
    command = F.create("a\r\nA2 DELETE INBOX")
    assert "\r" not in command.text and "\n" not in command.text
    assert command.literals == ()
    assert ModifiedUtf7.Decode(command.text.removeprefix("CREATE ").strip('"')) == "a\r\nA2 DELETE INBOX"


@pytest.mark.parametrize(
    ("operation", "flags", "keywords", "silent", "expected"),
    [
        (
            ImapFlagOperation.ADD,
            ImapMessageFlags.SEEN | ImapMessageFlags.FLAGGED,
            None,
            False,
            "STORE 1 +FLAGS (\\Seen \\Flagged)",
        ),
        (ImapFlagOperation.REMOVE, ImapMessageFlags.DELETED, None, False, "STORE 1 -FLAGS (\\Deleted)"),
        (ImapFlagOperation.SET, ImapMessageFlags.SEEN, None, False, "STORE 1 FLAGS (\\Seen)"),
        (ImapFlagOperation.ADD, ImapMessageFlags.SEEN, None, True, "STORE 1 +FLAGS.SILENT (\\Seen)"),
        (ImapFlagOperation.ADD, ImapMessageFlags.NONE, ["$Junk", "$Label1"], False, "STORE 1 +FLAGS ($Junk $Label1)"),
        (ImapFlagOperation.ADD, ImapMessageFlags.SEEN, ["$Junk"], False, "STORE 1 +FLAGS (\\Seen $Junk)"),
        (ImapFlagOperation.SET, ImapMessageFlags.NONE, None, False, "STORE 1 FLAGS ()"),
    ],
)
def test_store_text(operation, flags, keywords, silent: bool, expected: str) -> None:
    assert F.store(ImapMessageSet.single(1), operation, flags, keywords, silent).text == expected


def test_store_on_uids_is_uid_store() -> None:
    command = F.store(ImapMessageSet.from_uids([10, 11]), ImapFlagOperation.ADD, ImapMessageFlags.SEEN)
    assert command.text == "UID STORE 10:11 +FLAGS (\\Seen)"


@pytest.mark.parametrize("keyword", ["bad word", "x)\r\nA2 DELETE INBOX", "a(b", "a\\b", "a*b"])
def test_store_refuses_a_keyword_that_is_not_an_atom(keyword: str) -> None:
    with pytest.raises(ValueError):
        F.store(ImapMessageSet.single(1), ImapFlagOperation.ADD, ImapMessageFlags.NONE, [keyword])


def test_store_accepts_keywords_as_the_third_argument() -> None:
    assert F.store(ImapMessageSet.single(1), ImapFlagOperation.ADD, ["$Junk"]).text == "STORE 1 +FLAGS ($Junk)"


def test_copy_and_move() -> None:
    assert F.copy(ImapMessageSet.single(1), "Archive").text == "COPY 1 Archive"
    assert F.copy(ImapMessageSet.range(1, 5), "Archive").text == "COPY 1:5 Archive"
    assert F.copy(ImapMessageSet.from_uids([10, 11]), "Archive").text == "UID COPY 10:11 Archive"
    assert F.copy(ImapMessageSet.single(1), "Sent Items").text == 'COPY 1 "Sent Items"'
    assert F.move(ImapMessageSet.single(1), "Trash").text == "MOVE 1 Trash"
    assert F.move(ImapMessageSet.from_uids([10, 11]), "Trash").text == "UID MOVE 10:11 Trash"


def test_status_names_only_the_requested_items() -> None:
    everything = (
        ImapStatusItems.MESSAGES
        | ImapStatusItems.RECENT
        | ImapStatusItems.UNSEEN
        | ImapStatusItems.UID_NEXT
        | ImapStatusItems.UID_VALIDITY
    )
    assert F.status("INBOX", everything).text == "STATUS INBOX (MESSAGES RECENT UNSEEN UIDNEXT UIDVALIDITY)"
    assert F.status("INBOX", ImapStatusItems.MESSAGES | ImapStatusItems.UNSEEN).text == "STATUS INBOX (MESSAGES UNSEEN)"
    assert F.status("Sent Items", ImapStatusItems.MESSAGES).text == 'STATUS "Sent Items" (MESSAGES)'
    assert F.status("INBOX", ImapStatusItems.NONE).text == "STATUS INBOX (MESSAGES)"


def test_search_and_uid_search() -> None:
    assert F.search(Criteria.create().from_item("alice").unseen()).text == 'SEARCH FROM "alice" UNSEEN'
    assert F.search(Criteria.create().all()).text == "SEARCH ALL"
    assert F.uid_search(Criteria.create().unseen()).text == "UID SEARCH UNSEEN"
    assert F.uid_search(Criteria.create().subject("é")).text == "UID SEARCH CHARSET UTF-8 SUBJECT {2}"
    assert F.uid_search(Criteria.create().subject("é")).literals == ("é".encode(),)


def test_search_refuses_none() -> None:
    with pytest.raises(TypeError):
        F.search(None)
    with pytest.raises(TypeError):
        F.uid_search(None)


@pytest.mark.parametrize(
    ("message_set", "section", "offset", "length", "expected"),
    [
        (ImapMessageSet.single(1), "1", 0, 1024, "FETCH 1 BODY.PEEK[1]<0.1024>"),
        (ImapMessageSet.single(1), "HEADER", 0, 100, "FETCH 1 BODY.PEEK[HEADER]<0.100>"),
        (ImapMessageSet.single(1), "2.1", 50, 200, "FETCH 1 BODY.PEEK[2.1]<50.200>"),
        (ImapMessageSet.from_uids([101]), "1", 0, 100, "UID FETCH 101 BODY.PEEK[1]<0.100>"),
    ],
)
def test_fetch_body_part_asks_for_a_partial_range(
    message_set, section: str, offset: int, length: int, expected: str
) -> None:
    assert F.fetch_body_part(message_set, section, offset, length).text == expected


def test_fetch_body_part_refuses_missing_arguments_and_a_section_that_could_add_to_the_command() -> None:
    with pytest.raises(TypeError):
        F.fetch_body_part(None, "1", 0, 100)
    with pytest.raises(TypeError):
        F.fetch_body_part(ImapMessageSet.single(1), None, 0, 100)
    with pytest.raises(ValueError):
        F.fetch_body_part(ImapMessageSet.single(1), "1]\r\nA2 DELETE INBOX", 0, 100)
