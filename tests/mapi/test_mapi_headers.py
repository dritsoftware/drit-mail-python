from __future__ import annotations

import unittest

from drit_mail.mapi import (
    MailHeaderCollection,
)


class MailHeaderCollectionBehaviorTests(unittest.TestCase):
    def test_headers_preserve_order_duplicates_and_case_insensitive_lookup(self) -> None:
        headers = MailHeaderCollection.parse("X-Test: one\r\n x-folded\r\nX-Test: two\r\n\r\nbody")
        self.assertEqual(len(headers), 2)
        self.assertEqual(headers.get_value("x-test"), "one x-folded")
        values = [header.value for header in headers.get_all("X-TEST")]
        self.assertEqual(values, ["one x-folded", "two"])
        headers.add("Subject", "=?utf-8?q?caf=C3=A9?=")
        self.assertEqual(headers.get_decoded_value("subject"), "café")
        self.assertEqual(
            headers.to_header_string(), "X-Test: one x-folded\r\nX-Test: two\r\nSubject: =?utf-8?q?caf=C3=A9?=\r\n"
        )
        headers.remove("x-test")
        self.assertEqual(len(headers), 1)
