import unittest

import logscrub


class QuotedHeaderTests(unittest.TestCase):
    def test_a_token_in_a_printed_header_dictionary_is_removed(self):
        for line in ("headers={'Authorization': 'Token abcdef1234567890'}",
                     '{"Authorization": "ApiKey abcdef1234567890"}'):
            self.assertNotIn("abcdef1234567890", logscrub.Scrubber().line(line), line)
