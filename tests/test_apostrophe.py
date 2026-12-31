import unittest

import logscrub


class ApostropheTests(unittest.TestCase):
    def test_the_whole_address_is_removed(self):
        self.assertEqual(logscrub.Scrubber().line("to=john.o'brien@example.com sent"),
                         "to=<email_1> sent")

    def test_quotes_around_an_address_stay(self):
        self.assertEqual(logscrub.Scrubber().line("user 'bob@example.com' in"),
                         "user '<email_1>' in")
