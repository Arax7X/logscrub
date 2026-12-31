import unittest

import logscrub


class BooleanTests(unittest.TestCase):
    def test_a_yes_or_no_setting_is_not_a_secret(self):
        for line in ("has_password=true", "use_token=false", '{"reset_password": False}'):
            self.assertEqual(logscrub.Scrubber().line(line), line)

    def test_a_password_that_starts_with_true_is_still_removed(self):
        self.assertNotIn("love99", logscrub.Scrubber().line("password=truelove99"))
