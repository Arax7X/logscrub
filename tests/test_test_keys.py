import unittest

import logscrub


class TestKeyTests(unittest.TestCase):
    def test_stripe_test_mode_secret_keys_are_removed(self):
        for prefix in ("sk_test_", "rk_test_"):
            key = prefix + "4eC39HqLyjWZpTEXAMPLE1234"
            self.assertNotIn(key, logscrub.Scrubber().line(f"stripe init {key}"))
