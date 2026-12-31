import unittest

import logscrub


class VendorKeyTest(unittest.TestCase):
    def test_it_is_found_and_a_short_stub_is_not(self):
        # Built from parts so that this file holds no real-looking key.
        sample = "PMAK-" + "0a1b2c" * 4 + "-" + "0a" * 17
        self.assertNotIn(sample, logscrub.Scrubber().line("using " + sample + " now"))
        self.assertEqual(logscrub.Scrubber().line("using " + sample[:12] + " now"), "using " + sample[:12] + " now")


if __name__ == "__main__":
    unittest.main()
