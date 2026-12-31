import unittest

import logscrub


class VendorKeyTest(unittest.TestCase):
    def test_it_is_found_and_a_short_stub_is_not(self):
        # Built from parts so that this file holds no real-looking key.
        sample = "AGE-SECRET-KEY-1" + "QPZRY9X8GF" * 5 + "2TVDW0S3"
        self.assertNotIn(sample, logscrub.Scrubber().line("using " + sample + " now"))
        self.assertEqual(logscrub.Scrubber().line("using " + sample[:12] + " now"), "using " + sample[:12] + " now")


if __name__ == "__main__":
    unittest.main()
