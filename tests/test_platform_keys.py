import unittest

import logscrub


class PlatformKeyTest(unittest.TestCase):
    def test_each_is_found_and_a_short_stub_is_not(self):
        # Built from parts so that this file holds no real-looking key.
        samples = [
            "dc" + "kr_pat_" + "a1B2a1B2a1B2a1B2a1B2a1B2a1B",
            "ru" + "bygems_" + "0a1b2c3d0a1b2c3d0a1b2c3d0a1b2c3d0a1b2c3d0a1b2c3d",
            "gl" + "rt-" + "a1B2a1B2a1B2a1B2a1B2",
            "nf" + "p_" + "a1B2a1B2a1B2a1B2a1B2a1B2a1B2a1B2a1B2",
            "sb" + "p_" + "0a1b2c3d0a1b2c3d0a1b2c3d0a1b2c3d0a1b2c3d",
            "ps" + "cale_tkn_" + "a1B2a1B2a1B2a1B2a1B2a1B2a1B2a1B2a1B2a1B2"
        ]
        for sample in samples:
            with self.subTest(sample[:8]):
                self.assertEqual(logscrub.Scrubber().line("seen " + sample + " end"), "seen <token_1> end")
                self.assertEqual(logscrub.Scrubber().line("seen " + sample[:10] + " end"), "seen " + sample[:10] + " end")


if __name__ == "__main__":
    unittest.main()
