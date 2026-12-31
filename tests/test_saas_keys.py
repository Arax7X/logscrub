import unittest

import logscrub


class SaasKeyTest(unittest.TestCase):
    def test_each_is_found_and_a_short_stub_is_not(self):
        # Built from parts so that this file holds no real-looking key.
        samples = [
            "AT" + "ATT3" + "a1B2a1B2a1B2a1B2a1B2a1B2a1B2a1B2a1B2a1B2a1B2a1B2a1B2a1B2a1B2",
            "nt" + "n_" + "a1B2a1B2a1B2a1B2a1B2a1B2a1B2a1B2a1B2a1B2a1B2a1",
            "fi" + "gd_" + "a1B2a1B2a1B2a1B2a1B2a1B2a1B2a1B2a1B2a1B2",
            "NR" + "AK-" + "A1B2A1B2A1B2A1B2A1B2A1B2A1B",
            "sq" + "0atp-" + "a1B2a1B2a1B2a1B2a1B2a1"
        ]
        for sample in samples:
            with self.subTest(sample[:8]):
                self.assertEqual(logscrub.Scrubber().line("seen " + sample + " end"), "seen <token_1> end")
                self.assertEqual(logscrub.Scrubber().line("seen " + sample[:10] + " end"), "seen " + sample[:10] + " end")


if __name__ == "__main__":
    unittest.main()
