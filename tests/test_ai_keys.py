import unittest

import logscrub


class AiKeyTest(unittest.TestCase):
    def test_each_is_found_and_a_short_stub_is_not(self):
        # Built from parts so that this file holds no real-looking key.
        samples = [
            "gs" + "k_" + "a1B2a1B2a1B2a1B2a1B2a1B2a1B2a1B2a1B2a1B2a1B2a1B2a1B2",
            "r8" + "_" + "a1B2a1B2a1B2a1B2a1B2a1B2a1B2a1B2a1B2a"
        ]
        for sample in samples:
            with self.subTest(sample[:8]):
                self.assertEqual(logscrub.Scrubber().line("seen " + sample + " end"), "seen <token_1> end")
                self.assertEqual(logscrub.Scrubber().line("seen " + sample[:10] + " end"), "seen " + sample[:10] + " end")


if __name__ == "__main__":
    unittest.main()
