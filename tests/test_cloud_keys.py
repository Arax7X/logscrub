import unittest

import logscrub


class CloudKeyTest(unittest.TestCase):
    def test_each_is_found_and_a_short_stub_is_not(self):
        # Built from parts so that this file holds no real-looking key.
        samples = [
            "ya" + "29." + "a1B2a1B2a1B2a1B2a1B2a1B2a1B2a1B2a1B2a1B2a1B2a1B2a1B2a1B2a1B2",
            "GO" + "CSPX-" + "a1B2a1B2a1B2a1B2a1B2a1B2a1B2",
            "da" + "pi" + "0a1b2c3d0a1b2c3d0a1b2c3d0a1b2c3d",
            "pu" + "l-" + "0a1b2c3d0a1b2c3d0a1b2c3d0a1b2c3d0a1b2c3d",
            "dp" + ".pt." + "a1B2a1B2a1B2a1B2a1B2a1B2a1B2a1B2a1B2a1B2a1B"
        ]
        for sample in samples:
            with self.subTest(sample[:8]):
                self.assertEqual(logscrub.Scrubber().line("seen " + sample + " end"), "seen <token_1> end")
                self.assertEqual(logscrub.Scrubber().line("seen " + sample[:10] + " end"), "seen " + sample[:10] + " end")


if __name__ == "__main__":
    unittest.main()
