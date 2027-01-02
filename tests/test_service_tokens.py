import unittest

import logscrub


# Put together here, so that no scanner takes this file for a leak.
SAMPLES = ["pat" + "A" * 14 + "." + "a1" * 32, "A" * 14 + ".atlas" + "v1." + "b" * 64,
           "sntry" + "u_" + "c" * 64, "sb_" + "secret_" + "d" * 31, "gl" + "c_" + "e" * 40,
           "ke" + "y-" + "0f" * 16, "fm" + "2_" + "g" * 60]


class ServiceTokenTest(unittest.TestCase):
    def test_each_kind_is_removed(self):
        for sample in SAMPLES:
            with self.subTest(sample[:6]):
                self.assertEqual(logscrub.Scrubber().line(f"sent {sample} now"), "sent <token_1> now")

    def test_ordinary_words_stay(self):
        line = "patch key-value fm2_short sb_secret_ glc_metrics"
        self.assertEqual(logscrub.Scrubber().line(line), line)

if __name__ == "__main__":
    unittest.main()
