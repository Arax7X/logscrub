import unittest

import logscrub

# Built from parts so that this file holds no real-looking secret.
SAMPLE = "1234567890:" + "AA" + "a1B2" * 8 + "c"
FINE = "1234567890:AAshort"


def clean(value):
    return logscrub.Scrubber().line("seen " + value + " end")


class TelegramTest(unittest.TestCase):
    def test_the_real_shape_is_found_and_a_placeholder_is_not(self):
        self.assertEqual(clean(SAMPLE), "seen <token_1> end")
        self.assertEqual(clean(FINE), "seen " + FINE + " end")


if __name__ == "__main__":
    unittest.main()
