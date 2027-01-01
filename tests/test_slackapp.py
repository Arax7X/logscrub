import unittest

import logscrub

# Built from parts so that this file holds no real-looking secret.
SAMPLE = "xapp" + "-1-A0B1C2D3E4-1234567890123-" + "a1b2" * 16
FINE = "xapp-1-example"


def clean(value):
    return logscrub.Scrubber().line("seen " + value + " end")


class SlackappTest(unittest.TestCase):
    def test_the_real_shape_is_found_and_a_placeholder_is_not(self):
        self.assertEqual(clean(SAMPLE), "seen <token_1> end")
        self.assertEqual(clean(FINE), "seen " + FINE + " end")


if __name__ == "__main__":
    unittest.main()
