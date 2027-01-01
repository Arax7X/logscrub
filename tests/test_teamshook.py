import unittest

import logscrub

# Built from parts so that this file holds no real-looking secret.
SAMPLE = "https://acme.webhook" + ".office.com/webhookb2/" + "a1b2" * 9 + "@" + "c3d4" * 9 + "/IncomingWebhook/" + "e5f6" * 8
FINE = "https://acme.webhook.office.com/webhookb2/"


def clean(value):
    return logscrub.Scrubber().line("seen " + value + " end")


class TeamshookTest(unittest.TestCase):
    def test_the_real_shape_is_found_and_a_placeholder_is_not(self):
        self.assertEqual(clean(SAMPLE), "seen <token_1> end")
        self.assertEqual(clean(FINE), "seen " + FINE + " end")


if __name__ == "__main__":
    unittest.main()
