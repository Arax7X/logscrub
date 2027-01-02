import unittest

import logscrub


def clean(text):
    return logscrub.Scrubber().line(text)


class EveryAddress(unittest.TestCase):
    def test_listening_on_every_address_stays(self):
        line = "listening on 0.0.0.0:8080"
        self.assertEqual(clean(line), line)


if __name__ == "__main__":
    unittest.main()
