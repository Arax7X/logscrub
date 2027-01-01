import unittest

import logscrub


def clean(text):
    return logscrub.Scrubber().line(text)


class TokenCounts(unittest.TestCase):
    def test_a_count_stays(self):
        for line in ("max_token=4096", '"completion_token": 567', "prompt-token: 1200"):
            self.assertEqual(clean(line), line)

    def test_a_token_still_goes(self):
        self.assertEqual(clean("reset_token=482913"), "reset_token=<secret_1>")
        self.assertEqual(clean("max_token=abc123def"), "max_token=<secret_1>")


if __name__ == "__main__":
    unittest.main()
