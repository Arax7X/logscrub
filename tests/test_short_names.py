import unittest

import logscrub


def clean(text):
    return logscrub.Scrubber().line(text)


class ShortNames(unittest.TestCase):
    def test_pass_and_pw(self):
        self.assertEqual(clean("user=bob pass=letmein123"), "user=bob pass=<secret_1>")
        self.assertEqual(clean("GET /login?u=a&pw=S3cret!x"), "GET /login?u=a&pw=<secret_1>")

    def test_results_stay(self):
        for line in ("pass=12 fail=0", "first pass=complete", "bypass=route66", "pass=2/3"):
            self.assertEqual(clean(line), line)


if __name__ == "__main__":
    unittest.main()
