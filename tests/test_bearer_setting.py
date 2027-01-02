import unittest

import logscrub


def clean(text):
    return logscrub.Scrubber().line(text)


class BearerBeforeSetting(unittest.TestCase):
    def test_the_next_setting_stays(self):
        line = "token_type=Bearer expires_in=3600"
        self.assertEqual(clean(line), line)

    def test_a_padded_token_still_goes(self):
        self.assertEqual(clean("Authorization: Basic dXNlcjpwYXNzd29yZA=="),
                         "Authorization: Basic <token_1>")


if __name__ == "__main__":
    unittest.main()
