import unittest

import logscrub


def clean(text):
    return logscrub.Scrubber().line(text)


class Colours(unittest.TestCase):
    def test_values_behind_colour_codes(self):
        line = "\x1b[36mjane@acme.io\x1b[0m from \x1b[33m10.1.2.3\x1b[0m\n"
        self.assertEqual(clean(line), "<email_1> from <ip_1>\n")
        self.assertEqual(clean("\x1b[1mpassword\x1b[0m=\x1b[31mhunter22\x1b[0m"),
                         "password=<secret_1>")

    def test_a_clean_line_keeps_its_colours(self):
        line = "\x1b[32mINFO\x1b[0m started\n"
        self.assertEqual(clean(line), line)


if __name__ == "__main__":
    unittest.main()
