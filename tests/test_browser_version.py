import unittest

import logscrub


def clean(text):
    return logscrub.Scrubber().line(text)


class BrowserVersion(unittest.TestCase):
    def test_a_browser_version_stays(self):
        line = '"Mozilla/5.0 AppleWebKit/537.36 Chrome/120.0.0.0 Safari/537.36 Edg/120.0.0.0"'
        self.assertEqual(clean(line), line)

    def test_addresses_still_go(self):
        self.assertEqual(clean("GET http://203.0.113.7/x"), "GET http://<ip_1>/x")
        self.assertEqual(clean("route net/10.0.0.1"), "route net/<ip_1>")


if __name__ == "__main__":
    unittest.main()
