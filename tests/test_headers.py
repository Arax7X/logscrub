import unittest

import logscrub


def clean(text):
    return logscrub.Scrubber().line(text)


class HeaderTest(unittest.TestCase):
    def test_subscription_keys_and_login_cookies(self):
        key = "0a1b2c3d" * 4
        self.assertEqual(clean("Ocp-Apim-Subscription-Key: " + key), "Ocp-Apim-Subscription-Key: <secret_1>")
        cookie = clean("Cookie: theme=dark; auth=abc123def456; csrftoken=zz11yy22xx33")
        self.assertNotIn("abc123def456", cookie)
        self.assertIn("theme=dark;", cookie)
        self.assertNotIn("abc123def456", clean("Set-Cookie: remember_me=abc123def456; HttpOnly"))
        self.assertEqual(clean("auth=disabled for this route"), "auth=disabled for this route")


if __name__ == "__main__":
    unittest.main()
