import unittest

from logscrub import Scrubber


def scrub(text):
    return Scrubber().line(text)


class Logscrub(unittest.TestCase):
    def test_same_value_gets_same_label(self):
        s = Scrubber()
        self.assertEqual(s.line("a@x.io b@x.io a@x.io"), "<email_1> <email_2> <email_1>")

    def test_removes_each_kind(self):
        for text, secret in [
            ("Authorization: Bearer abcdefgh12345", "abcdefgh12345"),
            ('{"password": "s3cretpw"}', "s3cretpw"),
            ("redis://:hunter2@cache/0", "hunter2"),
            ("card 4111 1111 1111 1111 declined", "4111 1111"),
            ("to NL91 ABNA 0417 1643 00 ok", "ABNA"),
            ("client 2001:db8::1 connected", "2001:db8"),
            ("from 10.0.0.1.", "10.0.0.1"),
        ]:
            self.assertNotIn(secret, scrub(text), text)

    def test_leaves_ordinary_text_alone(self):
        for text in ["2026-03-02 10:00:01 done", "order 1234567890123",
                     "version 1.2.3.4.5", "std::vector", "took 250 ms"]:
            self.assertEqual(scrub(text), text)

    def test_running_twice_changes_nothing(self):
        once = scrub("token=abc123 mail a@x.io")
        self.assertEqual(scrub(once), once)


if __name__ == "__main__":
    unittest.main()
