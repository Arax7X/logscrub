import time
import unittest

import logscrub

class ManyValuesTest(unittest.TestCase):
    def test_thousands_of_different_addresses_are_numbered_quickly(self):
        scrubber = logscrub.Scrubber()
        start = time.monotonic()
        lines = [scrubber.line(f"login user{n}@example.com ok") for n in range(20000)]
        self.assertLess(time.monotonic() - start, 10)
        self.assertEqual(lines[-1], "login <email_20000> ok")
        self.assertEqual(scrubber.line("user0@example.com again"), "<email_1> again")


if __name__ == "__main__":
    unittest.main()
