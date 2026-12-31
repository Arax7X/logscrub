import unittest

import logscrub


class PhoneTests(unittest.TestCase):
    def found(self, text):
        return [m.group() for kind, rule, test in logscrub.COMPILED if kind == "phone"
                for m in rule.finditer(text) if test is None or test(m.group())]

    def test_numbers_with_a_country_code_are_found(self):
        for number in ("+44 7700 900123", "+31612345678", "+1 (415) 555-0100"):
            self.assertEqual(self.found(f"call {number} today"), [number])

    def test_times_and_plain_numbers_are_left_alone(self):
        for text in ("10:00:00+0100", "2026-12-30T10:00:00.123+01:00", "id 123456789012", "a+b=1234567890",
                     "delta=+1.234567890", "lat +52.3702157", "balance +1000000.000"):
            self.assertEqual(self.found(text), [], text)
