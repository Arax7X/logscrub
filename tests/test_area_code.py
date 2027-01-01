import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import logscrub


def kinds(text):
    return [kind for kind, pattern, test in logscrub.COMPILED
            for m in pattern.finditer(text) if test is None or test(m.group())]


class AreaCodeTest(unittest.TestCase):
    def test_bracketed_area_code(self):
        self.assertIn("phone", kinds("call (020) 555-1234"))

    def test_year_in_brackets(self):
        self.assertNotIn("phone", kinds("total (2024) 100"))


if __name__ == "__main__":
    unittest.main()
