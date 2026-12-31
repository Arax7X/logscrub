import unittest

import logscrub


class MoreTokenTests(unittest.TestCase):
    def test_shop_and_hosting_tokens_are_masked(self):
        for token in ("shpat_" + "0123456789abcdef" * 2, "dop_v1_" + "0123456789abcdef" * 4):
            found = [m.group() for kind, rule, test in logscrub.COMPILED if kind == "token"
                     for m in rule.finditer(f"using {token} now")]
            self.assertEqual(found, [token])
