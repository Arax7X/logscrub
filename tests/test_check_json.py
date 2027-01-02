import contextlib
import io
import json
import tempfile
import unittest
from pathlib import Path

import logscrub


class CheckJsonTest(unittest.TestCase):
    def test_lines_and_kinds_but_no_values(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "app.log"
            path.write_text("ok\nfrom ada@example.com at 203.0.113.9\n", encoding="utf-8")
            with contextlib.redirect_stdout(io.StringIO()) as out, contextlib.redirect_stderr(io.StringIO()):
                self.assertEqual(logscrub.main(["--check", "--json", str(path)]), 1)
        self.assertNotIn("ada@", out.getvalue())
        self.assertEqual(json.loads(out.getvalue()), [{"file": str(path), "line": 2, "kinds": ["email", "ip"]}])

if __name__ == "__main__":
    unittest.main()
