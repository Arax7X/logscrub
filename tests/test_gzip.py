import contextlib
import gzip
import io
import tempfile
import unittest
from pathlib import Path

import logscrub


class GzipTests(unittest.TestCase):
    def test_a_gzipped_log_is_masked_as_text(self):
        with tempfile.TemporaryDirectory() as folder:
            log, out = Path(folder) / "app.log.2.gz", Path(folder) / "clean.log"
            log.write_bytes(gzip.compress(b"mail anna@example.org now\n"))
            with contextlib.redirect_stderr(io.StringIO()):
                logscrub.main([str(log), "-o", str(out)])
            self.assertEqual(out.read_bytes(), b"mail <email_1> now\n")
