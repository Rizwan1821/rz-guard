import contextlib
import io
import os
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch
import zipfile

from guard.__main__ import main
from guard.service import History


class InterruptedScan(unittest.TestCase):
    def test_interruption_is_unsuccessful_and_preserves_history(self):
        with tempfile.TemporaryDirectory() as temp:
            db = Path(temp) / "history.sqlite3"
            source = Path(temp) / "source.zip"
            with zipfile.ZipFile(source, "w") as archive:
                archive.writestr("app.py", "print(1)")
            args = ["guard", "--db", str(db), "scan", str(source), "--project", "sample",
                    "--json", "--fail-on", "high"]
            output = io.StringIO()
            errors = io.StringIO()
            previous_mask = os.umask(0o077)
            self.addCleanup(os.umask, previous_mask)
            with patch.object(sys, "argv", args), patch("guard.__main__.run_worker", side_effect=KeyboardInterrupt), \
                    contextlib.redirect_stdout(output), contextlib.redirect_stderr(errors):
                status = main()
            self.assertEqual(status, 130)
            self.assertEqual(output.getvalue(), "")
            self.assertIn("interrupted", errors.getvalue().lower())
            self.assertEqual(History(db).list(), [])
