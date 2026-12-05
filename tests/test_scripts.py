import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from guard.archive import assess
from guard.javascript import LANGUAGES, CHECKS
from guard.report import render
from guard.rules import inspect_file
from guard.service import History, run_worker
from scripts.make_demo import archive


class ScriptChecks(unittest.TestCase):
    def test_archive_policy_preserves_skips_and_notes_after_stripping_root(self):
        # Only locally constructed fixtures enter the unit-level parser.
        rows = {"root/a.md": "readme", "root/b.py": "eval(value)",
                "root/big.py": "x" * (512 * 1024 + 1), "root/bad.py": b"\0",
                "root/.git/hidden.py": "eval(value)", "root/c.py": "DEBUG = 1"}
        result = assess(archive(rows), True, {"KEY-01", "TOK-01"})
        self.assertEqual(result["coverage"]["a.md"], [])
        self.assertEqual(result["skipped"], 1)
        self.assertEqual(set(result["findings"]), {"b.py|PY-01"})
        self.assertEqual({p for p, _ in result["notes"]}, {"a.md", "big.py", "bad.py"})
        for rows in ({"../escape.py": ""}, {"same.py": "", "SAME.py": ""},
                     {"big.py": b"x" * (4 * 1024 * 1024 + 1)}):
            with self.assertRaises(ValueError):
                assess(archive(rows))

    @unittest.skipUnless(LANGUAGES, "install requirements.lock for script parsing")
    def test_checks_follow_syntax_and_keep_line_numbers(self):
        source = """// eval(input)
const f = new Function("n", expression)
globalThis.eval(input)
element.innerHTML = `Hello ${text}`
const opts = {"rejectUnauthorized": false}
const example = 'element.outerHTML = data'
window.eval("constant")
element.innerHTML = `constant`
other.eval(input)
const unused = new Function
"""
        covered, hits, warnings = inspect_file("example.mjs", source.replace("\n", "\r"))
        self.assertFalse(warnings)
        self.assertTrue(CHECKS.issubset(covered))
        self.assertEqual(hits["JS-01"]["lines"], [2, 3])
        self.assertEqual(hits["DOM-01"]["lines"], [4])
        self.assertEqual(hits["TLS-02"]["lines"], [5])
        self.assertTrue(inspect_file("bad.ts", "const bad: =")[2])

    @unittest.skipUnless(LANGUAGES, "install requirements.lock for script parsing")
    def test_real_worker_rechecks_tsx_only_after_a_complete_parse(self):
        with tempfile.TemporaryDirectory() as root:
            history = History(Path(root) / "review.db")
            def upload(code):
                return history.save("test", run_worker(archive({"screen.tsx": code})))
            key = "screen.tsx|DOM-01"
            first = upload("const component = <p/>; const e: Element = x; e.outerHTML = privateValue")
            self.assertEqual(first["groups"][key]["state"], "new")
            self.assertNotIn("privateValue", str(first))
            self.assertEqual(upload("const broken =")["groups"][key]["state"], "unverified")
            self.assertEqual(upload("e.textContent = text")["groups"][key]["state"], "cleared")

    def test_missing_optional_parser_preserves_only_secret_checks(self):
        with patch("guard.javascript.LANGUAGES", {}):
            covered, hits, warnings = inspect_file("ui.ts", "button.innerHTML = value")
        self.assertEqual(covered, ["KEY-01", "TOK-01"])
        self.assertFalse(hits)
        self.assertTrue(warnings)

    def test_disabled_rule_loses_coverage_and_identical_rescan_records_policy(self):
        raw = archive({"f.py": "eval(value)"})
        with tempfile.TemporaryDirectory() as root:
            history = History(Path(root) / "review.db")
            first = history.save("test", run_worker(raw))
            with patch.dict(os.environ, RZ_GUARD_DISABLED_RULES="PY-01, TLS-01"):
                changed = history.save("test", run_worker(raw))
                self.assertNotEqual(first["id"], changed["id"])
                self.assertEqual(changed["groups"]["f.py|PY-01"]["state"], "unverified")
                self.assertNotIn("PY-01", changed["coverage"]["f.py"])
                for fmt in ("sarif", "html"):
                    self.assertIn("Disabled rules", render(changed, fmt))
            with patch.dict(os.environ, RZ_GUARD_DISABLED_RULES="typo"):
                self.assertRaises(ValueError, run_worker, raw)
