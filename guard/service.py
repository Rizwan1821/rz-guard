import json
import os
import re
import sqlite3
import subprocess
import sys
from contextlib import closing
from pathlib import Path
from .archive import MAX_ARCHIVE
from .rules import RULES, REFERENCES

ROOT = Path(__file__).resolve().parents[1]
MIGRATION = ROOT / "migrations" / "001_history.sql"

def run_worker(raw, strip=False):
    if len(raw) > MAX_ARCHIVE:
        raise ValueError("Archive exceeds 8 MiB.")
    disabled = {item.strip() for item in os.getenv("RZ_GUARD_DISABLED_RULES", "").split(",") if item.strip()}
    if disabled - RULES.keys() or disabled == RULES.keys():
        raise ValueError("RZ_GUARD_DISABLED_RULES must name known rule IDs and leave at least one active.")
    # -I prevents user site packages and PYTHONPATH from influencing the worker.
    bootstrap = "import sys,runpy;sys.path.insert(0,sys.argv.pop(1));runpy.run_module('guard.worker',run_name='__main__')"
    try:
        proc = subprocess.run([sys.executable, "-IB", "-c", bootstrap, str(ROOT), "strip" if strip else "keep"],
                              input=raw, capture_output=True, timeout=8, cwd=ROOT,
                              env={"PATH": os.defpath, "RZ_GUARD_DISABLED_RULES": ",".join(sorted(disabled))})
    except subprocess.TimeoutExpired as exc:
        raise ValueError("Analysis exceeded the worker time limit.") from exc
    try:
        result = json.loads(proc.stdout)
    except (ValueError, UnicodeError) as exc:
        raise ValueError("Worker failed. Check Linux, libseccomp2 and resource limits.") from exc
    if proc.returncode:
        raise ValueError(result.get("error", "Worker failed."))
    return result

def reconcile(previous, scan):
    current = {}
    for key, finding in scan["findings"].items():
        old = previous.get(key)
        state = "new" if not old else "returned" if old["state"] == "cleared" else "observed"
        current[key] = dict(finding, state=state)
    for key, old in previous.items():
        if key in current:
            continue
        covered = old["rule"] in scan["coverage"].get(old["path"], [])
        current[key] = dict(old, state="cleared" if covered else "unverified", count=0, lines=[])
    return current

def project_name(value):
    if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,47}", value or ""):
        raise ValueError("Use a project name of 1–48 letters, numbers, dots, dashes or underscores.")
    return value

class History:
    def __init__(self, path):
        path = Path(path)
        path.parent.mkdir(parents=True, exist_ok=True)
        self.path = path
        with closing(self.connect()) as db:
            db.executescript(MIGRATION.read_text())
    def connect(self):
        return sqlite3.connect(self.path, timeout=10)
    def save(self, name, scan):
        project_name(name)
        with closing(self.connect()) as db, db:
            db.execute("BEGIN IMMEDIATE")
            row = db.execute("SELECT body FROM scans WHERE project=? ORDER BY id DESC LIMIT 1", (name,)).fetchone()
            latest = json.loads(row[0]) if row else {}
            # An immediate retry of identical bytes is idempotent. Historical A/B/A is a new scan.
            if all(latest.get(key) == scan.get(key) for key in ("digest", "coverage", "engine", "disabled", "notes")):
                return self.latest(name, db)
            scan = dict(scan, groups=reconcile(latest.get("groups", {}), scan))
            if len(scan["groups"]) > 3000:
                raise ValueError("Project exceeds 3,000 tracked groups. Start a fresh project key.")
            scan["rulebook"] = {rule: dict(severity=meta[0], title=meta[1], evidence=meta[2], remediation=meta[3], reference=REFERENCES.get(rule)) for rule, meta in RULES.items()}
            del scan["findings"]
            db.execute("INSERT INTO scans(project,body) VALUES(?,?)", (name, json.dumps(scan)))
            return self.latest(name, db)
    def latest(self, name, db):
        row = db.execute("SELECT id, project, created, body FROM scans WHERE project=? ORDER BY id DESC LIMIT 1", (name,)).fetchone()
        return self.decode(row)
    @staticmethod
    def decode(row):
        return None if not row else dict(json.loads(row[3]), id=row[0], project=row[1], created=row[2])
    def get(self, scan_id):
        with closing(self.connect()) as db:
            return self.decode(db.execute("SELECT id,project,created,body FROM scans WHERE id=?", (scan_id,)).fetchone())
    def list(self, offset=0):
        with closing(self.connect()) as db:
            return [dict(id=i, project=p, created=c) for i,p,c in db.execute(
                "SELECT id,project,created FROM scans ORDER BY id DESC LIMIT 50 OFFSET ?", (offset,))]
