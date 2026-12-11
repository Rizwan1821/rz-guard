import argparse
import json
import os
import sqlite3
import sys
from pathlib import Path
from .archive import MAX_ARCHIVE
from .report import FORMATS, render
from .rules import RULES
from .service import History, project_name, run_worker
from .web import server

def main():
    root = argparse.ArgumentParser(prog="python -m guard", description="Assess an authorized source ZIP locally.")
    root.add_argument("--db", default=os.environ.get("RZ_GUARD_DB", str(Path.home()/".local"/"share"/"rz-guard"/"history.sqlite3")))
    sub = root.add_subparsers(dest="cmd", required=True)
    web = sub.add_parser("desk", help="Launch the private browser workspace")
    web.add_argument("--port", type=int, default=8781)
    scan = sub.add_parser("scan", help="Scan a snapshot and record verification history")
    scan.add_argument("archive", type=Path)
    scan.add_argument("--project", required=True)
    scan.add_argument("--strip-root", action="store_true", help="Remove one enclosing ZIP directory (GitHub downloads)")
    scan.add_argument("--json", action="store_true")
    scan.add_argument("--fail-on", choices=["critical","high","medium"])
    sub.add_parser("history")
    show = sub.add_parser("export")
    show.add_argument("id", type=int)
    show.add_argument("--format", choices=FORMATS, default="json")
    opts = root.parse_args()
    try:
        os.umask(0o077)
        db = History(opts.db)
        if opts.cmd == "desk":
            with server(db, opts.port) as http:
                print(f"Open http://127.0.0.1:{http.server_port}/#{http.token}", flush=True)
                http.serve_forever()
        elif opts.cmd == "history":
            print(json.dumps(db.list(), indent=2))
        elif opts.cmd == "export":
            result = db.get(opts.id)
            if not result:
                raise ValueError("No scan has that ID.")
            print(render(result, opts.format))
        else:
            name = project_name(opts.project)
            with opts.archive.open("rb") as f:
                raw = f.read(MAX_ARCHIVE+1)
            result = db.save(name, run_worker(raw, opts.strip_root))
            if opts.json:
                print(json.dumps(result, indent=2))
            else:
                if result.get("disabled"):
                    print("Disabled rules: " + ", ".join(result["disabled"]))
                print(f"RZ GUARD  /  {name}  /  scan {result['id']}\n{len(result['coverage'])} files examined; {len(result['notes'])} coverage notes; {result['skipped']} skipped.")
                for item in result["groups"].values():
                    print(f"{item['state']:10} {item['rule']:7} {item['path']}  {item['lines']}")
            ranks = {"critical": 3, "high": 2, "medium": 1}
            if opts.fail_on:
                if result["notes"] or not result["coverage"] or any(v["state"] == "unverified" for v in result["groups"].values()):
                    return 3
                if any(v["count"] and ranks[RULES[v["rule"]][0].lower()] >= ranks[opts.fail_on] for v in result["groups"].values()):
                    return 1
    except KeyboardInterrupt:
        if opts.cmd == "desk":
            return 0
        print("RZ Guard: interrupted.", file=sys.stderr)
        return 130
    except (ValueError, OSError, sqlite3.Error) as exc:
        print(f"RZ Guard: {exc}", file=sys.stderr)
        return 2
    return 0

if __name__ == "__main__":
    raise SystemExit(main())
