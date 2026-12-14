import io
import json
import os
import socket
import sqlite3
import stat
import subprocess
import sys
import tempfile
import threading
import unittest
import warnings
import zipfile
from concurrent.futures import ThreadPoolExecutor
from http.client import HTTPConnection
from pathlib import Path
from guard.archive import assess, MAX_ARCHIVE
from guard.rules import inspect_file
from guard.service import History, run_worker, reconcile
from guard.web import server
from scripts.make_demo import archive, snapshots

class Analysis(unittest.TestCase):
    def test_advisory_authentication_is_optional_and_does_not_follow_redirects(self):
        from scripts.verify_advisories import advisory_request
        from unittest.mock import patch
        from urllib.request import HTTPRedirectHandler
        advisory = "GHSA-pq67-6m6q-mj2v"
        with patch.dict(os.environ, {}, clear=True):
            self.assertFalse(advisory_request(advisory).has_header("Authorization"))
            os.environ["GUARD_ADVISORY_TOKEN"] = "fixture"
            request = advisory_request(advisory)
            self.assertEqual(request.get_header("Authorization"), "Bearer fixture")
            redirected = HTTPRedirectHandler().redirect_request(
                request, None, 302, "Found", {}, "https://example.org/elsewhere")
            self.assertFalse(redirected.has_header("Authorization"))
            with self.assertRaises(ValueError):
                advisory_request(advisory + "/other")

    def test_advisory_drift_blocks_verification(self):
        from scripts.verify_advisories import verify
        item = {"package": {"ecosystem": "pip", "name": "urllib3"},
                "vulnerable_version_range": "< 2.5.0", "first_patched_version": "2.5.0"}
        record = dict(ghsa_id="GHSA-pq67-6m6q-mj2v", type="reviewed", withdrawn_at=None,
                      severity="medium", vulnerabilities=[item])
        verify("urllib3", record)
        for change in ({"withdrawn_at": "today"}, {"type": "unreviewed"}, {"severity":"high"},
                       {"vulnerabilities": []}, {"vulnerabilities": [item, item]},
                       {"vulnerabilities": [dict(item, vulnerable_version_range="<= 2.5.0")]}):
            self.assertRaises(ValueError, verify, "urllib3", dict(record, **change))

    def test_credential_flow_on_labelled_sources_and_sinks(self):
        from scripts.evaluate_flow import evaluate
        metrics = evaluate()
        self.assertEqual(metrics["samples"], metrics["tp"] + metrics["tn"] + metrics["fp"] + metrics["fn"])
        self.assertEqual(metrics["fp"], 0)
        self.assertGreaterEqual(metrics["recall"], 0.9)

    def test_flow_line_evidence_and_reassignment(self):
        source = ('import os, logging\nfrom getpass import getpass as prompt\n'
                  'if use_env:\n    value = os.environ["APP_PASSWORD"]\nelse:\n    value = prompt()\n'
                  'copy = "{}".format(value)\nlogging.info(f"configured {copy}")\n'
                  'value = "masked"\nprint(value)\n')
        covered, matches, notes = inspect_file("flow.py", source)
        self.assertIn("FLOW-01", covered)
        self.assertEqual(matches["FLOW-01"], {"lines": [8], "count": 1})
        self.assertFalse(notes)
        unhandled = source + "with stream:\n    print(copy)\n"
        covered, matches, notes = inspect_file("flow.py", unhandled)
        self.assertNotIn("FLOW-01", covered)
        self.assertEqual(matches["FLOW-01"]["lines"], [8])
        self.assertTrue(notes)

    def test_all_labelled_positive_and_negative_pairs(self):
        cases = [
            ("a.py","eval(value)","str(value)","PY-01"),
            ("a.py","import requests as rq\nrq.get(url,verify=False)","import requests as rq\nrq.get(url,verify=True)","TLS-01"),
            ("settings.py","DEBUG=True","DEBUG=False","CFG-01"),
            ("a.env","-----BEGIN "+"PRIVATE KEY-----","-----BEGIN PUBLIC KEY-----","KEY-01"),
            ("a.env","ghp_"+"A"*36,"prefix_short","TOK-01"),
            ("requirements.txt","requests==2.32.3","requests==2.32.4","DEP-01"),
            ("requirements.txt","PyYAML==5.3.1","PyYAML==5.4.0","DEP-02"),
            ("requirements.txt","urllib3==2.4","urllib3==2.5.0","DEP-03")]
        for path,bad,ok,rule in cases:
            with self.subTest(rule=rule):
                self.assertEqual(set(inspect_file(path,bad)[1]),{rule})
                self.assertFalse(inspect_file(path,ok)[1])
    def test_credential_redaction(self):
        sample = "ghp_"+"B"*36
        result=run_worker(archive({"config.env":"value="+sample}))
        self.assertNotIn(sample,json.dumps(result))
        self.assertIn("config.env|TOK-01",result["findings"])
    def test_uncovered_sources(self):
        scan=run_worker(archive({"s.py":"def ???","blob.py":b"\xff","a.bin":"x","cache.txt":b"x"*524289}))
        self.assertEqual(len(scan["notes"]),3)
        self.assertEqual(scan["skipped"],1)
        self.assertNotIn("PY-01",scan["coverage"]["s.py"])
    def test_unknown_pin_syntax(self):
        for line in ("requests>=2","-r extras.txt","requests==2.32.4rc1","PyYAML==5.4; os_name=='posix'"):
            self.assertNotIn("DEP-01", inspect_file("requirements.txt",line)[0])
    def test_requests_import_alias(self):
        self.assertIn("TLS-01",inspect_file("a.py","from requests import get as fetch\nfetch(url,verify=False)")[1])
        self.assertFalse(inspect_file("a.py","other.get(url,verify=False)")[1])
    def test_limits_and_paths(self):
        for key in ("../a.py","/root.py","a\\b.py","a//b.py","a/./x"):
            with self.subTest(key=key), self.assertRaises(ValueError):
                run_worker(archive({key:"pass"}))
        with self.assertRaises(ValueError):run_worker(b"x"*(MAX_ARCHIVE+1))
        with self.assertRaises(ValueError):run_worker(b"invalid")
    def test_wrapped_and_duplicate(self):
        self.assertIn("app.py",run_worker(archive({"repo-main/app.py":"pass"}),True)["coverage"])
        for files in ({"a/app.py":"pass","b/file.py":"pass"},{"app.py":"pass"}):
            with self.assertRaises(ValueError):run_worker(archive(files),True)
        with self.assertRaises(ValueError):run_worker(archive({"App.py":"pass","app.py":"pass"}))
    def test_symlink_and_max_count(self):
        data=io.BytesIO()
        with zipfile.ZipFile(data,"w") as z:
            info=zipfile.ZipInfo("link.py")
            info.external_attr=(stat.S_IFLNK|0o777)<<16
            z.writestr(info,"elsewhere")
        with self.assertRaises(ValueError):run_worker(data.getvalue())
        with self.assertRaises(ValueError):run_worker(archive({f"{i}.txt":"" for i in range(1501)}))
    def test_token_shaped_filename_rejected(self):
        with self.assertRaises(ValueError):run_worker(archive({"ghp_"+"A"*36+".py":"pass"}))
    def test_filesize_limit(self):
        with self.assertRaises(ValueError):run_worker(archive({"a.txt":b"x"*(4*1024*1024+1)}))
    def test_worker_permissions(self):
        proc=subprocess.run([sys.executable,"-m","guard.worker","probe"],capture_output=True)
        self.assertEqual(json.loads(proc.stdout),{"denied":3})
    def test_input_never_executes(self):
        self.assertIn("module.py",run_worker(archive({"module.py":"raise RuntimeError('do not execute')"}))["coverage"])

class Journal(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.history=History(Path(self.tmp.name)/"history.sqlite3")
    def save(self, files, project="demo"):
        return self.history.save(project,run_worker(archive(files)))
    def test_demo_lifecycle(self):
        baseline, revision = snapshots()
        self.assertEqual(len(self.save(baseline)["groups"]),5)
        states=[g["state"] for g in self.save(revision)["groups"].values()]
        self.assertEqual(states.count("cleared"),4)
        self.assertEqual(states.count("unverified"),1)
    def test_line_shift_then_reopen(self):
        for value,state in [("eval(x)","new"),("\n\neval(x)","observed"),("pass","cleared"),("# more work\npass","cleared"),("eval(x)","returned")]:
            self.assertEqual(self.save({"a.py":value})["groups"]["a.py|PY-01"]["state"],state)
    def test_missing_then_reappears(self):
        self.save({"a.py":"eval(x)"})
        for files in ({"b.py":"pass"},{"a.py":"def ?"},{"a.py":b"\xff"}):
            self.assertEqual(self.save(files)["groups"]["a.py|PY-01"]["state"],"unverified")
        self.assertEqual(self.save({"a.py":"pass"})["groups"]["a.py|PY-01"]["state"],"cleared")
    def test_projects_separate(self):
        self.save({"a.py":"eval(x)"},"first")
        self.assertFalse(self.save({"a.py":"pass"},"second")["groups"])
    def test_identical_concurrent_retry(self):
        scan=run_worker(archive({"a.py":"pass"}))
        with ThreadPoolExecutor(4) as pool:ids=list(pool.map(lambda _:self.history.save("same",scan)["id"],range(4)))
        self.assertEqual(len(set(ids)),1)
    def test_invalid_key_preserves_database(self):
        with self.assertRaises(ValueError):self.save({"a.py":"pass"},"bad/key")
        self.assertFalse(self.history.list())
    def test_failed_archive_preserves_history(self):
        self.save({"a.py":"pass"})
        with self.assertRaises(ValueError):self.history.save("demo",run_worker(b"no"))
        self.assertEqual(len(self.history.list()),1)

    def test_partial_control_flow_cannot_clear_existing_credentials_finding(self):
        src = 'import os\nvalue=os.getenv("API_KEY")\nprint(value)'
        first = self.save({"config.py": src})
        self.assertEqual(first["groups"]["config.py|FLOW-01"]["state"], "new")
        partial = self.save({"config.py": 'for row in rows:\n    print(row)'})
        self.assertNotIn("FLOW-01", partial["coverage"]["config.py"])
        self.assertEqual(partial["groups"]["config.py|FLOW-01"]["state"], "unverified")
        cleared = self.save({"config.py": 'print("configured")'})
        self.assertEqual(cleared["groups"]["config.py|FLOW-01"]["state"], "cleared")

class DeskApi(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.http=server(History(Path(self.tmp.name)/"db"),0)
        t=threading.Thread(target=self.http.serve_forever,daemon=True)
        t.start()
        self.addCleanup(self.http.server_close)
        self.addCleanup(self.http.shutdown)
    def request(self, method, path, body=None, **headers):
        conn=HTTPConnection("127.0.0.1",self.http.server_port,timeout=4)
        try:
            conn.request(method,path,body,headers)
            res=conn.getresponse()
            return res.status,res.read()
        finally:conn.close()
    def test_session_and_origin(self):
        self.assertEqual(self.request("GET","/")[0],200)
        self.assertEqual(self.request("GET","/api/scans")[0],401)
        self.assertEqual(self.request("GET","/",Host="other.local")[0],403)
        self.assertEqual(self.request("GET","/api/scans",Origin="https://other.test",Authorization="Bearer "+self.http.token)[0],403)
    def test_roundtrip_upload_and_export(self):
        headers={"Authorization":"Bearer "+self.http.token,"Content-Type":"application/zip","X-Project":"demo"}
        status,body=self.request("POST","/api/scans",archive(snapshots()[0]),**headers)
        self.assertEqual(status,201)
        scan=json.loads(body)
        self.assertEqual(len(scan["groups"]),5)
        self.assertEqual(json.loads(self.request("GET",f"/api/scans/{scan['id']}",**headers)[1]),scan)
        self.assertEqual(self.request("POST","/api/scans",b"broken",**headers)[0],400)
    def test_invalid_offsets_and_missing_scans(self):
        headers={"Authorization":"Bearer "+self.http.token}
        self.assertEqual(self.request("GET","/api/scans?offset=oops",**headers)[0],400)
        self.assertEqual(self.request("GET","/api/scans/991",**headers)[0],404)

    def test_export_permissions_formats_and_coverage_loss(self):
        headers = {"Authorization": "Bearer " + self.http.token, "Content-Type": "application/zip", "X-Project": "demo"}
        before, after = snapshots()
        self.request("POST", "/api/scans", archive(before), **headers)
        status, raw = self.request("POST", "/api/scans", archive(after), **headers)
        self.assertEqual(status, 201)
        path = f"/api/scans/{json.loads(raw)['id']}/export"
        self.assertEqual(self.request("GET", path + "?format=html")[0], 401)
        self.assertEqual(self.request("GET", path + "?format=unknown", **headers)[0], 400)
        self.assertEqual(json.loads(self.request("GET", path, **headers)[1]), json.loads(raw))
        sarif = json.loads(self.request("GET", path + "?format=sarif", **headers)[1])
        self.assertEqual(sarif["version"], "2.1.0")
        run = sarif["runs"][0]
        self.assertEqual(len(run["properties"]["clearedGroups"]), 4)
        self.assertEqual([result["kind"] for result in run["results"]], ["review"])
        self.assertNotIn("region", run["results"][0]["locations"][0]["physicalLocation"])
        self.assertTrue(run["invocations"][0]["toolExecutionNotifications"])
        self.assertIn(b"unverified", self.request("GET", path + "?format=html", **headers)[1])

    def test_html_separates_match_totals_from_line_samples(self):
        from guard.report import render
        scan = self.http.history.save("many", run_worker(archive({"many.py": "eval(value)\n" * 15})))
        group = next(iter(scan["groups"].values()))
        self.assertEqual((group["count"], len(group["lines"])), (15, 12))
        report = render(scan, "html")
        self.assertIn('<th scope="col">Matches</th>', report)
        self.assertIn('<td>15</td><td>1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12</td>', report)
        self.assertIn('tabindex="0"', report)
        group.update(state="unverified", lines=[], count=0)
        self.assertIn("<td>Not checked</td>", render(scan, "html"))

    def test_portable_reports_escape_paths_and_keep_fingerprints_stable(self):
        from guard.report import render, sarif
        history = self.http.history
        def save(source):
            return history.save("demo", run_worker(archive({"with space.py": source})))
        original = save("eval(value)")
        revised = save("\n\neval(value)")
        first, second = (sarif(scan)["runs"][0]["results"][0] for scan in (original, revised))
        self.assertEqual(first["partialFingerprints"], second["partialFingerprints"])
        place = second["locations"][0]["physicalLocation"]
        self.assertEqual((place["artifactLocation"]["uri"], place["region"]["startLine"]), ("with%20space.py", 3))
        revised["notes"].append(["<synthetic>", "quote & markup"])
        self.assertIn("&lt;synthetic&gt; — quote &amp; markup", render(revised, "html"))
        del revised["rulebook"]
        self.assertIn("recorded engine version", render(revised, "html"))
        self.assertEqual(sarif(revised)["runs"][0]["results"][0]["level"], "warning")

if __name__=="__main__":unittest.main()
