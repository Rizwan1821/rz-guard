"""Portable reports from a saved assessment. Source archives are never reopened."""
import hashlib
from html import escape
import json
from urllib.parse import quote

FORMATS = {"json": "application/json", "sarif": "application/sarif+json", "html": "text/html; charset=utf-8"}


def saved_rules(scan):
    book = dict(scan.get("rulebook", {}))
    for group in scan["groups"].values():
        rid = group["rule"]
        if rid not in book:
            book[rid] = dict(title=rid, severity="Unrecorded", evidence="This saved scan has no rule description.",
                             remediation="Consult the rule in the recorded engine version.")
    return book


def sarif(scan):
    book = saved_rules(scan)
    rules = []
    for rid, rule in sorted(book.items()):
        entry = dict(id=rid, shortDescription={"text": rule["title"]},
                     fullDescription={"text": rule["evidence"]}, help={"text": rule["remediation"]})
        if rule.get("reference"):
            entry["helpUri"] = rule["reference"]
        rules.append(entry)
    results, cleared = [], []
    warnings = [{"level": "warning", "message": {"text": f"{path}: {note}"}} for path, note in scan["notes"]]
    if scan.get("disabled"):
        warnings.append({"level": "note", "message": {"text": "Disabled rules: " + ", ".join(scan["disabled"])}})
    for group in scan["groups"].values():
        rid, path, state = group["rule"], group["path"], group["state"]
        if state == "cleared":
            cleared.append({"ruleId": rid, "path": path})
            continue
        rule = book[rid]
        place = {"artifactLocation": {"uri": quote(path, safe="/")}}
        if group["lines"]:
            place["region"] = {"startLine": group["lines"][0]}
        unavailable = state == "unverified"
        explanation = "Previous finding could not be rechecked on this path." if unavailable else rule["evidence"]
        fingerprint = hashlib.sha256(f"{rid}\0{path}".encode()).hexdigest()
        result = {"ruleId": rid, "kind": "review" if unavailable else "fail",
                  "level": "error" if not unavailable and rule["severity"] in ("High", "Critical") else "warning",
                  "message": {"text": explanation}, "locations": [{"physicalLocation": place}],
                  "partialFingerprints": {"rulePath/v1": fingerprint},
                  "properties": {"lifecycle": state, "count": group["count"], "sampledLines": group["lines"]}}
        results.append(result)
        if unavailable:
            warnings.append({"level": "warning", "message": {"text": f"{path}: {rid} remains unverified."}})
    if not scan["coverage"]:
        warnings.append({"level": "warning", "message": {"text": "No supported files were assessed."}})
    if scan["skipped"]:
        warnings.append({"level": "note", "message": {"text": f"{scan['skipped']} unsupported or excluded files."}})
    run = {"tool": {"driver": {"name": "RZ Guard", "version": scan["engine"], "rules": rules}},
           "automationDetails": {"id": scan["project"] + "/"},
           "results": results, "invocations": [{"executionSuccessful": True, "toolExecutionNotifications": warnings}],
           "properties": {"scanId": scan["id"], "archiveSha256": scan["digest"], "clearedGroups": cleared}}
    return {"version": "2.1.0", "$schema": "https://json.schemastore.org/sarif-2.1.0.json", "runs": [run]}


def html(scan):
    body = []
    book = saved_rules(scan)
    for group in scan["groups"].values():
        rule = book[group["rule"]]
        cells = (group["rule"] + " · " + rule["title"], group["path"], group["state"], rule["severity"],
                 "Not checked" if group["state"] == "unverified" else str(group["count"]),
                 ", ".join(map(str, group["lines"])) or "—", rule["remediation"])
        body.append("<tr>" + "".join("<td>" + escape(v) + "</td>" for v in cells) + "</tr>")
    notes = "".join("<li>" + escape(path + " — " + message) + "</li>" for path, message in scan["notes"])
    if scan.get("disabled"):
        notes += "<li>Disabled rules: " + escape(", ".join(scan["disabled"])) + "</li>"
    title = escape(f"{scan['project']} / assessment {scan['id']}")
    return f"""<!doctype html><html lang="en"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'">
<title>RZ Guard · {title}</title><style>body{{font:1rem/1.5 system-ui;margin:2rem auto;max-width:76rem;padding:0 1rem;color:#202632}}
section{{overflow:auto}}section:focus-visible{{outline:3px solid currentColor;outline-offset:3px}}table{{border-collapse:collapse}}td,th{{padding:.6rem;text-align:left;border-bottom:1px solid #bbb;vertical-align:top}}
code{{overflow-wrap:anywhere}}</style><main><h1>{title}</h1><p>RZ Guard · {escape(scan['created'])}</p>
<p>Archive SHA-256 <code>{escape(scan['digest'])}</code></p><h2 id="findings">Findings and verification history</h2>
<p>The Matches column gives the total for each rule and file. Line numbers are a sample of up to 12 matches.</p>
<section tabindex="0" aria-labelledby="findings"><table aria-labelledby="findings"><thead><tr><th scope="col">Rule</th><th scope="col">Path</th><th scope="col">State</th><th scope="col">Severity</th><th scope="col">Matches</th><th scope="col">Sampled lines</th><th scope="col">Remediation</th></tr></thead>
<tbody>{''.join(body)}</tbody></table></section>{'' if body else '<p>No finding groups recorded.</p>'}
<h2>Assessment coverage</h2><p>Files examined: {len(scan['coverage'])}. Excluded or unsupported: {scan['skipped']}.
A cleared group was rechecked on the same path. An unverified group still needs review.</p>
<ul>{notes}</ul></main></html>"""


def render(scan, format_name):
    if format_name == "html":
        return html(scan)
    if format_name == "sarif":
        return json.dumps(sarif(scan), indent=2)
    if format_name == "json":
        return json.dumps(scan, indent=2)
    raise ValueError("Unknown report format.")
