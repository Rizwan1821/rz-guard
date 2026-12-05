"""Each evidence line is fixed product text. No uploaded source leaves the worker."""
import ast
import re
from pathlib import PurePosixPath
from .credential_flow import credential_output
from .javascript import CHECKS, EXTENSIONS, inspect_script

RULES = {
    "JS-01": ("High", "Dynamic script evaluation", "A direct eval or Function expression receives a nonliteral argument.", "Trace its source and replace dynamic evaluation with explicit dispatch or structured parsing."),
    "DOM-01": ("Medium", "Dynamic HTML assignment", "A nonliteral value is assigned to innerHTML or outerHTML.", "Trace the value. Use textContent for plain text or a maintained HTML sanitizer for intentional markup."),
    "TLS-02": ("High", "Certificate rejection disabled", "An object has a rejectUnauthorized property set to false.", "Check whether the object configures a TLS client. Restore certificate validation and configure trusted roots."),
    "FLOW-01": ("High", "Credential reaches diagnostic output", "A recognized credential source reaches print or a standard logging call through local assignments.", "Remove the sensitive value from output. Review access to existing logs and rotate any exposed credential."),
    "PY-01": ("High", "Dynamic Python execution", "A direct eval or exec call can treat data as Python instructions.", "Replace expression evaluation with a constrained data parser. Check the file again after editing."),
    "TLS-01": ("High", "TLS verification disabled", "A Requests HTTP call explicitly passes verify=False.", "Restore certificate validation. If the service uses a private CA, supply its trusted CA bundle."),
    "CFG-01": ("Medium", "Django debug enabled", "A settings.py module assigns the literal True to DEBUG.", "Move debug mode behind an explicit development setting and review the production configuration."),
    "KEY-01": ("High", "Private key header", "A private key header occurs in a supported text file. Its contents are withheld.", "If this is a real key, revoke or rotate it and remove it from tracked files and history. A clean rescan cannot verify rotation."),
    "TOK-01": ("High", "GitHub credential candidate", "Text matches a supported GitHub token shape. Its value is withheld.", "Review locally, revoke confirmed tokens, and use a secret store. Token validity is never tested."),
    "DEP-01": ("Medium", "Requests pin matches an advisory", "A numeric Requests pin predates the fix for GHSA-9hjg-9r4m-mvj7.", "Review the advisory and upgrade to a compatible patched release, at least 2.32.4 for this advisory."),
    "DEP-02": ("Critical", "PyYAML pin matches an advisory", "A numeric PyYAML pin predates the fix for GHSA-8q59-q68h-6hv4.", "Review the advisory and upgrade to a compatible patched release, at least 5.4 for this advisory."),
    "DEP-03": ("Medium", "urllib3 pin matches an advisory", "A numeric urllib3 pin predates the PoolManager redirect-handling fix in GHSA-pq67-6m6q-mj2v.", "Review redirect handling and upgrade to a compatible patched release, at least 2.5.0 for this advisory."),
}
REFERENCES = {"DEP-01": "https://github.com/advisories/GHSA-9hjg-9r4m-mvj7",
              "DEP-02": "https://github.com/advisories/GHSA-8q59-q68h-6hv4",
              "DEP-03": "https://github.com/advisories/GHSA-pq67-6m6q-mj2v"}
TOKEN = re.compile(r"\b(?:gh[pousr]_[A-Za-z0-9]{36,255}|github_pat_[A-Za-z0-9_]{50,255})\b")
PRIVATE = re.compile(r"-----BEGIN (?:[A-Z0-9]+ )*PRIVATE KEY-----")
PINS = {"requests": ("DEP-01", (2, 32, 4)), "pyyaml": ("DEP-02", (5, 4, 0)),
        "urllib3": ("DEP-03", (2, 5, 0))}
TEXT_EXT = {".py", ".txt", ".md", ".json", ".yaml", ".yml", ".toml", ".ini", ".env",
            ".cfg", ".sh", ".pem", ".key", ".conf", ".properties"} | set(EXTENSIONS)
METHODS = {"get", "post", "put", "patch", "head", "delete", "options", "request"}

def supported(path):
    p = PurePosixPath(path)
    return p.suffix.lower() in TEXT_EXT or p.name == "Dockerfile" or p.name.startswith(".env")

def inspect_file(path, body):
    """Coverage is a set of rule IDs actually evaluated for the whole file."""
    lines = {}
    covered = {"KEY-01", "TOK-01"}
    notices = []
    def hit(rule, number):
        item = lines.setdefault(rule, {"count": 0, "lines": []})
        item["count"] += 1
        if len(item["lines"]) < 12:
            item["lines"].append(number)

    for number, line in enumerate(body.splitlines(), 1):
        if PRIVATE.search(line):
            hit("KEY-01", number)
        if TOKEN.search(line):
            hit("TOK-01", number)
    name = PurePosixPath(path).name
    language = EXTENSIONS.get(PurePosixPath(path).suffix.lower())
    if language:
        notice = inspect_script(language, body, hit)
        if notice:
            notices.append(notice)
        else:
            covered.update(CHECKS)
    if name.endswith(".py"):
        try:
            tree = ast.parse(body)
        except (SyntaxError, ValueError, RecursionError):
            notices.append("Python syntax could not be analysed")
        else:
            covered.update(("PY-01", "TLS-01"))
            flow_hits, flow_complete = credential_output(tree)
            for number in flow_hits:
                hit("FLOW-01", number)
            if flow_complete:
                covered.add("FLOW-01")
            else:
                notices.append("Credential-flow rule has incomplete control-flow or assignment coverage")
            if name == "settings.py":
                covered.add("CFG-01")
            requests_names = set()
            request_methods = set()
            nodes = list(ast.walk(tree))
            for node in nodes:
                if isinstance(node, ast.Import):
                    requests_names.update(a.asname or a.name for a in node.names if a.name == "requests")
                if isinstance(node, ast.ImportFrom) and node.level == 0 and node.module == "requests":
                    request_methods.update(a.asname or a.name for a in node.names if a.name in METHODS)
            for node in nodes:
                if isinstance(node, ast.Call):
                    f = node.func
                    if isinstance(f, ast.Name) and f.id in {"eval", "exec"}:
                        hit("PY-01", node.lineno)
                    direct = isinstance(f, ast.Name) and f.id in request_methods
                    mod = (isinstance(f, ast.Attribute) and f.attr in METHODS and
                           isinstance(f.value, ast.Name) and f.value.id in requests_names)
                    if (direct or mod) and any(k.arg == "verify" and isinstance(k.value, ast.Constant)
                                              and k.value.value is False for k in node.keywords):
                        hit("TLS-01", node.lineno)
            if name == "settings.py":
                for node in tree.body:
                    if isinstance(node, (ast.Assign, ast.AnnAssign)) and isinstance(node.value, ast.Constant) and node.value.value is True:
                        targets = node.targets if isinstance(node, ast.Assign) else [node.target]
                        if any(isinstance(t, ast.Name) and t.id == "DEBUG" for t in targets):
                            hit("CFG-01", node.lineno)
    if name == "requirements.txt" or (name.startswith("requirements-") and name.endswith(".txt")):
        covered.update(rule for rule, _ in PINS.values())
        for number, line in enumerate(body.splitlines(), 1):
            spec = line.partition("#")[0].strip().lower()
            if not spec:
                continue
            match = re.fullmatch(r"([a-z0-9_.-]+)\s*==\s*(\d{1,6}(?:\.\d{1,6}){0,3})", spec)
            if match:
                package, version = match.groups()
                if package in PINS:
                    rule, fixed = PINS[package]
                    current = tuple(map(int, version.split(".")))
                    if (current + (0, 0, 0, 0))[:4] < fixed + (0,):
                        hit(rule, number)
            else:
                # Includes, ranges, markers and direct references may change effective pins.
                covered.difference_update(rule for rule, _ in PINS.values())
                if "Dependency manifest contains unsupported syntax" not in notices:
                    notices.append("Dependency manifest contains unsupported syntax")
    return sorted(covered), lines, notices
