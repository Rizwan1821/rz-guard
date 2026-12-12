# RZ Guard

Review a source snapshot, make a change, and find out which findings the next scan can actually verify. A deleted, renamed or unreadable file stays **unverified**. A finding clears only when its rule runs again on the same path and sees no match.

![Review desk after scanning both bundled source snapshots](screenshots/review-desk.png)

Read **Coverage lost** before treating a rescan as a fix. In the captured revision the parser disappeared, so RZ Guard retains the prior finding as unverified while four other groups clear on the original paths.

### Try the two-minute demonstration

Use Linux with Python 3.11+ and libseccomp2. On Windows, open PowerShell in this directory and run `wsl` to use an installed Ubuntu WSL2 distribution. See [setup and recovery](docs/deployment.md) for prerequisites and exact Windows commands.

```sh
python3 scripts/make_demo.py
python3 -m guard --db runtime/demo.sqlite3 desk
```

Open the full local address printed in the terminal. Use project key **campus-shop**, upload `runtime/demo/baseline.zip`, then `revision.zip` with the same key. The baseline has five finding groups. The revision clears four, while the removed parser remains unverified. Expand a row for evidence, affected lines and remediation. Use History to see the previous scan and Export JSON for a portable report.

### What it examines

The base installation checks Python credential flow into logs, dynamic evaluation, disabled Requests certificate verification, Django debug settings, two credential shapes and selected dependency pins. The desk and CLI share a disposable Linux worker, offline rules and SQLite history. Uploaded code is never executed.

### JavaScript and TypeScript

Install the optional, pinned Tree-sitter grammars in a virtual environment to scan JS, JSX, TS and TSX, including module variants. Start the desk or CLI from the same environment.

```sh
python3 -m venv .venv
. .venv/bin/activate
python -m pip install -r requirements.lock
python -m unittest discover -s tests -v
```

JS-01 checks direct dynamic evaluation and Function creation with nonliteral arguments. DOM-01 checks nonliteral innerHTML and outerHTML assignment. TLS-02 checks literal rejectUnauthorized options. These are syntax indicators. Shadowed names and sanitized values can trigger findings. Aliases and computed properties can escape detection. If the parser is missing or syntax is incomplete, the worker reports a coverage gap and still runs the credential checks.

### Rule policy

Set `RZ_GUARD_DISABLED_RULES` in the operator's environment before starting the desk or CLI. For example, `RZ_GUARD_DISABLED_RULES=CFG-01,DOM-01 python3 -m guard desk` excludes those rules from reported matches and coverage. Previous findings for those rules become unverified. The saved scan and reports disclose exclusions. An upload cannot change the policy. Invalid IDs stop the scan.

For a GitHub repository you are authorized to review, download a **Code → Download ZIP** snapshot using your own GitHub session and enable **Strip one enclosing folder**. Or create it from your trusted local checkout with `git archive --format=zip --output=source.zip HEAD` and leave stripping off. No GitHub app or remote credential is needed. The project key defines the comparison boundary. Choose separate keys for unrelated repositories or branches.

```sh
python3 -m guard scan source.zip --project sample --json --fail-on high
python3 -m guard history
python3 -m guard export 1 > assessment.json
python3 -m unittest discover -s tests -v
```

Exit codes: 0 success, 1 threshold met, 2 invocation/analysis failure, 3 incomplete assessment with a CI threshold, 130 interrupted scan, history or export. Ctrl+C closes the desk normally. Unsupported extensions are counted separately. A mixed-language repository can still pass the supported checks.

### Limitations

Rule-and-path groups deliberately combine repeated occurrences. Line samples stop at twelve. Files over 512 KiB, unsupported syntax and non-UTF-8 text lose relevant coverage. The ZIP parser accepts a restricted ASCII filename set. A cleared credential finding says nothing about revocation. The desk supports a single local operator.

Dependency checks cover one reviewed advisory each for Requests, PyYAML and urllib3 in exact numeric pins in `requirements.txt` and `requirements-*.txt`. New vulnerabilities, other packages and transitive dependencies are outside this catalogue. CI runs `python3 -m scripts.verify_advisories` on changes and weekly. It fetches the three public GitHub advisory IDs, checks withdrawal, severity, affected ranges and patch versions, and fails on drift for maintainer review. Scanning runs offline. The verifier never reads an uploaded manifest.

[Architecture](docs/architecture.md) · [Deployment](docs/deployment.md) · [Tests](docs/testing.md) · [Security reporting](SECURITY.md). MIT license. This project was developed with AI assistance. Synthetic fixtures contain no operational secrets.

The optional parsers are distributed separately under MIT licences. [Tree-sitter Python](https://github.com/tree-sitter/py-tree-sitter) · [JavaScript](https://github.com/tree-sitter/tree-sitter-javascript) · [TypeScript](https://github.com/tree-sitter/tree-sitter-typescript)

### Export an assessment

Select a saved scan in the desk, choose JSON, SARIF or HTML, and use **Export report**. The CLI uses the same renderer.

```sh
python3 -m guard --db runtime/demo.sqlite3 export 1 --format sarif > scan.sarif
python3 -m guard --db runtime/demo.sqlite3 export 1 --format html > scan.html
```

JSON preserves the saved assessment. HTML includes the finding history and remediation for offline review. SARIF 2.1.0 emits one result per rule and path, including a stable fingerprint when line numbers shift. Coverage loss produces a review result and a tool notification. Confirmed clearances are listed in the run properties. Keep the existing `--fail-on` gate in CI so an incomplete assessment needs review.


### Evaluate credential-flow detection

Run `python3 -m scripts.evaluate_flow`. The evaluator packages labelled synthetic Python fragments and runs the same isolated worker as the upload desk. It reports the confusion matrix, precision, recall, F1 and false-positive rate. These are small regression fixtures. They do not estimate the frequency of findings in real projects.

FLOW-01 recognizes qualified `getpass.getpass` and top-level imports of it, literal sensitive environment names, local assignments, simple formatting, branches, `print` and standard module-level logging calls. Other aliases, custom loggers, globals, parameters and arbitrary function returns are outside its model. Unsupported loops, context managers and exception handling withhold whole-file clearance for this rule.
