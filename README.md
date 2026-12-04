# RZ Guard

Review a Python source snapshot, make a change, and find out which findings the next scan can actually verify. A deleted, renamed or unreadable file stays **unverified**. A finding clears only when its rule runs again on the same path and sees no match.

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

Eight narrow checks cover local credential flow into diagnostic output, direct dynamic Python evaluation, explicitly disabled Requests certificate verification, Django debug settings, two credential shapes, and two published PyPI advisories for numeric pins. Reports show individual coverage gaps and withheld evidence. Uploaded code is never executed. The desk and CLI share a disposable Linux worker, an offline rule set and SQLite history. There are no Python package downloads.

For a GitHub repository you are authorized to review, download a **Code → Download ZIP** snapshot using your own GitHub session and enable **Strip one enclosing folder**. Or create it from your trusted local checkout with `git archive --format=zip --output=source.zip HEAD` and leave stripping off. No GitHub app or remote credential is needed. The project key defines the comparison boundary. Choose separate keys for unrelated repositories or branches.

```sh
python3 -m guard scan source.zip --project sample --json --fail-on high
python3 -m guard history
python3 -m guard export 1 > assessment.json
python3 -m unittest discover -s tests -v
```

Exit codes: 0 success, 1 threshold met, 2 invocation/analysis failure, 3 incomplete assessment with a CI threshold. Unsupported extensions are counted separately. A mixed-language repository can still pass the supported checks.

### Limitations

Rule-and-path groups deliberately combine repeated occurrences. Line samples stop at twelve. Files over 512 KiB, unsupported syntax and non-UTF-8 text lose relevant coverage. The ZIP parser accepts a restricted ASCII filename set. AST checks are syntactic and can miss aliases or flag shadowed names. Dependency matching covers the two bundled advisories and selected requirements filenames. Use a full dependency scanner for current ecosystem-wide coverage. A cleared credential finding says nothing about revocation. No multi-user or public deployment is supported.

[Architecture](docs/architecture.md) · [Deployment](docs/deployment.md) · [Tests](docs/testing.md) · [Security reporting](SECURITY.md). MIT license. This project was developed with AI assistance. Synthetic fixtures contain no operational secrets.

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
