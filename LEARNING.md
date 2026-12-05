# Reviewing a scan from upload to export

Start with the two ZIPs produced by `scripts/make_demo.py`. Scan them in order with the same project key. The revision is designed to lose coverage on one path. Follow that path through these files.

| Source | Question to answer |
| --- | --- |
| `guard/archive.py` | Which checks happen before ZIP members are read? Trace the compressed, expanded, member and text-size limits. |
| `guard/isolation.py`, `guard/worker.py` | Which operations does the disposable process deny? Run the worker-permissions and source-never-executes tests. |
| `guard/rules.py` | Compare the rules that inspected a file with the findings they produced. A parser failure can remove rule coverage. |
| `guard/service.py` | How does `reconcile` distinguish cleared from unverified? Project-scoped history is read and written in one immediate SQLite transaction. |
| `guard/web.py` | A loopback origin and the launch bearer token protect the desk API. Both checks also apply to exports. |
| `guard/report.py` | Trace one finding across JSON, HTML and SARIF. The renderer reads stored metadata and never reopens the ZIP. |

**Exercise.** Add two blank lines before a matched call in a disposable fixture. Compare both SARIF files. The sample line should change and the rule/path fingerprint should stay the same. Remove the file and confirm the result becomes unverified. Restore a clean version at the same path and check the clearance.

**Script checks.** In `guard/javascript.py`, follow the cursor through a synthetic TypeScript assignment. Why check fields on syntax nodes? An identical string inside a comment or quoted example has a different structure. Try a literal, a template substitution and a computed property. Add a regression for the last case before extending the check. Successful parsing alone does not establish whether a value can reach an unsafe sink.

**Debugging.** If a scan fails before creating history, run the Linux worker-permissions test and inspect the ZIP limits. If a CI threshold returns 3, inspect disabled rules, coverage notes and unverified groups first. For a historical export, use the rulebook saved with that scan. Older rows without a description report the metadata as unavailable.

**Interview questions.** Why group by rule and path? It tolerates shifted lines at the cost of distinguishing multiple occurrences. Why does a missing file remain unverified? No current evidence establishes that the rule ran there. What is the cost of comparison? Reconciliation visits current and previous finding groups using dictionary lookups, approximately O(current + previous); archive inspection has separate input limits.

**Independent extension.** Extend the existing credential-flow rule to one additional source. Start with labelled assignment, reassignment and function-boundary cases, then report precision and recall on separately held-out source snippets. Keep the worker's execution restrictions intact.
