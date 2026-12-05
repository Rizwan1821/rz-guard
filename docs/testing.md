# Verification

Run `python3 -m unittest discover -s tests -v` in the extracted root. Tests build small synthetic archives in memory. The suite covers positive and negative rule pairs, policy changes, missing grammars, redaction, input limits, symlinks, duplicate paths, missing coverage, history replay, retry races, loopback authorization and an HTTP upload/export round trip. A separate child checks three kernel-enforced denials. Interpreter compilation and JavaScript syntax checks run in the supplied GitHub workflow.

Use the README's two-snapshot walkthrough for visual inspection. Screenshots are from a real local runtime processing synthetic files. Linux Qt WebEngine was available for viewport verification. Windows, current Chrome/Edge/Firefox/Safari, screen-reader behavior, Docker and hosted GitHub Actions were not executed here. Automated checks alone cannot establish accessibility or security compliance.

Install requirements.lock for the full test suite. CI runs both the base and extended suites and gates combined branch and statement coverage at 80% on the named modules. Coverage counts parent-process unit tests. Worker permission and API tests separately exercise the restricted child.

To test the desk locally, install Playwright in the same environment as the optional grammars. This run uses a fresh temporary database, synthetic ZIPs and a disposable loopback server. It checks history, responsive layout, TypeScript findings and all three downloads.

```sh
python -m pip install playwright==1.62.0
python -m playwright install chromium
python -m scripts.browser_smoke --output runtime/screenshots
```
