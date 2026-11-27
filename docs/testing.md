# Verification

Run `python3 -m unittest discover -s tests -v` in the extracted root. Tests build small synthetic archives in memory. The suite covers seven positive/negative rule pairs, redaction, input limits, symlinks, duplicate paths, missing coverage, history replay, retry races, loopback authorization and an HTTP upload/export round trip. A separate child checks three kernel-enforced denials. Interpreter compilation and JavaScript syntax checks run in the supplied GitHub workflow.

Use the README's two-snapshot walkthrough for visual inspection. Screenshots are from a real local runtime processing synthetic files. Linux Qt WebEngine was available for viewport verification. Windows, current Chrome/Edge/Firefox/Safari, screen-reader behavior, Docker and hosted GitHub Actions were not executed here. Automated checks alone cannot establish accessibility or security compliance.
