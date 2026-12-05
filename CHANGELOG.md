# Releases

## 0.3.0

Optional JavaScript and TypeScript syntax checks, operator-controlled rule exclusions and an explicit policy in saved reports. A third dependency check covers urllib3. CI verifies the shipped advisory ranges on changes and weekly. The desk now uses descriptions from the saved scan and prioritizes coverage loss over cleared groups. Recheck affected files after installing the optional parsers. Legacy snapshots remain readable.

## 0.2.0

Adds credential-flow detection with per-rule coverage, a 20-file labelled evaluation and coverage-aware SARIF and HTML exports. Existing JSON exports and scan history remain readable. The engine version keeps an older assessment from suppressing a rescan under the new rules.

## 0.1.0
First local release with seven checks, contained scanning, per-rule coverage, SQLite scan history, a loopback review desk, CLI exit gates, JSON reports and a two-snapshot demonstration.
