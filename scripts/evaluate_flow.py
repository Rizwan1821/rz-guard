"""Evaluate FLOW-01 at file level using labelled synthetic snippets through the isolated worker."""
import io
import json
from pathlib import Path
import zipfile
from guard.service import run_worker


def evaluate():
    fixture = Path(__file__).resolve().parents[1] / "tests/fixtures/credential-flow.json"
    labels = json.loads(fixture.read_text())
    raw = io.BytesIO()
    with zipfile.ZipFile(raw, "w") as archive:
        for label in labels:
            archive.writestr(label["name"] + ".py", label["source"])
    scan = run_worker(raw.getvalue())
    counts = dict(tp=0, fp=0, tn=0, fn=0)
    misses = []
    for label in labels:
        path = label["name"] + ".py"
        if "FLOW-01" not in scan["coverage"][path]:
            raise ValueError("Unassessed fixture: " + path)
        predicted = path + "|FLOW-01" in scan["findings"]
        key = ("t" if predicted == label["expected"] else "f") + ("p" if predicted else "n")
        counts[key] += 1
        if key in ("fp", "fn"):
            misses.append((label["name"], key))
    tp, fp, tn, fn = (counts[k] for k in ("tp", "fp", "tn", "fn"))
    def ratio(n, d):
        return round(n / d, 4) if d else None
    return dict(samples=len(labels), **counts, precision=ratio(tp, tp + fp), recall=ratio(tp, tp + fn),
                f1=ratio(2 * tp, 2 * tp + fp + fn), false_positive_rate=ratio(fp, fp + tn), misses=misses)


if __name__ == "__main__":
    print(json.dumps(evaluate(), indent=2))
