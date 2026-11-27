"""Generate labelled, harmless synthetic snapshots. Never run source from the ZIP."""
import argparse
import io
import zipfile
from pathlib import Path

def archive(files):
    data = io.BytesIO()
    with zipfile.ZipFile(data, "w", zipfile.ZIP_DEFLATED) as z:
        for path, body in files.items():
            z.writestr(path, body)
    return data.getvalue()

def snapshots():
    before = {"shop/settings.py":"DEBUG = True\n", "shop/transport.py":"import requests\n\ndef get_status(url):\n    return requests.get(url, verify=False)\n",
              "requirements.txt":"requests==2.32.3\nPyYAML==5.3.1\n", "shop/parse.py":"def answer(value):\n    return eval(value)\n"}
    after = {**before, "shop/settings.py":"DEBUG = False\n", "requirements.txt":"requests==2.32.4\nPyYAML==5.4\n",
             "shop/transport.py":"import requests\n\ndef get_status(url):\n    return requests.get(url)\n"}
    del after["shop/parse.py"]
    return before, after

if __name__ == "__main__":
    p=argparse.ArgumentParser()
    p.add_argument("directory", type=Path, default=Path("runtime/demo"), nargs="?")
    target=p.parse_args().directory
    target.mkdir(parents=True, exist_ok=True)
    for name, files in zip(("baseline","revision"), snapshots()):
        (target / (name + ".zip")).write_bytes(archive(files))
    print("Created baseline.zip and revision.zip in", target)
