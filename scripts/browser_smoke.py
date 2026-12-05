"""Exercise the local desk against synthetic ZIPs with optional Playwright and Chromium."""
import argparse
import json
from pathlib import Path
from tempfile import TemporaryDirectory
from threading import Thread

from playwright.sync_api import sync_playwright, expect

from guard.service import History
from guard.web import server
from scripts.make_demo import archive, snapshots


def exercise(page, output):
    errors = []
    page.on("pageerror", lambda err: errors.append(str(err)))

    def upload(name, files, scan):
        page.get_by_label("Project key").fill(name)
        page.get_by_label("Authorized source archive").set_input_files(
            {"name": "synthetic.zip", "mimeType": "application/zip", "buffer": archive(files)})
        page.get_by_role("button", name="Run assessment").click()
        expect(page.locator("#title")).to_have_text(f"{name} / scan {scan}")
        expect(page.locator("#status")).to_have_text("Assessment saved.")

    def viewport(width):
        page.set_viewport_size({"width": width, "height": 900})
        assert page.evaluate("document.documentElement.scrollWidth <= innerWidth")

    for scan, files in enumerate(snapshots(), 1):
        upload("synthetic-shop", files, scan)
    expect(page.get_by_text("High · Coverage lost")).to_be_visible()
    for width, name in ((1280, "review-desk"), (390, "mobile-review")):
        viewport(width)
        if output:
            page.screenshot(path=output / (name + ".png"), full_page=True)

    upload("x" * 48, {"ui.ts": "const el: Element = target; el.innerHTML = value"}, 3)
    expect(page.get_by_text("Dynamic HTML assignment")).to_be_visible()
    for width in (320, 390, 768, 1280):
        viewport(width)
    for fmt in ("JSON", "HTML", "SARIF"):
        page.locator("#format").select_option(label=fmt)
        with page.expect_download() as download:
            page.get_by_role("button", name="Export report").click()
        data = download.value.path().read_text()
        assert "DOM-01" in data and "el.innerHTML = value" not in data
        if fmt == "SARIF":
            assert json.loads(data)["runs"][0]["results"][0]["ruleId"] == "DOM-01"
    page.locator('[data-id="1"]').click()
    expect(page.locator("#title")).to_have_text("synthetic-shop / scan 1")
    assert not errors, errors


def main():
    args = argparse.ArgumentParser()
    args.add_argument("--chromium")
    args.add_argument("--output", type=Path)
    opts = args.parse_args()
    if opts.output:
        opts.output.mkdir(exist_ok=True, parents=True)
    with TemporaryDirectory() as tmp, server(History(Path(tmp) / "history.db"), 0) as desk:
        thread = Thread(target=desk.serve_forever, daemon=True)
        thread.start()
        try:
            with sync_playwright() as p:
                browser = p.chromium.launch(executable_path=opts.chromium)
                page = browser.new_page()
                page.goto(f"http://127.0.0.1:{desk.server_port}/#{desk.token}")
                exercise(page, opts.output)
                print("Synthetic uploads, history, layout and three exports passed on Chromium", browser.version)
                browser.close()
        finally:
            desk.shutdown()
            thread.join()


if __name__ == "__main__":
    main()
