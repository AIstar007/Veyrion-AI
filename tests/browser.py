"""Run against a temporary SQLite workspace, or a disposable Postgres test schema."""

import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import time
import urllib.request

from playwright.sync_api import sync_playwright, expect

base = Path(__file__).resolve().parents[1]
os.chdir(base)
port = 18765
url = f"http://127.0.0.1:{port}/"
fast = "--api" in sys.argv
env = os.environ.copy()
env.pop("VEYRION_POSTGRES", None)
env["VEYRION_MODEL_MODE"] = "offline"
if "--pg" in sys.argv:
    env["VEYRION_POSTGRES"] = env["VEYRION_TEST_POSTGRES"]
    if not fast:
        raise SystemExit(
            "Use --pg together with --api. Use a fresh disposable database."
        )
with tempfile.TemporaryDirectory() as td:
    env.update(NO_BROWSER="1", PORT=str(port), VEYRION_DB=td + "/test.sqlite")
    proc = subprocess.Popen(
        [sys.executable, "api.py" if fast else "app.py"],
        env=env,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    try:
        for _ in range(80):
            if proc.poll() != None:
                raise RuntimeError(proc.stderr.read())
            try:
                if urllib.request.urlopen(url, timeout=1).status == 200:
                    break
            except OSError:
                time.sleep(0.1)
        with sync_playwright() as pw:
            b = pw.chromium.launch(
                executable_path=os.getenv("CHROME_BIN"), args=["--disable-gpu"]
            )
            p = b.new_page(viewport={"width": 1440, "height": 950})
            errors = []
            p.on("pageerror", lambda e: errors.append(str(e)))
            p.set_default_timeout(4000)

            def btn(s):
                return p.get_by_role("button", name=s, exact=True)

            def close():
                btn("Close panel").click()

            def nav(s):
                p.locator("aside").get_by_role("button", name=s, exact=True).click()

            def contains(s):
                expect(p.locator("body")).to_contain_text(s)

            def click(s):
                btn(s).click()

            def upload(name):
                p.locator("input[type=file]").set_input_files("samples/" + name)
                click("Import file")
                expect(p.locator("dialog")).to_have_count(0)

            p.goto(url)
            contains("Exposure overview")
            contains("Ledger 14")
            click("Ask AI")
            click("Compare F-014 and F-031")
            expect(p.locator(".chat")).to_contain_text("76.5")
            expect(p.locator(".chat")).to_contain_text("F-031")
            click("F-014")
            expect(p.locator("dialog")).to_contain_text("Risk score")
            click("Trace path")
            contains("Select a finding")
            click("Evidence")
            p.locator("textarea").fill("Confirmed lab ownership")
            click("Save review")
            expect(p.locator("dialog")).to_have_count(0)
            click("Evidence")
            expect(p.locator("dialog")).to_contain_text("Triaged")
            close()
            nav("Components")
            click("Import SBOM")
            upload("fixed.cdx.json")
            contains("Overlay vs original snapshot")
            contains("to 3.0")
            nav("Components")
            click("Import SBOM")
            upload("replay.spdx.json")
            nav("Signals")
            click("Import catalog")
            upload("catalog.json")
            contains("Unique entries")
            nav("Suppliers")
            contains("Downstream impact")
            nav("Evaluation")
            contains("88.9%")
            nav("Audit trail")
            contains("Confirmed lab ownership")
            click("Replay data")
            click("Test unauthorized scope")
            contains("Outside the lab scope")
            click("Simulate feed failure")
            contains("Feed unavailable")
            click("Replay data")
            p.get_by_text("02 · Payments supplier change").click()
            contains("Snapshot 02")
            click("Replay data")
            p.get_by_text("03 · Ledger 14 release change").click()
            contains("Snapshot 03")
            with p.expect_download() as out:
                click("Export report")
            report = json.loads(out.value.path().read_text())
            assert report["catalog"]["count"] == 3
            assert report["findings"][0]["state"] == "Triaged"
            assert report["storage"] == (
                "PostgreSQL" if "--pg" in sys.argv else "SQLite"
            )
            p.set_viewport_size({"width": 390, "height": 844})
            click("Open navigation")
            nav("Overview")
            contains("Exposure overview")
            assert p.evaluate(
                "document.documentElement.scrollWidth <= window.innerWidth"
            )
            click("Search")
            p.get_by_placeholder("Search by name, service or ID").fill("A-014")
            p.locator("dialog button.pick").first.click()
            contains("Certificate")
            close()
            click("Open navigation")
            p.locator("aside .profile").click()
            p.get_by_label("Role").select_option("Viewer")
            click("Switch role")
            expect(p.locator("dialog")).to_have_count(0)
            expect(btn("Replay data")).to_have_count(0)
            assert not errors, errors
            print(
                "PASS",
                b.version,
                report["storage"],
                "FastAPI" if fast else "portable",
                "desktop, mobile, comparison, review, SBOM x2, catalog, audit, scope, recovery, export and viewer",
            )
            b.close()
    finally:
        proc.terminate()
        proc.wait(timeout=6)
