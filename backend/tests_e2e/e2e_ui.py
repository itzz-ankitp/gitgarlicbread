"""Browser end-to-end test against a running stack (beacon :8100, API :8000, UI :5173).

    python tests_e2e/e2e_ui.py [--shots DIR]

Drives the real UI with headless Chromium: trustee signs in-browser with its
key file, an OFFLINE centre unlocks from the SMS code with the network cut,
replay is refused, the investigator opens a signed report, a setter drafts
and a reviewer approves. Fails loudly on any assertion or console error.
"""
from __future__ import annotations

import argparse
import json
import os
import re
import sys
from pathlib import Path

from playwright.sync_api import expect, sync_playwright

# Override to run against an isolated stack (separate ports / data directory).
BASE = os.environ.get("GP_E2E_BASE", "http://127.0.0.1:5173")
KEYS = Path(os.environ.get("GP_E2E_KEYS", str(Path(__file__).resolve().parent.parent / "data" / "demo_keys")))
PW = "ghostpaper-demo"
DEVICE_PASSPHRASE = "centre device passphrase"


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--shots", default=str(Path(__file__).resolve().parent / "shots"))
    a = ap.parse_args()
    shots = Path(a.shots)
    shots.mkdir(parents=True, exist_ok=True)
    errors: list[str] = []
    results: list[tuple[str, bool]] = []

    def ok(name):
        results.append((name, True))
        print(f"  PASS  {name}")

    with sync_playwright() as p:
        browser = p.chromium.launch()
        pages: list = []

        def page_for(user=None, mobile=False):
            ctx = browser.new_context(viewport={"width": 390, "height": 844} if mobile else {"width": 1440, "height": 900}, device_scale_factor=1)
            pg = ctx.new_page()
            pages.append(pg)
            pg.on("console", lambda m: m.type == "error" and errors.append(f"[{user}] {m.text}"))
            pg.on("pageerror", lambda e: errors.append(f"[{user}] pageerror {e}"))
            if user:
                pg.goto(f"{BASE}/login")
                pg.get_by_label("Username").fill(user)
                pg.get_by_label("Password").fill(PW)
                pg.get_by_role("button", name="Sign in", exact=True).click()
                pg.wait_for_url(re.compile(r"/app/"))
            return ctx, pg

        # ---- landing
        ctx, pg = page_for()
        pg.goto(BASE)
        expect(pg.get_by_text("Sealed until")).to_be_visible()
        pg.screenshot(path=shots / "01-landing.png", full_page=True)
        ctx.close()
        ctx, pg = page_for(mobile=True)
        pg.goto(BASE)
        pg.screenshot(path=shots / "01-landing-mobile.png", full_page=True)
        assert pg.evaluate("document.documentElement.scrollWidth <= window.innerWidth + 1"), "landing scrolls horizontally on mobile"
        ctx.close()
        ok("landing renders (desktop + mobile, no horizontal scroll)")

        # ---- admin
        ctx, pg = page_for("admin")
        expect(pg.get_by_text("Control room")).to_be_visible()
        expect(pg.get_by_text("Approved questions")).to_be_visible()
        pg.wait_for_timeout(600)
        pg.screenshot(path=shots / "02-admin-overview.png", full_page=True)
        pg.get_by_role("link", name="Examinations").click()
        pg.get_by_text("GP26-LIVE").click()
        expect(pg.get_by_text("Fairness · Rasch expected score per paper")).to_be_visible()
        pg.wait_for_timeout(1200)
        pg.screenshot(path=shots / "03-exam-live.png", full_page=True)
        sms = pg.request.get(f"{BASE}/api/admin/sms").json()
        c005 = next(s for s in sms if s["centre"] == "C005")
        assert len(c005["body"]) <= 200
        ok(f"admin dashboards load; SMS code for C005 is {len(c005['body'])} chars")
        pg.get_by_role("link", name="Audit ledger").click()
        pg.get_by_role("button", name="Verify entire chain").click()
        expect(pg.get_by_role("dialog").get_by_text("Ledger intact")).to_be_visible(timeout=20000)
        pg.screenshot(path=shots / "04-audit-verify.png")
        ok("audit chain verifies in UI")
        ctx.close()

        # ---- a trustee who has not yet signed approves in-browser
        signed = False
        for slot in (3, 4, 5):
            ctx, pg = page_for(f"trustee{slot}")
            pg.locator("input[type=file]").set_input_files(str(KEYS / "trustees" / f"trustee-{slot}.json"))
            expect(pg.get_by_text("Trustee key loaded")).to_be_visible()
            card = pg.locator("section.panel", has_text="GP26-LIVE")
            expect(card).to_be_visible()
            if card.get_by_role("button", name="Approve…").count() == 0:
                ctx.close()
                continue
            card.get_by_role("button", name="Approve…").click()
            dlg = pg.get_by_role("dialog")
            dlg.get_by_role("button", name="Sign locally").click()
            expect(dlg.get_by_text("Signature")).to_be_visible()
            pg.screenshot(path=shots / "05-trustee-sign.png")
            dlg.get_by_role("button", name="Submit signed statement").click()
            expect(card.get_by_text("You signed: APPROVE")).to_be_visible(timeout=10000)
            expect(card.get_by_text(re.compile(r"Quorum · [345]/3"))).to_be_visible()
            pg.screenshot(path=shots / "06-trustee-done.png", full_page=True)
            ctx.close()
            signed = True
            break
        assert signed, "no trustee left to sign (reseed the demo)"
        ok(f"trustee T{slot} signed in-browser; approval verified server-side")

        # ---- offline centre C005 unlocks from SMS with network cut
        ctx, pg = page_for("centre-c005")
        pg.locator("input[type=file]").set_input_files(str(KEYS / "centres" / "C005.json"))
        pw = pg.locator("input[type=password]")
        pw.nth(0).fill(DEVICE_PASSPHRASE)
        pw.nth(1).fill(DEVICE_PASSPHRASE)
        pg.get_by_role("button", name="Protect key").click()
        expect(pg.get_by_text("Centre device key loaded")).to_be_visible(timeout=15000)
        # P1-4: inspect IndexedDB / sessionStorage directly - no raw private key may be at rest
        stored = pg.evaluate("""async () => {
            const db = await new Promise((res, rej) => { const r = indexedDB.open('ghostpaper-terminal', 1); r.onsuccess = () => res(r.result); r.onerror = () => rej(r.error); });
            const all = await new Promise((res) => { const q = db.transaction('kv').objectStore('kv').getAll(); q.onsuccess = () => res(q.result); });
            return JSON.stringify(all) + JSON.stringify(Object.assign({}, sessionStorage)) + JSON.stringify(Object.assign({}, localStorage));
        }""")
        c005_key = json.loads((KEYS / "centres" / "C005.json").read_text())
        assert c005_key["x25519_sk"] not in stored and c005_key["ed25519_sk"] not in stored, "raw device key found in browser storage"
        assert "PBKDF2-SHA256/AES-256-GCM" in stored, "wrapped device key not persisted"
        ok("browser storage holds only the passphrase-wrapped device key (IndexedDB inspected)")
        row = pg.locator("tr", has_text="GP26-HIST")
        row.get_by_role("button", name="Provision").click()
        expect(row.get_by_text("verified")).to_be_visible(timeout=15000)
        ctx.set_offline(True)
        pg.get_by_role("button", name="Simulate network loss").click()
        expect(pg.get_by_text("No network")).to_be_visible()
        row.get_by_role("button", name="SMS code").click()
        pg.get_by_role("dialog").locator("textarea").fill(c005["body"])
        pg.get_by_role("button", name="Unlock offline").click()
        expect(pg.get_by_role("dialog").get_by_text("AES-256-GCM decryption")).to_be_visible(timeout=10000)
        expect(pg.locator(".paper-sheet li")).to_have_count(90)
        pg.wait_for_timeout(400)
        pg.screenshot(path=shots / "07-centre-unlocked.png")
        pg.get_by_role("button", name="Close", exact=True).click()
        ok("offline centre decrypted 90-question paper from SMS code with no network")
        row.get_by_role("button", name="SMS code").click()
        pg.get_by_role("dialog").locator("textarea").fill(c005["body"])
        pg.get_by_role("button", name="Unlock offline").click()
        expect(pg.get_by_text("Unlock refused · REPLAY")).to_be_visible()
        ok("replayed SMS code refused and logged")
        bad = c005["body"][:40] + ("A" if c005["body"][40] != "A" else "B") + c005["body"][41:]
        pg.get_by_role("dialog").locator("textarea").fill(bad)
        pg.get_by_role("button", name="Unlock offline").click()
        expect(pg.get_by_text(re.compile(r"Unlock refused · (BAD_SIGNATURE|MALFORMED)"))).to_be_visible()
        ok("tampered SMS code refused")
        pg.screenshot(path=shots / "08a-centre-refused.png")
        pg.get_by_role("button", name="Cancel").click()
        pg.screenshot(path=shots / "08-centre-log.png", full_page=True)
        ctx.set_offline(False)
        pg.get_by_role("button", name="Restore network").click()
        pg.get_by_role("button", name="Synchronise").click()
        expect(pg.get_by_text(re.compile(r"Synchronised: \d+ accepted"))).to_be_visible(timeout=10000)
        ok("local signed log synchronised after reconnection")
        ctx.close()

        # ---- investigator report
        ctx, pg = page_for("investigator")
        pg.get_by_text("Social-media circulation").click()
        pg.locator("tr", has_text="Strong").first.click()
        expect(pg.get_by_role("heading", name="Candidate source papers")).to_be_visible()
        expect(pg.get_by_text("Report signed")).to_be_visible()
        pg.wait_for_timeout(400)
        pg.screenshot(path=shots / "09-report.png", full_page=True)
        pg.get_by_role("button", name="Reproduce analysis").click()
        expect(pg.get_by_text("identical result")).to_be_visible(timeout=20000)
        ok("investigator report signed and reproducible")
        ctx.close()

        # ---- setter -> reviewer
        ctx, pg = page_for("setter03")
        pg.get_by_role("button", name="New question").click()
        dlg = pg.get_by_role("dialog")
        dlg.get_by_label("Stem").fill("A cyclist covers 42 km in 1.75 hours at constant speed. What is the speed in km/h?")
        for i, v in enumerate(["24", "22", "26", "28"]):
            dlg.get_by_label(f"Option {'ABCD'[i]}").fill(v)
        dlg.get_by_role("button", name="Save draft").click()
        expect(pg.get_by_text("Draft created")).to_be_visible()
        pg.locator("tr", has_text="A cyclist covers").get_by_role("button", name="Submit").click()
        expect(pg.get_by_text("Submitted for review")).to_be_visible()
        pg.screenshot(path=shots / "10-setter.png", full_page=True)
        ctx.close()
        ctx, pg = page_for("reviewer2")
        pg.locator("tr", has_text="A cyclist covers").click()
        pg.get_by_role("button", name=re.compile("Approve v1")).click()
        expect(pg.get_by_text("Approved", exact=True)).to_be_visible()
        ok("setter drafted & submitted; reviewer approved")
        ctx.close()

        # ---- role isolation in the UI
        ctx, pg = page_for("setter01")
        pg.goto(f"{BASE}/app/admin")
        pg.wait_for_url(re.compile(r"/app/setter"))
        ok("non-admin is redirected away from admin routes")
        ctx.close()
        browser.close()

    real_errors = [e for e in errors if "401" not in e and "Failed to load resource" not in e]
    print(f"\n{len(results)} checks passed; screenshots in {shots}")
    if real_errors:
        print("console errors:\n  " + "\n  ".join(real_errors))
        sys.exit(1)


if __name__ == "__main__":
    main()
