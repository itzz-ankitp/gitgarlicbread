"""Ghost Paper guided demo pilot.

Drives the real website in a visible browser, one step per Enter key, while
the terminal shows the presenter what to say. Each role runs in its own
browser window (separate login), so sessions never clash.

    ./demo.sh            reset demo data, then start the guided demo
    ./demo.sh --no-reset keep current data (e.g. after a rehearsal you want to continue)

Keys at the prompt:  Enter = do the step · s = skip · b = go back one step · q = quit
"""
from __future__ import annotations

import os
import re
import subprocess
import sys
import textwrap
import time
import urllib.request
from pathlib import Path

from playwright.sync_api import TimeoutError as PWTimeout
from playwright.sync_api import expect, sync_playwright

ROOT = Path(__file__).resolve().parent.parent
BASE = os.environ.get("GP_WEB", "http://127.0.0.1:5173")
KEYS = ROOT / "backend" / "data" / "demo_keys"
PW = "ghostpaper-demo"

# ---------------------------------------------------------------- terminal look
R, B, DIM, RED, GRN, YEL, CYN, MAG = "\033[0m", "\033[1m", "\033[2m", "\033[31m", "\033[32m", "\033[33m", "\033[36m", "\033[35m"
SPEAKER = {"A": CYN, "B": MAG, "C": YEL, "-": DIM}


def say_block(text: str) -> str:
    return "\n".join("    " + line for line in textwrap.wrap(text, 76))


def header(i, n, st):
    col = SPEAKER.get(st["who"], "")
    print("\n" + "─" * 80)
    who = f"Presenter {st['who']}" if st["who"] != "-" else "Setup"
    print(f"{B}{col}STEP {i + 1}/{n} · {who} · {st['title']}{R}")
    print(f"{DIM}  On screen:{R} {st['show']}")
    if st.get("say"):
        print(f"{B}  SAY:{R}")
        print(f"{GRN}{say_block(st['say'])}{R}")


def ask() -> str:
    try:
        return input(f"\n{B}[Enter]{R} do it   {DIM}s skip · b back · q quit{R}  > ").strip().lower()
    except EOFError:
        return "q"


# ---------------------------------------------------------------- browser helpers
class Pilot:
    def __init__(self, pw):
        self.browser = pw.chromium.launch(headless=os.environ.get("GP_HEADLESS") == "1", slow_mo=90, args=["--start-maximized", "--disable-infobars"])
        self.ctx: dict[str, object] = {}
        self.page: dict[str, object] = {}
        self.sms_code = None

    def win(self, role: str):
        """One isolated window per role (own cookies = own login)."""
        if role not in self.page:
            headless = os.environ.get("GP_HEADLESS") == "1"
            ctx = self.browser.new_context(viewport={"width": 1600, "height": 1000}) if headless else self.browser.new_context(no_viewport=True)
            self.ctx[role] = ctx
            self.page[role] = ctx.new_page()
        p = self.page[role]
        p.bring_to_front()
        return p

    @staticmethod
    def mark(loc):
        loc.scroll_into_view_if_needed()
        loc.evaluate("el => { el.dataset.gpPrev = el.style.outline; el.style.outline = '3px solid #e0533d'; el.style.outlineOffset = '3px'; }")
        time.sleep(0.7)
        try:
            loc.evaluate("el => { el.style.outline = el.dataset.gpPrev || ''; }")
        except Exception:
            pass

    def click(self, loc):
        self.mark(loc)
        loc.click()

    def point(self, loc, secs=1.2):
        """Highlight something without clicking it."""
        loc.scroll_into_view_if_needed()
        loc.evaluate("el => { el.style.outline = '3px solid #e0533d'; el.style.outlineOffset = '4px'; }")
        time.sleep(secs)
        loc.evaluate("el => { el.style.outline = ''; }")

    def nav(self, p, link_name: str, path: str):
        """Click the sidebar link when it is visible; on a narrow window go straight to the page."""
        link = p.get_by_role("link", name=link_name)
        if link.count() and link.first.is_visible():
            self.click(link.first)
        else:
            p.goto(f"{BASE}{path}")

    def login(self, role: str, username: str):
        p = self.win(role)
        p.goto(f"{BASE}/login")
        p.get_by_label("Username").press_sequentially(username, delay=40)
        p.get_by_label("Password").fill(PW)
        self.click(p.get_by_role("button", name="Sign in", exact=True))
        p.wait_for_url(re.compile(r"/app/"), timeout=15000)
        return p

    @staticmethod
    def smooth_scroll(p, px=700, steps=6):
        for _ in range(steps):
            p.mouse.wheel(0, px / steps)
            time.sleep(0.12)


# ---------------------------------------------------------------- steps
def build_steps(P: Pilot):
    S = []

    def step(who, title, show, say, fn):
        S.append({"who": who, "title": title, "show": show, "say": say, "fn": fn})

    # ---- A
    def landing():
        p = P.win("admin")
        p.goto(BASE)
        expect(p.get_by_text("Sealed until")).to_be_visible()
        time.sleep(1)
        P.smooth_scroll(p, 650)
        time.sleep(1.2)
        P.smooth_scroll(p, -650)

    step("A", "Landing page", "Ghost Paper home page, scrolls down to the key numbers and back",
         "Large exams face three problems: papers leak before the exam, a leak can't be traced because every centre has the same paper, "
         "and some centres are offline on exam day. Ghost Paper solves all three.", landing)

    def admin_login():
        p = P.login("admin", "admin")
        expect(p.get_by_text("Control room")).to_be_visible()
        time.sleep(1)
        P.point(p.locator(".stats").first, 1.5)

    step("A", "Admin control room", "Logs in as the administrator; dashboard with live counts",
         "This is the examination controller's dashboard. Everything here is live from our server: 3,000 approved questions, "
         "500 centres, 100 of them offline at release time.", admin_login)

    def show_quorum():
        p = P.win("admin")
        P.point(p.locator("section.panel", has_text="Next release").first, 2)

    step("A", "Pending release", "Highlights the 'Next release' panel: trustees T1 and T2 green",
         "This exam, GP26-LIVE, needs 3 of 5 independent trustees to approve. Two have already signed. We will add the third live in a minute.", show_quorum)

    def open_exam():
        p = P.win("admin")
        P.nav(p, "Examinations", "/app/admin/exams")
        P.click(p.get_by_text("GP26-LIVE").first)
        expect(p.get_by_text("Fairness · Rasch expected score per paper")).to_be_visible()
        time.sleep(1.5)
        P.smooth_scroll(p, 330)

    step("A", "Different but fair papers", "Opens GP26-LIVE; the three dot strips of 500 papers",
         "Every centre gets a different paper - that is what makes a leak traceable. Each dot is one centre's paper. We compute the expected "
         "marks for a weak, an average and a strong student. All 500 papers are within 0.24 marks of each other; the rule allows 0.5. "
         "Different papers, equally fair.", open_exam)

    def show_checks():
        p = P.win("admin")
        P.point(p.locator("section.panel", has_text="Generation verification"), 2.5)

    step("A", "Automatic verification", "Highlights the checklist: 90 questions, 9 per topic, max 6 per setter, 500 distinct",
         "The system checks every single paper automatically - 90 questions, 9 per topic, at most 6 from any setter, no duplicates - "
         "and rejects any paper that breaks a rule.", show_checks)

    def verify_assignment():
        p = P.win("admin")
        box = p.locator("section.panel", has_text="Signed assignment manifest")
        box.scroll_into_view_if_needed()
        inp = box.get_by_role("spinbutton")
        inp.fill("")
        inp.press_sequentially("5", delay=80)
        P.click(box.get_by_role("button", name="Verify assignment"))
        expect(p.get_by_role("dialog")).to_be_visible()
        time.sleep(2.5)
        p.keyboard.press("Escape")

    step("A", "Signed assignment list", "Verifies centre 5's paper against the signed list: 5 green ticks",
         "Which paper went to which centre is recorded in one signed fingerprint, stamped by an independent time service. "
         "If anyone changes an assignment later, these checks fail. "
         "Hand over: 'Different papers are useless if someone opens them early - B will show how we stop that.'", verify_assignment)

    # ---- B
    def fetch_sms():
        p = P.win("admin")
        data = p.request.get(f"{BASE}/api/admin/sms").json()
        c5 = next((s for s in data if s["centre"] == "C005"), None)
        if not c5:
            raise RuntimeError("no SMS code for C005 - reset the demo data")
        P.sms_code = c5["body"]
        print(f"{DIM}  (SMS code for centre C005 ready: {len(P.sms_code)} characters){R}")

    step("-", "Prepare SMS code (no talking)", "Nothing visible - fetches C005's release code in the background", "", fetch_sms)

    def trustee_login():
        p = P.login("trustee", "trustee3")
        expect(p.get_by_text("Release requests").first).to_be_visible()
        time.sleep(0.8)
        p.locator("input[type=file]").set_input_files(str(KEYS / "trustees" / "trustee-3.json"))
        expect(p.get_by_text("Trustee key loaded")).to_be_visible()
        time.sleep(1)

    step("B", "Trustee signs in", "New window: trustee 3 logs in and loads their private key file",
         "A trustee is an independent official - like a retired judge. They never see the questions. Their private key stays on their "
         "own device; in real use it would be on a hardware token or pendrive.", trustee_login)

    def trustee_checks():
        p = P.win("trustee")
        card = p.locator("section.panel", has_text="GP26-LIVE")
        P.point(card.locator(".c4").first, 2.2)

    step("B", "Trustee's own checks", "Highlights the 4 green independent checks",
         "Before signing, the trustee's own device checks the request: the signed list of papers is genuine, and we are inside the approval window.", trustee_checks)

    def trustee_sign():
        p = P.win("trustee")
        card = p.locator("section.panel", has_text="GP26-LIVE")
        btn = card.get_by_role("button", name="Approve…")
        if btn.count() == 0:
            raise RuntimeError("trustee 3 already signed - reset the demo data (./demo.sh)")
        P.click(btn)
        dlg = p.get_by_role("dialog")
        P.click(dlg.get_by_role("button", name="Sign locally"))
        expect(dlg.get_by_text("Signature")).to_be_visible()
        time.sleep(1.5)

    step("B", "Sign locally", "Approve → Sign locally: shows the exact statement and the digital signature",
         "The signature is made here on the trustee's device. It is tied to this exam, this request and this list of papers, "
         "so it cannot be reused for anything else.", trustee_sign)

    def trustee_submit():
        p = P.win("trustee")
        P.click(p.get_by_role("dialog").get_by_role("button", name="Submit signed statement"))
        card = p.locator("section.panel", has_text="GP26-LIVE")
        expect(card.get_by_text("You signed: APPROVE")).to_be_visible(timeout=10000)
        time.sleep(0.6)
        P.point(card.locator(".threshold"), 2)

    step("B", "Quorum reached", "Submits; quorum shows 3/3",
         "Three of five reached. But the paper still cannot be opened before exam time - the third key, the time key, does not exist yet. "
         "Even if all five trustees and the administrator colluded, they could not open it early. Our tests try exactly that, and it fails.", trustee_submit)

    def centre_login():
        p = P.login("centre", "centre-c005")
        expect(p.get_by_text("C005 terminal")).to_be_visible()
        p.locator("input[type=file]").set_input_files(str(KEYS / "centres" / "C005.json"))
        pw = p.locator("input[type=password]")
        pw.nth(0).fill("centre device passphrase")
        pw.nth(1).fill("centre device passphrase")
        p.get_by_role("button", name="Protect key").click()
        expect(p.get_by_text("Centre device key loaded")).to_be_visible(timeout=15000)
        time.sleep(1)

    step("B", "Offline centre", "New window: centre C005 (an offline centre) logs in and loads its device key",
         "This is exam centre C005, which has no internet on exam day. This file is the centre's own device key - "
         "a stolen paper is useless without it. The browser stores it only encrypted under the operator's passphrase.", centre_login)

    def provision():
        p = P.win("centre")
        row = p.locator("tr", has_text="GP26-HIST")
        P.click(row.get_by_role("button", name="Provision"))
        expect(row.get_by_text("verified")).to_be_visible(timeout=20000)
        time.sleep(1.2)

    step("B", "Paper delivered days before", "Provision: downloads the locked paper and verifies it ('✓ verified')",
         "This download happens days before the exam. The paper is encrypted - about 18 kilobytes - and the laptop checks it "
         "against the signed list. Nobody can read it yet.", provision)

    def cut_network():
        p = P.win("centre")
        P.ctx["centre"].set_offline(True)
        P.click(p.get_by_role("button", name="Simulate network loss"))
        expect(p.get_by_text("No network")).to_be_visible()
        time.sleep(1)

    step("B", "Cut the network", "The browser goes truly offline; badge shows 'No network'",
         "Now we cut the network completely - exactly like a remote centre on exam day.", cut_network)

    def sms_unlock():
        p = P.win("centre")
        row = p.locator("tr", has_text="GP26-HIST")
        P.click(row.get_by_role("button", name="SMS code"))
        ta = p.get_by_role("dialog").locator("textarea")
        ta.press_sequentially(P.sms_code, delay=6)
        P.click(p.get_by_role("button", name="Unlock offline"))
        expect(p.get_by_role("dialog").get_by_text("AES-256-GCM decryption")).to_be_visible(timeout=10000)
        time.sleep(2.5)
        sheet = p.locator(".paper-sheet")
        sheet.scroll_into_view_if_needed()
        for _ in range(4):
            p.mouse.wheel(0, 350)
            time.sleep(0.35)

    step("B", "Unlock from SMS - no internet", "Types the 198-character SMS code → all checks tick → the 90-question paper appears",
         "At exam time the centre receives only 148 bytes by SMS - about 198 characters. The laptop checks the signature, that 3 trustees "
         "approved, and that the time key is genuine - then decrypts the paper by itself, with no internet at all.", sms_unlock)

    def replay():
        p = P.win("centre")
        P.click(p.get_by_role("button", name="Close", exact=True))
        row = p.locator("tr", has_text="GP26-HIST")
        P.click(row.get_by_role("button", name="SMS code"))
        p.get_by_role("dialog").locator("textarea").fill(P.sms_code)
        P.click(p.get_by_role("button", name="Unlock offline"))
        expect(p.get_by_text("Unlock refused · REPLAY")).to_be_visible()
        time.sleep(2)

    step("B", "Copied code refused", "Same code again → 'Unlock refused · REPLAY'",
         "If someone copies and reuses the same code - refused as a replay, and recorded in the centre's log.", replay)

    def tamper():
        p = P.win("centre")
        code = P.sms_code
        bad = code[:40] + ("A" if code[40] != "A" else "B") + code[41:]
        p.get_by_role("dialog").locator("textarea").fill(bad)
        P.click(p.get_by_role("button", name="Unlock offline"))
        expect(p.get_by_text(re.compile(r"Unlock refused · (BAD_SIGNATURE|MALFORMED)"))).to_be_visible()
        time.sleep(2)

    step("B", "Forged code refused", "One character changed → 'Unlock refused · BAD_SIGNATURE'",
         "And if someone changes even one character - the signature check fails.", tamper)

    def sync():
        p = P.win("centre")
        P.click(p.get_by_role("button", name="Cancel"))
        P.ctx["centre"].set_offline(False)
        P.click(p.get_by_role("button", name="Restore network"))
        P.click(p.get_by_role("button", name="Synchronise"))
        expect(p.get_by_text(re.compile(r"Synchronised: \d+ accepted"))).to_be_visible(timeout=10000)
        time.sleep(1.5)

    step("B", "Network back: logs sync", "Restores network → Synchronise → 'Synchronised: N accepted'",
         "When the network comes back, the centre's signed log goes to the server - including the refused attempts. Sending it twice creates no duplicates.", sync)

    def audit():
        p = P.win("admin")
        P.nav(p, "Audit ledger", "/app/audit")
        P.click(p.get_by_role("button", name="Verify entire chain"))
        expect(p.get_by_role("dialog").get_by_text("Ledger intact")).to_be_visible(timeout=20000)
        time.sleep(2.5)
        p.keyboard.press("Escape")

    step("B", "Tamper-proof log", "Admin window: Audit ledger → Verify entire chain → 'Ledger intact'",
         "Everything you just saw is in a chained log. If anyone - even the administrator - edits or deletes an entry, this check fails. "
         "Hand over: 'C will show what happens if a paper leaks anyway.'", audit)

    # ---- C
    def inv_case():
        p = P.login("investigator", "investigator")
        P.click(p.get_by_text("Social-media circulation").first)
        expect(p.get_by_text("Evidence ·").first).to_be_visible()
        time.sleep(1.2)

    step("C", "Investigation case", "New window: investigator opens the case with 3 pieces of evidence",
         "Now suppose questions appear on WhatsApp. The investigator files them as evidence. The original file is stored untouched "
         "under its fingerprint, so nobody can alter the evidence later.", inv_case)

    def inv_report():
        p = P.win("investigator")
        case_id = p.url.rstrip("/").split("/")[-1]
        case = p.request.get(f"{BASE}/api/investigator/cases/{case_id}").json()
        ev = next(e for e in case["evidence"] if "whatsapp" in e["filename"])
        an = next(a for a in case["analyses"] if a["evidence_id"] == ev["id"])
        P.click(p.locator("tr", has_text=an["code"]))
        expect(p.get_by_role("heading", name="Candidate source papers")).to_be_visible()
        time.sleep(1.5)
        P.point(p.locator("section.panel", has_text="Candidate source papers"), 2.5)

    step("C", "Mixed leak traced", "Opens the report: 'Strong content correlation', 3 source papers",
         "This leak mixes questions from three different centres' papers - with words edited, fake questions added and the order shuffled. "
         "The system still found all three papers, and shows how unlikely each match is by chance.", inv_report)

    def inv_caveats():
        p = P.win("investigator")
        P.point(p.locator("section.panel", has_text="Alternative explanations"), 2.5)

    step("C", "Never an accusation", "Highlights 'Alternative explanations' (and the uncertainty level)",
         "We never say who is guilty. Even a perfect match tells you which paper leaked, not which person. The report lists other "
         "explanations and the evidence that is still missing.", inv_caveats)

    def inv_blocks():
        p = P.win("investigator")
        p.get_by_text("Block-level matches").scroll_into_view_if_needed()
        time.sleep(0.8)
        P.smooth_scroll(p, 500)
        time.sleep(1)

    step("C", "Edited wording caught", "Scrolls to block-level matches: EXACT / EDITED, edited words crossed out",
         "Each leaked question is matched individually - it even shows exactly which words the leaker changed.", inv_blocks)

    def inv_repro():
        p = P.win("investigator")
        p.mouse.wheel(0, -5000)
        P.click(p.get_by_role("button", name="Reproduce analysis"))
        expect(p.get_by_text("identical result")).to_be_visible(timeout=30000)
        time.sleep(2)

    step("C", "Reproducible", "Reproduce analysis → 'identical result'",
         "Anyone can re-run the analysis from the original evidence and get the same answer - it is signed and reproducible.", inv_repro)

    def inv_fake():
        p = P.win("investigator")
        p.go_back()
        expect(p.get_by_text("Evidence ·").first).to_be_visible()
        P.click(p.get_by_role("button", name="fabricated"))
        expect(p.get_by_role("dialog")).to_be_visible(timeout=15000)
        time.sleep(1)
        p.keyboard.press("Escape")
        rows = p.locator("section.panel", has_text="Evidence ·").locator("tbody tr")
        P.click(rows.last.get_by_role("button", name="Analyse"))
        expect(p.get_by_text("Fabricated or unverifiable").first).to_be_visible(timeout=30000)
        time.sleep(2.5)

    step("C", "Fake leak exposed (optional)", "Files a fabricated leak and analyses it → 'Fabricated or unverifiable'",
         "And if someone posts fake questions to frame a centre - they don't match our bank, so the system says fabricated, and no centre is blamed.", inv_fake)

    def watchdog():
        print(f"""
{B}{YEL}  Switch to the Ghost Paper Watchdog window yourself (Alt+Tab):{R}
    1. Click {B}Arm{R}
    2. Open the {B}RED-TEAM TEST{R} tab → click {B}Start test transmitter{R}
    3. Wait 2-3 s for the red ALERT at 433.88 MHz, then click {B}Stop test transmitter{R}
  {DIM}(No SDR? Use the 'Ghost Paper Watchdog (simulated radio)' icon and tick 'Bluetooth earpiece'.){R}""")

    step("C", "Hall watchdog (manual: Watchdog app)", "You switch to the Watchdog app - the pilot only prints the clicks",
         "This is our hardware part. A software-defined radio scans the hall for hidden devices - Bluetooth earpieces, phone hotspots, phones. "
         "Now our own radio plays a hidden cheating device... and it is caught within seconds. The alert is signed into a log that feeds the leak report.", watchdog)

    def closing():
        p = P.win("admin")
        p.goto(BASE)
        time.sleep(0.5)

    step("C", "Limits and close", "Back to the home page",
         "Our honest limits: we rely on the time service not releasing early - in production that is a public network run by many organisations. "
         "Someone with access to the question bank can still leak questions - we detect it, we can't prevent it. And leak tracing is statistics, "
         "not proof of guilt. To close: fair papers, nobody opens them early, it works offline, leaks are traceable - and every claim is backed by a test.", closing)
    return S


# ---------------------------------------------------------------- main
def preflight(reset: bool):
    for name, url in [("time beacon", "http://127.0.0.1:8100/v1/info"), ("API", "http://127.0.0.1:8000/api/health"), ("website", BASE)]:
        try:
            urllib.request.urlopen(url, timeout=3)
        except Exception:
            sys.exit(f"{RED}The {name} is not running.{R} Start Ghost Paper first in another terminal:  ./dev.sh")
    if reset:
        print(f"{B}Resetting demo data (about 1 minute)…{R}")
        r = subprocess.run([str(ROOT / "dev.sh"), "seed", os.environ.get("GP_LIVE_MINUTES", "30")], text=True, capture_output=True)
        if r.returncode != 0:
            sys.exit(f"{RED}Reset failed:{R}\n{r.stdout[-800:]}{r.stderr[-800:]}")
        print(f"{GRN}Demo data ready.{R} {r.stdout.strip().splitlines()[-2] if len(r.stdout.strip().splitlines()) > 1 else ''}")
    for f in [KEYS / "trustees" / "trustee-3.json", KEYS / "centres" / "C005.json"]:
        if not f.exists():
            sys.exit(f"{RED}Missing key file {f}{R} - run ./demo.sh (it resets the data)")


def main():
    reset = "--no-reset" not in sys.argv
    preflight(reset)
    print(f"""
{B}GHOST PAPER · GUIDED DEMO{R}
Each step: read the {GRN}SAY{R} text aloud, press {B}Enter{R} and the browser does the clicks.
Presenters:  {CYN}A = problem + fair papers{R}   {MAG}B = locking + offline release{R}   {YEL}C = leaks + watchdog + limits{R}
Keep this terminal where you can read it; put the browser on the projector.""")
    with sync_playwright() as pw:
        P = Pilot(pw)
        steps = build_steps(P)
        i = 0
        while i < len(steps):
            header(i, len(steps), steps[i])
            k = ask()
            if k == "q":
                break
            if k == "s":
                i += 1
                continue
            if k == "b":
                i = max(0, i - 1)
                continue
            try:
                steps[i]["fn"]()
                print(f"{GRN}  ✓ done{R}")
                i += 1
            except (PWTimeout, AssertionError, Exception) as e:  # noqa: B014
                msg = str(e).splitlines()[0][:200]
                print(f"{RED}  ✗ that step didn't complete:{R} {msg}")
                print(f"{DIM}  Press Enter to retry, s to skip it, or do it by hand in the browser and press s.{R}")
        print(f"\n{B}Demo finished.{R} Close this terminal when you're done; the browser windows close with it.")
        try:
            input(f"{DIM}Press Enter to close the browser windows…{R}")
        except EOFError:
            pass
        P.browser.close()


if __name__ == "__main__":
    main()
