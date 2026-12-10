import { useEffect, useMemo, useRef, useState } from "react";
import { useLocation, useNavigate } from "react-router-dom";

/* In-app operator guide: for every screen, what it shows, what to click and what happens next.
   Shown as a collapsible strip under the top bar; the open/closed choice is remembered per screen. */

type G = { what: string; steps: [string, string][]; next?: [string, string] };

const GUIDES: [RegExp, G][] = [
  [/^\/app\/admin$/, {
    what: "The control room: live state of the whole examination network - question bank, centres, trustees and the next scheduled release.",
    steps: [["Open (Next release)", "Opens the live exam: its 4-step pipeline, trustee signatures and fairness chart."],
      ["Ledger", "Jumps to the tamper-evident audit ledger where every action is recorded."],
      ["Security operations (left)", "The cyber-physical side: RF sentinel, paper custody, transit locks, incidents."]],
    next: ["Examinations", "/app/admin/exams"],
  }],
  [/^\/app\/admin\/exams$/, {
    what: "Every examination and where it is in its life-cycle: DRAFT → GENERATED → SEALED → RELEASED.",
    steps: [["Click a row", "Opens that exam's pipeline."], ["New examination", "Creates a DRAFT exam with a release time T."]],
  }],
  [/^\/app\/admin\/exams\/[^/]+$/, {
    what: "One exam's pipeline. Each centre gets a different but equally difficult paper; nobody (not even the admin) can read them before time T.",
    steps: [["Step 01 · Run", "Generates 500 unique papers and proves they are equally hard (fairness chart below)."],
      ["Step 02 · Run", "Encrypts every paper, splits the key 3-of-5 among trustees and destroys the master secret."],
      ["Step 03 · Run", "Lets trustees sign. Sign in as trustee3 in another browser to approve."],
      ["Step 04 · Run", "Only works after T with 3 valid trustee signatures - then papers unlock at centres."],
      ["Verify assignment", "Proves which paper a centre received, from the sealed Merkle manifest."]],
  }],
  [/^\/app\/admin\/centres/, { what: "All 500 examination centres, online or SMS-only, and whether their device keys are valid.", steps: [["Revoke", "Cuts a compromised centre out - its release token will be refused."]] }],
  [/^\/app\/admin\/people/, { what: "Users and the 5 release trustees. Any 3 of 5 must sign before a paper can be opened.", steps: [["Add user", "Creates an operator account."], ["Revoke trustee", "Removes a trustee's share - remaining trustees still need 3 signatures."]] }],
  [/^\/app\/audit/, {
    what: "The audit ledger. Every sign-in, approval, release and investigation step is hash-chained; checkpoints are countersigned by an independent time beacon, so rewriting history is detectable.",
    steps: [["Verify", "Re-checks the whole chain and the beacon receipts. VALID = untouched; INVALID shows exactly where."], ["Checkpoint now", "Seals the current head with an external timestamp."]],
  }],
  [/^\/app\/sentinel$/, {
    what: "Security operations: physical-world signals (radio, paper tags, transit locks) joined with the software controls. Green PHYSICAL badges are real hardware; amber SIMULATED badges are digital twins and never count as evidence.",
    steps: [["RF Sentinel tab", "Watch the radio spectrum with the dspR-A100 or its digital twin."], ["Incidents & evidence", "Alerts grouped into incidents with a single timeline."], ["Red / Blue lab", "Run 18 attacks against the system and see what is caught."]],
    next: ["RF Sentinel", "/app/sentinel/rf"],
  }],
  [/^\/app\/sentinel\/rf/, {
    what: "Passive radio monitoring of the exam hall. It looks for unexpected transmitters (phones, hidden radios) in 433 MHz, 865 MHz, LTE uplink and 2.4 GHz bands. It only listens - it never transmits.",
    steps: [["Start digital twin", "No hardware needed. Spectrum and waterfall start moving; detections appear in amber."],
      ["Start A100 (passive RX)", "Uses the real SDR on USB. Badges turn green PHYSICAL."],
      ["Inject buttons (twin only)", "Plant a simulated hidden transmitter and watch it get detected and raised as an alert."],
      ["Stop", "Stops the sweep. Detections remain in Incidents."]],
    next: ["Incidents & evidence", "/app/sentinel/incidents"],
  }],
  [/^\/app\/sentinel\/custody/, {
    what: "Paper custody: every printed page carries a signed serial, so a leaked photo can be traced back to the centre and print run.",
    steps: [["Issue signed serials", "Creates signed serials for a print run."], ["Look up provenance", "Paste a serial (e.g. read off a leaked photo) to see where that page belongs - forged serials are refused."]],
  }],
  [/^\/app\/sentinel\/transit/, { what: "Smart locks on question-paper boxes in transit (digital twin): route, door, tamper loop. Opening needs a signed unlock authorisation.", steps: [["Watch the cards", "Route deviation or a cut tamper loop raises a HIGH alert."]] }],
  [/^\/app\/sentinel\/devices/, { what: "Every sensor and its identity key. Each device event is signed and chained; forged, replayed or out-of-order events are rejected and kept for review.", steps: [["Revoke", "Kills a stolen device's key - its next message is rejected and alerted."]] }],
  [/^\/app\/sentinel\/lab/, {
    what: "Red Team vs Blue Team lab: scripted attacks (stolen keys, forged events, early release, jamming, route diversion…) run against the real middleware, plus normal-day controls that must NOT alert.",
    steps: [["Start (one scenario)", "Plays an attack step by step; the right side shows what the defence did."], ["Run all", "Runs all 18 attacks + 3 controls and fills the matrix: prevented, detected, missed."], ["Reset", "Clears lab data only - real data is untouched."]],
  }],
  [/^\/app\/sentinel\/incidents/, { what: "Alerts correlated into incidents, each with a timeline and preserved evidence (hash-verified, write-once).", steps: [["Click an incident", "See its timeline and evidence."], ["Verify", "Re-hashes an evidence object to prove it is unchanged."]] }],
  [/^\/app\/setter/, { what: "Question setter: write questions for your assigned topics. You never see any final paper.", steps: [["New / Edit", "Draft a question, then submit it for review."]] }],
  [/^\/app\/reviewer/, { what: "Reviewer queue: check each submitted question before it enters the bank.", steps: [["Approve", "Adds it to the approved bank."], ["Return with comments", "Sends it back to the setter."]] }],
  [/^\/app\/trustee$/, {
    what: "Release trustee: approve or refuse a paper release with your own private key. The key never leaves this browser.",
    steps: [["Load key file", "Load your trustee key."], ["Sign locally", "Signs the release statement in the browser; 3 of 5 trustees are needed."]],
  }],
  [/^\/app\/trustee\/history/, { what: "Every statement you have signed, with its signature.", steps: [] }],
  [/^\/app\/centre/, {
    what: "Exam-centre terminal. The encrypted paper is downloaded days early but cannot be opened before time T.",
    steps: [["Provision", "Downloads and verifies this centre's encrypted package."], ["Fetch release", "At T, fetches the signed release token and decrypts the paper locally."],
      ["Simulate network loss", "Shows the SMS fallback: type the 148-byte signed code to unlock offline."]],
  }],
  [/^\/app\/investigator$/, { what: "Leak investigations. Upload a leaked photo or text and the system identifies which paper - and so which centre - it came from.", steps: [["Open case", "Start an investigation for an exam."]] }],
  [/^\/app\/investigator\/cases/, {
    what: "One case: evidence is stored write-once under its SHA-256, then matched against all papers.",
    steps: [["Simulate a leak", "Demo: creates a realistic leaked photo of a random centre's paper."], ["Run analysis", "Shows the matching paper, centre and confidence."]],
  }],
];

export function useGuide(path: string) {
  return GUIDES.find(([re]) => re.test(path))?.[1];
}

export function GuideStrip() {
  const { pathname } = useLocation();
  const nav = useNavigate();
  const g = useGuide(pathname);
  const key = `gp-guide:${pathname.replace(/\/[0-9a-f-]{6,}$/i, "/:id")}`;
  const [open, setOpen] = useState(true);
  useEffect(() => {
    try { setOpen(localStorage.getItem(key) !== "0"); } catch { setOpen(true); }
  }, [key]);
  if (!g) return null;
  const toggle = () => { const v = !open; setOpen(v); try { localStorage.setItem(key, v ? "1" : "0"); } catch { /* storage unavailable */ } };
  return (
    <section className={`guide ${open ? "open" : ""}`} aria-label="Guide for this screen">
      <button className="guide-t" onClick={toggle} aria-expanded={open}>
        <span className="guide-i" aria-hidden="true">?</span>
        <span className="guide-w">{g.what}</span>
        <span className="guide-c">{open ? "Hide guide" : "Show guide"}</span>
      </button>
      {open && g.steps.length > 0 && (
        <div className="guide-b">
          {g.steps.map(([a, b], i) => (
            <div key={a} className="guide-s"><span className="num">{i + 1}</span><div><b>{a}</b><p>{b}</p></div></div>
          ))}
          {g.next && <button className="btn sm guide-n" onClick={() => nav(g.next![1])}>Next: {g.next[0]} →</button>}
        </div>
      )}
    </section>
  );
}

/* ------------------------------------------------------------ Ctrl+K quick switcher */
export function Palette({ items }: { items: { to: string; label: string }[] }) {
  const [open, setOpen] = useState(false);
  const [q, setQ] = useState("");
  const [sel, setSel] = useState(0);
  const nav = useNavigate();
  const input = useRef<HTMLInputElement>(null);
  useEffect(() => {
    const h = (e: KeyboardEvent) => {
      if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === "k") { e.preventDefault(); setOpen((o) => !o); setQ(""); setSel(0); }
      if (e.key === "Escape") setOpen(false);
    };
    const o = () => { setOpen(true); setQ(""); setSel(0); };
    window.addEventListener("keydown", h);
    window.addEventListener("gp-palette", o);
    return () => { window.removeEventListener("keydown", h); window.removeEventListener("gp-palette", o); };
  }, []);
  useEffect(() => { if (open) setTimeout(() => input.current?.focus(), 0); }, [open]);
  const list = useMemo(() => items.filter((i) => i.label.toLowerCase().includes(q.toLowerCase())), [items, q]);
  if (!open) return null;
  const go = (to: string) => { setOpen(false); nav(to); };
  return (
    <div className="scrim" onClick={() => setOpen(false)}>
      <div className="palette" role="dialog" aria-label="Go to screen" onClick={(e) => e.stopPropagation()}>
        <input ref={input} value={q} placeholder="Go to…" onChange={(e) => { setQ(e.target.value); setSel(0); }}
          onKeyDown={(e) => {
            if (e.key === "ArrowDown") { e.preventDefault(); setSel((s) => Math.min(s + 1, list.length - 1)); }
            if (e.key === "ArrowUp") { e.preventDefault(); setSel((s) => Math.max(s - 1, 0)); }
            if (e.key === "Enter" && list[sel]) go(list[sel].to);
          }} />
        <div className="palette-l">
          {list.map((i, k) => (
            <button key={i.to} className={k === sel ? "on" : ""} onMouseEnter={() => setSel(k)} onClick={() => go(i.to)}>
              {i.label}<span className="mono">{i.to}</span>
            </button>
          ))}
          {!list.length && <div className="muted" style={{ padding: 14 }}>No screen matches.</div>}
        </div>
      </div>
    </div>
  );
}
