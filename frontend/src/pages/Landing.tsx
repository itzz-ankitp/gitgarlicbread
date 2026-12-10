import { Link } from "react-router-dom";
import { api } from "../api";
import { Mark } from "../components/Shell";
import { useApi } from "../components/ui";

const FIELDS: { name: string; bytes: number; color: string }[] = [
  { name: "version", bytes: 1, color: "#5d5b55" },
  { name: "exam id", bytes: 4, color: "#82a6c6" },
  { name: "centre id", bytes: 2, color: "#a8c2da" },
  { name: "release epoch T", bytes: 4, color: "#d9a441" },
  { name: "not after", bytes: 4, color: "#b98a33" },
  { name: "nonce", bytes: 4, color: "#8c8a82" },
  { name: "trustee bitmap", bytes: 1, color: "#93c283" },
  { name: "beacon time key", bytes: 32, color: "#e9e5db" },
  { name: "masked trustee key", bytes: 32, color: "#93c283" },
  { name: "Ed25519 signature", bytes: 64, color: "#e0533d" },
];

function TokenAnatomy() {
  const cells: string[] = [];
  FIELDS.forEach((f) => {
    for (let i = 0; i < f.bytes; i++) cells.push(f.color);
  });
  return (
    <div>
      <div className="row between" style={{ marginBottom: 10 }}>
        <span className="label">Offline release token · anatomy</span>
        <span className="num" style={{ fontSize: 12 }}>
          <b>148</b> <span className="muted">/ 200 bytes</span>
        </span>
      </div>
      <div className="bytes" role="img" aria-label="148-byte release token: header 20 bytes, time key 32, masked trustee key 32, signature 64">
        {cells.map((c, i) => (
          <span key={i} style={{ background: c, opacity: 0.88 }} />
        ))}
        {Array.from({ length: 200 - 148 }).map((_, i) => (
          <span key={`e${i}`} style={{ border: "1px solid #2a2e2b" }} />
        ))}
      </div>
      <div className="legend" style={{ marginTop: 14 }}>
        {FIELDS.map((f) => (
          <span key={f.name}>
            <i style={{ background: f.color }} />
            {f.name} <span className="muted">{f.bytes}</span>
          </span>
        ))}
        <span>
          <i style={{ border: "1px solid #3b403c" }} />
          headroom <span className="muted">52</span>
        </span>
      </div>
      <p className="muted mono" style={{ fontSize: 11.5, marginTop: 14 }}>
        Delivered as 198 base64url characters by SMS to offline centres. The encrypted paper itself was provisioned days earlier.
      </p>
    </div>
  );
}

export default function Landing() {
  const { data } = useApi(() => api.get("/api/public/overview"), []);
  return (
    <div className="lp">
      <header className="lp-nav">
        <a href="/" className="mark">
          <Mark />
          <b>Ghost Paper</b>
        </a>
        <nav aria-label="Sections">
          <a href="#generation">Generation</a>
          <a href="#release">Controlled release</a>
          <a href="#offline">Offline</a>
          <a href="#attribution">Leak attribution</a>
          <a href="#principles">Trust model</a>
        </nav>
        <Link to="/login" className="btn primary">
          Operator sign-in
        </Link>
      </header>

      <section className="lp-hero">
        <div>
          <div className="label">Examination integrity infrastructure</div>
          <h1 style={{ marginTop: 22 }}>
            Every paper distinct.
            <br />
            Sealed until <em>T</em>.
            <br />
            Every leak traceable.
          </h1>
          <p className="lede">
            Ghost Paper generates difficulty-equated papers for every centre, locks them behind a 3-of-5 trustee quorum <i>and</i> an independent time
            beacon, releases them to offline centres with a 148-byte code, and attributes leaks with stated uncertainty, without claiming more than the
            evidence supports.
          </p>
          <div className="row" style={{ marginTop: 32 }}>
            <Link to="/login" className="btn seal">
              Open the control room
            </Link>
            <a href="#release" className="btn">
              How release works
            </a>
          </div>
        </div>
        <div className="panel" style={{ alignSelf: "end" }}>
          <div className="panel-b">
            <TokenAnatomy />
          </div>
        </div>
      </section>

      <section className="lp-sec" style={{ paddingTop: 0, paddingBottom: 0 }}>
        <div className="lp-metrics">
          {[
            ["Centres", data?.centres ?? 500, `${data?.offline_centres ?? 100} offline at release`],
            ["Approved bank", data?.approved_questions ?? 3000, `${data?.topics ?? 10} topics · ${data?.setters ?? 40} setters`],
            ["Per paper", 90, "9 per topic · ≤6 per setter"],
            ["Trustees", `${data?.threshold ?? 3}/${data?.trustees ?? 5}`, "threshold to release"],
            ["Offline payload", data?.token_bytes ?? 148, `bytes of ${data?.token_limit ?? 200} allowed`],
            ["Fairness bound", "0.5", "max expected-score spread"],
          ].map(([l, v, s]) => (
            <div key={String(l)}>
              <div className="label">{l}</div>
              <div className="v num">{v}</div>
              <div className="muted" style={{ fontSize: 12, marginTop: 6 }}>{s}</div>
            </div>
          ))}
        </div>
      </section>

      <section className="lp-sec">
        <div className="lp-sec-head">
          <div className="label">§ 01 · The problem</div>
          <div>
            <h2>Identical papers cannot say where they leaked from. Unconditional trust in insiders cannot stop them leaking.</h2>
            <p>
              Large examinations depend on hundreds of people and sites. A single photograph can compromise a national sitting, and when every centre holds
              the same paper an investigation has nothing to go on. Fabricated or altered "leaks" make it worse. Connectivity failures make naive online
              release unworkable.
            </p>
          </div>
        </div>
        <div className="lp-cols">
          {[
            ["Insider threat", "No single administrator, trustee or centre can open a paper early. Not even all of them together can before T."],
            ["Premature disclosure", "Papers are encrypted to a future epoch. The key that opens them does not exist anywhere until the beacon reveals it."],
            ["Unreliable networks", "100 of 500 centres are offline at release. They unlock locally from an SMS-sized code."],
            ["Untraceable leaks", "Each centre's paper is a distinct, Rasch-equated selection: its fingerprint survives cropping, OCR and edits."],
          ].map(([h, p], i) => (
            <div key={h}>
              <span className="label">0{i + 1}</span>
              <h4>{h}</h4>
              <p>{p}</p>
            </div>
          ))}
        </div>
      </section>

      <section className="lp-sec" id="generation">
        <div className="lp-sec-head">
          <div className="label">§ 02 · Adaptive generation</div>
          <div>
            <h2>500 different papers that are, statistically, the same exam.</h2>
            <p>
              Each item carries a calibrated Rasch difficulty <span className="mono">b</span>. For every centre the engine selects 9 items per topic under a
              setter cap of 6, then runs a constrained swap search until the paper's expected score <span className="mono">Σ 1/(1+e^-(θ-b))</span> matches the
              bank target at θ = −1, 0, +1. The verified spread across all 500 papers stays below <b>0.5 marks</b> (typically ~0.24). Exposure control keeps any
              two papers overlapping by only a handful of items, and that overlap pattern is what makes a leak attributable.
            </p>
          </div>
        </div>
      </section>

      <section className="lp-sec" id="release">
        <div className="lp-sec-head">
          <div className="label">§ 03 · Controlled disclosure</div>
          <div>
            <h2>Three independent secrets. Any one missing, the paper stays sealed.</h2>
            <p>
              A centre's paper key is derived from the centre's device key, a time key held by an independent beacon until T, and a release key that can only be
              reconstructed from three of five trustees' Shamir shares. Trustees approve by signing a statement bound to the exam, request nonce and manifest
              root on their own device. A compromised database cannot forge that.
            </p>
          </div>
        </div>
        <div className="flow">
          {[
            ["Seal", "Papers encrypted per centre. Master secret split 3-of-5 and destroyed. Assignments committed to a signed, beacon-timestamped Merkle manifest."],
            ["Provision", "Encrypted packages distributed to every centre days ahead and verified locally against the manifest."],
            ["Approve", "Trustees decrypt their share locally, re-seal it to the release service, sign. Duplicates, replays and stale approvals are refused."],
            ["Release at T", "Beacon reveals the epoch key. Service combines ≥3 shares, issues a 148-byte token per centre."],
            ["Unlock & sync", "Online centres fetch with device proof-of-possession; offline centres decrypt from SMS. Signed local logs sync later."],
          ].map(([h, p], i) => (
            <div key={h}>
              <span className="n">0{i + 1}</span>
              <h5>{h}</h5>
              <p>{p}</p>
            </div>
          ))}
        </div>
      </section>

      <section className="lp-sec" id="offline">
        <div className="lp-sec-head">
          <div className="label">§ 04 · Offline release</div>
          <div>
            <h2>The paper travels early. Only the authority to open it travels at T.</h2>
            <p>
              The 200-byte limit applies to the authorisation, not the paper. The ~90-question ciphertext and its manifest proof are provisioned beforehand.
              At T the offline centre receives 148 bytes: the beacon's epoch key (self-verifying against a commitment in the package), its own trustee-derived
              key masked to its device, and a release-service signature over identifiers, validity window and trustee bitmap. Decryption then happens entirely
              on the device, which records a hash-chained, signed log for later synchronisation.
            </p>
          </div>
        </div>
      </section>

      <section className="lp-sec" id="attribution">
        <div className="lp-sec-head">
          <div className="label">§ 05 · Leak intelligence</div>
          <div>
            <h2>Evidence, probabilities and caveats. Never an accusation.</h2>
            <p>
              Investigators submit text, PDFs or screenshots. Originals are preserved write-once by SHA-256; OCR output is stored separately. Each block is
              matched against the bank (character n-grams, stem similarity, numeric fingerprints); papers are scored with Bonferroni-corrected tail
              probabilities and "explaining away" to separate mixed sources from natural overlap. Reports are signed and reproducible.
            </p>
          </div>
        </div>
        <div className="levels">
          {[
            ["Confirmed provenance", "Bit-identical to an artefact committed in the signed manifest. Proves authenticity of the copy, not who disclosed it."],
            ["Strong content correlation", "Chance probability below 10⁻¹² with at least 15 items explained."],
            ["Probable source", "Chance probability below 10⁻⁶, or a statistically significant setter-origin pattern."],
            ["Insufficient evidence", "Matches exist but no paper is implicated beyond chance."],
            ["Fabricated / unverifiable", "Under 20% of the material maps to the bank; altered 'variants' are flagged and excluded."],
          ].map(([h, p]) => (
            <div key={h}>
              <span className="display" style={{ fontSize: 22 }}>{h}</span>
              <span className="dim">{p}</span>
            </div>
          ))}
        </div>
      </section>

      <section className="lp-sec" id="principles">
        <div className="lp-sec-head">
          <div className="label">§ 06 · Trust model</div>
          <div>
            <h2>What we rely on, stated plainly.</h2>
            <p>
              Ghost Paper does not claim absolute security. Its time-bound guarantee holds if the independent time beacon does not reveal an epoch key early
              (production: a threshold drand network). The generation environment necessarily sees plaintext while building packages. A centre that has
              legitimately unlocked can still photograph its paper; attribution, not prevention, addresses that. Every claim on this page is backed by an
              automated test.
            </p>
          </div>
        </div>
        <div className="lp-cols">
          {[
            ["Established primitives only", "Ed25519, X25519, HKDF-SHA256, AES-256-GCM, Shamir over GF(2¹²⁸), RFC 6962 Merkle trees. No novel cryptography."],
            ["Keys off the server", "Trustee and centre private keys live on their devices. Server keys sit behind a KMS/HSM interface, never in the database."],
            ["Tamper-evident history", "Hash-chained audit ledger with signed checkpoints witnessed by the beacon; question versions and evidence are append-only."],
            ["Honest uncertainty", "Similarity is reported as probability with alternatives, missing evidence and limitations, never as proof of guilt."],
          ].map(([h, p], i) => (
            <div key={h}>
              <span className="label">0{i + 1}</span>
              <h4>{h}</h4>
              <p>{p}</p>
            </div>
          ))}
        </div>
      </section>

      <footer className="lp-foot">
        <span>Ghost Paper · VertechX 14 · Astra 2026 cybersecurity track</span>
        <span className="mono">Demonstration environment uses synthetic data only.</span>
      </footer>
    </div>
  );
}
