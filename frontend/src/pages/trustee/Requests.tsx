import { useState } from "react";
import { api, fmtTime, relTime } from "../../api";
import { KeyLoader, loadStoredKey } from "../../components/KeyLoader";
import { Badge, Check, Dialog, Empty, ErrorBox, Hash, Loading, PageHead, Panel, useAction, useApi } from "../../components/ui";
import { trusteeApprove, trusteeEnroll, type Keyfile } from "../../crypto/protocol";

export default function Requests() {
  const reqs = useApi(() => api.get<any[]>("/api/trustee/requests"), [], 10000);
  const [key, setKey] = useState<Keyfile | null>(() => loadStoredKey("gp-trustee-key"));
  const [sign, setSign] = useState<{ r: any; decision: "APPROVE" | "REJECT" } | null>(null);
  return (
    <>
      <PageHead
        title="Release requests"
        sub="Your approval is a signature made on this device with your own key. It is bound to one examination, one request nonce and one manifest root, so it cannot be reused. You never see paper content."
      />
      <div className="grid">
        <div className="c12">
          <Panel title="Trustee credential">
            <KeyLoader kind="Trustee" value={key} onChange={setKey} storageKey="gp-trustee-key" hint="Demo: backend/data/demo_keys/trustees/trustee-N.json. In production this key is generated and held on the trustee's own hardware." />
            <EnrolPanel onEnrolled={(k) => { setKey(k); reqs.reload(); }} />
          </Panel>
        </div>
        <div className="c12">
          {reqs.error && <ErrorBox error={reqs.error} retry={reqs.reload} />}
          {reqs.loading && !reqs.data ? <Loading /> : !reqs.data?.length ? <Panel><Empty title="No release requests">You will see requests for examinations sealed under your trustee slot.</Empty></Panel> : (
            <div className="stack">
              {reqs.data.map((r) => (
                <Panel key={r.request_id} title={`${r.exam_code} · request #${r.request_id}`} actions={<Badge v={r.status} />}>
                  <div className="grid">
                    <div className="c5">
                      <div className="display" style={{ fontSize: 26 }}>{r.exam_title}</div>
                      <dl className="kv" style={{ marginTop: 14 }}>
                        <dt>Release T</dt><dd className="mono" style={{ fontSize: 12.5 }}>{fmtTime(r.epoch)} <span className="muted">({relTime(r.epoch, r.server_time)})</span></dd>
                        <dt>Window</dt><dd className="mono" style={{ fontSize: 12 }}>{fmtTime(r.opens_at)} → {fmtTime(r.expires_at)}</dd>
                        <dt>Manifest</dt><dd><Hash v={r.manifest_root} n={14} /> <span className="muted">· {r.manifest_size} centres</span></dd>
                        <dt>Nonce</dt><dd><Hash v={r.request_nonce} /></dd>
                        <dt>Your slot</dt><dd className="mono">T{r.trustee_slot}</dd>
                      </dl>
                    </div>
                    <div className="c4">
                      <div className="label" style={{ marginBottom: 8 }}>Independent checks</div>
                      <Check ok={r.manifest_verification.signature_valid}>Manifest signature valid</Check>
                      <Check ok={r.manifest_verification.root_matches_leaves}>Root recomputes from {r.manifest_verification.size} leaves</Check>
                      <Check ok={!!r.sealed_share}>Your sealed key share is present</Check>
                      <Check ok={r.server_time >= r.opens_at && r.server_time <= r.expires_at}>Within approval window</Check>
                    </div>
                    <div className="c3">
                      <div className="label" style={{ marginBottom: 8 }}>Quorum · {r.valid_approvals}/{r.threshold}</div>
                      <div className="threshold">
                        {[1, 2, 3, 4, 5].map((s) => {
                          const a = r.approvals.find((x: any) => x.slot === s);
                          return <div key={s} className={`${a?.decision === "APPROVE" && a.signature_valid ? "on" : a?.decision === "REJECT" ? "rej" : ""}`}>T{s}</div>;
                        })}
                      </div>
                      <div style={{ marginTop: 16 }}>
                        {r.my_decision ? (
                          <div className="alert ok">You signed: <b>{r.my_decision}</b></div>
                        ) : r.status !== "OPEN" ? (
                          <div className="alert">Request is {r.status}.</div>
                        ) : (
                          <div className="row">
                            <button className="btn seal" disabled={!key} onClick={() => setSign({ r, decision: "APPROVE" })}>Approve…</button>
                            <button className="btn" disabled={!key} onClick={() => setSign({ r, decision: "REJECT" })}>Reject…</button>
                          </div>
                        )}
                        {!key && !r.my_decision && r.status === "OPEN" && <p className="muted" style={{ fontSize: 12, marginTop: 8 }}>Load your key file to sign.</p>}
                      </div>
                    </div>
                  </div>
                </Panel>
              ))}
            </div>
          )}
        </div>
      </div>
      {sign && key && <SignDialog r={sign.r} decision={sign.decision} kf={key} onClose={() => setSign(null)} onDone={() => { setSign(null); reqs.reload(); }} />}
    </>
  );
}

function SignDialog({ r, decision, kf, onClose, onDone }: { r: any; decision: "APPROVE" | "REJECT"; kf: Keyfile; onClose: () => void; onDone: () => void }) {
  const { busy, run } = useAction();
  const [err, setErr] = useState<string | null>(null);
  const [signed, setSigned] = useState<ReturnType<typeof trusteeApprove> | null>(null);
  function doSign() {
    setErr(null);
    try {
      if (kf.slot && kf.slot !== r.trustee_slot) throw new Error(`key file is for slot T${kf.slot}, request is for T${r.trustee_slot}`);
      setSigned(trusteeApprove(kf, r, decision, Math.floor(Date.now() / 1000)));
    } catch (e) {
      setErr(`Local signing failed: ${(e as Error).message}. Is this the correct key for slot T${r.trustee_slot}?`);
    }
  }
  async function submit() {
    if (!signed) return;
    const res = await run("submit", () => api.post("/api/trustee/approvals", { request_id: signed.request_id, message: signed.message, signature: signed.signature, resealed_share: signed.resealed_share }), decision === "APPROVE" ? "Approval recorded" : "Rejection recorded");
    if (res) onDone();
  }
  return (
    <Dialog wide title={`${decision === "APPROVE" ? "Approve" : "Reject"} release of ${r.exam_code}`} onClose={onClose} footer={
      <>
        <button className="btn ghost" onClick={onClose}>Cancel</button>
        {!signed ? <button className="btn primary" onClick={doSign}>Sign locally</button> : <button className={`btn ${decision === "APPROVE" ? "seal" : ""}`} disabled={!!busy} onClick={submit}>{busy ? "Submitting…" : "Submit signed statement"}</button>}
      </>
    }>
      <p className="dim">
        {decision === "APPROVE"
          ? "Your device will decrypt your Shamir share and re-encrypt it so that it opens only with BOTH the release service key and the time-beacon key for T, then sign the statement below. Three such approvals are needed; even with all five, nobody can rebuild the release secret before T."
          : "Your device will sign a rejection. No key share is transmitted."}
      </p>
      <div className="label" style={{ margin: "14px 0 6px" }}>Statement to be signed</div>
      <pre className="mono" style={{ background: "var(--ink-0)", border: "1px solid var(--rule)", padding: 12, fontSize: 12, overflow: "auto" }}>
        {JSON.stringify(signed?.statement ?? { domain: "GP-APPROVAL-v2", exam_id: r.exam_id, exam_code: r.exam_code, request_id: r.request_id, request_nonce: r.request_nonce, epoch: r.epoch, manifest_root: r.manifest_root, trustee_slot: r.trustee_slot, decision, issued_at: "<now>", resealed_share_sha256: decision === "APPROVE" ? "<computed>" : "", share_envelope: "GP-SEAL2-v1" }, null, 2)}
      </pre>
      {signed && (
        <dl className="kv" style={{ marginTop: 12 }}>
          <dt>Signature</dt><dd><Hash v={signed.signature} n={20} /></dd>
          {signed.resealed_share && <><dt>Re-sealed share</dt><dd><Hash v={signed.resealed_share} n={20} /></dd></>}
        </dl>
      )}
      {err && <div className="alert bad" style={{ marginTop: 12 }}>{err}</div>}
    </Dialog>
  );
}

/** Device enrolment ceremony: keys are generated HERE, in the browser; the server only
 * receives the public keys and a proof-of-possession signature. */
function EnrolPanel({ onEnrolled }: { onEnrolled: (k: Keyfile) => void }) {
  const me = useApi(() => api.get<any>("/api/trustee/me"), []);
  const [open, setOpen] = useState(false);
  const [code, setCode] = useState("");
  const { busy, run } = useAction();
  if (!me.data) return null;
  const pending = me.data.status === "PENDING" || !me.data.ed25519_pk;
  async function enrol() {
    const kv = (me.data.key_version ?? 0) + 1;
    const { keyfile, request } = trusteeEnroll(code, me.data.slot, me.data.username, kv);
    const ok = await run("enrol", () => api.post("/api/trustee/enroll", request), "Device enrolled - download and safeguard your key file");
    if (!ok) return;
    const url = URL.createObjectURL(new Blob([JSON.stringify(keyfile, null, 1)], { type: "application/json" }));
    const a = document.createElement("a");
    a.href = url;
    a.download = `trustee-${me.data.slot}-v${kv}.json`;
    a.click();
    URL.revokeObjectURL(url);
    setCode("");
    setOpen(false);
    me.reload();
    onEnrolled(keyfile);
  }
  return (
    <div style={{ marginTop: 14, borderTop: "1px solid var(--rule)", paddingTop: 12 }}>
      <div className="row between">
        <div className="muted" style={{ fontSize: 12.5 }}>
          Slot T{me.data.slot} · {pending ? <b>not enrolled</b> : <>key v{me.data.key_version} · {me.data.enrollment_method === "DEMO_SIMULATED" ? "demo-simulated device" : "enrolled on device"}</>}
        </div>
        {!open && <button className="btn sm" onClick={() => setOpen(true)}>{pending ? "Enrol this device…" : "Rotate key with invitation…"}</button>}
      </div>
      {open && (
        <div className="stack" style={{ marginTop: 10 }}>
          <label className="field"><span>One-time invitation code (from the examination controller, out of band)</span>
            <input value={code} onChange={(e) => setCode(e.target.value)} placeholder="GPT-…" autoComplete="off" /></label>
          <p className="muted" style={{ fontSize: 12 }}>New Ed25519 and X25519 keys are generated in this browser. Only the public keys and a signature are sent. Examinations already sealed stay bound to your previous key.</p>
          <div className="row">
            <button className="btn primary" disabled={code.trim().length < 20 || !!busy} onClick={enrol}>{busy ? "Enrolling…" : "Generate keys & enrol"}</button>
            <button className="btn ghost" onClick={() => setOpen(false)}>Cancel</button>
          </div>
        </div>
      )}
    </div>
  );
}
