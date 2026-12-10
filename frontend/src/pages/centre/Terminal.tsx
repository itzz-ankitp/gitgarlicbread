import { useCallback, useEffect, useRef, useState } from "react";
import { api, fmtShort, fmtTime, relTime } from "../../api";
import { useAuth } from "../../auth";
import { KeyLoader } from "../../components/KeyLoader";
import { Badge, Check, Dialog, Empty, Hash, PageHead, Panel, useToast } from "../../components/ui";
import { CryptoError, b64d, concat, edVerify, hex, H, td, te } from "../../crypto/core";
import { approvals, centreAuthSignature, decodeToken, makeEvent, unlock, verifyBundle, type Bundle, type Keyfile, type LocalEvent, type UnlockStep } from "../../crypto/protocol";
import { idbGet, idbSet } from "../../crypto/store";
import { MIN_PASSPHRASE, containsSecret, unwrapKeyfile, wrapKeyfile, type WrappedKey } from "../../crypto/keywrap";

/** Persisted device state. It NEVER contains raw private-key bytes: the device key is
 * stored only passphrase-wrapped (P1-4); the unwrapped key lives in memory (keyRef). */
interface TState {
  wrappedKey: WrappedKey | null;
  manifestPk: string | null;
  me: any | null;
  bundles: Record<string, Bundle>;
  consumed: Record<string, number>;
  events: LocalEvent[];
  syncedSeq: number;
}

const EMPTY: TState = { wrappedKey: null, manifestPk: null, me: null, bundles: {}, consumed: {}, events: [], syncedSeq: 0 };

export default function Terminal() {
  const { user } = useAuth();
  const toast = useToast();
  const KEY = `terminal:${user?.username}`;
  const [st, setSt] = useState<TState>(EMPTY);
  const [ready, setReady] = useState(false);
  const [simOffline, setSimOffline] = useState(false);
  const [netOnline, setNetOnline] = useState(navigator.onLine);
  const [busy, setBusy] = useState<string | null>(null);
  const [paper, setPaper] = useState<{ doc: any; bytes: Uint8Array; steps: UnlockStep[]; trustees: number[]; examId: number } | null>(null);
  const [failure, setFailure] = useState<{ code: string; message: string; steps: UnlockStep[] } | null>(null);
  const [smsFor, setSmsFor] = useState<number | null>(null);
  const [sms, setSms] = useState("");
  const online = netOnline && !simOffline;
  const keyRef = useRef<Keyfile | null>(null);
  const [keyfile, setKeyfile] = useState<Keyfile | null>(null);
  const [pendingKey, setPendingKey] = useState<Keyfile | null>(null);
  const [pass1, setPass1] = useState("");
  const [pass2, setPass2] = useState("");
  const [keyErr, setKeyErr] = useState<string | null>(null);
  const holdKey = (k: Keyfile | null) => {
    keyRef.current = k;
    setKeyfile(k);
  };

  // All mutations go through update(): it applies a function to the latest
  // state (never a stale closure) and persists the result to IndexedDB.
  const cur = useRef<TState>(EMPTY);
  const update = useCallback(async (fn: (s: TState) => TState) => {
    const next = fn(cur.current);
    if (keyRef.current && containsSecret(next, keyRef.current)) throw new CryptoError("KEY_LEAK", "refusing to persist private-key material");
    cur.current = next;
    setSt(next);
    await idbSet(KEY, next);
    return next;
  }, [KEY]);

  useEffect(() => {
    const on = () => setNetOnline(true), off = () => setNetOnline(false);
    window.addEventListener("online", on);
    window.addEventListener("offline", off);
    idbGet<TState & { keyfile?: unknown }>(KEY).then(async (s) => {
      if (s) {
        const { keyfile: legacyPlainKey, ...rest } = s;
        cur.current = { ...EMPTY, ...rest };
        setSt(cur.current);
        if (legacyPlainKey) {
          // an older build stored the raw device key here: scrub it immediately
          await idbSet(KEY, cur.current);
          toast("A plaintext device key from an older version was removed from this browser. Load the key file again and protect it with a passphrase.", "bad");
        }
      }
      setReady(true);
    });
    return () => {
      window.removeEventListener("online", on);
      window.removeEventListener("offline", off);
      holdKey(null); // drop the in-memory key when the terminal unmounts
    };
  }, [KEY]);

  const refreshMe = useCallback(async () => {
    if (!online) return;
    try {
      const me = await api.get("/api/centre/me");
      await update((s) => ({ ...s, me, manifestPk: s.manifestPk ?? me.manifest_pk }));
    } catch (e) {
      toast((e as Error).message, "bad");
    }
  }, [online, update, toast]);

  useEffect(() => {
    if (ready) refreshMe();
  }, [ready, refreshMe]);

  function log(s: TState, type: string, payload: Record<string, unknown>): TState {
    const kf = keyRef.current;
    if (!kf) return s;
    const ev = makeEvent(s.events[s.events.length - 1], type, payload, Math.floor(Date.now() / 1000), b64d(kf.ed25519_sk));
    return { ...s, events: [...s.events, ev] };
  }

  function chooseKeyFile(k: Keyfile | null) {
    setKeyErr(null);
    if (!k) return;
    const me0 = cur.current.me;
    if (me0 && k.ed25519_pk !== me0.centre.ed25519_pk) {
      setKeyErr("This device key does not match the credential registered for this centre.");
      return;
    }
    setPendingKey(k);
  }

  async function protectKey() {
    const k = pendingKey;
    if (!k) return;
    setKeyErr(null);
    if (pass1.length < MIN_PASSPHRASE) return setKeyErr(`Use a passphrase of at least ${MIN_PASSPHRASE} characters.`);
    if (pass1 !== pass2) return setKeyErr("The two passphrases do not match.");
    setBusy("key");
    try {
      const w = await wrapKeyfile(k, pass1);
      holdKey(k);
      await update((s) => log({ ...s, wrappedKey: w }, "DEVICE_KEY_LOADED", { ed25519_pk: k.ed25519_pk, storage: "passphrase-wrapped" }));
      setPendingKey(null);
    } catch (e) {
      setKeyErr((e as Error).message);
    } finally {
      setPass1("");
      setPass2("");
      setBusy(null);
    }
  }

  async function unlockKey() {
    const w = cur.current.wrappedKey;
    if (!w) return;
    setKeyErr(null);
    setBusy("key");
    try {
      const k = await unwrapKeyfile(w, pass1);
      holdKey(k);
      await update((s) => log(s, "DEVICE_KEY_UNLOCKED", { ed25519_pk: k.ed25519_pk }));
    } catch (e) {
      setKeyErr((e as Error).message);
    } finally {
      setPass1("");
      setBusy(null);
    }
  }

  async function lockKey() {
    await update((s) => log(s, "DEVICE_KEY_LOCKED", {}));
    holdKey(null);
  }

  async function forgetKey() {
    await update((s) => log(s, "DEVICE_KEY_REMOVED", {}));
    holdKey(null);
    await update((s) => ({ ...s, wrappedKey: null }));
  }

  async function provision(examId: number) {
    if (!online) return toast("Provisioning requires connectivity (done days before the exam).", "bad");
    setBusy(`prov-${examId}`);
    try {
      const b: Bundle = await api.get(`/api/centre/exams/${examId}/package`);
      const s0 = cur.current;
      const centreId = s0.me.centre.id;
      const mpk = s0.manifestPk ?? s0.me.manifest_pk;
      const rep = verifyBundle(b, centreId, b64d(mpk));
      if (!rep.ok) throw new Error(`package failed local verification: ${JSON.stringify(rep)}`);
      await update((s) => log({ ...s, bundles: { ...s.bundles, [examId]: b }, manifestPk: mpk }, "PACKAGE_PROVISIONED", { exam_id: examId, package_hash: b.package_hash }));
      toast(`Package for ${b.exam.code} verified against the signed manifest and stored on this device.`, "ok");
    } catch (e) {
      toast((e as Error).message, "bad");
    } finally {
      setBusy(null);
    }
  }

  async function doUnlock(tokenText: string, channel: "ONLINE" | "SMS") {
    setFailure(null);
    const s0 = cur.current;
    try {
      const kf0 = keyRef.current;
      if (!kf0) throw new CryptoError("NO_KEY", "unlock the centre device key first");
      const tok = decodeToken(tokenText);
      const nh = hex(tok.nonce);
      const b = s0.bundles[tok.examId];
      if (!b) throw new CryptoError("NO_PACKAGE", "no provisioned package for this examination on this device");
      // authenticate before trusting the nonce for replay detection
      if (!edVerify(tok.signature, concat(te.encode("GP-TOKEN-v1"), tok.body), b64d(b.package.header.rs_ed_pk)))
        throw Object.assign(new CryptoError("BAD_SIGNATURE", "release token signature invalid"), { steps: [{ label: "Release-service signature (Ed25519)", ok: false }] });
      if (s0.consumed[nh]) {
        await update((s) => log(s, "TOKEN_REPLAY", { exam_id: tok.examId, nonce: nh }));
        throw new CryptoError("REPLAY", "This release token was already consumed on this terminal. Replay recorded in the local log.");
      }
      // the centre id is the one bound to the device credential / provisioned package, never taken from the token
      const { plaintext, steps } = unlock(tok, b.package, b64d(kf0.x25519_sk), s0.me?.centre.id ?? b.centre.id, Math.floor(Date.now() / 1000));
      await update((s) => log({ ...s, consumed: { ...s.consumed, [nh]: tok.examId } }, "UNLOCK_SUCCESS", { exam_id: tok.examId, nonce: nh, trustees: approvals(tok.bitmap), paper_hash: hex(H(plaintext)), channel }));
      setPaper({ doc: JSON.parse(td.decode(plaintext)), bytes: plaintext, steps, trustees: approvals(tok.bitmap), examId: tok.examId });
      setSmsFor(null);
      setSms("");
    } catch (e) {
      const ce = e as CryptoError & { steps?: UnlockStep[] };
      if (ce.code !== "REPLAY") await update((s) => log(s, "UNLOCK_FAILED", { code: ce.code ?? "ERROR" }));
      setFailure({ code: ce.code ?? "ERROR", message: ce.message, steps: ce.steps ?? [] });
    }
  }

  async function fetchOnline(examId: number) {
    if (!online) return toast("No connectivity - use the SMS release code.", "bad");
    const kf = keyRef.current;
    if (!kf) return toast("Unlock the device key first.", "bad");
    setBusy(`tok-${examId}`);
    try {
      const ch = await api.get(`/api/centre/challenge?exam_id=${examId}`);
      const sig = centreAuthSignature(ch.message, b64d(kf.ed25519_sk));
      const r = await api.post(`/api/centre/exams/${examId}/token`, { challenge: ch.challenge, signature: sig });
      await doUnlock(r.token, "ONLINE");
    } catch (e) {
      toast((e as Error).message, "bad");
    } finally {
      setBusy(null);
    }
  }

  async function sync() {
    if (!online) return toast("Still offline - events are retained locally.", "bad");
    setBusy("sync");
    try {
      const s0 = cur.current;
      const pending = s0.events.filter((e) => e.seq > s0.syncedSeq);
      const r = await api.post("/api/centre/sync", { events: pending.length ? pending : s0.events.slice(-1) });
      await update((s) => ({ ...s, syncedSeq: Math.max(s.syncedSeq, r.head_seq) }));
      toast(`Synchronised: ${r.accepted} accepted, ${r.duplicates} duplicates ignored${r.rejected.length ? `, ${r.rejected.length} rejected` : ""}.`, r.rejected.length ? "bad" : "ok");
    } catch (e) {
      toast((e as Error).message, "bad");
    } finally {
      setBusy(null);
    }
  }

  async function exportPaper() {
    if (!paper) return;
    await update((s) => log(s, "PAPER_EXPORTED", { exam_id: paper.examId, paper_hash: hex(H(paper.bytes)) }));
    const url = URL.createObjectURL(new Blob([paper.bytes as BlobPart], { type: "application/json" }));
    const a = document.createElement("a");
    a.href = url;
    a.download = `${paper.doc.paper}.json`;
    a.click();
    URL.revokeObjectURL(url);
  }

  const me = st.me;
  const pending = st.events.filter((e) => e.seq > st.syncedSeq).length;
  const exams: any[] = me?.exams ?? Object.values(st.bundles).map((b) => ({ ...b.exam, status: "CACHED" }));

  return (
    <>
      <PageHead
        title={me ? `${me.centre.code} terminal` : "Centre terminal"}
        sub={me ? `${me.centre.name} · ${me.centre.region}` : "Device-local release terminal. Works without connectivity once provisioned."}
        actions={
          <>
            <Badge v={online ? "ONLINE" : "OFFLINE"}>{online ? "Network up" : "No network"}</Badge>
            {me && <Badge tone={me.centre.connectivity === "OFFLINE" ? "warn" : "info"}>Planned: {me.centre.connectivity}</Badge>}
            <button className={`btn ${simOffline ? "seal" : ""}`} onClick={() => setSimOffline(!simOffline)} aria-pressed={simOffline}>
              {simOffline ? "Restore network" : "Simulate network loss"}
            </button>
          </>
        }
      />
      <div className="grid">
        <div className="c5">
          <Panel title="01 · Device credential">
            {keyfile ? (
              <div className="row between">
                <div>
                  <div className="label">Centre device key loaded · unlocked in memory only</div>
                  <div style={{ marginTop: 4 }}><Hash v={keyfile.ed25519_pk} n={14} /></div>
                  <div className="muted" style={{ fontSize: 11.5, marginTop: 4 }}>Stored on this device only in passphrase-encrypted form.</div>
                </div>
                <button className="btn sm" onClick={lockKey}>Lock</button>
              </div>
            ) : pendingKey ? (
              <div className="stack">
                <p className="dim" style={{ fontSize: 13 }}>Choose a passphrase. The key is kept on this device only encrypted with it (PBKDF2 + AES-256-GCM); the raw key is never stored.</p>
                <label className="field"><span>New passphrase</span><input type="password" autoComplete="new-password" value={pass1} onChange={(e) => setPass1(e.target.value)} /></label>
                <label className="field"><span>Repeat passphrase</span><input type="password" autoComplete="new-password" value={pass2} onChange={(e) => setPass2(e.target.value)} /></label>
                <div className="row">
                  <button className="btn primary" disabled={busy === "key"} onClick={protectKey}>{busy === "key" ? "Encrypting…" : "Protect key"}</button>
                  <button className="btn ghost" onClick={() => setPendingKey(null)}>Cancel</button>
                </div>
              </div>
            ) : st.wrappedKey ? (
              <div className="stack">
                <div className="label">Centre device key stored (encrypted) · locked</div>
                <Hash v={st.wrappedKey.pub.ed25519_pk} n={14} />
                <label className="field"><span>Passphrase</span><input type="password" autoComplete="current-password" value={pass1} onChange={(e) => setPass1(e.target.value)} onKeyDown={(e) => e.key === "Enter" && unlockKey()} /></label>
                <div className="row">
                  <button className="btn primary" disabled={busy === "key"} onClick={unlockKey}>{busy === "key" ? "Unlocking…" : "Unlock device key"}</button>
                  <button className="btn ghost" onClick={forgetKey}>Remove from this device</button>
                </div>
              </div>
            ) : (
              <KeyLoader kind="Centre device" value={null} onChange={chooseKeyFile} expectPk={me?.centre.ed25519_pk}
                hint="Demo: backend/data/demo_keys/centres/CNNN.json. Without this key a stolen package cannot be decrypted, even with a valid release code." />
            )}
            {keyErr && <div className="alert bad" style={{ marginTop: 10 }}>{keyErr}</div>}
            {st.manifestPk && <dl className="kv" style={{ marginTop: 14 }}><dt>Pinned manifest key</dt><dd><Hash v={st.manifestPk} n={12} /></dd></dl>}
          </Panel>
        </div>
        <div className="c7">
          <Panel title="02 · Assigned examinations">
            {!exams.length ? <Empty title="No assignments">Packages appear here once an examination is sealed.</Empty> : (
              <table className="data">
                <thead><tr><th>Exam</th><th>Release T</th><th>Package on device</th><th /></tr></thead>
                <tbody>
                  {exams.map((e) => {
                    const b = st.bundles[e.id];
                    const passed = Date.now() / 1000 >= e.release_epoch;
                    return (
                      <tr key={e.id}>
                        <td><div className="mono">{e.code}</div><Badge v={e.status} /></td>
                        <td><div className="mono" style={{ fontSize: 12 }}>{fmtTime(e.release_epoch)}</div><div className="muted" style={{ fontSize: 11.5 }}>{relTime(e.release_epoch)}</div></td>
                        <td>{b ? <span className="ok mono" style={{ fontSize: 12 }}>✓ verified · <Hash v={b.package_hash} n={6} /></span> : <span className="muted">not provisioned</span>}</td>
                        <td style={{ whiteSpace: "nowrap" }}>
                          {!b && <button className="btn sm" disabled={!online || busy === `prov-${e.id}`} onClick={() => provision(e.id)}>{busy === `prov-${e.id}` ? "Verifying…" : "Provision"}</button>}
                          {b && <>
                            <button className="btn sm primary" disabled={!online || !keyfile || !!busy} title={!passed ? "Before T the server will refuse" : ""} onClick={() => fetchOnline(e.id)}>{busy === `tok-${e.id}` ? "Fetching…" : "Fetch release"}</button>
                            <button className="btn sm" disabled={!keyfile} onClick={() => { setSmsFor(e.id); setFailure(null); }}>SMS code</button>
                          </>}
                        </td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            )}
          </Panel>
        </div>

        {failure && smsFor == null && (
          <div className="c12">
            <div className="alert bad" role="alert">
              <div className="row between"><b>Unlock refused · {failure.code}</b><button className="btn sm" onClick={() => setFailure(null)}>Dismiss</button></div>
              <div style={{ marginTop: 6 }}>{failure.message}</div>
              {failure.steps.length > 0 && <div style={{ marginTop: 8 }}>{failure.steps.map((s, i) => <Check key={i} ok={s.ok}>{s.label}</Check>)}</div>}
            </div>
          </div>
        )}

        <div className="c12">
          <Panel title={`03 · Local signed log · ${st.events.length} events · ${pending} pending sync`} actions={<button className="btn sm" disabled={!online || !!busy || !st.events.length} onClick={sync}>{busy === "sync" ? "Synchronising…" : "Synchronise"}</button>} flush>
            {!st.events.length ? <div className="empty">No local events yet.</div> : (
              <div className="table-wrap" style={{ maxHeight: 280 }}>
                <table className="data">
                  <thead><tr><th className="n">Seq</th><th>Event</th><th>Device time</th><th>Payload</th><th>Hash</th><th>Sync</th></tr></thead>
                  <tbody>
                    {[...st.events].reverse().map((e) => (
                      <tr key={e.seq}>
                        <td className="n">{e.seq}</td><td className="mono" style={{ fontSize: 12 }}>{e.type}</td><td className="muted" style={{ fontSize: 12 }}>{fmtShort(e.device_time)}</td>
                        <td className="mono muted" style={{ fontSize: 11, maxWidth: 360, overflow: "hidden", textOverflow: "ellipsis", whiteSpace: "nowrap" }}>{JSON.stringify(e.payload)}</td>
                        <td><Hash v={e.hash} n={6} /></td><td>{e.seq <= st.syncedSeq ? <span className="ok mono" style={{ fontSize: 11 }}>✓</span> : <span className="warn mono" style={{ fontSize: 11 }}>pending</span>}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
          </Panel>
        </div>
      </div>

      {smsFor != null && (
        <Dialog title="Enter SMS release code" onClose={() => { setSmsFor(null); setFailure(null); }} footer={<><button className="btn ghost" onClick={() => { setSmsFor(null); setFailure(null); }}>Cancel</button><button className="btn seal" onClick={() => doUnlock(sms, "SMS")} disabled={!sms.trim()}>Unlock offline</button></>}>
          <p className="dim">Paste or type the code received by SMS. Verification and decryption run entirely on this device; no network is used.</p>
          <label className="field" style={{ marginTop: 12 }}>
            <span>Release code · {sms.replace(/\s/g, "").length} / 198 chars · {Math.floor((sms.replace(/\s/g, "").length * 3) / 4)} bytes</span>
            <textarea rows={4} className="mono" value={sms} onChange={(e) => { setSms(e.target.value); setFailure(null); }} spellCheck={false} />
          </label>
          {failure && (
            <div className="alert bad" role="alert" style={{ marginTop: 12 }}>
              <b>Unlock refused · {failure.code}</b>
              <div style={{ marginTop: 4 }}>{failure.message}</div>
              {failure.steps.length > 0 && <div style={{ marginTop: 8 }}>{failure.steps.map((st2, i) => <Check key={i} ok={st2.ok}>{st2.label}</Check>)}</div>}
            </div>
          )}
        </Dialog>
      )}

      {paper && (
        <Dialog wide title={`${paper.doc.paper} · unlocked`} onClose={() => setPaper(null)} footer={<><button className="btn" onClick={exportPaper}>Export canonical file (logged)</button><button className="btn primary" onClick={() => setPaper(null)}>Close</button></>}>
          <div className="grid" style={{ marginBottom: 16 }}>
            <div className="c6">{paper.steps.map((s, i) => <Check key={i} ok={s.ok}>{s.label}</Check>)}</div>
            <div className="c6">
              <dl className="kv">
                <dt>Approving trustees</dt><dd className="mono">{paper.trustees.map((t) => `T${t}`).join(" · ")}</dd>
                <dt>Paper SHA-256</dt><dd><Hash v={hex(H(paper.bytes))} n={14} /></dd>
                <dt>Questions</dt><dd className="num">{paper.doc.questions.length} · {paper.doc.total_marks} marks</dd>
              </dl>
              <p className="muted" style={{ fontSize: 12, marginTop: 10 }}>The decrypted paper is held in memory only and is not written to device storage.</p>
            </div>
          </div>
          <PaperSheet doc={paper.doc} />
        </Dialog>
      )}
    </>
  );
}

function PaperSheet({ doc }: { doc: any }) {
  const sections: Record<string, any[]> = {};
  doc.questions.forEach((q: any) => (sections[q.section] ??= []).push(q));
  return (
    <div className="paper-sheet">
      <div className="row between">
        <div>
          <div style={{ font: "500 11px var(--f-mono)", letterSpacing: ".14em", color: "#6b675f" }}>{doc.exam} · CENTRE {doc.centre}</div>
          <h2>{doc.title}</h2>
        </div>
        <div style={{ textAlign: "right", font: "400 12px var(--f-mono)", color: "#6b675f" }}>{doc.total_marks} marks<br />{doc.questions.length} questions</div>
      </div>
      {Object.entries(sections).map(([sec, qs]) => (
        <div key={sec}>
          <div className="sec">{sec}</div>
          <ol>
            {qs.map((q) => (
              <li key={q.n}>
                <b style={{ fontFamily: "var(--f-mono)", fontSize: 13 }}>{q.n}.</b>
                <div>
                  {q.stem}
                  <div className="opts">{q.options.map((o: string, i: number) => <span key={i}>({"ABCD"[i]}) {o}</span>)}</div>
                </div>
              </li>
            ))}
          </ol>
        </div>
      ))}
    </div>
  );
}
