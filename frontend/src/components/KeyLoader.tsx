import { useState } from "react";
import { checkKeyfile, type Keyfile } from "../crypto/protocol";
import { Hash } from "./ui";

/** Load a private key file into memory. The key never leaves the browser;
 * it is kept in sessionStorage only if the operator opts in. */
export function KeyLoader({ kind, value, onChange, storageKey, expectPk, hint }: {
  kind: string;
  value: Keyfile | null;
  onChange: (k: Keyfile | null) => void;
  storageKey: string;
  expectPk?: string;
  hint?: string;
}) {
  const [err, setErr] = useState<string | null>(null);
  const [remember, setRemember] = useState(true);
  async function load(file: File) {
    setErr(null);
    try {
      const kf = JSON.parse(await file.text()) as Keyfile;
      if (!kf.ed25519_sk || !kf.x25519_sk) throw new Error("not a Ghost Paper key file");
      if (!checkKeyfile(kf)) throw new Error("key file is internally inconsistent (public keys do not match private keys)");
      if (expectPk && kf.ed25519_pk !== expectPk) throw new Error("this key does not match the credential registered for your account");
      if (remember) sessionStorage.setItem(storageKey, JSON.stringify(kf));
      onChange(kf);
    } catch (e) {
      setErr((e as Error).message);
    }
  }
  if (value)
    return (
      <div className="row between">
        <div>
          <div className="label">{kind} key loaded · local only</div>
          <div style={{ marginTop: 4 }}><Hash v={value.ed25519_pk} n={14} /></div>
        </div>
        <button className="btn sm" onClick={() => { sessionStorage.removeItem(storageKey); onChange(null); }}>Unload key</button>
      </div>
    );
  return (
    <div className="stack">
      <label className="field">
        <span>{kind} private key file (.json)</span>
        <input type="file" accept="application/json,.json" onChange={(e) => e.target.files?.[0] && load(e.target.files[0])} />
      </label>
      <label className="row" style={{ gap: 8, fontSize: 12.5 }}>
        <input type="checkbox" style={{ width: "auto" }} checked={remember} onChange={(e) => setRemember(e.target.checked)} /> Keep for this browser tab only (sessionStorage)
      </label>
      {hint && <p className="muted" style={{ fontSize: 12 }}>{hint}</p>}
      {err && <div className="alert bad">{err}</div>}
    </div>
  );
}

export function loadStoredKey(storageKey: string): Keyfile | null {
  try {
    const s = sessionStorage.getItem(storageKey);
    return s ? (JSON.parse(s) as Keyfile) : null;
  } catch {
    return null;
  }
}
