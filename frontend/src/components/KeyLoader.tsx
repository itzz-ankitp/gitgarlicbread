import { useState } from "react";
import { checkKeyfile, type Keyfile } from "../crypto/protocol";
import { Hash } from "./ui";

/** Load a private key file into MEMORY ONLY. Raw private keys are never written to
 * sessionStorage / localStorage / IndexedDB (audit P1-4); reloading the page or
 * pressing "Unload key" forgets it. (The centre terminal additionally offers
 * passphrase-wrapped storage - see crypto/keywrap.ts.) */
export function KeyLoader({ kind, value, onChange, storageKey, expectPk, hint }: {
  kind: string;
  value: Keyfile | null;
  onChange: (k: Keyfile | null) => void;
  storageKey?: string;
  expectPk?: string;
  hint?: string;
}) {
  const [err, setErr] = useState<string | null>(null);
  async function load(file: File) {
    setErr(null);
    try {
      const kf = JSON.parse(await file.text()) as Keyfile;
      if (!kf.ed25519_sk || !kf.x25519_sk) throw new Error("not a Ghost Paper key file");
      if (!checkKeyfile(kf)) throw new Error("key file is internally inconsistent (public keys do not match private keys)");
      if (expectPk && kf.ed25519_pk !== expectPk) throw new Error("this key does not match the credential registered for your account");
      if (storageKey) scrubLegacyKey(storageKey);
      onChange(kf);
    } catch (e) {
      setErr((e as Error).message);
    }
  }
  if (value)
    return (
      <div className="row between">
        <div>
          <div className="label">{kind} key loaded · in memory only</div>
          <div style={{ marginTop: 4 }}><Hash v={value.ed25519_pk} n={14} /></div>
        </div>
        <button className="btn sm" onClick={() => onChange(null)}>Unload key</button>
      </div>
    );
  return (
    <div className="stack">
      <label className="field">
        <span>{kind} private key file (.json)</span>
        <input type="file" accept="application/json,.json" onChange={(e) => e.target.files?.[0] && load(e.target.files[0])} />
      </label>
      <p className="muted" style={{ fontSize: 12 }}>The key stays in this tab's memory only and is never stored by the browser.</p>
      {hint && <p className="muted" style={{ fontSize: 12 }}>{hint}</p>}
      {err && <div className="alert bad">{err}</div>}
    </div>
  );
}

/** Older builds kept raw keys in sessionStorage. Remove any such copy. */
export function scrubLegacyKey(storageKey: string) {
  try {
    sessionStorage.removeItem(storageKey);
  } catch {
    /* storage unavailable */
  }
}

/** Kept for call-site compatibility: raw keys are no longer persisted, so this only scrubs. */
export function loadStoredKey(storageKey: string): Keyfile | null {
  scrubLegacyKey(storageKey);
  return null;
}
