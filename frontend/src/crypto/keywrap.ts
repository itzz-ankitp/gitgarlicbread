/**
 * Passphrase-wrapped device keys (audit P1-4).
 *
 * Raw private-key bytes are NEVER written to IndexedDB / sessionStorage. The
 * key file is encrypted with WebCrypto (vetted platform primitives):
 *   KEK = PBKDF2-HMAC-SHA256(passphrase, random 16-byte salt, 600 000 iterations)
 *   blob = AES-256-GCM(KEK, random 12-byte IV, keyfile JSON, AAD = canonical(public metadata))
 * Only {salt, iv, ciphertext, public metadata} are persisted. The decrypted key
 * lives in memory only and is dropped when the terminal is locked or reloaded.
 *
 * Limitation (documented): a stolen device can still be attacked offline by
 * guessing the passphrase; PBKDF2 only slows that down. Non-extractable,
 * hardware-backed keys (WebAuthn / platform key stores) are the production path.
 */
import { CryptoError, b64d, b64e, canonical, te, td } from "./core";
import type { Keyfile } from "./protocol";

export const KDF_ITERATIONS = 600_000;
export const MIN_PASSPHRASE = 10;

export interface WrappedKey {
  v: 1;
  alg: "PBKDF2-SHA256/AES-256-GCM";
  iterations: number;
  salt: string;
  iv: string;
  ct: string;
  pub: { kind: string; id: string; ed25519_pk: string; x25519_pk: string; slot?: number; centre_id?: number };
}

const subtle = () => {
  const s = globalThis.crypto?.subtle;
  if (!s) throw new CryptoError("NO_WEBCRYPTO", "WebCrypto is unavailable (a secure context is required)");
  return s;
};

const buf = (u: Uint8Array) => u as unknown as BufferSource;

async function kek(passphrase: string, salt: Uint8Array, iterations: number): Promise<CryptoKey> {
  const base = await subtle().importKey("raw", buf(te.encode(passphrase)), "PBKDF2", false, ["deriveKey"]);
  return subtle().deriveKey({ name: "PBKDF2", hash: "SHA-256", salt: buf(salt), iterations }, base, { name: "AES-GCM", length: 256 }, false, ["encrypt", "decrypt"]);
}

export function publicPart(kf: Keyfile): WrappedKey["pub"] {
  const p: WrappedKey["pub"] = { kind: kf.kind, id: kf.id, ed25519_pk: kf.ed25519_pk, x25519_pk: kf.x25519_pk };
  if (kf.slot !== undefined) p.slot = kf.slot;
  if (kf.centre_id !== undefined) p.centre_id = kf.centre_id;
  return p;
}

export async function wrapKeyfile(kf: Keyfile, passphrase: string, iterations = KDF_ITERATIONS): Promise<WrappedKey> {
  if (passphrase.length < MIN_PASSPHRASE) throw new CryptoError("WEAK_PASSPHRASE", `passphrase must be at least ${MIN_PASSPHRASE} characters`);
  const salt = globalThis.crypto.getRandomValues(new Uint8Array(16));
  const iv = globalThis.crypto.getRandomValues(new Uint8Array(12));
  const pub = publicPart(kf);
  const k = await kek(passphrase, salt, iterations);
  const ct = new Uint8Array(await subtle().encrypt({ name: "AES-GCM", iv: buf(iv), additionalData: buf(te.encode(canonical(pub))) }, k, buf(te.encode(JSON.stringify(kf)))));
  return { v: 1, alg: "PBKDF2-SHA256/AES-256-GCM", iterations, salt: b64e(salt), iv: b64e(iv), ct: b64e(ct), pub };
}

export async function unwrapKeyfile(w: WrappedKey, passphrase: string): Promise<Keyfile> {
  if (w.v !== 1 || w.alg !== "PBKDF2-SHA256/AES-256-GCM") throw new CryptoError("UNSUPPORTED", "unsupported wrapped-key format");
  const k = await kek(passphrase, b64d(w.salt), w.iterations);
  let pt: Uint8Array;
  try {
    pt = new Uint8Array(await subtle().decrypt({ name: "AES-GCM", iv: buf(b64d(w.iv)), additionalData: buf(te.encode(canonical(w.pub))) }, k, buf(b64d(w.ct))));
  } catch {
    throw new CryptoError("BAD_PASSPHRASE", "wrong passphrase (or the stored key was tampered with)");
  }
  const kf = JSON.parse(td.decode(pt)) as Keyfile;
  if (kf.ed25519_pk !== w.pub.ed25519_pk || kf.x25519_pk !== w.pub.x25519_pk) throw new CryptoError("TAMPERED", "stored key does not match its public metadata");
  return kf;
}

/** True if `value` (anything about to be persisted) contains any private-key material of `kf`. */
export function containsSecret(value: unknown, kf: Keyfile): boolean {
  const s = JSON.stringify(value) ?? "";
  return [kf.ed25519_sk, kf.x25519_sk].some((sk) => sk && s.includes(sk));
}
