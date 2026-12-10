/**
 * Browser implementation of the Ghost Paper protocol primitives.
 * Mirrors backend/ghostpaper/crypto exactly (cross-checked by tests).
 * Libraries: @noble/curves (Ed25519/X25519), @noble/hashes (SHA-256, HKDF),
 * @noble/ciphers (AES-256-GCM) - audited, dependency-free implementations.
 */
import { ed25519, x25519 } from "@noble/curves/ed25519";
import { gcm } from "@noble/ciphers/aes";
import { hkdf } from "@noble/hashes/hkdf";
import { sha256 } from "@noble/hashes/sha256";
import { randomBytes } from "@noble/hashes/utils";

export const te = new TextEncoder();
export const td = new TextDecoder();

export class CryptoError extends Error {
  constructor(public code: string, message: string) {
    super(message);
  }
}

export function b64e(b: Uint8Array): string {
  let s = "";
  for (let i = 0; i < b.length; i++) s += String.fromCharCode(b[i]);
  return btoa(s).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

export function b64d(s: string): Uint8Array {
  const t = s.trim().replace(/-/g, "+").replace(/_/g, "/");
  const bin = atob(t + "=".repeat((4 - (t.length % 4)) % 4));
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

export function hex(b: Uint8Array): string {
  return Array.from(b, (x) => x.toString(16).padStart(2, "0")).join("");
}

export function unhex(h: string): Uint8Array {
  const out = new Uint8Array(h.length / 2);
  for (let i = 0; i < out.length; i++) out[i] = parseInt(h.substr(i * 2, 2), 16);
  return out;
}

export function concat(...parts: Uint8Array[]): Uint8Array {
  const n = parts.reduce((a, p) => a + p.length, 0);
  const out = new Uint8Array(n);
  let o = 0;
  for (const p of parts) {
    out.set(p, o);
    o += p.length;
  }
  return out;
}

export function eq(a: Uint8Array, b: Uint8Array): boolean {
  if (a.length !== b.length) return false;
  let d = 0;
  for (let i = 0; i < a.length; i++) d |= a[i] ^ b[i];
  return d === 0;
}

export const H = (...parts: Uint8Array[]) => sha256(concat(...parts));
export const kdf = (ikm: Uint8Array, salt: Uint8Array, info: Uint8Array, len = 32) => hkdf(sha256, ikm, salt, info, len);
export const xpub = (sk: Uint8Array) => x25519.getPublicKey(sk);
export const xdh = (sk: Uint8Array, pk: Uint8Array) => {
  try {
    return x25519.getSharedSecret(sk, pk);
  } catch {
    throw new CryptoError("BAD_KEY", "invalid X25519 public key");
  }
};
export const edSign = (msg: Uint8Array, sk: Uint8Array) => ed25519.sign(msg, sk);
export const edPub = (sk: Uint8Array) => ed25519.getPublicKey(sk);
export const edVerify = (sig: Uint8Array, msg: Uint8Array, pk: Uint8Array) => {
  try {
    return ed25519.verify(sig, msg, pk);
  } catch {
    return false;
  }
};
export { randomBytes };

/** Deterministic JSON identical to Python json.dumps(sort_keys=True, separators=(",",":")) for ASCII data. */
export function canonical(v: unknown): string {
  if (v === null || typeof v !== "object") return JSON.stringify(v);
  if (Array.isArray(v)) return "[" + v.map(canonical).join(",") + "]";
  const o = v as Record<string, unknown>;
  return "{" + Object.keys(o).sort().map((k) => JSON.stringify(k) + ":" + canonical(o[k])).join(",") + "}";
}

export function aeadEncrypt(key: Uint8Array, pt: Uint8Array, aad: Uint8Array): { nonce: Uint8Array; ct: Uint8Array } {
  const nonce = randomBytes(12);
  return { nonce, ct: gcm(key, nonce, aad).encrypt(pt) };
}

export function aeadDecrypt(key: Uint8Array, nonce: Uint8Array, ct: Uint8Array, aad: Uint8Array): Uint8Array {
  try {
    return gcm(key, nonce, aad).decrypt(ct);
  } catch {
    throw new CryptoError("DECRYPT_FAILED", "authenticated decryption failed (wrong key or tampered data)");
  }
}

const SEAL_INFO = "ghostpaper/seal/v1";

/** ECIES sealed box: eph_pk(32) || nonce(12) || ct+tag */
export function seal(recipientPk: Uint8Array, pt: Uint8Array, label: string): Uint8Array {
  const eph = randomBytes(32);
  const ephPk = xpub(eph);
  const key = kdf(xdh(eph, recipientPk), concat(ephPk, recipientPk), te.encode(SEAL_INFO + "|" + label));
  const { nonce, ct } = aeadEncrypt(key, pt, te.encode(label));
  return concat(ephPk, nonce, ct);
}

export function openSealed(sk: Uint8Array, blob: Uint8Array, label: string): Uint8Array {
  if (blob.length < 60) throw new CryptoError("MALFORMED", "sealed blob too short");
  const ephPk = blob.slice(0, 32);
  const key = kdf(xdh(sk, ephPk), concat(ephPk, xpub(sk)), te.encode(SEAL_INFO + "|" + label));
  return aeadDecrypt(key, blob.slice(32, 44), blob.slice(44), te.encode(label));
}

/** Two-condition sealed box (v2): the key needs BOTH the release server's X25519 secret
 * and the time beacon's secret for epoch T. Mirrors primitives.seal2 (no v1 fallback).
 * Output: 0x02 || eph_pk(32) || nonce(12) || ct+tag. */
const SEAL2_INFO = "ghostpaper/seal2/v1";
export function seal2(rsPk: Uint8Array, timePk: Uint8Array, pt: Uint8Array, context: Uint8Array): Uint8Array {
  const eph = randomBytes(32);
  const ephPk = xpub(eph);
  const ikm = concat(xdh(eph, rsPk), xdh(eph, timePk));
  const key = kdf(ikm, H(ephPk, rsPk, timePk), concat(te.encode(SEAL2_INFO + "|"), H(context)));
  const aad = concat(new Uint8Array([2]), context);
  const { nonce, ct } = aeadEncrypt(key, pt, aad);
  return concat(new Uint8Array([2]), ephPk, nonce, ct);
}

/* ------------------------------------------------------------- Merkle (RFC 6962) */
export const leafHash = (d: Uint8Array) => H(new Uint8Array([0]), d);
export const nodeHash = (l: Uint8Array, r: Uint8Array) => H(new Uint8Array([1]), l, r);

export function verifyPath(leaf: Uint8Array, index: number, size: number, path: Uint8Array[], root: Uint8Array): boolean {
  if (index >= size || size === 0) return false;
  let fn = index;
  let sn = size - 1;
  let r = leaf;
  for (const p of path) {
    if (sn === 0) return false;
    if (fn % 2 === 1 || fn === sn) {
      r = nodeHash(p, r);
      if (fn % 2 === 0) {
        while (fn % 2 === 0 && fn !== 0) {
          fn >>= 1;
          sn >>= 1;
        }
      }
    } else {
      r = nodeHash(r, p);
    }
    fn >>= 1;
    sn >>= 1;
  }
  return sn === 0 && eq(r, root);
}

export function u32(n: number): Uint8Array {
  const b = new Uint8Array(4);
  new DataView(b.buffer).setUint32(0, n, false);
  return b;
}
export function u16(n: number): Uint8Array {
  const b = new Uint8Array(2);
  new DataView(b.buffer).setUint16(0, n, false);
  return b;
}
export function u64(n: number): Uint8Array {
  const b = new Uint8Array(8);
  new DataView(b.buffer).setBigUint64(0, BigInt(n), false);
  return b;
}
