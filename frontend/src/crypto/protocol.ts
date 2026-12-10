/** Release token (148 B), centre package verification/unlock, trustee approval, terminal log. */
import {
  CryptoError, H, b64d, b64e, canonical, concat, edPub, edSign, edVerify, eq, hex, kdf, leafHash, openSealed, randomBytes, seal2, te, u16, u32, u64, unhex, verifyPath, xdh, xpub, aeadDecrypt,
} from "./core";

export const TOKEN_LEN = 148;
export const TOKEN_MAX = 200;

export interface Keyfile {
  kind: string;
  id: string;
  ed25519_sk: string;
  ed25519_pk: string;
  x25519_sk: string;
  x25519_pk: string;
  slot?: number;
  centre_id?: number;
}

export interface PackageJSON {
  header: Record<string, any>;
  nonce: string;
  ciphertext: string;
}

export interface Bundle {
  exam: { id: number; code: string; title: string; release_epoch: number; not_after: number };
  centre: { id: number; code: string };
  package: PackageJSON;
  package_hash: string;
  manifest: { root: string; size: number; signature: string; manifest_pk: string; leaf_index: number; path: string[]; timestamp: any };
}

export interface Token {
  version: number;
  examId: number;
  centreId: number;
  epoch: number;
  notAfter: number;
  nonce: Uint8Array;
  bitmap: number;
  timeSk: Uint8Array;
  masked: Uint8Array;
  signature: Uint8Array;
  body: Uint8Array;
  raw: Uint8Array;
}

/** Strip SMS transport markers (GP1/2, GP2/2) and whitespace. '/' is not base64url, so markers cannot collide with the code. */
export function normalizeReleaseText(text: string): string {
  return text.replace(/GP\d\/\d/g, "").replace(/\s+/g, "");
}

export function decodeToken(text: string): Token {
  let raw: Uint8Array;
  try {
    raw = b64d(normalizeReleaseText(text));
  } catch {
    throw new CryptoError("MALFORMED", "release code is not valid base64url");
  }
  if (raw.length !== TOKEN_LEN) throw new CryptoError("MALFORMED", `release token must be ${TOKEN_LEN} bytes, got ${raw.length}`);
  const dv = new DataView(raw.buffer, raw.byteOffset, raw.byteLength);
  const version = dv.getUint8(0);
  if (version !== 1) throw new CryptoError("MALFORMED", "unsupported token version");
  return {
    version, examId: dv.getUint32(1), centreId: dv.getUint16(5), epoch: dv.getUint32(7), notAfter: dv.getUint32(11),
    nonce: raw.slice(15, 19), bitmap: dv.getUint8(19), timeSk: raw.slice(20, 52), masked: raw.slice(52, 84), signature: raw.slice(84, 148),
    body: raw.slice(0, 84), raw,
  };
}

export const approvals = (bitmap: number) => [1, 2, 3, 4, 5].filter((s) => (bitmap >> (s - 1)) & 1);

function releaseCommit(examId: number, centreId: number, rk: Uint8Array) {
  return H(te.encode("gp/release-commit/v1"), u32(examId), u16(centreId), rk);
}

function tokenMask(shared: Uint8Array, examId: number, centreId: number, epoch: number, nonce: Uint8Array) {
  return kdf(shared, concat(u32(examId), u16(centreId), u32(epoch), nonce), te.encode("gp/token-mask/v1"));
}

export function packageHeaderBytes(p: PackageJSON) {
  return te.encode(canonical(p.header));
}

export function packageHash(p: PackageJSON): Uint8Array {
  return H(packageHeaderBytes(p), b64d(p.nonce), b64d(p.ciphertext));
}

export function manifestLeaf(p: PackageJSON): Uint8Array {
  const h = p.header;
  const data = canonical({ exam_id: h.exam_id, centre_id: h.centre_id, paper_id: h.paper_id, paper_hash: h.paper_hash, package_hash: hex(packageHash(p)), epoch: h.epoch });
  return leafHash(te.encode(data));
}

export function manifestSigningBytes(examId: number, root: Uint8Array, size: number, epoch: number) {
  return concat(te.encode("GP-MANIFEST-v1"), u32(examId), u32(size), u64(epoch), root);
}

export interface VerifyReport {
  centreMatches: boolean;
  packageHashMatches: boolean;
  manifestSignatureValid: boolean;
  merkleInclusion: boolean;
  ok: boolean;
}

/** Verify a pre-provisioned package against the pinned manifest key. */
export function verifyBundle(b: Bundle, centreId: number, manifestPk: Uint8Array): VerifyReport {
  const h = b.package.header;
  const centreMatches = h.centre_id === centreId;
  const packageHashMatches = hex(packageHash(b.package)) === b.package_hash;
  const root = unhex(b.manifest.root);
  const manifestSignatureValid = edVerify(b64d(b.manifest.signature), manifestSigningBytes(h.exam_id, root, b.manifest.size, h.epoch), manifestPk);
  const merkleInclusion = verifyPath(manifestLeaf(b.package), b.manifest.leaf_index, b.manifest.size, b.manifest.path.map(unhex), root);
  return { centreMatches, packageHashMatches, manifestSignatureValid, merkleInclusion, ok: centreMatches && packageHashMatches && manifestSignatureValid && merkleInclusion };
}

export interface UnlockStep {
  label: string;
  ok: boolean;
}

/** Offline unlock. Throws CryptoError(code) on any failure; returns plaintext bytes + trace. */
export function unlock(tok: Token, p: PackageJSON, centreXsk: Uint8Array, centreId: number, now: number): { plaintext: Uint8Array; steps: UnlockStep[] } {
  const h = p.header;
  const steps: UnlockStep[] = [];
  const step = (label: string, ok: boolean, code: string, msg: string) => {
    steps.push({ label, ok });
    if (!ok) throw Object.assign(new CryptoError(code, msg), { steps });
  };
  step("Release-service signature (Ed25519)", edVerify(tok.signature, concat(te.encode("GP-TOKEN-v1"), tok.body), b64d(h.rs_ed_pk)), "BAD_SIGNATURE", "release token signature invalid");
  step("Bound to this centre", tok.centreId === centreId && h.centre_id === centreId, "WRONG_CENTRE", "token or package is bound to a different centre");
  step("Bound to this examination", tok.examId === h.exam_id, "WRONG_EXAM", "token is bound to a different examination");
  step("Release epoch matches package", tok.epoch === h.epoch, "WRONG_EPOCH", "token epoch does not match package");
  step(`≥3 trustee approvals (${approvals(tok.bitmap).join(",")})`, approvals(tok.bitmap).length >= 3, "THRESHOLD", "token records fewer than 3 trustee approvals");
  step("Within validity window", now <= tok.notAfter, "EXPIRED", "release token has expired");
  step("Time key matches beacon commitment", eq(xpub(tok.timeSk), b64d(h.time_pk)), "BAD_TIME_KEY", "time key does not match the beacon key sealed into the package");
  const shared = xdh(centreXsk, b64d(h.rs_x_pk));
  const mask = tokenMask(shared, tok.examId, tok.centreId, tok.epoch, tok.nonce);
  const rk = tok.masked.map((x, i) => x ^ mask[i]);
  step("Trustee release key matches commitment", eq(releaseCommit(h.exam_id, h.centre_id, rk), b64d(h.release_commit)), "BAD_RELEASE_KEY", "trustee release key does not match package commitment");
  const eph = b64d(h.eph_pk);
  const hb = packageHeaderBytes(p);
  const key = kdf(concat(xdh(centreXsk, eph), xdh(tok.timeSk, eph), rk), H(hb), te.encode("ghostpaper/package/v1"));
  let pt: Uint8Array;
  try {
    pt = aeadDecrypt(key, b64d(p.nonce), b64d(p.ciphertext), hb);
    steps.push({ label: "AES-256-GCM decryption (device ⊕ time ⊕ trustees)", ok: true });
  } catch (e) {
    step("AES-256-GCM decryption (device ⊕ time ⊕ trustees)", false, "DECRYPT_FAILED", (e as Error).message);
    throw e;
  }
  step("Paper hash matches manifest", hex(H(pt)) === h.paper_hash, "HASH_MISMATCH", "decrypted paper hash mismatch");
  return { plaintext: pt, steps };
}

/* ------------------------------------------------------------- trustee */
export interface TrusteeCtx {
  request_id: number;
  request_nonce: string;
  exam_id: number;
  exam_code: string;
  epoch: number;
  manifest_root: string;
  trustee_slot: number;
  sealed_share: string;
  rs_x_pk: string;
  time_pk: string;
  trustee_pk?: string;
}

export function reshareContext(ctx: TrusteeCtx, trusteePk: string): Uint8Array {
  return te.encode(canonical({
    domain: "GP-RESHARE-v2", exam_id: ctx.exam_id, request_id: ctx.request_id, request_nonce: ctx.request_nonce,
    epoch: ctx.epoch, manifest_root: ctx.manifest_root, trustee_slot: ctx.trustee_slot, trustee_pk: trusteePk,
  }));
}

/** v2 approval: the decrypted share is re-sealed so that BOTH the release server key and the
 * time-beacon key for T are needed to open it - the server cannot rebuild M before T. */
export function trusteeApprove(kf: Keyfile, ctx: TrusteeCtx, decision: "APPROVE" | "REJECT", issuedAt: number) {
  const slot = ctx.trustee_slot;
  let resealed: string | null = null;
  let rsHash = "";
  if (decision === "APPROVE") {
    if (!ctx.time_pk) throw new CryptoError("PROTOCOL", "request carries no time-beacon key; this examination must be resealed under protocol v2");
    const share = openSealed(b64d(kf.x25519_sk), b64d(ctx.sealed_share), `gp-share|exam:${ctx.exam_id}|slot:${slot}`);
    const blob = seal2(b64d(ctx.rs_x_pk), b64d(ctx.time_pk), share, reshareContext(ctx, kf.ed25519_pk));
    resealed = b64e(blob);
    rsHash = hex(H(blob));
  }
  const stmt = {
    domain: "GP-APPROVAL-v2", exam_id: ctx.exam_id, exam_code: ctx.exam_code, request_id: ctx.request_id, request_nonce: ctx.request_nonce,
    epoch: ctx.epoch, manifest_root: ctx.manifest_root, trustee_slot: slot, decision, issued_at: issuedAt, resealed_share_sha256: rsHash,
    share_envelope: "GP-SEAL2-v1",
  };
  const message = canonical(stmt);
  const signature = b64e(edSign(te.encode(message), b64d(kf.ed25519_sk)));
  return { request_id: ctx.request_id, message, signature, resealed_share: resealed, statement: stmt };
}

/** Check a keyfile is internally consistent (public keys derive from private keys). */
export function checkKeyfile(kf: Keyfile): boolean {
  try {
    return b64e(xpub(b64d(kf.x25519_sk))) === kf.x25519_pk && edVerify(edSign(te.encode("probe"), b64d(kf.ed25519_sk)), te.encode("probe"), b64d(kf.ed25519_pk));
  } catch {
    return false;
  }
}

/* ------------------------------------------------------------- centre terminal log */
export interface LocalEvent {
  seq: number;
  type: string;
  payload: Record<string, unknown>;
  device_time: number;
  prev_hash: string;
  hash: string;
  signature: string;
}

export function makeEvent(prev: LocalEvent | undefined, type: string, payload: Record<string, unknown>, deviceTime: number, edSk: Uint8Array): LocalEvent {
  const prevHash = prev ? prev.hash : "0".repeat(64);
  const seq = prev ? prev.seq + 1 : 1;
  const hash = hex(H(unhex(prevHash), te.encode(canonical({ seq, type, payload, device_time: deviceTime }))));
  const signature = b64e(edSign(concat(te.encode("GP-CENTRE-EVT-v1"), unhex(hash)), edSk));
  return { seq, type, payload, device_time: deviceTime, prev_hash: prevHash, hash, signature };
}

export function centreAuthSignature(message: string, edSk: Uint8Array): string {
  return b64e(edSign(te.encode(message), edSk));
}

/* ------------------------------------------------------------- trustee device enrolment (P1-1) */
/** Mirrors services/trustees.enrollment_statement. */
export function enrollmentStatement(code: string, slot: number, username: string, edPk: string, xPk: string, keyVersion: number): string {
  return canonical({
    domain: "GP-TRUSTEE-ENROLL-v1", invitation_sha256: hex(H(te.encode(code.trim()))), trustee_slot: slot, username,
    ed25519_pk: edPk, x25519_pk: xPk, key_version: keyVersion, protocol: 2,
  });
}

/** Runs entirely in the trustee's browser: generates both key pairs locally and signs the
 * enrolment statement with the new Ed25519 key (proof of possession). Only the returned
 * `request` (public keys + signature) is sent to the server. */
export function trusteeEnroll(code: string, slot: number, username: string, keyVersion: number) {
  const edSk = randomBytes(32);
  const xSk = randomBytes(32);
  const keyfile: Keyfile & { key_version: number } = {
    kind: "trustee", id: username, ed25519_sk: b64e(edSk), ed25519_pk: b64e(edPub(edSk)), x25519_sk: b64e(xSk), x25519_pk: b64e(xpub(xSk)), slot, key_version: keyVersion,
  };
  const message = enrollmentStatement(code, slot, username, keyfile.ed25519_pk, keyfile.x25519_pk, keyVersion);
  const signature = b64e(edSign(te.encode(message), edSk));
  return { keyfile, request: { invitation_code: code.trim(), ed25519_pk: keyfile.ed25519_pk, x25519_pk: keyfile.x25519_pk, key_version: keyVersion, message, signature } };
}
