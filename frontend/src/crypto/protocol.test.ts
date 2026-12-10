import { existsSync, readFileSync, writeFileSync } from "node:fs";
import { describe, expect, it } from "vitest";
import { b64d, b64e, hex, H } from "./core";
import { decodeToken, makeEvent, trusteeApprove, trusteeEnroll, unlock, verifyBundle, TOKEN_LEN, TOKEN_MAX, type LocalEvent } from "./protocol";

const VEC = process.env.GP_VECTORS ?? "/tmp/gp_vectors.json";
const OUT = process.env.GP_TS_OUT ?? "/tmp/gp_ts_out.json";

describe.skipIf(!existsSync(VEC))("cross-language conformance with the Python reference", () => {
  const v = existsSync(VEC) ? JSON.parse(readFileSync(VEC, "utf8")) : null;

  it("token is 148 bytes (<=200) and 198 chars as base64url", () => {
    const t = decodeToken(v.token);
    expect(t.raw.length).toBe(TOKEN_LEN);
    expect(t.raw.length).toBeLessThanOrEqual(TOKEN_MAX);
    expect(v.token.length).toBeLessThanOrEqual(200);
  });

  it("verifies the Python-built package against the signed manifest", () => {
    const r = verifyBundle(v.bundle, 42, b64d(v.manifest_pk));
    expect(r).toEqual({ centreMatches: true, packageHashMatches: true, manifestSignatureValid: true, merkleInclusion: true, ok: true });
  });

  it("unlocks offline and rejects tampering / wrong centre / expiry", () => {
    const t = decodeToken(v.token);
    const { plaintext } = unlock(t, v.bundle.package, b64d(v.centre_keyfile.x25519_sk), 42, v.now);
    expect(hex(H(plaintext))).toBe(v.paper_sha256);
    const bad = t.raw.slice();
    bad[30] ^= 1;
    expect(() => unlock(decodeToken(b64e(bad)), v.bundle.package, b64d(v.centre_keyfile.x25519_sk), 42, v.now)).toThrow(/signature/);
    expect(() => unlock(t, v.bundle.package, b64d(v.centre_keyfile.x25519_sk), 41, v.now)).toThrow(/different centre/);
    expect(() => unlock(t, v.bundle.package, b64d(v.centre_keyfile.x25519_sk), 42, t.notAfter + 1)).toThrow(/expired/);
    const pkg = structuredClone(v.bundle.package);
    pkg.header.paper_id = "X-C99";
    expect(verifyBundle({ ...v.bundle, package: pkg }, 42, b64d(v.manifest_pk)).ok).toBe(false);
  });

  it("produces trustee approvals and terminal events Python can verify", () => {
    const t = decodeToken(v.token);
    const { plaintext } = unlock(t, v.bundle.package, b64d(v.centre_keyfile.x25519_sk), 42, v.now);
    const approval = trusteeApprove(v.trustee_keyfile, v.trustee_ctx, "APPROVE", 1_800_000_050);
    const sk = b64d(v.centre_keyfile.ed25519_sk);
    const events: LocalEvent[] = [];
    events.push(makeEvent(undefined, "PACKAGE_PROVISIONED", { exam_id: 9, package_hash: v.bundle.package_hash }, 1_799_990_000, sk));
    events.push(makeEvent(events[0], "UNLOCK_SUCCESS", { exam_id: 9, nonce: hex(t.nonce), trustees: [1, 2, 4] }, v.now, sk));
    const enrol = trusteeEnroll("GPT-cross-language-invitation-0001", 4, "trustee4", 2).request;
    writeFileSync(OUT, JSON.stringify({ approval, events, enrol, unlocked_sha256: hex(H(plaintext)) }));
  });
});
