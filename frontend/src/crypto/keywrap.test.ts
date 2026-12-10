import { describe, expect, it } from "vitest";
import { b64d, b64e, edVerify, te, xpub } from "./core";
import { KDF_ITERATIONS, containsSecret, unwrapKeyfile, wrapKeyfile } from "./keywrap";
import { checkKeyfile, enrollmentStatement, trusteeEnroll, type Keyfile } from "./protocol";

function sampleKey(): Keyfile {
  return trusteeEnroll("GPT-abcdefghijklmnopqrstuvwxyz", 3, "trustee3", 1).keyfile;
}

describe("passphrase-wrapped device keys (P1-4)", () => {
  it("persisted form contains no private-key material and round-trips with the right passphrase", async () => {
    const kf = sampleKey();
    const w = await wrapKeyfile(kf, "correct horse battery", 2000);
    // what the terminal would hand to IndexedDB
    const persisted = { wrappedKey: w, events: [], bundles: {} };
    expect(containsSecret(persisted, kf)).toBe(false);
    expect(JSON.stringify(persisted)).not.toContain(kf.ed25519_sk);
    expect(JSON.stringify(persisted)).not.toContain(kf.x25519_sk);
    // raw bytes of the secret do not appear either (not even base64 of the raw seed)
    const raw = b64d(kf.ed25519_sk);
    expect(JSON.stringify(persisted)).not.toContain(b64e(raw.slice(0, 24)));
    const back = await unwrapKeyfile(w, "correct horse battery");
    expect(back).toEqual(kf);
    expect(checkKeyfile(back)).toBe(true);
  });

  it("rejects a wrong passphrase, tampered metadata and weak passphrases", async () => {
    const kf = sampleKey();
    const w = await wrapKeyfile(kf, "correct horse battery", 2000);
    await expect(unwrapKeyfile(w, "wrong passphrase!!")).rejects.toThrow(/wrong passphrase/);
    const swapped = { ...w, pub: { ...w.pub, ed25519_pk: sampleKey().ed25519_pk } };
    await expect(unwrapKeyfile(swapped, "correct horse battery")).rejects.toThrow();
    await expect(wrapKeyfile(kf, "short")).rejects.toThrow(/at least/);
  });

  it("uses the production work factor by default", async () => {
    const w = await wrapKeyfile(sampleKey(), "correct horse battery");
    expect(w.iterations).toBe(KDF_ITERATIONS);
    expect(KDF_ITERATIONS).toBeGreaterThanOrEqual(600_000);
  });
});

describe("trustee device enrolment (P1-1)", () => {
  it("generates consistent keys locally and a statement signed by the new key", () => {
    const { keyfile, request } = trusteeEnroll(" GPT-invitation-code-123456 ", 2, "trustee2", 4);
    expect(checkKeyfile(keyfile)).toBe(true);
    expect(b64e(xpub(b64d(keyfile.x25519_sk)))).toBe(request.x25519_pk);
    expect(request.message).toBe(enrollmentStatement("GPT-invitation-code-123456", 2, "trustee2", request.ed25519_pk, request.x25519_pk, 4));
    expect(edVerify(b64d(request.signature), te.encode(request.message), b64d(request.ed25519_pk))).toBe(true);
    expect(JSON.stringify(request)).not.toContain(keyfile.ed25519_sk);
    expect(JSON.stringify(request)).not.toContain(keyfile.x25519_sk);
  });
});

import { normalizeReleaseText } from "./protocol";
describe("SMS transport segmentation (P3)", () => {
  it("reassembles a two-segment, grouped SMS into the exact 198-char code", () => {
    const code = "A".repeat(100) + "b-_9".repeat(24) + "zz";
    const grouped = (code.match(/.{1,6}/g) ?? []).join(" ");
    const pasted = `GP1/2 ${grouped.slice(0, 120)}\nGP2/2 ${grouped.slice(120)}`;
    expect(normalizeReleaseText(pasted)).toBe(code);
  });
});
