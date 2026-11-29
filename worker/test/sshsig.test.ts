import { describe, expect, it } from "vitest";
import { fingerprint, parseAuthorizedKey, verifySshSig } from "../src/auth/sshsig";
import { fixtures, generateSshKey } from "./helpers";

const NS = "cf-nix-cache";

describe("SSHSIG verification against ssh-keygen output", () => {
  const cases = Object.entries(fixtures.sshsig);

  it.each(cases)("%s: accepts a valid signature", async (_name, f) => {
    const key = await verifySshSig(f.signature, f.message, NS);
    expect(await fingerprint(key)).toBe(f.fingerprint);
    expect(await fingerprint(parseAuthorizedKey(f.publicKey))).toBe(f.fingerprint);
  });

  it.each(cases)("%s: rejects a tampered message", async (_name, f) => {
    await expect(verifySshSig(f.signature, f.message.replace("read,push", "read,push,admin"), NS)).rejects.toThrow(
      /verification failed/,
    );
  });

  it.each(cases)("%s: rejects a signature made for another namespace", async (_name, f) => {
    await expect(verifySshSig(f.otherNamespaceSignature, f.message, NS)).rejects.toThrow(/namespace/);
  });

  it("rejects garbage", async () => {
    await expect(verifySshSig("not a signature", "m", NS)).rejects.toThrow();
    await expect(
      verifySshSig("-----BEGIN SSH SIGNATURE-----\nAAAA\n-----END SSH SIGNATURE-----", "m", NS),
    ).rejects.toThrow();
  });
});

describe("test signer", () => {
  it("produces signatures the verifier accepts (and only for the signed message)", async () => {
    const key = await generateSshKey();
    const sig = await key.sign("hello");
    const pk = await verifySshSig(sig, "hello", NS);
    expect(await fingerprint(pk)).toBe(await fingerprint(parseAuthorizedKey(key.publicKey)));
    await expect(verifySshSig(sig, "hello!", NS)).rejects.toThrow();
  });
});
