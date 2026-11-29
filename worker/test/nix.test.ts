import { describe, expect, it } from "vitest";
import { base64ToBytes, bytesToHex, hexToBytes } from "../src/encoding";
import { formatSha256, parseSha256 } from "../src/nix/hash";
import { fingerprint, parseNarFileName, renderNarInfo } from "../src/nix/narinfo";
import { nix32Decode, nix32Encode } from "../src/nix/nix32";
import { importNixSigningKey, signFingerprint } from "../src/nix/signing";
import { parseStorePath } from "../src/nix/storepath";
import narinfoText from "./fixtures/cache-nixos-org.narinfo?raw";
import { fixtures, parseNarInfo } from "./helpers";

const CACHE_NIXOS_ORG_KEY = "cache.nixos.org-1:6NCHdD59X431o0gWypbMrAURkbJ16ZPMQFGspcDShjY=";

async function verifyNixSig(publicKey: string, fp: string, sig: string): Promise<boolean> {
  const [keyName, keyB64] = publicKey.split(":");
  const [sigName, sigB64] = sig.split(":");
  if (keyName !== sigName) return false;
  const key = await crypto.subtle.importKey("raw", base64ToBytes(keyB64), { name: "Ed25519" }, false, ["verify"]);
  return crypto.subtle.verify("Ed25519", key, base64ToBytes(sigB64), new TextEncoder().encode(fp));
}

describe("nix32", () => {
  it.each(fixtures.nix32)("matches nix for $hex", ({ hex, nix32, sri }) => {
    expect(nix32Encode(hexToBytes(hex))).toBe(nix32);
    expect(bytesToHex(nix32Decode(nix32, 32))).toBe(hex);
    expect(bytesToHex(parseSha256(sri))).toBe(hex);
    expect(bytesToHex(parseSha256(`sha256:${hex}`))).toBe(hex);
    expect(formatSha256(parseSha256(sri))).toBe(`sha256:${nix32}`);
  });

  it("rejects invalid characters and lengths", () => {
    expect(() => nix32Decode("e".repeat(52), 32)).toThrow();
    expect(() => nix32Decode("0".repeat(51), 32)).toThrow();
  });

  it("round-trips 20-byte store path hashes", () => {
    const bytes = crypto.getRandomValues(new Uint8Array(20));
    const s = nix32Encode(bytes);
    expect(s).toHaveLength(32);
    expect(nix32Decode(s, 20)).toEqual(bytes);
  });
});

describe("store paths", () => {
  it("parses full paths and basenames", () => {
    const p = parseStorePath("/nix/store/dcg4mi1h810kl0q5skk995b8nb2idg1g-hello-2.12.3");
    expect(p).toEqual({
      hash: "dcg4mi1h810kl0q5skk995b8nb2idg1g",
      name: "hello-2.12.3",
      basename: "dcg4mi1h810kl0q5skk995b8nb2idg1g-hello-2.12.3",
    });
    expect(parseStorePath(p.basename)).toEqual(p);
  });

  it.each([
    "/nix/store/short-hello",
    "/nix/store/dcg4mi1h810kl0q5skk995b8nb2idg1e-hello", // 'e' is not in the nix32 alphabet
    "/nix/store/dcg4mi1h810kl0q5skk995b8nb2idg1g-.hidden",
    "/nix/store/dcg4mi1h810kl0q5skk995b8nb2idg1g-has/slash",
    "/other/store/dcg4mi1h810kl0q5skk995b8nb2idg1g-hello",
  ])("rejects %s", (p) => {
    expect(() => parseStorePath(p)).toThrow();
  });
});

describe("narinfo fingerprint and signatures", () => {
  it("reproduces the fingerprint cache.nixos.org signed", async () => {
    const info = parseNarInfo(narinfoText);
    const fp = fingerprint(info.StorePath, info.NarHash, Number(info.NarSize), info.References.split(" "));
    expect(await verifyNixSig(CACHE_NIXOS_ORG_KEY, fp, info.Sig)).toBe(true);
  });

  it("signs with a key from `nix key generate-secret` verifiable by its public key", async () => {
    const key = await importNixSigningKey(fixtures.nixKey.secret);
    expect(key.publicKey).toBe(fixtures.nixKey.public);
    const fp = fingerprint("/nix/store/dcg4mi1h810kl0q5skk995b8nb2idg1g-hello-2.12.3", "sha256:0w75j54iz5v5l2q0c1q2lmyc0rhyg8vmsxvlv592yaahqin14vw0", 1, []);
    const sig = await signFingerprint(key, fp);
    expect(sig.startsWith("test-cache-1:")).toBe(true);
    expect(await verifyNixSig(fixtures.nixKey.public, fp, sig)).toBe(true);
    expect(await verifyNixSig(fixtures.nixKey.public, fp + "x", sig)).toBe(false);
  });

  it("sorts references in both fingerprint and rendering", () => {
    const a = "0000000000000000000000000000000a-a";
    const b = "1111111111111111111111111111111b-b";
    expect(fingerprint("/nix/store/x", "sha256:h", 1, [b, a])).toBe(
      `1;/nix/store/x;sha256:h;1;/nix/store/${a},/nix/store/${b}`,
    );
    const text = renderNarInfo({
      storePath: "/nix/store/x",
      narHash: `sha256:${"f".repeat(52)}`,
      narSize: 1,
      fileSize: 1,
      compression: "zstd",
      references: [b, a],
      deriver: null,
      ca: null,
      sig: "k:s",
    });
    expect(text).toContain(`References: ${a} ${b}\n`);
    expect(text).toContain(`URL: nar/${"f".repeat(52)}.nar.zst\n`);
    expect(text).not.toContain("Deriver:");
  });

  it("parses NAR file names", () => {
    const h = "0w75j54iz5v5l2q0c1q2lmyc0rhyg8vmsxvlv592yaahqin14vw0";
    expect(parseNarFileName(`${h}.nar.zst`)).toEqual({ narHash: `sha256:${h}`, ext: ".zst" });
    expect(parseNarFileName(`${h}.nar`)).toEqual({ narHash: `sha256:${h}`, ext: "" });
    expect(parseNarFileName(`../${h}.nar`)).toBeNull();
  });
});
