import { base64ToBytes, bytesToBase64, concatBytes } from "../encoding";

// DER prefix of a PKCS#8 PrivateKeyInfo for Ed25519; the 32-byte seed follows.
const ED25519_PKCS8_PREFIX = new Uint8Array([
  0x30, 0x2e, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x04, 0x22, 0x04, 0x20,
]);

export interface NixSigningKey {
  name: string;
  key: CryptoKey;
  /** "<name>:<base64 public key>", as used in trusted-public-keys. */
  publicKey: string;
}

/** Parse the output of `nix key generate-secret`: "<name>:<base64(seed || pubkey)>". */
export async function importNixSigningKey(secret: string): Promise<NixSigningKey> {
  const idx = secret.indexOf(":");
  if (idx <= 0) throw new Error("NIX_SIGNING_KEY must look like <name>:<base64>");
  const name = secret.slice(0, idx);
  const raw = base64ToBytes(secret.slice(idx + 1).trim());
  if (raw.length !== 64) throw new Error("NIX_SIGNING_KEY must decode to 64 bytes");
  const key = await crypto.subtle.importKey(
    "pkcs8",
    concatBytes(ED25519_PKCS8_PREFIX, raw.slice(0, 32)),
    { name: "Ed25519" },
    false,
    ["sign"],
  );
  return { name, key, publicKey: `${name}:${bytesToBase64(raw.slice(32))}` };
}

export async function signFingerprint(key: NixSigningKey, fingerprint: string): Promise<string> {
  const sig = await crypto.subtle.sign("Ed25519", key.key, new TextEncoder().encode(fingerprint));
  return `${key.name}:${bytesToBase64(new Uint8Array(sig))}`;
}

let cached: { secret: string; key: Promise<NixSigningKey> } | undefined;

/** Import once per isolate. */
export function signingKeyFromEnv(secret: string): Promise<NixSigningKey> {
  if (!cached || cached.secret !== secret) {
    cached = { secret, key: importNixSigningKey(secret) };
  }
  return cached.key;
}
