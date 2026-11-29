// Verification of OpenSSH "SSHSIG" signatures (PROTOCOL.sshsig), as produced by
// `ssh-keygen -Y sign` or the ssh-key Rust crate, using WebCrypto.

import { base64ToBytes, bytesToBase64, bytesToBase64Url, concatBytes, sha256 } from "../encoding";

class SshReader {
  private off = 0;
  constructor(private readonly buf: Uint8Array) {}

  bytes(n: number): Uint8Array {
    if (this.off + n > this.buf.length) throw new Error("truncated SSH data");
    const out = this.buf.subarray(this.off, this.off + n);
    this.off += n;
    return out;
  }

  uint32(): number {
    const b = this.bytes(4);
    return ((b[0] << 24) | (b[1] << 16) | (b[2] << 8) | b[3]) >>> 0;
  }

  string(): Uint8Array {
    return this.bytes(this.uint32());
  }

  text(): string {
    return new TextDecoder().decode(this.string());
  }

  /** mpint as unsigned big-endian bytes, without leading zero padding. */
  mpint(): Uint8Array {
    const raw = this.string();
    if (raw.length > 0 && raw[0] & 0x80) throw new Error("negative mpint");
    let i = 0;
    while (i < raw.length - 1 && raw[i] === 0) i++;
    return raw.subarray(i);
  }

  end(): void {
    if (this.off !== this.buf.length) throw new Error("trailing bytes in SSH data");
  }
}

function sshString(data: Uint8Array | string): Uint8Array {
  const bytes = typeof data === "string" ? new TextEncoder().encode(data) : data;
  const len = new Uint8Array(4);
  new DataView(len.buffer).setUint32(0, bytes.length);
  return concatBytes(len, bytes);
}

export type SshPublicKey =
  | { type: "ssh-ed25519"; blob: Uint8Array; key: Uint8Array }
  | { type: "ssh-rsa"; blob: Uint8Array; e: Uint8Array; n: Uint8Array }
  | { type: "ecdsa-sha2-nistp256"; blob: Uint8Array; q: Uint8Array };

export function parsePublicKeyBlob(blob: Uint8Array): SshPublicKey {
  const r = new SshReader(blob);
  const type = r.text();
  switch (type) {
    case "ssh-ed25519": {
      const key = r.string();
      r.end();
      if (key.length !== 32) throw new Error("bad ed25519 key length");
      return { type, blob, key };
    }
    case "ssh-rsa": {
      const e = r.mpint();
      const n = r.mpint();
      r.end();
      if (n.length * 8 < 2048) throw new Error("RSA keys shorter than 2048 bits are not accepted");
      return { type, blob, e, n };
    }
    case "ecdsa-sha2-nistp256": {
      const curve = r.text();
      const q = r.string();
      r.end();
      if (curve !== "nistp256" || q.length !== 65 || q[0] !== 0x04) {
        throw new Error("bad nistp256 key");
      }
      return { type, blob, q };
    }
    default:
      throw new Error(`unsupported SSH key type '${type}'`);
  }
}

/** Parse an authorized_keys style line: "<type> <base64> [comment]". */
export function parseAuthorizedKey(line: string): SshPublicKey {
  const parts = line.trim().split(/\s+/);
  if (parts.length < 2) throw new Error("malformed public key");
  const key = parsePublicKeyBlob(base64ToBytes(parts[1]));
  if (key.type !== parts[0]) throw new Error("public key type mismatch");
  return key;
}

export function formatPublicKey(key: SshPublicKey): string {
  return `${key.type} ${bytesToBase64(key.blob)}`;
}

/** Same format as `ssh-keygen -l`: SHA256:<unpadded base64>. */
export async function fingerprint(key: SshPublicKey): Promise<string> {
  return `SHA256:${bytesToBase64(await sha256(key.blob)).replace(/=+$/, "")}`;
}

export interface SshSig {
  publicKey: SshPublicKey;
  namespace: string;
  hashAlgorithm: "sha256" | "sha512";
  sigType: string;
  sigBlob: Uint8Array;
  reserved: Uint8Array;
}

const ARMOR_BEGIN = "-----BEGIN SSH SIGNATURE-----";
const ARMOR_END = "-----END SSH SIGNATURE-----";

export function parseSshSig(armored: string): SshSig {
  const text = armored.trim();
  if (!text.startsWith(ARMOR_BEGIN) || !text.endsWith(ARMOR_END)) {
    throw new Error("signature is not an armored SSH signature");
  }
  const b64 = text.slice(ARMOR_BEGIN.length, text.length - ARMOR_END.length).replace(/\s+/g, "");
  const r = new SshReader(base64ToBytes(b64));
  if (new TextDecoder().decode(r.bytes(6)) !== "SSHSIG") throw new Error("bad SSHSIG magic");
  if (r.uint32() !== 1) throw new Error("unsupported SSHSIG version");
  const publicKey = parsePublicKeyBlob(r.string());
  const namespace = r.text();
  const reserved = r.string();
  const hashAlgorithm = r.text();
  if (hashAlgorithm !== "sha256" && hashAlgorithm !== "sha512") {
    throw new Error(`unsupported SSHSIG hash '${hashAlgorithm}'`);
  }
  const sig = new SshReader(r.string());
  r.end();
  const sigType = sig.text();
  const sigBlob = sig.string();
  sig.end();
  return { publicKey, namespace, hashAlgorithm, sigType, sigBlob, reserved };
}

function signedData(sig: SshSig, messageHash: Uint8Array): Uint8Array {
  return concatBytes(
    new TextEncoder().encode("SSHSIG"),
    sshString(sig.namespace),
    sshString(sig.reserved),
    sshString(sig.hashAlgorithm),
    sshString(messageHash),
  );
}

function leftPad(bytes: Uint8Array, len: number): Uint8Array {
  if (bytes.length > len) throw new Error("integer too large");
  const out = new Uint8Array(len);
  out.set(bytes, len - bytes.length);
  return out;
}

async function verifyRaw(sig: SshSig, data: Uint8Array): Promise<boolean> {
  const pk = sig.publicKey;
  switch (pk.type) {
    case "ssh-ed25519": {
      if (sig.sigType !== "ssh-ed25519") return false;
      const key = await crypto.subtle.importKey("raw", pk.key, { name: "Ed25519" }, false, [
        "verify",
      ]);
      return crypto.subtle.verify("Ed25519", key, sig.sigBlob, data);
    }
    case "ssh-rsa": {
      // Plain "ssh-rsa" signatures use SHA-1 and are rejected, as OpenSSH does.
      const hash =
        sig.sigType === "rsa-sha2-512" ? "SHA-512" : sig.sigType === "rsa-sha2-256" ? "SHA-256" : null;
      if (!hash) return false;
      const key = await crypto.subtle.importKey(
        "jwk",
        { kty: "RSA", n: bytesToBase64Url(pk.n), e: bytesToBase64Url(pk.e), ext: true },
        { name: "RSASSA-PKCS1-v1_5", hash },
        false,
        ["verify"],
      );
      return crypto.subtle.verify("RSASSA-PKCS1-v1_5", key, sig.sigBlob, data);
    }
    case "ecdsa-sha2-nistp256": {
      if (sig.sigType !== "ecdsa-sha2-nistp256") return false;
      const r = new SshReader(sig.sigBlob);
      const rs = concatBytes(leftPad(r.mpint(), 32), leftPad(r.mpint(), 32));
      r.end();
      const key = await crypto.subtle.importKey(
        "raw",
        pk.q,
        { name: "ECDSA", namedCurve: "P-256" },
        false,
        ["verify"],
      );
      return crypto.subtle.verify({ name: "ECDSA", hash: "SHA-256" }, key, rs, data);
    }
  }
}

/**
 * Verify an armored SSHSIG over `message` in `namespace`. Returns the signer's
 * public key on success; throws on any malformed input or failed verification.
 */
export async function verifySshSig(
  armored: string,
  message: Uint8Array | string,
  namespace: string,
): Promise<SshPublicKey> {
  const sig = parseSshSig(armored);
  if (sig.namespace !== namespace) throw new Error("signature namespace mismatch");
  const msg = typeof message === "string" ? new TextEncoder().encode(message) : message;
  const digest = new Uint8Array(
    await crypto.subtle.digest(sig.hashAlgorithm === "sha512" ? "SHA-512" : "SHA-256", msg),
  );
  if (!(await verifyRaw(sig, signedData(sig, digest)))) {
    throw new Error("signature verification failed");
  }
  return sig.publicKey;
}
