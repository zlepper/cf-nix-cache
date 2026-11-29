import { base64ToBytes, bytesToHex, hexToBytes } from "../encoding";
import { nix32Decode, nix32Encode, nix32Length } from "./nix32";

const SHA256_BYTES = 32;

/**
 * Parse a sha256 hash in any of the encodings Nix emits:
 *   sha256:<nix32>  sha256:<hex>  sha256-<base64> (SRI)  or a bare nix32/hex digest.
 */
export function parseSha256(input: string): Uint8Array {
  let rest = input.trim();
  if (rest.startsWith("sha256-")) {
    const bytes = base64ToBytes(rest.slice("sha256-".length));
    if (bytes.length !== SHA256_BYTES) throw new Error("SRI sha256 hash has wrong length");
    return bytes;
  }
  if (rest.startsWith("sha256:")) rest = rest.slice("sha256:".length);
  if (rest.length === nix32Length(SHA256_BYTES)) return nix32Decode(rest, SHA256_BYTES);
  if (rest.length === SHA256_BYTES * 2) return hexToBytes(rest);
  throw new Error(`unrecognised sha256 hash '${input}'`);
}

/** Canonical narinfo form: sha256:<nix32>. */
export function formatSha256(bytes: Uint8Array): string {
  return `sha256:${nix32Encode(bytes)}`;
}

export function sha256ToNix32(input: string): string {
  return nix32Encode(parseSha256(input));
}

export function sha256ToHex(input: string): string {
  return bytesToHex(parseSha256(input));
}
