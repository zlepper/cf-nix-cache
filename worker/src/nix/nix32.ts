// Nix's base-32 encoding (see libutil/hash.cc). Note: digits are emitted
// least-significant first, and the alphabet omits e, o, u and t.
export const NIX32_ALPHABET = "0123456789abcdfghijklmnpqrsvwxyz";

export function nix32Length(byteLength: number): number {
  return Math.floor((byteLength * 8 - 1) / 5) + 1;
}

export function nix32Encode(bytes: Uint8Array): string {
  const len = nix32Length(bytes.length);
  let out = "";
  for (let n = len - 1; n >= 0; n--) {
    const b = n * 5;
    const i = Math.floor(b / 8);
    const j = b % 8;
    const c = (bytes[i] >> j) | (i >= bytes.length - 1 ? 0 : (bytes[i + 1] << (8 - j)) & 0xff);
    out += NIX32_ALPHABET[c & 0x1f];
  }
  return out;
}

export function nix32Decode(s: string, byteLength: number): Uint8Array {
  if (s.length !== nix32Length(byteLength)) {
    throw new Error(`nix32 string has wrong length ${s.length} for ${byteLength} bytes`);
  }
  const out = new Uint8Array(byteLength);
  for (let n = 0; n < s.length; n++) {
    const c = s[s.length - n - 1];
    const digit = NIX32_ALPHABET.indexOf(c);
    if (digit < 0) throw new Error(`invalid nix32 character '${c}'`);
    const b = n * 5;
    const i = Math.floor(b / 8);
    const j = b % 8;
    out[i] |= (digit << j) & 0xff;
    const carry = digit >> (8 - j);
    if (i < byteLength - 1) {
      out[i + 1] |= carry;
    } else if (carry !== 0) {
      throw new Error("invalid nix32 string: excess bits");
    }
  }
  return out;
}
