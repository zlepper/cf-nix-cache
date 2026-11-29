//! Nix's base-32 encoding and sha256 hash parsing (mirrors worker/src/nix/nix32.ts).

use anyhow::{Context, Result, bail};
use base64::Engine;

pub const ALPHABET: &[u8; 32] = b"0123456789abcdfghijklmnpqrsvwxyz";

pub fn encoded_len(byte_len: usize) -> usize {
    (byte_len * 8 - 1) / 5 + 1
}

pub fn encode(bytes: &[u8]) -> String {
    let len = encoded_len(bytes.len());
    let mut out = String::with_capacity(len);
    for n in (0..len).rev() {
        let b = n * 5;
        let i = b / 8;
        let j = b % 8;
        let low = bytes[i] >> j;
        let high = if i + 1 < bytes.len() { bytes[i + 1].checked_shl(8 - j as u32).unwrap_or(0) } else { 0 };
        out.push(ALPHABET[((low | high) & 0x1f) as usize] as char);
    }
    out
}

pub fn decode(s: &str, byte_len: usize) -> Result<Vec<u8>> {
    if s.len() != encoded_len(byte_len) {
        bail!("nix32 string has wrong length {} for {byte_len} bytes", s.len());
    }
    let mut out = vec![0u8; byte_len];
    for (n, c) in s.bytes().rev().enumerate() {
        let digit = ALPHABET.iter().position(|&a| a == c).with_context(|| format!("invalid nix32 character '{}'", c as char))? as u16;
        let b = n * 5;
        let i = b / 8;
        let j = b % 8;
        out[i] |= ((digit << j) & 0xff) as u8;
        let carry = (digit << j) >> 8;
        if i + 1 < byte_len {
            out[i + 1] |= carry as u8;
        } else if carry != 0 {
            bail!("invalid nix32 string: excess bits");
        }
    }
    Ok(out)
}

/// Parse sha256 in any form Nix emits: SRI (`sha256-<b64>`), `sha256:<nix32|hex>`, or bare.
pub fn parse_sha256(input: &str) -> Result<[u8; 32]> {
    let input = input.trim();
    let bytes = if let Some(b64) = input.strip_prefix("sha256-") {
        base64::engine::general_purpose::STANDARD.decode(b64).context("invalid SRI hash")?
    } else {
        let rest = input.strip_prefix("sha256:").unwrap_or(input);
        if rest.len() == encoded_len(32) {
            decode(rest, 32)?
        } else if rest.len() == 64 {
            hex_decode(rest)?
        } else {
            bail!("unrecognised sha256 hash '{input}'");
        }
    };
    bytes.try_into().map_err(|_| anyhow::anyhow!("sha256 hash has wrong length"))
}

pub fn hex_encode(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn hex_decode(s: &str) -> Result<Vec<u8>> {
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).context("invalid hex"))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    // Reference values produced by `nix hash convert` (see scripts/gen-fixtures.sh).
    const VECTORS: &[(&str, &str, &str)] = &[
        (
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
            "0mdqa9w1p6cmli6976v4wi0sw9r4p5prkj7lzfd1877wk11c9c73",
            "sha256-47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU=",
        ),
        (
            "806f126cc450292f52d974775d377a1e66c07ca5020706b0a065971f4991e570",
            "0w75j54iz5v5l2q0c1q2lmyc0rhyg8vmsxvlv592yaahqin14vw0",
            "sha256-gG8SbMRQKS9S2XR3XTd6HmbAfKUCBwawoGWXH0mR5XA=",
        ),
    ];

    #[test]
    fn matches_nix_reference_vectors() {
        for (hex, nix32, sri) in VECTORS {
            let bytes = hex_decode(hex).unwrap();
            assert_eq!(encode(&bytes), *nix32);
            assert_eq!(decode(nix32, 32).unwrap(), bytes);
            assert_eq!(parse_sha256(sri).unwrap().to_vec(), bytes);
            assert_eq!(parse_sha256(&format!("sha256:{nix32}")).unwrap().to_vec(), bytes);
            assert_eq!(parse_sha256(&format!("sha256:{hex}")).unwrap().to_vec(), bytes);
        }
    }

    #[test]
    fn round_trips_store_path_hashes() {
        let bytes: Vec<u8> = (0u8..20).map(|i| i.wrapping_mul(37)).collect();
        let s = encode(&bytes);
        assert_eq!(s.len(), 32);
        assert_eq!(decode(&s, 20).unwrap(), bytes);
    }

    #[test]
    fn rejects_invalid_input() {
        assert!(decode(&"e".repeat(52), 32).is_err());
        assert!(decode(&"0".repeat(51), 32).is_err());
        assert!(parse_sha256("md5:abc").is_err());
    }
}
