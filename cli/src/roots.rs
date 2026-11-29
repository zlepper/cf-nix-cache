//! `pin-roots`: pin many store paths through one synthetic store path.
//!
//! The synthetic path is a content-addressed text file listing the roots, with the roots as its
//! references, the same kind of store object as a `.drv` file or `builtins.toFile`. Its store path
//! can be computed (and its NAR built) without any of the roots being present locally, it is
//! signed and served like any other path, and `nix-store -r <path>` on a machine fetches the whole
//! closure in one go. Pinning it keeps that closure alive through GC.

use anyhow::{Result, bail};
use sha2::{Digest, Sha256};

use crate::api::{Api, CommitPath};
use crate::chunk::{self, SpooledNar};
use crate::nix32;
use crate::{push, store};

/// `makeStorePath` from Nix: the store path for `type:sha256:<hex>:/nix/store:<name>`.
fn make_store_path(kind: &str, hash: &[u8; 32], name: &str) -> String {
    let hex: String = hash.iter().map(|b| format!("{b:02x}")).collect();
    let digest = Sha256::digest(format!("{kind}:sha256:{hex}:/nix/store:{name}"));
    let mut compressed = [0u8; 20];
    for (i, b) in digest.iter().enumerate() {
        compressed[i % 20] ^= b;
    }
    format!("/nix/store/{}-{name}", nix32::encode(&compressed))
}

/// The store path of a text file with these contents and references (`builtins.toFile`).
pub fn text_store_path(name: &str, contents: &[u8], references: &[String]) -> String {
    let mut refs = references.to_vec();
    refs.sort();
    refs.dedup();
    let kind = std::iter::once("text".to_string()).chain(refs).collect::<Vec<_>>().join(":");
    make_store_path(&kind, &Sha256::digest(contents).into(), name)
}

/// The NAR serialisation of a single regular (non-executable) file.
pub fn nar_of_file(contents: &[u8]) -> Vec<u8> {
    fn put(out: &mut Vec<u8>, bytes: &[u8]) {
        out.extend_from_slice(&(bytes.len() as u64).to_le_bytes());
        out.extend_from_slice(bytes);
        out.resize(out.len().next_multiple_of(8), 0);
    }
    let mut nar = Vec::with_capacity(contents.len() + 128);
    for token in [&b"nix-archive-1"[..], b"(", b"type", b"regular", b"contents"] {
        put(&mut nar, token);
    }
    put(&mut nar, contents);
    put(&mut nar, b")");
    nar
}

/// Push a synthetic store path referencing `roots` and pin it as `name`. Every root must already
/// be in the cache; otherwise nothing is changed, so an incomplete set never replaces a good pin.
pub async fn pin_roots(api: &Api, name: &str, roots: &[String]) -> Result<String> {
    let mut roots = roots.to_vec();
    roots.sort();
    roots.dedup();
    if roots.is_empty() {
        bail!("no roots to pin");
    }
    let hashes: Vec<String> = roots.iter().map(|r| store::store_hash(r).map(str::to_string)).collect::<Result<_>>()?;
    let mut missing = Vec::new();
    for chunk in hashes.chunks(1000) {
        missing.extend(api.missing(chunk).await?);
    }
    if !missing.is_empty() {
        let missing: Vec<&String> = roots.iter().filter(|r| missing.iter().any(|h| r.contains(h.as_str()))).collect();
        bail!(
            "{} root(s) are not in the cache; pin '{name}' left unchanged:\n  - {}",
            missing.len(),
            missing.iter().map(|s| s.as_str()).collect::<Vec<_>>().join("\n  - ")
        );
    }

    let contents = roots.join("\n") + "\n";
    let path = text_store_path(&format!("cf-nix-cache-pin-{name}"), contents.as_bytes(), &roots);
    let nar = nar_of_file(contents.as_bytes());
    let (file, spool) = tempfile::NamedTempFile::new()?.into_parts();
    let (chunks, nar_hash, _) = chunk::chunk_into(&nar[..], nar.len() as u64, 6, api.max_chunks_per_nar().await?, file)?;
    let spooled = SpooledNar { file: spool, chunks };
    push::upload_nar(api, &spooled, &push::UploadSlots::default()).await?;
    let entry = CommitPath {
        store_path: path.clone(),
        nar_hash: format!("sha256:{}", nix32::encode(&nar_hash)),
        nar_size: nar.len() as u64,
        references: roots.clone(),
        deriver: None,
        ca: Some(format!("text:sha256:{}", nix32::encode(&Sha256::digest(contents.as_bytes())))),
        chunks: spooled.chunks.iter().map(|c| c.hash.clone()).collect(),
    };
    api.commit(&[entry], &[]).await?;
    api.set_pin(name, std::slice::from_ref(&path)).await?;
    tracing::info!("pinned {} roots as '{name}' via {path}", roots.len());
    Ok(path)
}

#[cfg(test)]
mod tests {
    use super::*;

    // Reference values from Nix 2.35:
    //   a = builtins.toFile "cf-nix-cache-test" "hello\n"
    //   b = builtins.toFile "cf-nix-cache-test-refs" "${a}\n"
    const A: &str = "/nix/store/mvn6ir8giqmhl4zf2f90abfiisdh9r9i-cf-nix-cache-test";
    const B: &str = "/nix/store/vh17knxpgkr0p9wbsm9im0gjsf0i5c7k-cf-nix-cache-test-refs";

    #[test]
    fn text_store_paths_match_nix() {
        assert_eq!(text_store_path("cf-nix-cache-test", b"hello\n", &[]), A);
        let contents = format!("{A}\n");
        assert_eq!(text_store_path("cf-nix-cache-test-refs", contents.as_bytes(), &[A.to_string()]), B);
    }

    #[test]
    fn nar_and_ca_match_nix() {
        let contents = format!("{A}\n");
        let nar = nar_of_file(contents.as_bytes());
        assert_eq!(nar.len(), 176);
        let hex: String = Sha256::digest(&nar).iter().map(|b| format!("{b:02x}")).collect();
        assert_eq!(hex, "0f70e3b6eefef3f5a4b5e14138ff96c7a8342a7e02143a76e150e6ed50102bad");
        assert_eq!(nix32::encode(&Sha256::digest(contents.as_bytes())), "199zxcgf9flmzqy11jln58l0dsbnlmgk7ixqnz0ghmlcsbjcykjz");
    }
}
