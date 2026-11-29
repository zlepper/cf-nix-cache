//! Content-defined chunking of NARs, for deduplication across store paths.
//!
//! A NAR is split with FastCDC, so an edit only changes the chunks around it and the rest are
//! shared with earlier versions of the package. Each chunk is compressed on its own, as one zstd
//! frame: the cache serves a NAR as its chunks back to back, and concatenated zstd frames are a
//! valid zstd stream. Chunks are named by the sha256 of their uncompressed bytes, so the same
//! content deduplicates no matter how it was compressed.

use std::io::{BufWriter, Read, Write};
use std::path::Path;

use anyhow::{Context, Result, bail};
use fastcdc::v2020::StreamCDC;
use sha2::{Digest, Sha256};

use crate::nix32;
use crate::store::{self, PathInfo};

/// NARs smaller than this are one chunk: most store paths are small, and splitting them would
/// only add requests and rows.
pub const SINGLE_CHUNK_BELOW: u64 = 1 << 20;
/// The average chunk size aims for about this many chunks per NAR...
const TARGET_CHUNKS: u64 = 64;
/// ...within these bounds. The upper one is fastcdc's limit (its maximum chunk size is 4x this).
const MIN_AVG: u64 = 256 * 1024;
const MAX_AVG: u64 = fastcdc::v2020::AVERAGE_MAX as u64;

/// One chunk of a spooled NAR.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Chunk {
    /// nix32 sha256 of the uncompressed bytes: the chunk's name in the cache.
    pub hash: String,
    /// Uncompressed size.
    pub size: u64,
    /// Where its compressed frame starts in the spool file.
    pub offset: u64,
    /// Compressed size.
    pub file_size: u64,
    /// nix32 sha256 of the compressed frame, which R2 verifies on upload.
    pub file_hash: String,
}

/// A NAR's compressed chunks, back to back in one temp file.
pub struct SpooledNar {
    pub file: tempfile::TempPath,
    pub chunks: Vec<Chunk>,
}

impl SpooledNar {
    pub fn file_size(&self) -> u64 {
        self.chunks.iter().map(|c| c.file_size).sum()
    }
}

/// FastCDC (min, avg, max) chunk sizes for a NAR of this size; None means one chunk.
///
/// The average is a power of two picked from the NAR's size, so successive versions of a package
/// (which have about the same size) are chunked with the same parameters and share chunks.
pub fn chunk_params(nar_size: u64) -> Option<(usize, usize, usize)> {
    if nar_size < SINGLE_CHUNK_BELOW {
        return None;
    }
    let avg = (nar_size / TARGET_CHUNKS).next_power_of_two().clamp(MIN_AVG, MAX_AVG) as usize;
    Some((avg / 4, avg, avg * 4))
}

/// Passes reads through while hashing and counting them.
struct HashingReader<R> {
    inner: R,
    hasher: Sha256,
    count: u64,
}

impl<R: Read> Read for HashingReader<R> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        let n = self.inner.read(buf)?;
        self.hasher.update(&buf[..n]);
        self.count += n as u64;
        Ok(n)
    }
}

/// Split `nar` (of `nar_size` bytes) into chunks, compressing each as its own zstd frame into
/// `out`. If that gives more than `max_chunks` chunks, the whole NAR becomes one chunk instead:
/// the frames already written are, concatenated, exactly that chunk's compressed form.
///
/// Returns the chunks plus the sha256 and length of everything read from `nar`.
pub fn chunk_into(
    nar: impl Read,
    nar_size: u64,
    level: i32,
    max_chunks: usize,
    out: impl Write,
) -> Result<(Vec<Chunk>, [u8; 32], u64)> {
    let mut reader = HashingReader { inner: nar, hasher: Sha256::new(), count: 0 };
    let mut out = BufWriter::with_capacity(1 << 20, out);
    let mut compressor = zstd::bulk::Compressor::new(level)?;
    let mut spool_hasher = Sha256::new();
    let mut chunks = Vec::new();
    let mut offset = 0u64;

    let mut add = |data: &[u8]| -> Result<()> {
        let frame = compressor.compress(data)?;
        out.write_all(&frame)?;
        spool_hasher.update(&frame);
        chunks.push(Chunk {
            hash: nix32::encode(&Sha256::digest(data)),
            size: data.len() as u64,
            offset,
            file_size: frame.len() as u64,
            file_hash: nix32::encode(&Sha256::digest(&frame)),
        });
        offset += frame.len() as u64;
        Ok(())
    };
    match chunk_params(nar_size) {
        None => {
            let mut data = Vec::with_capacity(nar_size as usize);
            reader.read_to_end(&mut data)?;
            add(&data)?;
        }
        Some((min, avg, max)) => {
            for chunk in StreamCDC::new(&mut reader, min, avg, max) {
                add(&chunk.context("reading NAR")?.data)?;
            }
        }
    }
    out.flush()?;
    let nar_hash: [u8; 32] = reader.hasher.finalize().into();

    if chunks.len() > max_chunks {
        chunks = vec![Chunk {
            hash: nix32::encode(&nar_hash),
            size: reader.count,
            offset: 0,
            file_size: offset,
            file_hash: nix32::encode(&spool_hasher.finalize()),
        }];
    }
    Ok((chunks, nar_hash, reader.count))
}

/// Dump `info.path` as a NAR, verify it against the store's narHash (so a corrupt store path is
/// never uploaded), and spool its compressed chunks to a temp file.
pub fn spool(info: &PathInfo, level: i32, max_chunks: usize, tmpdir: Option<&Path>) -> Result<SpooledNar> {
    let expected = nix32::parse_sha256(&info.nar_hash).with_context(|| format!("narHash of {}", info.path))?;
    let tmp = match tmpdir {
        Some(d) => tempfile::NamedTempFile::new_in(d)?,
        None => tempfile::NamedTempFile::new()?,
    };
    let (file, path) = tmp.into_parts();

    let mut child = store::dump_nar(&info.path)?;
    let nar = child.stdout.take().expect("stdout piped");
    let chunked = chunk_into(nar, info.nar_size, level, max_chunks, file);
    let mut stderr = String::new();
    if let Some(mut e) = child.stderr.take() {
        let _ = e.read_to_string(&mut stderr);
    }
    let status = child.wait()?;
    if !status.success() {
        bail!("nix-store --dump {} failed: {}", info.path, stderr.trim());
    }
    let (chunks, nar_hash, nar_size) = chunked?;
    if nar_hash != expected || nar_size != info.nar_size {
        bail!("{} does not match its recorded narHash/narSize; run `nix-store --verify --check-contents`", info.path);
    }
    Ok(SpooledNar { file: path, chunks })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Deterministic incompressible bytes (xorshift), so tests need no RNG dependency.
    fn noise(seed: u64, len: usize) -> Vec<u8> {
        let mut x = seed | 1;
        (0..len)
            .map(|_| {
                x ^= x << 13;
                x ^= x >> 7;
                x ^= x << 17;
                x as u8
            })
            .collect()
    }

    fn chunk(data: &[u8], max_chunks: usize) -> (Vec<Chunk>, Vec<u8>) {
        let mut out = Vec::new();
        let (chunks, hash, len) = chunk_into(data, data.len() as u64, 3, max_chunks, &mut out).unwrap();
        assert_eq!(hash, <[u8; 32]>::from(Sha256::digest(data)));
        assert_eq!(len, data.len() as u64);
        (chunks, out)
    }

    #[test]
    fn params_scale_with_nar_size_in_power_of_two_classes() {
        assert_eq!(chunk_params(0), None);
        assert_eq!(chunk_params(SINGLE_CHUNK_BELOW - 1), None);
        assert_eq!(chunk_params(SINGLE_CHUNK_BELOW), Some((64 << 10, 256 << 10, 1 << 20)));
        assert_eq!(chunk_params(64 << 20), Some((256 << 10, 1 << 20, 4 << 20)));
        // Sizes within one class chunk alike, so versions of a package share chunks.
        assert_eq!(chunk_params((64 << 20) + 12345), chunk_params((128 << 20) - 1));
        assert_eq!(chunk_params(10 << 30), Some((1 << 20, 4 << 20, 16 << 20)));
    }

    #[test]
    fn frames_concatenate_to_the_nar_and_each_decodes_to_its_chunk() {
        let data = noise(1, 5 << 20);
        let (chunks, spool) = chunk(&data, 500);
        assert!(chunks.len() > 5, "expected several chunks, got {}", chunks.len());
        assert_eq!(zstd::decode_all(&spool[..]).unwrap(), data);

        let mut pos = 0u64;
        for c in &chunks {
            assert_eq!(c.offset, pos);
            let frame = &spool[c.offset as usize..(c.offset + c.file_size) as usize];
            assert_eq!(nix32::encode(&Sha256::digest(frame)), c.file_hash);
            let plain = zstd::decode_all(frame).unwrap();
            assert_eq!(plain.len() as u64, c.size);
            assert_eq!(nix32::encode(&Sha256::digest(&plain)), c.hash);
            pos += c.file_size;
        }
        assert_eq!(pos, spool.len() as u64);
    }

    #[test]
    fn an_insertion_only_changes_nearby_chunks() {
        let base = noise(2, 8 << 20);
        let mut edited = noise(3, 100);
        edited.extend_from_slice(&base);
        let (a, _) = chunk(&base, 500);
        let (b, _) = chunk(&edited, 500);
        let seen: std::collections::HashSet<&str> = a.iter().map(|c| c.hash.as_str()).collect();
        let shared = b.iter().filter(|c| seen.contains(c.hash.as_str())).count();
        assert!(shared + 2 >= b.len(), "only {shared} of {} chunks shared", b.len());
    }

    #[test]
    fn small_nars_are_one_chunk_named_by_their_nar_hash() {
        let data = noise(4, 1000);
        let (chunks, spool) = chunk(&data, 500);
        assert_eq!(chunks.len(), 1);
        assert_eq!(chunks[0].hash, nix32::encode(&Sha256::digest(&data)));
        assert_eq!(zstd::decode_all(&spool[..]).unwrap(), data);
    }

    #[test]
    fn too_many_chunks_fall_back_to_one_whole_nar_chunk() {
        let data = noise(5, 3 << 20);
        let (chunks, spool) = chunk(&data, 2);
        assert_eq!(chunks.len(), 1);
        let c = &chunks[0];
        assert_eq!((c.hash.clone(), c.size, c.offset, c.file_size), (nix32::encode(&Sha256::digest(&data)), data.len() as u64, 0, spool.len() as u64));
        assert_eq!(c.file_hash, nix32::encode(&Sha256::digest(&spool)));
        assert_eq!(zstd::decode_all(&spool[..]).unwrap(), data);
    }

    /// Add a file to the local store; None if Nix isn't usable here (test is skipped).
    fn store_file(contents: &[u8]) -> Option<PathInfo> {
        let dir = tempfile::tempdir().ok()?;
        let file = dir.path().join("cf-nix-cache-test-fixture");
        std::fs::write(&file, contents).ok()?;
        let out = std::process::Command::new("nix-store").arg("--add").arg(&file).output().ok()?;
        let path = out.status.success().then(|| String::from_utf8(out.stdout).ok())??.trim().to_string();
        let out = std::process::Command::new("nix")
            .args(["--extra-experimental-features", "nix-command", "path-info", "--json", "--json-format", "1", &path])
            .output()
            .ok()?;
        assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
        Some(store::parse_path_info(&String::from_utf8(out.stdout).unwrap()).unwrap().remove(0))
    }

    #[test]
    fn spool_chunks_and_verifies_real_store_paths() {
        for contents in [b"cf-nix-cache spool test fixture\n".repeat(100), noise(6, 3 << 20)] {
            let Some(info) = store_file(&contents) else {
                eprintln!("skipping: nix not available");
                return;
            };
            let spooled = spool(&info, 3, 500, None).unwrap();
            assert_eq!(spooled.chunks.len() == 1, contents.len() < SINGLE_CHUNK_BELOW as usize);
            let compressed = std::fs::read(&spooled.file).unwrap();
            assert_eq!(compressed.len() as u64, spooled.file_size());
            let nar = zstd::decode_all(&compressed[..]).unwrap();
            assert_eq!(nar.len() as u64, info.nar_size);
            assert_eq!(spooled.chunks.iter().map(|c| c.size).sum::<u64>(), info.nar_size);

            let mut wrong = info.clone();
            wrong.nar_hash = "sha256:0mdqa9w1p6cmli6976v4wi0sw9r4p5prkj7lzfd1877wk11c9c73".into();
            assert!(spool(&wrong, 3, 500, None).is_err());
        }
    }
}
