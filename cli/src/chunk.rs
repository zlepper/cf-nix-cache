//! Content-defined chunking of NARs, for deduplication across store paths.
//!
//! A NAR is split with FastCDC, so an edit only changes the chunks around it and the rest are
//! shared with earlier versions of the package. Each chunk is compressed on its own, as one zstd
//! frame: the cache serves a NAR as its chunks back to back, and concatenated zstd frames are a
//! valid zstd stream. Chunks are named by the sha256 of their uncompressed bytes, so the same
//! content deduplicates no matter how it was compressed.
//!
//! The cache reads each chunk from R2 separately when serving a NAR, which caps the chunks per NAR
//! (`maxChunksPerNar`). For NARs over 1 GiB, where FastCDC's largest chunks would exceed that cap,
//! consecutive FastCDC chunks ("leaves") are joined into groups, and a group is what gets stored as
//! one chunk. Groups end after a leaf whose hash has `k` low zero bits, so they are content-defined
//! too: an edit changes the group around it, and the others stay shared.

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
/// Above this NAR size, leaves are grouped so that a NAR has at most about 256 groups...
const GROUP_ABOVE: u64 = 1 << 30;
/// ...of up to 2^MAX_GROUP_BITS leaves on average (64 MiB with 4 MiB leaves).
const MAX_GROUP_BITS: u32 = 4;
/// A group never exceeds this many uncompressed bytes, so its compressed form (zstd adds well
/// under 1% to incompressible data) still fits one upload request, which R2 verifies.
pub const MAX_GROUP_BYTES: u64 = 80 << 20;

/// One chunk of a spooled NAR.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Chunk {
    /// nix32 sha256 of the uncompressed bytes: the chunk's name in the cache.
    pub hash: String,
    /// Uncompressed size.
    pub size: u64,
    /// Where its compressed form (one or more zstd frames) starts in the spool file.
    pub offset: u64,
    /// Compressed size.
    pub file_size: u64,
    /// nix32 sha256 of the compressed form, which R2 verifies on upload.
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

/// How to chunk a NAR.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Params {
    /// FastCDC (min, avg, max) leaf sizes; None makes the whole NAR one leaf.
    pub cdc: Option<(usize, usize, usize)>,
    /// Groups end after a leaf whose hash has this many low zero bits; 0 means every leaf is a
    /// chunk of its own.
    pub group_bits: u32,
    pub max_group_bytes: u64,
}

impl Params {
    /// Parameters for a NAR of this size. Both the leaf size and the group size are powers of two
    /// picked from the NAR's size, so successive versions of a package (which have about the same
    /// size) are chunked alike and share chunks.
    pub fn for_nar(nar_size: u64) -> Self {
        let cdc = (nar_size >= SINGLE_CHUNK_BELOW).then(|| {
            let avg = (nar_size / TARGET_CHUNKS).next_power_of_two().clamp(MIN_AVG, MAX_AVG) as usize;
            (avg / 4, avg, avg * 4)
        });
        let group_bits = if nar_size > GROUP_ABOVE {
            nar_size.div_ceil(GROUP_ABOVE).next_power_of_two().trailing_zeros().min(MAX_GROUP_BITS)
        } else {
            0
        };
        Self { cdc, group_bits, max_group_bytes: MAX_GROUP_BYTES }
    }

    /// Fewest and most leaves per group: matches before the minimum are ignored, and the maximum
    /// forces a cut, so unlucky hashes can't make groups tiny or unbounded.
    fn group_leaves(&self) -> (u64, u64) {
        if self.group_bits == 0 {
            return (1, 1);
        }
        let avg = 1u64 << self.group_bits;
        ((avg / 4).max(1), avg * 4)
    }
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

/// The group of leaves being built: running hashes over its uncompressed and compressed bytes.
struct Group {
    hasher: Sha256,
    file_hasher: Sha256,
    size: u64,
    offset: u64,
    file_size: u64,
    leaves: u64,
}

impl Group {
    fn new(offset: u64) -> Self {
        Self { hasher: Sha256::new(), file_hasher: Sha256::new(), size: 0, offset, file_size: 0, leaves: 0 }
    }

    fn finish(self) -> Chunk {
        Chunk {
            hash: nix32::encode(&self.hasher.finalize()),
            size: self.size,
            offset: self.offset,
            file_size: self.file_size,
            file_hash: nix32::encode(&self.file_hasher.finalize()),
        }
    }
}

/// Does this leaf end a group of `bits`-bit groups? Uses the leaf's own hash only, so where groups
/// end depends on content, not position.
fn ends_group(leaf: &[u8], bits: u32) -> bool {
    let digest = Sha256::digest(leaf);
    let low = u64::from_le_bytes(digest[..8].try_into().expect("8 bytes"));
    low & ((1u64 << bits) - 1) == 0
}

/// Split `nar` (of `nar_size` bytes) into chunks with [`Params::for_nar`]; see [`chunk_with`].
pub fn chunk_into(
    nar: impl Read,
    nar_size: u64,
    level: i32,
    max_chunks: usize,
    out: impl Write,
) -> Result<(Vec<Chunk>, [u8; 32], u64)> {
    chunk_with(nar, Params::for_nar(nar_size), level, max_chunks, out)
}

/// Split `nar` into leaves, compress each as its own zstd frame into `out`, and join consecutive
/// leaves into chunks as `params` says. A chunk's compressed form is its leaves' frames, which
/// are next to each other in `out`. If that gives more than `max_chunks` chunks, the whole NAR
/// becomes one chunk instead: all frames written, concatenated, are exactly its compressed form.
///
/// Returns the chunks plus the sha256 and length of everything read from `nar`.
pub fn chunk_with(
    nar: impl Read,
    params: Params,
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
    let (min_leaves, max_leaves) = params.group_leaves();
    let mut group = Group::new(0);

    let mut add_leaf = |data: &[u8]| -> Result<()> {
        if group.leaves > 0 && group.size + data.len() as u64 > params.max_group_bytes {
            chunks.push(std::mem::replace(&mut group, Group::new(offset)).finish());
        }
        let frame = compressor.compress(data)?;
        out.write_all(&frame)?;
        spool_hasher.update(&frame);
        group.hasher.update(data);
        group.file_hasher.update(&frame);
        group.size += data.len() as u64;
        group.file_size += frame.len() as u64;
        group.leaves += 1;
        offset += frame.len() as u64;
        let done = group.leaves >= max_leaves
            || (params.group_bits > 0 && group.leaves >= min_leaves && ends_group(data, params.group_bits));
        if done {
            chunks.push(std::mem::replace(&mut group, Group::new(offset)).finish());
        }
        Ok(())
    };
    match params.cdc {
        None => {
            let mut data = Vec::new();
            reader.read_to_end(&mut data)?;
            add_leaf(&data)?;
        }
        Some((min, avg, max)) => {
            for leaf in StreamCDC::new(&mut reader, min, avg, max) {
                add_leaf(&leaf.context("reading NAR")?.data)?;
            }
        }
    }
    if group.leaves > 0 {
        chunks.push(group.finish());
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

    fn chunk_params(data: &[u8], params: Params, max_chunks: usize) -> (Vec<Chunk>, Vec<u8>) {
        let mut out = Vec::new();
        let (chunks, hash, len) = chunk_with(data, params, 3, max_chunks, &mut out).unwrap();
        assert_eq!(hash, <[u8; 32]>::from(Sha256::digest(data)));
        assert_eq!(len, data.len() as u64);
        check_chunks(&chunks, &out, data);
        (chunks, out)
    }

    fn chunk(data: &[u8], max_chunks: usize) -> (Vec<Chunk>, Vec<u8>) {
        chunk_params(data, Params::for_nar(data.len() as u64), max_chunks)
    }

    /// Every chunk's compressed range of the spool decodes to its bytes of `data` and matches its
    /// hashes, and the chunks cover the spool and `data` in order.
    fn check_chunks(chunks: &[Chunk], spool: &[u8], data: &[u8]) {
        assert_eq!(zstd::decode_all(spool).unwrap(), data);
        let (mut file_pos, mut pos) = (0u64, 0u64);
        for c in chunks {
            assert_eq!(c.offset, file_pos);
            let compressed = &spool[c.offset as usize..(c.offset + c.file_size) as usize];
            assert_eq!(nix32::encode(&Sha256::digest(compressed)), c.file_hash);
            let plain = zstd::decode_all(compressed).unwrap();
            assert_eq!(plain, data[pos as usize..(pos + c.size) as usize]);
            assert_eq!(nix32::encode(&Sha256::digest(&plain)), c.hash);
            file_pos += c.file_size;
            pos += c.size;
        }
        assert_eq!((file_pos, pos), (spool.len() as u64, data.len() as u64));
    }

    /// Share of `b`'s chunks that `a` also has.
    fn shared(a: &[Chunk], b: &[Chunk]) -> f64 {
        let seen: std::collections::HashSet<&str> = a.iter().map(|c| c.hash.as_str()).collect();
        b.iter().filter(|c| seen.contains(c.hash.as_str())).count() as f64 / b.len() as f64
    }

    #[test]
    fn params_scale_with_nar_size_in_power_of_two_classes() {
        let p = |size: u64| Params::for_nar(size);
        assert_eq!(p(0).cdc, None);
        assert_eq!(p(SINGLE_CHUNK_BELOW - 1).cdc, None);
        assert_eq!(p(SINGLE_CHUNK_BELOW).cdc, Some((64 << 10, 256 << 10, 1 << 20)));
        assert_eq!(p(64 << 20).cdc, Some((256 << 10, 1 << 20, 4 << 20)));
        // Sizes within one class chunk alike, so versions of a package share chunks.
        assert_eq!(p((64 << 20) + 12345), p((128 << 20) - 1));
        assert_eq!(p(10 << 30).cdc, Some((1 << 20, 4 << 20, 16 << 20)));

        // Grouping starts above 1 GiB, aiming for at most ~256 groups, up to 16 leaves each.
        assert_eq!(p(1 << 30).group_bits, 0);
        assert_eq!(p((1 << 30) + 1).group_bits, 1);
        assert_eq!(p(2 << 30).group_bits, 1);
        assert_eq!(p(3 << 30).group_bits, 2);
        assert_eq!(p(10 << 30).group_bits, 4);
        assert_eq!(p(100 << 30).group_bits, MAX_GROUP_BITS);
        assert_eq!(p((5 << 30) + 1), p(8 << 30));
    }

    /// Small leaves and groups, so grouping can be tested on megabytes instead of gigabytes.
    const SMALL_GROUPS: Params = Params { cdc: Some((4096, 16384, 65536)), group_bits: 3, max_group_bytes: 1 << 30 };

    #[test]
    fn groups_join_leaves_into_content_defined_chunks() {
        let data = noise(7, 4 << 20);
        let (leaves, _) = chunk_params(&data, Params { group_bits: 0, ..SMALL_GROUPS }, usize::MAX);
        let (groups, _) = chunk_params(&data, SMALL_GROUPS, usize::MAX);
        let ratio = leaves.len() as f64 / groups.len() as f64;
        assert!((4.0..16.0).contains(&ratio), "{} leaves in {} groups", leaves.len(), groups.len());

        // Bytes inserted at the front change only the first group(s).
        let mut edited = noise(8, 1000);
        edited.extend_from_slice(&data);
        let (after, _) = chunk_params(&edited, SMALL_GROUPS, usize::MAX);
        assert!(shared(&groups, &after) > 0.9, "only {:.0}% of groups shared", shared(&groups, &after) * 100.0);
        // And so do bytes changed in the middle.
        let mut changed = data.clone();
        changed[2 << 20] ^= 0xff;
        let (after, _) = chunk_params(&changed, SMALL_GROUPS, usize::MAX);
        assert!(after.len() - (shared(&groups, &after) * after.len() as f64).round() as usize <= 3);
    }

    #[test]
    fn groups_never_exceed_the_byte_limit() {
        let data = noise(9, 3 << 20);
        let params = Params { group_bits: MAX_GROUP_BITS, max_group_bytes: 200 << 10, ..SMALL_GROUPS };
        let (groups, _) = chunk_params(&data, params, usize::MAX);
        assert!(groups.len() > 10);
        assert!(groups.iter().all(|g| g.size <= 200 << 10), "{:?}", groups.iter().map(|g| g.size).max());
    }

    #[test]
    fn each_chunk_decodes_to_its_part_of_the_nar() {
        // check_chunks (run by `chunk`) verifies every chunk's frames, sizes and hashes.
        let (chunks, _) = chunk(&noise(1, 5 << 20), 500);
        assert!(chunks.len() > 5, "expected several chunks, got {}", chunks.len());
    }

    #[test]
    fn an_insertion_only_changes_nearby_chunks() {
        let base = noise(2, 8 << 20);
        let mut edited = noise(3, 100);
        edited.extend_from_slice(&base);
        let (a, _) = chunk(&base, 500);
        let (b, _) = chunk(&edited, 500);
        let unshared = b.len() - (shared(&a, &b) * b.len() as f64).round() as usize;
        assert!(unshared <= 2, "{unshared} of {} chunks not shared", b.len());
    }

    #[test]
    fn small_nars_are_one_chunk_named_by_their_nar_hash() {
        let data = noise(4, 1000);
        let (chunks, _) = chunk(&data, 500);
        assert_eq!(chunks.len(), 1);
        assert_eq!(chunks[0].hash, nix32::encode(&Sha256::digest(&data)));
    }

    #[test]
    fn too_many_chunks_fall_back_to_one_whole_nar_chunk() {
        for params in [Params::for_nar(3 << 20), SMALL_GROUPS] {
            let data = noise(5, 3 << 20);
            let (chunks, _) = chunk_params(&data, params, 2);
            assert_eq!(chunks.len(), 1);
            assert_eq!(chunks[0].hash, nix32::encode(&Sha256::digest(&data)));
        }
    }

    /// `prefix` followed by `len` bytes of xorshift noise, generated as it is read.
    struct NoiseReader {
        prefix: std::io::Cursor<Vec<u8>>,
        x: u64,
        remaining: u64,
    }

    impl Read for NoiseReader {
        fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
            let n = self.prefix.read(buf)?;
            if n > 0 {
                return Ok(n);
            }
            let n = buf.len().min(self.remaining as usize);
            for b in &mut buf[..n] {
                self.x ^= self.x << 13;
                self.x ^= self.x >> 7;
                self.x ^= self.x << 17;
                *b = self.x as u8;
            }
            self.remaining -= n as u64;
            Ok(n)
        }
    }

    /// Real-size NARs with the real parameters. Slow (tens of seconds in release mode), so run it
    /// explicitly: `cargo test --release -- --ignored huge_nars`.
    #[test]
    #[ignore]
    fn huge_nars_stay_under_the_cap_and_deduplicate() {
        let chunks_of = |prefix: Vec<u8>, len: u64| {
            let nar = NoiseReader { prefix: std::io::Cursor::new(prefix), x: 11, remaining: len };
            let size = len + nar.prefix.get_ref().len() as u64;
            chunk_into(nar, size, 1, 500, std::io::sink()).unwrap().0
        };
        for gib in [3u64, 10] {
            let base = chunks_of(Vec::new(), gib << 30);
            let largest = base.iter().map(|c| c.size).max().unwrap();
            eprintln!("{gib} GiB: {} chunks, largest {} MiB", base.len(), largest >> 20);
            assert!(base.len() > 1 && base.len() <= 500, "{gib} GiB: {} chunks", base.len());
            assert!(largest <= MAX_GROUP_BYTES);
            if gib == 3 {
                let edited = chunks_of(noise(12, 1000), gib << 30);
                let share = shared(&base, &edited);
                eprintln!("{gib} GiB with 1000 bytes inserted: {:.1}% of chunks shared", share * 100.0);
                assert!(share > 0.95);
            }
        }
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
