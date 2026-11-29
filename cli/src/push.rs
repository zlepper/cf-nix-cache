//! `push`: resolve closure → drop upstream/cached paths → chunk NARs and upload the chunks the
//! cache lacks, in parallel → commit.

use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};

use anyhow::{Context, Result, bail};
use tokio::sync::Semaphore;
use tokio::task::JoinSet;

use crate::api::{Api, CommitPath};
use crate::chunk::{self, Chunk, SpooledNar};
use crate::store::{self, PathInfo};

/// Above this compressed size, upload in parts (Cloudflare caps request bodies at 100 MB). Only
/// a NAR too large to chunk finely enough ends up as a chunk this big.
pub const SINGLE_UPLOAD_LIMIT: u64 = 90 * 1024 * 1024;
/// Multipart part size. R2 requires equal-sized parts (except the last) of at least 5 MiB.
pub const PART_SIZE: u64 = 32 * 1024 * 1024;
const COMMIT_CHUNK: usize = 200;
/// Multipart parts uploading at once across all NARs; each is held in memory (PART_SIZE).
const MAX_PARALLEL_PARTS: usize = 8;
/// Chunks uploading at once across all NARs...
const MAX_PARALLEL_CHUNKS: usize = 16;
/// ...and the MiB they may hold in memory together (a grouped chunk can be up to 80 MiB).
const UPLOAD_MEMORY_MIB: u32 = 256;
const MISSING_CHUNK: usize = 1000;
pub const COMPRESSION: &str = "zstd";

#[derive(Debug, Clone)]
pub struct PushOptions {
    pub jobs: usize,
    pub compress_jobs: usize,
    pub upstreams: Vec<String>,
    pub pin: Option<String>,
    pub logs: bool,
    pub zstd_level: i32,
    pub tmpdir: Option<PathBuf>,
}

#[derive(Debug, Default)]
pub struct PushReport {
    pub closure: usize,
    pub upstream: usize,
    pub already_cached: usize,
    pub nar_bytes: u64,
    pub chunks: usize,
    pub uploaded_chunks: usize,
    pub uploaded_bytes: u64,
    /// Compressed bytes of chunks the cache already had.
    pub deduplicated_bytes: u64,
    pub committed: usize,
    pub timings: Timings,
}

/// Where a push spends its time. Phases are wall-clock; the per-NAR sums add up the
/// time all parallel jobs spent in each step, so `sum / staging` ≈ effective parallelism.
#[derive(Debug, Default)]
pub struct Timings {
    pub closure: Duration,
    pub upstream: Duration,
    pub missing: Duration,
    pub staging: Duration,
    pub commit: Duration,
    pub pin: Duration,
    pub spool_sum: Duration,
    pub upload_sum: Duration,
    pub log_sum: Duration,
    pub slowest: Option<(Duration, String)>,
}

impl std::fmt::Display for Timings {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let s = |d: Duration| format!("{:.1}s", d.as_secs_f64());
        write!(
            f,
            "closure {}, upstream check {}, missing {}, staging {} (per-NAR sums: dump+chunk+compress {}, upload {}, logs {}), commit {}, pin {}",
            s(self.closure),
            s(self.upstream),
            s(self.missing),
            s(self.staging),
            s(self.spool_sum),
            s(self.upload_sum),
            s(self.log_sum),
            s(self.commit),
            s(self.pin),
        )?;
        if let Some((d, path)) = &self.slowest {
            write!(f, "; slowest NAR {} ({path})", s(*d))?;
        }
        Ok(())
    }
}

/// Per-NAR result of the staging phase.
struct Staged {
    path: String,
    chunks: Vec<String>,
    nar_size: u64,
    uploaded: Uploaded,
    spool: Duration,
    upload: Duration,
    log: Duration,
}

/// What uploading a NAR's chunks transferred, and what the cache already had.
#[derive(Debug, Default, Clone, Copy)]
pub struct Uploaded {
    pub chunks: usize,
    pub bytes: u64,
    pub deduplicated_bytes: u64,
}

/// Shared limits on concurrent uploads.
#[derive(Clone)]
pub struct UploadSlots {
    chunks: Arc<Semaphore>,
    memory_mib: Arc<Semaphore>,
    parts: Arc<Semaphore>,
}

impl Default for UploadSlots {
    fn default() -> Self {
        Self {
            chunks: Arc::new(Semaphore::new(MAX_PARALLEL_CHUNKS)),
            memory_mib: Arc::new(Semaphore::new(UPLOAD_MEMORY_MIB as usize)),
            parts: Arc::new(Semaphore::new(MAX_PARALLEL_PARTS)),
        }
    }
}

/// Upload one chunk (single request, or multipart if it's huge). Returns false if the cache
/// already had it.
pub async fn upload_chunk(api: &Api, chunk: &Chunk, file: &Path, slots: &UploadSlots) -> Result<bool> {
    if chunk.file_size <= SINGLE_UPLOAD_LIMIT {
        let _slot = slots.chunks.acquire().await?;
        let mib = chunk.file_size.div_ceil(1 << 20).clamp(1, UPLOAD_MEMORY_MIB as u64) as u32;
        let _memory = slots.memory_mib.acquire_many(mib).await?;
        let r = api.put_chunk(chunk, COMPRESSION, file).await?;
        return Ok(r.status != "exists");
    }
    let created = api.create_upload(&chunk.hash).await?;
    let Some(upload_id) = created.upload_id else {
        return Ok(false); // status "exists"
    };
    let result = async {
        let mut tasks = JoinSet::new();
        let mut offset = 0u64;
        let mut number = 1u32;
        while offset < chunk.file_size {
            let len = PART_SIZE.min(chunk.file_size - offset);
            let (api, slots, hash, upload_id, file) =
                (api.clone(), slots.parts.clone(), chunk.hash.clone(), upload_id.clone(), file.to_path_buf());
            let start = chunk.offset + offset;
            tasks.spawn(async move {
                let _slot = slots.acquire_owned().await?;
                api.upload_part(&hash, &upload_id, number, &file, start, len).await
            });
            offset += len;
            number += 1;
        }
        let mut parts = Vec::with_capacity(tasks.len());
        while let Some(part) = tasks.join_next().await {
            parts.push(part??);
        }
        parts.sort_by_key(|p| p.part_number);
        api.complete_upload(chunk, &upload_id, COMPRESSION, &parts).await
    }
    .await;
    if let Err(e) = result {
        let _ = api.abort_upload(&chunk.hash, &upload_id).await;
        return Err(e);
    }
    Ok(true)
}

/// Upload the chunks of a spooled NAR that the cache lacks, in parallel. A one-chunk NAR skips
/// the missing-chunks query: its upload request answers "exists" just as cheaply.
pub async fn upload_nar(api: &Api, spooled: &SpooledNar, slots: &UploadSlots) -> Result<Uploaded> {
    let mut unique: Vec<&Chunk> = Vec::new();
    let mut seen = HashSet::new();
    for c in &spooled.chunks {
        if seen.insert(c.hash.as_str()) {
            unique.push(c);
        }
    }
    let missing: HashSet<String> = if unique.len() == 1 {
        HashSet::from([unique[0].hash.clone()])
    } else {
        let hashes: Vec<String> = unique.iter().map(|c| c.hash.clone()).collect();
        api.missing_chunks(&hashes).await?.into_iter().collect()
    };

    let mut uploaded = Uploaded::default();
    let mut tasks = JoinSet::new();
    for c in unique {
        if !missing.contains(&c.hash) {
            uploaded.deduplicated_bytes += c.file_size;
            continue;
        }
        let (api, chunk, file, slots) = (api.clone(), c.clone(), spooled.file.to_path_buf(), slots.clone());
        tasks.spawn(async move {
            let stored = upload_chunk(&api, &chunk, &file, &slots).await?;
            anyhow::Ok((stored, chunk.file_size))
        });
    }
    while let Some(done) = tasks.join_next().await {
        let (stored, size) = done??;
        if stored {
            uploaded.chunks += 1;
            uploaded.bytes += size;
        } else {
            uploaded.deduplicated_bytes += size; // uploaded meanwhile by another NAR or push
        }
    }
    Ok(uploaded)
}

/// Paths that failed or (transitively) reference a failed path. `ordered` is dependency-first.
fn blocked_by_failures<'a>(ordered: &'a [PathInfo], failed: &HashMap<String, String>) -> HashSet<&'a str> {
    let mut blocked = HashSet::new();
    for p in ordered {
        if failed.contains_key(&p.path) || p.references.iter().any(|r| r != &p.path && blocked.contains(r.as_str())) {
            blocked.insert(p.path.as_str());
        }
    }
    blocked
}

fn commit_entry(info: &PathInfo, chunks: &[String]) -> CommitPath {
    CommitPath {
        store_path: info.path.clone(),
        nar_hash: info.nar_hash.clone(),
        nar_size: info.nar_size,
        references: info.references.clone(),
        deriver: info.deriver.clone(),
        ca: info.ca.clone(),
        chunks: chunks.to_vec(),
    }
}

fn human(bytes: u64) -> String {
    const UNITS: [&str; 5] = ["B", "KiB", "MiB", "GiB", "TiB"];
    let mut v = bytes as f64;
    let mut u = 0;
    while v >= 1024.0 && u < UNITS.len() - 1 {
        v /= 1024.0;
        u += 1;
    }
    format!("{v:.1} {}", UNITS[u])
}

pub async fn push(api: &Api, installables: &[String], opts: &PushOptions) -> Result<PushReport> {
    let mut report = PushReport::default();
    if installables.is_empty() {
        return Ok(report);
    }

    let t = Instant::now();
    let closure = store::path_info(installables, true).await?;
    report.timings.closure = t.elapsed();
    report.closure = closure.len();
    let hashes: Vec<String> = closure.iter().map(|p| store::store_hash(&p.path).map(str::to_string)).collect::<Result<_>>()?;

    let t = Instant::now();
    let upstream: HashSet<String> = if opts.upstreams.is_empty() {
        HashSet::new()
    } else {
        crate::upstream::present_upstream(api.http(), &opts.upstreams, &hashes).await?
    };
    report.timings.upstream = t.elapsed();
    report.upstream = upstream.len();

    let t = Instant::now();
    let candidates: Vec<String> = hashes.iter().filter(|h| !upstream.contains(*h)).cloned().collect();
    let mut missing = HashSet::new();
    for chunk in candidates.chunks(MISSING_CHUNK) {
        missing.extend(api.missing(chunk).await?);
    }
    report.timings.missing = t.elapsed();
    report.already_cached = candidates.len() - missing.len();

    let to_push: Vec<PathInfo> = closure
        .iter()
        .filter(|p| store::store_hash(&p.path).map(|h| missing.contains(h)).unwrap_or(false))
        .cloned()
        .collect();
    tracing::info!(
        "{} paths in closure: {} on upstream caches, {} already cached, {} to push",
        report.closure,
        report.upstream,
        report.already_cached,
        to_push.len()
    );

    // Stage every NAR in parallel; order is irrelevant until commit. Dumping + chunking +
    // compressing is CPU-bound and limited to `compress_jobs`; uploads are mostly waiting on the
    // network, so up to `jobs` NARs are in flight (spooled to disk or uploading) at once.
    let t = Instant::now();
    let max_chunks = if to_push.is_empty() { 0 } else { api.max_chunks_per_nar().await? };
    let in_flight = Arc::new(Semaphore::new(opts.jobs.max(1)));
    let cpu = Arc::new(Semaphore::new(opts.compress_jobs.max(1)));
    let slots = UploadSlots::default();
    let mut tasks = JoinSet::new();
    for info in to_push.iter().cloned() {
        let (api, in_flight, cpu, slots, opts) = (api.clone(), in_flight.clone(), cpu.clone(), slots.clone(), opts.clone());
        tasks.spawn(async move {
            let path = info.path.clone();
            let staged = async {
                let _slot = in_flight.acquire_owned().await?;
                let t = Instant::now();
                let spooled = {
                    let _cpu = cpu.acquire_owned().await?;
                    let (spool_info, level, tmpdir) = (info.clone(), opts.zstd_level, opts.tmpdir.clone());
                    tokio::task::spawn_blocking(move || chunk::spool(&spool_info, level, max_chunks, tmpdir.as_deref()))
                        .await??
                };
                let spool_time = t.elapsed();
                let t = Instant::now();
                let uploaded =
                    upload_nar(&api, &spooled, &slots).await.with_context(|| format!("uploading {}", info.path))?;
                let upload_time = t.elapsed();
                let t = Instant::now();
                if opts.logs {
                    if let Some(drv) = &info.deriver {
                        if let Some(log) = store::build_log(drv).await {
                            if let Err(e) = api.put_log(store::basename(drv), log).await {
                                tracing::warn!("uploading log for {drv}: {e:#}");
                            }
                        }
                    }
                }
                let log_time = t.elapsed();
                tracing::info!(
                    "staged {} ({} -> {} in {} chunk(s), {} uploaded; dump+chunk+compress {:.2}s, upload {:.2}s, log {:.2}s)",
                    info.path,
                    human(info.nar_size),
                    human(spooled.file_size()),
                    spooled.chunks.len(),
                    human(uploaded.bytes),
                    spool_time.as_secs_f64(),
                    upload_time.as_secs_f64(),
                    log_time.as_secs_f64()
                );
                anyhow::Ok(Staged {
                    path: info.path.clone(),
                    chunks: spooled.chunks.iter().map(|c| c.hash.clone()).collect(),
                    nar_size: info.nar_size,
                    uploaded,
                    spool: spool_time,
                    upload: upload_time,
                    log: log_time,
                })
            }
            .await;
            (path, staged)
        });
    }
    let mut nar_chunks = HashMap::new();
    let mut failed: HashMap<String, String> = HashMap::new();
    while let Some(joined) = tasks.join_next().await {
        match joined? {
            (_, Ok(s)) => {
                report.nar_bytes += s.nar_size;
                report.chunks += s.chunks.len();
                report.uploaded_chunks += s.uploaded.chunks;
                report.uploaded_bytes += s.uploaded.bytes;
                report.deduplicated_bytes += s.uploaded.deduplicated_bytes;
                let tm = &mut report.timings;
                tm.spool_sum += s.spool;
                tm.upload_sum += s.upload;
                tm.log_sum += s.log;
                let total = s.spool + s.upload + s.log;
                if tm.slowest.as_ref().is_none_or(|(d, _)| total > *d) {
                    tm.slowest = Some((total, s.path.clone()));
                }
                nar_chunks.insert(s.path, s.chunks);
            }
            (path, Err(e)) => {
                tracing::error!("{path}: {e:#}");
                failed.insert(path, format!("{e:#}"));
            }
        }
    }
    report.timings.staging = t.elapsed();

    // Commit in dependency order so every chunk only references committed/upstream paths.
    // Paths whose closure contains a failed upload can't be committed; everything else is, so a
    // single broken NAR doesn't throw away the rest of the push.
    let t = Instant::now();
    let upstream_paths: HashSet<&str> = closure
        .iter()
        .filter(|p| store::store_hash(&p.path).map(|h| upstream.contains(h)).unwrap_or(false))
        .map(|p| p.path.as_str())
        .collect();
    let ordered = store::topo_sort(&to_push);
    let blocked = blocked_by_failures(&ordered, &failed);
    let committable: Vec<&PathInfo> = ordered.iter().filter(|p| !blocked.contains(p.path.as_str())).collect();
    for chunk in committable.chunks(COMMIT_CHUNK) {
        let entries: Vec<CommitPath> = chunk.iter().map(|p| commit_entry(p, &nar_chunks[&p.path])).collect();
        let upstream_refs: Vec<String> = chunk
            .iter()
            .flat_map(|p| p.references.iter())
            .filter(|r| upstream_paths.contains(r.as_str()))
            .cloned()
            .collect::<HashSet<_>>()
            .into_iter()
            .collect();
        let result = api.commit(&entries, &upstream_refs).await?;
        report.committed += result.committed.len();
    }
    report.timings.commit = t.elapsed();

    if !failed.is_empty() {
        tracing::info!("timings: {}", report.timings);
        let mut lines: Vec<String> = failed.into_iter().map(|(p, e)| format!("{p}: {e}")).collect();
        lines.sort();
        bail!(
            "{} upload(s) failed; committed {} paths, skipped {} that depend on the failures:\n  - {}",
            lines.len(),
            report.committed,
            blocked.len() - lines.len(),
            lines.join("\n  - ")
        );
    }

    if let Some(name) = &opts.pin {
        let t = Instant::now();
        let roots = store::resolve(installables).await?;
        api.set_pin(name, &roots).await?;
        report.timings.pin = t.elapsed();
        tracing::info!("pinned {} root(s) as '{name}'", roots.len());
    }

    tracing::info!(
        "committed {} paths ({} NAR in {} chunks): uploaded {} chunks ({} compressed), {} already stored",
        report.committed,
        human(report.nar_bytes),
        report.chunks,
        report.uploaded_chunks,
        human(report.uploaded_bytes),
        human(report.deduplicated_bytes)
    );
    tracing::info!("timings: {}", report.timings);
    Ok(report)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn human_sizes() {
        assert_eq!(human(512), "512.0 B");
        assert_eq!(human(3 * 1024 * 1024), "3.0 MiB");
    }

    #[test]
    fn failures_block_only_their_dependents() {
        let p = |name: &str, refs: &[&str]| PathInfo {
            path: format!("/nix/store/{name}"),
            nar_hash: String::new(),
            nar_size: 0,
            references: refs.iter().map(|r| format!("/nix/store/{r}")).collect(),
            deriver: None,
            ca: None,
        };
        // lib <- app <- top, and an independent tool; lib references itself.
        let paths = store::topo_sort(&[p("top", &["app"]), p("app", &["lib"]), p("lib", &["lib"]), p("tool", &[])]);
        let failed = HashMap::from([("/nix/store/lib".to_string(), "boom".to_string())]);
        let blocked = blocked_by_failures(&paths, &failed);
        assert_eq!(blocked, HashSet::from(["/nix/store/lib", "/nix/store/app", "/nix/store/top"]));
        assert!(blocked_by_failures(&paths, &HashMap::new()).is_empty());
    }
}
