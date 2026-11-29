//! `push`: resolve closure → drop upstream/cached paths → stage NARs in parallel → commit.

use std::collections::{HashMap, HashSet};
use std::io::{BufWriter, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};

use anyhow::{Context, Result, bail};
use sha2::{Digest, Sha256};
use tokio::sync::Semaphore;
use tokio::task::JoinSet;

use crate::api::{Api, CommitPath};
use crate::nix32;
use crate::store::{self, PathInfo};

/// Above this compressed size, upload in parts (Cloudflare caps request bodies at 100 MB).
pub const SINGLE_UPLOAD_LIMIT: u64 = 90 * 1024 * 1024;
/// Multipart part size. R2 requires equal-sized parts (except the last) of at least 5 MiB.
pub const PART_SIZE: u64 = 32 * 1024 * 1024;
const COMMIT_CHUNK: usize = 200;
/// Multipart parts uploading at once across all NARs; each is held in memory (PART_SIZE).
const MAX_PARALLEL_PARTS: usize = 8;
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
    pub uploaded: usize,
    pub uploaded_bytes: u64,
    pub nar_bytes: u64,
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
            "closure {}, upstream check {}, missing {}, staging {} (per-NAR sums: dump+compress {}, upload {}, logs {}), commit {}, pin {}",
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
    file_hash: String,
    size: u64,
    nar_size: u64,
    stored: bool,
    spool: Duration,
    upload: Duration,
    log: Duration,
}

struct HashingWriter<W: Write> {
    inner: W,
    hasher: Sha256,
    count: u64,
}

impl<W: Write> Write for HashingWriter<W> {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        let n = self.inner.write(buf)?;
        self.hasher.update(&buf[..n]);
        self.count += n as u64;
        Ok(n)
    }
    fn flush(&mut self) -> std::io::Result<()> {
        self.inner.flush()
    }
}

pub struct Spooled {
    pub file: tempfile::TempPath,
    pub file_hash: String, // nix32
    pub size: u64,
}

/// Dump `info.path` as a NAR, verify it against the store's narHash, and write it
/// zstd-compressed to a temp file while hashing the compressed bytes.
pub fn spool(info: &PathInfo, level: i32, tmpdir: Option<&Path>) -> Result<Spooled> {
    let expected = nix32::parse_sha256(&info.nar_hash).with_context(|| format!("narHash of {}", info.path))?;
    let tmp = match tmpdir {
        Some(d) => tempfile::NamedTempFile::new_in(d)?,
        None => tempfile::NamedTempFile::new()?,
    };
    let (file, path) = tmp.into_parts();
    let writer = HashingWriter { inner: BufWriter::with_capacity(1 << 20, file), hasher: Sha256::new(), count: 0 };
    let mut encoder = zstd::Encoder::new(writer, level)?;

    let mut child = store::dump_nar(&info.path)?;
    let mut nar = child.stdout.take().expect("stdout piped");
    let mut nar_hasher = Sha256::new();
    let mut nar_size = 0u64;
    let mut buf = vec![0u8; 1 << 18];
    loop {
        let n = nar.read(&mut buf)?;
        if n == 0 {
            break;
        }
        nar_hasher.update(&buf[..n]);
        nar_size += n as u64;
        encoder.write_all(&buf[..n])?;
    }
    let mut stderr = String::new();
    if let Some(mut e) = child.stderr.take() {
        let _ = e.read_to_string(&mut stderr);
    }
    let status = child.wait()?;
    if !status.success() {
        bail!("nix-store --dump {} failed: {}", info.path, stderr.trim());
    }
    if nar_hasher.finalize().as_slice() != expected || nar_size != info.nar_size {
        bail!("{} does not match its recorded narHash/narSize; run `nix-store --verify --check-contents`", info.path);
    }

    let mut writer = encoder.finish()?;
    writer.flush()?;
    let file_hash = nix32::encode(&writer.hasher.finalize());
    Ok(Spooled { file: path, file_hash, size: writer.count })
}

/// Upload a spooled NAR (single request or multipart). Returns false if the cache already had it.
/// Multipart parts upload in parallel, bounded by `part_slots` across all NARs (each in-flight
/// part is held in memory).
pub async fn upload(api: &Api, spooled: &Spooled, part_slots: &Arc<Semaphore>) -> Result<bool> {
    let path: &Path = spooled.file.as_ref();
    if spooled.size <= SINGLE_UPLOAD_LIMIT {
        let r = api.put_nar_file(&spooled.file_hash, COMPRESSION, path, spooled.size).await?;
        return Ok(r.status != "exists");
    }
    let created = api.create_upload(&spooled.file_hash, COMPRESSION).await?;
    let Some(upload_id) = created.upload_id else {
        return Ok(false); // status "exists"
    };
    let result = async {
        let mut tasks = JoinSet::new();
        let mut offset = 0u64;
        let mut number = 1u32;
        while offset < spooled.size {
            let len = PART_SIZE.min(spooled.size - offset);
            let (api, slots, file_hash, upload_id, path) =
                (api.clone(), part_slots.clone(), spooled.file_hash.clone(), upload_id.clone(), path.to_path_buf());
            tasks.spawn(async move {
                let _slot = slots.acquire_owned().await?;
                api.upload_part(&file_hash, &upload_id, number, &path, offset, len).await
            });
            offset += len;
            number += 1;
        }
        let mut parts = Vec::with_capacity(tasks.len());
        while let Some(part) = tasks.join_next().await {
            parts.push(part??);
        }
        parts.sort_by_key(|p| p.part_number);
        api.complete_upload(&spooled.file_hash, &upload_id, COMPRESSION, spooled.size, &parts).await
    }
    .await;
    if let Err(e) = result {
        let _ = api.abort_upload(&spooled.file_hash, &upload_id).await;
        return Err(e);
    }
    Ok(true)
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

fn commit_entry(info: &PathInfo, file_hash: &str) -> CommitPath {
    CommitPath {
        store_path: info.path.clone(),
        nar_hash: info.nar_hash.clone(),
        nar_size: info.nar_size,
        references: info.references.clone(),
        deriver: info.deriver.clone(),
        ca: info.ca.clone(),
        file_hash: file_hash.to_string(),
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

    // Stage every NAR in parallel; order is irrelevant until commit. Dumping + compressing is
    // CPU-bound and limited to `compress_jobs`; uploads are mostly waiting on the network, so up
    // to `jobs` NARs are in flight (spooled to disk or uploading) at once.
    let t = Instant::now();
    let in_flight = Arc::new(Semaphore::new(opts.jobs.max(1)));
    let cpu = Arc::new(Semaphore::new(opts.compress_jobs.max(1)));
    let part_slots = Arc::new(Semaphore::new(MAX_PARALLEL_PARTS));
    let mut tasks = JoinSet::new();
    for info in to_push.iter().cloned() {
        let (api, in_flight, cpu, part_slots, opts) = (api.clone(), in_flight.clone(), cpu.clone(), part_slots.clone(), opts.clone());
        tasks.spawn(async move {
            let path = info.path.clone();
            let staged = async {
                let _slot = in_flight.acquire_owned().await?;
                let t = Instant::now();
                let spooled = {
                    let _cpu = cpu.acquire_owned().await?;
                    let (spool_info, level, tmpdir) = (info.clone(), opts.zstd_level, opts.tmpdir.clone());
                    tokio::task::spawn_blocking(move || spool(&spool_info, level, tmpdir.as_deref())).await??
                };
                let spool_time = t.elapsed();
                let t = Instant::now();
                let stored = upload(&api, &spooled, &part_slots).await.with_context(|| format!("uploading {}", info.path))?;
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
                    "staged {} ({} -> {}; dump+compress {:.2}s, upload {:.2}s, log {:.2}s)",
                    info.path,
                    human(info.nar_size),
                    human(spooled.size),
                    spool_time.as_secs_f64(),
                    upload_time.as_secs_f64(),
                    log_time.as_secs_f64()
                );
                anyhow::Ok(Staged {
                    path: info.path.clone(),
                    file_hash: spooled.file_hash.clone(),
                    size: spooled.size,
                    nar_size: info.nar_size,
                    stored,
                    spool: spool_time,
                    upload: upload_time,
                    log: log_time,
                })
            }
            .await;
            (path, staged)
        });
    }
    let mut file_hashes = std::collections::HashMap::new();
    let mut failed: HashMap<String, String> = HashMap::new();
    while let Some(joined) = tasks.join_next().await {
        match joined? {
            (_, Ok(s)) => {
                if s.stored {
                    report.uploaded += 1;
                    report.uploaded_bytes += s.size;
                    report.nar_bytes += s.nar_size;
                }
                let tm = &mut report.timings;
                tm.spool_sum += s.spool;
                tm.upload_sum += s.upload;
                tm.log_sum += s.log;
                let total = s.spool + s.upload + s.log;
                if tm.slowest.as_ref().is_none_or(|(d, _)| total > *d) {
                    tm.slowest = Some((total, s.path.clone()));
                }
                file_hashes.insert(s.path, s.file_hash);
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
        let entries: Vec<CommitPath> = chunk.iter().map(|p| commit_entry(p, &file_hashes[&p.path])).collect();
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
        "pushed {} paths ({} NAR, {} compressed), committed {}",
        report.uploaded,
        human(report.nar_bytes),
        human(report.uploaded_bytes),
        report.committed
    );
    tracing::info!("timings: {}", report.timings);
    Ok(report)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Add a small file to the local store; None if Nix isn't usable here (test is skipped).
    fn small_store_path() -> Option<String> {
        let dir = tempfile::tempdir().ok()?;
        let file = dir.path().join("cf-nix-cache-test-fixture");
        std::fs::write(&file, "cf-nix-cache spool test fixture\n".repeat(100)).ok()?;
        let out = std::process::Command::new("nix-store").arg("--add").arg(&file).output().ok()?;
        out.status.success().then(|| String::from_utf8(out.stdout).ok().map(|s| s.trim().to_string()))?
    }

    #[test]
    fn spool_compresses_and_verifies_a_real_store_path() {
        let Some(path) = small_store_path() else {
            eprintln!("skipping: nix not available");
            return;
        };
        let out = std::process::Command::new("nix")
            .args(["--extra-experimental-features", "nix-command", "path-info", "--json", "--json-format", "1", &path])
            .output()
            .unwrap();
        assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
        let infos = store::parse_path_info(&String::from_utf8(out.stdout).unwrap()).unwrap();
        let info = &infos[0];
        let spooled = spool(info, 3, None).unwrap();
        assert!(spooled.size > 0);
        let compressed = std::fs::read(&spooled.file).unwrap();
        assert_eq!(nix32::encode(&Sha256::digest(&compressed)), spooled.file_hash);
        let nar = zstd::decode_all(&compressed[..]).unwrap();
        assert_eq!(nar.len() as u64, info.nar_size);

        let mut wrong = info.clone();
        wrong.nar_hash = "sha256:0mdqa9w1p6cmli6976v4wi0sw9r4p5prkj7lzfd1877wk11c9c73".into();
        assert!(spool(&wrong, 3, None).is_err());
    }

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
