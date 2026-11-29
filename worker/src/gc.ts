import { int, type Env } from "./env";
import { audit, jsonChunks } from "./store/db";

const DAY = 86400;
/** Unreferenced (staged) chunks younger than this are left alone: a push may still be in flight. */
export const STAGED_GRACE_SECONDS = DAY;
const BATCH = 500;
const MAX_ITERATIONS = 40;

export interface GcReport {
  dryRun: boolean;
  retentionDays: number;
  paths: number;
  narBytes: number;
  manifests: number;
  chunks: number;
  chunkBytes: number;
  logs: number;
  complete: boolean;
}

// Live set: every pinned path and every path pushed/fetched within the retention
// window, plus everything reachable from those through references.
const LIVE_CTE = `
WITH RECURSIVE
  roots(hash) AS (
    SELECT hash FROM pin_paths
    UNION SELECT hash FROM narinfo WHERE last_accessed >= ?1
  ),
  live(hash) AS (
    SELECT hash FROM roots
    UNION SELECT substr(r.value, 1, 32)
    FROM live l JOIN narinfo n ON n.hash = l.hash, json_each(n.refs) r
  )`;

// A chunk goes once no manifest references it and it is past the staging grace period.
const ORPHAN_CHUNKS = `
  FROM chunks c
  WHERE c.created_at < ?1
    AND NOT EXISTS (SELECT 1 FROM nar_chunks m WHERE m.chunk_hash = c.hash)`;

// Manifests of NARs that no narinfo uses any more.
const ORPHAN_MANIFESTS = `
  SELECT DISTINCT m.nar_hash FROM nar_chunks m
  WHERE NOT EXISTS (SELECT 1 FROM narinfo i WHERE i.nar_hash = m.nar_hash)`;

export async function runGc(
  env: Env,
  now: number,
  opts: { dryRun: boolean; retentionDays?: number; actor?: string },
): Promise<GcReport> {
  const retentionDays = opts.retentionDays ?? int(env.GC_RETENTION_DAYS, 30);
  const cutoff = now - retentionDays * DAY;
  const stagedCutoff = now - STAGED_GRACE_SECONDS;
  const logCutoff = cutoff;
  const report: GcReport = {
    dryRun: opts.dryRun,
    retentionDays,
    paths: 0,
    narBytes: 0,
    manifests: 0,
    chunks: 0,
    chunkBytes: 0,
    logs: 0,
    complete: true,
  };

  if (opts.dryRun) {
    const dead = await env.DB.prepare(
      `${LIVE_CTE} SELECT COUNT(*) AS n, COALESCE(SUM(nar_size), 0) AS bytes
       FROM narinfo WHERE hash NOT IN (SELECT hash FROM live)`,
    )
      .bind(cutoff)
      .first<{ n: number; bytes: number }>();
    // What would be left once the dead narinfos are gone: manifests of NARs no live narinfo
    // uses, and chunks (past the grace period) that no remaining manifest references.
    const liveNars = `${LIVE_CTE},
      live_nars(nar_hash) AS (SELECT DISTINCT nar_hash FROM narinfo WHERE hash IN (SELECT hash FROM live))`;
    const manifests = await env.DB.prepare(
      `${liveNars} SELECT COUNT(DISTINCT nar_hash) AS n FROM nar_chunks
       WHERE nar_hash NOT IN (SELECT nar_hash FROM live_nars)`,
    )
      .bind(cutoff)
      .first<{ n: number }>();
    // Uncorrelated, so the live set is computed once rather than once per chunk.
    const chunks = await env.DB.prepare(
      `${liveNars},
         live_chunks(hash) AS (SELECT m.chunk_hash FROM nar_chunks m
                               WHERE m.nar_hash IN (SELECT nar_hash FROM live_nars))
       SELECT COUNT(*) AS n, COALESCE(SUM(file_size), 0) AS bytes FROM chunks c
       WHERE c.created_at < ?2 AND c.hash NOT IN (SELECT hash FROM live_chunks)`,
    )
      .bind(cutoff, stagedCutoff)
      .first<{ n: number; bytes: number }>();
    const logs = await env.DB.prepare("SELECT COUNT(*) AS n FROM logs WHERE created_at < ?")
      .bind(logCutoff)
      .first<{ n: number }>();
    report.paths = dead?.n ?? 0;
    report.narBytes = dead?.bytes ?? 0;
    report.manifests = manifests?.n ?? 0;
    report.chunks = chunks?.n ?? 0;
    report.chunkBytes = chunks?.bytes ?? 0;
    report.logs = logs?.n ?? 0;
    return report;
  }

  let iterations = 0;

  // 1. Drop dead narinfos. Their NARs' manifests may become orphans.
  for (; iterations < MAX_ITERATIONS; iterations++) {
    const { results } = await env.DB.prepare(
      `${LIVE_CTE} SELECT hash, nar_size FROM narinfo
       WHERE hash NOT IN (SELECT hash FROM live) LIMIT ?2`,
    )
      .bind(cutoff, BATCH)
      .all<{ hash: string; nar_size: number }>();
    if (results.length === 0) break;
    const [chunk] = jsonChunks(results.map((r) => r.hash));
    await env.DB.prepare("DELETE FROM narinfo WHERE hash IN (SELECT value FROM json_each(?))").bind(chunk).run();
    report.paths += results.length;
    report.narBytes += results.reduce((n, r) => n + r.nar_size, 0);
  }

  // 2. Drop manifests no narinfo uses any more. Their chunks may become orphans.
  for (; iterations < MAX_ITERATIONS; iterations++) {
    const { results } = await env.DB.prepare(`${ORPHAN_MANIFESTS} LIMIT ?1`).bind(BATCH).all<{ nar_hash: string }>();
    if (results.length === 0) break;
    const [chunk] = jsonChunks(results.map((r) => r.nar_hash));
    await env.DB.prepare(
      `DELETE FROM nar_chunks WHERE nar_hash IN (SELECT value FROM json_each(?1))
         AND NOT EXISTS (SELECT 1 FROM narinfo i WHERE i.nar_hash = nar_chunks.nar_hash)`,
    )
      .bind(chunk)
      .run();
    report.manifests += results.length;
  }

  // 3. Delete orphaned chunks: R2 first, then the row, so a failure is retried next run.
  for (; iterations < MAX_ITERATIONS; iterations++) {
    const { results } = await env.DB.prepare(
      `SELECT c.hash, c.r2_key, c.file_size ${ORPHAN_CHUNKS} LIMIT ?2`,
    )
      .bind(stagedCutoff, BATCH)
      .all<{ hash: string; r2_key: string; file_size: number }>();
    if (results.length === 0) break;
    await env.BUCKET.delete(results.map((r) => r.r2_key));
    const [chunk] = jsonChunks(results.map((r) => r.hash));
    await env.DB.prepare(
      `DELETE FROM chunks WHERE hash IN (SELECT value FROM json_each(?1))
         AND NOT EXISTS (SELECT 1 FROM nar_chunks m WHERE m.chunk_hash = chunks.hash)`,
    )
      .bind(chunk)
      .run();
    report.chunks += results.length;
    report.chunkBytes += results.reduce((n, r) => n + r.file_size, 0);
  }

  // 4. Expire build logs.
  for (; iterations < MAX_ITERATIONS; iterations++) {
    const { results } = await env.DB.prepare("SELECT drv FROM logs WHERE created_at < ? LIMIT ?")
      .bind(logCutoff, BATCH)
      .all<{ drv: string }>();
    if (results.length === 0) break;
    await env.BUCKET.delete(results.map((r) => `log/${r.drv}`));
    const [chunk] = jsonChunks(results.map((r) => r.drv));
    await env.DB.prepare("DELETE FROM logs WHERE drv IN (SELECT value FROM json_each(?))").bind(chunk).run();
    report.logs += results.length;
  }

  report.complete = iterations < MAX_ITERATIONS;
  if (report.paths + report.manifests + report.chunks + report.logs > 0) {
    await audit(env.DB, now, opts.actor ?? "cron", "gc", report);
  }
  return report;
}
