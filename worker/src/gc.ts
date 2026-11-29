import { int, type Env } from "./env";
import { audit, jsonChunks } from "./store/db";

const DAY = 86400;
/** Uncommitted (staged) NARs younger than this are left alone: a push may still be in flight. */
export const STAGED_GRACE_SECONDS = DAY;
const BATCH = 500;
const MAX_ITERATIONS = 40;

export interface GcReport {
  dryRun: boolean;
  retentionDays: number;
  paths: number;
  narBytes: number;
  files: number;
  fileBytes: number;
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
    UNION SELECT r.ref_hash FROM refs r JOIN live l ON r.referrer = l.hash
  )`;

const ORPHAN_NARS = `
  FROM nars n
  WHERE n.created_at < ?1
    AND NOT EXISTS (SELECT 1 FROM narinfo i WHERE i.file_hash = n.file_hash)`;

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
    files: 0,
    fileBytes: 0,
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
    // A NAR goes once no live narinfo points at it and it is past the staging grace period.
    const files = await env.DB.prepare(
      `${LIVE_CTE}
       SELECT COUNT(*) AS n, COALESCE(SUM(file_size), 0) AS bytes FROM nars n
       WHERE n.created_at < ?2
         AND NOT EXISTS (SELECT 1 FROM narinfo i WHERE i.file_hash = n.file_hash
                         AND i.hash IN (SELECT hash FROM live))`,
    )
      .bind(cutoff, stagedCutoff)
      .first<{ n: number; bytes: number }>();
    const logs = await env.DB.prepare("SELECT COUNT(*) AS n FROM logs WHERE created_at < ?")
      .bind(logCutoff)
      .first<{ n: number }>();
    report.paths = dead?.n ?? 0;
    report.narBytes = dead?.bytes ?? 0;
    report.files = files?.n ?? 0;
    report.fileBytes = files?.bytes ?? 0;
    report.logs = logs?.n ?? 0;
    return report;
  }

  let iterations = 0;

  // 1. Drop dead narinfos (and their refs). Their NARs become orphans.
  for (; iterations < MAX_ITERATIONS; iterations++) {
    const { results } = await env.DB.prepare(
      `${LIVE_CTE} SELECT hash, nar_size FROM narinfo
       WHERE hash NOT IN (SELECT hash FROM live) LIMIT ?2`,
    )
      .bind(cutoff, BATCH)
      .all<{ hash: string; nar_size: number }>();
    if (results.length === 0) break;
    const [chunk] = jsonChunks(results.map((r) => r.hash));
    await env.DB.batch([
      env.DB.prepare("DELETE FROM refs WHERE referrer IN (SELECT value FROM json_each(?))").bind(chunk),
      env.DB.prepare("DELETE FROM narinfo WHERE hash IN (SELECT value FROM json_each(?))").bind(chunk),
    ]);
    report.paths += results.length;
    report.narBytes += results.reduce((n, r) => n + r.nar_size, 0);
  }

  // 2. Delete orphaned NAR files: R2 first, then the row, so a failure is retried next run.
  for (; iterations < MAX_ITERATIONS; iterations++) {
    const { results } = await env.DB.prepare(
      `SELECT n.file_hash, n.r2_key, n.file_size ${ORPHAN_NARS} LIMIT ?2`,
    )
      .bind(stagedCutoff, BATCH)
      .all<{ file_hash: string; r2_key: string; file_size: number }>();
    if (results.length === 0) break;
    await env.BUCKET.delete(results.map((r) => r.r2_key));
    const [chunk] = jsonChunks(results.map((r) => r.file_hash));
    await env.DB.prepare(
      `DELETE FROM nars WHERE file_hash IN (SELECT value FROM json_each(?1))
         AND NOT EXISTS (SELECT 1 FROM narinfo i WHERE i.file_hash = nars.file_hash)`,
    )
      .bind(chunk)
      .run();
    report.files += results.length;
    report.fileBytes += results.reduce((n, r) => n + r.file_size, 0);
  }

  // 3. Expire build logs.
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
  if (report.paths + report.files + report.logs > 0) {
    await audit(env.DB, now, opts.actor ?? "cron", "gc", report);
  }
  return report;
}
