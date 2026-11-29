// All D1 access lives here. Bulk operations pass a single JSON array bound to
// json_each(?) so we stay clear of D1's bound-parameter and per-invocation query limits.

import type { NarInfo } from "../nix/narinfo";

const DAY = 86400;
const MAX_JSON_CHUNK = 400_000; // bytes per bound JSON parameter

/** Split rows into JSON arrays that each stay under MAX_JSON_CHUNK bytes. */
export function jsonChunks<T>(rows: T[]): string[] {
  const chunks: string[] = [];
  let current: string[] = [];
  let size = 2;
  for (const row of rows) {
    const s = JSON.stringify(row);
    if (current.length > 0 && size + s.length + 1 > MAX_JSON_CHUNK) {
      chunks.push(`[${current.join(",")}]`);
      current = [];
      size = 2;
    }
    current.push(s);
    size += s.length + 1;
  }
  if (current.length > 0) chunks.push(`[${current.join(",")}]`);
  return chunks;
}

async function selectColumnIn(
  db: D1Database,
  sql: string,
  values: string[],
  column: string,
): Promise<Set<string>> {
  const found = new Set<string>();
  for (const chunk of jsonChunks(values)) {
    const { results } = await db.prepare(sql).bind(chunk).all<Record<string, string>>();
    for (const r of results) found.add(r[column]);
  }
  return found;
}

// ---------------------------------------------------------------- keys

export interface EnrolledKey {
  fingerprint: string;
  public_key: string;
  role: "read" | "push";
  name: string;
  created_by: string;
  created_at: number;
}

export function findEnrolledKey(db: D1Database, fingerprint: string): Promise<EnrolledKey | null> {
  return db.prepare("SELECT * FROM keys WHERE fingerprint = ?").bind(fingerprint).first<EnrolledKey>();
}

export async function listKeys(db: D1Database): Promise<EnrolledKey[]> {
  return (await db.prepare("SELECT * FROM keys ORDER BY created_at").all<EnrolledKey>()).results;
}

export async function insertKey(db: D1Database, key: EnrolledKey): Promise<void> {
  await db
    .prepare(
      `INSERT INTO keys (fingerprint, public_key, role, name, created_by, created_at)
       VALUES (?, ?, ?, ?, ?, ?)
       ON CONFLICT (fingerprint) DO UPDATE SET role = excluded.role, name = excluded.name,
         created_by = excluded.created_by, created_at = excluded.created_at`,
    )
    .bind(key.fingerprint, key.public_key, key.role, key.name, key.created_by, key.created_at)
    .run();
}

export async function deleteKey(db: D1Database, fingerprint: string): Promise<boolean> {
  const r = await db.prepare("DELETE FROM keys WHERE fingerprint = ?").bind(fingerprint).run();
  return r.meta.changes > 0;
}

// ---------------------------------------------------------------- narinfo

interface NarInfoRow {
  hash: string;
  store_path: string;
  nar_hash: string;
  nar_size: number;
  file_hash: string;
  file_size: number;
  compression: string;
  deriver: string | null;
  ca: string | null;
  sig: string;
  last_accessed: number;
}

export async function getNarInfo(
  db: D1Database,
  hash: string,
): Promise<{ info: NarInfo; lastAccessed: number } | null> {
  const [row, refs] = await db.batch([
    db.prepare("SELECT * FROM narinfo WHERE hash = ?").bind(hash),
    db.prepare("SELECT ref_name FROM refs WHERE referrer = ? ORDER BY ref_name").bind(hash),
  ]);
  const r = (row.results as NarInfoRow[])[0];
  if (!r) return null;
  return {
    info: {
      storePath: r.store_path,
      narHash: r.nar_hash,
      narSize: r.nar_size,
      fileHash: r.file_hash,
      fileSize: r.file_size,
      compression: r.compression,
      references: (refs.results as { ref_name: string }[]).map((x) => x.ref_name),
      deriver: r.deriver,
      ca: r.ca,
      sig: r.sig,
    },
    lastAccessed: r.last_accessed,
  };
}

/** Bump last_accessed, but at most once per day per path to keep D1 writes low. */
export async function touchPaths(db: D1Database, hashes: string[], now: number): Promise<void> {
  for (const chunk of jsonChunks(hashes)) {
    await db
      .prepare(
        `UPDATE narinfo SET last_accessed = ?1
         WHERE last_accessed < ?2 AND hash IN (SELECT value FROM json_each(?3))`,
      )
      .bind(now, now - DAY, chunk)
      .run();
  }
}

export function existingPaths(db: D1Database, hashes: string[]): Promise<Set<string>> {
  return selectColumnIn(
    db,
    "SELECT hash FROM narinfo WHERE hash IN (SELECT value FROM json_each(?))",
    hashes,
    "hash",
  );
}

/** A NAR is only served once some narinfo points at it; staged NARs stay invisible. */
export function committedNar(db: D1Database, fileHash: string): Promise<NarRow | null> {
  return db
    .prepare(
      `SELECT n.* FROM nars n WHERE n.file_hash = ?
         AND EXISTS (SELECT 1 FROM narinfo i WHERE i.file_hash = n.file_hash)`,
    )
    .bind(fileHash)
    .first<NarRow>();
}

export interface NewNarInfo {
  hash: string;
  storePath: string;
  narHash: string;
  narSize: number;
  fileHash: string;
  fileSize: number;
  compression: string;
  deriver: string | null;
  ca: string | null;
  sig: string;
  references: { hash: string; name: string }[];
}

/** Insert narinfos, their references and an audit row in one transactional batch. */
export async function insertNarInfos(
  db: D1Database,
  rows: NewNarInfo[],
  actor: string,
  now: number,
): Promise<void> {
  const stmts: D1PreparedStatement[] = [];
  const infoRows = rows.map((r) => ({
    h: r.hash,
    p: r.storePath,
    nh: r.narHash,
    ns: r.narSize,
    fh: r.fileHash,
    fs: r.fileSize,
    c: r.compression,
    d: r.deriver,
    ca: r.ca,
    s: r.sig,
  }));
  for (const chunk of jsonChunks(infoRows)) {
    stmts.push(
      db
        .prepare(
          `INSERT OR IGNORE INTO narinfo (hash, store_path, nar_hash, nar_size, file_hash, file_size,
             compression, deriver, ca, sig, pushed_by, created_at, last_accessed)
           SELECT value->>'h', value->>'p', value->>'nh', value->>'ns', value->>'fh', value->>'fs',
                  value->>'c', value->>'d', value->>'ca', value->>'s', ?2, ?3, ?3
           FROM json_each(?1)`,
        )
        .bind(chunk, actor, now),
    );
  }
  const refRows = rows.flatMap((r) => r.references.map((ref) => ({ r: r.hash, h: ref.hash, n: ref.name })));
  for (const chunk of jsonChunks(refRows)) {
    stmts.push(
      db
        .prepare(
          `INSERT OR IGNORE INTO refs (referrer, ref_hash, ref_name)
           SELECT value->>'r', value->>'h', value->>'n' FROM json_each(?1)`,
        )
        .bind(chunk),
    );
  }
  stmts.push(auditStmt(db, now, actor, "commit", { count: rows.length, paths: rows.map((r) => r.storePath) }));
  await db.batch(stmts);
}

// ---------------------------------------------------------------- nars

export interface NarRow {
  file_hash: string;
  r2_key: string;
  file_size: number;
  compression: string;
  created_at: number;
}

export async function getNars(db: D1Database, fileHashes: string[]): Promise<Map<string, NarRow>> {
  const out = new Map<string, NarRow>();
  for (const chunk of jsonChunks(fileHashes)) {
    const { results } = await db
      .prepare("SELECT * FROM nars WHERE file_hash IN (SELECT value FROM json_each(?))")
      .bind(chunk)
      .all<NarRow>();
    for (const r of results) out.set(r.file_hash, r);
  }
  return out;
}

/** Record a staged NAR. Re-staging refreshes created_at so GC's grace period restarts. */
export async function upsertNar(db: D1Database, nar: Omit<NarRow, "created_at">, now: number): Promise<void> {
  await db
    .prepare(
      `INSERT INTO nars (file_hash, r2_key, file_size, compression, created_at) VALUES (?, ?, ?, ?, ?)
       ON CONFLICT (file_hash) DO UPDATE SET created_at = excluded.created_at`,
    )
    .bind(nar.file_hash, nar.r2_key, nar.file_size, nar.compression, now)
    .run();
}

// ---------------------------------------------------------------- pins

export async function listPins(db: D1Database): Promise<{ name: string; paths: number; updated_at: number; updated_by: string }[]> {
  return (
    await db
      .prepare(
        `SELECT p.name, p.updated_at, p.updated_by, COUNT(pp.hash) AS paths
         FROM pins p LEFT JOIN pin_paths pp ON pp.pin = p.name GROUP BY p.name ORDER BY p.name`,
      )
      .all<{ name: string; paths: number; updated_at: number; updated_by: string }>()
  ).results;
}

export async function setPin(db: D1Database, name: string, hashes: string[], actor: string, now: number): Promise<void> {
  const stmts = [
    db.prepare("DELETE FROM pin_paths WHERE pin = ?").bind(name),
    db
      .prepare(
        `INSERT INTO pins (name, updated_by, updated_at) VALUES (?, ?, ?)
         ON CONFLICT (name) DO UPDATE SET updated_by = excluded.updated_by, updated_at = excluded.updated_at`,
      )
      .bind(name, actor, now),
    ...jsonChunks(hashes).map((chunk) =>
      db
        .prepare("INSERT OR IGNORE INTO pin_paths (pin, hash) SELECT ?1, value FROM json_each(?2)")
        .bind(name, chunk),
    ),
    auditStmt(db, now, actor, "pin", { name, paths: hashes.length }),
  ];
  await db.batch(stmts);
}

export async function deletePin(db: D1Database, name: string, actor: string, now: number): Promise<boolean> {
  const [, del] = await db.batch([
    db.prepare("DELETE FROM pin_paths WHERE pin = ?").bind(name),
    db.prepare("DELETE FROM pins WHERE name = ?").bind(name),
    auditStmt(db, now, actor, "unpin", { name }),
  ]);
  return del.meta.changes > 0;
}

// ---------------------------------------------------------------- logs

export async function upsertLog(db: D1Database, drv: string, now: number): Promise<void> {
  await db
    .prepare(
      "INSERT INTO logs (drv, created_at) VALUES (?, ?) ON CONFLICT (drv) DO UPDATE SET created_at = excluded.created_at",
    )
    .bind(drv, now)
    .run();
}

// ---------------------------------------------------------------- audit

export function auditStmt(db: D1Database, now: number, actor: string, action: string, detail: unknown): D1PreparedStatement {
  return db
    .prepare("INSERT INTO audit (at, actor, action, detail) VALUES (?, ?, ?, ?)")
    .bind(now, actor, action, JSON.stringify(detail));
}

export async function audit(db: D1Database, now: number, actor: string, action: string, detail: unknown): Promise<void> {
  await auditStmt(db, now, actor, action, detail).run();
}

export async function listAudit(db: D1Database, limit: number): Promise<unknown[]> {
  return (await db.prepare("SELECT * FROM audit ORDER BY id DESC LIMIT ?").bind(limit).all()).results;
}

// ---------------------------------------------------------------- stats

export async function stats(db: D1Database): Promise<Record<string, number>> {
  const row = await db
    .prepare(
      `SELECT
         (SELECT COUNT(*) FROM narinfo) AS paths,
         (SELECT COALESCE(SUM(nar_size), 0) FROM narinfo) AS nar_bytes,
         (SELECT COUNT(*) FROM nars) AS files,
         (SELECT COALESCE(SUM(file_size), 0) FROM nars) AS stored_bytes,
         (SELECT COUNT(*) FROM nars n WHERE NOT EXISTS
            (SELECT 1 FROM narinfo i WHERE i.file_hash = n.file_hash)) AS staged_files,
         (SELECT COUNT(*) FROM pins) AS pins,
         (SELECT COUNT(*) FROM keys) AS enrolled_keys,
         (SELECT COUNT(*) FROM logs) AS logs`,
    )
    .first<Record<string, number>>();
  return row ?? {};
}
