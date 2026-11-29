import { HttpError, type Env } from "./env";
import { formatSha256, parseSha256, sha256ToNix32 } from "./nix/hash";
import { fingerprint, SUPPORTED_COMPRESSIONS } from "./nix/narinfo";
import { signingKeyFromEnv, signFingerprint } from "./nix/signing";
import { fullPath, parseStorePath, type StorePath } from "./nix/storepath";
import { existingPaths, getNars, insertNarInfos, touchPaths, type NewNarInfo } from "./store/db";

export const MAX_COMMIT_PATHS = 1000;

export interface CommitPathInput {
  storePath: string;
  narHash: string;
  narSize: number;
  references: string[];
  deriver?: string | null;
  ca?: string | null;
  fileHash: string;
}

export interface CommitRequest {
  paths: CommitPathInput[];
  /** Store paths the client skipped because an upstream cache (e.g. cache.nixos.org) has them. */
  upstreamRefs?: string[];
}

export interface CommitResult {
  committed: string[];
  alreadyPresent: string[];
}

interface ValidPath {
  path: StorePath;
  narHash: string;
  narSize: number;
  references: StorePath[];
  deriver: string | null;
  ca: string | null;
  fileHash: string;
}

function bad(message: string): never {
  throw new HttpError(400, message);
}

function validatePath(input: CommitPathInput): ValidPath {
  if (typeof input !== "object" || input === null) bad("path entry must be an object");
  let path: StorePath;
  try {
    path = parseStorePath(String(input.storePath));
  } catch (e) {
    bad((e as Error).message);
  }
  const ctx = path.basename;
  let narHash: string;
  let fileHash: string;
  try {
    narHash = formatSha256(parseSha256(String(input.narHash)));
    fileHash = sha256ToNix32(String(input.fileHash));
  } catch (e) {
    bad(`${ctx}: ${(e as Error).message}`);
  }
  if (!Number.isSafeInteger(input.narSize) || input.narSize <= 0) bad(`${ctx}: invalid narSize`);
  if (!Array.isArray(input.references)) bad(`${ctx}: references must be an array`);
  let references: StorePath[];
  let deriver: string | null = null;
  try {
    references = input.references.map((r) => parseStorePath(String(r)));
    if (input.deriver) {
      const d = parseStorePath(String(input.deriver));
      if (!d.name.endsWith(".drv")) bad(`${ctx}: deriver must be a .drv`);
      deriver = d.basename;
    }
  } catch (e) {
    if (e instanceof HttpError) throw e;
    bad(`${ctx}: ${(e as Error).message}`);
  }
  let ca: string | null = null;
  if (input.ca) {
    ca = String(input.ca);
    if (ca.length > 1024 || /[\r\n]/.test(ca)) bad(`${ctx}: invalid ca`);
  }
  return { path, narHash, narSize: input.narSize, references, deriver, ca, fileHash };
}

/**
 * Make staged NARs visible by creating signed narinfos. All-or-nothing:
 * every path's NAR must be staged, and every reference must resolve to a path in
 * this commit, a path already in the cache, or a path the client declared upstream.
 */
export async function commitPaths(
  env: Env,
  now: number,
  actor: string,
  body: CommitRequest,
): Promise<CommitResult> {
  if (!Array.isArray(body?.paths) || body.paths.length === 0) bad("expected non-empty paths[]");
  if (body.paths.length > MAX_COMMIT_PATHS) {
    throw new HttpError(413, `at most ${MAX_COMMIT_PATHS} paths per commit`);
  }

  const byHash = new Map<string, ValidPath>();
  for (const input of body.paths) {
    const v = validatePath(input);
    byHash.set(v.path.hash, v);
  }
  const upstream = new Set<string>();
  for (const p of body.upstreamRefs ?? []) {
    try {
      upstream.add(parseStorePath(String(p)).hash);
    } catch (e) {
      bad(`upstreamRefs: ${(e as Error).message}`);
    }
  }

  const paths = [...byHash.values()];
  const refHashes = new Set(paths.flatMap((p) => p.references.map((r) => r.hash)));
  const existing = await existingPaths(env.DB, [...new Set([...byHash.keys(), ...refHashes])]);

  const toInsert = paths.filter((p) => !existing.has(p.path.hash));
  const alreadyPresent = paths.filter((p) => existing.has(p.path.hash)).map((p) => fullPath(p.path.basename));

  const nars = await getNars(env.DB, [...new Set(toInsert.map((p) => p.fileHash))]);
  const missingNars = toInsert.filter((p) => !nars.has(p.fileHash)).map((p) => fullPath(p.path.basename));
  if (missingNars.length > 0) {
    throw new HttpError(409, "NAR not uploaded for some paths", { missingNars });
  }

  const unresolved: { path: string; reference: string }[] = [];
  for (const p of toInsert) {
    for (const r of p.references) {
      if (!byHash.has(r.hash) && !existing.has(r.hash) && !upstream.has(r.hash)) {
        unresolved.push({ path: fullPath(p.path.basename), reference: fullPath(r.basename) });
      }
    }
  }
  if (unresolved.length > 0) {
    throw new HttpError(409, "unresolved references", { unresolved });
  }

  if (toInsert.length > 0) {
    const key = await signingKeyFromEnv(env.NIX_SIGNING_KEY);
    const rows: NewNarInfo[] = [];
    for (const p of toInsert) {
      const nar = nars.get(p.fileHash)!;
      if (!SUPPORTED_COMPRESSIONS.includes(nar.compression)) bad(`unsupported compression ${nar.compression}`);
      const storePath = fullPath(p.path.basename);
      const refNames = p.references.map((r) => r.basename);
      rows.push({
        hash: p.path.hash,
        storePath,
        narHash: p.narHash,
        narSize: p.narSize,
        fileHash: p.fileHash,
        fileSize: nar.file_size,
        compression: nar.compression,
        deriver: p.deriver,
        ca: p.ca,
        sig: await signFingerprint(key, fingerprint(storePath, p.narHash, p.narSize, refNames)),
        references: p.references.map((r) => ({ hash: r.hash, name: r.basename })),
      });
    }
    await insertNarInfos(env.DB, rows, actor, now);
  }

  // Referenced paths that already existed are now depended upon again: keep them out of GC's reach.
  const reused = [...refHashes].filter((h) => existing.has(h));
  if (reused.length > 0) await touchPaths(env.DB, reused, now);

  return { committed: toInsert.map((p) => fullPath(p.path.basename)), alreadyPresent };
}
