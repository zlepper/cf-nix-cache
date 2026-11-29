import { HttpError, type Env } from "./env";
import { formatSha256, parseSha256, sha256ToNix32 } from "./nix/hash";
import { CONCATENABLE_COMPRESSIONS, fingerprint, SUPPORTED_COMPRESSIONS } from "./nix/narinfo";
import { signingKeyFromEnv, signFingerprint } from "./nix/signing";
import { fullPath, parseStorePath, type StorePath } from "./nix/storepath";
import {
  existingManifests,
  existingPaths,
  getChunks,
  insertNarInfos,
  touchPaths,
  type ChunkRow,
  type NarFile,
  type NewNarInfo,
} from "./store/db";

export const MAX_COMMIT_PATHS = 1000;
/**
 * A NAR is served with one R2 read per chunk, and the free Workers plan allows 1000 subrequests
 * to Cloudflare services per request. Clients read this limit from /api/v1/info.
 */
export const MAX_CHUNKS_PER_NAR = 500;

export interface CommitPathInput {
  storePath: string;
  narHash: string;
  narSize: number;
  references: string[];
  deriver?: string | null;
  ca?: string | null;
  /** Hashes (nix32 sha256 of the uncompressed bytes) of the NAR's chunks, in order. */
  chunks: string[];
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
  chunks: string[];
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
  let chunks: string[];
  if (!Array.isArray(input.chunks) || input.chunks.length === 0) bad(`${ctx}: expected non-empty chunks[]`);
  if (input.chunks.length > MAX_CHUNKS_PER_NAR) bad(`${ctx}: more than ${MAX_CHUNKS_PER_NAR} chunks`);
  try {
    narHash = formatSha256(parseSha256(String(input.narHash)));
    chunks = input.chunks.map((c) => sha256ToNix32(String(c)));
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
  return { path, narHash, narSize: input.narSize, references, deriver, ca, chunks };
}

/**
 * Check a NAR's chunks against what is stored and derive its file size and compression. The
 * chunk sizes must add up to narSize, and all chunks must share one compression that survives
 * concatenation. The Worker can't check chunk contents (that would mean decompressing); Nix
 * clients verify the signed NarHash of everything they download.
 */
function narFile(p: ValidPath, stored: Map<string, ChunkRow>): NarFile {
  const ctx = p.path.basename;
  const rows = p.chunks.map((c) => stored.get(c)!);
  const size = rows.reduce((n, r) => n + r.size, 0);
  if (size !== p.narSize) bad(`${ctx}: chunks add up to ${size} bytes, narSize is ${p.narSize}`);
  const compression = rows[0].compression;
  if (rows.some((r) => r.compression !== compression)) bad(`${ctx}: chunks use different compressions`);
  if (!SUPPORTED_COMPRESSIONS.includes(compression)) bad(`${ctx}: unsupported compression ${compression}`);
  if (rows.length > 1 && !CONCATENABLE_COMPRESSIONS.includes(compression)) {
    bad(`${ctx}: ${compression} chunks can't be concatenated`);
  }
  return { fileSize: rows.reduce((n, r) => n + r.file_size, 0), compression };
}

/**
 * Make staged chunks visible by creating NAR manifests and signed narinfos. All-or-nothing:
 * every path's chunks must be stored, and every reference must resolve to a path in this
 * commit, a path already in the cache, or a path the client declared upstream.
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

  // A NAR that already has a manifest keeps it (it decodes to the same bytes), and is served as
  // that manifest says. The others need all of their chunks stored.
  const manifested = await existingManifests(env.DB, [...new Set(toInsert.map((p) => p.narHash))]);
  const needChunks = toInsert.filter((p) => !manifested.has(p.narHash));
  const stored = await getChunks(env.DB, [...new Set(needChunks.flatMap((p) => p.chunks))]);
  const missingChunks = needChunks
    .filter((p) => p.chunks.some((c) => !stored.has(c)))
    .map((p) => fullPath(p.path.basename));
  if (missingChunks.length > 0) {
    throw new HttpError(409, "chunks not uploaded for some paths", { missingChunks });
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
    const files = new Map(manifested);
    const manifests = new Map<string, string[]>();
    for (const p of needChunks) {
      if (files.has(p.narHash)) continue; // same NAR twice in this commit
      files.set(p.narHash, narFile(p, stored));
      manifests.set(p.narHash, p.chunks);
    }

    const key = await signingKeyFromEnv(env.NIX_SIGNING_KEY);
    const rows: NewNarInfo[] = [];
    for (const p of toInsert) {
      const storePath = fullPath(p.path.basename);
      const refNames = p.references.map((r) => r.basename);
      rows.push({
        hash: p.path.hash,
        storePath,
        narHash: p.narHash,
        narSize: p.narSize,
        ...files.get(p.narHash)!,
        deriver: p.deriver,
        ca: p.ca,
        sig: await signFingerprint(key, fingerprint(storePath, p.narHash, p.narSize, refNames)),
        references: p.references.map((r) => ({ hash: r.hash, name: r.basename })),
      });
    }
    await insertNarInfos(env.DB, rows, manifests, actor, now);
  }

  // Referenced paths that already existed are now depended upon again: keep them out of GC's reach.
  const reused = [...refHashes].filter((h) => existing.has(h));
  if (reused.length > 0) await touchPaths(env.DB, reused, now);

  return { committed: toInsert.map((p) => fullPath(p.path.basename)), alreadyPresent };
}
