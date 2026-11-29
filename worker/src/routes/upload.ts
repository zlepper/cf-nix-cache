// The write side: stage chunks (single PUT or multipart), then commit narinfos.

import { readJson, type App, type ScopeGuard } from "../app";
import { commitPaths, type CommitRequest } from "../commit";
import { bytesToHex } from "../encoding";
import { HttpError, type Deps } from "../env";
import { parseSha256, sha256ToNix32 } from "../nix/hash";
import { chunkR2Key, SUPPORTED_COMPRESSIONS } from "../nix/narinfo";
import { STORE_HASH, parseStorePath } from "../nix/storepath";
import {
  deletePin,
  existingPaths,
  getChunks,
  presentChunks,
  setPin,
  touchPaths,
  upsertChunk,
  upsertLog,
} from "../store/db";

export const MAX_SINGLE_UPLOAD = 100 * 1024 * 1024; // Cloudflare request body limit (Free/Pro)
const MAX_LOG_BYTES = 64 * 1024 * 1024;
const MAX_MISSING_QUERY = 5000;

function hashParam(raw: string, what: string): string {
  try {
    return sha256ToNix32(raw);
  } catch {
    throw new HttpError(400, `invalid ${what}`);
  }
}

function compressionParam(raw: string | undefined): string {
  const compression = raw ?? "zstd";
  if (!SUPPORTED_COMPRESSIONS.includes(compression)) throw new HttpError(400, "unsupported compression");
  return compression;
}

/** Uncompressed size of a chunk, as declared by the client. */
function sizeParam(raw: unknown): number {
  const size = Number(raw);
  if (raw === undefined || raw === null || raw === "" || !Number.isSafeInteger(size) || size <= 0) {
    throw new HttpError(400, "expected the chunk's uncompressed size");
  }
  return size;
}

function requireLength(req: Request, max: number): number {
  const raw = req.headers.get("content-length");
  if (raw === null) throw new HttpError(411, "Content-Length required");
  const len = Number(raw);
  if (!Number.isSafeInteger(len) || len < 0) throw new HttpError(400, "invalid Content-Length");
  if (len > max) throw new HttpError(413, `body exceeds ${max} bytes; use multipart upload`);
  return len;
}

function isChecksumError(e: unknown): boolean {
  return /sha-?256|checksum|digest/i.test(String((e as Error)?.message ?? e));
}

function hashesParam(raw: unknown, pattern: RegExp, what: string): string[] {
  if (!Array.isArray(raw) || raw.length > MAX_MISSING_QUERY) {
    throw new HttpError(400, `expected hashes[] (max ${MAX_MISSING_QUERY})`);
  }
  const hashes = [...new Set(raw.map(String))];
  if (!hashes.every((h) => pattern.test(h))) throw new HttpError(400, `invalid ${what}`);
  return hashes;
}

const CHUNK_HASH = /^[0-9a-df-np-sv-z]{52}$/;

export function registerUploadRoutes(app: App, deps: Deps, requireScope: ScopeGuard): void {
  const push = requireScope("push");

  // Which of these store path hashes does the cache lack? Present ones count as "used" for GC,
  // like any read. Read scope suffices, so read-only CI runs (pull requests) can plan builds.
  app.post("/api/v1/missing", requireScope("read"), async (c) => {
    const body = await readJson<{ hashes?: unknown }>(c.req.raw);
    const hashes = hashesParam(body.hashes, STORE_HASH, "store path hash");
    const present = await existingPaths(c.env.DB, hashes);
    if (present.size > 0) await touchPaths(c.env.DB, [...present], deps.now());
    return c.json({ missing: hashes.filter((h) => !present.has(h)) });
  });

  // Which of these chunks does the cache lack? Only those need uploading.
  app.post("/api/v1/chunks/missing", push, async (c) => {
    const body = await readJson<{ hashes?: unknown }>(c.req.raw);
    const hashes = hashesParam(body.hashes, CHUNK_HASH, "chunk hash");
    const present = await presentChunks(c.env.DB, hashes, deps.now());
    return c.json({ missing: hashes.filter((h) => !present.has(h)) });
  });

  /** The stored chunk, if any; re-staging it restarts its GC grace period. */
  async function existingChunk(env: { DB: D1Database; BUCKET: R2Bucket }, hash: string) {
    const existing = (await getChunks(env.DB, [hash])).get(hash);
    if (!existing || !(await env.BUCKET.head(existing.r2_key))) return null;
    await upsertChunk(env.DB, existing, deps.now());
    return existing;
  }

  // Single-request staging for chunks up to MAX_SINGLE_UPLOAD. The URL names the chunk by the
  // hash of its uncompressed bytes; X-File-Sha256 is the hash of the (compressed) body, which R2
  // verifies.
  app.put("/api/v1/chunk/:hash", push, async (c) => {
    const hash = hashParam(c.req.param("hash"), "chunk hash");
    const size = sizeParam(c.req.query("size"));
    const compression = compressionParam(c.req.query("compression"));
    const existing = await existingChunk(c.env, hash);
    if (existing) return c.json({ status: "exists", hash, fileSize: existing.file_size });

    const fileHash = hashParam(c.req.header("x-file-sha256") ?? "", "X-File-Sha256");
    requireLength(c.req.raw, MAX_SINGLE_UPLOAD);
    if (!c.req.raw.body) throw new HttpError(400, "empty body");
    const key = chunkR2Key(hash);
    let object: R2Object;
    try {
      object = (await c.env.BUCKET.put(key, c.req.raw.body, {
        sha256: bytesToHex(parseSha256(fileHash)),
        httpMetadata: { contentType: "application/octet-stream" },
      }))!;
    } catch (e) {
      if (isChecksumError(e)) throw new HttpError(400, "file hash mismatch");
      throw e;
    }
    await upsertChunk(c.env.DB, { hash, r2_key: key, size, file_size: object.size, compression }, deps.now());
    return c.json({ status: "stored", hash, fileSize: object.size }, 201);
  });

  // ---- multipart staging for chunks over MAX_SINGLE_UPLOAD (a NAR too large to chunk finely
  // enough is stored as one chunk). All parts except the last must be equal size.
  app.post("/api/v1/chunk/:hash/uploads", push, async (c) => {
    const hash = hashParam(c.req.param("hash"), "chunk hash");
    const existing = await existingChunk(c.env, hash);
    if (existing) return c.json({ status: "exists", hash, fileSize: existing.file_size });
    const upload = await c.env.BUCKET.createMultipartUpload(chunkR2Key(hash), {
      httpMetadata: { contentType: "application/octet-stream" },
    });
    return c.json({ status: "created", hash, uploadId: upload.uploadId }, 201);
  });

  app.put("/api/v1/chunk/:hash/uploads/:uploadId/parts/:part", push, async (c) => {
    const hash = hashParam(c.req.param("hash"), "chunk hash");
    const partNumber = Number(c.req.param("part"));
    if (!Number.isInteger(partNumber) || partNumber < 1 || partNumber > 10000) {
      throw new HttpError(400, "invalid part number");
    }
    requireLength(c.req.raw, MAX_SINGLE_UPLOAD);
    if (!c.req.raw.body) throw new HttpError(400, "empty body");
    const upload = c.env.BUCKET.resumeMultipartUpload(chunkR2Key(hash), c.req.param("uploadId"));
    const part = await upload.uploadPart(partNumber, c.req.raw.body);
    return c.json(part);
  });

  app.post("/api/v1/chunk/:hash/uploads/:uploadId/complete", push, async (c) => {
    const hash = hashParam(c.req.param("hash"), "chunk hash");
    const body = await readJson<{ parts?: R2UploadedPart[]; compression?: string; fileSize?: unknown; size?: unknown }>(
      c.req.raw,
    );
    const compression = compressionParam(body.compression);
    const size = sizeParam(body.size);
    if (!Array.isArray(body.parts) || body.parts.length === 0) throw new HttpError(400, "expected parts[]");
    const fileSize = Number(body.fileSize);
    if (!Number.isSafeInteger(fileSize) || fileSize <= 0) throw new HttpError(400, "expected fileSize");
    const key = chunkR2Key(hash);
    const upload = c.env.BUCKET.resumeMultipartUpload(key, c.req.param("uploadId"));
    const parts = body.parts.map((p) => ({ partNumber: Number(p.partNumber), etag: String(p.etag) }));
    let stored: number;
    try {
      stored = (await upload.complete(parts)).size;
    } catch (e) {
      // A retry after a completion whose response got lost: the upload is gone, the object exists.
      const existing = await c.env.BUCKET.head(key);
      if (!existing) throw e;
      stored = existing.size;
    }

    // R2 multipart uploads carry no checksum, and re-hashing the assembled object exceeds the
    // Workers CPU limit, so only the size is checked here. Content integrity is still end-to-end:
    // the CLI verifies narHash before uploading, and every Nix client verifies the (signed)
    // NarHash of each NAR it substitutes.
    if (stored !== fileSize) {
      await c.env.BUCKET.delete(key);
      throw new HttpError(400, `file size mismatch: assembled ${stored} bytes, expected ${fileSize}`);
    }
    await upsertChunk(c.env.DB, { hash, r2_key: key, size, file_size: stored, compression }, deps.now());
    return c.json({ status: "stored", hash, fileSize: stored }, 201);
  });

  app.delete("/api/v1/chunk/:hash/uploads/:uploadId", push, async (c) => {
    const hash = hashParam(c.req.param("hash"), "chunk hash");
    await c.env.BUCKET.resumeMultipartUpload(chunkR2Key(hash), c.req.param("uploadId")).abort();
    return c.json({ status: "aborted" });
  });

  // ---- commit: staged chunks become visible NARs with signed narinfos
  app.post("/api/v1/commit", push, async (c) => {
    const body = await readJson<CommitRequest>(c.req.raw, 8 * 1024 * 1024);
    return c.json(await commitPaths(c.env, deps.now(), c.get("auth").sub, body));
  });

  // ---- build logs, served at /log/<drv> for `nix log`
  app.put("/api/v1/log/:drv", push, async (c) => {
    let drv: string;
    try {
      drv = parseStorePath(c.req.param("drv")).basename;
    } catch {
      throw new HttpError(400, "invalid derivation path");
    }
    if (!drv.endsWith(".drv")) throw new HttpError(400, "not a .drv");
    requireLength(c.req.raw, MAX_LOG_BYTES);
    await c.env.BUCKET.put(`log/${drv}`, c.req.raw.body, { httpMetadata: { contentType: "text/plain" } });
    await upsertLog(c.env.DB, drv, deps.now());
    return c.json({ status: "stored" }, 201);
  });

  // ---- pins: named roots that GC always keeps (with their closure)
  app.put("/api/v1/pins/:name{[A-Za-z0-9._-]{1,128}}", push, async (c) => {
    const body = await readJson<{ storePaths?: unknown }>(c.req.raw);
    if (!Array.isArray(body.storePaths) || body.storePaths.length === 0) {
      throw new HttpError(400, "expected storePaths[]");
    }
    let hashes: string[];
    try {
      hashes = body.storePaths.map((p) => parseStorePath(String(p)).hash);
    } catch (e) {
      throw new HttpError(400, (e as Error).message);
    }
    await setPin(c.env.DB, c.req.param("name"), [...new Set(hashes)], c.get("auth").sub, deps.now());
    return c.json({ status: "pinned", name: c.req.param("name"), paths: hashes.length });
  });

  app.delete("/api/v1/pins/:name{[A-Za-z0-9._-]{1,128}}", push, async (c) => {
    const removed = await deletePin(c.env.DB, c.req.param("name"), c.get("auth").sub, deps.now());
    if (!removed) throw new HttpError(404, "no such pin");
    return c.json({ status: "unpinned" });
  });

}
