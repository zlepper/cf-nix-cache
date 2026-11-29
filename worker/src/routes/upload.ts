// The write side: stage NARs (single PUT or multipart), then commit narinfos.

import { readJson, type App, type ScopeGuard } from "../app";
import { commitPaths, type CommitRequest } from "../commit";
import { bytesToHex } from "../encoding";
import { HttpError, type Deps } from "../env";
import { parseSha256, sha256ToNix32 } from "../nix/hash";
import { narR2Key, SUPPORTED_COMPRESSIONS } from "../nix/narinfo";
import { STORE_HASH, parseStorePath } from "../nix/storepath";
import { deletePin, existingPaths, getNars, setPin, touchPaths, upsertLog, upsertNar } from "../store/db";

export const MAX_SINGLE_UPLOAD = 100 * 1024 * 1024; // Cloudflare request body limit (Free/Pro)
const MAX_LOG_BYTES = 64 * 1024 * 1024;
const MAX_MISSING_QUERY = 5000;

function fileHashParam(raw: string): string {
  try {
    return sha256ToNix32(raw);
  } catch {
    throw new HttpError(400, "invalid file hash");
  }
}

function compressionParam(raw: string | undefined): string {
  const compression = raw ?? "zstd";
  if (!SUPPORTED_COMPRESSIONS.includes(compression)) throw new HttpError(400, "unsupported compression");
  return compression;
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

export function registerUploadRoutes(app: App, deps: Deps, requireScope: ScopeGuard): void {
  const push = requireScope("push");

  // Which of these store path hashes does the cache lack? Present ones count as "used" for GC,
  // like any read. Read scope suffices, so read-only CI runs (pull requests) can plan builds.
  app.post("/api/v1/missing", requireScope("read"), async (c) => {
    const body = await readJson<{ hashes?: unknown }>(c.req.raw);
    if (!Array.isArray(body.hashes) || body.hashes.length > MAX_MISSING_QUERY) {
      throw new HttpError(400, `expected hashes[] (max ${MAX_MISSING_QUERY})`);
    }
    const hashes = [...new Set(body.hashes.map(String))];
    if (!hashes.every((h) => STORE_HASH.test(h))) throw new HttpError(400, "invalid store path hash");
    const present = await existingPaths(c.env.DB, hashes);
    if (present.size > 0) await touchPaths(c.env.DB, [...present], deps.now());
    return c.json({ missing: hashes.filter((h) => !present.has(h)) });
  });

  // Single-request staging for NARs up to MAX_SINGLE_UPLOAD. R2 verifies the sha256.
  app.put("/api/v1/nar/:fileHash", push, async (c) => {
    const fileHash = fileHashParam(c.req.param("fileHash"));
    const compression = compressionParam(c.req.query("compression"));
    const key = narR2Key(fileHash);
    const now = deps.now();

    const existing = (await getNars(c.env.DB, [fileHash])).get(fileHash);
    if (existing && (await c.env.BUCKET.head(key))) {
      await upsertNar(c.env.DB, existing, now); // refresh GC grace period
      return c.json({ status: "exists", fileHash, fileSize: existing.file_size });
    }

    requireLength(c.req.raw, MAX_SINGLE_UPLOAD);
    if (!c.req.raw.body) throw new HttpError(400, "empty body");
    let object: R2Object;
    try {
      object = (await c.env.BUCKET.put(key, c.req.raw.body, {
        sha256: bytesToHex(parseSha256(fileHash)),
        httpMetadata: { contentType: "application/x-nix-nar" },
      }))!;
    } catch (e) {
      if (isChecksumError(e)) throw new HttpError(400, "file hash mismatch");
      throw e;
    }
    await upsertNar(c.env.DB, { file_hash: fileHash, r2_key: key, file_size: object.size, compression }, now);
    return c.json({ status: "stored", fileHash, fileSize: object.size }, 201);
  });

  // ---- multipart staging for large NARs (all parts except the last must be equal size)
  app.post("/api/v1/uploads", push, async (c) => {
    const body = await readJson<{ fileHash?: string; compression?: string }>(c.req.raw);
    const fileHash = fileHashParam(String(body.fileHash ?? ""));
    compressionParam(body.compression);
    const key = narR2Key(fileHash);
    const existing = (await getNars(c.env.DB, [fileHash])).get(fileHash);
    if (existing && (await c.env.BUCKET.head(key))) {
      await upsertNar(c.env.DB, existing, deps.now());
      return c.json({ status: "exists", fileHash, fileSize: existing.file_size });
    }
    const upload = await c.env.BUCKET.createMultipartUpload(key, {
      httpMetadata: { contentType: "application/x-nix-nar" },
    });
    return c.json({ status: "created", fileHash, uploadId: upload.uploadId }, 201);
  });

  app.put("/api/v1/uploads/:fileHash/:uploadId/parts/:part", push, async (c) => {
    const fileHash = fileHashParam(c.req.param("fileHash"));
    const partNumber = Number(c.req.param("part"));
    if (!Number.isInteger(partNumber) || partNumber < 1 || partNumber > 10000) {
      throw new HttpError(400, "invalid part number");
    }
    requireLength(c.req.raw, MAX_SINGLE_UPLOAD);
    if (!c.req.raw.body) throw new HttpError(400, "empty body");
    const upload = c.env.BUCKET.resumeMultipartUpload(narR2Key(fileHash), c.req.param("uploadId"));
    const part = await upload.uploadPart(partNumber, c.req.raw.body);
    return c.json(part);
  });

  app.post("/api/v1/uploads/:fileHash/:uploadId/complete", push, async (c) => {
    const fileHash = fileHashParam(c.req.param("fileHash"));
    const body = await readJson<{ parts?: R2UploadedPart[]; compression?: string; fileSize?: unknown }>(c.req.raw);
    const compression = compressionParam(body.compression);
    if (!Array.isArray(body.parts) || body.parts.length === 0) throw new HttpError(400, "expected parts[]");
    const fileSize = Number(body.fileSize);
    if (!Number.isSafeInteger(fileSize) || fileSize <= 0) throw new HttpError(400, "expected fileSize");
    const key = narR2Key(fileHash);
    const upload = c.env.BUCKET.resumeMultipartUpload(key, c.req.param("uploadId"));
    const parts = body.parts.map((p) => ({ partNumber: Number(p.partNumber), etag: String(p.etag) }));
    let size: number;
    try {
      size = (await upload.complete(parts)).size;
    } catch (e) {
      // A retry after a completion whose response got lost: the upload is gone, the object exists.
      const existing = await c.env.BUCKET.head(key);
      if (!existing) throw e;
      size = existing.size;
    }

    // R2 multipart uploads carry no checksum, and re-hashing the assembled object exceeds the
    // Workers CPU limit for large NARs, so only the size is checked here. Content integrity is
    // still end-to-end: the CLI verifies narHash before uploading, and every Nix client verifies
    // the (signed) NarHash of each NAR it substitutes.
    if (size !== fileSize) {
      await c.env.BUCKET.delete(key);
      throw new HttpError(400, `file size mismatch: assembled ${size} bytes, expected ${fileSize}`);
    }
    await upsertNar(c.env.DB, { file_hash: fileHash, r2_key: key, file_size: size, compression }, deps.now());
    return c.json({ status: "stored", fileHash, fileSize: size }, 201);
  });

  app.delete("/api/v1/uploads/:fileHash/:uploadId", push, async (c) => {
    const fileHash = fileHashParam(c.req.param("fileHash"));
    await c.env.BUCKET.resumeMultipartUpload(narR2Key(fileHash), c.req.param("uploadId")).abort();
    return c.json({ status: "aborted" });
  });

  // ---- commit: staged NARs become visible narinfos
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
