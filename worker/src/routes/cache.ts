// The read side: the standard Nix HTTP binary cache protocol.

import type { App, ScopeGuard } from "../app";
import type { Deps } from "../env";
import { parseRange, piecesFor, streamPieces } from "../nar-stream";
import { extensionFor, parseNarFileName, renderNarInfo } from "../nix/narinfo";
import { parseStorePath } from "../nix/storepath";
import { getNarInfo, narChunks, touchPaths } from "../store/db";

const DAY = 86400;

export function registerCacheRoutes(app: App, deps: Deps, requireScope: ScopeGuard): void {
  app.get("/nix-cache-info", (c) =>
    c.text(`StoreDir: /nix/store\nWantMassQuery: 1\nPriority: ${Number(c.env.CACHE_PRIORITY || 50)}\n`, 200, {
      "Content-Type": "text/x-nix-cache-info",
    }),
  );

  app.get("/:file{[0-9a-df-np-sv-z]{32}\\.narinfo}", requireScope("read"), async (c) => {
    const hash = c.req.param("file").slice(0, 32);
    const found = await getNarInfo(c.env.DB, hash);
    if (!found) return c.text("not found\n", 404);
    const now = deps.now();
    if (found.lastAccessed < now - DAY) {
      c.executionCtx.waitUntil(touchPaths(c.env.DB, [hash], now));
    }
    return c.body(renderNarInfo(found.info), 200, {
      "Content-Type": "text/x-nix-narinfo",
      "Cache-Control": "private, max-age=300",
    });
  });

  app.get("/nar/:file", requireScope("read"), async (c) => {
    const parsed = parseNarFileName(c.req.param("file"));
    if (!parsed) return c.text("not found\n", 404);
    const chunks = await narChunks(c.env.DB, parsed.narHash);
    if (chunks.length === 0 || extensionFor(chunks[0].compression) !== parsed.ext) return c.text("not found\n", 404);

    const size = chunks.reduce((n, ch) => n + ch.file_size, 0);
    const headers = new Headers({
      "Content-Type": "application/x-nix-nar",
      "Accept-Ranges": "bytes",
      "Cache-Control": "private, max-age=31536000, immutable",
    });
    if (c.req.method === "HEAD") {
      headers.set("Content-Length", String(size));
      return new Response(null, { status: 200, headers });
    }

    // Nix resumes interrupted downloads with `Range: bytes=N-`.
    const range = parseRange(c.req.header("range"), size);
    if (range === "unsatisfiable") {
      headers.set("Content-Range", `bytes */${size}`);
      return new Response(null, { status: 416, headers });
    }
    const wanted = range ?? { start: 0, end: size - 1 };
    const body = await streamPieces(c.env.BUCKET, piecesFor(chunks, wanted));
    if (!body) return c.text("not found\n", 404);
    headers.set("Content-Length", String(wanted.end - wanted.start + 1));
    if (!range) return new Response(body, { status: 200, headers });
    headers.set("Content-Range", `bytes ${range.start}-${range.end}/${size}`);
    return new Response(body, { status: 206, headers });
  });

  app.get("/log/:drv", requireScope("read"), async (c) => {
    let drv: string;
    try {
      drv = parseStorePath(c.req.param("drv")).basename;
    } catch {
      return c.text("not found\n", 404);
    }
    const object = await c.env.BUCKET.get(`log/${drv}`);
    if (!object) return c.text("not found\n", 404);
    return new Response(object.body, { headers: { "Content-Type": "text/plain; charset=utf-8" } });
  });
}
