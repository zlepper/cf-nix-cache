// The read side: the standard Nix HTTP binary cache protocol.

import type { App, ScopeGuard } from "../app";
import type { Deps } from "../env";
import { extensionFor, parseNarFileName, renderNarInfo } from "../nix/narinfo";
import { parseStorePath } from "../nix/storepath";
import { committedNar, getNarInfo, touchPaths } from "../store/db";

const DAY = 86400;

function contentRange(range: R2Range, size: number): { start: number; end: number } {
  // R2 returns all three keys, with the unused ones set to undefined.
  const r = range as { offset?: number; length?: number; suffix?: number };
  if (r.suffix !== undefined) {
    return { start: Math.max(0, size - r.suffix), end: size - 1 };
  }
  const start = r.offset ?? 0;
  const length = r.length ?? size - start;
  return { start, end: Math.min(size, start + length) - 1 };
}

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
    const nar = await committedNar(c.env.DB, parsed.fileHash);
    if (!nar || extensionFor(nar.compression) !== parsed.ext) return c.text("not found\n", 404);

    const headers = new Headers({
      "Content-Type": "application/x-nix-nar",
      "Accept-Ranges": "bytes",
      "Cache-Control": "private, max-age=31536000, immutable",
    });

    if (c.req.method === "HEAD") {
      const head = await c.env.BUCKET.head(nar.r2_key);
      if (!head) return c.text("not found\n", 404);
      headers.set("Content-Length", String(head.size));
      headers.set("ETag", head.httpEtag);
      return new Response(null, { status: 200, headers });
    }

    const hasRange = c.req.header("range") !== undefined;
    const object = await c.env.BUCKET.get(nar.r2_key, hasRange ? { range: c.req.raw.headers } : undefined);
    if (!object) return c.text("not found\n", 404);
    headers.set("ETag", object.httpEtag);
    if (hasRange && object.range) {
      const { start, end } = contentRange(object.range, object.size);
      headers.set("Content-Range", `bytes ${start}-${end}/${object.size}`);
      headers.set("Content-Length", String(end - start + 1));
      return new Response(object.body, { status: 206, headers });
    }
    headers.set("Content-Length", String(object.size));
    return new Response(object.body, { status: 200, headers });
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
