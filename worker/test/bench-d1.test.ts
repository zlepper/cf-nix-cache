// D1 cost benchmark: pushes a synthetic closure through the HTTP API and reports rows read and
// written per phase. Run with: BENCH_D1=1 npx vitest run test/bench-d1.test.ts

import { createExecutionContext, waitOnExecutionContext } from "cloudflare:test";
import { env } from "cloudflare:workers";
import { expect, it } from "vitest";
import { createApp } from "../src/app";
import { issueToken } from "../src/auth/token";
import type { Deps, Env } from "../src/env";
import { runGc } from "../src/gc";
import { NIX32_ALPHABET } from "../src/nix/nix32";
import { commitEntry, makeChunk, narOf, ORIGIN, T0, type TestChunk, type TestNar } from "./helpers";

const DAY = 86400;
const PATHS = 600;

interface Tally {
  read: number;
  written: number;
  queries: number;
  bySql?: Map<string, { read: number; written: number }>;
}

function countingDb(db: D1Database, tally: Tally): D1Database {
  const targets = new WeakMap<object, D1PreparedStatement>();
  const sqlOf = new WeakMap<object, string>();
  const add = (meta: { rows_read?: number; rows_written?: number }, sql = "?") => {
    const e = tally.bySql?.get(sql) ?? { read: 0, written: 0 };
    e.read += meta.rows_read ?? 0;
    e.written += meta.rows_written ?? 0;
    tally.bySql?.set(sql, e);
    tally.read += meta.rows_read ?? 0;
    tally.written += meta.rows_written ?? 0;
    tally.queries++;
  };
  const wrap = (s: D1PreparedStatement, sql: string): D1PreparedStatement => {
    const p = new Proxy(s, {
      get(t, prop) {
        if (prop === "bind") return (...args: unknown[]) => wrap(t.bind(...args), sql);
        if (prop === "run" || prop === "all")
          return async () => {
            const r = await t[prop]();
            add(r.meta, sql);
            return r;
          };
        if (prop === "first")
          return async (col?: string) => {
            const r = await t.all<Record<string, unknown>>();
            add(r.meta, sql);
            const row = r.results[0] ?? null;
            return col ? (row ? row[col] : null) : row;
          };
        const v = Reflect.get(t, prop);
        return typeof v === "function" ? v.bind(t) : v;
      },
    });
    targets.set(p, s);
    sqlOf.set(p, sql);
    return p;
  };
  return new Proxy(db, {
    get(t, prop) {
      if (prop === "prepare") return (sql: string) => wrap(t.prepare(sql), sql);
      if (prop === "batch")
        return async (stmts: D1PreparedStatement[]) => {
          const rs = await t.batch(stmts.map((s) => targets.get(s) ?? s));
          rs.forEach((r, i) => add(r.meta, sqlOf.get(stmts[i])));
          return rs;
        };
      const v = Reflect.get(t, prop);
      return typeof v === "function" ? v.bind(t) : v;
    },
  });
}

function mulberry32(seed: number) {
  return () => {
    seed = (seed + 0x6d2b79f5) | 0;
    let t = Math.imul(seed ^ (seed >>> 15), 1 | seed);
    t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}

it.skipIf(!env.BENCH_D1)("D1 rows read/written for a synthetic push", { timeout: 300_000 }, async () => {
  const rand = mulberry32(42);
  const int = (lo: number, hi: number) => lo + Math.floor(rand() * (hi - lo + 1));
  const storePath = (i: number) =>
    `/nix/store/${Array.from({ length: 32 }, () => NIX32_ALPHABET[int(0, 31)]).join("")}-pkg-${i}`;

  // A closure in dependency order: ~8 references per path (some self-references), 85% of NARs
  // one chunk, the rest 2-30 chunks with some chunks shared between NARs.
  const sharedPool: TestChunk[] = [];
  for (let i = 0; i < 40; i++) sharedPool.push(await makeChunk(new TextEncoder().encode(`shared chunk ${i}`)));
  const paths: { path: string; refs: string[]; nar: TestNar }[] = [];
  for (let i = 0; i < PATHS; i++) {
    const path = storePath(i);
    const refs = new Set<string>();
    if (rand() < 0.3) refs.add(path);
    for (let k = int(0, 15); k > 0 && i > 0; k--) refs.add(paths[int(0, i - 1)].path);
    const chunks: TestChunk[] = [];
    const n = rand() < 0.85 ? 1 : int(2, 30);
    for (let c = 0; c < n; c++) {
      chunks.push(
        n > 1 && rand() < 0.3
          ? sharedPool[int(0, sharedPool.length - 1)]
          : await makeChunk(new TextEncoder().encode(`chunk ${c} of ${path}`)),
      );
    }
    paths.push({ path, refs: [...refs], nar: await narOf(chunks) });
  }
  const allChunks = [...new Map(paths.flatMap((p) => p.nar.chunks).map((c) => [c.hash, c])).values()];
  const hashes = paths.map((p) => p.path.slice(11, 43));

  const tally: Tally = { read: 0, written: 0, queries: 0 };
  const benv = { ...env, DB: countingDb(env.DB, tally) } as Env;
  const clock = { now: T0 };
  const deps: Deps = {
    githubKeys: async () => [],
    githubJwks: async () => {
      throw new Error("unused");
    },
    now: () => clock.now,
  };
  const app = createApp(deps);
  const token = async () => (await issueToken(env.TOKEN_SECRET, "bench", ["read", "push", "admin"], clock.now, 10 * 365 * DAY)).token;
  async function call(method: string, path: string, init: { json?: unknown; body?: Uint8Array; headers?: Record<string, string> } = {}) {
    const headers = new Headers(init.headers);
    headers.set("Authorization", `Bearer ${await token()}`);
    let body: BodyInit | undefined = init.body;
    if (init.json !== undefined) {
      body = JSON.stringify(init.json);
      headers.set("Content-Type", "application/json");
    }
    if (body !== undefined) headers.set("Content-Length", String(typeof body === "string" ? new TextEncoder().encode(body).length : (body as Uint8Array).byteLength));
    const ctx = createExecutionContext();
    const res = await app.fetch(new Request(`${ORIGIN}${path}`, { method, headers, body }), benv, ctx);
    await waitOnExecutionContext(ctx);
    if (res.status >= 300) throw new Error(`${method} ${path}: ${res.status} ${await res.text()}`);
    await res.arrayBuffer();
    return res;
  }

  const report: Record<string, Tally> = {};
  async function phase(name: string, fn: () => Promise<void>) {
    Object.assign(tally, { read: 0, written: 0, queries: 0, bySql: new Map() });
    await fn();
    report[name] = { ...tally };
  }

  await phase("plan (missing, cold)", async () => {
    await call("POST", "/api/v1/missing", { json: { hashes } });
  });
  await phase("chunks/missing", async () => {
    for (let i = 0; i < allChunks.length; i += 1000)
      await call("POST", "/api/v1/chunks/missing", { json: { hashes: allChunks.slice(i, i + 1000).map((c) => c.hash) } });
  });
  await phase("stage chunks", async () => {
    for (const c of allChunks)
      await call("PUT", `/api/v1/chunk/${c.hash}?size=${c.bytes.length}&compression=zstd`, {
        body: c.bytes,
        headers: { "X-File-Sha256": c.hash },
      });
  });
  await phase("commit", async () => {
    for (let i = 0; i < paths.length; i += 200) {
      const batch = paths.slice(i, i + 200);
      await call("POST", "/api/v1/commit", { json: { paths: batch.map((p) => commitEntry(p.path, p.nar, p.refs)) } });
    }
  });
  await phase("re-plan same day", async () => {
    await call("POST", "/api/v1/missing", { json: { hashes } });
  });
  clock.now += 2 * DAY;
  await phase("substitute all (narinfo+nar), +2d", async () => {
    for (const p of paths) {
      await call("GET", `/${p.path.slice(11, 43)}.narinfo`);
      await call("GET", `/nar/${p.nar.narHash.slice(7)}.nar.zst`);
    }
  });
  clock.now += 2 * DAY;
  await phase("plan (missing, warm), +2d", async () => {
    await call("POST", "/api/v1/missing", { json: { hashes } });
  });
  clock.now += 31 * DAY;
  await phase("keep last 50 alive, +31d", async () => {
    await call("POST", "/api/v1/missing", { json: { hashes: hashes.slice(-50) } });
  });
  let dry: unknown, real: unknown;
  await phase("gc dry run", async () => {
    dry = await runGc(benv, clock.now, { dryRun: true });
  });
  await phase("gc", async () => {
    real = await runGc(benv, clock.now, { dryRun: false });
  });

  const totalRefs = paths.reduce((n, p) => n + p.refs.length, 0);
  const totalNarChunks = paths.reduce((n, p) => n + p.nar.chunks.length, 0);
  const lines = [
    `paths=${PATHS} refs=${totalRefs} nar_chunks=${totalNarChunks} unique_chunks=${allChunks.length}`,
    ...Object.entries(report).map(([k, v]) => `${k.padEnd(36)} read=${String(v.read).padStart(8)} written=${String(v.written).padStart(7)} queries=${v.queries}`),
  ];
  lines.push(`gc dry run report: ${JSON.stringify(dry)}`, `gc report:         ${JSON.stringify(real)}`);
  if (env.BENCH_D1 === "sql") {
    for (const [k, v] of Object.entries(report)) {
      lines.push(`--- ${k}`);
      for (const [sql, t] of v.bySql ?? []) lines.push(`  r=${t.read} w=${t.written}  ${sql.replace(/\s+/g, " ").trim().slice(-160)}`);
    }
  }
  console.log("\n" + lines.join("\n"));
  expect(report.commit.written).toBeGreaterThan(0);
});
