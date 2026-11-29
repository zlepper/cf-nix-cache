import { env } from "cloudflare:workers";
import { beforeEach, describe, expect, it } from "vitest";
import { runGc, STAGED_GRACE_SECONDS } from "../src/gc";
import {
  harness,
  hashOf,
  makeChunk,
  makeNar,
  narOf,
  narUrl,
  pushPath,
  randomStorePath,
  stage,
  stageChunk,
  type Harness,
} from "./helpers";

const DAY = 86400;
const YEAR = 365 * DAY; // tokens must outlive the simulated time jumps

async function present(hash: string): Promise<boolean> {
  return (await env.DB.prepare("SELECT 1 FROM narinfo WHERE hash = ?").bind(hash).first()) !== null;
}

async function chunkStored(hash: string): Promise<boolean> {
  return (await env.BUCKET.head(`chunk/${hash}`)) !== null;
}

describe("garbage collection", () => {
  let h: Harness;
  let push: string;
  let admin: string;
  beforeEach(async () => {
    h = harness();
    push = await h.token(["read", "push"], "test", YEAR);
    admin = await h.token(["read", "push", "admin"], "test", YEAR);
  });

  it("keeps pinned closures and recently used paths, deletes the rest", async () => {
    // pinned app -> lib -> base ; stale unrelated path ; fresh path
    const base = randomStorePath("base");
    const lib = randomStorePath("lib");
    const app = randomStorePath("app");
    const stale = randomStorePath("stale");
    await pushPath(h, push, base);
    await pushPath(h, push, lib, [base]);
    await pushPath(h, push, app, [lib]);
    const staleNar = await pushPath(h, push, stale);
    expect((await h.call("PUT", "/api/v1/pins/nightly-desktop", { token: push, json: { storePaths: [app] } })).status).toBe(200);

    h.clock.now += 40 * DAY;
    const fresh = randomStorePath("fresh");
    await pushPath(h, push, fresh);

    const dry = await h.call("GET", "/api/v1/admin/gc", { token: admin });
    expect(await dry.json()).toMatchObject({ dryRun: true, paths: 1, manifests: 1, chunks: 1 });
    expect(await present(hashOf(stale))).toBe(true);

    const report = await runGc(env, h.clock.now, { dryRun: false });
    expect(report).toMatchObject({ paths: 1, manifests: 1, chunks: 1, complete: true });

    for (const p of [base, lib, app, fresh]) expect(await present(hashOf(p))).toBe(true);
    expect(await present(hashOf(stale))).toBe(false);
    expect(await chunkStored(staleNar.chunks[0].hash)).toBe(false);
    const manifestRows = env.DB.prepare("SELECT COUNT(*) AS n FROM nar_chunks WHERE nar_hash = ?").bind(staleNar.narHash);
    expect(await manifestRows.first("n")).toBe(0);
    expect(await env.DB.prepare("SELECT COUNT(*) AS n FROM refs WHERE referrer = ?").bind(hashOf(stale)).first("n")).toBe(0);
  });

  it("counts fetching a narinfo as use", async () => {
    const path = randomStorePath("used");
    await pushPath(h, push, path);
    h.clock.now += 25 * DAY;
    await h.call("GET", `/${hashOf(path)}.narinfo`, { token: await h.token(["read"], "test", YEAR) });
    h.clock.now += 10 * DAY; // 35 days after push, 10 after last fetch
    await runGc(env, h.clock.now, { dryRun: false });
    expect(await present(hashOf(path))).toBe(true);
  });

  it("counts re-pushing (a /missing hit) as use", async () => {
    const path = randomStorePath("rebuilt-nightly");
    await pushPath(h, push, path);
    h.clock.now += 25 * DAY;
    await h.call("POST", "/api/v1/missing", { token: push, json: { hashes: [hashOf(path)] } });
    h.clock.now += 10 * DAY;
    await runGc(env, h.clock.now, { dryRun: false });
    expect(await present(hashOf(path))).toBe(true);
  });

  it("removes abandoned staged chunks only after the grace period", async () => {
    const nar = await makeNar("abandoned upload");
    await stage(h, push, nar);
    await runGc(env, h.clock.now + STAGED_GRACE_SECONDS - 60, { dryRun: false });
    expect(await chunkStored(nar.chunks[0].hash)).toBe(true);
    const report = await runGc(env, h.clock.now + STAGED_GRACE_SECONDS + 60, { dryRun: false });
    expect(report.chunks).toBe(1);
    expect(await chunkStored(nar.chunks[0].hash)).toBe(false);
  });

  it("restarts a staged chunk's grace period when a push finds it present", async () => {
    const chunk = await makeChunk(new TextEncoder().encode("found again"));
    await stageChunk(h, push, chunk);
    h.clock.now += STAGED_GRACE_SECONDS - 60;
    await h.call("POST", "/api/v1/chunks/missing", { token: push, json: { hashes: [chunk.hash] } });
    await runGc(env, h.clock.now + 120, { dryRun: false });
    expect(await chunkStored(chunk.hash)).toBe(true);
  });

  it("keeps chunks a live NAR shares with a dead one", async () => {
    const shared = await makeChunk(crypto.getRandomValues(new Uint8Array(4096)));
    const own = await makeChunk(new TextEncoder().encode("only the dead NAR has this"));
    const deadNar = await narOf([shared, own]);
    const liveNar = await narOf([await makeChunk(new TextEncoder().encode("live")), shared]);
    const dead = randomStorePath("dead");
    const live = randomStorePath("live");
    await pushPath(h, push, dead, [], [], deadNar);
    await pushPath(h, push, live, [], [], liveNar);
    await h.call("PUT", "/api/v1/pins/live", { token: push, json: { storePaths: [live] } });
    h.clock.now += 40 * DAY;

    const dry = await (await h.call("GET", "/api/v1/admin/gc", { token: admin })).json();
    expect(dry).toMatchObject({ paths: 1, manifests: 1, chunks: 1, chunkBytes: own.bytes.length });
    const report = await runGc(env, h.clock.now, { dryRun: false });
    expect(report).toMatchObject({ paths: 1, manifests: 1, chunks: 1, chunkBytes: own.bytes.length });

    expect(await present(hashOf(dead))).toBe(false);
    expect(await chunkStored(own.hash)).toBe(false);
    expect(await chunkStored(shared.hash)).toBe(true);
    const res = await h.call("GET", narUrl(liveNar), { token: await h.token(["read"], "test", YEAR) });
    expect(new Uint8Array(await res.arrayBuffer())).toEqual(liveNar.bytes);
  });

  it("keeps a NAR's manifest while another path with the same NAR is alive", async () => {
    const nar = await makeNar("same contents, two store paths", 2);
    const old = randomStorePath("old");
    await pushPath(h, push, old, [], [], nar);
    h.clock.now += 40 * DAY;
    const fresh = randomStorePath("fresh");
    await pushPath(h, push, fresh, [], [], nar);

    const report = await runGc(env, h.clock.now, { dryRun: false });
    expect(report).toMatchObject({ paths: 1, manifests: 0, chunks: 0 });
    expect(await present(hashOf(old))).toBe(false);
    const res = await h.call("GET", narUrl(nar), { token: await h.token(["read"], "test", YEAR) });
    expect(new Uint8Array(await res.arrayBuffer())).toEqual(nar.bytes);
  });

  it("unpinning makes a closure collectable", async () => {
    const path = randomStorePath("was-pinned");
    await pushPath(h, push, path);
    await h.call("PUT", "/api/v1/pins/p", { token: push, json: { storePaths: [path] } });
    h.clock.now += 40 * DAY;
    await runGc(env, h.clock.now, { dryRun: false });
    expect(await present(hashOf(path))).toBe(true);
    expect((await h.call("DELETE", "/api/v1/pins/p", { token: push })).status).toBe(200);
    await runGc(env, h.clock.now, { dryRun: false });
    expect(await present(hashOf(path))).toBe(false);
  });

  it("expires build logs with the retention window", async () => {
    const drv = randomStorePath("x.drv").slice(11);
    await h.call("PUT", `/api/v1/log/${drv}`, { token: push, body: "log" });
    h.clock.now += 31 * DAY;
    const report = await runGc(env, h.clock.now, { dryRun: false });
    expect(report.logs).toBe(1);
    expect(await env.BUCKET.head(`log/${drv}`)).toBeNull();
  });
});
