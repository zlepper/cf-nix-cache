import { env } from "cloudflare:workers";
import { beforeEach, describe, expect, it } from "vitest";
import { runGc, STAGED_GRACE_SECONDS } from "../src/gc";
import { harness, hashOf, makeNar, pushPath, randomStorePath, stage, type Harness } from "./helpers";

const DAY = 86400;
const YEAR = 365 * DAY; // tokens must outlive the simulated time jumps

async function present(hash: string): Promise<boolean> {
  return (await env.DB.prepare("SELECT 1 FROM narinfo WHERE hash = ?").bind(hash).first()) !== null;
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
    expect(await dry.json()).toMatchObject({ dryRun: true, paths: 1, files: 1 });
    expect(await present(hashOf(stale))).toBe(true);

    const report = await runGc(env, h.clock.now, { dryRun: false });
    expect(report).toMatchObject({ paths: 1, files: 1, complete: true });

    for (const p of [base, lib, app, fresh]) expect(await present(hashOf(p))).toBe(true);
    expect(await present(hashOf(stale))).toBe(false);
    expect(await env.BUCKET.head(`nar/${staleNar.fileHash}`)).toBeNull();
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

  it("removes abandoned staged NARs only after the grace period", async () => {
    const nar = await makeNar("abandoned upload");
    await stage(h, push, nar);
    await runGc(env, h.clock.now + STAGED_GRACE_SECONDS - 60, { dryRun: false });
    expect(await env.BUCKET.head(`nar/${nar.fileHash}`)).not.toBeNull();
    const report = await runGc(env, h.clock.now + STAGED_GRACE_SECONDS + 60, { dryRun: false });
    expect(report.files).toBe(1);
    expect(await env.BUCKET.head(`nar/${nar.fileHash}`)).toBeNull();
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
