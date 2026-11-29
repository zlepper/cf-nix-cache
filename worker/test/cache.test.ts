import { env } from "cloudflare:workers";
import { beforeEach, describe, expect, it } from "vitest";
import { base64ToBytes } from "../src/encoding";
import { fingerprint } from "../src/nix/narinfo";
import {
  commitEntry,
  fixtures,
  harness,
  hashOf,
  makeNar,
  parseNarInfo,
  pushPath,
  randomStorePath,
  stage,
  type Harness,
} from "./helpers";

async function verifyNarInfoSig(info: Record<string, string>): Promise<boolean> {
  const [, keyB64] = fixtures.nixKey.public.split(":");
  const [, sigB64] = info.Sig.split(":");
  const refs = info.References ? info.References.split(" ") : [];
  const fp = fingerprint(info.StorePath, info.NarHash, Number(info.NarSize), refs);
  const key = await crypto.subtle.importKey("raw", base64ToBytes(keyB64), { name: "Ed25519" }, false, ["verify"]);
  return crypto.subtle.verify("Ed25519", key, base64ToBytes(sigB64), new TextEncoder().encode(fp));
}

describe("push then pull", () => {
  let h: Harness;
  let push: string;
  let read: string;
  beforeEach(async () => {
    h = harness();
    push = await h.token(["read", "push"], "pusher");
    read = await h.token(["read"]);
  });

  it("serves a committed path as a signed narinfo plus its NAR", async () => {
    const dep = randomStorePath("glibc-2.40");
    const app = randomStorePath("hello-2.12");
    const drv = randomStorePath("hello-2.12.drv");

    const depNar = await makeNar("dep contents");
    const appNar = await makeNar("app contents");
    // Stage in "wrong" order: order does not matter until commit.
    expect((await stage(h, push, appNar)).status).toBe(201);
    expect((await stage(h, push, depNar)).status).toBe(201);

    const commit = await h.call("POST", "/api/v1/commit", {
      token: push,
      json: {
        paths: [commitEntry(app, appNar, [dep, app], drv), commitEntry(dep, depNar, [dep])],
      },
    });
    expect(commit.status).toBe(200);
    expect(await commit.json()).toEqual({ committed: [app, dep], alreadyPresent: [] });

    const res = await h.call("GET", `/${hashOf(app)}.narinfo`, { token: read });
    expect(res.status).toBe(200);
    expect(res.headers.get("Content-Type")).toBe("text/x-nix-narinfo");
    const info = parseNarInfo(await res.text());
    expect(info).toMatchObject({
      StorePath: app,
      URL: `nar/${appNar.fileHash}.nar.zst`,
      Compression: "zstd",
      FileHash: `sha256:${appNar.fileHash}`,
      FileSize: String(appNar.bytes.length),
      NarHash: appNar.narHash,
      NarSize: String(appNar.narSize),
      References: [dep, app].map((p) => p.slice(11)).sort().join(" "),
      Deriver: drv.slice(11),
    });
    expect(await verifyNarInfoSig(info)).toBe(true);

    const nar = await h.call("GET", `/${info.URL}`, { token: read });
    expect(nar.status).toBe(200);
    expect(new Uint8Array(await nar.arrayBuffer())).toEqual(appNar.bytes);

    const audit = await env.DB.prepare("SELECT actor, action FROM audit").all();
    expect(audit.results).toEqual([{ actor: "pusher", action: "commit" }]);
  });

  it("supports HEAD and Range requests on NARs", async () => {
    const path = randomStorePath("ranged");
    const nar = await pushPath(h, push, path);
    const url = `/nar/${nar.fileHash}.nar.zst`;

    const head = await h.call("HEAD", url, { token: read });
    expect(head.status).toBe(200);
    expect(head.headers.get("Content-Length")).toBe(String(nar.bytes.length));

    const ranged = await h.call("GET", url, { token: read, headers: { Range: "bytes=4-9" } });
    expect(ranged.status).toBe(206);
    expect(ranged.headers.get("Content-Range")).toBe(`bytes 4-9/${nar.bytes.length}`);
    expect(new Uint8Array(await ranged.arrayBuffer())).toEqual(nar.bytes.slice(4, 10));
  });

  it("keeps staged NARs invisible until committed, and 404s a wrong extension", async () => {
    const nar = await makeNar("staged only");
    await stage(h, push, nar);
    expect((await h.call("GET", `/nar/${nar.fileHash}.nar.zst`, { token: read })).status).toBe(404);

    const path = randomStorePath("now-visible");
    await h.call("POST", "/api/v1/commit", { token: push, json: { paths: [commitEntry(path, nar)] } });
    expect((await h.call("GET", `/nar/${nar.fileHash}.nar.zst`, { token: read })).status).toBe(200);
    expect((await h.call("GET", `/nar/${nar.fileHash}.nar.xz`, { token: read })).status).toBe(404);
  });

  it("rejects a commit with unresolved references and leaves nothing visible", async () => {
    const missingDep = randomStorePath("not-anywhere");
    const path = randomStorePath("needs-dep");
    const nar = await makeNar("needs dep");
    await stage(h, push, nar);
    const res = await h.call("POST", "/api/v1/commit", {
      token: push,
      json: { paths: [commitEntry(path, nar, [missingDep])] },
    });
    expect(res.status).toBe(409);
    expect(await res.json()).toMatchObject({ details: { unresolved: [{ path, reference: missingDep }] } });
    expect((await h.call("GET", `/${hashOf(path)}.narinfo`, { token: read })).status).toBe(404);
  });

  it("accepts references the client declares as upstream (e.g. on cache.nixos.org)", async () => {
    const upstreamDep = randomStorePath("glibc-from-hydra");
    const path = randomStorePath("uses-hydra-dep");
    await pushPath(h, push, path, [upstreamDep], [upstreamDep]);
    const info = parseNarInfo(await (await h.call("GET", `/${hashOf(path)}.narinfo`, { token: read })).text());
    expect(info.References).toBe(upstreamDep.slice(11));
  });

  it("accepts references to paths already in the cache", async () => {
    const dep = randomStorePath("dep");
    await pushPath(h, push, dep);
    const path = randomStorePath("app");
    await pushPath(h, push, path, [dep]);
    expect((await h.call("GET", `/${hashOf(path)}.narinfo`, { token: read })).status).toBe(200);
  });

  it("rejects a commit whose NAR was never staged", async () => {
    const nar = await makeNar("never uploaded");
    const res = await h.call("POST", "/api/v1/commit", {
      token: push,
      json: { paths: [commitEntry(randomStorePath("ghost"), nar)] },
    });
    expect(res.status).toBe(409);
    expect(await res.json()).toMatchObject({ error: "NAR not uploaded for some paths" });
  });

  it("is idempotent: recommitting reports alreadyPresent", async () => {
    const path = randomStorePath("twice");
    const nar = await pushPath(h, push, path);
    const res = await h.call("POST", "/api/v1/commit", { token: push, json: { paths: [commitEntry(path, nar)] } });
    expect(await res.json()).toEqual({ committed: [], alreadyPresent: [path] });
  });

  it("rejects an upload whose bytes don't match the file hash", async () => {
    const nar = await makeNar("real");
    const res = await h.call("PUT", `/api/v1/nar/${nar.fileHash}`, {
      token: push,
      body: new TextEncoder().encode("tampered"),
    });
    expect(res.status).toBe(400);
    expect(await env.BUCKET.head(`nar/${nar.fileHash}`)).toBeNull();
  });

  it("short-circuits re-uploads of a NAR that is already stored", async () => {
    const nar = await makeNar("dedup me");
    expect((await stage(h, push, nar)).status).toBe(201);
    const again = await stage(h, push, nar);
    expect(again.status).toBe(200);
    expect(await again.json()).toMatchObject({ status: "exists" });
  });

  it("reports which paths are missing", async () => {
    const present = randomStorePath("present");
    await pushPath(h, push, present);
    const absent = randomStorePath("absent");
    const res = await h.call("POST", "/api/v1/missing", {
      token: push,
      json: { hashes: [hashOf(present), hashOf(absent)] },
    });
    expect(await res.json()).toEqual({ missing: [hashOf(absent)] });
  });

  it("validates commit input", async () => {
    const nar = await makeNar("x");
    await stage(h, push, nar);
    for (const bad of [
      { ...commitEntry("/nix/store/nope", nar) },
      { ...commitEntry(randomStorePath("a"), nar), narHash: "md5:abc" },
      { ...commitEntry(randomStorePath("a"), nar), narSize: -1 },
      { ...commitEntry(randomStorePath("a"), nar), deriver: randomStorePath("not-a-derivation") },
      { ...commitEntry(randomStorePath("a"), nar), ca: "fixed:r:sha256:x\nSig: injected" },
    ]) {
      const res = await h.call("POST", "/api/v1/commit", { token: push, json: { paths: [bad] } });
      expect(res.status).toBe(400);
    }
  });
});

describe("multipart upload", () => {
  async function stage(h: ReturnType<typeof harness>, push: string, fileHash: string, chunks: Uint8Array[]) {
    const created = await h.call("POST", "/api/v1/uploads", { token: push, json: { fileHash, compression: "zstd" } });
    expect(created.status).toBe(201);
    const { uploadId } = await created.json<{ uploadId: string }>();
    const base = `/api/v1/uploads/${fileHash}/${encodeURIComponent(uploadId)}`;
    const parts = [];
    for (const [i, chunk] of chunks.entries()) {
      const res = await h.call("PUT", `${base}/parts/${i + 1}`, { token: push, body: chunk });
      expect(res.status).toBe(200);
      parts.push(await res.json());
    }
    return { base, parts };
  }

  it("assembles parts and commits; a retried complete succeeds", async () => {
    const h = harness();
    const push = await h.token(["read", "push"]);
    const partSize = 5 * 1024 * 1024; // R2 minimum for all but the last part
    const bytes = new Uint8Array(partSize + 1234);
    for (let i = 0; i < bytes.length; i += 65536) crypto.getRandomValues(bytes.subarray(i, i + 65536));
    const nar = await makeNar(bytes);

    const { base, parts } = await stage(h, push, nar.fileHash, [bytes.slice(0, partSize), bytes.slice(partSize)]);
    const complete = () =>
      h.call("POST", `${base}/complete`, { token: push, json: { parts, compression: "zstd", fileSize: bytes.length } });
    const done = await complete();
    expect(done.status).toBe(201);
    expect(await done.json()).toMatchObject({ fileSize: bytes.length });
    // The client retries when a completion's response is lost; the upload no longer exists then.
    const again = await complete();
    expect(again.status).toBe(201);

    const path = randomStorePath("big");
    const commit = await h.call("POST", "/api/v1/commit", { token: push, json: { paths: [commitEntry(path, nar)] } });
    expect(commit.status).toBe(200);
  });

  it("rejects an assembled object whose size does not match", async () => {
    const h = harness();
    const push = await h.token(["read", "push"]);
    const claimed = await makeNar("claimed");
    const { base, parts } = await stage(h, push, claimed.fileHash, [new TextEncoder().encode("other")]);
    const done = await h.call("POST", `${base}/complete`, { token: push, json: { parts, fileSize: 999 } });
    expect(done.status).toBe(400);
    expect(await env.BUCKET.head(`nar/${claimed.fileHash}`)).toBeNull();
  });

  it("requires the expected file size", async () => {
    const h = harness();
    const push = await h.token(["read", "push"]);
    const nar = await makeNar("sized");
    const { base, parts } = await stage(h, push, nar.fileHash, [new TextEncoder().encode("sized")]);
    expect((await h.call("POST", `${base}/complete`, { token: push, json: { parts } })).status).toBe(400);
  });
});

describe("build logs", () => {
  it("stores logs for `nix log` to fetch", async () => {
    const h = harness();
    const push = await h.token(["read", "push"]);
    const drv = randomStorePath("hello.drv").slice(11);
    const put = await h.call("PUT", `/api/v1/log/${drv}`, { token: push, body: "building hello\n" });
    expect(put.status).toBe(201);
    const res = await h.call("GET", `/log/${drv}`, { token: await h.token(["read"]) });
    expect(await res.text()).toBe("building hello\n");
  });
});
