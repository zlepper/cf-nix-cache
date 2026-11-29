import { env } from "cloudflare:workers";
import { beforeEach, describe, expect, it } from "vitest";
import { MAX_CHUNKS_PER_NAR } from "../src/commit";
import { base64ToBytes } from "../src/encoding";
import { fingerprint } from "../src/nix/narinfo";
import {
  commitEntry,
  fixtures,
  harness,
  hashOf,
  makeChunk,
  makeNar,
  narOf,
  narUrl,
  parseNarInfo,
  pushPath,
  randomStorePath,
  stage,
  stageChunk,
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

function randomBytes(n: number): Uint8Array {
  const bytes = new Uint8Array(n);
  for (let i = 0; i < n; i += 65536) crypto.getRandomValues(bytes.subarray(i, Math.min(n, i + 65536)));
  return bytes;
}

async function commit(h: Harness, token: string, paths: unknown[]): Promise<Response> {
  return h.call("POST", "/api/v1/commit", { token, json: { paths } });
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

    const res0 = await commit(h, push, [commitEntry(app, appNar, [dep, app], drv), commitEntry(dep, depNar, [dep])]);
    expect(res0.status).toBe(200);
    expect(await res0.json()).toEqual({ committed: [app, dep], alreadyPresent: [] });

    const res = await h.call("GET", `/${hashOf(app)}.narinfo`, { token: read });
    expect(res.status).toBe(200);
    expect(res.headers.get("Content-Type")).toBe("text/x-nix-narinfo");
    const info = parseNarInfo(await res.text());
    expect(info).toMatchObject({
      StorePath: app,
      URL: narUrl(appNar).slice(1),
      Compression: "zstd",
      FileSize: String(appNar.bytes.length),
      NarHash: appNar.narHash,
      NarSize: String(appNar.narSize),
      References: [dep, app].map((p) => p.slice(11)).sort().join(" "),
      Deriver: drv.slice(11),
    });
    // The served file is a concatenation of chunks, which has no stable hash.
    expect(info.FileHash).toBeUndefined();
    expect(await verifyNarInfoSig(info)).toBe(true);

    const nar = await h.call("GET", `/${info.URL}`, { token: read });
    expect(nar.status).toBe(200);
    expect(new Uint8Array(await nar.arrayBuffer())).toEqual(appNar.bytes);

    const audit = await env.DB.prepare("SELECT actor, action FROM audit").all();
    expect(audit.results).toEqual([{ actor: "pusher", action: "commit" }]);
  });

  it("serves a multi-chunk NAR as its chunks back to back", async () => {
    const nar = await makeNar(randomBytes(100_000), 7);
    expect(nar.chunks).toHaveLength(7);
    const path = randomStorePath("chunked");
    await pushPath(h, push, path, [], [], nar);

    const info = parseNarInfo(await (await h.call("GET", `/${hashOf(path)}.narinfo`, { token: read })).text());
    expect(info.FileSize).toBe(String(nar.bytes.length));
    const res = await h.call("GET", `/${info.URL}`, { token: read });
    expect(res.status).toBe(200);
    expect(res.headers.get("Content-Length")).toBe(String(nar.bytes.length));
    expect(new Uint8Array(await res.arrayBuffer())).toEqual(nar.bytes);
  });

  it("supports HEAD and Range requests, across chunk boundaries too", async () => {
    for (const chunkCount of [1, 5]) {
      const nar = await makeNar(randomBytes(10_000), chunkCount);
      await pushPath(h, push, randomStorePath(`ranged-${chunkCount}`), [], [], nar);
      const size = nar.bytes.length;
      const url = narUrl(nar);

      const head = await h.call("HEAD", url, { token: read });
      expect(head.status).toBe(200);
      expect(head.headers.get("Content-Length")).toBe(String(size));

      // Chunks are 2000 bytes when there are 5: these start mid-chunk and span boundaries.
      for (const [header, start, end] of [
        ["bytes=4-9", 4, 9],
        ["bytes=1500-6499", 1500, 6499],
        ["bytes=3999-", 3999, size - 1],
        ["bytes=-2500", size - 2500, size - 1],
        ["bytes=9000-999999", 9000, size - 1],
      ] as const) {
        const ranged = await h.call("GET", url, { token: read, headers: { Range: header } });
        expect(ranged.status, header).toBe(206);
        expect(ranged.headers.get("Content-Range")).toBe(`bytes ${start}-${end}/${size}`);
        expect(new Uint8Array(await ranged.arrayBuffer())).toEqual(nar.bytes.slice(start, end + 1));
      }
      const outside = await h.call("GET", url, { token: read, headers: { Range: `bytes=${size}-` } });
      expect(outside.status).toBe(416);
      expect(outside.headers.get("Content-Range")).toBe(`bytes */${size}`);
      const multi = await h.call("GET", url, { token: read, headers: { Range: "bytes=0-1,5-6" } });
      expect(multi.status).toBe(200);
      expect(new Uint8Array(await multi.arrayBuffer())).toEqual(nar.bytes);
    }
  });

  it("keeps staged chunks invisible until committed, and 404s a wrong extension", async () => {
    const nar = await makeNar("staged only");
    await stage(h, push, nar);
    expect((await h.call("GET", narUrl(nar), { token: read })).status).toBe(404);

    const path = randomStorePath("now-visible");
    await commit(h, push, [commitEntry(path, nar)]);
    expect((await h.call("GET", narUrl(nar), { token: read })).status).toBe(200);
    expect((await h.call("GET", narUrl(nar, ".xz"), { token: read })).status).toBe(404);
  });

  it("stores a chunk shared by two NARs once", async () => {
    const shared = await makeChunk(randomBytes(5000));
    const a = await narOf([shared, await makeChunk(new TextEncoder().encode("only in a"))]);
    const b = await narOf([await makeChunk(new TextEncoder().encode("only in b")), shared]);
    await pushPath(h, push, randomStorePath("a"), [], [], a);

    const missing = await h.call("POST", "/api/v1/chunks/missing", {
      token: push,
      json: { hashes: b.chunks.map((c) => c.hash) },
    });
    expect(await missing.json()).toEqual({ missing: [b.chunks[0].hash] });
    expect((await stageChunk(h, push, b.chunks[0])).status).toBe(201);
    expect((await commit(h, push, [commitEntry(randomStorePath("b"), b)])).status).toBe(200);

    expect(await env.DB.prepare("SELECT COUNT(*) AS n FROM chunks").first("n")).toBe(3);
    expect(new Uint8Array(await (await h.call("GET", narUrl(b), { token: read })).arrayBuffer())).toEqual(b.bytes);
    const stats = await (await h.call("GET", "/api/v1/admin/stats", { token: await h.token(["admin"]) })).json();
    expect(stats).toMatchObject({
      chunks: 3,
      stored_bytes: 5000 + 9 + 9,
      logical_file_bytes: a.bytes.length + b.bytes.length,
      staged_chunks: 0,
    });
  });

  it("shares one manifest between paths with the same NAR, keeping the first chunking", async () => {
    const bytes = randomBytes(3000);
    const first = await makeNar(bytes, 3);
    const second = await makeNar(bytes, 2);
    await pushPath(h, push, randomStorePath("one"), [], [], first);
    const path = randomStorePath("two");
    await pushPath(h, push, path, [], [], second);

    const rows = await env.DB.prepare("SELECT COUNT(*) AS n FROM nar_chunks WHERE nar_hash = ?").bind(first.narHash).first("n");
    expect(rows).toBe(3);
    const res = await h.call("GET", narUrl(second), { token: read });
    expect(new Uint8Array(await res.arrayBuffer())).toEqual(bytes);
  });

  it("rejects a commit with unresolved references and leaves nothing visible", async () => {
    const missingDep = randomStorePath("not-anywhere");
    const path = randomStorePath("needs-dep");
    const nar = await makeNar("needs dep");
    await stage(h, push, nar);
    const res = await commit(h, push, [commitEntry(path, nar, [missingDep])]);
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

  it("rejects a commit whose chunks were not all uploaded", async () => {
    const nar = await makeNar("partly uploaded", 3);
    await stageChunk(h, push, nar.chunks[0]);
    const ghost = randomStorePath("ghost");
    const res = await commit(h, push, [commitEntry(ghost, nar)]);
    expect(res.status).toBe(409);
    expect(await res.json()).toMatchObject({
      error: "chunks not uploaded for some paths",
      details: { missingChunks: [ghost] },
    });
  });

  it("rejects chunks that don't add up to the NAR or can't be concatenated", async () => {
    const nar = await makeNar("two chunks of a nar", 2);
    await stage(h, push, nar);
    const short = { ...commitEntry(randomStorePath("short"), nar), narSize: nar.narSize + 1 };
    expect((await commit(h, push, [short])).status).toBe(400);

    const xz = await makeChunk(new TextEncoder().encode("an xz chunk"));
    expect((await stageChunk(h, push, xz, "xz")).status).toBe(201);
    const mixed = await narOf([nar.chunks[0], xz]);
    const res = await commit(h, push, [commitEntry(randomStorePath("mixed"), mixed)]);
    expect(res.status).toBe(400);
    expect(await res.json()).toMatchObject({ error: expect.stringContaining("different compressions") });

    const xz2 = await makeChunk(new TextEncoder().encode("another xz chunk"));
    await stageChunk(h, push, xz2, "xz");
    const xzOnly = await narOf([xz, xz2]);
    expect((await commit(h, push, [commitEntry(randomStorePath("xz"), xzOnly)])).status).toBe(400);
    // A single xz chunk is a plain whole-file NAR, which is fine.
    expect((await commit(h, push, [commitEntry(randomStorePath("xz1"), await narOf([xz]))])).status).toBe(200);
  });

  it("caps the number of chunks per NAR", async () => {
    const nar = await makeNar("x");
    const entry = { ...commitEntry(randomStorePath("many"), nar), chunks: Array(MAX_CHUNKS_PER_NAR + 1).fill(nar.chunks[0].hash) };
    const res = await commit(h, push, [entry]);
    expect(res.status).toBe(400);
    expect((await h.call("GET", "/api/v1/info")).status).toBe(200);
    expect(await (await h.call("GET", "/api/v1/info")).json()).toMatchObject({ maxChunksPerNar: MAX_CHUNKS_PER_NAR });
  });

  it("is idempotent: recommitting reports alreadyPresent", async () => {
    const path = randomStorePath("twice");
    const nar = await pushPath(h, push, path);
    const res = await commit(h, push, [commitEntry(path, nar)]);
    expect(await res.json()).toEqual({ committed: [], alreadyPresent: [path] });
  });

  it("rejects an upload whose bytes don't match the file hash", async () => {
    const chunk = await makeChunk(new TextEncoder().encode("real"));
    const res = await h.call("PUT", `/api/v1/chunk/${chunk.hash}?size=4`, {
      token: push,
      body: new TextEncoder().encode("tampered"),
      headers: { "X-File-Sha256": chunk.hash },
    });
    expect(res.status).toBe(400);
    expect(await env.BUCKET.head(`chunk/${chunk.hash}`)).toBeNull();
    const noSize = await h.call("PUT", `/api/v1/chunk/${chunk.hash}`, {
      token: push,
      body: chunk.bytes,
      headers: { "X-File-Sha256": chunk.hash },
    });
    expect(noSize.status).toBe(400);
  });

  it("short-circuits re-uploads of a chunk that is already stored", async () => {
    const chunk = await makeChunk(new TextEncoder().encode("dedup me"));
    expect((await stageChunk(h, push, chunk)).status).toBe(201);
    const again = await stageChunk(h, push, chunk);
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
      { ...commitEntry(randomStorePath("a"), nar), chunks: [] },
      { ...commitEntry(randomStorePath("a"), nar), chunks: ["not-a-hash"] },
    ]) {
      const res = await commit(h, push, [bad]);
      expect(res.status).toBe(400);
    }
  });
});

describe("multipart upload", () => {
  async function stageParts(h: Harness, push: string, hash: string, parts: Uint8Array[]) {
    const created = await h.call("POST", `/api/v1/chunk/${hash}/uploads`, { token: push });
    expect(created.status).toBe(201);
    const { uploadId } = await created.json<{ uploadId: string }>();
    const base = `/api/v1/chunk/${hash}/uploads/${encodeURIComponent(uploadId)}`;
    const uploaded = [];
    for (const [i, part] of parts.entries()) {
      const res = await h.call("PUT", `${base}/parts/${i + 1}`, { token: push, body: part });
      expect(res.status).toBe(200);
      uploaded.push(await res.json());
    }
    return { base, parts: uploaded };
  }

  it("assembles parts and commits; a retried complete succeeds", async () => {
    const h = harness();
    const push = await h.token(["read", "push"]);
    const partSize = 5 * 1024 * 1024; // R2 minimum for all but the last part
    const bytes = randomBytes(partSize + 1234);
    const nar = await makeNar(bytes);

    const { base, parts } = await stageParts(h, push, nar.chunks[0].hash, [bytes.slice(0, partSize), bytes.slice(partSize)]);
    const complete = () =>
      h.call("POST", `${base}/complete`, {
        token: push,
        json: { parts, compression: "zstd", fileSize: bytes.length, size: bytes.length },
      });
    const done = await complete();
    expect(done.status).toBe(201);
    expect(await done.json()).toMatchObject({ fileSize: bytes.length });
    // The client retries when a completion's response is lost; the upload no longer exists then.
    const again = await complete();
    expect(again.status).toBe(201);

    const path = randomStorePath("big");
    expect((await commit(h, push, [commitEntry(path, nar)])).status).toBe(200);
    const res = await h.call("GET", narUrl(nar), { token: await h.token(["read"]) });
    expect(new Uint8Array(await res.arrayBuffer())).toEqual(bytes);
  });

  it("rejects an assembled object whose size does not match", async () => {
    const h = harness();
    const push = await h.token(["read", "push"]);
    const claimed = await makeChunk(new TextEncoder().encode("claimed"));
    const { base, parts } = await stageParts(h, push, claimed.hash, [new TextEncoder().encode("other")]);
    const done = await h.call("POST", `${base}/complete`, { token: push, json: { parts, fileSize: 999, size: 7 } });
    expect(done.status).toBe(400);
    expect(await env.BUCKET.head(`chunk/${claimed.hash}`)).toBeNull();
  });

  it("requires the expected file size and uncompressed size", async () => {
    const h = harness();
    const push = await h.token(["read", "push"]);
    const chunk = await makeChunk(new TextEncoder().encode("sized"));
    const { base, parts } = await stageParts(h, push, chunk.hash, [chunk.bytes]);
    expect((await h.call("POST", `${base}/complete`, { token: push, json: { parts, size: 5 } })).status).toBe(400);
    expect((await h.call("POST", `${base}/complete`, { token: push, json: { parts, fileSize: 5 } })).status).toBe(400);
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
