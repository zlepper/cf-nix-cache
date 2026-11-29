import { describe, expect, it } from "vitest";
import { fixtures, harness, pushPath, randomStorePath } from "./helpers";

describe("admin", () => {
  it("manages enrolled keys and records them in the audit log", async () => {
    const h = harness();
    const admin = await h.token(["read", "push", "admin"], "admin-user");
    const f = fixtures.sshsig.ed25519;

    const add = await h.call("POST", "/api/v1/admin/keys", {
      token: admin,
      json: { publicKey: f.publicKey, role: "push", name: "build-server" },
    });
    expect(add.status).toBe(201);
    expect(await add.json()).toEqual({ fingerprint: f.fingerprint, role: "push", name: "build-server" });

    const list = await (await h.call("GET", "/api/v1/admin/keys", { token: admin })).json<{ keys: { name: string }[] }>();
    expect(list.keys.map((k) => k.name)).toEqual(["build-server"]);

    const del = await h.call("DELETE", `/api/v1/admin/keys?fingerprint=${encodeURIComponent(f.fingerprint)}`, { token: admin });
    expect(del.status).toBe(200);
    expect((await h.call("DELETE", `/api/v1/admin/keys?fingerprint=${encodeURIComponent(f.fingerprint)}`, { token: admin })).status).toBe(404);

    const audit = await (await h.call("GET", "/api/v1/admin/audit", { token: admin })).json<{ entries: { action: string; actor: string }[] }>();
    expect(audit.entries.map((e) => e.action)).toEqual(["key-remove", "key-add"]);
    expect(audit.entries.every((e) => e.actor === "admin-user")).toBe(true);
  });

  it("validates key enrollment input", async () => {
    const h = harness();
    const admin = await h.token(["admin"]);
    const pk = fixtures.sshsig.ed25519.publicKey;
    for (const json of [
      { publicKey: pk, role: "admin", name: "x" },
      { publicKey: pk, role: "read", name: "has space" },
      { publicKey: "ssh-ed25519 AAAA", role: "read", name: "x" },
    ]) {
      expect((await h.call("POST", "/api/v1/admin/keys", { token: admin, json })).status).toBe(400);
    }
  });

  it("reports stats and lists pins", async () => {
    const h = harness();
    const push = await h.token(["read", "push"]);
    const admin = await h.token(["admin"]);
    const path = randomStorePath("p");
    const nar = await pushPath(h, push, path);
    await h.call("PUT", "/api/v1/pins/main", { token: push, json: { storePaths: [path] } });

    const stats = await (await h.call("GET", "/api/v1/admin/stats", { token: admin })).json();
    expect(stats).toMatchObject({ paths: 1, chunks: 1, stored_bytes: nar.bytes.length, staged_chunks: 0, pins: 1 });

    const pins = await (await h.call("GET", "/api/v1/pins", { token: push })).json<{ pins: { name: string; paths: number }[] }>();
    expect(pins.pins).toMatchObject([{ name: "main", paths: 1 }]);
  });
});
