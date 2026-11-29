import { readJson, type App, type ScopeGuard } from "../app";
import { fingerprint, formatPublicKey, parseAuthorizedKey } from "../auth/sshsig";
import { HttpError, type Deps } from "../env";
import { runGc } from "../gc";
import { audit, deleteKey, insertKey, listAudit, listKeys, listPins, stats } from "../store/db";

export function registerAdminRoutes(app: App, deps: Deps, requireScope: ScopeGuard): void {
  const admin = requireScope("admin");

  app.get("/api/v1/pins", requireScope("read"), async (c) => c.json({ pins: await listPins(c.env.DB) }));

  app.get("/api/v1/admin/keys", admin, async (c) => c.json({ keys: await listKeys(c.env.DB) }));

  app.post("/api/v1/admin/keys", admin, async (c) => {
    const body = await readJson<{ publicKey?: string; role?: string; name?: string }>(c.req.raw, 64 * 1024);
    if (body.role !== "read" && body.role !== "push") throw new HttpError(400, "role must be 'read' or 'push'");
    const name = String(body.name ?? "").trim();
    if (!/^[A-Za-z0-9._@-]{1,64}$/.test(name)) throw new HttpError(400, "name must match [A-Za-z0-9._@-]{1,64}");
    let key;
    try {
      key = parseAuthorizedKey(String(body.publicKey ?? ""));
    } catch (e) {
      throw new HttpError(400, `invalid public key: ${(e as Error).message}`);
    }
    const fp = await fingerprint(key);
    const now = deps.now();
    const actor = c.get("auth").sub;
    await insertKey(c.env.DB, {
      fingerprint: fp,
      public_key: formatPublicKey(key),
      role: body.role,
      name,
      created_by: actor,
      created_at: now,
    });
    await audit(c.env.DB, now, actor, "key-add", { fingerprint: fp, role: body.role, name });
    return c.json({ fingerprint: fp, role: body.role, name }, 201);
  });

  app.delete("/api/v1/admin/keys", admin, async (c) => {
    const fp = c.req.query("fingerprint");
    if (!fp) throw new HttpError(400, "fingerprint query parameter required");
    if (!(await deleteKey(c.env.DB, fp))) throw new HttpError(404, "no such key");
    await audit(c.env.DB, deps.now(), c.get("auth").sub, "key-remove", { fingerprint: fp });
    return c.json({ status: "removed" });
  });

  app.get("/api/v1/admin/gc", admin, async (c) => {
    const days = c.req.query("retentionDays");
    return c.json(await runGc(c.env, deps.now(), { dryRun: true, retentionDays: days ? Number(days) : undefined }));
  });

  app.post("/api/v1/admin/gc", admin, async (c) => {
    const body = await readJson<{ retentionDays?: number }>(c.req.raw).catch(() => ({}) as { retentionDays?: number });
    const days = body.retentionDays;
    if (days !== undefined && (!Number.isInteger(days) || days < 0)) {
      throw new HttpError(400, "retentionDays must be a non-negative integer");
    }
    return c.json(await runGc(c.env, deps.now(), { dryRun: false, retentionDays: days, actor: c.get("auth").sub }));
  });

  app.get("/api/v1/admin/stats", admin, async (c) => c.json(await stats(c.env.DB)));

  app.get("/api/v1/admin/audit", admin, async (c) => {
    const limit = Math.min(Math.max(Number(c.req.query("limit") ?? 50), 1), 1000);
    return c.json({ entries: await listAudit(c.env.DB, limit) });
  });
}
