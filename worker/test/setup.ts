import { applyD1Migrations } from "cloudflare:test";
import { env } from "cloudflare:workers";
import { beforeEach } from "vitest";

await applyD1Migrations(env.DB, env.TEST_MIGRATIONS);

const TABLES = ["refs", "narinfo", "nar_chunks", "chunks", "keys", "pin_paths", "pins", "logs", "audit"];

// Every test starts from an empty cache, independent of execution order.
beforeEach(async () => {
  await env.DB.batch(TABLES.map((t) => env.DB.prepare(`DELETE FROM ${t}`)));
  let cursor: string | undefined;
  do {
    const listing = await env.BUCKET.list({ cursor });
    if (listing.objects.length > 0) await env.BUCKET.delete(listing.objects.map((o) => o.key));
    cursor = listing.truncated ? listing.cursor : undefined;
  } while (cursor);
});
