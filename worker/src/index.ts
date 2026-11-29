import { createApp } from "./app";
import { githubRemoteJwks } from "./auth/oidc";
import type { Deps, Env } from "./env";
import { runGc } from "./gc";

const productionDeps: Deps = {
  async githubKeys(user) {
    const res = await fetch(`https://github.com/${encodeURIComponent(user)}.keys`, {
      headers: { "User-Agent": "cf-nix-cache" },
      cf: { cacheTtl: 3600, cacheEverything: true },
    });
    if (!res.ok) throw new Error(`fetching GitHub keys failed: ${res.status}`);
    return (await res.text()).split("\n").filter((l) => l.trim().length > 0);
  },
  githubJwks: githubRemoteJwks,
  now: () => Math.floor(Date.now() / 1000),
};

const app = createApp(productionDeps);

export default {
  fetch: app.fetch,
  async scheduled(_controller, env, ctx) {
    ctx.waitUntil(
      runGc(env, productionDeps.now(), { dryRun: false }).then((report) => {
        console.log("gc", JSON.stringify(report));
      }),
    );
  },
} satisfies ExportedHandler<Env>;
