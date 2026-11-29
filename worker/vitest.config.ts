import path from "node:path";
import { cloudflareTest, readD1Migrations } from "@cloudflare/vitest-plugin";
import { defineConfig } from "vitest/config";
import fixtures from "./test/fixtures/generated.json" with { type: "json" };

export default defineConfig(async () => {
  const migrations = await readD1Migrations(path.join(import.meta.dirname, "migrations"));
  return {
    plugins: [
      cloudflareTest({
        wrangler: { configPath: "./wrangler.toml" },
        miniflare: {
          bindings: {
            TEST_MIGRATIONS: migrations,
            GITHUB_USER: "testuser",
            TOKEN_SECRET: "test-only-token-secret-0123456789abcdef",
            NIX_SIGNING_KEY: fixtures.nixKey.secret,
            // Tests define their own OIDC policy instead of inheriting the deployment's wrangler.toml.
            GITHUB_OIDC_OWNERS: "",
            GITHUB_OIDC_REPOS: "",
            GITHUB_OIDC_PUSH_REFS: "refs/heads/main",
            BENCH_D1: process.env.BENCH_D1 ?? "",
          },
        },
      }),
    ],
    test: {
      setupFiles: ["./test/setup.ts"],
    },
  };
});
