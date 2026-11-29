import type { JWTVerifyGetKey } from "jose";

export interface Env {
  DB: D1Database;
  BUCKET: R2Bucket;
  GITHUB_USER: string;
  GITHUB_OIDC_OWNERS: string;
  GITHUB_OIDC_REPOS: string;
  GITHUB_OIDC_PUSH_REFS: string;
  GC_RETENTION_DAYS: string;
  READ_TOKEN_TTL: string;
  PUSH_TOKEN_TTL: string;
  CI_TOKEN_TTL: string;
  CACHE_PRIORITY: string;
  TOKEN_SECRET: string;
  NIX_SIGNING_KEY: string;
}

/** External, uncontrollable inputs. Swapped for in-memory implementations in tests. */
export interface Deps {
  /** Lines of https://github.com/<user>.keys */
  githubKeys(user: string): Promise<string[]>;
  /** Key resolver for GitHub Actions OIDC tokens. */
  githubJwks: JWTVerifyGetKey;
  /** Current unix time in seconds. */
  now(): number;
}

export type Scope = "read" | "push" | "admin";
export const ALL_SCOPES: readonly Scope[] = ["read", "push", "admin"];

export function list(value: string | undefined): string[] {
  return (value ?? "")
    .split(",")
    .map((s) => s.trim())
    .filter((s) => s.length > 0);
}

export function int(value: string | undefined, fallback: number): number {
  const n = Number.parseInt(value ?? "", 10);
  return Number.isFinite(n) && n > 0 ? n : fallback;
}

export class HttpError extends Error {
  constructor(
    readonly status: 400 | 401 | 403 | 404 | 409 | 411 | 413 | 500,
    message: string,
    readonly details?: unknown,
  ) {
    super(message);
  }
}
