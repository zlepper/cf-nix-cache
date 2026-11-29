import { createRemoteJWKSet, jwtVerify, type JWTPayload } from "jose";
import { HttpError, int, list, type Deps, type Env, type Scope } from "../env";
import { issueToken } from "./token";

export const GITHUB_OIDC_ISSUER = "https://token.actions.githubusercontent.com";

export const githubRemoteJwks = createRemoteJWKSet(new URL(`${GITHUB_OIDC_ISSUER}/.well-known/jwks`));

interface GithubClaims extends JWTPayload {
  repository?: string;
  repository_owner?: string;
  ref?: string;
  event_name?: string;
  run_id?: string;
  workflow_ref?: string;
}

/**
 * Decide what a verified GitHub Actions token may do.
 * Push requires an allowed ref AND a non-pull_request event: PR workflows
 * (including pull_request_target, which runs with the base ref) are read-only.
 */
export function githubGrant(env: Env, claims: GithubClaims): Scope[] {
  const owners = list(env.GITHUB_OIDC_OWNERS);
  if (owners.length === 0 && env.GITHUB_USER) owners.push(env.GITHUB_USER);
  const owner = claims.repository_owner?.toLowerCase();
  if (!owner || !owners.some((o) => o.toLowerCase() === owner)) {
    throw new HttpError(403, "repository owner is not allowed");
  }
  const repos = list(env.GITHUB_OIDC_REPOS).map((r) => r.toLowerCase());
  if (repos.length > 0 && !repos.includes(claims.repository?.toLowerCase() ?? "")) {
    throw new HttpError(403, "repository is not allowed");
  }
  const pushRefs = list(env.GITHUB_OIDC_PUSH_REFS || "refs/heads/main");
  const isPullRequest = (claims.event_name ?? "").startsWith("pull_request");
  const canPush = !isPullRequest && claims.ref !== undefined && pushRefs.includes(claims.ref);
  return canPush ? ["read", "push"] : ["read"];
}

export async function githubOidcLogin(
  env: Env,
  deps: Deps,
  requestOrigin: string,
  body: { token?: unknown; scopes?: unknown },
): Promise<{ token: string; exp: number; scopes: Scope[]; subject: string }> {
  if (typeof body?.token !== "string") throw new HttpError(400, "expected {token}");
  const now = deps.now();
  let claims: GithubClaims;
  try {
    ({ payload: claims } = await jwtVerify<GithubClaims>(body.token, deps.githubJwks, {
      issuer: GITHUB_OIDC_ISSUER,
      audience: requestOrigin,
      algorithms: ["RS256"],
      currentDate: new Date(now * 1000),
    }));
  } catch (e) {
    throw new HttpError(401, `invalid GitHub OIDC token: ${(e as Error).message}`);
  }

  const allowed = githubGrant(env, claims);
  const requested = Array.isArray(body.scopes)
    ? (body.scopes.filter((s) => s === "read" || s === "push") as Scope[])
    : allowed;
  // Downgrade rather than fail: a PR build asking for push still gets a read token.
  const scopes = requested.filter((s) => allowed.includes(s));
  if (!scopes.includes("read")) scopes.unshift("read");

  const subject = `gha:${claims.repository}@${claims.ref}#${claims.run_id ?? "?"}`;
  const { token, exp } = await issueToken(
    env.TOKEN_SECRET,
    subject,
    scopes,
    now,
    int(env.CI_TOKEN_TTL, 21600),
  );
  return { token, exp, scopes, subject };
}
