import { ALL_SCOPES, HttpError, int, type Deps, type Env, type Scope } from "../env";
import { findEnrolledKey } from "../store/db";
import { fingerprint, parseAuthorizedKey, verifySshSig, type SshPublicKey } from "./sshsig";
import { bytesEqual } from "../encoding";
import { issueToken } from "./token";

export const AUTH_NAMESPACE = "cf-nix-cache";
export const AUTH_VERSION = "cf-nix-cache-auth-v1";
const MAX_CLOCK_SKEW_SECONDS = 300;

/**
 * The message a client signs to obtain a token:
 *
 *   cf-nix-cache-auth-v1
 *   origin=https://cache.example.com
 *   scope=read,push
 *   timestamp=1732870000
 *   nonce=<hex>
 *   host=laptop
 *
 * `origin` binds the signature to this deployment; `timestamp` bounds replay.
 */
export interface AuthMessage {
  origin: string;
  scopes: Scope[];
  timestamp: number;
  nonce: string;
  host: string;
}

export function parseAuthMessage(text: string): AuthMessage {
  const lines = text.split("\n");
  if (lines[0] !== AUTH_VERSION) throw new HttpError(400, "unsupported auth message version");
  const fields = new Map<string, string>();
  for (const line of lines.slice(1)) {
    if (line === "") continue;
    const idx = line.indexOf("=");
    if (idx <= 0) throw new HttpError(400, "malformed auth message");
    const key = line.slice(0, idx);
    if (fields.has(key)) throw new HttpError(400, `duplicate field '${key}'`);
    fields.set(key, line.slice(idx + 1));
  }
  const origin = fields.get("origin");
  const scope = fields.get("scope");
  const timestamp = Number(fields.get("timestamp"));
  const nonce = fields.get("nonce") ?? "";
  const host = fields.get("host") ?? "";
  if (!origin || !scope || !Number.isInteger(timestamp)) {
    throw new HttpError(400, "auth message needs origin, scope and timestamp");
  }
  if (!/^[0-9a-f]{16,64}$/.test(nonce)) throw new HttpError(400, "auth message needs a hex nonce");
  if (!/^[A-Za-z0-9._-]{0,64}$/.test(host)) throw new HttpError(400, "invalid host field");
  const scopes = scope.split(",");
  if (scopes.length === 0 || !scopes.every((s) => (ALL_SCOPES as readonly string[]).includes(s))) {
    throw new HttpError(400, "invalid scope");
  }
  return { origin, scopes: scopes as Scope[], timestamp, nonce, host };
}

export interface KeyGrant {
  scopes: Scope[];
  /** Human-readable identity for audit logs. */
  label: string;
}

/** What may this key do? GitHub keys of GITHUB_USER are admins; enrolled keys get their role. */
export async function resolveKeyGrant(
  env: Env,
  deps: Deps,
  key: SshPublicKey,
): Promise<KeyGrant | null> {
  const fp = await fingerprint(key);
  let githubLines: string[] = [];
  if (env.GITHUB_USER) {
    try {
      githubLines = await deps.githubKeys(env.GITHUB_USER);
    } catch (e) {
      // A GitHub outage must not lock out enrolled keys (e.g. host keys pulling from the cache).
      console.warn("could not fetch GitHub keys:", (e as Error).message);
    }
    for (const line of githubLines) {
      let candidate: SshPublicKey;
      try {
        candidate = parseAuthorizedKey(line);
      } catch {
        continue; // unsupported key types on the GitHub account are simply ignored
      }
      if (bytesEqual(candidate.blob, key.blob)) {
        return { scopes: ["read", "push", "admin"], label: `github:${env.GITHUB_USER}:${fp}` };
      }
    }
  }
  const enrolled = await findEnrolledKey(env.DB, fp);
  if (enrolled) {
    const scopes: Scope[] = enrolled.role === "push" ? ["read", "push"] : ["read"];
    return { scopes, label: `key:${enrolled.name}:${fp}` };
  }
  return null;
}

export interface SshLoginRequest {
  message: string;
  signature: string;
}

export async function sshLogin(
  env: Env,
  deps: Deps,
  requestOrigin: string,
  body: SshLoginRequest,
): Promise<{ token: string; exp: number; scopes: Scope[]; subject: string }> {
  if (typeof body?.message !== "string" || typeof body?.signature !== "string") {
    throw new HttpError(400, "expected {message, signature}");
  }
  const msg = parseAuthMessage(body.message);
  if (msg.origin !== requestOrigin) throw new HttpError(401, "auth message origin mismatch");
  const now = deps.now();
  if (Math.abs(now - msg.timestamp) > MAX_CLOCK_SKEW_SECONDS) {
    throw new HttpError(401, "auth message timestamp outside the allowed window (check clock)");
  }

  let key: SshPublicKey;
  try {
    key = await verifySshSig(body.signature, body.message, AUTH_NAMESPACE);
  } catch (e) {
    throw new HttpError(401, `bad signature: ${(e as Error).message}`);
  }

  const grant = await resolveKeyGrant(env, deps, key);
  if (!grant) throw new HttpError(403, "key is not authorized for this cache");
  const denied = msg.scopes.filter((s) => !grant.scopes.includes(s));
  if (denied.length > 0) throw new HttpError(403, `key may not request scope: ${denied.join(",")}`);

  const elevated = msg.scopes.includes("push") || msg.scopes.includes("admin");
  const ttl = elevated ? int(env.PUSH_TOKEN_TTL, 86400) : int(env.READ_TOKEN_TTL, 604800);
  const subject = msg.host ? `${grant.label}@${msg.host}` : grant.label;
  const { token, exp } = await issueToken(env.TOKEN_SECRET, subject, msg.scopes, now, ttl);
  return { token, exp, scopes: msg.scopes, subject };
}
