import { jwtVerify, SignJWT } from "jose";
import { ALL_SCOPES, HttpError, type Scope } from "../env";

const ISSUER = "cf-nix-cache";

export interface TokenClaims {
  sub: string;
  scopes: Scope[];
  exp: number;
}

function secretKey(secret: string): Uint8Array {
  if (!secret || secret.length < 32) {
    throw new HttpError(500, "TOKEN_SECRET is not configured (needs >= 32 characters)");
  }
  return new TextEncoder().encode(secret);
}

export async function issueToken(
  secret: string,
  sub: string,
  scopes: Scope[],
  now: number,
  ttlSeconds: number,
): Promise<{ token: string; exp: number }> {
  const exp = now + ttlSeconds;
  const token = await new SignJWT({ scope: scopes.join(" ") })
    .setProtectedHeader({ alg: "HS256", typ: "JWT" })
    .setIssuer(ISSUER)
    .setSubject(sub)
    .setIssuedAt(now)
    .setExpirationTime(exp)
    .sign(secretKey(secret));
  return { token, exp };
}

export async function verifyToken(secret: string, token: string, now: number): Promise<TokenClaims> {
  try {
    const { payload } = await jwtVerify(token, secretKey(secret), {
      issuer: ISSUER,
      algorithms: ["HS256"],
      currentDate: new Date(now * 1000),
      requiredClaims: ["exp", "sub"],
    });
    const scopes = String(payload.scope ?? "")
      .split(" ")
      .filter((s): s is Scope => (ALL_SCOPES as readonly string[]).includes(s));
    return { sub: payload.sub!, scopes, exp: payload.exp! };
  } catch (e) {
    if (e instanceof HttpError) throw e;
    throw new HttpError(401, "invalid or expired token");
  }
}

/** Accepts "Bearer <jwt>" or "Basic base64(<any>:<jwt>)" (what Nix sends from netrc). */
export function tokenFromAuthorization(header: string | null | undefined): string | null {
  if (!header) return null;
  const [kind, value] = header.trim().split(/\s+/, 2);
  if (!value) return null;
  if (kind.toLowerCase() === "bearer") return value;
  if (kind.toLowerCase() === "basic") {
    let decoded: string;
    try {
      decoded = atob(value);
    } catch {
      return null;
    }
    const idx = decoded.indexOf(":");
    return idx >= 0 ? decoded.slice(idx + 1) : null;
  }
  return null;
}
