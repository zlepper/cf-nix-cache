import { Hono } from "hono";
import { createMiddleware } from "hono/factory";
import { githubOidcLogin } from "./auth/oidc";
import { sshLogin, type SshLoginRequest } from "./auth/ssh-login";
import { MAX_CHUNKS_PER_NAR } from "./commit";
import { tokenFromAuthorization, verifyToken, type TokenClaims } from "./auth/token";
import { HttpError, type Deps, type Env, type Scope } from "./env";
import { signingKeyFromEnv } from "./nix/signing";
import { registerAdminRoutes } from "./routes/admin";
import { registerCacheRoutes } from "./routes/cache";
import { registerUploadRoutes } from "./routes/upload";

export type AppEnv = { Bindings: Env; Variables: { auth: TokenClaims } };
export type App = Hono<AppEnv>;
export type ScopeGuard = (scope: Scope) => ReturnType<typeof createMiddleware<AppEnv>>;

export const VERSION = "0.1.0";

export function requestOrigin(url: string): string {
  return new URL(url).origin;
}

export async function readJson<T>(req: Request, maxBytes = 4 * 1024 * 1024): Promise<T> {
  const len = Number(req.headers.get("content-length") ?? "0");
  if (len > maxBytes) throw new HttpError(413, "request body too large");
  const text = await req.text();
  if (text.length > maxBytes) throw new HttpError(413, "request body too large");
  try {
    return JSON.parse(text) as T;
  } catch {
    throw new HttpError(400, "invalid JSON body");
  }
}

export function createApp(deps: Deps): App {
  const app = new Hono<AppEnv>();

  app.onError((err, c) => {
    if (err instanceof HttpError) {
      return c.json({ error: err.message, ...(err.details ? { details: err.details } : {}) }, err.status);
    }
    console.error("unhandled error", err);
    return c.json({ error: "internal error" }, 500);
  });

  const requireScope: ScopeGuard = (scope) =>
    createMiddleware<AppEnv>(async (c, next) => {
      const token = tokenFromAuthorization(c.req.header("authorization"));
      if (!token) {
        return c.text("authentication required\n", 401, { "WWW-Authenticate": 'Basic realm="cf-nix-cache"' });
      }
      const claims = await verifyToken(c.env.TOKEN_SECRET, token, deps.now());
      if (!claims.scopes.includes(scope)) throw new HttpError(403, `token lacks '${scope}' scope`);
      c.set("auth", claims);
      await next();
    });

  // ---- public endpoints
  app.get("/api/v1/info", async (c) => {
    const key = await signingKeyFromEnv(c.env.NIX_SIGNING_KEY);
    return c.json({
      version: VERSION,
      publicKey: key.publicKey,
      priority: Number(c.env.CACHE_PRIORITY || 50),
      maxChunksPerNar: MAX_CHUNKS_PER_NAR,
    });
  });

  app.post("/api/v1/auth/ssh", async (c) => {
    const body = await readJson<SshLoginRequest>(c.req.raw, 64 * 1024);
    return c.json(await sshLogin(c.env, deps, requestOrigin(c.req.url), body));
  });

  app.post("/api/v1/auth/github-oidc", async (c) => {
    const body = await readJson<{ token?: unknown; scopes?: unknown }>(c.req.raw, 64 * 1024);
    return c.json(await githubOidcLogin(c.env, deps, requestOrigin(c.req.url), body));
  });

  app.get("/api/v1/whoami", requireScope("read"), (c) => c.json(c.get("auth")));

  registerCacheRoutes(app, deps, requireScope);
  registerUploadRoutes(app, deps, requireScope);
  registerAdminRoutes(app, deps, requireScope);

  app.notFound((c) => c.text("not found\n", 404));
  return app;
}
