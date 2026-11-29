import { env } from "cloudflare:workers";
import { createLocalJWKSet, exportJWK, generateKeyPair, SignJWT, type JWTPayload } from "jose";
import { beforeAll, describe, expect, it } from "vitest";
import { authMessage, fixtures, generateSshKey, harness, ORIGIN, T0, type TestSshKey } from "./helpers";

async function login(h: ReturnType<typeof harness>, key: TestSshKey, message: string) {
  return h.call("POST", "/api/v1/auth/ssh", { json: { message, signature: await key.sign(message) } });
}

describe("SSH login", () => {
  let githubKey: TestSshKey;
  let strangerKey: TestSshKey;
  beforeAll(async () => {
    githubKey = await generateSshKey("github");
    strangerKey = await generateSshKey("stranger");
  });

  it("issues a token to a GitHub key, which then works as Bearer and as netrc Basic auth", async () => {
    const h = harness({ githubKeys: [githubKey.publicKey] });
    const res = await login(h, githubKey, authMessage({ scope: "read" }));
    expect(res.status).toBe(200);
    const body = await res.json<{ token: string; exp: number; scopes: string[]; subject: string }>();
    expect(body.scopes).toEqual(["read"]);
    expect(body.exp).toBe(T0 + Number(env.READ_TOKEN_TTL));
    expect(body.subject).toMatch(/^github:testuser:SHA256:.+@testhost$/);

    const bearer = await h.call("GET", "/api/v1/whoami", { token: body.token });
    expect(bearer.status).toBe(200);

    const basic = await h.call("GET", "/api/v1/whoami", {
      headers: { Authorization: `Basic ${btoa(`anything:${body.token}`)}` },
    });
    expect(basic.status).toBe(200);
  });

  it("accepts a signature produced by ssh-keygen", async () => {
    const f = fixtures.sshsig.rsa;
    const h = harness({ githubKeys: [f.publicKey] });
    const res = await h.call("POST", "/api/v1/auth/ssh", { json: { message: f.message, signature: f.signature } });
    expect(res.status).toBe(200);
    expect((await res.json<{ scopes: string[] }>()).scopes).toEqual(["read", "push"]);
  });

  it("gives push tokens the shorter push TTL", async () => {
    const h = harness({ githubKeys: [githubKey.publicKey] });
    const res = await login(h, githubKey, authMessage({ scope: "read,push" }));
    expect((await res.json<{ exp: number }>()).exp).toBe(T0 + Number(env.PUSH_TOKEN_TTL));
  });

  it("rejects unknown keys", async () => {
    const h = harness({ githubKeys: [githubKey.publicKey] });
    const res = await login(h, strangerKey, authMessage({ scope: "read" }));
    expect(res.status).toBe(403);
  });

  it("rejects signatures over a different message than the one submitted", async () => {
    const h = harness({ githubKeys: [githubKey.publicKey] });
    const signature = await githubKey.sign(authMessage({ scope: "read" }));
    const res = await h.call("POST", "/api/v1/auth/ssh", {
      json: { message: authMessage({ scope: "read,push,admin" }), signature },
    });
    expect(res.status).toBe(401);
  });

  it("rejects stale timestamps and messages for another deployment", async () => {
    const h = harness({ githubKeys: [githubKey.publicKey] });
    expect((await login(h, githubKey, authMessage({ scope: "read", timestamp: T0 - 301 }))).status).toBe(401);
    expect((await login(h, githubKey, authMessage({ scope: "read", timestamp: T0 + 301 }))).status).toBe(401);
    expect(
      (await login(h, githubKey, authMessage({ scope: "read", origin: "https://other-cache.test" }))).status,
    ).toBe(401);
  });

  it("limits enrolled keys to their role", async () => {
    const h = harness({ githubKeys: [githubKey.publicKey] });
    const admin = await h.token(["read", "push", "admin"]);
    const hostKey = await generateSshKey("host");
    const enrolled = await h.call("POST", "/api/v1/admin/keys", {
      token: admin,
      json: { publicKey: hostKey.publicKey, role: "read", name: "laptop" },
    });
    expect(enrolled.status).toBe(201);

    expect((await login(h, hostKey, authMessage({ scope: "read" }))).status).toBe(200);
    expect((await login(h, hostKey, authMessage({ scope: "read,push" }))).status).toBe(403);
    expect((await login(h, hostKey, authMessage({ scope: "admin" }))).status).toBe(403);
  });

  it("lets enrolled keys log in while GitHub is unreachable", async () => {
    const h = harness();
    h.deps.githubKeys = async () => {
      throw new Error("github.com: 503");
    };
    const hostKey = await generateSshKey("host");
    await h.call("POST", "/api/v1/admin/keys", {
      token: await h.token(["admin"]),
      json: { publicKey: hostKey.publicKey, role: "read", name: "laptop" },
    });
    expect((await login(h, hostKey, authMessage({ scope: "read" }))).status).toBe(200);
    expect((await login(h, githubKey, authMessage({ scope: "read" }))).status).toBe(403);
  });

  it("still works when the GitHub user has no supported keys", async () => {
    const h = harness({ githubKeys: ["ssh-dss AAAAB3NzaC1kc3MAAACBAP", "garbage"] });
    expect((await login(h, githubKey, authMessage({ scope: "read" }))).status).toBe(403);
  });
});

describe("token enforcement", () => {
  it("requires a token for cache reads and the right scope for writes", async () => {
    const h = harness();
    const noAuth = await h.call("GET", "/00000000000000000000000000000000.narinfo");
    expect(noAuth.status).toBe(401);
    expect(noAuth.headers.get("WWW-Authenticate")).toContain("Basic");

    const read = await h.token(["read"]);
    expect((await h.call("GET", "/00000000000000000000000000000000.narinfo", { token: read })).status).toBe(404);
    expect((await h.call("POST", "/api/v1/missing", { token: read, json: { hashes: [] } })).status).toBe(200);
    expect((await h.call("POST", "/api/v1/commit", { token: read, json: { paths: [] } })).status).toBe(403);
    expect((await h.call("GET", "/api/v1/admin/stats", { token: read })).status).toBe(403);
  });

  it("rejects expired and forged tokens", async () => {
    const h = harness();
    const token = await h.token(["read"]);
    h.clock.now += 3601;
    expect((await h.call("GET", "/api/v1/whoami", { token })).status).toBe(401);
    expect((await h.call("GET", "/api/v1/whoami", { token: token.slice(0, -2) + "xx" })).status).toBe(401);
  });

  it("serves nix-cache-info without auth", async () => {
    const res = await harness().call("GET", "/nix-cache-info");
    expect(await res.text()).toBe("StoreDir: /nix/store\nWantMassQuery: 1\nPriority: 50\n");
  });

  it("publishes the signing public key", async () => {
    const res = await harness().call("GET", "/api/v1/info");
    expect((await res.json<{ publicKey: string }>()).publicKey).toBe(fixtures.nixKey.public);
  });
});

describe("GitHub Actions OIDC", () => {
  let signer: (claims: JWTPayload, opts?: { aud?: string; iss?: string; exp?: number }) => Promise<string>;
  let jwks: ReturnType<typeof createLocalJWKSet>;

  beforeAll(async () => {
    const { privateKey, publicKey } = await generateKeyPair("RS256", { extractable: true });
    jwks = createLocalJWKSet({ keys: [{ ...(await exportJWK(publicKey)), kid: "k1", alg: "RS256" }] });
    signer = (claims, opts = {}) =>
      new SignJWT(claims)
        .setProtectedHeader({ alg: "RS256", kid: "k1" })
        .setIssuer(opts.iss ?? "https://token.actions.githubusercontent.com")
        .setAudience(opts.aud ?? ORIGIN)
        .setIssuedAt(T0)
        .setExpirationTime(opts.exp ?? T0 + 300)
        .sign(privateKey);
  });

  const claims = (over: Record<string, string> = {}) => ({
    repository: "testuser/nixos-config",
    repository_owner: "testuser",
    ref: "refs/heads/main",
    event_name: "schedule",
    run_id: "42",
    ...over,
  });

  async function exchange(token: string, scopes?: string[]) {
    const h = harness({ githubJwks: jwks });
    return h.call("POST", "/api/v1/auth/github-oidc", { json: { token, scopes } });
  }

  it("grants push to scheduled runs on main, with the CI TTL", async () => {
    const res = await exchange(await signer(claims()), ["read", "push"]);
    expect(res.status).toBe(200);
    const body = await res.json<{ scopes: string[]; exp: number; subject: string }>();
    expect(body.scopes).toEqual(["read", "push"]);
    expect(body.exp).toBe(T0 + Number(env.CI_TOKEN_TTL));
    expect(body.subject).toBe("gha:testuser/nixos-config@refs/heads/main#42");
  });

  it("downgrades pull requests and other branches to read-only", async () => {
    const variants: Record<string, string>[] = [
      { event_name: "pull_request", ref: "refs/pull/1/merge" },
      { event_name: "pull_request_target" }, // runs with ref = main, must still not push
      { ref: "refs/heads/feature" },
    ];
    for (const over of variants) {
      const res = await exchange(await signer(claims(over)), ["read", "push"]);
      expect(res.status).toBe(200);
      expect((await res.json<{ scopes: string[] }>()).scopes).toEqual(["read"]);
    }
  });

  it("rejects other owners, audiences, issuers and expired tokens", async () => {
    expect((await exchange(await signer(claims({ repository_owner: "evil", repository: "evil/x" })))).status).toBe(403);
    expect((await exchange(await signer(claims(), { aud: "https://github.com/testuser" }))).status).toBe(401);
    expect((await exchange(await signer(claims(), { iss: "https://evil.example" }))).status).toBe(401);
    expect((await exchange(await signer(claims(), { exp: T0 - 10 }))).status).toBe(401);
  });
});
