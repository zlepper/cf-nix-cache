import { createExecutionContext, waitOnExecutionContext } from "cloudflare:test";
import { env } from "cloudflare:workers";
import type { JWTVerifyGetKey } from "jose";
import { createApp } from "../src/app";
import { issueToken } from "../src/auth/token";
import { bytesToBase64, concatBytes, sha256 } from "../src/encoding";
import type { Deps, Scope } from "../src/env";
import { formatSha256 } from "../src/nix/hash";
import { NIX32_ALPHABET, nix32Encode } from "../src/nix/nix32";
import fixtures from "./fixtures/generated.json";

export { fixtures };
export const ORIGIN = fixtures.origin;
export const T0 = fixtures.timestamp;

export interface HarnessOptions {
  githubKeys?: string[];
  githubJwks?: JWTVerifyGetKey;
}

export function harness(opts: HarnessOptions = {}) {
  const clock = { now: T0 };
  const deps: Deps = {
    githubKeys: async () => opts.githubKeys ?? [],
    githubJwks:
      opts.githubJwks ??
      (async () => {
        throw new Error("no JWKS configured in this test");
      }),
    now: () => clock.now,
  };
  const app = createApp(deps);

  async function call(
    method: string,
    path: string,
    init: { token?: string; json?: unknown; body?: BodyInit; headers?: Record<string, string> } = {},
  ): Promise<Response> {
    const headers = new Headers(init.headers);
    if (init.token) headers.set("Authorization", `Bearer ${init.token}`);
    let body = init.body;
    if (init.json !== undefined) {
      body = JSON.stringify(init.json);
      headers.set("Content-Type", "application/json");
    }
    if (body instanceof Uint8Array) headers.set("Content-Length", String(body.byteLength));
    if (typeof body === "string") headers.set("Content-Length", String(new TextEncoder().encode(body).length));
    const ctx = createExecutionContext();
    const res = await app.fetch(new Request(`${ORIGIN}${path}`, { method, headers, body }), env, ctx);
    await waitOnExecutionContext(ctx);
    return res;
  }

  async function token(scopes: Scope[], sub = "test", ttlSeconds = 3600): Promise<string> {
    return (await issueToken(env.TOKEN_SECRET, sub, scopes, clock.now, ttlSeconds)).token;
  }

  return { app, clock, deps, call, token };
}

export type Harness = ReturnType<typeof harness>;

// ---------------------------------------------------------------- SSH signing in tests

function sshString(data: Uint8Array | string): Uint8Array {
  const bytes = typeof data === "string" ? new TextEncoder().encode(data) : data;
  const len = new Uint8Array(4);
  new DataView(len.buffer).setUint32(0, bytes.length);
  return concatBytes(len, bytes);
}

export interface TestSshKey {
  publicKey: string; // authorized_keys line
  sign(message: string, namespace?: string): Promise<string>; // armored SSHSIG
}

/** A fresh Ed25519 key that produces SSHSIG signatures (cross-checked against ssh-keygen fixtures). */
export async function generateSshKey(comment = "test"): Promise<TestSshKey> {
  const pair = (await crypto.subtle.generateKey({ name: "Ed25519" }, true, ["sign", "verify"])) as CryptoKeyPair;
  const raw = new Uint8Array((await crypto.subtle.exportKey("raw", pair.publicKey)) as ArrayBuffer);
  const blob = concatBytes(sshString("ssh-ed25519"), sshString(raw));
  return {
    publicKey: `ssh-ed25519 ${bytesToBase64(blob)} ${comment}`,
    async sign(message, namespace = "cf-nix-cache") {
      const digest = new Uint8Array(await crypto.subtle.digest("SHA-512", new TextEncoder().encode(message)));
      const signed = concatBytes(
        new TextEncoder().encode("SSHSIG"),
        sshString(namespace),
        sshString(""),
        sshString("sha512"),
        sshString(digest),
      );
      const sig = new Uint8Array(await crypto.subtle.sign("Ed25519", pair.privateKey, signed));
      const version = new Uint8Array([0, 0, 0, 1]);
      const sshsig = concatBytes(
        new TextEncoder().encode("SSHSIG"),
        version,
        sshString(blob),
        sshString(namespace),
        sshString(""),
        sshString("sha512"),
        sshString(concatBytes(sshString("ssh-ed25519"), sshString(sig))),
      );
      const b64 = bytesToBase64(sshsig).replace(/(.{70})/g, "$1\n");
      return `-----BEGIN SSH SIGNATURE-----\n${b64}\n-----END SSH SIGNATURE-----\n`;
    },
  };
}

export function authMessage(fields: { scope: string; timestamp?: number; origin?: string; host?: string }): string {
  return [
    "cf-nix-cache-auth-v1",
    `origin=${fields.origin ?? ORIGIN}`,
    `scope=${fields.scope}`,
    `timestamp=${fields.timestamp ?? T0}`,
    `nonce=${"ab".repeat(16)}`,
    `host=${fields.host ?? "testhost"}`,
  ].join("\n");
}

// ---------------------------------------------------------------- store paths and NARs

export function randomStorePath(name: string): string {
  const hash = Array.from(crypto.getRandomValues(new Uint8Array(32)), (b) => NIX32_ALPHABET[b % 32]).join("");
  return `/nix/store/${hash}-${name}`;
}

export function hashOf(storePath: string): string {
  return storePath.slice("/nix/store/".length, "/nix/store/".length + 32);
}

export interface TestNar {
  bytes: Uint8Array;
  fileHash: string; // nix32
  narHash: string; // sha256:nix32 (we treat the bytes as both NAR and "compressed" file in tests)
  narSize: number;
}

export async function makeNar(content: string | Uint8Array): Promise<TestNar> {
  const bytes = typeof content === "string" ? new TextEncoder().encode(content) : content;
  const digest = await sha256(bytes);
  return { bytes, fileHash: nix32Encode(digest), narHash: formatSha256(digest), narSize: bytes.length };
}

export async function stage(h: Harness, token: string, nar: TestNar): Promise<Response> {
  return h.call("PUT", `/api/v1/nar/${nar.fileHash}?compression=zstd`, { token, body: nar.bytes });
}

export function commitEntry(storePath: string, nar: TestNar, references: string[] = [], deriver?: string) {
  return {
    storePath,
    narHash: nar.narHash,
    narSize: nar.narSize,
    references,
    deriver: deriver ?? null,
    fileHash: nar.fileHash,
  };
}

/** Stage + commit a single path; returns its NAR. */
export async function pushPath(
  h: Harness,
  token: string,
  storePath: string,
  references: string[] = [],
  upstreamRefs: string[] = [],
): Promise<TestNar> {
  const nar = await makeNar(`nar of ${storePath}`);
  const staged = await stage(h, token, nar);
  if (staged.status >= 300) throw new Error(`stage failed: ${staged.status} ${await staged.text()}`);
  const res = await h.call("POST", "/api/v1/commit", {
    token,
    json: { paths: [commitEntry(storePath, nar, references)], upstreamRefs },
  });
  if (res.status !== 200) throw new Error(`commit failed: ${res.status} ${await res.text()}`);
  return nar;
}

export function parseNarInfo(text: string): Record<string, string> {
  return Object.fromEntries(
    text
      .trim()
      .split("\n")
      .map((l) => [l.slice(0, l.indexOf(":")), l.slice(l.indexOf(":") + 2)]),
  );
}
