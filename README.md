# cf-nix-cache

A single-tenant Nix binary cache on Cloudflare Workers, R2 and D1.

- **Pulls** are authenticated. Each machine's SSH host key gets a short-lived token, which nix-daemon reads from netrc.
- **Pushes** come from your machines (your GitHub SSH keys or enrolled host keys) or from GitHub Actions (OIDC, with no stored secrets).
- **Anything already on cache.nixos.org is never uploaded.** You only pay for what Hydra doesn't build.
- **NARs are deduplicated by content-defined chunks** (like attic). A rebuilt package only uploads and stores the parts that changed.
- **The Worker signs narinfos.** The signing key never leaves Cloudflare, and pushers never hold it.
- **Daily GC** removes paths that haven't been used recently. Named pins (e.g. `nightly-desktop`) keep whole closures alive.

```
 NixOS machines                               Cloudflare
 ┌───────────────────────────┐   HTTPS   ┌──────────────────────────────┐
 │ nix-daemon ─ netrc token ─┼──────────▶│ Worker (TypeScript, Hono)    │──▶ D1: narinfo, refs, keys,
 │ timer: cf-nix-cache login │─ SSHSIG ─▶│  /nix-cache-info  *.narinfo  │        pins, audit log
 │        (host key)         │           │  /nar/*  /log/*              │──▶ R2: chunk/<hash>, log/<drv>
 │ post-build-hook → push    │           │  /api/v1/* auth, upload, ... │
 └───────────────────────────┘           │  cron: GC                    │
 GitHub Actions ─ OIDC JWT ─────────────▶│  secrets: NIX_SIGNING_KEY,   │
                                         │           TOKEN_SECRET       │
                                         └──────────────────────────────┘
```

## Repository layout

| Path | What |
|---|---|
| `worker/` | The Cloudflare Worker: Nix cache protocol, auth, upload/commit, admin, GC |
| `cli/` | `cf-nix-cache` Rust CLI: login, push, pins, admin |
| `nix/module.nix` | NixOS module: substituter, token refresh, optional auto-push |
| `.github/actions/setup-cache` | Composite action for GitHub Actions |
| `examples/` | Build + nightly flake.lock update workflows for a NixOS config repo |
| `scripts/bootstrap.sh` | One-time Cloudflare setup |
| `scripts/e2e.sh` | End-to-end test against a local Worker |

## Setup

### 1. Cloudflare

```sh
scripts/bootstrap.sh <your-github-user> cache.example.com-1 --backup-key ~/cache-signing-key
```

You only need Nix with flakes. The script:

- enters the repo's dev shell on its own, which provides node, wrangler and the other tools;
- runs `wrangler login` (in your browser) if you aren't logged in yet;
- creates the R2 bucket and the D1 database, and applies the migrations;
- generates the narinfo signing key and the token secret, and stores both with `wrangler secret put` (they are never printed);
- deploys the Worker;
- prints the public key and a NixOS snippet.

#### Automatic deploys (Workers Builds)

After bootstrap, commit `worker/wrangler.toml` (it now holds the `database_id`) and run:

```sh
scripts/setup-builds.sh
```

The script uses the `cf` and `gh` CLIs to connect the repository to Workers Builds:

- root directory `/worker`;
- deploy command `npm run deploy`, which runs typecheck, then tests, then D1 migrations, then `wrangler deploy`, so a failing test stops the deploy;
- only builds when files under `worker/` change;
- preview builds are off, because previews would use the production D1 and R2 bindings.

Cloudflare's GitHub app must be allowed to access the repository. The build token needs D1, R2 and Workers Scripts write; the auto-generated Workers Builds token includes all three.

To use your own domain, set `routes` in `worker/wrangler.toml`. Keep the signing key backup in your password manager. Without it, a lost key means every cached narinfo has to be signed again.

The free Workers plan is enough: the Worker never hashes, compresses or decompresses NAR contents itself. R2 verifies uploads, and Nix clients verify the signed `NarHash` of everything they substitute.

### 2. NixOS machines

```nix
# flake.nix inputs
cf-nix-cache.url = "github:zlepper/cf-nix-cache";

# configuration
imports = [ inputs.cf-nix-cache.nixosModules.default ];
services.cf-nix-cache = {
  enable = true;
  url = "https://cache.example.com";
  publicKey = "cache.example.com-1:...";   # cf-nix-cache --url ... info
  # autoPush.enable = true;                # push this machine's NixOS system closure
  # userTokenRefresh = { enable = true; agentSocket = "%h/.1password/agent.sock"; };
};
```

Each machine authenticates with its own SSH key:

- With sshd enabled, that is the host key `/etc/ssh/ssh_host_ed25519_key`.
- Otherwise the module generates `/var/lib/cf-nix-cache/ssh_host_ed25519_key` on the first switch. `generateHostKey = false` turns that off, and `hostKey` points at a different key.

After the first switch, enroll the key once, from a machine that has your GitHub SSH key in its agent, then fetch a token:

```sh
cf-nix-cache keys add --role read --name laptop "$(sudo cat /var/lib/cf-nix-cache/ssh_host_ed25519_key.pub)"  # pull only
cf-nix-cache keys add --role push --name desktop ssh-ed25519 AAAA...                                          # pull + auto-push
sudo systemctl start cf-nix-cache-login   # otherwise the next timer run picks it up
```

Until a machine is enrolled, its login fails without failing `nixos-rebuild switch`. Nix treats the cache's 401 responses as cache misses, so builds carry on without the cache.

What the module sets up:

- adds the substituter and trusted public key, with priority 50, so cache.nixos.org (priority 40) is asked first;
- puts the `cf-nix-cache` CLI on the PATH, already pointed at this cache, so commands like `cf-nix-cache gc` need no `--url`. `--url` or `CF_NIX_CACHE_URL` still override it;
- a `cf-nix-cache-login` timer (at boot, then at 00:00 and 12:00 wall-clock time; a run missed while suspended or off happens on resume or at boot; `refreshSchedule` changes it) that signs a challenge with the host key and writes a 7-day read token into `/etc/nix/netrc`. Only this cache's entry is rewritten; other entries are kept;
- with `autoPush` on: a background push, signed with the host key (enrolled with `--role push`) rather than your agent, so it also runs at boot while 1Password is locked. What gets pushed depends on `autoPush.scope`:
  - `"system"` (default): an activation script queues the system being activated, on `switch`/`test` and at every boot. Its closure is pushed, minus what is upstream or already cached, so dev shells and other ad-hoc builds (`nix develop` and the like) stay local. Re-queueing an already cached system costs one request, and that request also counts as a use for GC.
  - `"all-builds"`: a post-build-hook queues every path nix-daemon builds.

  Either way, queueing only writes the paths to a spool directory, so it never blocks or fails a build or an activation. A systemd path unit then pushes the batch. Failed batches are retried every 30 minutes.

### 3. GitHub Actions

The composite action `.github/actions/setup-cache`:

- exchanges the job's OIDC token for a cache token with plain `curl`;
- configures Nix to use the cache;
- then installs the CLI. Each run pushes the CLI, so later runs download it from the cache instead of compiling it.

The job needs `permissions: id-token: write`. Then:

```sh
cf-nix-cache push --pin ci-desktop --logs ./result
```

`examples/` has two workflows for a NixOS config repo:

- **`build.yml`** runs on changes to nix files or `flake.lock`. It only builds what is missing from the caches (see below):
  - it evaluates every `nixosConfiguration` and runs `cf-nix-cache plan`;
  - it builds the missing packages, all in one `nix build --keep-going`, so derivations shared between hosts are built once;
  - if nothing is missing, it skips the build and the disk cleanup;
  - a post-build-hook records every derivation that finishes building, and the push step runs even if something fails or the job times out, so finished builds are never lost;
  - each host is then pinned as `ci-<host>` with `cf-nix-cache pin-roots`. A host whose packages aren't all cached keeps its previous pin.
- **`update-flake-lock.yml`** runs nightly. It commits `nix flake update` and starts `build.yml`, because pushes made with `GITHUB_TOKEN` don't trigger workflows.

#### Building only what's missing (`plan`)

`cf-nix-cache plan [NAME=]<drv>...` walks each derivation graph from the top, starting from the `.drv` files that evaluation already wrote locally. Nothing is downloaded. The walk descends through **trivial** derivations: those with `preferLocalBuild`, such as the NixOS toplevel, `etc`, `system-path`, unit files and `writeText`. Nixpkgs marks them `allowSubstitutes = false`, so Nix never downloads them anyway; machines always build them locally in seconds. The walk stops at the first real package on each branch:

- If the package is in this cache or on cache.nixos.org, it is skipped. A path is only committed once its whole closure is cached, so nothing below it needs checking.
- Otherwise it goes on the build list. `nix build <drv>^*` then fetches only that package's inputs, not the whole system closure.

`plan` prints `{"build": [drv...], "roots": {name: [paths]}}`. The roots are the packages where the walk stopped that live in this cache, or will once built.

#### Pinning a host's packages (`pin-roots`)

`cf-nix-cache pin-roots NAME <paths>` pins those roots through one synthetic store path. That path is a content-addressed text file listing the roots, with the roots as its references, the same kind of store object as a `.drv` file. The CLI computes its store path and its NAR without needing any of the roots locally. The Worker checks that every root is in the cache, then signs it and serves it like any other path:

- GC keeps its whole closure alive, through the pin.
- `nix-store -r /nix/store/…-cf-nix-cache-pin-ci-<host>` on a machine prefetches all of that host's packages in one go.

If any root is missing from the cache, `pin-roots` refuses and leaves the existing pin unchanged.

The Worker controls what CI may do (`worker/wrangler.toml`):

| Variable | Code default | Effect |
|---|---|---|
| `GITHUB_OIDC_OWNERS` | `GITHUB_USER` | Repository owners whose tokens are accepted at all |
| `GITHUB_OIDC_REPOS` | (all) | Optional `owner/repo` allowlist |
| `GITHUB_OIDC_PUSH_REFS` | `refs/heads/main` | Refs allowed to push |

The checked-in `wrangler.toml` sets them for this deployment: only `zlepper/nixos-config`, pushing from `refs/heads/master`.

Every `pull_request*` event gets **read-only** tokens, including `pull_request_target`, even though it runs with the base branch's ref. A PR can therefore never poison the cache.

## Using the CLI

```sh
export CF_NIX_CACHE_URL=https://cache.example.com
cf-nix-cache push ./result                      # closure minus cache.nixos.org minus already-cached
cf-nix-cache push --pin laptop /run/current-system
cf-nix-cache pins | unpin NAME
cf-nix-cache plan host=/nix/store/…-nixos-system-host.drv   # what's missing and needs building (JSON)
cf-nix-cache pin-roots ci-host PATH...          # pin many paths through one synthetic store path
cf-nix-cache gc --dry-run [--retention-days N]  # admin
cf-nix-cache stats | audit | keys list          # admin
cf-nix-cache whoami
```

### Credentials and the 1Password agent

To get a token, the CLI tries these in order:

1. `CF_NIX_CACHE_TOKEN`;
2. a cached token with more than 1h left (`--refresh-within`);
3. GitHub Actions OIDC;
4. `--key` files;
5. agent keys;
6. the host key (if readable);
7. any still-valid cached token.

A locked or absent agent is never fatal:

- Each agent operation has a timeout (`--agent-timeout`, 60s by default, long enough to approve a 1Password prompt).
- On failure the CLI moves on to the next source in the list instead of prompting once per key.
- nix-daemon's token comes from the host key file, so pulling never touches your agent.
- Push tokens from your personal key last 24h and are cached in `$XDG_STATE_HOME/cf-nix-cache/tokens.json` (mode 0600).
- `userTokenRefresh` renews the push token in the background while the agent is unlocked.

## How pushing works

1. `nix path-info --recursive` lists the closure.
2. HEAD requests to `cache.nixos.org/<hash>.narinfo` drop everything Hydra already serves (`--upstream` adds more caches; `--no-upstream-filter` disables the check). A failed check counts as "not upstream", so the path gets pushed.
3. `POST /api/v1/missing` drops paths the cache already has. A hit also counts as "used" for GC, so nightly rebuilds keep their closure alive.
4. NARs are **staged in parallel in any order**. Each is dumped and checked against the store's `narHash` (so a corrupt store path is never uploaded), then split into chunks (see below). Each chunk is compressed on its own as one zstd frame, into a temp file. Dumping, chunking and compressing run on as many NARs at once as there are CPUs (`--compress-jobs`); up to 16 NARs are in flight at once (`--jobs`).
   - `POST /api/v1/chunks/missing` returns the chunks the cache doesn't have yet. Only those are uploaded, up to 16 at a time.
   - Each chunk goes up in one `PUT`, and R2 verifies its sha256.
   - The only chunks over 90 MiB are whole NARs too big to split, over about 30 GiB (see below). They use R2 multipart, in 32 MiB parts uploaded in parallel. R2 multipart has no checksum, and hashing the assembled object would exceed Workers' CPU limits, so the Worker checks its size; Nix clients still verify every NAR's signed `NarHash` on download.

   Staged chunks aren't visible to clients. If some uploads fail, everything that doesn't depend on them is still committed, and the push exits non-zero. The final log lines say how much was uploaded and how much the cache already had, and break the push time down by phase.
5. `POST /api/v1/commit` publishes narinfos in batches, in dependency order. Each commit is all-or-nothing. The Worker:
   - checks that every chunk was staged, and that the chunks add up to the NAR's size;
   - records each NAR's chunk list (its manifest), unless the NAR is already in the cache under another store path;
   - checks that every reference is in the same commit, already cached, or declared upstream by the client;
   - signs the fingerprint, then writes the narinfos, references and an audit row in a single D1 transaction.

   If a push is interrupted, nothing half-finished becomes visible. Leftover staged chunks are garbage-collected after 24h.

### Chunking and deduplication

NARs are split with [FastCDC](https://www.usenix.org/conference/atc16/technical-sessions/presentation/xia), as attic does. Chunk boundaries depend on the content, so inserting or changing bytes only changes the chunks around the edit. Chunks are named by the sha256 of their uncompressed bytes and stored once (`chunk/<hash>` in R2), however many NARs use them.

- NARs under 1 MiB are one chunk. Most store paths are small, and splitting them would only add requests.
- Larger NARs aim for about 64 chunks, with an average chunk size between 256 KiB and 4 MiB. The size is a power of two picked from the NAR's size, so successive versions of a package (about the same size) are split the same way.
- The Worker serves a NAR at `nar/<narhash>.nar.zst` by streaming its chunks back to back. Concatenated zstd frames are a valid zstd stream, so Nix just sees a zstd-compressed NAR. The narinfo has no `FileHash`: the concatenation has no stable hash, and Nix doesn't need one.
- Each chunk is one R2 read when the NAR is served. The free plan allows 1,000 reads from Cloudflare services per request, so the Worker caps a NAR at 500 chunks (`maxChunksPerNar` in `/api/v1/info`).
- NARs over 1 GiB would need more chunks than that, so the CLI joins consecutive FastCDC chunks into groups and stores each group as one chunk. A group ends after a FastCDC chunk whose hash ends in k zero bits, so group boundaries depend on content too, and an edit only changes the group around it. k is picked from the NAR's size: about 256 groups at most, averaging up to 16 FastCDC chunks, and never more than 80 MiB, so each group still goes up in one R2-verified request. A 3 GiB NAR becomes about 165 chunks and a 10 GiB NAR about 175, and inserting bytes into the 3 GiB NAR leaves over 99% of them unchanged.
- A NAR that would still need more than 500 chunks (larger than about 30 GiB) is stored as one whole chunk, without deduplication.

The Worker can't check that a chunk's name matches its uncompressed content, since that would mean decompressing it. A bad chunk can't get past Nix, though: clients verify the signed `NarHash` of every NAR they download. Pushers are trusted anyway (see Security notes).

`cf-nix-cache stats` shows the effect: `logical_file_bytes` is what the NARs would take stored whole, and `stored_bytes` is what their chunks actually take.

## Garbage collection

The GC runs daily as a cron trigger, or on demand with `cf-nix-cache gc`. It keeps:

- every pinned path;
- every path pushed or fetched within `GC_RETENTION_DAYS` (default 30);
- everything those paths reference.

Everything else is deleted: the narinfo first, then the NAR's manifest once no narinfo uses it, then each chunk once no manifest uses it (and it is past the 24h staging grace period). Build logs expire after the same retention period. `last_accessed` is updated at most once a day per path, which keeps D1 writes low.

## Security notes

- Tokens are stateless HS256 JWTs (`TOKEN_SECRET`). Removing an enrolled key blocks new logins, but tokens it already received stay valid until they expire (7 days for read, 24h for push). To revoke everything immediately, rotate `TOKEN_SECRET` with `wrangler secret put TOKEN_SECRET`.
- SSH login signatures are bound to the cache's origin and timestamp (±5 min) under the SSHSIG namespace `cf-nix-cache`. Accepted key types are Ed25519, RSA ≥2048 (`rsa-sha2-256/512` only) and ECDSA P-256.
- Your GitHub keys (`https://github.com/<user>.keys`, cached for 1h) are admin. If GitHub can't be reached, enrolled keys keep working.
- Anyone with push access can publish content the cache signs. That is inherent in server-side signing, and it's why PR builds only ever get read-only tokens.
- `nix-cache-info` and `/api/v1/info` (the public key) are unauthenticated. Everything else requires a token.

## Development

```sh
nix develop
(cd worker && npm ci && npm test && npm run typecheck)   # vitest in workerd with real local D1/R2
(cd cli && cargo test && cargo clippy --all-targets)
nix flake check                                          # package (with tests) + NixOS module checks
scripts/e2e.sh                                           # local Worker + CLI + real nix substitution
scripts/gen-fixtures.sh                                  # regenerate ssh-keygen / nix test fixtures
```

The scripts in `scripts/` enter the dev shell themselves (`scripts/lib/devshell.sh`), so you can run them from any shell.

## Not implemented (yet)

- Verifying `sk-ssh-ed25519@openssh.com` (FIDO/YubiKey) signatures in the Worker.
- Content-addressed derivation realisations (`/realisations/*.doi`).
- `.ls` listings.
- Re-signing all narinfos when the signing key is rotated.
