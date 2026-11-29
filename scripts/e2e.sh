#!/usr/bin/env bash
# End-to-end test: real Worker (wrangler dev, local D1/R2), real CLI, real Nix.
#
#   1. start the Worker locally with a throwaway signing key and token secret
#   2. enroll a throwaway SSH key (via an admin token minted from the test secret)
#   3. build a path that references a local dep and hello (which is on cache.nixos.org)
#   4. push it: hello must be skipped, the rest uploaded, signed and pinned
#   5. push two paths that share 8 MiB of data: the second must reuse its chunks
#   6. substitute all of it into a fresh chroot store with nix, using netrc auth, from
#      our cache + cache.nixos.org, with signature checking on (multi-chunk NARs arrive as
#      concatenated zstd frames)
#   7. plan walks through a trivial wrapper (like a NixOS toplevel) and lists only the
#      package that is missing everywhere; pin-roots pins the cached packages through one
#      synthetic store path, which nix substitutes (closure included) with signatures on
#   8. a dead SSH agent must not break pushing with a cached token, and a failed
#      login must not touch the netrc
#   9. GC with 0 days retention keeps the pinned closures and drops the rest
set -euo pipefail
source "$(dirname "$0")/lib/devshell.sh"

root="$(cd "$(dirname "$0")/.." && pwd)"
port="${E2E_PORT:-8787}"
url="http://localhost:$port"
tmp="$(mktemp -d)"
wrangler_pid=""

cleanup() {
  [ -n "$wrangler_pid" ] && kill "$wrangler_pid" 2>/dev/null || true
  wait 2>/dev/null || true
  chmod -R u+w "$tmp" 2>/dev/null || true
  rm -rf "$tmp"
}
trap cleanup EXIT

step() { printf '\n\033[1;34m==> %s\033[0m\n' "$*"; }
fail() {
  printf '\033[1;31mFAIL: %s\033[0m\n' "$*"
  [ -f "$tmp/wrangler.log" ] && tail -40 "$tmp/wrangler.log"
  exit 1
}

cli="${CF_NIX_CACHE_BIN:-}"
if [ -z "$cli" ]; then
  step "building CLI"
  (cd "$root/cli" && cargo build --quiet)
  cli="$root/cli/target/debug/cf-nix-cache"
fi

step "starting worker on $url"
nix key generate-secret --key-name e2e-cache-1 >"$tmp/nix.sec"
pubkey="$(nix key convert-secret-to-public <"$tmp/nix.sec")"
token_secret="$(head -c 32 /dev/urandom | base64 -w0)"
printf 'TOKEN_SECRET=%s\nNIX_SIGNING_KEY=%s\nGITHUB_USER=\n' "$token_secret" "$(cat "$tmp/nix.sec")" >"$tmp/dev.env"
export WRANGLER_SEND_METRICS=false
(cd "$root/worker" && npx wrangler d1 migrations apply cf-nix-cache --local --persist-to "$tmp/state" >"$tmp/migrate.log" 2>&1) ||
  { cat "$tmp/migrate.log"; fail "migrations"; }
(cd "$root/worker" && exec npx wrangler dev --port "$port" --ip 127.0.0.1 --persist-to "$tmp/state" \
  --env-file "$tmp/dev.env" --show-interactive-dev-session=false >"$tmp/wrangler.log" 2>&1) &
wrangler_pid=$!
for _ in $(seq 60); do
  curl -sf "$url/nix-cache-info" >/dev/null && break
  sleep 1
done
curl -sf "$url/nix-cache-info" >/dev/null || fail "worker did not start"
served_key="$("$cli" --url "$url" info | jq -r .publicKey)"
[ "$served_key" = "$pubkey" ] || fail "served public key $served_key != $pubkey"

mint() { # scopes...
  (cd "$root/worker" && TOKEN_SECRET="$token_secret" SCOPES="$*" node --input-type=module -e '
    import { SignJWT } from "jose";
    const now = Math.floor(Date.now() / 1000);
    console.log(await new SignJWT({ scope: process.env.SCOPES })
      .setProtectedHeader({ alg: "HS256" }).setIssuer("cf-nix-cache").setSubject("e2e-admin")
      .setIssuedAt(now).setExpirationTime(now + 3600)
      .sign(new TextEncoder().encode(process.env.TOKEN_SECRET)));')
}
admin_token="$(mint read push admin)"

step "enrolling a throwaway SSH key with push role"
ssh-keygen -q -t ed25519 -N "" -C e2e -f "$tmp/id"
CF_NIX_CACHE_TOKEN="$admin_token" "$cli" --url "$url" keys add --role push --name e2e "$tmp/id.pub" >/dev/null
export CF_NIX_CACHE_STATE_DIR="$tmp/cli-state"
creds=(--key "$tmp/id" --no-agent --no-host-key)

step "building test paths"
rand="$(head -c 8 /dev/urandom | od -An -tx1 | tr -d ' \n')"
cat >"$tmp/graph.nix" <<EOF
let
  pkgs = (builtins.getFlake "nixpkgs").legacyPackages.\${builtins.currentSystem};
  dep = pkgs.writeText "e2e-dep-$rand" "$rand";
in rec {
  top = pkgs.runCommand "e2e-top-$rand" {} "mkdir \$out; ln -s \${dep} \$out/dep; ln -s \${pkgs.hello} \$out/hello";
  other = pkgs.writeText "e2e-other-$rand" "other $rand";
  fresh = pkgs.runCommand "e2e-fresh-$rand" {} "echo fresh $rand > \$out";
  # Two paths sharing 8 MiB of incompressible data (copied, so blob is in neither closure).
  blob = pkgs.runCommand "e2e-blob-$rand" {} "head -c 8388608 /dev/urandom > \$out";
  bigA = pkgs.runCommand "e2e-big-a-$rand" {} "mkdir \$out; cp \${blob} \$out/data; echo a > \$out/a";
  bigB = pkgs.runCommand "e2e-big-b-$rand" {} "mkdir \$out; cp \${blob} \$out/data; echo 'b differs' > \$out/b";
  # A trivial wrapper, like the NixOS toplevel: plan walks through it, CI never builds it.
  host = pkgs.runCommandLocal "e2e-host-$rand" {} "mkdir \$out; ln -s \${top} \$out/top; ln -s \${fresh} \$out/fresh";
}
EOF
build() { nix build --impure --no-link --print-out-paths -f "$tmp/graph.nix" "$1"; }
drv_of() { nix eval --impure --raw -f "$tmp/graph.nix" "$1.drvPath"; }
out_of() { nix eval --impure --raw -f "$tmp/graph.nix" "$1.outPath"; }
top="$(build top)"
other="$(build other)"
dep="$(nix path-info --recursive "$top" | grep "e2e-dep-$rand")"
hello="$(nix path-info --recursive "$top" | grep -- '-hello-' | head -1)"
echo "top=$top"
echo "dep=$dep"
echo "hello=$hello"

step "pushing (hello must be skipped as it is on cache.nixos.org)"
"$cli" --url "$url" push "${creds[@]}" --pin e2e-top --logs "$top" 2>&1 | tee "$tmp/push.log"
"$cli" --url "$url" push "${creds[@]}" "$other" >/dev/null 2>&1

read_token="$(mint read)"
narinfo_status() { curl -s -o /dev/null -w '%{http_code}' -u "x:$read_token" "$url/$(basename "$1" | cut -c1-32).narinfo"; }
[ "$(narinfo_status "$top")" = 200 ] || fail "top not in cache"
[ "$(narinfo_status "$dep")" = 200 ] || fail "dep not in cache"
[ "$(narinfo_status "$hello")" = 404 ] || fail "hello should have been skipped (it is on cache.nixos.org)"
[ "$(curl -s -o /dev/null -w '%{http_code}' "$url/$(basename "$top" | cut -c1-32).narinfo")" = 401 ] ||
  fail "unauthenticated narinfo request should be 401"

step "pushing again is a no-op"
"$cli" --url "$url" push "${creds[@]}" "$top" 2>&1 | grep -q "0 to push" || fail "second push re-uploaded"

step "chunk deduplication: a second path sharing 8 MiB with the first uploads little"
stored_bytes() { CF_NIX_CACHE_TOKEN="$admin_token" "$cli" --url "$url" stats | jq .stored_bytes; }
bigA="$(build bigA)"
bigB="$(build bigB)"
"$cli" --url "$url" push "${creds[@]}" "$bigA" >"$tmp/push-a.log" 2>&1 || { cat "$tmp/push-a.log"; fail "push bigA"; }
before="$(stored_bytes)"
"$cli" --url "$url" push "${creds[@]}" "$bigB" >"$tmp/push-b.log" 2>&1 || { cat "$tmp/push-b.log"; fail "push bigB"; }
grep "already stored" "$tmp/push-b.log"
growth=$(($(stored_bytes) - before))
echo "second push grew R2 by $growth bytes"
[ "$growth" -lt $((1024 * 1024)) ] || fail "second push stored $growth bytes; its 8 MiB of shared data should have been deduplicated"

step "substituting into a fresh store via netrc auth, our cache + cache.nixos.org, signatures required"
"$cli" --url "$url" login --scope read "${creds[@]}" --no-cache --netrc "$tmp/netrc"
nix-store --store "$tmp/root" --realise "$top" "$bigA" "$bigB" \
  --option substituters "$url https://cache.nixos.org" \
  --option trusted-public-keys "$pubkey cache.nixos.org-1:6NCHdD59X431o0gWypbMrAURkbJ16ZPMQFGspcDShjY=" \
  --option netrc-file "$tmp/netrc" \
  --option require-sigs true >"$tmp/realise.log" 2>&1 || { cat "$tmp/realise.log"; fail "substitution failed"; }
[ "$(cat "$tmp/root$dep")" = "$rand" ] || fail "substituted dep has wrong content"
cmp -s "$tmp/root$bigB/data" "$bigB/data" || fail "substituted multi-chunk NAR has wrong content"
echo "substituted $top into $tmp/root"

step "plan: walk trivial derivations, build only packages missing everywhere"
fresh="$(out_of fresh)"
"$cli" --url "$url" plan "${creds[@]}" "host=$(drv_of host)" >"$tmp/plan.json"
cat "$tmp/plan.json"
[ "$(jq -c .build "$tmp/plan.json")" = "$(jq -nc --arg d "$(drv_of fresh)" '[$d]')" ] ||
  fail "plan should build only the fresh package (top is cached, hello upstream, host trivial)"
[ "$(jq -c .roots.host "$tmp/plan.json")" = "$(printf '%s\n' "$top" "$fresh" | sort | jq -Rnc '[inputs]')" ] ||
  fail "roots should be the cached top and the fresh package"
nix build --no-link "$(jq -r '.build[0]' "$tmp/plan.json")^*"
"$cli" --url "$url" push "${creds[@]}" "$fresh" >/dev/null 2>&1
"$cli" --url "$url" plan "${creds[@]}" "host=$(drv_of host)" | jq -e '.build == []' >/dev/null ||
  fail "after pushing, nothing should be left to build"

step "pin-roots: one synthetic store path keeps the host's packages; nix accepts and fetches it"
root="$(jq -r '.roots.host[]' "$tmp/plan.json" | "$cli" --url "$url" pin-roots "${creds[@]}" --stdin e2e-host)"
echo "root=$root"
nix-store --store "$tmp/root2" --realise "$root" \
  --option substituters "$url https://cache.nixos.org" \
  --option trusted-public-keys "$pubkey cache.nixos.org-1:6NCHdD59X431o0gWypbMrAURkbJ16ZPMQFGspcDShjY=" \
  --option netrc-file "$tmp/netrc" \
  --option require-sigs true >"$tmp/realise2.log" 2>&1 || { cat "$tmp/realise2.log"; fail "substituting the pin root failed"; }
[ "$(cat "$tmp/root2$fresh")" = "fresh $rand" ] || fail "pin root closure is missing the fresh package"
[ -e "$tmp/root2$top/dep" ] || fail "pin root closure is missing top"
if "$cli" --url "$url" pin-roots "${creds[@]}" e2e-host "$other" "$(out_of host)" 2>/dev/null; then
  fail "pin-roots must refuse roots that are not in the cache"
fi

step "dead SSH agent: push uses the cached token; failed login leaves netrc alone"
cp "$tmp/netrc" "$tmp/netrc.before"
SSH_AUTH_SOCK="$tmp/no-such-agent.sock" "$cli" --url "$url" push --no-host-key "$top" >/dev/null 2>&1 ||
  fail "push with dead agent and cached token failed"
start=$(date +%s)
if SSH_AUTH_SOCK="$tmp/no-such-agent.sock" CF_NIX_CACHE_STATE_DIR="$tmp/empty-state" \
  "$cli" --url "$url" login --no-host-key --netrc "$tmp/netrc" 2>"$tmp/login-fail.log"; then
  fail "login without any usable key should fail"
fi
[ $(($(date +%s) - start)) -lt 10 ] || fail "login with dead agent was slow"
cmp -s "$tmp/netrc" "$tmp/netrc.before" || fail "failed login modified the netrc"
grep -q "SSH agent" "$tmp/login-fail.log" || fail "login failure should explain the agent problem"

step "GC with 0 days retention keeps the pinned closure only"
CF_NIX_CACHE_TOKEN="$admin_token" "$cli" --url "$url" gc --dry-run --retention-days 0 | tee "$tmp/gc-dry.json"
[ "$(jq .paths "$tmp/gc-dry.json")" = 3 ] || fail "dry run should report exactly three collectable paths (other, bigA, bigB)"
# Their chunks stay for the 24h staging grace period, which retention doesn't shorten.
[ "$(jq .manifests "$tmp/gc-dry.json")" = 3 ] || fail "dry run should report three collectable NAR manifests"
CF_NIX_CACHE_TOKEN="$admin_token" "$cli" --url "$url" gc --retention-days 0 >/dev/null
[ "$(narinfo_status "$top")" = 200 ] || fail "pinned top was collected"
[ "$(narinfo_status "$dep")" = 200 ] || fail "dep of pinned top was collected"
[ "$(narinfo_status "$other")" = 404 ] || fail "unpinned path survived GC"

step "audit log"
CF_NIX_CACHE_TOKEN="$admin_token" "$cli" --url "$url" audit --limit 10 | jq -r '.entries[] | "\(.action)\t\(.actor)"'

printf '\n\033[1;32mE2E PASSED\033[0m\n'
