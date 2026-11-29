#!/usr/bin/env bash
# Connect this repository to Cloudflare Workers Builds: every push to the production
# branch that touches worker/ runs `npm run deploy` in Cloudflare, i.e.
# typecheck -> tests -> D1 migrations -> wrangler deploy. A failing test stops the deploy.
#
#   scripts/setup-builds.sh [--build-token UUID] [--branch master]
#
# Needs: the `cf` and `gh` CLIs logged in, the Worker deployed once (scripts/bootstrap.sh),
# and Cloudflare's GitHub app allowed to access this repository. Safe to re-run.
set -euo pipefail
source "$(dirname "$0")/lib/devshell.sh"

worker="cf-nix-cache"
branch="master"
token=""
while [ $# -gt 0 ]; do
  case "$1" in
    --build-token) token="${2:?}"; shift 2 ;;
    --branch) branch="${2:?}"; shift 2 ;;
    *) echo "unknown argument: $1" >&2; exit 1 ;;
  esac
done

root="$(cd "$(dirname "$0")/.." && pwd)"
cf() { command cf -q "$@"; }

echo "==> GitHub repository"
remote="$(git -C "$root" remote get-url origin)"
slug="$(sed -E 's#(git@github.com:|https://github.com/)##; s#\.git$##' <<<"$remote")"
repo_json="$(gh api "repos/$slug")"
repo_id="$(jq -r .id <<<"$repo_json")"
repo_name="$(jq -r .name <<<"$repo_json")"
owner_id="$(jq -r .owner.id <<<"$repo_json")"
owner_name="$(jq -r .owner.login <<<"$repo_json")"
echo "$owner_name/$repo_name (repo $repo_id, owner $owner_id)"

echo "==> Worker"
tag="$(cf workers scripts search --name "$worker" | jq -r --arg n "$worker" '.[] | select(.script_name == $n) | .id')"
[ -n "$tag" ] || { echo "Worker '$worker' not found; run scripts/bootstrap.sh first" >&2; exit 1; }
echo "$worker (tag $tag)"

echo "==> build token"
if [ -z "$token" ]; then
  tokens="$(cf builds tokens list)"
  if [ "$(jq length <<<"$tokens")" -ne 1 ]; then
    echo "Pick a build token with --build-token (it needs D1, R2 and Workers Scripts write):" >&2
    jq -r '.[] | "  \(.build_token_uuid)  \(.build_token_name)"' <<<"$tokens" >&2
    exit 1
  fi
  token="$(jq -r '.[0].build_token_uuid' <<<"$tokens")"
fi
echo "$token"

echo "==> repository connection"
cf builds repos connections upsert \
  --provider-type github \
  --provider-account-id "$owner_id" \
  --provider-account-name "$owner_name" \
  --repo-id "$repo_id" \
  --repo-name "$repo_name" >/dev/null

echo "==> build configuration"
# No separate build step: `npm run deploy` gates the deploy on typecheck + tests itself.
settings=(
  --git-repository-provider-type github
  --git-repository-provider-account-id "$owner_id"
  --git-repository-provider-account-name "$owner_name"
  --git-repository-repo-id "$repo_id"
  --git-repository-repo-name "$repo_name"
  --git-repository-branch "$branch"
  --production-settings-root-directory /worker
  --production-settings-build-command ""
  --production-settings-deploy-command "npm run deploy"
  --production-settings-build-token-uuid "$token"
  --production-settings-path-includes "worker/**"
  # Preview builds would run against the production D1/R2 bindings; GitHub CI covers PRs.
  --previews-enabled false
  --previews-base-config-root-directory /worker
  --previews-base-config-build-command ""
  --previews-base-config-deploy-command "npm run deploy"
  --previews-base-config-build-token-uuid "$token"
)
if cf builds workers get "$tag" >/dev/null 2>&1; then
  cf builds workers update "$tag" "${settings[@]}"
else
  cf builds workers create "$tag" "${settings[@]}"
fi

echo
echo "Workers Builds configured: pushes to $branch touching worker/ now test, migrate and deploy."
echo "Trigger one now with: cf builds create $tag --branch $branch"
