#!/usr/bin/env bash
# One-time setup of the Cloudflare side. Run from the repo root after `npx wrangler login`
# (inside `nix develop`, so node/nix/ssh-keygen are available).
#
#   scripts/bootstrap.sh <github-user> <signing-key-name> [--backup-key FILE]
#
# Creates the R2 bucket and D1 database, applies migrations, generates the cache's
# narinfo signing key and token secret, stores both as Worker secrets (never printed),
# deploys, and prints the NixOS configuration to use.
set -euo pipefail

if [ $# -lt 2 ]; then
  echo "usage: $0 <github-user> <signing-key-name, e.g. cache.example.com-1> [--backup-key FILE]" >&2
  exit 1
fi
github_user="$1"
key_name="$2"
backup=""
if [ "${3:-}" = "--backup-key" ]; then
  backup="${4:?--backup-key needs a file}"
fi

root="$(cd "$(dirname "$0")/.." && pwd)"
cd "$root/worker"
wrangler() { npx wrangler "$@"; }
toml="wrangler.toml"

echo "==> installing worker dependencies"
npm ci --silent

echo "==> R2 bucket"
wrangler r2 bucket create cf-nix-cache || echo "(bucket may already exist; continuing)"

echo "==> D1 database"
if grep -q '00000000-0000-0000-0000-000000000000' "$toml"; then
  out="$(wrangler d1 create cf-nix-cache)"
  id="$(grep -oE '[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}' <<<"$out" | head -1)"
  [ -n "$id" ] || { echo "$out"; echo "could not parse database id" >&2; exit 1; }
  sed -i "s/00000000-0000-0000-0000-000000000000/$id/" "$toml"
  echo "database_id = $id (written to $toml)"
fi
wrangler d1 migrations apply cf-nix-cache --remote

echo "==> configuring GITHUB_USER=$github_user"
sed -i "s/^GITHUB_USER = .*/GITHUB_USER = \"$github_user\"/" "$toml"

echo "==> secrets"
umask 077
secret_file="$(mktemp)"
trap 'rm -f "$secret_file"' EXIT
nix key generate-secret --key-name "$key_name" >"$secret_file"
public_key="$(nix key convert-secret-to-public <"$secret_file")"
wrangler secret put NIX_SIGNING_KEY <"$secret_file" >/dev/null
head -c 48 /dev/urandom | base64 -w0 | wrangler secret put TOKEN_SECRET >/dev/null
if [ -n "$backup" ]; then
  cp "$secret_file" "$backup"
  echo "signing key backed up to $backup (mode 0600) - move it into your password manager"
fi

echo "==> deploying"
wrangler deploy

cat <<EOF

Done. Public key: $public_key

NixOS (flake input "cf-nix-cache" pointing at this repo):

  imports = [ inputs.cf-nix-cache.nixosModules.default ];
  services.cf-nix-cache = {
    enable = true;
    url = "https://<your worker URL or custom domain>";
    publicKey = "$public_key";
    # autoPush.enable = true;         # push everything this machine builds
    # userTokenRefresh.enable = true; # keep a push token fresh via your SSH agent
  };

Then enroll each machine's host key once (from a machine with your GitHub SSH key):

  cf-nix-cache --url <url> keys add --role read --name <host> /etc/ssh/ssh_host_ed25519_key.pub
  # use --role push for machines with autoPush

EOF
