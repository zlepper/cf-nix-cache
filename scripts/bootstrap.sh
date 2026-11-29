#!/usr/bin/env bash
# One-time setup of the Cloudflare side. Enters the repo's dev shell by itself and
# runs `wrangler login` (browser) if you are not logged in yet.
#
#   scripts/bootstrap.sh <github-user> <signing-key-name> [--backup-key FILE | --backup-op [--op-vault VAULT]]
#
# The signing key is backed up (to a 0600 file or a new 1Password item) before it is
# uploaded, so a failed backup aborts before the key only exists in Cloudflare.
#
# Creates the R2 bucket and D1 database, applies migrations, generates the cache's
# narinfo signing key and token secret, stores both as Worker secrets (never printed),
# deploys, and prints the NixOS configuration to use.
set -euo pipefail
source "$(dirname "$0")/lib/devshell.sh"

usage="usage: $0 <github-user> <signing-key-name, e.g. cache.example.com-1> [--backup-key FILE | --backup-op [--op-vault VAULT]]"
if [ $# -lt 2 ]; then
  echo "$usage" >&2
  exit 1
fi
github_user="$1"
key_name="$2"
shift 2
backup=""
backup_op=""
op_vault=()
while [ $# -gt 0 ]; do
  case "$1" in
    --backup-key) backup="${2:?--backup-key needs a file}"; shift 2 ;;
    --backup-op) backup_op=1; shift ;;
    --op-vault) op_vault=(--vault "${2:?--op-vault needs a vault}"); shift 2 ;;
    *) echo "$usage" >&2; exit 1 ;;
  esac
done

root="$(cd "$(dirname "$0")/.." && pwd)"
cd "$root/worker"
wrangler() { npx wrangler "$@"; }
toml="wrangler.toml"

echo "==> installing worker dependencies"
npm ci --silent

echo "==> Cloudflare login"
if ! wrangler whoami --json >/dev/null 2>&1; then
  wrangler login
fi

echo "==> R2 bucket"
wrangler r2 bucket create cf-nix-cache || echo "(bucket may already exist; continuing)"

echo "==> D1 database"
if grep -q '00000000-0000-0000-0000-000000000000' "$toml"; then
  out="$(wrangler d1 create cf-nix-cache --update-config=false)"
  id="$(grep -oE '[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}' <<<"$out" | head -1)"
  [ -n "$id" ] || { echo "$out"; echo "could not parse database id" >&2; exit 1; }
  sed -i "s/00000000-0000-0000-0000-000000000000/$id/" "$toml"
  echo "database_id = $id (written to $toml)"
fi

echo "==> configuring GITHUB_USER=$github_user"
sed -i "s/^GITHUB_USER = .*/GITHUB_USER = \"$github_user\"/" "$toml"

echo "==> secrets"
umask 077
secret_file="$(mktemp)"
trap 'rm -f "$secret_file"' EXIT
nix key generate-secret --key-name "$key_name" >"$secret_file"
public_key="$(nix key convert-secret-to-public <"$secret_file")"
if [ -n "$backup" ]; then
  cp "$secret_file" "$backup"
  echo "signing key backed up to $backup (mode 0600) - move it into your password manager"
fi
if [ -n "$backup_op" ]; then
  # The secret reaches op through a JSON template on stdin: never on argv or stdout.
  jq -n --rawfile secret "$secret_file" --arg title "cf-nix-cache signing key ($key_name)" --arg pub "$public_key" \
    '{title: $title, category: "PASSWORD", fields: [
       {id: "password", type: "CONCEALED", purpose: "PASSWORD", label: "password", value: ($secret | rtrimstr("\n"))},
       {id: "notesPlain", type: "STRING", purpose: "NOTES", label: "notesPlain",
        value: ("Nix binary cache narinfo signing key (nix key generate-secret format).\nPublic key: " + $pub)}]}' |
    op item create "${op_vault[@]}" --format json - | jq -r '"signing key backed up to 1Password item \(.title) (\(.id))"'
fi
wrangler secret put NIX_SIGNING_KEY <"$secret_file" >/dev/null
head -c 48 /dev/urandom | base64 -w0 | wrangler secret put TOKEN_SECRET >/dev/null

echo "==> testing, migrating and deploying"
npm run deploy

cat <<EOF

Done. Public key: $public_key

Commit worker/wrangler.toml (it now holds your database_id) so automatic builds deploy
the same configuration. To deploy on every push via Workers Builds: scripts/setup-builds.sh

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
