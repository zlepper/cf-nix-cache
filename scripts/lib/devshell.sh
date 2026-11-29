# Re-run the calling script inside this repo's Nix dev shell (node, cargo, jq, ...),
# unless it is already running there. Source it before doing anything else:
#
#   source "$(dirname "$0")/lib/devshell.sh"
#
# The dev shell sets CF_NIX_CACHE_DEVSHELL=1, which also prevents re-exec loops.
if [ -z "${CF_NIX_CACHE_DEVSHELL:-}" ]; then
  _cf_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
  echo "==> entering the cf-nix-cache dev shell" >&2
  exec nix --extra-experimental-features "nix-command flakes" develop "$_cf_root" --command "$0" "$@"
fi
