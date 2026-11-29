#!/usr/bin/env bash
# Regenerate worker/test/fixtures/generated.json using the reference tools
# (ssh-keygen and nix), so the worker is tested for interop, not against itself.
#
# Keys are throwaway and only the public halves (plus a test-only nix signing key) are kept.
set -euo pipefail
source "$(dirname "$0")/lib/devshell.sh"

root="$(cd "$(dirname "$0")/.." && pwd)"
out="$root/worker/test/fixtures/generated.json"
tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT

origin="https://cache.test"
timestamp=1764400000
namespace="cf-nix-cache"

message() { # scope
  printf 'cf-nix-cache-auth-v1\norigin=%s\nscope=%s\ntimestamp=%s\nnonce=00112233445566778899aabbccddeeff\nhost=fixture' \
    "$origin" "$1" "$timestamp"
}

sshsig_entry() { # name keygen-args...
  local name="$1"
  shift
  ssh-keygen -q -N "" -C "$name" "$@" -f "$tmp/$name" >/dev/null
  message "read,push" >"$tmp/$name.msg"
  ssh-keygen -q -Y sign -n "$namespace" -f "$tmp/$name" "$tmp/$name.msg" >/dev/null
  ssh-keygen -q -Y sign -n "other-namespace" -f "$tmp/$name" -O hashalg=sha256 <"$tmp/$name.msg" >"$tmp/$name.other.sig"
  jq -n \
    --arg publicKey "$(cat "$tmp/$name.pub")" \
    --arg message "$(cat "$tmp/$name.msg")" \
    --arg signature "$(cat "$tmp/$name.msg.sig")" \
    --arg otherNamespace "$(cat "$tmp/$name.other.sig")" \
    --arg fingerprint "$(ssh-keygen -l -E sha256 -f "$tmp/$name.pub" | awk '{print $2}')" \
    '{publicKey: $publicKey, message: $message, signature: $signature,
      otherNamespaceSignature: $otherNamespace, fingerprint: $fingerprint}'
}

ed25519="$(sshsig_entry ed25519 -t ed25519)"
rsa="$(sshsig_entry rsa -t rsa -b 3072)"
ecdsa="$(sshsig_entry ecdsa -t ecdsa -b 256)"

nix key generate-secret --key-name test-cache-1 >"$tmp/nix.sec"
nix key convert-secret-to-public <"$tmp/nix.sec" >"$tmp/nix.pub"

# nix32 reference vectors from nix itself.
vectors="[]"
for input in "" "a" "cf-nix-cache" "The quick brown fox jumps over the lazy dog"; do
  hex="$(printf '%s' "$input" | sha256sum | cut -d' ' -f1)"
  nix32="$(nix hash convert --hash-algo sha256 --to nix32 "$hex")"
  sri="$(nix hash convert --hash-algo sha256 --to sri "$hex")"
  vectors="$(jq -c --arg hex "$hex" --arg nix32 "$nix32" --arg sri "$sri" '. + [{hex: $hex, nix32: $nix32, sri: $sri}]' <<<"$vectors")"
done

jq -n \
  --arg origin "$origin" \
  --argjson timestamp "$timestamp" \
  --argjson ed25519 "$ed25519" \
  --argjson rsa "$rsa" \
  --argjson ecdsa "$ecdsa" \
  --arg nixSecret "$(cat "$tmp/nix.sec")" \
  --arg nixPublic "$(cat "$tmp/nix.pub")" \
  --argjson nix32 "$vectors" \
  '{origin: $origin, timestamp: $timestamp,
    sshsig: {ed25519: $ed25519, rsa: $rsa, ecdsa: $ecdsa},
    nixKey: {secret: $nixSecret, public: $nixPublic},
    nix32: $nix32}' >"$out"

echo "wrote $out"
