#!/bin/sh
# Generate deterministic SHA256SUMS for Titanward collectors and schema.
set -eu

REPO_ROOT="$(CDPATH='' cd -- "$(dirname -- "$0")/.." && pwd)"
cd "$REPO_ROOT"

sha256_file() {
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum "$1"
  elif command -v shasum >/dev/null 2>&1; then
    shasum -a 256 "$1"
  else
    echo "ERROR: neither sha256sum nor shasum found" >&2
    exit 1
  fi
}

{
  sha256_file "collectors/titanward-assess-modern.py"
  sha256_file "collectors/titanward-fix-diffs.py"
  sha256_file "collectors/titanward-assess-legacy.sh"
  sha256_file "action.yml"
  sha256_file "schema/titanward.assessment.v1.schema.json"
} > SHA256SUMS

cat SHA256SUMS
printf '\nOptional release signing commands:\n'
printf '  OpenSSH: ssh-keygen -Y sign -f ~/.ssh/titanward_release_ed25519 -n titanward-release SHA256SUMS\n'
printf '  OpenPGP: gpg --armor --detach-sign SHA256SUMS\n'
