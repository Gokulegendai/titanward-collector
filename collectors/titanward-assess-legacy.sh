#!/bin/sh
# Titanward Zero-Secret Local Collector (POSIX /bin/sh — Legacy & Minimal Hosts)
# License: Apache-2.0
#
# Security Guarantees (Auditable by Inspection):
#   1. Pure POSIX /bin/sh — runs on minimal, container, BSD, macOS, and EOL Linux hosts.
#   2. ZERO outbound network calls (no curl, wget, nc, or remote connections).
#   3. ZERO privileged writes or system mutations (100% read-only).
#   4. ZERO secret files opened ("secret_files_opened": 0).
#   5. Fail-closed secret check aborts with exit code 42 if any secret pattern matches.

set -eu

COLLECTOR_NAME="titanward-assess-legacy-sh"
COLLECTOR_VERSION="1.0.0"
SCHEMA_ID="titanward.assessment.v1"
PROFILE="EU-Hybrid"
ANONYMIZE="false"
OUTPUT_FILE=""

usage() {
  cat <<'EOF'
Usage: titanward-assess-legacy.sh [--profile EU-Hybrid|NIST-Commercial|CNSA-2.0] [--anonymize] [-o FILE]
Offline, read-only, zero-secret POSIX collector emitting titanward.assessment.v1 JSON.
EOF
}

while [ "$#" -gt 0 ]; do
  case "$1" in
    --profile)
      shift
      [ "$#" -gt 0 ] || { echo "ERROR: --profile requires a value" >&2; exit 1; }
      case "$1" in
        EU-Hybrid|NIST-Commercial|CNSA-2.0) PROFILE="$1" ;;
        *) echo "ERROR: invalid profile: $1" >&2; exit 1 ;;
      esac
      ;;
    --anonymize)
      ANONYMIZE="true"
      ;;
    -o|--output)
      shift
      [ "$#" -gt 0 ] || { echo "ERROR: --output requires a file path" >&2; exit 1; }
      OUTPUT_FILE="$1"
      ;;
    -h|--help)
      usage
      exit 0
      ;;
    --version)
      printf '%s %s (%s)\n' "$COLLECTOR_NAME" "$COLLECTOR_VERSION" "$SCHEMA_ID"
      exit 0
      ;;
    *)
      echo "ERROR: unknown argument: $1" >&2
      exit 1
      ;;
  esac
  shift
done

json_escape() {
  printf '%s' "$1" | sed -e 's/\\/\\\\/g' -e 's/"/\\"/g' | tr '\000-\037' ' '
}

hash_string_12() {
  if command -v sha256sum >/dev/null 2>&1; then
    printf '%s' "$1" | sha256sum | awk '{print substr($1, 1, 12)}'
  elif command -v shasum >/dev/null 2>&1; then
    printf '%s' "$1" | shasum -a 256 | awk '{print substr($1, 1, 12)}'
  elif command -v openssl >/dev/null 2>&1; then
    printf '%s' "$1" | openssl dgst -sha256 | awk '{print substr($NF, 1, 12)}'
  else
    printf 'anon-host'
  fi
}

COLLECTED_AT="$(date -u '+%Y-%m-%dT%H:%M:%SZ' 2>/dev/null || printf '1970-01-01T00:00:00Z')"
SYS_NAME="$(uname -s 2>/dev/null || printf 'unknown')"
SYS_REL="$(uname -r 2>/dev/null || printf 'unknown')"
SYS_MACH="$(uname -m 2>/dev/null || printf 'unknown')"
RAW_HOST="$(uname -n 2>/dev/null || printf 'unknown')"

if [ "$ANONYMIZE" = "true" ]; then
  HOST_ID="host-$(hash_string_12 "$RAW_HOST")"
else
  HOST_ID="$RAW_HOST"
fi

DISTRO_ID=""
DISTRO_VER=""
if [ -r /etc/os-release ]; then
  DISTRO_ID="$(awk -F= '/^ID=/{gsub(/["'\'']/, "", $2); print tolower($2); exit}' /etc/os-release 2>/dev/null || true)"
  DISTRO_VER="$(awk -F= '/^VERSION_ID=/{gsub(/["'\'']/, "", $2); print $2; exit}' /etc/os-release 2>/dev/null || true)"
elif [ "$SYS_NAME" = "Darwin" ] && command -v sw_vers >/dev/null 2>&1; then
  DISTRO_ID="macos"
  DISTRO_VER="$(sw_vers -productVersion 2>/dev/null || true)"
fi

OPENSSL_VER=""
OPENSSL_MLKEM="false"
if command -v openssl >/dev/null 2>&1; then
  OPENSSL_VER="$(openssl version 2>/dev/null | head -n 1 || true)"
  if openssl list -kem-algorithms 2>/dev/null | grep -Eiq 'MLKEM|ML-KEM|KYBER|X25519MLKEM'; then
    OPENSSL_MLKEM="true"
  fi
fi

SSH_VER=""
SSH_PQC="false"
if command -v ssh >/dev/null 2>&1; then
  SSH_VER="$(ssh -V 2>&1 | head -n 1 || true)"
  if ssh -Q kex 2>/dev/null | grep -Eiq 'sntrup761|mlkem|ml-kem'; then
    SSH_PQC="true"
  fi
fi

SSHD_READABLE="false"
SSHD_FILES=0
SSHD_PW_AUTH=""
SSHD_ROOT_LOGIN=""
SSHD_KEX=""
if [ -r /etc/ssh/sshd_config ]; then
  SSHD_READABLE="true"
  SSHD_FILES=1
  SSHD_PW_AUTH="$(awk '!/^[[:space:]]*#/ && tolower($1)=="passwordauthentication"{print $2; exit}' /etc/ssh/sshd_config 2>/dev/null || true)"
  SSHD_ROOT_LOGIN="$(awk '!/^[[:space:]]*#/ && tolower($1)=="permitrootlogin"{print $2; exit}' /etc/ssh/sshd_config 2>/dev/null || true)"
  SSHD_KEX="$(awk '!/^[[:space:]]*#/ && tolower($1)=="kexalgorithms"{print $2; exit}' /etc/ssh/sshd_config 2>/dev/null || true)"
fi

json_nullable() {
  if [ -n "$1" ]; then
    printf '"%s"' "$(json_escape "$1")"
  else
    printf 'null'
  fi
}

# Build allowlisted sshd directives object safely
SSHD_DIR_JSON=""
append_kv() {
  if [ -n "$2" ]; then
    if [ -n "$SSHD_DIR_JSON" ]; then
      SSHD_DIR_JSON="$SSHD_DIR_JSON, "
    fi
    SSHD_DIR_JSON="$SSHD_DIR_JSON\"$1\": \"$(json_escape "$2")\""
  fi
}
append_kv "passwordauthentication" "$SSHD_PW_AUTH"
append_kv "permitrootlogin" "$SSHD_ROOT_LOGIN"
append_kv "kexalgorithms" "$SSHD_KEX"

PAYLOAD="$(cat <<EOF
{
  "schema": "$(json_escape "$SCHEMA_ID")",
  "collector": {
    "name": "$(json_escape "$COLLECTOR_NAME")",
    "version": "$(json_escape "$COLLECTOR_VERSION")",
    "mode": "offline_read_only",
    "network_calls_made": 0
  },
  "collected_at": "$(json_escape "$COLLECTED_AT")",
  "profile": "$(json_escape "$PROFILE")",
  "zero_secret_proof": {
    "retained": false,
    "secret_files_opened": 0,
    "secret_files_skipped": 0,
    "manifests_inspected": 0
  },
  "secret_files_opened": 0,
  "os": {
    "host_identifier": "$(json_escape "$HOST_ID")",
    "anonymized": $ANONYMIZE,
    "system": "$(json_escape "$SYS_NAME")",
    "release": "$(json_escape "$SYS_REL")",
    "machine": "$(json_escape "$SYS_MACH")",
    "python_version": null,
    "distro_id": $(json_nullable "$DISTRO_ID"),
    "distro_version": $(json_nullable "$DISTRO_VER"),
    "eol_status": "unknown"
  },
  "crypto_tooling": {
    "openssl_version": $(json_nullable "$OPENSSL_VER"),
    "openssl_pqc_kems_detected": [],
    "openssl_hybrid_mlkem_ready": $OPENSSL_MLKEM,
    "openssh_version": $(json_nullable "$SSH_VER"),
    "openssh_pqc_kex_supported": [],
    "openssh_pqc_ready": $SSH_PQC
  },
  "sshd": {
    "readable": $SSHD_READABLE,
    "files_checked": $SSHD_FILES,
    "directives": { $SSHD_DIR_JSON }
  },
  "project": {
    "scanned": false
  }
}
EOF
)"

# Fail-closed secret screen before emitting anything
if printf '%s\n' "$PAYLOAD" | grep -Eq 'BEGIN [A-Z0-9 ]*PRIVATE KEY|(AKIA|ASIA)[0-9A-Z]{16}|(ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}|(sk|rk)_live_[A-Za-z0-9]{16,}|eyJ[A-Za-z0-9_-]{10,}\.eyJ|://[^:@[:space:]]+:[^@[:space:]]+@'; then
  echo "ERROR: FAIL-CLOSED secret_detected. Output aborted; zero data written." >&2
  exit 42
fi

if [ -n "$OUTPUT_FILE" ]; then
  if [ -L "$OUTPUT_FILE" ]; then
    echo "ERROR: refusing to write through symbolic link: $OUTPUT_FILE" >&2
    exit 1
  fi
  umask 077
  printf '%s\n' "$PAYLOAD" > "$OUTPUT_FILE"
else
  printf '%s\n' "$PAYLOAD"
fi
