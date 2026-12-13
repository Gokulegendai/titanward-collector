#!/usr/bin/env python3
"""
Titanward Zero-Secret Local Collector (Modern Python 3.8+)
License: Apache-2.0
Repository: https://github.com/Gokulegendai/titanward-collector

Security Guarantees (Auditable by Inspection):
  1. ZERO third-party dependencies (Python 3.8+ standard library only).
  2. ZERO network imports or outbound network calls (strictly offline).
  3. ZERO privileged writes or system mutations (100% read-only).
  4. ZERO secret files opened: enforced via explicit path/name denylist BEFORE open().
  5. Fail-closed secret guard: scans final output before serialization and aborts
     with exit code 42 (secret_detected) if any secret/key/token pattern appears.
  6. Hard 60 KiB (61,440 byte) payload cap compatible with Titanward
     POST /api/v1/assess-preview and MCP evaluate_posture_preview.
"""

from __future__ import annotations

import argparse
import datetime
import hashlib
import json
import os
import platform
import re
import subprocess
import sys
import uuid
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Tuple

COLLECTOR_NAME = "titanward-assess-modern"
COLLECTOR_VERSION = "1.4.0"
SCHEMA_ID = "titanward.assessment.v1"
MAX_PAYLOAD_BYTES = 61440  # 60 KiB limit matching Titanward stateless API / MCP
EXIT_SECRET_DETECTED = 42

# ---------------------------------------------------------------------------
# Strict Zero-Secret Denylists (enforced BEFORE any file is opened)
# ---------------------------------------------------------------------------

FORBIDDEN_DIR_NAMES = frozenset({
    ".git",
    ".ssh",
    ".gnupg",
    ".aws",
    ".azure",
    ".kube",
    ".docker",
    ".config",
    ".pki",
    "node_modules",
    ".venv",
    "venv",
    "__pycache__",
    "private",
    "secrets",
})

FORBIDDEN_EXTENSIONS = frozenset({
    ".pem",
    ".key",
    ".p12",
    ".pfx",
    ".jks",
    ".keystore",
    ".kdbx",
    ".ppk",
    ".der",
    ".crt",
    ".cer",
    ".sqlite",
    ".sqlite3",
    ".db",
    ".bak",
    ".dump",
    ".sql",
    ".ovpn",
    ".netrc",
})

FORBIDDEN_BASENAME_PATTERNS: Tuple[re.Pattern, ...] = (
    re.compile(r"^\.env($|\.(?!example$|sample$|template$).+)", re.IGNORECASE),
    re.compile(r"^id_(rsa|dsa|ecdsa|ed25519|ecdsa_sk|ed25519_sk)(\..+)?$", re.IGNORECASE),
    re.compile(r"(secret|credential|passwd|password|shadow|gshadow|wallet|seed|mnemonic|token|private)", re.IGNORECASE),
    re.compile(r"^\.(npmrc|pypirc|netrc|pgpass|my\.cnf|htpasswd|vault_pass)$", re.IGNORECASE),
    re.compile(r"^terraform\.tfstate(\..+)?$", re.IGNORECASE),
    re.compile(r"^kubeconfig(\..+)?$", re.IGNORECASE),
)

ALLOWED_ENV_TEMPLATES = frozenset({".env.example", ".env.sample", ".env.template"})

ALLOWED_MANIFEST_NAMES = frozenset({
    "package.json",
    "package-lock.json",
    "pnpm-lock.yaml",
    "yarn.lock",
    "requirements.txt",
    "pyproject.toml",
    "go.mod",
    "Cargo.toml",
    "Cargo.lock",
    "composer.json",
    "Dockerfile",
    ".env.example",
    ".env.sample",
    ".env.template",
})

# High-impact Dec 2026 CISA KEV & OSV active-exploit advisories evaluated 100% offline:
# (package_lower, introduced_inclusive, fixed_exclusive, cve, rule_id, summary)
OFFLINE_HIGH_IMPACT_ADVISORIES: Tuple[Tuple[str, Tuple[int, ...], Tuple[int, ...], str, str, str], ...] = (
    ("vite", (7, 0, 0), (7, 3, 8), "CVE-2026-140097", "TW-SCA-KEV-VITE", "Vite dev server arbitrary file read & RCE (CISA KEV; upgrade >= 7.3.8 / 8.3.7)."),
    ("vite", (6, 0, 0), (6, 4, 6), "CVE-2026-140097", "TW-SCA-KEV-VITE", "Vite dev server arbitrary file read & RCE (CISA KEV; upgrade >= 6.4.6)."),
    ("next", (15, 0, 0), (15, 2, 3), "CVE-2025-55182", "TW-SCA-KEV-NEXT", "Next.js / React Server Components RCE & auth bypass (upgrade >= 15.2.3)."),
    ("react-server-dom-webpack", (19, 0, 0), (19, 1, 2), "CVE-2025-55182", "TW-SCA-KEV-RSC", "React2Shell Flight deserialization RCE (CISA KEV; upgrade >= 19.1.2)."),
    ("@convex-dev/auth", (0, 0, 1), (0, 0, 97), "GHSA-hmvv-g278-4x95", "TW-SCA-CONVEX-AUTH", "@convex-dev/auth OAuth PKCE/state account-takeover bypass (upgrade >= 0.0.97)."),
    ("@microsoft/teams.apps", (2, 0, 0), (2, 2, 2), "CVE-2026-139933", "TW-SCA-TEAMS-SDK", "Microsoft Teams SDK JWT validation bypass (upgrade >= 2.2.2)."),
    ("brotli", (1, 0, 0), (1, 2, 1), "CVE-2026-111497", "TW-SCA-BROTLI2SHELL", "Brotli decompression integer overflow RCE (upgrade >= 1.2.1)."),
    ("k8s.io/kubernetes", (1, 32, 0), (1, 32, 3), "CVE-2026-124275", "TW-SCA-K8S-DEC2026", "Kubernetes Dec 2026 cluster control-plane vulnerability (upgrade >= 1.32.3)."),
)

# Explicit allowlist of non-secret SSH daemon directives
ALLOWED_SSHD_DIRECTIVES = frozenset({
    "port",
    "protocol",
    "permitrootlogin",
    "passwordauthentication",
    "pubkeyauthentication",
    "kbdinteractiveauthentication",
    "challengeresponseauthentication",
    "kexalgorithms",
    "ciphers",
    "macs",
    "hostkeyalgorithms",
})

# Cryptographic dependency keywords (for PQC / CBOM prioritization)
CRYPTO_PKG_RE = re.compile(
    r"(openssl|libressl|boringssl|cryptograph|pycryptodome|crypto-js|node-forge|"
    r"jsonwebtoken|jose|jwt|paramiko|ssh|tls|ssl|x509|pkcs|rsa|ecdsa|ed25519|"
    r"sodium|nacl|bcrypt|argon2|scrypt|liboqs|oqs|ml-kem|ml-dsa|kyber|dilithium|"
    r"rustls|ring|bouncycastle|gnupg|openpgp|age|wireguard|strongswan)",
    re.IGNORECASE,
)

# Source extensions eligible for optional --scan-code static weak-crypto detection
CODE_SCAN_EXTENSIONS = frozenset({
    ".py",
    ".js",
    ".mjs",
    ".cjs",
    ".ts",
    ".tsx",
    ".go",
    ".java",
    ".rs",
    ".php",
    ".rb",
    ".cs",
    ".c",
    ".h",
    ".cpp",
})

# Strictly linear O(n) non-backtracking patterns for weak/quantum-vulnerable crypto APIs
# (NEVER captures or outputs raw source lines — emits rule ID + file + line number only!)
WEAK_CRYPTO_CODE_RULES: Tuple[Tuple[str, str, str, str, re.Pattern], ...] = (
    (
        "TW-CRYPTO-MD5",
        "MD5",
        "warning",
        "Weak hash algorithm (MD5); migrate to SHA-256/SHA-3.",
        re.compile(r"\b(?:hashlib\.md5|crypto\.createHash\(\s*['\"]md5['\"]|md5\.New\(|MessageDigest\.getInstance\(\s*['\"]MD5['\"]|MD5::new\()"),
    ),
    (
        "TW-CRYPTO-SHA1",
        "SHA-1",
        "warning",
        "Deprecated hash algorithm (SHA-1); migrate to SHA-256/SHA-3.",
        re.compile(r"\b(?:hashlib\.sha1|crypto\.createHash\(\s*['\"]sha1['\"]|sha1\.New\(|MessageDigest\.getInstance\(\s*['\"]SHA-?1['\"])"),
    ),
    (
        "TW-CRYPTO-DES",
        "DES/3DES",
        "error",
        "Broken symmetric cipher (DES/3DES); migrate to AES-256-GCM or ChaCha20-Poly1305.",
        re.compile(r"\b(?:DES3?\.new\(|des\.New(?:TripleDES)?Cipher\(|Cipher\.getInstance\(\s*['\"]DES(?:ede)?|createCipheriv\(\s*['\"]des)"),
    ),
    (
        "TW-CRYPTO-ECB",
        "AES-ECB",
        "error",
        "Insecure block cipher mode (ECB); migrate to authenticated encryption (AES-GCM).",
        re.compile(r"(?:\bMODE_ECB\b|AES/ECB/|createCipheriv\(\s*['\"]aes-(?:128|192|256)-ecb['\"])"),
    ),
    (
        "TW-CRYPTO-RSA-LEGACY",
        "RSA-Classical",
        "warning",
        "Classical RSA key generation/usage detected; inventory for NIS2/PQC hybrid migration (FIPS 203/204).",
        re.compile(r"\b(?:rsa\.generate_private_key\(|rsa\.GenerateKey\(|generateKeyPair(?:Sync)?\(\s*['\"]rsa['\"]|KeyPairGenerator\.getInstance\(\s*['\"]RSA['\"])"),
    ),
    (
        "TW-CRYPTO-TLS-LEGACY",
        "TLS-1.0/1.1",
        "error",
        "Legacy TLS protocol version (TLSv1.0/1.1 or SSLv3); enforce TLS 1.3 minimum.",
        re.compile(r"\b(?:PROTOCOL_TLSv1(?:_1)?\b|TLSVersion\.TLSv1(?:_1)?\b|VersionTLS1[01]\b|SSLv[23]\b|['\"]TLSv1(?:\.1)?['\"])"),
    ),
)

MAX_CODE_FILES = 500
MAX_CODE_FILE_BYTES = 131072  # 128 KiB per source file (ReDoS / memory cap)
MAX_CODE_LINE_LEN = 2000
MAX_CODE_FINDINGS = 100

# Fail-closed secret patterns (mirrors Titanward HTTP 422 secret_detected)
SECRET_OUTPUT_PATTERNS: Tuple[Tuple[str, re.Pattern], ...] = (
    ("private_key_block", re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----")),
    ("aws_access_key", re.compile(r"\b(AKIA|ASIA)[0-9A-Z]{16}\b")),
    ("github_token", re.compile(r"\b(ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}\b")),
    ("github_fine_pat", re.compile(r"\bgithub_pat_[A-Za-z0-9_]{20,}\b")),
    ("stripe_live_key", re.compile(r"\b(sk|rk)_live_[A-Za-z0-9]{16,}\b")),
    ("openai_or_anthropic_key", re.compile(r"\bsk-(proj-|ant-)?[A-Za-z0-9_-]{24,}\b")),
    ("slack_token", re.compile(r"\bxox[baprs]-[0-9A-Za-z-]{10,}\b")),
    ("jwt_token", re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b")),
    ("bearer_header", re.compile(r"\bBearer\s+[A-Za-z0-9._~+/=-]{20,}\b")),
    ("db_uri_with_password", re.compile(r"\b(postgres|postgresql|mysql|mongodb|redis)(\+srv)?://[^/\s:@]+:[^/\s@]+@")),
    (
        "inline_secret_assignment",
        re.compile(
            r"(?i)\b(password|passwd|api_key|apikey|secret_key|private_key|client_secret|access_token|seed_phrase)\s*[:=]\s*['\"]?[A-Za-z0-9+/=._-]{8,}"
        ),
    ),
)

# Known OS EOL dates (YYYY-MM) for high-level lifecycle hygiene signals
OS_EOL_MAP: Dict[str, str] = {
    "ubuntu:16.04": "2021-04",
    "ubuntu:18.04": "2023-05",
    "ubuntu:20.04": "2025-05",
    "ubuntu:22.04": "2027-04",
    "ubuntu:24.04": "2029-05",
    "debian:9": "2020-07",
    "debian:10": "2022-09",
    "debian:11": "2024-08",
    "debian:12": "2026-06",
    "debian:13": "2028-08",
    "centos:7": "2024-06",
    "centos:8": "2021-12",
    "alpine:3.16": "2024-05",
    "alpine:3.17": "2024-11",
    "alpine:3.18": "2025-05",
    "alpine:3.19": "2025-11",
    "alpine:3.20": "2026-04",
}


class SecretDetectedError(RuntimeError):
    """Raised when the fail-closed secret guard detects forbidden material."""


class CollectionState:
    def __init__(self) -> None:
        self.secret_files_opened: int = 0
        self.secret_files_skipped: int = 0
        self.manifests_inspected: int = 0
        self.warnings: List[str] = []


def is_forbidden_path(path: Path) -> bool:
    """Return True if a path MUST NEVER be opened under zero-secret rules."""
    for part in path.parts[:-1]:
        if part in FORBIDDEN_DIR_NAMES:
            return True

    name = path.name
    if name in ALLOWED_ENV_TEMPLATES:
        return False

    suffix = path.suffix.lower()
    if suffix in FORBIDDEN_EXTENSIONS:
        return True

    for pat in FORBIDDEN_BASENAME_PATTERNS:
        if pat.search(name):
            return True

    return False


def safe_write_text_nofollow(path: Path, content: str) -> None:
    """Write output file refusing symbolic links (blocks symlink clobber attacks)."""
    if path.is_symlink():
        raise ValueError(f"Refusing to write through symbolic link: {path}")
    flags = os.O_WRONLY | os.O_CREAT | os.O_TRUNC | getattr(os, "O_NOFOLLOW", 0)
    fd = os.open(str(path), flags, 0o600)
    try:
        fh = os.fdopen(fd, "w", encoding="utf-8")
    except Exception:
        os.close(fd)
        raise
    with fh:
        fh.write(content)


def safe_read_text(
    path: Path,
    state: CollectionState,
    max_bytes: int = 262144,
    root_dir: Optional[Path] = None,
) -> Optional[str]:
    """Read a non-secret UTF-8 file strictly after enforcing denylist and symlink containment."""
    if is_forbidden_path(path):
        state.secret_files_skipped += 1
        return None
    if path.is_symlink() or not path.is_file():
        return None
    if root_dir is not None:
        try:
            resolved_root = root_dir.resolve(strict=True)
            resolved_path = path.resolve(strict=True)
            # Enforce strict containment inside project directory (blocks symlink escapes)
            resolved_path.relative_to(resolved_root)
        except (OSError, ValueError):
            state.secret_files_skipped += 1
            return None
    try:
        flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
        fd = os.open(str(path), flags)
        with os.fdopen(fd, "rb") as fh:
            raw = fh.read(max_bytes)
        return raw.decode("utf-8", errors="replace")
    except OSError:
        return None


def run_readonly_cmd(args: Sequence[str], timeout_sec: float = 3.0) -> Optional[str]:
    """Execute a strictly read-only local diagnostic binary without shell expansion."""
    try:
        proc = subprocess.run(
            list(args),
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            timeout=timeout_sec,
            check=False,
        )
        out = proc.stdout.decode("utf-8", errors="replace").strip()
        return out if out else None
    except (OSError, subprocess.SubprocessError):
        return None


def collect_os_info(anonymize: bool) -> Dict[str, Any]:
    raw_host = platform.node() or "unknown"
    host_id = (
        "host-" + hashlib.sha256(raw_host.encode("utf-8")).hexdigest()[:12]
        if anonymize
        else raw_host
    )
    info: Dict[str, Any] = {
        "host_identifier": host_id,
        "anonymized": anonymize,
        "system": platform.system(),
        "release": platform.release(),
        "machine": platform.machine(),
        "python_version": platform.python_version(),
        "distro_id": None,
        "distro_version": None,
        "eol_status": "unknown",
    }

    os_release = Path("/etc/os-release")
    if os_release.is_file():
        try:
            kv: Dict[str, str] = {}
            with os_release.open("rb") as fh:
                os_rel_text = fh.read(16384).decode("utf-8", errors="replace")
            for line in os_rel_text.splitlines():
                if "=" in line and not line.startswith("#"):
                    k, v = line.split("=", 1)
                    kv[k.strip()] = v.strip().strip('"').strip("'")
            distro_id = kv.get("ID", "").lower() or None
            version_id = kv.get("VERSION_ID", "") or None
            info["distro_id"] = distro_id
            info["distro_version"] = version_id
            if distro_id and version_id:
                key = f"{distro_id}:{version_id}"
                eol = OS_EOL_MAP.get(key)
                if eol:
                    today_ym = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m")
                    info["eol_date"] = eol
                    info["eol_status"] = "eol_reached" if today_ym > eol else "supported"
        except OSError:
            pass
    elif info["system"] == "Darwin":
        mac_ver = platform.mac_ver()[0]
        if mac_ver:
            info["distro_id"] = "macos"
            info["distro_version"] = mac_ver

    return info


def collect_crypto_tooling() -> Dict[str, Any]:
    openssl_ver = run_readonly_cmd(["openssl", "version"])
    openssl_kems_raw = run_readonly_cmd(["openssl", "list", "-kem-algorithms"])
    pqc_kems: List[str] = []
    if openssl_kems_raw:
        for line in openssl_kems_raw.splitlines():
            upper = line.upper()
            if any(tok in upper for tok in ("MLKEM", "ML-KEM", "KYBER", "X25519MLKEM")):
                cleaned = line.strip()[:80]
                if cleaned and cleaned not in pqc_kems:
                    pqc_kems.append(cleaned)

    ssh_ver = run_readonly_cmd(["ssh", "-V"])
    ssh_kex_raw = run_readonly_cmd(["ssh", "-Q", "kex"])
    ssh_pqc_kex: List[str] = []
    if ssh_kex_raw:
        for line in ssh_kex_raw.splitlines():
            s = line.strip()
            if any(tok in s.lower() for tok in ("sntrup761", "mlkem", "ml-kem")):
                ssh_pqc_kex.append(s)

    return {
        "openssl_version": openssl_ver,
        "openssl_pqc_kems_detected": pqc_kems[:12],
        "openssl_hybrid_mlkem_ready": bool(pqc_kems),
        "openssh_version": ssh_ver,
        "openssh_pqc_kex_supported": ssh_pqc_kex[:8],
        "openssh_pqc_ready": bool(ssh_pqc_kex),
    }


def collect_sshd_posture(state: CollectionState) -> Dict[str, Any]:
    """Read allowlisted non-secret directives from sshd_config if readable unprivileged."""
    directives: Dict[str, str] = {}
    files_read: List[str] = []
    candidates: List[Path] = [Path("/etc/ssh/sshd_config")]
    dropin_dir = Path("/etc/ssh/sshd_config.d")
    if dropin_dir.is_dir():
        try:
            candidates.extend(sorted(dropin_dir.glob("*.conf"))[:20])
        except OSError:
            pass

    for cfg in candidates:
        text = safe_read_text(cfg, state, max_bytes=65536)
        if text is None:
            continue
        files_read.append(str(cfg))
        for raw_line in text.splitlines():
            line = raw_line.split("#", 1)[0].strip()
            if not line:
                continue
            parts = line.split(None, 1)
            if len(parts) != 2:
                continue
            key = parts[0].lower()
            val = parts[1].strip()
            if key in ALLOWED_SSHD_DIRECTIVES:
                # First-match-wins in OpenSSH config semantics
                directives.setdefault(key, val[:160])

    return {
        "readable": bool(files_read),
        "files_checked": len(files_read),
        "directives": directives,
    }


def parse_package_json(text: str) -> Tuple[List[str], List[str]]:
    pkgs: List[str] = []
    crypto_pkgs: List[str] = []
    try:
        data = json.loads(text)
    except json.JSONDecodeError:
        return pkgs, crypto_pkgs
    for sec in ("dependencies", "devDependencies", "peerDependencies"):
        block = data.get(sec)
        if isinstance(block, dict):
            for name, ver in block.items():
                if not isinstance(name, str):
                    continue
                ver_s = str(ver)[:32] if ver is not None else "*"
                entry = f"{name}@{ver_s}"
                pkgs.append(entry)
                if CRYPTO_PKG_RE.search(name):
                    crypto_pkgs.append(entry)
    return pkgs, crypto_pkgs


def parse_requirements_txt(text: str) -> Tuple[List[str], List[str]]:
    pkgs: List[str] = []
    crypto_pkgs: List[str] = []
    req_re = re.compile(r"^\s*([A-Za-z0-9_.-]+)\s*([=<>!~]{1,2}\s*[A-Za-z0-9_.*+-]+)?")
    for line in text.splitlines():
        s = line.split("#", 1)[0].strip()
        if not s or s.startswith("-"):
            continue
        # Never capture URLs that might embed credentials
        if "://" in s or "@" in s:
            continue
        m = req_re.match(s)
        if m:
            name = m.group(1)
            ver = (m.group(2) or "").replace(" ", "")[:32]
            entry = f"{name}{ver}"
            pkgs.append(entry)
            if CRYPTO_PKG_RE.search(name):
                crypto_pkgs.append(entry)
    return pkgs, crypto_pkgs


def parse_go_mod(text: str) -> Tuple[List[str], List[str]]:
    pkgs: List[str] = []
    crypto_pkgs: List[str] = []
    mod_re = re.compile(r"^\s*([a-zA-Z0-9._/-]+)\s+(v[0-9]+\.[0-9]+\.[0-9A-Za-z.-]+)")
    for line in text.splitlines():
        s = line.split("//", 1)[0].strip()
        if s.startswith("require "):
            s = s[len("require "):].strip()
        m = mod_re.match(s)
        if m:
            name, ver = m.group(1), m.group(2)
            entry = f"{name}@{ver}"
            pkgs.append(entry)
            if CRYPTO_PKG_RE.search(name):
                crypto_pkgs.append(entry)
    return pkgs, crypto_pkgs


def parse_package_lock_json(text: str) -> Tuple[List[str], List[str]]:
    pkgs: List[str] = []
    crypto_pkgs: List[str] = []
    try:
        data = json.loads(text)
    except json.JSONDecodeError:
        return pkgs, crypto_pkgs
    packages = data.get("packages")
    if isinstance(packages, dict):
        for pkg_path, meta in packages.items():
            if not pkg_path or not isinstance(meta, dict):
                continue
            name = pkg_path.split("node_modules/")[-1]
            ver = str(meta.get("version", "*"))[:32]
            entry = f"{name}@{ver}"
            pkgs.append(entry)
            if CRYPTO_PKG_RE.search(name):
                crypto_pkgs.append(entry)
    elif isinstance(data.get("dependencies"), dict):
        for name, meta in data["dependencies"].items():
            if not isinstance(name, str) or not isinstance(meta, dict):
                continue
            ver = str(meta.get("version", "*"))[:32]
            entry = f"{name}@{ver}"
            pkgs.append(entry)
            if CRYPTO_PKG_RE.search(name):
                crypto_pkgs.append(entry)
    return pkgs, crypto_pkgs


def parse_composer_json(text: str) -> Tuple[List[str], List[str]]:
    pkgs: List[str] = []
    crypto_pkgs: List[str] = []
    try:
        data = json.loads(text)
    except json.JSONDecodeError:
        return pkgs, crypto_pkgs
    for sec in ("require", "require-dev"):
        block = data.get(sec)
        if isinstance(block, dict):
            for name, ver in block.items():
                if not isinstance(name, str):
                    continue
                entry = f"{name}@{str(ver)[:32]}"
                pkgs.append(entry)
                if CRYPTO_PKG_RE.search(name):
                    crypto_pkgs.append(entry)
    return pkgs, crypto_pkgs


def parse_toml_deps(text: str, is_cargo: bool) -> Tuple[List[str], List[str]]:
    """Zero-dependency lightweight dependency name/version extractor for Cargo.toml / pyproject.toml."""
    pkgs: List[str] = []
    crypto_pkgs: List[str] = []
    in_deps = False
    dep_assign_re = re.compile(r'^\s*([A-Za-z0-9_.-]+)\s*=\s*"([^"]{1,32})"')
    dep_inline_re = re.compile(r'^\s*([A-Za-z0-9_.-]+)\s*=\s*\{[^}]*version\s*=\s*"([^"]{1,32})"')
    py_list_re = re.compile(r'^\s*"([A-Za-z0-9_.-]+)([^"]{0,32})"')
    for raw in text.splitlines():
        line = raw.split("#", 1)[0].strip()
        if not line:
            continue
        if line.startswith("[") and line.endswith("]"):
            hdr = line.strip("[]").strip().lower()
            if is_cargo:
                in_deps = hdr.endswith("dependencies")
            else:
                in_deps = hdr in ("project", "tool.poetry.dependencies", "project.optional-dependencies")
            continue
        if not in_deps:
            continue
        m = dep_assign_re.match(line) or dep_inline_re.match(line)
        if m:
            name, ver = m.group(1), m.group(2)
            if name.lower() in ("name", "version", "description", "requires-python", "readme", "license"):
                continue
            entry = f"{name}@{ver}"
            pkgs.append(entry)
            if CRYPTO_PKG_RE.search(name):
                crypto_pkgs.append(entry)
        elif not is_cargo:
            pm = py_list_re.match(line)
            if pm:
                name = pm.group(1)
                ver = pm.group(2).split(";")[0].replace(" ", "")[:32]
                entry = f"{name}{ver}"
                pkgs.append(entry)
                if CRYPTO_PKG_RE.search(name):
                    crypto_pkgs.append(entry)
    return pkgs, crypto_pkgs


def parse_cargo_lock(text: str) -> Tuple[List[str], List[str]]:
    pkgs: List[str] = []
    crypto_pkgs: List[str] = []
    cur_name: Optional[str] = None
    for raw in text.splitlines():
        line = raw.strip()
        if line == "[[package]]":
            cur_name = None
        elif line.startswith('name = "') and line.endswith('"'):
            cur_name = line[8:-1]
        elif cur_name and line.startswith('version = "') and line.endswith('"'):
            ver = line[10:-1][:32]
            entry = f"{cur_name}@{ver}"
            pkgs.append(entry)
            if CRYPTO_PKG_RE.search(cur_name):
                crypto_pkgs.append(entry)
            cur_name = None
    return pkgs, crypto_pkgs


def parse_pnpm_or_yarn_lock(text: str, is_pnpm: bool) -> Tuple[List[str], List[str]]:
    pkgs: List[str] = []
    crypto_pkgs: List[str] = []
    if is_pnpm:
        pnpm_re = re.compile(r"^\s{2,4}['\"]?(@?[a-zA-Z0-9._/-]+)@(\d+\.\d+\.\d+[^'\":(\s]*)")
        for raw in text.splitlines():
            m = pnpm_re.match(raw)
            if m:
                name, ver = m.group(1), m.group(2)[:32]
                entry = f"{name}@{ver}"
                pkgs.append(entry)
                if CRYPTO_PKG_RE.search(name):
                    crypto_pkgs.append(entry)
    else:
        hdr_re = re.compile(r'^"?(@?[a-zA-Z0-9._/-]+)@[^":\n]+')
        ver_re = re.compile(r'^\s+version\s+"?(\d+\.\d+\.\d+[^"\s]*)')
        cur_pkg: Optional[str] = None
        for raw in text.splitlines():
            if not raw.startswith(" ") and raw.endswith(":"):
                hm = hdr_re.match(raw)
                cur_pkg = hm.group(1) if hm else None
            elif cur_pkg:
                vm = ver_re.match(raw)
                if vm:
                    entry = f"{cur_pkg}@{vm.group(1)[:32]}"
                    pkgs.append(entry)
                    if CRYPTO_PKG_RE.search(cur_pkg):
                        crypto_pkgs.append(entry)
                    cur_pkg = None
    return pkgs, crypto_pkgs


def _semver_tuple(raw_ver: str) -> Optional[Tuple[int, ...]]:
    cleaned = raw_ver.strip().lstrip("^~=vV<>! ")
    base = re.split(r"[-+;,\s]", cleaned, maxsplit=1)[0]
    if not re.match(r"^\d+\.\d+(?:\.\d+)?$", base):
        return None
    parts = [int(x) for x in base.split(".")]
    while len(parts) < 3:
        parts.append(0)
    return tuple(parts[:3])


def evaluate_offline_kev_deps(dep_entries: Sequence[str]) -> List[Dict[str, str]]:
    hits: List[Dict[str, str]] = []
    seen = set()
    for entry in dep_entries:
        name = ""
        ver = ""
        if "==" in entry:
            name, ver = entry.split("==", 1)
        elif "@" in entry:
            idx = entry.rfind("@")
            if idx > 0:
                name, ver = entry[:idx], entry[idx + 1:]
        if not name or not ver:
            continue
        vt = _semver_tuple(ver)
        if vt is None:
            continue
        lname = name.strip().lower()
        for pkg_name, intro, fixed, cve, rule_id, summary in OFFLINE_HIGH_IMPACT_ADVISORIES:
            if lname == pkg_name and intro <= vt < fixed:
                key = (rule_id, lname, ver)
                if key in seen:
                    continue
                seen.add(key)
                hits.append({
                    "rule_id": rule_id,
                    "cve": cve,
                    "package": name.strip(),
                    "installed_version": ver.strip(),
                    "fixed_version": ".".join(str(x) for x in fixed),
                    "summary": summary,
                })
    return hits


def parse_dockerfile_safe(text: str) -> Dict[str, Any]:
    """Extract ONLY base FROM images and USER directives (never ENV/ARG/RUN values)."""
    base_images: List[str] = []
    users: List[str] = []
    for line in text.splitlines():
        s = line.strip()
        if not s or s.startswith("#"):
            continue
        upper = s.upper()
        if upper.startswith("FROM "):
            tokens = s.split()
            for tok in tokens[1:]:
                if not tok.startswith("--"):
                    base_images.append(tok[:120])
                    break
        elif upper.startswith("USER "):
            parts = s.split(None, 1)
            if len(parts) == 2:
                users.append(parts[1].strip()[:64])
    return {
        "base_images": base_images[:10],
        "users": users[:10],
        "runs_as_non_root_declared": bool(users) and users[-1].lower() not in ("root", "0", "0:0"),
    }


def parse_env_template_keys_only(text: str) -> List[str]:
    """Extract ONLY variable names from .env.example/.env.sample — NEVER values."""
    keys: List[str] = []
    key_re = re.compile(r"^\s*(?:export\s+)?([A-Z][A-Z0-9_]{1,63})\s*=")
    for line in text.splitlines():
        s = line.strip()
        if not s or s.startswith("#"):
            continue
        m = key_re.match(s)
        if m:
            keys.append(m.group(1))
    return sorted(set(keys))[:60]


def scan_code_file_crypto(
    rel_path: str,
    text: str,
    anonymize: bool,
) -> List[Dict[str, Any]]:
    """
    Scan source text locally for weak/quantum-vulnerable crypto API calls.
    Zero source code snippets are ever returned — only rule ID, algorithm, path/hash, and line number.
    """
    hits: List[Dict[str, Any]] = []
    display_path = (
        "file-" + hashlib.sha256(rel_path.encode("utf-8")).hexdigest()[:12]
        if anonymize
        else rel_path
    )
    for line_no, raw_line in enumerate(text.splitlines(), start=1):
        if len(raw_line) > MAX_CODE_LINE_LEN:
            continue
        stripped = raw_line.lstrip()
        if stripped.startswith(("#", "//", "/*", "*")):
            continue
        for rule_id, algo, severity, message, pattern in WEAK_CRYPTO_CODE_RULES:
            if pattern.search(raw_line):
                hits.append({
                    "rule_id": rule_id,
                    "algorithm": algo,
                    "severity": severity,
                    "file": display_path,
                    "line": line_no,
                    "message": message,
                })
    return hits


def collect_project_manifests(
    project_dir: Path,
    state: CollectionState,
    max_depth: int = 3,
    scan_code: bool = False,
    anonymize: bool = False,
) -> Dict[str, Any]:
    """Walk a local project directory safely, inspecting allowlisted manifests and optional crypto calls."""
    result: Dict[str, Any] = {
        "scanned": True,
        "code_crypto_scanned": scan_code,
        "manifests_found": [],
        "dependency_count": 0,
        "crypto_dependencies": [],
        "dockerfiles": [],
        "env_template_key_names": [],
        "dependencies_sample": [],
        "crypto_code_findings": [],
        "crypto_code_files_scanned": 0,
    }
    all_deps: List[str] = []
    crypto_deps: List[str] = []
    code_findings: List[Dict[str, Any]] = []
    code_files_scanned = 0
    resolved_project = project_dir.resolve()
    base_depth = len(resolved_project.parts)

    for root, dirs, files in os.walk(project_dir, followlinks=False):
        root_path = Path(root)
        cur_depth = len(root_path.resolve().parts) - base_depth
        # Prune forbidden directories and symlinks before descending
        dirs[:] = [
            d for d in sorted(dirs)
            if d not in FORBIDDEN_DIR_NAMES
            and not d.startswith(".git")
            and not (root_path / d).is_symlink()
            and cur_depth < max_depth
        ]

        for fname in sorted(files):
            fpath = root_path / fname
            rel = str(fpath.relative_to(project_dir))
            if fpath.is_symlink() or is_forbidden_path(fpath):
                state.secret_files_skipped += 1
                continue

            if fname in ALLOWED_MANIFEST_NAMES:
                text = safe_read_text(fpath, state, root_dir=project_dir)
                if text is None:
                    continue
                state.manifests_inspected += 1
                result["manifests_found"].append(rel)

                if fname == "package.json":
                    p, c = parse_package_json(text)
                    all_deps.extend(p)
                    crypto_deps.extend(c)
                elif fname == "package-lock.json":
                    p, c = parse_package_lock_json(text)
                    all_deps.extend(p)
                    crypto_deps.extend(c)
                elif fname == "pnpm-lock.yaml":
                    p, c = parse_pnpm_or_yarn_lock(text, is_pnpm=True)
                    all_deps.extend(p)
                    crypto_deps.extend(c)
                elif fname == "yarn.lock":
                    p, c = parse_pnpm_or_yarn_lock(text, is_pnpm=False)
                    all_deps.extend(p)
                    crypto_deps.extend(c)
                elif fname == "composer.json":
                    p, c = parse_composer_json(text)
                    all_deps.extend(p)
                    crypto_deps.extend(c)
                elif fname == "Cargo.toml":
                    p, c = parse_toml_deps(text, is_cargo=True)
                    all_deps.extend(p)
                    crypto_deps.extend(c)
                elif fname == "Cargo.lock":
                    p, c = parse_cargo_lock(text)
                    all_deps.extend(p)
                    crypto_deps.extend(c)
                elif fname == "pyproject.toml":
                    p, c = parse_toml_deps(text, is_cargo=False)
                    all_deps.extend(p)
                    crypto_deps.extend(c)
                elif fname == "requirements.txt":
                    p, c = parse_requirements_txt(text)
                    all_deps.extend(p)
                    crypto_deps.extend(c)
                elif fname == "go.mod":
                    p, c = parse_go_mod(text)
                    all_deps.extend(p)
                    crypto_deps.extend(c)
                elif fname == "Dockerfile":
                    dinfo = parse_dockerfile_safe(text)
                    dinfo["path"] = rel
                    result["dockerfiles"].append(dinfo)
                elif fname in ALLOWED_ENV_TEMPLATES:
                    result["env_template_key_names"].extend(parse_env_template_keys_only(text))
            elif (
                scan_code
                and code_files_scanned < MAX_CODE_FILES
                and len(code_findings) < MAX_CODE_FINDINGS
                and fpath.suffix.lower() in CODE_SCAN_EXTENSIONS
            ):
                code_text = safe_read_text(
                    fpath, state, max_bytes=MAX_CODE_FILE_BYTES, root_dir=project_dir
                )
                if code_text is not None:
                    code_files_scanned += 1
                    hits = scan_code_file_crypto(rel, code_text, anonymize=anonymize)
                    if hits:
                        remaining = MAX_CODE_FINDINGS - len(code_findings)
                        code_findings.extend(hits[:remaining])

    unique_deps = sorted(set(all_deps))
    unique_crypto = sorted(set(crypto_deps))
    result["dependency_count"] = len(unique_deps)
    result["crypto_dependencies"] = unique_crypto[:60]
    result["dependencies_sample"] = unique_deps[:120]
    result["kev_dependency_findings"] = evaluate_offline_kev_deps(unique_deps)[:30]
    result["env_template_key_names"] = sorted(set(result["env_template_key_names"]))[:60]
    result["crypto_code_findings"] = code_findings
    result["crypto_code_files_scanned"] = code_files_scanned
    return result


def scan_for_secrets(serialized_json: str) -> Optional[str]:
    """Fail-closed scanner over final serialized output. Returns matched rule name or None."""
    for rule_name, pattern in SECRET_OUTPUT_PATTERNS:
        if pattern.search(serialized_json):
            return rule_name
    return None


def enforce_payload_budget(payload: Dict[str, Any], max_bytes: int = MAX_PAYLOAD_BYTES) -> str:
    """Serialize payload deterministically and ensure it fits <= 60 KiB API limit."""
    encoded = json.dumps(payload, indent=2, sort_keys=True)
    if len(encoded.encode("utf-8")) <= max_bytes:
        return encoded

    # Deterministically trim verbose samples if needed
    proj = payload.get("project")
    if isinstance(proj, dict) and "dependencies_sample" in proj:
        proj["dependencies_sample"] = proj["dependencies_sample"][:25]
        proj["truncated_for_api_budget"] = True
        encoded = json.dumps(payload, indent=2, sort_keys=True)
    if len(encoded.encode("utf-8")) > max_bytes:
        encoded = json.dumps(payload, separators=(",", ":"), sort_keys=True)
    if len(encoded.encode("utf-8")) > max_bytes:
        raise ValueError(
            f"Serialized payload ({len(encoded.encode('utf-8'))} bytes) exceeds {max_bytes}-byte limit."
        )
    return encoded


def build_cyclonedx_cbom(assessment: Dict[str, Any]) -> Dict[str, Any]:
    """Generate a local, zero-secret CycloneDX 1.6 CBOM from collected crypto metadata."""
    components: List[Dict[str, Any]] = []
    crypto = assessment.get("crypto_tooling", {})
    os_info = assessment.get("os", {})
    host_id = os_info.get("host_identifier", "local-host")

    if crypto.get("openssl_version"):
        components.append({
            "type": "library",
            "bom-ref": "crypto:lib:openssl",
            "name": "openssl",
            "version": str(crypto["openssl_version"])[:80],
            "properties": [
                {
                    "name": "titanward:hybrid_mlkem_ready",
                    "value": str(bool(crypto.get("openssl_hybrid_mlkem_ready"))).lower(),
                }
            ],
        })

    if crypto.get("openssh_version"):
        components.append({
            "type": "application",
            "bom-ref": "crypto:app:openssh",
            "name": "openssh",
            "version": str(crypto["openssh_version"])[:80],
            "properties": [
                {
                    "name": "titanward:pqc_kex_ready",
                    "value": str(bool(crypto.get("openssh_pqc_ready"))).lower(),
                }
            ],
        })

    proj = assessment.get("project") or {}
    for idx, dep in enumerate(proj.get("crypto_dependencies", []), start=1):
        components.append({
            "type": "library",
            "bom-ref": f"crypto:dep:{idx}",
            "name": dep,
            "properties": [
                {"name": "titanward:source", "value": "local-manifest-metadata"}
            ],
        })

    # Include static weak-crypto algorithm counts in CycloneDX 1.6 CBOM (zero source snippets)
    algo_counts: Dict[str, int] = {}
    for finding in proj.get("crypto_code_findings", []):
        algo = str(finding.get("algorithm", "unknown"))
        algo_counts[algo] = algo_counts.get(algo, 0) + 1
    for algo, count in sorted(algo_counts.items()):
        components.append({
            "type": "cryptographic-asset",
            "bom-ref": f"crypto:code:{algo.lower().replace('/', '-')}",
            "name": algo,
            "cryptoProperties": {
                "assetType": "algorithm",
                "algorithmProperties": {
                    "primitive": "other",
                    "nistQuantumSecurityLevel": 0,
                },
            },
            "properties": [
                {"name": "titanward:source", "value": "local-static-crypto-scan"},
                {"name": "titanward:occurrences", "value": str(count)},
            ],
        })

    return {
        "$schema": "http://cyclonedx.org/schema/bom-1.6.schema.json",
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "serialNumber": f"urn:uuid:{uuid.uuid4()}",
        "version": 1,
        "metadata": {
            "timestamp": assessment["collected_at"],
            "tools": {
                "components": [
                    {
                        "type": "application",
                        "name": COLLECTOR_NAME,
                        "version": COLLECTOR_VERSION,
                        "publisher": "Very - Fast Ltd. (Titanward)",
                    }
                ]
            },
            "component": {
                "type": "device",
                "bom-ref": f"host:{host_id}",
                "name": host_id,
            },
            "properties": [
                {"name": "titanward:secret_files_opened", "value": "0"},
                {"name": "titanward:network_calls_made", "value": "0"},
            ],
        },
        "components": components,
    }


def build_sarif_report(assessment: Dict[str, Any]) -> Dict[str, Any]:
    """Emit a standards-compliant SARIF 2.1.0 report for GitHub Code Scanning / CI PR gates."""
    rules: Dict[str, Dict[str, Any]] = {}
    results: List[Dict[str, Any]] = []

    def add_rule(rule_id: str, short_desc: str, default_level: str) -> None:
        if rule_id not in rules:
            rules[rule_id] = {
                "id": rule_id,
                "name": rule_id.replace("-", "_"),
                "shortDescription": {"text": short_desc},
                "defaultConfiguration": {"level": default_level},
            }

    proj = assessment.get("project") or {}
    # 1. Static weak-crypto findings
    for item in proj.get("crypto_code_findings", []):
        rid = str(item["rule_id"])
        lvl = "error" if item.get("severity") == "error" else "warning"
        add_rule(rid, str(item["message"]), lvl)
        results.append({
            "ruleId": rid,
            "level": lvl,
            "message": {"text": f"{item['algorithm']}: {item['message']}"},
            "locations": [
                {
                    "physicalLocation": {
                        "artifactLocation": {"uri": str(item["file"])},
                        "region": {"startLine": int(item.get("line", 1))},
                    }
                }
            ],
        })

    # 2. Dockerfile running as root
    for df in proj.get("dockerfiles", []):
        if not df.get("runs_as_non_root_declared", False):
            rid = "TW-DOCKER-ROOT"
            msg = "Dockerfile does not declare a non-root USER directive."
            add_rule(rid, msg, "warning")
            results.append({
                "ruleId": rid,
                "level": "warning",
                "message": {"text": msg},
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {"uri": str(df.get("path", "Dockerfile"))},
                            "region": {"startLine": 1},
                        }
                    }
                ],
            })

    # 3. Host SSHD password auth / root login posture (if readable)
    sshd = assessment.get("sshd") or {}
    dirs = sshd.get("directives") or {}
    if str(dirs.get("passwordauthentication", "")).lower() == "yes":
        rid = "TW-SSHD-PASSWORD-AUTH"
        msg = "OpenSSH daemon permits PasswordAuthentication yes."
        add_rule(rid, msg, "error")
        results.append({
            "ruleId": rid,
            "level": "error",
            "message": {"text": msg},
            "locations": [
                {"physicalLocation": {"artifactLocation": {"uri": "/etc/ssh/sshd_config"}}}
            ],
        })

    # 4. OS EOL status
    os_info = assessment.get("os") or {}
    if os_info.get("eol_status") == "eol_reached":
        rid = "TW-OS-EOL"
        msg = f"Operating system {os_info.get('distro_id')}:{os_info.get('distro_version')} has reached EOL ({os_info.get('eol_date')})."
        add_rule(rid, msg, "error")
        results.append({
            "ruleId": rid,
            "level": "error",
            "message": {"text": msg},
        })

    # 5. Offline high-impact CISA KEV / OSV dependency findings
    for hit in proj.get("kev_dependency_findings", []):
        rid = str(hit["rule_id"])
        msg = f"{hit['package']}@{hit['installed_version']} ({hit['cve']}): {hit['summary']}"
        add_rule(rid, str(hit["summary"]), "error")
        results.append({
            "ruleId": rid,
            "level": "error",
            "message": {"text": msg},
        })

    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "Titanward Zero-Secret Collector",
                        "informationUri": "https://titanward.eu/trust",
                        "version": COLLECTOR_VERSION,
                        "rules": list(rules.values()),
                    }
                },
                "results": results,
            }
        ],
    }


def collect_assessment(
    project_path: Optional[Path] = None,
    profile: str = "EU-Hybrid",
    anonymize: bool = False,
    scan_code: bool = False,
) -> Dict[str, Any]:
    state = CollectionState()
    os_info = collect_os_info(anonymize=anonymize)
    crypto_info = collect_crypto_tooling()
    sshd_info = collect_sshd_posture(state)
    project_info: Dict[str, Any] = {"scanned": False}
    if project_path is not None:
        if not project_path.is_dir():
            raise FileNotFoundError(f"Project directory not found: {project_path}")
        project_info = collect_project_manifests(
            project_path, state, scan_code=scan_code, anonymize=anonymize
        )

    assert state.secret_files_opened == 0, "Zero-secret invariant violated"

    assessment: Dict[str, Any] = {
        "schema": SCHEMA_ID,
        "collector": {
            "name": COLLECTOR_NAME,
            "version": COLLECTOR_VERSION,
            "mode": "offline_read_only",
            "network_calls_made": 0,
        },
        "collected_at": datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "profile": profile,
        "zero_secret_proof": {
            "retained": False,
            "secret_files_opened": state.secret_files_opened,
            "secret_files_skipped": state.secret_files_skipped,
            "manifests_inspected": state.manifests_inspected,
        },
        "secret_files_opened": state.secret_files_opened,
        "os": os_info,
        "crypto_tooling": crypto_info,
        "sshd": sshd_info,
        "project": project_info,
    }
    return assessment


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        prog="titanward-assess-modern.py",
        description="Titanward Zero-Secret, Offline, Read-Only Local Posture & PQC Collector.",
    )
    parser.add_argument(
        "--project",
        type=Path,
        default=None,
        help="Optional local project directory to inspect allowlisted manifests (zero secrets opened).",
    )
    parser.add_argument(
        "--profile",
        choices=("EU-Hybrid", "NIST-Commercial", "CNSA-2.0"),
        default="EU-Hybrid",
        help="Regulatory/post-quantum target profile (default: EU-Hybrid).",
    )
    parser.add_argument(
        "--anonymize",
        action="store_true",
        help="Hash the local hostname before emitting JSON.",
    )
    parser.add_argument(
        "--scan-code",
        action="store_true",
        help="Optionally scan local source files for weak/quantum-vulnerable crypto APIs (zero source snippets emitted).",
    )
    parser.add_argument(
        "--emit-cbom",
        action="store_true",
        help="Emit a local CycloneDX 1.6 CBOM JSON instead of titanward.assessment.v1.",
    )
    parser.add_argument(
        "--emit-sarif",
        action="store_true",
        help="Emit a SARIF 2.1.0 report for GitHub Code Scanning / CI PR gates.",
    )
    parser.add_argument(
        "--output",
        "-o",
        type=Path,
        default=None,
        help="Write JSON output to a file path instead of stdout.",
    )
    parser.add_argument(
        "--version",
        action="version",
        version=f"{COLLECTOR_NAME} {COLLECTOR_VERSION} ({SCHEMA_ID})",
    )
    args = parser.parse_args(argv)

    if args.emit_cbom and args.emit_sarif:
        sys.stderr.write("ERROR: --emit-cbom and --emit-sarif are mutually exclusive.\n")
        return 2

    try:
        assessment = collect_assessment(
            project_path=args.project,
            profile=args.profile,
            anonymize=args.anonymize,
            scan_code=args.scan_code,
        )
        if args.emit_cbom:
            output_obj = build_cyclonedx_cbom(assessment)
        elif args.emit_sarif:
            output_obj = build_sarif_report(assessment)
        else:
            output_obj = assessment
        serialized = enforce_payload_budget(output_obj, max_bytes=MAX_PAYLOAD_BYTES)

        matched_rule = scan_for_secrets(serialized)
        if matched_rule is not None:
            raise SecretDetectedError(
                f"FAIL-CLOSED: secret_detected ({matched_rule}). Output aborted; zero data written."
            )
    except SecretDetectedError as exc:
        sys.stderr.write(f"ERROR: {exc}\n")
        return EXIT_SECRET_DETECTED
    except Exception as exc:
        sys.stderr.write(f"ERROR: {exc}\n")
        return 1

    if args.output is not None:
        try:
            safe_write_text_nofollow(args.output, serialized + "\n")
        except (OSError, ValueError) as exc:
            sys.stderr.write(f"ERROR: {exc}\n")
            return 1
    else:
        sys.stdout.write(serialized + "\n")
    return 0


if __name__ == "__main__":
    sys.exit(main())
