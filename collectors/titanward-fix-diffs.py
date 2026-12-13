#!/usr/bin/env python3
"""
Titanward Rollback-Safe Infrastructure & Post-Quantum Fix Diff Generator
License: Apache-2.0

Security Guarantees:
  1. Pure deterministic generator — ZERO network imports, ZERO subprocess calls,
     ZERO system writes (never mutates any config itself).
  2. Strict RFC allowlist validation on every domain, email, and target name to
     prevent shell injection, Nginx/Caddy directive injection, or newline smuggling.
  3. Every remediation includes: pre-change backup, syntax validation before reload,
     and an explicit one-command rollback.
  4. Fail-closed secret scan before emitting JSON or Markdown output (exit code 42).
"""

from __future__ import annotations

import argparse
import json
import os
import re
import shlex
import sys
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Tuple

TOOL_NAME = "titanward-fix-diffs"
TOOL_VERSION = "1.4.0"
EXIT_SECRET_DETECTED = 42
MAX_POSTURE_BYTES = 2 * 1024 * 1024  # 2 MiB ceiling on input posture JSON

# Strict RFC-1035/1123 public domain allowlist (ASCII lowercase only; no whitespace/metachars)
DOMAIN_RE = re.compile(
    r"^(?=.{4,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$"
)
EMAIL_LOCAL_RE = re.compile(r"^[a-zA-Z0-9._%+-]{1,64}$")

SUPPORTED_TARGETS = (
    "nginx",
    "apache",
    "caddy",
    "haproxy",
    "legacy-gateway",
    "passive-canary",
    "openssh",
    "dns-email",
    "dockerfile",
)

SECRET_GUARD_PATTERNS: Tuple[Tuple[str, re.Pattern], ...] = (
    ("private_key_block", re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----")),
    ("aws_access_key", re.compile(r"\b(AKIA|ASIA)[0-9A-Z]{16}\b")),
    ("github_token", re.compile(r"\b(ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}\b")),
    ("stripe_live_key", re.compile(r"\b(sk|rk)_live_[A-Za-z0-9]{16,}\b")),
    ("jwt_token", re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b")),
    ("db_uri_with_password", re.compile(r"\b(postgres|postgresql|mysql|mongodb|redis)(\+srv)?://[^/\s:@]+:[^/\s@]+@")),
)


def validate_domain(raw: str) -> str:
    """Strictly validate a public ASCII domain name; reject injection, spaces, or IP literals."""
    cleaned = raw.strip().lower().rstrip(".")
    if not cleaned or any(ord(c) < 33 or ord(c) > 126 for c in cleaned):
        raise ValueError("Invalid domain: control characters or whitespace are forbidden.")
    if not DOMAIN_RE.match(cleaned):
        raise ValueError(f"Invalid public domain format: {cleaned!r}")
    if cleaned.endswith((".local", ".internal", ".localhost", ".lan", ".arpa")):
        raise ValueError(f"Non-public domain suffix rejected: {cleaned!r}")
    return cleaned


def validate_email(raw: str) -> str:
    """Strictly validate a report email address (e.g., security@example.eu)."""
    cleaned = raw.strip()
    if cleaned.count("@") != 1:
        raise ValueError(f"Invalid email format: {cleaned!r}")
    local, dom = cleaned.split("@", 1)
    if not EMAIL_LOCAL_RE.match(local):
        raise ValueError(f"Invalid email local part: {local!r}")
    valid_dom = validate_domain(dom)
    return f"{local}@{valid_dom}"


def scan_output_secrets(serialized: str) -> Optional[str]:
    for name, pat in SECRET_GUARD_PATTERNS:
        if pat.search(serialized):
            return name
    return None


def build_nginx_fix(domain: str, openssl_pqc_ready: bool) -> Dict[str, Any]:
    curves = (
        "X25519MLKEM768:X25519:secp384r1"
        if openssl_pqc_ready
        else "X25519:secp384r1"
    )
    conf_path = f"/etc/nginx/snippets/titanward-tls-headers-{domain}.conf"
    q_conf = shlex.quote(conf_path)
    pqc_note = (
        "Enables hybrid post-quantum key exchange (X25519MLKEM768, NIST FIPS 203) on OpenSSL 3.5+."
        if openssl_pqc_ready
        else "Enforces TLS 1.3 + X25519 today; upgrade OpenSSL to 3.5+ to prepend X25519MLKEM768."
    )
    snippet = "\n".join([
        f"# Titanward Rollback-Safe TLS 1.3 & Security Header Drop-In for {domain}",
        "ssl_protocols TLSv1.3;",
        "ssl_prefer_server_ciphers off;",
        f"ssl_ecdh_curve {curves};",
        "ssl_session_tickets off;",
        "ssl_stapling on;",
        "ssl_stapling_verify on;",
        "",
        "# Strict HTTP response hardening (A+ MDN Observatory / SecurityHeaders)",
        'add_header Strict-Transport-Security "max-age=63072000; includeSubDomains; preload" always;',
        'add_header X-Content-Type-Options "nosniff" always;',
        'add_header X-Frame-Options "DENY" always;',
        'add_header Referrer-Policy "strict-origin-when-cross-origin" always;',
        'add_header Permissions-Policy "geolocation=(), microphone=(), camera=(), payment=()" always;',
        'add_header Content-Security-Policy "default-src \'self\'; frame-ancestors \'none\'; base-uri \'self\'; form-action \'self\'" always;',
    ])
    return {
        "id": "FIX-NGINX-TLS-PQC-HEADERS",
        "target": "nginx",
        "title": f"Nginx TLS 1.3 + Hybrid PQC & Strict Security Headers ({domain})",
        "nis2_clause": "NIS2 Art. 21(2)(h) State-of-the-art cryptography & Art. 21(2)(e) Network security",
        "pqc_note": pqc_note,
        "config_file": conf_path,
        "backup_command": f"sudo mkdir -p /var/backups/titanward && sudo cp -a /etc/nginx /var/backups/titanward/nginx.$(date +%F-%H%M%S)",
        "config_snippet": snippet,
        "verify_command": "sudo nginx -t",
        "apply_command": f"sudo nginx -t && sudo systemctl reload nginx  # After adding: include {conf_path}; inside server {{}} block",
        "rollback_command": f"sudo rm -f {q_conf} && sudo nginx -t && sudo systemctl reload nginx",
        "operator_safety_notes": [
            "Test CSP in Content-Security-Policy-Report-Only first if your frontend loads external scripts or fonts.",
            "Do not enable HSTS preload until every subdomain under this apex supports valid HTTPS.",
        ],
    }


def build_caddy_fix(domain: str) -> Dict[str, Any]:
    snippet = "\n".join([
        f"# Titanward Rollback-Safe Caddyfile Hardening Block for {domain}",
        f"{domain} {{",
        "    tls {",
        "        protocols tls1.3",
        "    }",
        "    header {",
        '        Strict-Transport-Security "max-age=63072000; includeSubDomains"',
        '        X-Content-Type-Options "nosniff"',
        '        X-Frame-Options "DENY"',
        '        Referrer-Policy "strict-origin-when-cross-origin"',
        '        Permissions-Policy "geolocation=(), microphone=(), camera=()"',
        '        Content-Security-Policy "default-src \'self\'; frame-ancestors \'none\'; base-uri \'self\'"',
        "        -Server",
        "    }",
        "}",
    ])
    return {
        "id": "FIX-CADDY-TLS-HEADERS",
        "target": "caddy",
        "title": f"Caddy TLS 1.3 (Go Hybrid ML-KEM) & Header Hardening ({domain})",
        "nis2_clause": "NIS2 Art. 21(2)(h) State-of-the-art cryptography",
        "pqc_note": "Caddy built on Go 1.24+ negotiates X25519MLKEM768 automatically over TLS 1.3.",
        "config_file": "/etc/caddy/Caddyfile",
        "backup_command": "sudo cp -a /etc/caddy/Caddyfile /var/backups/Caddyfile.pre-titanward.$(date +%F-%H%M%S)",
        "config_snippet": snippet,
        "verify_command": "sudo caddy validate --config /etc/caddy/Caddyfile",
        "apply_command": "sudo caddy validate --config /etc/caddy/Caddyfile && sudo systemctl reload caddy",
        "rollback_command": "BACKUP=$(ls -t /var/backups/Caddyfile.pre-titanward.* | head -n 1) && sudo cp -a \"$BACKUP\" /etc/caddy/Caddyfile && sudo caddy validate --config /etc/caddy/Caddyfile && sudo systemctl reload caddy",
        "operator_safety_notes": [
            "Keep your existing reverse_proxy or file_server directives inside the domain block.",
            "Verify with `caddy version` that your build uses Go 1.24+ for hybrid ML-KEM.",
        ],
    }


def build_openssh_fix(openssh_pqc_ready: bool) -> Dict[str, Any]:
    kex_line = (
        "KexAlgorithms mlkem768x25519-sha256,sntrup761x25519-sha512@openssh.com,curve25519-sha256"
        if openssh_pqc_ready
        else "KexAlgorithms sntrup761x25519-sha512@openssh.com,curve25519-sha256"
    )
    conf_path = "/etc/ssh/sshd_config.d/99-titanward-hardening.conf"
    snippet = "\n".join([
        "# Titanward Rollback-Safe OpenSSH Hardening Drop-In",
        "PasswordAuthentication no",
        "KbdInteractiveAuthentication no",
        "ChallengeResponseAuthentication no",
        "PermitRootLogin prohibit-password",
        "PubkeyAuthentication yes",
        "MaxAuthTries 3",
        "X11Forwarding no",
        kex_line,
    ])
    return {
        "id": "FIX-OPENSSH-AUTH-PQC",
        "target": "openssh",
        "title": "OpenSSH Key-Only Auth & Post-Quantum Hybrid Key Exchange",
        "nis2_clause": "NIS2 Art. 21(2)(i) Access control & Art. 21(2)(h) Cryptography",
        "pqc_note": "Prioritizes OpenSSH hybrid post-quantum key exchange (mlkem768x25519 / sntrup761x25519) with safe Curve25519 fallback.",
        "config_file": conf_path,
        "backup_command": "sudo cp -a /etc/ssh/sshd_config /var/backups/sshd_config.pre-titanward.$(date +%F-%H%M%S)",
        "config_snippet": snippet,
        "verify_command": "sudo sshd -t",
        "apply_command": "sudo sshd -t && sudo systemctl reload sshd",
        "rollback_command": f"sudo rm -f {shlex.quote(conf_path)} && sudo sshd -t && sudo systemctl reload sshd",
        "operator_safety_notes": [
            "CRITICAL: Verify SSH public-key login works in a SECOND terminal BEFORE closing your active admin session.",
            "Confirm your OpenSSH version supports every listed KexAlgorithm using `ssh -Q kex` before running reload.",
        ],
    }


def build_dns_email_fix(domain: str, dmarc_email: str) -> Dict[str, Any]:
    snippet = "\n".join([
        f"; Titanward Phased Email Authentication & Transport Records for {domain}",
        f"; Phase 1 (Week 1 - Monitor): publish DMARC at p=quarantine pct=25 before enforcing p=reject",
        f'_dmarc.{domain}.    300 IN TXT "v=DMARC1; p=quarantine; pct=25; rua=mailto:{dmarc_email}; sp=quarantine; adkim=s; aspf=s"',
        f"; Phase 2 (Week 3+ - Enforce once aggregate reports confirm legitimate senders pass DKIM/SPF):",
        f'; _dmarc.{domain}.  300 IN TXT "v=DMARC1; p=reject; pct=100; rua=mailto:{dmarc_email}; sp=reject; adkim=s; aspf=s"',
        "",
        "; MTA-STS DNS indicator + TLS-RPT (requires HTTPS policy at https://mta-sts." + domain + "/.well-known/mta-sts.txt)",
        f'_mta-sts.{domain}.  300 IN TXT "v=STSv1; id=20261208T000000"',
        f'_smtp._tls.{domain}. 300 IN TXT "v=TLSRPTv1; rua=mailto:{dmarc_email}"',
    ])
    return {
        "id": "FIX-DNS-DMARC-MTASTS",
        "target": "dns-email",
        "title": f"DNS Email Anti-Spoofing (DMARC Enforcement + MTA-STS + TLS-RPT) for {domain}",
        "nis2_clause": "NIS2 Art. 21(2)(d) Supply chain & Art. 21(2)(j) Secured communications",
        "pqc_note": "Prevents SMTP STARTTLS downgrade attacks alongside TLS 1.3 mail relay upgrades.",
        "config_file": f"DNS Zone ({domain})",
        "backup_command": f"dig +nocmd {shlex.quote(domain)} TXT +multiline +noall +answer && dig +nocmd {shlex.quote('_dmarc.' + domain)} TXT +short",
        "config_snippet": snippet,
        "verify_command": f"dig +short TXT {shlex.quote('_dmarc.' + domain)} && dig +short TXT {shlex.quote('_mta-sts.' + domain)}",
        "apply_command": "Apply TXT records in your DNS provider with TTL 300s (staged rollout: p=quarantine pct=25 -> p=reject).",
        "rollback_command": f"Revert _dmarc.{domain} TXT record back to the snapshotted pre-change value (TTL 300s propagates within 5 minutes).",
        "operator_safety_notes": [
            "Ensure SPF and DKIM are aligned for all transactional/marketing senders before moving from p=quarantine to p=reject.",
            "Publish https://mta-sts." + domain + "/.well-known/mta-sts.txt in 'testing' mode first before 'enforce'.",
        ],
    }


def build_dockerfile_fix() -> Dict[str, Any]:
    snippet = "\n".join([
        "# Titanward Non-Root Container Hardening Diff (Dockerfile)",
        "- # Previously running container process as implicit root (UID 0)",
        "+ # Create dedicated unprivileged system user and switch before CMD/ENTRYPOINT",
        "+ RUN addgroup --system --gid 10001 appgroup \\",
        "+     && adduser --system --uid 10001 --ingroup appgroup --no-create-home appuser",
        "+ USER 10001:10001",
    ])
    return {
        "id": "FIX-DOCKER-NONROOT",
        "target": "dockerfile",
        "title": "Container Hardening: Run Application as Unprivileged Non-Root UID",
        "nis2_clause": "NIS2 Art. 21(2)(e) System security & least privilege",
        "pqc_note": "Reduces blast radius and enforces least-privilege container isolation.",
        "config_file": "Dockerfile",
        "backup_command": "git status --short Dockerfile && cp -a Dockerfile Dockerfile.pre-titanward.bak",
        "config_snippet": snippet,
        "verify_command": "docker build --target runtime -t titanward-check:test . && docker run --rm titanward-check:test id -u",
        "apply_command": "Commit Dockerfile update via pull request after verifying app binds a non-privileged port (>1024).",
        "rollback_command": "git checkout -- Dockerfile",
        "operator_safety_notes": [
            "Ensure the app listens on an unprivileged port (e.g., 8080/3000) and only writes to explicitly writable directories (/tmp).",
        ],
    }


def build_apache_fix(domain: str, openssl_pqc_ready: bool) -> Dict[str, Any]:
    curves = "X25519MLKEM768:X25519:secp384r1" if openssl_pqc_ready else "X25519:secp384r1"
    conf_path = f"/etc/apache2/conf-available/titanward-tls-{domain}.conf"
    q_conf = shlex.quote(conf_path)
    snippet = "\n".join([
        f"# Titanward Rollback-Safe Apache httpd TLS 1.3 & Header Hardening for {domain}",
        "SSLProtocol -all +TLSv1.3",
        f"SSLOpenSSLConfCmd Curves {curves}",
        "SSLHonorCipherOrder off",
        "SSLSessionTickets off",
        "ServerTokens Prod",
        "ServerSignature Off",
        'Header always set Strict-Transport-Security "max-age=63072000; includeSubDomains"',
        'Header always set X-Content-Type-Options "nosniff"',
        'Header always set X-Frame-Options "DENY"',
        'Header always set Referrer-Policy "strict-origin-when-cross-origin"',
    ])
    return {
        "id": "FIX-APACHE-TLS-PQC-HEADERS",
        "target": "apache",
        "title": f"Apache httpd 2.4.72+ TLS 1.3 + Hybrid PQC & Banner Redaction ({domain})",
        "nis2_clause": "NIS2 Art. 21(2)(h) State-of-the-art cryptography & Art. 21(2)(e) Patch hygiene",
        "pqc_note": "Negotiates X25519MLKEM768 when Apache links OpenSSL 3.5+; upgrade httpd >= 2.4.72 for CVE-2026-130807.",
        "config_file": conf_path,
        "backup_command": "sudo mkdir -p /var/backups/titanward && sudo cp -a /etc/apache2 /var/backups/titanward/apache2.$(date +%F-%H%M%S)",
        "config_snippet": snippet,
        "verify_command": "sudo apachectl configtest",
        "apply_command": f"sudo a2enmod ssl headers && sudo a2enconf titanward-tls-{domain} && sudo apachectl configtest && sudo systemctl reload apache2",
        "rollback_command": f"sudo a2disconf titanward-tls-{domain} && sudo rm -f {q_conf} && sudo apachectl configtest && sudo systemctl reload apache2",
        "operator_safety_notes": [
            "Verify Apache HTTP Server is >= 2.4.72 (or carries distro backports for CVE-2026-130807 mod_ssl HTTP/2).",
        ],
    }


def build_haproxy_fix(domain: str, openssl_pqc_ready: bool) -> Dict[str, Any]:
    curves = "X25519MLKEM768:X25519:secp384r1" if openssl_pqc_ready else "X25519:secp384r1"
    conf_path = f"/etc/haproxy/conf.d/99-titanward-{domain}.cfg"
    q_conf = shlex.quote(conf_path)
    snippet = "\n".join([
        f"# Titanward Rollback-Safe HAProxy TLS 1.3 & Header Drop-In for {domain}",
        "global",
        "    ssl-default-bind-options ssl-min-ver TLSv1.3 no-tls-tickets",
        f"    ssl-default-bind-curves {curves}",
        "",
        "# Inside your HTTPS frontend block:",
        "    http-response set-header Strict-Transport-Security \"max-age=63072000; includeSubDomains\"",
        "    http-response set-header X-Content-Type-Options \"nosniff\"",
        "    http-response set-header X-Frame-Options \"DENY\"",
        "    http-response del-header Server",
        "    http-response del-header X-Powered-By",
    ])
    return {
        "id": "FIX-HAPROXY-TLS-PQC-HEADERS",
        "target": "haproxy",
        "title": f"HAProxy TLS 1.3 + Hybrid ML-KEM & Header Hardening ({domain})",
        "nis2_clause": "NIS2 Art. 21(2)(h) State-of-the-art cryptography",
        "pqc_note": "Negotiates X25519MLKEM768 at the load balancer when compiled against OpenSSL 3.5+.",
        "config_file": conf_path,
        "backup_command": "sudo cp -a /etc/haproxy/haproxy.cfg /var/backups/haproxy.cfg.pre-titanward.$(date +%F-%H%M%S)",
        "config_snippet": snippet,
        "verify_command": "sudo haproxy -c -f /etc/haproxy/haproxy.cfg",
        "apply_command": "sudo haproxy -c -f /etc/haproxy/haproxy.cfg && sudo systemctl reload haproxy",
        "rollback_command": f"sudo rm -f {q_conf} && sudo haproxy -c -f /etc/haproxy/haproxy.cfg && sudo systemctl reload haproxy",
        "operator_safety_notes": [
            "Validate merged configuration with `haproxy -c` before reloading active worker processes.",
        ],
    }


def build_legacy_gateway_fix(domain: str) -> Dict[str, Any]:
    snippet = "\n".join([
        f"# Titanward Front-Door Post-Quantum Reverse Proxy for Legacy Origin ({domain})",
        "# Place on a modern Ubuntu 24.04 / Debian 13 Caddy 2.9+ gateway in front of legacy/EOL origin hosts.",
        f"{domain} {{",
        "    tls {",
        "        protocols tls1.3",
        "    }",
        "    header {",
        '        Strict-Transport-Security "max-age=63072000; includeSubDomains"',
        '        X-Content-Type-Options "nosniff"',
        '        X-Frame-Options "DENY"',
        "        -Server",
        "        -X-Powered-By",
        "    }",
        "    reverse_proxy 10.0.10.25:8080 {",
        "        header_up X-Forwarded-Proto https",
        "    }",
        "}",
    ])
    return {
        "id": "FIX-LEGACY-PQ-FRONT-DOOR-GATEWAY",
        "target": "legacy-gateway",
        "title": f"Legacy Front-Door Post-Quantum TLS Gateway ({domain})",
        "nis2_clause": "NIS2 Art. 21(2)(h) Cryptography & brownfield network segmentation",
        "pqc_note": "Terminates TLS 1.3 + X25519MLKEM768 in front of legacy Windows Server 2012 R2 / CentOS / appliance origins without touching fragile origin binaries.",
        "config_file": "/etc/caddy/Caddyfile",
        "backup_command": "sudo cp -a /etc/caddy/Caddyfile /var/backups/Caddyfile.pre-pq-gw.$(date +%F-%H%M%S)",
        "config_snippet": snippet,
        "verify_command": "sudo caddy validate --config /etc/caddy/Caddyfile",
        "apply_command": "sudo caddy validate --config /etc/caddy/Caddyfile && sudo systemctl reload caddy",
        "rollback_command": "BACKUP=$(ls -t /var/backups/Caddyfile.pre-pq-gw.* | head -n 1) && sudo cp -a \"$BACKUP\" /etc/caddy/Caddyfile && sudo systemctl reload caddy",
        "operator_safety_notes": [
            "Restrict the legacy origin firewall so only the front-door gateway private IP can reach port 8080/443.",
        ],
    }


def build_passive_canary_fix(domain: str) -> Dict[str, Any]:
    conf_path = f"/etc/nginx/snippets/titanward-passive-canary-{domain}.conf"
    q_conf = shlex.quote(conf_path)
    snippet = "\n".join([
        f"# Titanward Zero-Hack-Back Passive Web Canary Tripwire for {domain}",
        "# Unpublished decoy URIs never linked in real HTML — only hit by autonomous AI recon bots",
        "# or automated credential/config harvesters. Purely defensive HTTP 404 + access log marker.",
        r"location ~* ^/(?:\.?titanward-canary|\.env\.titanward-canary|wp-config\.php\.titanward-canary|aspnet_client/system_web/titanward-canary\.aspx)$ {",
        "    access_log /var/log/nginx/access.log combined;",
        '    add_header Cache-Control "no-store" always;',
        "    return 404;",
        "}",
    ])
    return {
        "id": "FIX-PASSIVE-WEB-CANARY-TRIPWIRE",
        "target": "passive-canary",
        "title": f"Passive Web Canary Kit — 1-Hit AI Scanner Tripwire ({domain})",
        "nis2_clause": "NIS2 Art. 21(2)(b) Incident detection & automated reconnaissance early warning",
        "pqc_note": "Strictly passive decoy endpoints (zero active counter-probing or client-side code execution).",
        "config_file": conf_path,
        "backup_command": "sudo mkdir -p /var/backups/titanward && sudo cp -a /etc/nginx /var/backups/titanward/nginx.pre-canary.$(date +%F-%H%M%S)",
        "config_snippet": snippet,
        "verify_command": "sudo nginx -t",
        "apply_command": f"sudo nginx -t && sudo systemctl reload nginx  # After adding: include {conf_path}; inside server {{}} block",
        "rollback_command": f"sudo rm -f {q_conf} && sudo nginx -t && sudo systemctl reload nginx",
        "operator_safety_notes": [
            "Never link canary URIs in visible navigation so legitimate users never trigger them.",
            "Always exempt your own office/VPN/monitoring IPs in your Protected Business Allowlist before enabling automated TTL blocks.",
        ],
    }


def generate_fix_bundle(
    domain: Optional[str] = None,
    dmarc_email: Optional[str] = None,
    targets: Optional[Sequence[str]] = None,
    posture: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    valid_domain = validate_domain(domain) if domain else None
    valid_email = (
        validate_email(dmarc_email)
        if dmarc_email
        else (f"security@{valid_domain}" if valid_domain else None)
    )

    openssl_pqc_ready = False
    openssh_pqc_ready = False
    inferred_targets: List[str] = []

    if posture:
        crypto = posture.get("crypto_tooling") or {}
        openssl_pqc_ready = bool(crypto.get("openssl_hybrid_mlkem_ready", False))
        openssh_pqc_ready = bool(crypto.get("openssh_pqc_ready", False))

        sshd_dirs = (posture.get("sshd") or {}).get("directives") or {}
        if (
            str(sshd_dirs.get("passwordauthentication", "")).lower() == "yes"
            or str(sshd_dirs.get("permitrootlogin", "")).lower() == "yes"
            or not openssh_pqc_ready
        ):
            inferred_targets.append("openssh")

        proj = posture.get("project") or {}
        if any(not df.get("runs_as_non_root_declared", False) for df in proj.get("dockerfiles", [])):
            inferred_targets.append("dockerfile")

    chosen_targets: List[str] = []
    if targets:
        for t in targets:
            t_clean = t.strip().lower()
            if t_clean not in SUPPORTED_TARGETS:
                raise ValueError(f"Unsupported fix target: {t_clean!r}. Allowed: {SUPPORTED_TARGETS}")
            if t_clean not in chosen_targets:
                chosen_targets.append(t_clean)
    else:
        chosen_targets = list(inferred_targets)
        if valid_domain:
            for dt in ("nginx", "dns-email"):
                if dt not in chosen_targets:
                    chosen_targets.append(dt)
        if not chosen_targets:
            chosen_targets = ["openssh", "dockerfile"]

    fixes: List[Dict[str, Any]] = []
    for t in chosen_targets:
        if t == "nginx":
            if not valid_domain:
                raise ValueError("--domain is required when generating nginx fixes.")
            fixes.append(build_nginx_fix(valid_domain, openssl_pqc_ready))
        elif t == "apache":
            if not valid_domain:
                raise ValueError("--domain is required when generating apache fixes.")
            fixes.append(build_apache_fix(valid_domain, openssl_pqc_ready))
        elif t == "caddy":
            if not valid_domain:
                raise ValueError("--domain is required when generating caddy fixes.")
            fixes.append(build_caddy_fix(valid_domain))
        elif t == "haproxy":
            if not valid_domain:
                raise ValueError("--domain is required when generating haproxy fixes.")
            fixes.append(build_haproxy_fix(valid_domain, openssl_pqc_ready))
        elif t == "legacy-gateway":
            if not valid_domain:
                raise ValueError("--domain is required when generating legacy-gateway fixes.")
            fixes.append(build_legacy_gateway_fix(valid_domain))
        elif t == "passive-canary":
            if not valid_domain:
                raise ValueError("--domain is required when generating passive-canary fixes.")
            fixes.append(build_passive_canary_fix(valid_domain))
        elif t == "dns-email":
            if not valid_domain or not valid_email:
                raise ValueError("--domain is required when generating dns-email fixes.")
            fixes.append(build_dns_email_fix(valid_domain, valid_email))
        elif t == "openssh":
            fixes.append(build_openssh_fix(openssh_pqc_ready))
        elif t == "dockerfile":
            fixes.append(build_dockerfile_fix())

    return {
        "schema": "titanward.fix_bundle.v1",
        "generator": f"{TOOL_NAME} {TOOL_VERSION}",
        "mode": "advisory_rollback_safe_diffs_only",
        "network_calls_made": 0,
        "domain": valid_domain,
        "fix_count": len(fixes),
        "fixes": fixes,
    }


def render_markdown(bundle: Dict[str, Any]) -> str:
    lines: List[str] = [
        "# Titanward Rollback-Safe Infrastructure & PQC Fix Diffs",
        "",
        f"- **Schema:** `{bundle['schema']}`",
        f"- **Domain:** `{bundle['domain'] or 'host/repo local'}`",
        f"- **Fixes Generated:** {bundle['fix_count']}",
        "- **Safety Rule:** Review every diff, run the pre-change backup, and validate syntax before reloading any service.",
        "",
    ]
    for fx in bundle["fixes"]:
        lines.extend([
            f"## {fx['id']} — {fx['title']}",
            "",
            f"- **NIS2 Mapping:** {fx['nis2_clause']}",
            f"- **PQC Impact:** {fx['pqc_note']}",
            f"- **Target File:** `{fx['config_file']}`",
            "",
            "### 1. Pre-Change Backup",
            "```sh",
            fx["backup_command"],
            "```",
            "",
            "### 2. Config Diff / Drop-In",
            "```text",
            fx["config_snippet"],
            "```",
            "",
            "### 3. Syntax Verification & Safe Reload",
            "```sh",
            fx["verify_command"],
            fx["apply_command"],
            "```",
            "",
            "### 4. Instant One-Command Rollback",
            "```sh",
            fx["rollback_command"],
            "```",
            "",
            "### Safety Notes",
        ])
        for note in fx["operator_safety_notes"]:
            lines.append(f"- {note}")
        lines.append("")
    return "\n".join(lines)


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        prog="titanward-fix-diffs.py",
        description="Generate deterministic, rollback-safe Nginx/Caddy/OpenSSH/DNS/Dockerfile hardening & PQC diffs.",
    )
    parser.add_argument("--posture", type=Path, default=None, help="Optional posture.json from titanward-assess-modern.py")
    parser.add_argument("--domain", type=str, default=None, help="Public domain (e.g., example.eu) for Nginx/Caddy/DNS fixes")
    parser.add_argument("--dmarc-email", type=str, default=None, help="Aggregate DMARC/TLS-RPT email (default: security@<domain>)")
    parser.add_argument(
        "--targets",
        type=str,
        default=None,
        help=f"Comma-separated targets from: {','.join(SUPPORTED_TARGETS)}",
    )
    parser.add_argument("--format", choices=("json", "markdown"), default="json", help="Output format (default: json)")
    parser.add_argument("-o", "--output", type=Path, default=None, help="Write output to file instead of stdout")
    args = parser.parse_args(argv)

    try:
        posture_obj: Optional[Dict[str, Any]] = None
        if args.posture is not None:
            if args.posture.is_symlink() or not args.posture.is_file():
                raise ValueError(f"Refusing non-regular or symbolic-link posture file: {args.posture}")
            rflags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
            rfd = os.open(str(args.posture), rflags)
            try:
                rfh = os.fdopen(rfd, "rb")
            except Exception:
                os.close(rfd)
                raise
            with rfh:
                raw_bytes = rfh.read(MAX_POSTURE_BYTES + 1)
            if len(raw_bytes) > MAX_POSTURE_BYTES:
                raise ValueError(f"Input posture file exceeds {MAX_POSTURE_BYTES}-byte safety limit.")
            raw_posture = raw_bytes.decode("utf-8", errors="replace")
            if scan_output_secrets(raw_posture):
                sys.stderr.write("ERROR: FAIL-CLOSED secret_detected in input posture file.\n")
                return EXIT_SECRET_DETECTED
            posture_obj = json.loads(raw_posture)

        target_list = args.targets.split(",") if args.targets else None
        bundle = generate_fix_bundle(
            domain=args.domain,
            dmarc_email=args.dmarc_email,
            targets=target_list,
            posture=posture_obj,
        )
        rendered = (
            render_markdown(bundle)
            if args.format == "markdown"
            else json.dumps(bundle, indent=2, sort_keys=True)
        )
        if scan_output_secrets(rendered) is not None:
            sys.stderr.write("ERROR: FAIL-CLOSED secret_detected. Output aborted; zero data written.\n")
            return EXIT_SECRET_DETECTED
    except Exception as exc:
        sys.stderr.write(f"ERROR: {exc}\n")
        return 1

    if args.output is not None:
        if args.output.is_symlink():
            sys.stderr.write(f"ERROR: Refusing to write through symbolic link: {args.output}\n")
            return 1
        wflags = os.O_WRONLY | os.O_CREAT | os.O_TRUNC | getattr(os, "O_NOFOLLOW", 0)
        try:
            wfd = os.open(str(args.output), wflags, 0o600)
            try:
                wfh = os.fdopen(wfd, "w", encoding="utf-8")
            except Exception:
                os.close(wfd)
                raise
            with wfh:
                wfh.write(rendered + "\n")
        except OSError as exc:
            sys.stderr.write(f"ERROR: {exc}\n")
            return 1
    else:
        sys.stdout.write(rendered + "\n")
    return 0


if __name__ == "__main__":
    sys.exit(main())
