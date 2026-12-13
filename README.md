# Titanward Zero-Secret GitHub Action, SARIF/CBOM CLI & Rollback Diff Toolkit

Offline, unprivileged, read-only posture & post-quantum cryptography (PQC) toolkit for European NIS2/DORA, NIST FIPS 203–205, and CNSA 2.0 readiness — the open-source companion to the GPG & OpenSSH-signed host collectors published at `https://titanward.eu/collectors/`.

> **Auditable by inspection:** Zero third-party dependencies. Zero network imports. Zero secret files opened (`"secret_files_opened": 0`). Fail-closed exit code `42` (`secret_detected`) if any forbidden secret pattern ever appears in serialized output.

<!-- Uncomment OpenSSF Best Practices badge once registered at https://www.bestpractices.dev/en/projects/new -->
[![CI](https://github.com/Gokulegendai/titanward-collector/actions/workflows/ci.yml/badge.svg)](https://github.com/Gokulegendai/titanward-collector/actions/workflows/ci.yml)
[![CodeQL](https://github.com/Gokulegendai/titanward-collector/actions/workflows/codeql.yml/badge.svg)](https://github.com/Gokulegendai/titanward-collector/actions/workflows/codeql.yml)
[![OpenSSF Scorecard](https://api.scorecard.dev/projects/github.com/Gokulegendai/titanward-collector/badge)](https://scorecard.dev/viewer/?uri=github.com/Gokulegendai/titanward-collector)

---

## Why This Exists

Security engineers shouldn't have to install closed-source root agents or upload cloud keys just to get a baseline posture inventory or a Cryptographic Bill of Materials (CBOM).

`titanward-collector` runs **100% locally and offline**, inspects only non-secret OS, OpenSSL/OpenSSH PQC capabilities, allowlisted `sshd_config` directives, and allowlisted dependency manifests (`package.json`, `package-lock.json`, `pnpm-lock.yaml`, `yarn.lock`, `requirements.txt`, `pyproject.toml`, `go.mod`, `Cargo.toml`, `Cargo.lock`, `composer.json`, `Dockerfile` `FROM`/`USER`, and `.env.example` variable names only), flags high-impact active CISA KEV / OSV vulnerabilities locally, and outputs deterministic JSON (`<= 60 KiB`), SARIF 2.1.0, or a local **CycloneDX 1.6 CBOM**.

---

## Verify Our Guarantees in 10 Seconds

Prove right now that the collectors contain **zero network imports or network binaries** and pass every zero-secret isolation test:

```sh
python3 tests/test_collector.py
```

---

## Included Tools

| Script / File | Runtime | Use Case |
| :--- | :--- | :--- |
| `collectors/titanward-assess-modern.py` | Python 3.8+ (stdlib only) | Modern Linux, macOS, containers, CI runners, `--project`, `--scan-code`, offline CISA KEV lockfile checks, `--emit-cbom` (CycloneDX 1.6), and `--emit-sarif` (SARIF 2.1.0). |
| `collectors/titanward-fix-diffs.py` | Python 3.8+ (stdlib only) | Deterministic 9-target rollback-safe Nginx, Apache httpd, Caddy, HAProxy, Legacy PQ Front-Door Gateway, Passive Web Canary, OpenSSH, DNS/DMARC/MTA-STS, and Dockerfile hardening & PQC config diffs. |
| `collectors/titanward-assess-legacy.sh` | Pure POSIX `/bin/sh` | Minimal, BusyBox/Alpine, BSD, and End-of-Life (EOL) UNIX/Linux servers without Python 3. |
| `action.yml` | GitHub Actions Composite | Offline PR security gate generating SARIF 2.1.0 + CycloneDX 1.6 CBOM with zero network calls. |

---

## Quickstart

### 1. Host + Project Manifest + Static Weak-Crypto Scan (`titanward.assessment.v1`)
```sh
python3 collectors/titanward-assess-modern.py \
  --project /path/to/your/repo \
  --scan-code \
  --profile EU-Hybrid \
  --anonymize \
  -o posture.json
```

### 2. Local CycloneDX 1.6 CBOM or SARIF 2.1.0 (100% Offline)
```sh
python3 collectors/titanward-assess-modern.py --project . --scan-code --anonymize --emit-cbom -o cbom.cdx.json
python3 collectors/titanward-assess-modern.py --project . --scan-code --anonymize --emit-sarif -o results.sarif
```

### 3. Generate Rollback-Safe Infra, Passive Canary & PQC Fix Diffs (9 Targets)
```sh
python3 collectors/titanward-fix-diffs.py \
  --posture posture.json \
  --domain example.eu \
  --targets nginx,passive-canary,openssh,dns-email,dockerfile \
  --format markdown \
  -o hardening-diffs.md
```

### 4. GitHub Action PR Gate (Zero Network Calls)
```yaml
- uses: Gokulegendai/titanward-collector@v1.4.0
  with:
    project_path: "."
    profile: "EU-Hybrid"
    scan_code: "true"
    fail_on_error_findings: "false"
```

### 5. Legacy / Minimal Host (POSIX `/bin/sh`)
```sh
/bin/sh collectors/titanward-assess-legacy.sh --anonymize --profile EU-Hybrid -o posture.json
```

---

## Optional: Stateless Evaluation via Titanward API or MCP

Because this collector makes **zero outbound network calls**, you inspect `posture.json` first and decide whether to evaluate it externally.

### Via Stateless REST API (`retained: false`, no account or API key)
```sh
curl -sS -X POST https://titanward.eu/api/v1/assess-preview \
  -H "Content-Type: application/json" \
  -d "$(python3 -c 'import json; print(json.dumps({"documents":[{"name":"posture.json","content":open("posture.json",encoding="utf-8").read()}]}))')"
```

### Via Model Context Protocol (MCP) in Claude Code / AI Agents (`10` Read-Only Tools at Surface `1.4.0`)
```sh
claude mcp add --transport http titanward https://titanward.eu/api/mcp
```
Then ask your assistant to run `evaluate_posture_preview`, `get_threat_brief`, `generate_safe_remediation_diffs`, or `discover_ct_shadow_subdomains`.

---

## What Is Explicitly Never Opened

The collector enforces a strict denylist **before** calling `open()`:
* `.env`, `.env.local`, `.env.production`, etc. *(only `.env.example` / `.env.sample` / `.env.template` are parsed—and ONLY variable names, never values)*
* Private keys & keystores: `*.pem`, `*.key`, `*.p12`, `*.pfx`, `*.jks`, `*.kdbx`, `id_rsa*`, `id_ed25519*`
* Sensitive directories: `.ssh/`, `.aws/`, `.azure/`, `.gnupg/`, `.kube/`, `.git/`, `secrets/`, `private/`
* State & credential files: `terraform.tfstate*`, `shadow`, `.npmrc`, `.pypirc`, `.netrc`, `*.sqlite`, `*.sql`, `*.bak`
* Inside `Dockerfile`: only `FROM` base images and `USER` directives are read (`ENV`, `ARG`, and `RUN` are never extracted).

If a secret pattern (`BEGIN PRIVATE KEY`, AWS `AKIA`, GitHub `ghp_`, Stripe `sk_live_`, JWT, DB password URI, etc.) ever appears inside an allowlisted file, the collector aborts fail-closed with **exit code `42`** (`secret_detected`) and writes zero output.

---

## Release Integrity & Checksums

Verify downloaded collectors against release checksums before running:

```sh
# Linux / CI
sha256sum -c SHA256SUMS

# macOS / BSD
shasum -a 256 -c SHA256SUMS
```

Maintainers regenerate `SHA256SUMS` on release with `sh scripts/release-checksums.sh`. For the independent out-of-band hash mirror of Titanward's GPG & OpenSSH-signed production collectors published at `https://titanward.eu/collectors/`, see [`SIGNED-V1.3.5-SHA256SUMS.txt`](SIGNED-V1.3.5-SHA256SUMS.txt).

---

## Security & License

* **Vulnerability Disclosure & Safe Harbor:** See [SECURITY.md](SECURITY.md) and `https://titanward.eu/trust#disclosure`.
* **License:** Apache-2.0 — Copyright 2026 Very - Fast Ltd. (Titanward, EU).
