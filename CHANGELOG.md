# Changelog

All notable changes to `titanward-collector` are documented here. This project adheres to [Semantic Versioning](https://semver.org/).

## [1.4.0] - 2026-12-13

### Added
- Expand `collectors/titanward-fix-diffs.py` from 5 to **9** deterministic rollback-safe targets matching Titanward MCP `1.4.0`: adds `apache` (`FIX-APACHE-TLS-PQC-HEADERS`), `haproxy` (`FIX-HAPROXY-TLS-PQC-HEADERS`), `legacy-gateway` (`FIX-LEGACY-PQ-FRONT-DOOR-GATEWAY`), and `passive-canary` (`FIX-PASSIVE-WEB-CANARY-TRIPWIRE` zero-hack-back AI recon tripwire).
- Add safe zero-dependency parsers for `pnpm-lock.yaml`, `yarn.lock`, and `Cargo.lock` plus offline active-exploit CISA KEV / OSV evaluation (`kev_dependency_findings` + SARIF 2.1.0 `TW-SCA-*` rules) in `collectors/titanward-assess-modern.py`.
- Document Titanward public MCP surface `1.4.0` (`10` stateless read-only tools including `get_threat_brief` and `discover_ct_shadow_subdomains`).

## [1.0.1] - 2026-12-09

### Security & Hardening
- Enforce `FORBIDDEN_DIR_NAMES` before `ALLOWED_ENV_TEMPLATES` in `titanward-assess-modern.py` so `.env.example` inside `.ssh/` or `secrets/` is never opened.
- Eliminate file-open TOCTOU symlink races via `O_NOFOLLOW` on reads and outputs across `titanward-assess-modern.py`, `titanward-fix-diffs.py`, and `titanward-assess-legacy.sh` (plus 2 MiB ceiling on `--posture`).
- Check the final `USER` directive in `Dockerfile` parsing so switching back to `USER root` is accurately flagged.
- Expand POSIX legacy collector secret guard patterns and control-character JSON escaping.
- Add SHA-pinned GitHub CodeQL Python SAST workflow (`.github/workflows/codeql.yml`) and 4 new security regression tests (16 tests total).
- Fix README `/api/v1/assess-preview` request schema (`{"documents":[...]}`) and checksum verification command (`sha256sum -c SHA256SUMS`).

## [1.0.0] - 2026-12-08

### Added
- `collectors/titanward-assess-modern.py`: Zero-dependency, zero-network Python 3.8+ local collector emitting `titanward.assessment.v1` JSON (`<= 60 KiB`) or local CycloneDX 1.6 CBOM (`--emit-cbom`).
- `collectors/titanward-assess-legacy.sh`: Pure POSIX `/bin/sh` offline collector for minimal, container, BSD, macOS, and EOL Linux hosts.
- Strict path/filename secret denylist (`secret_files_opened: 0`) and fail-closed output secret guard (exit code `42`).
- Safe parsers for `package.json`, `package-lock.json`, `requirements.txt`, `pyproject.toml`, `go.mod`, `Cargo.toml`, `composer.json`, `Dockerfile` (`FROM`/`USER` only), and `.env.example` (key names only).
- Formal JSON Schema (`schema/titanward.assessment.v1.schema.json`) and zero-dependency `unittest` suite (`tests/test_collector.py`).
- Release SHA-256 checksum generator (`scripts/release-checksums.sh`), GitHub CI, OpenSSF Scorecard workflow, and Dependabot configuration.
