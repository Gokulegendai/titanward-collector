# Changelog

All notable changes to `titanward-collector` are documented here. This project adheres to [Semantic Versioning](https://semver.org/).

## [1.0.0] - 2026-12-08

### Added
- `collectors/titanward-assess-modern.py`: Zero-dependency, zero-network Python 3.8+ local collector emitting `titanward.assessment.v1` JSON (`<= 60 KiB`) or local CycloneDX 1.6 CBOM (`--emit-cbom`).
- `collectors/titanward-assess-legacy.sh`: Pure POSIX `/bin/sh` offline collector for minimal, container, BSD, macOS, and EOL Linux hosts.
- Strict path/filename secret denylist (`secret_files_opened: 0`) and fail-closed output secret guard (exit code `42`).
- Safe parsers for `package.json`, `package-lock.json`, `requirements.txt`, `pyproject.toml`, `go.mod`, `Cargo.toml`, `composer.json`, `Dockerfile` (`FROM`/`USER` only), and `.env.example` (key names only).
- Formal JSON Schema (`schema/titanward.assessment.v1.schema.json`) and zero-dependency `unittest` suite (`tests/test_collector.py`).
- Release SHA-256 checksum generator (`scripts/release-checksums.sh`), GitHub CI, OpenSSF Scorecard workflow, and Dependabot configuration.
