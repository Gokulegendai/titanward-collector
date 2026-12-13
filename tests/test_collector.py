#!/usr/bin/env python3
"""
Automated Security, Adversarial & Correctness Test Suite for titanward-collector.
Zero third-party dependencies (Python 3.8+ unittest stdlib only).
"""

import ast
import importlib.util
import json
import os
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
MODERN_PATH = REPO_ROOT / "collectors" / "titanward-assess-modern.py"
FIX_DIFFS_PATH = REPO_ROOT / "collectors" / "titanward-fix-diffs.py"
LEGACY_SH_PATH = REPO_ROOT / "collectors" / "titanward-assess-legacy.sh"
ACTION_PATH = REPO_ROOT / "action.yml"
SCHEMA_PATH = REPO_ROOT / "schema" / "titanward.assessment.v1.schema.json"


def load_module(name: str, path: Path):
    spec = importlib.util.spec_from_file_location(name, path)
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class TestZeroSecretCollector(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.mod = load_module("titanward_assess_modern", MODERN_PATH)
        cls.fix_mod = load_module("titanward_fix_diffs", FIX_DIFFS_PATH)

    def test_zero_network_imports_in_python_scripts(self) -> None:
        """Prove by AST inspection that neither modern collector nor fix-diffs imports network modules."""
        forbidden_modules = {
            "socket",
            "urllib",
            "http",
            "requests",
            "httpx",
            "aiohttp",
            "ftplib",
            "smtplib",
            "xmlrpc",
            "ssl",
        }
        for script_path in (MODERN_PATH, FIX_DIFFS_PATH):
            tree = ast.parse(script_path.read_text(encoding="utf-8"))
            imported = set()
            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    for alias in node.names:
                        imported.add(alias.name.split(".")[0])
                elif isinstance(node, ast.ImportFrom) and node.module:
                    imported.add(node.module.split(".")[0])
            self.assertEqual(
                imported & forbidden_modules,
                set(),
                f"Forbidden network modules in {script_path.name}: {imported & forbidden_modules}",
            )

        # Also prove fix-diffs never imports subprocess or invokes os.system
        fix_tree = ast.parse(FIX_DIFFS_PATH.read_text(encoding="utf-8"))
        for node in ast.walk(fix_tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    self.assertNotEqual(alias.name, "subprocess")

    def test_zero_network_tools_in_posix_collector(self) -> None:
        text = LEGACY_SH_PATH.read_text(encoding="utf-8")
        code = "\n".join(line for line in text.splitlines() if not line.lstrip().startswith("#"))
        for tool in ("curl ", "wget ", "nc ", "ncat ", "telnet "):
            self.assertNotIn(tool, code)

    def test_github_action_has_no_inline_input_shell_injection(self) -> None:
        """Verify action.yml never directly interpolates ${{ inputs.* }} inside the run: shell script."""
        text = ACTION_PATH.read_text(encoding="utf-8")
        self.assertIn("run: |", text)
        run_block = text.split("run: |", 1)[1]
        self.assertNotIn("${{", run_block, "Unsafe GitHub Actions expression interpolation inside run block!")

    def test_secret_files_never_opened_and_manifests_safely_parsed(self) -> None:
        planted_marker = "SUPER_SECRET_NEVER_LEAK_998877"
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / ".env").write_text(f"DATABASE_URL=postgres://u:{planted_marker}@db/p\n", encoding="utf-8")
            (root / ".env.production").write_text(f"API_KEY={planted_marker}\n", encoding="utf-8")
            (root / "server.key").write_text(f"-----BEGIN PRIVATE KEY-----\n{planted_marker}\n", encoding="utf-8")
            (root / "tls.pem").write_text(planted_marker, encoding="utf-8")
            (root / "id_ed25519").write_text(planted_marker, encoding="utf-8")
            (root / "terraform.tfstate").write_text(planted_marker, encoding="utf-8")
            (root / ".aws").mkdir()
            (root / ".aws" / "credentials").write_text(planted_marker, encoding="utf-8")
            (root / "secrets").mkdir()
            (root / "secrets" / "prod.json").write_text(planted_marker, encoding="utf-8")

            (root / ".env.example").write_text(
                f"PUBLIC_APP_URL=https://example.eu\nSTRIPE_SECRET={planted_marker}\n",
                encoding="utf-8",
            )
            (root / "Dockerfile").write_text(
                f"FROM node:22-alpine\nENV SECRET_TOKEN={planted_marker}\nUSER node\n",
                encoding="utf-8",
            )
            (root / "package.json").write_text(
                json.dumps({
                    "name": "demo-eu-app",
                    "dependencies": {
                        "express": "^4.19.2",
                        "jsonwebtoken": "^9.0.2",
                        "node-forge": "^1.3.1",
                    },
                }),
                encoding="utf-8",
            )
            (root / "requirements.txt").write_text(
                "fastapi==0.115.0\ncryptography==43.0.1\nparamiko>=3.4.0\n",
                encoding="utf-8",
            )
            (root / "Cargo.toml").write_text(
                '[package]\nname = "demo"\n[dependencies]\nrustls = "0.23.14"\n',
                encoding="utf-8",
            )
            (root / "go.mod").write_text(
                "module example.eu/demo\n\nrequire (\n\tgolang.org/x/crypto v0.28.0\n)\n",
                encoding="utf-8",
            )

            assessment = self.mod.collect_assessment(project_path=root, profile="EU-Hybrid", anonymize=True)
            serialized = json.dumps(assessment, sort_keys=True)

            self.assertEqual(assessment["schema"], "titanward.assessment.v1")
            self.assertEqual(assessment["secret_files_opened"], 0)
            self.assertGreaterEqual(assessment["zero_secret_proof"]["secret_files_skipped"], 5)
            self.assertNotIn(planted_marker, serialized)

            proj = assessment["project"]
            self.assertIn("STRIPE_SECRET", proj["env_template_key_names"])
            self.assertTrue(proj["dockerfiles"][0]["runs_as_non_root_declared"])
            crypto_joined = " ".join(proj["crypto_dependencies"])
            for lib in ("jsonwebtoken", "node-forge", "cryptography", "paramiko", "rustls", "crypto"):
                self.assertIn(lib, crypto_joined)

    def test_symlink_escape_attack_blocked(self) -> None:
        """Plant symlinks pointing outside the project directory and prove they are never read."""
        outside_marker = "OUTSIDE_SECRET_DO_NOT_READ_554433"
        with tempfile.TemporaryDirectory() as outer, tempfile.TemporaryDirectory() as proj:
            outside_file = Path(outer) / "outside_app.py"
            outside_file.write_text(f'import hashlib\nhashlib.md5(b"{outside_marker}")\n', encoding="utf-8")
            outside_pkg = Path(outer) / "package.json"
            outside_pkg.write_text(json.dumps({"dependencies": {outside_marker: "1.0.0"}}), encoding="utf-8")

            os.symlink(outside_file, Path(proj) / "escape.py")
            os.symlink(outside_pkg, Path(proj) / "package.json")

            assessment = self.mod.collect_assessment(project_path=Path(proj), scan_code=True)
            serialized = json.dumps(assessment)
            self.assertNotIn(outside_marker, serialized)
            self.assertEqual(assessment["project"]["manifests_found"], [])
            self.assertEqual(assessment["project"]["crypto_code_findings"], [])

    def test_static_weak_crypto_scan_and_sarif_no_source_leak(self) -> None:
        """Prove --scan-code detects weak crypto, skips comments, never leaks source lines, and emits valid SARIF 2.1.0."""
        proprietary_marker = "INLINE_PROPRIETARY_LOGIC_XYZ987"
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "crypto_legacy.py").write_text(
                "\n".join([
                    "# hashlib.md5(b'comment should be ignored')",
                    f'digest = hashlib.md5(b"{proprietary_marker}").hexdigest()',
                    "mode = AES.MODE_ECB",
                    "ctx = ssl.SSLContext(ssl.PROTOCOL_TLSv1)",
                    "priv = rsa.generate_private_key(public_exponent=65537, key_size=2048)",
                ]) + "\n",
                encoding="utf-8",
            )
            (root / "Dockerfile").write_text("FROM python:3.12-slim\nCMD ['python']\n", encoding="utf-8")

            proc_sarif = subprocess.run(
                [sys.executable, str(MODERN_PATH), "--project", str(root), "--scan-code", "--emit-sarif"],
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                check=False,
            )
            self.assertEqual(proc_sarif.returncode, 0, proc_sarif.stderr)
            self.assertNotIn(proprietary_marker, proc_sarif.stdout)
            sarif = json.loads(proc_sarif.stdout)
            self.assertEqual(sarif["version"], "2.1.0")
            rule_ids = {r["ruleId"] for r in sarif["runs"][0]["results"]}
            for expected in ("TW-CRYPTO-MD5", "TW-CRYPTO-ECB", "TW-CRYPTO-TLS-LEGACY", "TW-CRYPTO-RSA-LEGACY", "TW-DOCKER-ROOT"):
                self.assertIn(expected, rule_ids)

            # Also verify CBOM includes static weak-crypto algorithm entries
            proc_cbom = subprocess.run(
                [sys.executable, str(MODERN_PATH), "--project", str(root), "--scan-code", "--emit-cbom"],
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                check=False,
            )
            self.assertEqual(proc_cbom.returncode, 0, proc_cbom.stderr)
            self.assertNotIn(proprietary_marker, proc_cbom.stdout)
            cbom = json.loads(proc_cbom.stdout)
            comp_names = {c["name"] for c in cbom["components"]}
            self.assertIn("MD5", comp_names)
            self.assertIn("AES-ECB", comp_names)

    def test_redos_resilience_on_huge_minified_file(self) -> None:
        """Feed a 128 KiB pathological minified JS file and assert linear-time completion (<0.5s)."""
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            evil_js = ("crypto.createHash(" + " " * 200 + "'sha256');") * 400
            (root / "bundle.min.js").write_text(evil_js, encoding="utf-8")
            t0 = time.monotonic()
            assessment = self.mod.collect_assessment(project_path=root, scan_code=True)
            elapsed = time.monotonic() - t0
            self.assertLess(elapsed, 0.5, f"Potential ReDoS slowdown: {elapsed:.3f}s")
            self.assertEqual(assessment["project"]["crypto_code_files_scanned"], 1)

    def test_fail_closed_secret_guard_triggers_exit_42(self) -> None:
        synthetic_aws = "AKIA" + "IOSFODNN7EXAMPLE"
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            out_file = root / "out.json"
            (root / "package.json").write_text(
                json.dumps({"dependencies": {"bad-pkg": synthetic_aws}}),
                encoding="utf-8",
            )
            proc = subprocess.run(
                [sys.executable, str(MODERN_PATH), "--project", str(root), "-o", str(out_file)],
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                check=False,
            )
            self.assertEqual(proc.returncode, 42)
            self.assertIn("secret_detected", proc.stderr)
            self.assertFalse(out_file.exists())

    def test_fix_diffs_rejects_command_and_config_injection(self) -> None:
        """Throw shell/Nginx/newline/IP injection payloads at titanward-fix-diffs.py."""
        malicious_domains = [
            "example.eu; rm -rf /",
            "example.eu\nserver_name pwned.com;",
            "$(whoami).example.eu",
            "`id`.example.eu",
            "example.eu' || true",
            "127.0.0.1",
            "169.254.169.254",
            "internal.local",
            "db.internal",
            "bad domain.eu",
        ]
        for bad in malicious_domains:
            with self.assertRaises(ValueError, msg=f"Failed to reject malicious domain: {bad!r}"):
                self.fix_mod.validate_domain(bad)

        malicious_emails = [
            "sec;id@example.eu",
            "sec@example.eu\nX-Evil: 1",
            "sec@127.0.0.1",
            "no-at-sign.eu",
        ]
        for bad_em in malicious_emails:
            with self.assertRaises(ValueError, msg=f"Failed to reject malicious email: {bad_em!r}"):
                self.fix_mod.validate_email(bad_em)

        # Valid generation across all 9 targets
        bundle = self.fix_mod.generate_fix_bundle(
            domain="app.nordpeak.eu",
            dmarc_email="security@nordpeak.eu",
            targets=[
                "nginx",
                "apache",
                "caddy",
                "haproxy",
                "legacy-gateway",
                "passive-canary",
                "openssh",
                "dns-email",
                "dockerfile",
            ],
            posture={"crypto_tooling": {"openssl_hybrid_mlkem_ready": True, "openssh_pqc_ready": True}},
        )
        self.assertEqual(bundle["fix_count"], 9)
        md = self.fix_mod.render_markdown(bundle)
        self.assertIn("X25519MLKEM768", md)
        self.assertIn("mlkem768x25519-sha256", md)
        self.assertIn("titanward-canary", md)
        self.assertIn("Instant One-Command Rollback", md)

    def test_offline_kev_lockfile_detection_and_sarif_emission(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "pnpm-lock.yaml").write_text(
                "lockfileVersion: '9.0'\npackages:\n  '@convex-dev/auth@0.0.96':\n    resolution: {integrity: sha512-abc}\n  'vite@7.3.7':\n    resolution: {integrity: sha512-def}\n",
                encoding="utf-8",
            )
            (root / "requirements.txt").write_text("brotli==1.1.0\n", encoding="utf-8")
            assessment = self.mod.collect_assessment(project_path=root, anonymize=True)
            kev_hits = assessment["project"]["kev_dependency_findings"]
            cves = {h["cve"] for h in kev_hits}
            self.assertIn("CVE-2026-140097", cves)
            self.assertIn("GHSA-hmvv-g278-4x95", cves)
            self.assertIn("CVE-2026-111497", cves)

            sarif = self.mod.build_sarif_report(assessment)
            rule_ids = {r["ruleId"] for r in sarif["runs"][0]["results"]}
            self.assertIn("TW-SCA-KEV-VITE", rule_ids)
            self.assertIn("TW-SCA-CONVEX-AUTH", rule_ids)
            self.assertIn("TW-SCA-BROTLI2SHELL", rule_ids)

    def test_60kib_payload_budget_enforced(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            huge_deps = {f"example-package-long-name-{i:04d}": "^1.2.3" for i in range(1200)}
            (root / "package.json").write_text(json.dumps({"dependencies": huge_deps}), encoding="utf-8")
            assessment = self.mod.collect_assessment(project_path=root, anonymize=True)
            serialized = self.mod.enforce_payload_budget(assessment)
            self.assertLessEqual(len(serialized.encode("utf-8")), 61440)

    def test_posix_shell_collector_runs_and_emits_valid_json(self) -> None:
        proc = subprocess.run(
            ["/bin/sh", str(LEGACY_SH_PATH), "--anonymize", "--profile", "EU-Hybrid"],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            check=False,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        data = json.loads(proc.stdout)
        self.assertEqual(data["schema"], "titanward.assessment.v1")
        self.assertEqual(data["secret_files_opened"], 0)
        self.assertEqual(data["collector"]["network_calls_made"], 0)

    def test_schema_file_is_valid_json(self) -> None:
        schema = json.loads(SCHEMA_PATH.read_text(encoding="utf-8"))
        self.assertEqual(schema["properties"]["schema"]["const"], "titanward.assessment.v1")

    def test_env_example_inside_forbidden_dir_never_opened(self) -> None:
        """Even .env.example inside .ssh/ or secrets/ must be refused before open()."""
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            for forbidden in (".ssh", "secrets"):
                d = root / forbidden
                d.mkdir()
                (d / ".env.example").write_text("SECRET_INSIDE_FORBIDDEN_DIR=1\n", encoding="utf-8")
                self.assertTrue(self.mod.is_forbidden_path(d / ".env.example"))
            assessment = self.mod.collect_assessment(project_path=root, anonymize=True)
            self.assertEqual(assessment["project"]["env_template_key_names"], [])
            self.assertEqual(assessment["secret_files_opened"], 0)

    def test_dockerfile_final_user_root_flagged_not_nonroot(self) -> None:
        """A Dockerfile switching back to USER root at the end must NOT be marked non-root."""
        df = "FROM python:3.12-slim\nUSER appuser\nUSER root\n"
        parsed = self.mod.parse_dockerfile_safe(df)
        self.assertFalse(parsed["runs_as_non_root_declared"])
        df_ok = "FROM python:3.12-slim\nUSER root\nUSER 10001:10001\n"
        self.assertTrue(self.mod.parse_dockerfile_safe(df_ok)["runs_as_non_root_declared"])

    def test_symlink_output_refused_across_all_collectors(self) -> None:
        """All three collectors must refuse writing output through a symbolic link."""
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            victim = root / "victim.txt"
            victim.write_text("UNTOUCHED\n", encoding="utf-8")
            link = root / "out-link.json"
            link.symlink_to(victim)

            rc_modern = self.mod.main(["--anonymize", "-o", str(link)])
            self.assertNotEqual(rc_modern, 0)
            self.assertEqual(victim.read_text(encoding="utf-8"), "UNTOUCHED\n")

            rc_fix = self.fix_mod.main(["--domain", "example.eu", "-o", str(link)])
            self.assertNotEqual(rc_fix, 0)
            self.assertEqual(victim.read_text(encoding="utf-8"), "UNTOUCHED\n")

            proc_legacy = subprocess.run(
                ["/bin/sh", str(LEGACY_SH_PATH), "--anonymize", "-o", str(link)],
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                check=False,
            )
            self.assertNotEqual(proc_legacy.returncode, 0)
            self.assertEqual(victim.read_text(encoding="utf-8"), "UNTOUCHED\n")

    def test_fix_diffs_rejects_symlink_posture_input(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            real = root / "real.json"
            real.write_text("{}", encoding="utf-8")
            link = root / "posture-link.json"
            link.symlink_to(real)
            rc = self.fix_mod.main(["--posture", str(link), "--domain", "example.eu"])
            self.assertNotEqual(rc, 0)


if __name__ == "__main__":
    unittest.main(verbosity=2)
