"""Tests for Stage 7 project config loading, custom rules, allowlists, and error handling."""

from __future__ import annotations

from contextlib import redirect_stderr, redirect_stdout
import io
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

from leakguard.cli import main as cli_main
from leakguard.config import (
    ConfigError,
    ProjectConfig,
    apply_custom_allowlist,
    load_project_config,
    scan_custom_rules,
)
from leakguard.diff_reader import AddedLine


class ConfigLoaderTests(unittest.TestCase):
    """Tests for `.leakguard.json`, `.leakguard.toml`, and validation errors."""

    def test_missing_config_returns_empty_defaults(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            cfg = load_project_config(Path(tmpdir))
            self.assertEqual(cfg, ProjectConfig())

    def test_loads_valid_json_config_with_custom_rules_and_allowlist(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            repo = Path(tmpdir)
            (repo / ".leakguard.json").write_text(
                json.dumps(
                    {
                        "custom_rules": [
                            {
                                "name": "internal_corp_key",
                                "pattern": r"corp_[A-Za-z0-9]{16}",
                                "severity": "critical",
                                "category": "secret",
                                "description": "Internal Corp API token",
                            },
                            {
                                "name": "internal_prompt_tag",
                                "pattern": r"\[INTERNAL_ONLY\]",
                                "severity": "high",
                                "category": "prompt_leak",
                                "case_sensitive": False,
                            },
                        ],
                        "allowlist": {
                            "terms": ["corp_DUMMY123456789012"],
                            "patterns": [r"@staging\.internal$"],
                        },
                    }
                ),
                encoding="utf-8",
            )

            cfg = load_project_config(repo)
            self.assertEqual(len(cfg.custom_rules), 2)
            self.assertEqual(cfg.custom_rules[0].severity, "critical")
            self.assertEqual(cfg.custom_rules[0].category, "secret")
            self.assertEqual(cfg.custom_rules[1].description, "Custom rule 'internal_prompt_tag' matched")
            self.assertEqual(cfg.allowlist_terms, ("corp_DUMMY123456789012",))
            self.assertEqual(len(cfg.allowlist_patterns), 1)

    @unittest.skipUnless(sys.version_info >= (3, 11), "TOML config needs Python 3.11+")
    def test_loads_valid_toml_config(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            repo = Path(tmpdir)
            (repo / ".leakguard.toml").write_text(
                """
allowlist = ["SAFE_FIXTURE_TOKEN"]

[[custom_rules]]
name = "billing_secret"
pattern = "bill_[0-9]{12}"
severity = "high"
category = "secret"
""".strip(),
                encoding="utf-8",
            )

            cfg = load_project_config(repo)
            self.assertEqual(len(cfg.custom_rules), 1)
            self.assertEqual(cfg.custom_rules[0].name, "billing_secret")
            self.assertEqual(cfg.allowlist_terms, ("SAFE_FIXTURE_TOKEN",))

    def test_invalid_configs_raise_clear_config_errors(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            repo = Path(tmpdir)

            # 1. Malformed JSON
            json_cfg = repo / ".leakguard.json"
            json_cfg.write_text('{"custom_rules": [', encoding="utf-8")
            with self.assertRaisesRegex(ConfigError, "Invalid JSON"):
                load_project_config(repo)

            # 2. Invalid regex inside custom rule
            json_cfg.write_text(
                json.dumps({"custom_rules": [{"name": "broken", "pattern": "[unclosed"}]}),
                encoding="utf-8",
            )
            with self.assertRaisesRegex(ConfigError, "Invalid regex pattern in custom rule 'broken'"):
                load_project_config(repo)

            # 3. Invalid severity
            json_cfg.write_text(
                json.dumps(
                    {"custom_rules": [{"name": "bad_sev", "pattern": "abc", "severity": "extreme"}]}
                ),
                encoding="utf-8",
            )
            with self.assertRaisesRegex(ConfigError, "Invalid severity 'extreme'"):
                load_project_config(repo)

            # 4. Unknown top-level key typo
            json_cfg.write_text(json.dumps({"custon_rules": []}), encoding="utf-8")
            with self.assertRaisesRegex(ConfigError, "Unknown config key"):
                load_project_config(repo)

            # 5. Both JSON and TOML present at once
            (repo / ".leakguard.toml").write_text("allowlist = []\n", encoding="utf-8")
            with self.assertRaisesRegex(ConfigError, "Found both"):
                load_project_config(repo)


class CustomRulesAndAllowlistExecutionTests(unittest.TestCase):
    """Tests merging custom rules and allowlists into scans and CLI."""

    def _run_git(self, repo: Path, *args: str) -> None:
        subprocess.run(
            ["git", *args],
            cwd=repo,
            check=True,
            capture_output=True,
            text=True,
        )

    def test_custom_rules_and_allowlists_merge_with_builtin_rules_in_cli(self) -> None:
        raw_corp = "corp_SecretToken9876543"
        raw_dummy_corp = "corp_DUMMY1234567890123"
        raw_stripe = "sk_live_" + "51H8xYzAbCdEfGhIj9x2a"

        with tempfile.TemporaryDirectory() as tmpdir:
            repo = Path(tmpdir)
            self._run_git(repo, "init")
            self._run_git(repo, "config", "user.name", "Test User")
            self._run_git(repo, "config", "user.email", "test@example.com")

            (repo / ".leakguard.json").write_text(
                json.dumps(
                    {
                        "custom_rules": [
                            {
                                "name": "internal_corp_key",
                                "pattern": r"corp_[A-Za-z0-9]{16,}",
                                "severity": "critical",
                                "category": "secret",
                                "description": "Internal Corp API token",
                            }
                        ],
                        "allowlist": {
                            "terms": [raw_dummy_corp],
                            "patterns": [r"@staging\.internal"],
                        },
                    }
                ),
                encoding="utf-8",
            )
            self._run_git(repo, "add", ".leakguard.json")
            self._run_git(repo, "commit", "-m", "add leakguard config")

            (repo / "service.py").write_text(
                "\n".join(
                    [
                        f'DUMMY = "{raw_dummy_corp}"',
                        'STAGING_EMAIL = "ops@staging.internal"',
                        f'REAL_CORP = "{raw_corp}"',
                        f'STRIPE = "{raw_stripe}"',
                    ]
                )
                + "\n",
                encoding="utf-8",
            )
            self._run_git(repo, "add", "service.py")

            json_out = io.StringIO()
            with redirect_stdout(json_out):
                exit_code = cli_main(["--staged", "--json", "--repo", str(repo)])

            self.assertEqual(exit_code, 1)
            raw_json = json_out.getvalue()
            self.assertNotIn(raw_corp, raw_json)
            self.assertNotIn(raw_stripe, raw_json)

            payload = json.loads(raw_json)
            self.assertEqual(payload["summary"]["ignored_lines"], 2)
            self.assertEqual(payload["summary"]["total_findings"], 2)
            self.assertEqual(
                [(item["rule_name"], item["severity"]) for item in payload["findings"]],
                [("internal_corp_key", "critical"), ("stripe_key", "high")],
            )

    def test_cli_reports_clear_error_for_missing_explicit_config_or_bad_config(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            repo = Path(tmpdir)
            self._run_git(repo, "init")

            stderr = io.StringIO()
            with redirect_stderr(stderr):
                exit_code = cli_main(
                    ["--repo", str(repo), "--config", str(repo / "nonexistent.json")]
                )

            self.assertEqual(exit_code, 1)
            self.assertIn("Config file does not exist", stderr.getvalue())

    def test_scan_custom_rules_and_allowlist_unit_helpers(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            repo = Path(tmpdir)
            (repo / ".leakguard.json").write_text(
                json.dumps(
                    {
                        "custom_rules": [
                            {"name": "secret_tag", "pattern": r"SECRET_[0-9]{6}", "severity": "high"}
                        ],
                        "allowlist": ["SECRET_000000"],
                    }
                ),
                encoding="utf-8",
            )
            cfg = load_project_config(repo)
            lines = [
                AddedLine("a.py", 1, "x = SECRET_000000"),
                AddedLine("a.py", 2, "y = SECRET_987654"),
            ]
            kept, count = apply_custom_allowlist(lines, cfg)
            self.assertEqual(count, 1)
            findings = scan_custom_rules(kept, cfg.custom_rules)
            self.assertEqual(len(findings), 1)
            self.assertEqual(findings[0].rule_name, "secret_tag")
            self.assertNotIn("SECRET_987654", findings[0].masked_value)


if __name__ == "__main__":
    unittest.main()
