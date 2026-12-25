"""Unit and integration tests for leakguard.masker, leakguard.secrets, and Stage 2 CLI."""

from __future__ import annotations

from contextlib import redirect_stderr, redirect_stdout
import io
from pathlib import Path
import subprocess
import tempfile
import unittest

from leakguard.cli import main as cli_main
from leakguard.diff_reader import AddedLine
from leakguard.masker import mask_connection_string, mask_secret
from leakguard.secrets import is_high_entropy_token, scan_added_lines, scan_line


class MaskerTests(unittest.TestCase):
    """Tests for masking sensitive values safely."""

    def test_masks_prefixed_api_key_like_stripe(self) -> None:
        raw = "sk_live_51H8xYzAbCdEfGhIj9x2a"
        masked = mask_secret(raw)
        self.assertEqual(masked, "sk_live_...9x2a")
        self.assertNotIn("51H8xYzAbCdEfGhIj", masked)

    def test_masks_standard_token_showing_edges_only(self) -> None:
        raw = "AKIAIOSFODNN7EXAMPLE"
        masked = mask_secret(raw)
        self.assertEqual(masked, "AKIA...MPLE")
        self.assertNotEqual(masked, raw)

    def test_masks_short_secrets_completely(self) -> None:
        for short in ("a", "pass", "s3cr3t"):
            masked = mask_secret(short)
            self.assertEqual(masked, "*" * len(short))
            self.assertNotIn(short, masked)

    def test_masks_database_connection_string_password(self) -> None:
        uri = "postgres://dbadmin:SuperSecretPass99@db.internal:5432/prod"
        masked = mask_connection_string(uri)
        self.assertTrue(masked.startswith("postgres://dbadmin:"))
        self.assertTrue(masked.endswith("@db.internal:5432/prod"))
        self.assertNotIn("SuperSecretPass99", masked)

    def test_masks_database_password_containing_at_sign_and_empty_user(self) -> None:
        uri = "postgres://admin:p@ssw0rdLong@db.prod.com/x"
        masked = mask_connection_string(uri)
        self.assertEqual(masked, "postgres://admin:****@db.prod.com/x")
        for fragment in ("p@ssw0rdLong", "p@ss", "w0rd", "Long"):
            self.assertNotIn(fragment, masked)

        rediss_uri = "rediss://:sec@retPass9@cache.prod.local:6380/0"
        masked_rediss = mask_connection_string(rediss_uri)
        self.assertEqual(masked_rediss, "rediss://:****@cache.prod.local:6380/0")
        self.assertNotIn("sec@retPass9", masked_rediss)


class SecretDetectionTests(unittest.TestCase):
    """Tests for high-signal secret rules, entropy detection, and normal code lines."""

    def test_detects_private_key_headers(self) -> None:
        headers = [
            "-----BEGIN RSA PRIVATE KEY-----",
            "-----BEGIN OPENSSH PRIVATE KEY-----",
            "-----BEGIN PGP PRIVATE KEY BLOCK-----",
        ]
        for header in headers:
            findings = scan_line(AddedLine("keys.pem", 1, header))
            self.assertEqual(len(findings), 1, msg=f"Expected finding for {header}")
            self.assertEqual(findings[0].rule_name, "private_key_header")
            self.assertNotEqual(findings[0].masked_value, header)

    def test_detects_common_api_and_bearer_tokens_and_masks_raw_values(self) -> None:
        fake_aws = "AKIA" + "IOSFODNN7EXAMPLE"
        fake_gh = "ghp_" + "A1b2C3d4E5f6G7h8I9j0K1l2M3n4"
        fake_stripe = "sk_live_" + "51H8xYzAbCdEfGhIj9x2a"
        fake_ai = "sk-proj-" + "AbCdEfGhIjKlMnOpQrStUvWxYz12"
        fake_slack = "xoxb-" + "1234567890-1234567890-AbCdEfGhIjKl"
        fake_google = "AIza" + "SyDaGmWKa4JsXZ-HjGw7ISLn_3namBGt5x0"
        fake_bearer = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9"

        cases = [
            ("aws_access_key", f'AWS_KEY = "{fake_aws}"', fake_aws),
            ("github_token", f"GITHUB_TOKEN={fake_gh}", fake_gh),
            ("stripe_key", f'STRIPE_KEY = "{fake_stripe}"', fake_stripe),
            ("ai_provider_key", f'OPENAI_API_KEY="{fake_ai}"', fake_ai),
            ("slack_token", f"SLACK_TOKEN = '{fake_slack}'", fake_slack),
            ("google_api_key", f"GOOGLE_API_KEY={fake_google}", fake_google),
            ("bearer_token", f'headers = {{"Authorization": "Bearer {fake_bearer}"}}', fake_bearer),
        ]

        for expected_rule, code_line, raw_secret in cases:
            findings = scan_line(AddedLine("config.py", 10, code_line))
            self.assertEqual(len(findings), 1, msg=f"Failed for {expected_rule}")
            self.assertEqual(findings[0].rule_name, expected_rule)
            self.assertNotIn(raw_secret, findings[0].masked_value)

    def test_detects_database_connection_strings_with_credentials(self) -> None:
        uris = [
            ("postgres://appuser:MyDbPass123!@localhost:5432/appdb", "MyDbPass123!"),
            ("mysql://root:Sup3rS3cret@mysql.prod.local/orders", "Sup3rS3cret"),
            ("mongodb://admin:Mong0Pass!@cluster0.example.net/users", "Mong0Pass!"),
            ("postgres://admin:p@ssw0rdLong@db.prod.com/x", "p@ssw0rdLong"),
            ("rediss://:My@RedisPass9@cache.internal:6380/0", "My@RedisPass9"),
        ]
        for uri, raw_password in uris:
            findings = scan_line(AddedLine(".env", 4, f'DATABASE_URL="{uri}"'))
            self.assertEqual(len(findings), 1, msg=f"Failed for {uri}")
            self.assertEqual(findings[0].rule_name, "database_connection_string")
            self.assertNotIn(uri, findings[0].masked_value)
            self.assertNotIn(raw_password, findings[0].masked_value)
            self.assertNotIn(raw_password[:3], findings[0].masked_value)
            self.assertNotIn(raw_password[-3:], findings[0].masked_value)

    def test_detects_assigned_secrets_across_code_env_json_and_yaml(self) -> None:
        cases = [
            ('password = "SuperSecret123!"', "SuperSecret123!"),
            ('client_secret = "abcdefghijklmnopqrstuvwx"', "abcdefghijklmnopqrstuvwx"),
            ("DB_PASSWD=MyUnquotedPass99!", "MyUnquotedPass99!"),
            ('"api_key": "custom_api_key_value_99"', "custom_api_key_value_99"),
            ("auth_token: yaml_unquoted_token_42", "yaml_unquoted_token_42"),
        ]
        for line_text, raw_secret in cases:
            findings = scan_line(AddedLine("settings.py", 12, line_text))
            self.assertEqual(len(findings), 1, msg=f"Failed for {line_text}")
            self.assertEqual(findings[0].rule_name, "assigned_secret")
            self.assertEqual(findings[0].masked_value, "*" * len(raw_secret))
            self.assertNotIn(raw_secret, findings[0].masked_value)

    def test_ignores_env_lookups_empty_values_type_hints_and_placeholders(self) -> None:
        safe_lines = [
            'password = ""',
            "DB_PASSWORD=",
            "password: None",
            "def login(password: str) -> bool:",
            'api_key = os.getenv("API_KEY")',
            'secret = os.environ["CLIENT_SECRET"]',
            "token = process.env.AUTH_TOKEN",
            "API_KEY=${MY_API_KEY}",
            'TOKEN="$RUNTIME_TOKEN"',
            'password = "changeme"',
            'api_key = "your_api_key_here"',
            'client_secret = "<your-secret>"',
            "max_tokens = 1024",
            "token = request.token",
        ]
        for idx, line_text in enumerate(safe_lines, start=1):
            findings = scan_line(AddedLine("app.py", idx, line_text))
            self.assertEqual(findings, [], msg=f"False positive on: {line_text}")

    def test_detects_random_tokens_with_leading_or_embedded_slash_but_skips_paths(self) -> None:
        slash_leading = "/K8mP2xQ9vL4nR7wZ3cT6yB1f"
        aws_secret_with_slashes = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"

        f1 = scan_line(AddedLine("cfg.py", 1, f'VALUE = "{slash_leading}"'))
        self.assertEqual(len(f1), 1)
        self.assertEqual(f1[0].rule_name, "high_entropy_token")

        f2 = scan_line(AddedLine("cfg.py", 2, f'VALUE = "{aws_secret_with_slashes}"'))
        self.assertEqual(len(f2), 1)
        self.assertEqual(f2[0].rule_name, "high_entropy_token")

        for path_sample in (
            'import Comp from "src/components/UserProfile2Card"',
            'bin_path = "/usr/local/bin/python3"',
            'ui = "./components/AuthProviderV2.tsx"',
            "fmt = argparse.RawDescriptionHelpFormatter",
        ):
            self.assertEqual(scan_line(AddedLine("app.py", 3, path_sample)), [], msg=path_sample)

    def test_detects_high_entropy_tokens_without_double_reporting_regex_matches(self) -> None:
        random_mixed = "K8mP2xQ9vL4nR7wZ3cT6yB1f"
        random_hex = "9f86d081884c7d659a2feaa0c55ad015"

        mixed_findings = scan_line(AddedLine("settings.py", 7, f'CUSTOM_KEY = "{random_mixed}"'))
        self.assertEqual(len(mixed_findings), 1)
        self.assertEqual(mixed_findings[0].rule_name, "high_entropy_token")
        self.assertNotIn(random_mixed, mixed_findings[0].masked_value)

        hex_findings = scan_line(AddedLine("settings.py", 8, f'SIGNING_HEX = "{random_hex}"'))
        self.assertEqual(len(hex_findings), 1)
        self.assertEqual(hex_findings[0].rule_name, "high_entropy_token")
        self.assertNotIn(random_hex, hex_findings[0].masked_value)

    def test_ignores_normal_code_lines(self) -> None:
        normal_lines = [
            "import os",
            "def handleUserAuthentication(user_id: int) -> bool:",
            "    total_revenue = calculate_monthly_revenue_total(items)",
            '    docs_url = "https://api.example.com/v1/users/profile"',
            '    component_path = "./components/AuthProviderV2.tsx"',
            '    local_db = "postgres://localhost:5432/mydb"',
            '    padding = "aaaaaaaaaaaaaaaaaaaaaaaa"',
            '    short_word = "password"',
            "    return total_revenue > 0",
        ]
        added = [AddedLine("app.py", idx + 1, line) for idx, line in enumerate(normal_lines)]
        self.assertEqual(scan_added_lines(added), [])
        self.assertFalse(is_high_entropy_token("short"))


class Stage2CliIntegrationTests(unittest.TestCase):
    """End-to-end tests running Stage 2 CLI against a real staged git diff."""

    def _run_git(self, repo: Path, *args: str) -> None:
        subprocess.run(
            ["git", *args],
            cwd=repo,
            check=True,
            capture_output=True,
            text=True,
        )

    def test_cli_flags_staged_secret_and_never_prints_raw_secret(self) -> None:
        fake_stripe = "sk_live_" + "51H8xYzAbCdEfGhIj9x2a"
        with tempfile.TemporaryDirectory() as tmpdir:
            repo = Path(tmpdir)
            self._run_git(repo, "init")
            self._run_git(repo, "config", "user.name", "Test User")
            self._run_git(repo, "config", "user.email", "test@example.com")

            app_file = repo / "app.py"
            app_file.write_text("APP_ENV = 'dev'\n", encoding="utf-8")
            self._run_git(repo, "add", "app.py")
            self._run_git(repo, "commit", "-m", "initial")

            app_file.write_text(
                f"APP_ENV = 'dev'\nSTRIPE_KEY = '{fake_stripe}'\n",
                encoding="utf-8",
            )
            self._run_git(repo, "add", "app.py")

            stdout = io.StringIO()
            stderr = io.StringIO()
            with redirect_stdout(stdout), redirect_stderr(stderr):
                exit_code = cli_main(["--repo", str(repo)])

            self.assertEqual(exit_code, 1)
            output = stdout.getvalue()
            err_output = stderr.getvalue()
            self.assertIn("app.py:2:", output)
            self.assertIn("[stripe_key]", output)
            self.assertIn("sk_live_...9x2a", output)
            self.assertNotIn(fake_stripe, output)
            self.assertNotIn(fake_stripe, err_output)

    def test_cli_text_and_json_never_leak_db_password_with_at_sign(self) -> None:
        import json
        raw_pw = "p@ssw0rdLong"
        uri = f"postgres://admin:{raw_pw}@db.prod.com/x"
        with tempfile.TemporaryDirectory() as tmpdir:
            repo = Path(tmpdir)
            self._run_git(repo, "init")
            self._run_git(repo, "config", "user.name", "Test User")
            self._run_git(repo, "config", "user.email", "test@example.com")

            env_file = repo / ".env"
            env_file.write_text(f'DATABASE_URL="{uri}"\n', encoding="utf-8")
            self._run_git(repo, "add", ".env")

            text_out = io.StringIO()
            text_err = io.StringIO()
            with redirect_stdout(text_out), redirect_stderr(text_err):
                text_code = cli_main(["--staged", "--repo", str(repo)])
            self.assertEqual(text_code, 1)
            for fragment in (raw_pw, "p@ss", "w0rd", "Long"):
                self.assertNotIn(fragment, text_out.getvalue())
                self.assertNotIn(fragment, text_err.getvalue())

            json_out = io.StringIO()
            with redirect_stdout(json_out):
                json_code = cli_main(["--staged", "--json", "--repo", str(repo)])
            self.assertEqual(json_code, 1)
            raw_json = json_out.getvalue()
            for fragment in (raw_pw, "p@ss", "w0rd", "Long"):
                self.assertNotIn(fragment, raw_json)
            payload = json.loads(raw_json)
            self.assertEqual(
                payload["findings"][0]["masked_value"],
                "postgres://admin:****@db.prod.com/x",
            )


if __name__ == "__main__":
    unittest.main()
