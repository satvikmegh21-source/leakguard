"""Unit and integration tests for Stage 4 ignore rules, CLI output, JSON mode, and exit codes."""

from __future__ import annotations

from contextlib import redirect_stderr, redirect_stdout
import io
import json
from pathlib import Path
import subprocess
import tempfile
import unittest

from leakguard.cli import main as cli_main
from leakguard.diff_reader import AddedLine
from leakguard.ignore import (
    filter_ignored_lines,
    has_inline_ignore,
    is_path_ignored,
    load_ignore_patterns,
)


class IgnoreRulesUnitTests(unittest.TestCase):
    """Tests for `.leakguardignore` parsing and inline ignore markers."""

    def test_load_ignore_patterns_handles_missing_and_comments(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            repo = Path(tmpdir)
            self.assertEqual(load_ignore_patterns(repo), [])

            (repo / ".leakguardignore").write_text(
                "\n# Ignore test fixtures\ntests/fixtures/\n\n*.fixture.py\n**/local.env\n",
                encoding="utf-8",
            )
            self.assertEqual(
                load_ignore_patterns(repo),
                ["tests/fixtures/", "*.fixture.py", "**/local.env"],
            )

    def test_is_path_ignored_matches_files_globs_and_directories(self) -> None:
        patterns = ["tests/fixtures/", "*.fixture.py", "**/local.env", "docs/samples/*.txt"]

        self.assertTrue(is_path_ignored("tests/fixtures/keys.py", patterns))
        self.assertTrue(is_path_ignored("src/auth.fixture.py", patterns))
        self.assertTrue(is_path_ignored("local.env", patterns))
        self.assertTrue(is_path_ignored("apps/api/local.env", patterns))
        self.assertTrue(is_path_ignored("docs/samples/prompt.txt", patterns))

        self.assertFalse(is_path_ignored("src/auth.py", patterns))
        self.assertFalse(is_path_ignored("docs/other/prompt.txt", patterns))

    def test_filter_ignored_lines_applies_file_and_inline_ignores(self) -> None:
        lines = [
            AddedLine("tests/fixtures/fake.py", 1, 'KEY = "sk_live_1234567890abcdef1234"'),
            AddedLine("src/app.py", 10, 'TEST_KEY = "sk_live_1234567890abcdef1234"  # leakguard:ignore'),
            AddedLine("src/app.py", 11, 'REAL_KEY = "sk_live_1234567890abcdef1234"'),
        ]
        self.assertTrue(has_inline_ignore(lines[1].content))
        self.assertFalse(has_inline_ignore(lines[2].content))

        kept, ignored_count = filter_ignored_lines(lines, ["tests/fixtures/"])
        self.assertEqual(ignored_count, 2)
        self.assertEqual(kept, [lines[2]])


class Stage4CliIntegrationTests(unittest.TestCase):
    """End-to-end tests for `--staged`, `--json`, ignore rules, and exit codes."""

    def _run_git(self, repo: Path, *args: str) -> None:
        subprocess.run(
            ["git", *args],
            cwd=repo,
            check=True,
            capture_output=True,
            text=True,
        )

    def _init_repo(self, repo: Path) -> None:
        self._run_git(repo, "init")
        self._run_git(repo, "config", "user.name", "Test User")
        self._run_git(repo, "config", "user.email", "test@example.com")

    def test_exit_code_zero_when_all_findings_are_ignored(self) -> None:
        fake_stripe = "sk_live_" + "51H8xYzAbCdEfGhIj9x2a"
        with tempfile.TemporaryDirectory() as tmpdir:
            repo = Path(tmpdir)
            self._init_repo(repo)

            (repo / ".leakguardignore").write_text("fixtures/\n", encoding="utf-8")
            (repo / "fixtures").mkdir()
            (repo / "fixtures" / "keys.py").write_text(
                f'STRIPE = "{fake_stripe}"\n',
                encoding="utf-8",
            )
            (repo / "app.py").write_text(
                f'TEST_STRIPE = "{fake_stripe}"  # leakguard:ignore\n',
                encoding="utf-8",
            )
            self._run_git(repo, "add", ".leakguardignore", "fixtures/keys.py", "app.py")

            stdout = io.StringIO()
            with redirect_stdout(stdout):
                exit_code = cli_main(["--staged", "--repo", str(repo)])

            self.assertEqual(exit_code, 0)
            self.assertIn("2 line(s) ignored", stdout.getvalue())

            json_stdout = io.StringIO()
            with redirect_stdout(json_stdout):
                json_exit = cli_main(["--staged", "--json", "--repo", str(repo)])

            self.assertEqual(json_exit, 0)
            data = json.loads(json_stdout.getvalue())
            self.assertEqual(data["findings"], [])
            self.assertEqual(data["summary"]["total_findings"], 0)
            self.assertEqual(data["summary"]["ignored_lines"], 2)

    def test_json_and_terminal_output_when_findings_remain_after_ignores(self) -> None:
        fake_stripe = "sk_live_" + "51H8xYzAbCdEfGhIj9x2a"
        raw_email = "alice.smith@acme.com"

        with tempfile.TemporaryDirectory() as tmpdir:
            repo = Path(tmpdir)
            self._init_repo(repo)

            (repo / ".leakguardignore").write_text("*.ignored.py\n", encoding="utf-8")
            (repo / "sample.ignored.py").write_text(
                f'IGNORED = "{fake_stripe}"\n',
                encoding="utf-8",
            )
            (repo / "service.py").write_text(
                "\n".join(
                    [
                        f'SKIPPED = "{fake_stripe}"  # leakguard:ignore',
                        f'STRIPE_KEY = "{fake_stripe}"',
                        f'OWNER_EMAIL = "{raw_email}"',
                    ]
                )
                + "\n",
                encoding="utf-8",
            )
            self._run_git(repo, "add", ".leakguardignore", "sample.ignored.py", "service.py")

            # Terminal mode
            term_out = io.StringIO()
            term_err = io.StringIO()
            with redirect_stdout(term_out), redirect_stderr(term_err):
                term_exit = cli_main(["--repo", str(repo)])

            self.assertEqual(term_exit, 1)
            output = term_out.getvalue()
            self.assertIn("[HIGH] [secret] [stripe_key] service.py:2:", output)
            self.assertIn("sk_live_...9x2a", output)
            self.assertIn("[MEDIUM] [pii] [email_address] service.py:3:", output)
            self.assertIn("a***h@acme.com", output)
            self.assertNotIn(fake_stripe, output)
            self.assertNotIn(raw_email, output)
            self.assertNotIn("sample.ignored.py", output)

            # JSON mode
            json_out = io.StringIO()
            with redirect_stdout(json_out):
                json_exit = cli_main(["--staged", "--json", "--repo", str(repo)])

            self.assertEqual(json_exit, 1)
            raw_json = json_out.getvalue()
            self.assertNotIn(fake_stripe, raw_json)
            self.assertNotIn(raw_email, raw_json)

            payload = json.loads(raw_json)
            self.assertEqual(payload["summary"]["total_findings"], 2)
            self.assertEqual(payload["summary"]["ignored_lines"], 2)
            self.assertEqual(
                [item["rule_name"] for item in payload["findings"]],
                ["stripe_key", "email_address"],
            )
            self.assertEqual(
                [item["severity"] for item in payload["findings"]],
                ["high", "medium"],
            )

    def test_loads_repo_root_ignore_when_invoked_from_subdirectory(self) -> None:
        fake_stripe = "sk_live_" + "51H8xYzAbCdEfGhIj9x2a"
        with tempfile.TemporaryDirectory() as tmpdir:
            repo = Path(tmpdir)
            self._init_repo(repo)

            (repo / ".leakguardignore").write_text("fixtures/\n", encoding="utf-8-sig")
            subdir = repo / "fixtures" / "nested"
            subdir.mkdir(parents=True)
            (subdir / "keys.py").write_text(f'KEY = "{fake_stripe}"\n', encoding="utf-8")
            self._run_git(repo, "add", ".leakguardignore", "fixtures/nested/keys.py")

            stdout = io.StringIO()
            with redirect_stdout(stdout):
                exit_code = cli_main(["--staged", "--repo", str(subdir)])

            self.assertEqual(exit_code, 0)
            self.assertIn("1 line(s) ignored", stdout.getvalue())


if __name__ == "__main__":
    unittest.main()
