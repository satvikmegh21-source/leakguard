"""Tests for Stage 6 scan modes: --unstaged, --range, and --path."""

from __future__ import annotations

from contextlib import redirect_stderr, redirect_stdout
import io
import json
from pathlib import Path
import subprocess
import tempfile
import unittest

from leakguard.cli import main as cli_main
from leakguard.diff_reader import (
    AddedLine,
    DiffReaderError,
    read_path_lines,
    read_range_added_lines,
    read_unstaged_added_lines,
)


class ScanModesIntegrationTests(unittest.TestCase):
    """Tests for unstaged diffs, commit ranges, and file/directory path scans."""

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

    def test_unstaged_mode_scans_only_working_tree_changes(self) -> None:
        fake_stripe = "sk_live_" + "51H8xYzAbCdEfGhIj9x2a"
        with tempfile.TemporaryDirectory() as tmpdir:
            repo = Path(tmpdir)
            self._init_repo(repo)

            app = repo / "app.py"
            app.write_text("APP_ENV = 'dev'\n", encoding="utf-8")
            self._run_git(repo, "add", "app.py")
            self._run_git(repo, "commit", "-m", "initial")

            # Stage a clean change first.
            app.write_text("APP_ENV = 'prod'\n", encoding="utf-8")
            self._run_git(repo, "add", "app.py")

            # Add an unstaged secret in the working tree.
            app.write_text(f"APP_ENV = 'prod'\nKEY = '{fake_stripe}'\n", encoding="utf-8")

            unstaged = read_unstaged_added_lines(repo)
            self.assertEqual(
                unstaged,
                [AddedLine(file_path="app.py", line_number=2, content=f"KEY = '{fake_stripe}'")],
            )

            # Default --staged is clean, while --unstaged flags the working-tree leak.
            with redirect_stdout(io.StringIO()):
                self.assertEqual(cli_main(["--staged", "--repo", str(repo)]), 0)

            json_out = io.StringIO()
            with redirect_stdout(json_out):
                exit_code = cli_main(["--unstaged", "--json", "--repo", str(repo)])

            self.assertEqual(exit_code, 1)
            payload = json.loads(json_out.getvalue())
            self.assertEqual(payload["summary"]["mode"], "unstaged")
            self.assertEqual(payload["summary"]["total_findings"], 1)
            self.assertEqual(payload["findings"][0]["rule_name"], "stripe_key")

    def test_range_mode_scans_added_lines_across_commits(self) -> None:
        fake_aws = "AKIA" + "IOSFODNN7EXAMPLE"
        with tempfile.TemporaryDirectory() as tmpdir:
            repo = Path(tmpdir)
            self._init_repo(repo)

            cfg = repo / "cfg.py"
            cfg.write_text("DEBUG = False\n", encoding="utf-8")
            self._run_git(repo, "add", "cfg.py")
            self._run_git(repo, "commit", "-m", "commit 1")

            cfg.write_text(f"DEBUG = False\nAWS = '{fake_aws}'\n", encoding="utf-8")
            self._run_git(repo, "add", "cfg.py")
            self._run_git(repo, "commit", "-m", "commit 2")

            range_lines = read_range_added_lines("HEAD~1..HEAD", repo_path=repo)
            self.assertEqual(
                range_lines,
                [AddedLine(file_path="cfg.py", line_number=2, content=f"AWS = '{fake_aws}'")],
            )

            json_out = io.StringIO()
            with redirect_stdout(json_out):
                exit_code = cli_main(["--range", "HEAD~1..HEAD", "--json", "--repo", str(repo)])

            self.assertEqual(exit_code, 1)
            payload = json.loads(json_out.getvalue())
            self.assertEqual(payload["summary"]["mode"], "range")
            self.assertEqual(payload["findings"][0]["rule_name"], "aws_access_key")

    def test_range_mode_rejects_empty_or_flag_like_ranges(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            repo = Path(tmpdir)
            self._init_repo(repo)
            with self.assertRaises(DiffReaderError):
                read_range_added_lines("", repo_path=repo)
            with self.assertRaises(DiffReaderError):
                read_range_added_lines("--output=/tmp/evil", repo_path=repo)

    def test_path_mode_scans_non_git_directory_and_skips_binary_and_lockfiles(self) -> None:
        fake_stripe = "sk_live_" + "51H8xYzAbCdEfGhIj9x2a"
        with tempfile.TemporaryDirectory() as tmpdir:
            folder = Path(tmpdir)
            (folder / ".leakguardignore").write_text("ignored_dir/\n", encoding="utf-8")
            (folder / "ignored_dir").mkdir()
            (folder / "ignored_dir" / "fake.py").write_text(
                f'KEY = "{fake_stripe}"\n', encoding="utf-8"
            )
            (folder / "package-lock.json").write_text(
                f'{{"token": "{fake_stripe}"}}\n', encoding="utf-8"
            )
            (folder / "image.bin").write_bytes(b"\x00\x01\x02\xff")
            (folder / "notes.txt").write_text(
                "Contact: alice.smith@acme.com\n"
                f'SKIP = "{fake_stripe}"  # leakguard:ignore\n',
                encoding="utf-8",
            )

            raw_lines = read_path_lines(folder)
            file_paths = {line.file_path for line in raw_lines}
            self.assertNotIn("package-lock.json", file_paths)
            self.assertNotIn("image.bin", file_paths)
            self.assertIn("notes.txt", file_paths)

            json_out = io.StringIO()
            with redirect_stdout(json_out):
                exit_code = cli_main(["--path", str(folder), "--json"])

            self.assertEqual(exit_code, 1)
            payload = json.loads(json_out.getvalue())
            self.assertEqual(payload["summary"]["mode"], "path")
            self.assertEqual(payload["summary"]["total_findings"], 1)
            self.assertEqual(payload["findings"][0]["rule_name"], "email_address")
            self.assertEqual(payload["findings"][0]["file_path"], "notes.txt")
            self.assertEqual(payload["findings"][0]["line_number"], 1)

    def test_path_mode_single_file_and_missing_path(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            sample = Path(tmpdir) / "clean.py"
            sample.write_text("print('hello world')\n", encoding="utf-8")

            stdout = io.StringIO()
            with redirect_stdout(stdout):
                exit_code = cli_main(["--path", str(sample)])
            self.assertEqual(exit_code, 0)

            stderr = io.StringIO()
            with redirect_stderr(stderr):
                missing_exit = cli_main(["--path", str(Path(tmpdir) / "missing.py")])
            self.assertEqual(missing_exit, 1)
            self.assertIn("does not exist", stderr.getvalue())

    def test_mutually_exclusive_mode_flags_rejected(self) -> None:
        with redirect_stderr(io.StringIO()):
            with self.assertRaises(SystemExit) as ctx:
                cli_main(["--staged", "--unstaged"])
            self.assertEqual(ctx.exception.code, 2)


if __name__ == "__main__":
    unittest.main()
