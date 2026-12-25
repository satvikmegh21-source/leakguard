"""Tests for Stage 8 local Git pre-commit hook install, execution, bypass, and removal."""

from __future__ import annotations

from contextlib import redirect_stderr, redirect_stdout
import io
from pathlib import Path
import stat
import subprocess
import tempfile
import unittest

from leakguard.cli import main as cli_main
from leakguard.hooks import (
    HOOK_MARKER,
    HookError,
    install_pre_commit_hook,
    uninstall_pre_commit_hook,
)


class PreCommitHookTests(unittest.TestCase):
    """Tests for installing, running, bypassing, and uninstalling the pre-commit hook."""

    def _run_git(self, repo: Path, *args: str, check: bool = True) -> subprocess.CompletedProcess[str]:
        return subprocess.run(
            ["git", *args],
            cwd=repo,
            check=check,
            capture_output=True,
            text=True,
        )

    def _init_repo(self, repo: Path) -> None:
        self._run_git(repo, "init")
        self._run_git(repo, "config", "user.name", "Test User")
        self._run_git(repo, "config", "user.email", "test@example.com")

    def test_install_refuses_to_overwrite_unrelated_hook_without_force(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            repo = Path(tmpdir)
            self._init_repo(repo)

            custom_hook = repo / ".git" / "hooks" / "pre-commit"
            custom_hook.parent.mkdir(parents=True, exist_ok=True)
            custom_hook.write_text("#!/bin/sh\necho custom hook\n", encoding="utf-8")

            with self.assertRaisesRegex(HookError, "already exists"):
                install_pre_commit_hook(repo)

            # Uninstall must also refuse to delete a non-leakguard hook.
            with self.assertRaisesRegex(HookError, "not created by leakguard"):
                uninstall_pre_commit_hook(repo)

            # `--force` replaces it cleanly.
            installed = install_pre_commit_hook(repo, force=True)
            self.assertEqual(installed, custom_hook)
            self.assertIn(HOOK_MARKER, custom_hook.read_text(encoding="utf-8"))

    def test_hook_blocks_leaked_commit_allows_no_verify_and_clean_commit(self) -> None:
        fake_stripe = "sk_live_" + "51H8xYzAbCdEfGhIj9x2a"
        with tempfile.TemporaryDirectory() as tmpdir:
            repo = Path(tmpdir)
            self._init_repo(repo)

            # Install via CLI command.
            install_out = io.StringIO()
            with redirect_stdout(install_out):
                code = cli_main(["install-hook", "--repo", str(repo)])
            self.assertEqual(code, 0)

            hook_path = repo / ".git" / "hooks" / "pre-commit"
            self.assertTrue(hook_path.is_file())
            self.assertTrue(bool(hook_path.stat().st_mode & stat.S_IXUSR))
            hook_content = hook_path.read_text(encoding="utf-8")
            self.assertNotIn("command -v", hook_content)
            self.assertIn("-m leakguard --staged", hook_content)

            # 1. Stage a clean file -> `git commit` succeeds.
            app_file = repo / "app.py"
            app_file.write_text("print('clean')\n", encoding="utf-8")
            self._run_git(repo, "add", "app.py")
            clean_commit = self._run_git(repo, "commit", "-m", "clean commit", check=False)
            self.assertEqual(clean_commit.returncode, 0, msg=clean_commit.stderr)

            # 2. Stage a fake secret -> `git commit` is blocked by the hook.
            app_file.write_text(f'STRIPE = "{fake_stripe}"\n', encoding="utf-8")
            self._run_git(repo, "add", "app.py")
            blocked_commit = self._run_git(repo, "commit", "-m", "leaked commit", check=False)
            self.assertNotEqual(blocked_commit.returncode, 0)
            combined_output = blocked_commit.stdout + blocked_commit.stderr
            self.assertIn("stripe_key", combined_output)
            self.assertNotIn(fake_stripe, combined_output)

            # Ensure no untracked temp files were left behind in the repo.
            status = self._run_git(repo, "status", "--porcelain")
            self.assertEqual(status.stdout.splitlines(), ["M  app.py"])

            # 3. `--no-verify` bypasses the hook temporarily when needed.
            bypass_commit = self._run_git(
                repo, "commit", "--no-verify", "-m", "emergency bypass", check=False
            )
            self.assertEqual(bypass_commit.returncode, 0, msg=bypass_commit.stderr)

            # 4. Uninstall via CLI removes the hook cleanly.
            uninstall_out = io.StringIO()
            with redirect_stdout(uninstall_out):
                rm_code = cli_main(["uninstall-hook", "--repo", str(repo)])
            self.assertEqual(rm_code, 0)
            self.assertFalse(hook_path.exists())

            # Uninstalling again reports gracefully with exit code 0.
            again_out = io.StringIO()
            with redirect_stdout(again_out):
                again_code = cli_main(["uninstall-hook", "--repo", str(repo)])
            self.assertEqual(again_code, 0)
            self.assertIn("No pre-commit hook found", again_out.getvalue())

    def test_install_hook_on_non_git_dir_exits_with_error(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            stderr = io.StringIO()
            with redirect_stderr(stderr):
                code = cli_main(["install-hook", "--repo", tmpdir])
            self.assertEqual(code, 1)
            self.assertIn("Not a valid git repository", stderr.getvalue())


if __name__ == "__main__":
    unittest.main()
