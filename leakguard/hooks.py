"""Install and uninstall a reversible local Git pre-commit hook for leakguard."""

from __future__ import annotations

from pathlib import Path
import shlex
import stat
import subprocess
import sys

from leakguard.diff_reader import DiffReaderError, get_repo_root

HOOK_MARKER = "# Managed by leakguard"


class HookError(RuntimeError):
    """Raised when installing or uninstalling the pre-commit hook fails."""


def get_hooks_dir(repo_path: str | Path | None = None) -> Path:
    """Resolve the active Git hooks directory for the repository."""
    try:
        repo_root = get_repo_root(repo_path)
    except DiffReaderError as exc:
        raise HookError(str(exc)) from exc

    result = subprocess.run(
        ["git", "rev-parse", "--git-path", "hooks"],
        cwd=str(repo_root),
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        check=False,
    )
    if result.returncode != 0:
        detail = result.stderr.strip() or f"exit code {result.returncode}"
        raise HookError(f"Could not locate Git hooks directory: {detail}")

    raw_hooks_path = Path(result.stdout.strip())
    if raw_hooks_path.is_absolute():
        return raw_hooks_path
    return (repo_root / raw_hooks_path).resolve()


def render_pre_commit_hook(
    python_executable: str | None = None,
    package_root: Path | None = None,
) -> str:
    """Generate a POSIX shell pre-commit hook that runs `leakguard --staged`."""
    python_bin = shlex.quote(python_executable or sys.executable)
    pkg_dir = package_root if package_root is not None else Path(__file__).resolve().parent.parent
    quoted_pkg_dir = shlex.quote(str(pkg_dir))

    return "\n".join(
        [
            "#!/bin/sh",
            HOOK_MARKER,
            "# Automatically scans staged changes before `git commit`.",
            "# Bypass temporarily with: git commit --no-verify",
            "",
            "if command -v leakguard >/dev/null 2>&1; then",
            "    exec leakguard --staged",
            "fi",
            "",
            f'PYTHONPATH={quoted_pkg_dir}"${{PYTHONPATH:+:$PYTHONPATH}}" exec {python_bin} -m leakguard --staged',
            "",
        ]
    )


def install_pre_commit_hook(
    repo_path: str | Path | None = None,
    force: bool = False,
) -> Path:
    """Install the leakguard pre-commit hook into the repository's hooks directory."""
    hooks_dir = get_hooks_dir(repo_path)
    hook_path = hooks_dir / "pre-commit"

    if hook_path.exists():
        existing = hook_path.read_text(encoding="utf-8", errors="replace")
        if HOOK_MARKER not in existing and not force:
            raise HookError(
                f"A pre-commit hook already exists at '{hook_path}'. "
                "Inspect it first or pass `--force` to overwrite it."
            )

    hooks_dir.mkdir(parents=True, exist_ok=True)
    hook_path.write_text(render_pre_commit_hook(), encoding="utf-8")

    # Ensure executable permission bits are set for owner, group, and others.
    current_mode = hook_path.stat().st_mode
    hook_path.chmod(current_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)
    return hook_path


def uninstall_pre_commit_hook(repo_path: str | Path | None = None) -> tuple[bool, Path]:
    """Remove the leakguard pre-commit hook if it was installed by leakguard.

    Returns:
        `(removed, hook_path)` where `removed` is True if a leakguard hook was deleted,
        and False if no pre-commit hook existed.
    """
    hooks_dir = get_hooks_dir(repo_path)
    hook_path = hooks_dir / "pre-commit"

    if not hook_path.exists():
        return False, hook_path

    existing = hook_path.read_text(encoding="utf-8", errors="replace")
    if HOOK_MARKER not in existing:
        raise HookError(
            f"Pre-commit hook at '{hook_path}' was not created by leakguard; "
            "refusing to delete it."
        )

    hook_path.unlink()
    return True, hook_path
