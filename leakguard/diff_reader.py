"""Read and parse staged git diffs to extract newly added lines."""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path, PurePosixPath
import re
import subprocess

LOCKFILE_NAMES: frozenset[str] = frozenset(
    {
        "package-lock.json",
        "pnpm-lock.yaml",
        "yarn.lock",
        "poetry.lock",
        "Cargo.lock",
        "composer.lock",
    }
)

# Matches unified diff hunk headers such as:
#   @@ -10,5 +12,7 @@ def foo():
#   @@ -0,0 +1 @@
_HUNK_HEADER_RE = re.compile(r"^@@ -\d+(?:,\d+)? \+(\d+)(?:,\d+)? @@")


class DiffReaderError(RuntimeError):
    """Raised when running `git diff --staged` fails."""


@dataclass(frozen=True)
class AddedLine:
    """Represents a single newly added line from a staged unified diff."""

    file_path: str
    line_number: int
    content: str


def is_lockfile(file_path: str) -> bool:
    """Return True if the file path points to a known lockfile."""
    return PurePosixPath(file_path).name in LOCKFILE_NAMES


def _parse_target_path(header_line: str) -> str | None:
    """Extract the destination file path from a `+++ ` diff header line.

    Returns None for deleted files (`+++ /dev/null`).
    """
    raw_path = header_line[4:].strip()
    if raw_path == "/dev/null":
        return None

    # Git wraps paths containing spaces or special characters in double quotes.
    if raw_path.startswith('"') and raw_path.endswith('"') and len(raw_path) >= 2:
        raw_path = raw_path[1:-1]

    if raw_path.startswith("b/"):
        return raw_path[2:]
    return raw_path


def _validate_repo_cwd(repo_path: str | Path | None) -> str | None:
    if repo_path is None:
        return None
    path = Path(repo_path)
    if not path.exists():
        raise DiffReaderError(f"Repository path does not exist: {path}")
    if not path.is_dir():
        raise DiffReaderError(f"Repository path is not a directory: {path}")
    return str(path)


def get_repo_root(repo_path: str | Path | None = None) -> Path:
    """Return the top-level directory of the git repository."""
    cwd = _validate_repo_cwd(repo_path)
    try:
        result = subprocess.run(
            ["git", "rev-parse", "--show-toplevel"],
            cwd=cwd,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            check=False,
        )
    except FileNotFoundError as exc:
        raise DiffReaderError("`git` executable was not found on PATH.") from exc

    if result.returncode != 0:
        error_detail = result.stderr.strip() or f"exit code {result.returncode}"
        raise DiffReaderError(f"Not a valid git repository: {error_detail}")

    return Path(result.stdout.strip())


def get_staged_diff(repo_path: str | Path | None = None) -> str:
    """Run `git diff --staged` and return the raw unified diff text."""
    command = [
        "git",
        "diff",
        "--staged",
        "--no-color",
        "--src-prefix=a/",
        "--dst-prefix=b/",
    ]
    cwd = _validate_repo_cwd(repo_path)

    try:
        result = subprocess.run(
            command,
            cwd=cwd,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            check=False,
        )
    except FileNotFoundError as exc:
        raise DiffReaderError("`git` executable was not found on PATH.") from exc

    if result.returncode != 0:
        error_detail = result.stderr.strip() or f"exit code {result.returncode}"
        raise DiffReaderError(f"Failed to read staged diff: {error_detail}")

    return result.stdout


def parse_unified_diff(diff_text: str) -> list[AddedLine]:
    """Parse unified diff output and return only newly added lines.

    Ignores file headers (`+++`), deleted lines (`-`), context lines (` `),
    binary files, and common lockfiles.
    """
    added_lines: list[AddedLine] = []
    current_file: str | None = None
    skip_current_file = False
    in_hunk = False
    new_line_number: int | None = None

    for line in diff_text.splitlines():
        if line.startswith("diff --git "):
            current_file = None
            skip_current_file = False
            in_hunk = False
            new_line_number = None
            continue

        if not in_hunk:
            if line.startswith("Binary files ") or line == "GIT binary patch":
                skip_current_file = True
                continue

            if line.startswith("+++ "):
                parsed_path = _parse_target_path(line)
                if parsed_path is None or is_lockfile(parsed_path):
                    current_file = None
                    skip_current_file = True
                else:
                    current_file = parsed_path
                    skip_current_file = False
                continue

        hunk_match = _HUNK_HEADER_RE.match(line)
        if hunk_match:
            new_line_number = int(hunk_match.group(1))
            in_hunk = True
            continue

        if not in_hunk or skip_current_file or current_file is None or new_line_number is None:
            continue

        if line.startswith("+"):
            added_lines.append(
                AddedLine(
                    file_path=current_file,
                    line_number=new_line_number,
                    content=line[1:],
                )
            )
            new_line_number += 1
        elif line.startswith(" "):
            new_line_number += 1
        elif line.startswith("-"):
            # Deleted lines do not exist in the new file, so the new line counter stays unchanged.
            continue
        elif line.startswith("\\"):
            # Marker lines like "\ No newline at end of file" do not advance line numbers.
            continue

    return added_lines


def read_staged_added_lines(repo_path: str | Path | None = None) -> list[AddedLine]:
    """Run `git diff --staged` and return parsed newly added lines."""
    diff_text = get_staged_diff(repo_path=repo_path)
    return parse_unified_diff(diff_text)
