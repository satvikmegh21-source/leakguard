"""Load `.leakguardignore` patterns and filter ignored files or inline-tagged lines."""

from __future__ import annotations

from fnmatch import fnmatch
from pathlib import Path, PurePosixPath
from typing import Iterable

from leakguard.diff_reader import AddedLine

IGNORE_FILENAME = ".leakguardignore"
INLINE_IGNORE_TAG = "leakguard:ignore"


def load_ignore_patterns(repo_path: str | Path | None = None) -> list[str]:
    """Read ignore patterns from `.leakguardignore` in `repo_path` (if present).

    Blank lines and lines starting with `#` are skipped.
    """
    base_dir = Path(repo_path) if repo_path is not None else Path.cwd()
    ignore_file = base_dir / IGNORE_FILENAME
    if not ignore_file.is_file():
        return []

    patterns: list[str] = []
    for raw_line in ignore_file.read_text(encoding="utf-8-sig", errors="replace").splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        patterns.append(line.replace("\\", "/"))
    return patterns


def is_path_ignored(file_path: str, patterns: Iterable[str]) -> bool:
    """Return True if `file_path` matches any `.leakguardignore` path or glob pattern."""
    normalized_path = file_path.replace("\\", "/").lstrip("./")
    basename = PurePosixPath(normalized_path).name

    for raw_pattern in patterns:
        pattern = raw_pattern.lstrip("./")
        if not pattern:
            continue

        # Directory pattern such as `tests/fixtures/`
        if pattern.endswith("/"):
            prefix = pattern.rstrip("/")
            if normalized_path == prefix or normalized_path.startswith(f"{prefix}/"):
                return True
            continue

        # Pattern without `/` matches either the full path or the filename anywhere.
        if "/" not in pattern:
            if fnmatch(basename, pattern) or fnmatch(normalized_path, pattern):
                return True
            continue

        # Support leading `**/` matching files at the repo root as well as nested dirs.
        if pattern.startswith("**/") and fnmatch(normalized_path, pattern[3:]):
            return True

        if fnmatch(normalized_path, pattern):
            return True

    return False


def has_inline_ignore(line_content: str) -> bool:
    """Return True if the line contains the inline `leakguard:ignore` marker."""
    return INLINE_IGNORE_TAG in line_content.lower()


def filter_ignored_lines(
    added_lines: Iterable[AddedLine],
    patterns: Iterable[str],
) -> tuple[list[AddedLine], int]:
    """Filter out lines ignored via `.leakguardignore` or `leakguard:ignore`.

    Returns:
        A tuple of `(kept_lines, ignored_count)`.
    """
    pattern_list = list(patterns)
    kept_lines: list[AddedLine] = []
    ignored_count = 0

    for added_line in added_lines:
        if is_path_ignored(added_line.file_path, pattern_list) or has_inline_ignore(
            added_line.content
        ):
            ignored_count += 1
            continue
        kept_lines.append(added_line)

    return kept_lines, ignored_count
