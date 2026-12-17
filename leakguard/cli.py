"""Minimal Stage 1 CLI entrypoint for leakguard."""

from __future__ import annotations

import argparse
from pathlib import Path
import sys
from typing import Sequence

from leakguard.diff_reader import DiffReaderError, read_staged_added_lines


def build_parser() -> argparse.ArgumentParser:
    """Create the argument parser for the Stage 1 CLI."""
    parser = argparse.ArgumentParser(
        prog="leakguard",
        description="Inspect newly added lines in staged git changes (Stage 1).",
    )
    parser.add_argument(
        "--repo",
        type=Path,
        default=None,
        help="Path to the git repository (defaults to the current directory).",
    )
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    """Run the Stage 1 CLI and print newly added staged lines."""
    parser = build_parser()
    args = parser.parse_args(argv)

    try:
        added_lines = read_staged_added_lines(repo_path=args.repo)
    except DiffReaderError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1

    if not added_lines:
        print("No newly added lines found in staged changes.")
        return 0

    for item in added_lines:
        print(f"{item.file_path}:{item.line_number}: {item.content}")

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
