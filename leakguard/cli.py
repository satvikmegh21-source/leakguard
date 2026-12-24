"""Command-line entrypoint for leakguard."""

from __future__ import annotations

import argparse
import json
from pathlib import Path
import sys
from typing import Sequence

from leakguard.diff_reader import DiffReaderError, get_repo_root, read_staged_added_lines
from leakguard.ignore import filter_ignored_lines, load_ignore_patterns
from leakguard.pii_and_prompts import PiiPromptFinding, scan_pii_and_prompts
from leakguard.secrets import SecretFinding, scan_added_lines

Finding = SecretFinding | PiiPromptFinding


def build_parser() -> argparse.ArgumentParser:
    """Create the argument parser for leakguard."""
    parser = argparse.ArgumentParser(
        prog="leakguard",
        description=(
            "Scan newly added staged git diff lines for secrets, PII, "
            "and prompt-leak indicators."
        ),
    )
    parser.add_argument(
        "--staged",
        action="store_true",
        default=True,
        help="Scan staged git diff changes (default).",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        dest="json_output",
        help="Output findings as machine-readable JSON.",
    )
    parser.add_argument(
        "--repo",
        type=Path,
        default=None,
        help="Path to the git repository (defaults to the current directory).",
    )
    return parser


def _finding_to_dict(finding: Finding) -> dict[str, object]:
    return {
        "category": finding.category,
        "severity": finding.severity,
        "rule_name": finding.rule_name,
        "description": finding.description,
        "file_path": finding.file_path,
        "line_number": finding.line_number,
        "masked_value": finding.masked_value,
    }


def _format_terminal_finding(finding: Finding) -> str:
    return (
        f"[{finding.severity.upper()}] [{finding.category}] [{finding.rule_name}] "
        f"{finding.file_path}:{finding.line_number}: "
        f"{finding.description} -> {finding.masked_value}"
    )


def main(argv: Sequence[str] | None = None) -> int:
    """Run leakguard on staged git changes after applying ignore rules.

    Exit codes:
        0: No findings remain after ignore rules.
        1: One or more findings remain, or reading the git diff failed.
    """
    parser = build_parser()
    args = parser.parse_args(argv)

    try:
        repo_root = get_repo_root(args.repo)
        added_lines = read_staged_added_lines(repo_path=repo_root)
    except DiffReaderError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1

    ignore_patterns = load_ignore_patterns(repo_path=repo_root)
    scannable_lines, ignored_count = filter_ignored_lines(added_lines, ignore_patterns)

    secret_findings = scan_added_lines(scannable_lines)
    pii_prompt_findings = scan_pii_and_prompts(scannable_lines)
    findings: list[Finding] = sorted(
        [*secret_findings, *pii_prompt_findings],
        key=lambda item: (item.file_path, item.line_number, item.category, item.rule_name),
    )

    if args.json_output:
        payload = {
            "findings": [_finding_to_dict(item) for item in findings],
            "summary": {
                "scanned_lines": len(scannable_lines),
                "ignored_lines": ignored_count,
                "total_findings": len(findings),
            },
        }
        print(json.dumps(payload, indent=2))
        return 1 if findings else 0

    if not added_lines:
        print("No newly added lines found in staged changes.")
        return 0

    if not findings:
        if ignored_count > 0:
            print(
                f"No secrets, PII, or prompt leaks found across {len(scannable_lines)} "
                f"scanned line(s) ({ignored_count} line(s) ignored)."
            )
        else:
            print(
                f"No secrets, PII, or prompt leaks found across {len(scannable_lines)} added line(s)."
            )
        return 0

    for finding in findings:
        print(_format_terminal_finding(finding))

    print(f"Found {len(findings)} potential issue(s).", file=sys.stderr)
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
