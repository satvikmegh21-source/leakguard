"""Command-line entrypoint for leakguard."""

from __future__ import annotations

import argparse
import json
from pathlib import Path
import sys
from typing import Sequence

from leakguard.config import (
    ConfigError,
    CustomFinding,
    apply_custom_allowlist,
    load_project_config,
    scan_custom_rules,
)
from leakguard.diff_reader import (
    AddedLine,
    DiffReaderError,
    get_repo_root,
    read_path_lines,
    read_range_added_lines,
    read_staged_added_lines,
    read_unstaged_added_lines,
)
from leakguard.hooks import HookError, install_pre_commit_hook, uninstall_pre_commit_hook
from leakguard.ignore import filter_ignored_lines, load_ignore_patterns
from leakguard.pii_and_prompts import PiiPromptFinding, scan_pii_and_prompts
from leakguard.secrets import SecretFinding, scan_added_lines

Finding = SecretFinding | PiiPromptFinding | CustomFinding


def build_parser() -> argparse.ArgumentParser:
    """Create the argument parser for leakguard scan modes."""
    parser = argparse.ArgumentParser(
        prog="leakguard",
        description=(
            "Scan staged diffs, unstaged diffs, commit ranges, or file/directory "
            "targets for secrets, PII, and prompt-leak indicators."
        ),
        epilog=(
            "Hook management commands:\n"
            "  leakguard install-hook [--repo PATH] [--force]    Install Git pre-commit hook\n"
            "  leakguard uninstall-hook [--repo PATH]            Remove leakguard Git pre-commit hook"
        ),
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )

    mode_group = parser.add_mutually_exclusive_group()
    mode_group.add_argument(
        "--staged",
        action="store_true",
        help="Scan staged git diff changes (default).",
    )
    mode_group.add_argument(
        "--unstaged",
        action="store_true",
        help="Scan unstaged working-tree changes.",
    )
    mode_group.add_argument(
        "--range",
        dest="rev_range",
        metavar="REV_RANGE",
        help="Scan newly added lines across a commit range (e.g. HEAD~1..HEAD).",
    )
    mode_group.add_argument(
        "--path",
        dest="target_path",
        type=Path,
        metavar="FILE_OR_DIR",
        help="Scan text lines in a file or directory directly without git diff.",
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
    parser.add_argument(
        "--config",
        dest="config_path",
        type=Path,
        default=None,
        help="Optional path to a .leakguard.json or .leakguard.toml config file.",
    )
    return parser


def _build_hook_parser(action: str) -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog=f"leakguard {action}",
        description=(
            "Install a local Git pre-commit hook that runs `leakguard --staged`."
            if action == "install-hook"
            else "Remove the leakguard-managed Git pre-commit hook."
        ),
    )
    parser.add_argument(
        "--repo",
        type=Path,
        default=None,
        help="Path to the git repository (defaults to the current directory).",
    )
    if action == "install-hook":
        parser.add_argument(
            "--force",
            action="store_true",
            help="Overwrite an existing non-leakguard pre-commit hook.",
        )
    return parser


def _run_hook_command(action: str, rest_args: Sequence[str]) -> int:
    parser = _build_hook_parser(action)
    args = parser.parse_args(rest_args)
    try:
        if action == "install-hook":
            hook_path = install_pre_commit_hook(repo_path=args.repo, force=args.force)
            print(f"Installed leakguard pre-commit hook at: {hook_path}")
            print("Test it by staging a change and running `git commit`.")
            print("Bypass temporarily when needed with: git commit --no-verify")
            return 0

        removed, hook_path = uninstall_pre_commit_hook(repo_path=args.repo)
        if removed:
            print(f"Removed leakguard pre-commit hook: {hook_path}")
        else:
            print(f"No pre-commit hook found at: {hook_path}")
        return 0
    except HookError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1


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


def _collect_lines(args: argparse.Namespace) -> tuple[str, list[AddedLine], Path]:
    """Collect input lines and the project base directory for the selected mode."""
    if args.target_path is not None:
        target = (
            args.repo / args.target_path
            if args.repo is not None and not args.target_path.is_absolute()
            else args.target_path
        )
        probe_dir = (
            args.repo
            if args.repo is not None
            else (target if target.is_dir() else target.parent)
        )
        base_for_paths: Path | None = None
        ignore_base = target if target.is_dir() else target.parent
        try:
            if probe_dir.exists():
                git_root = get_repo_root(probe_dir)
                ignore_base = git_root
                base_for_paths = git_root
        except DiffReaderError:
            pass

        lines = read_path_lines(target, base_path=base_for_paths)
        return "path", lines, ignore_base

    repo_root = get_repo_root(args.repo)
    if args.unstaged:
        return "unstaged", read_unstaged_added_lines(repo_path=repo_root), repo_root
    if args.rev_range is not None:
        return (
            "range",
            read_range_added_lines(args.rev_range, repo_path=repo_root),
            repo_root,
        )
    return "staged", read_staged_added_lines(repo_path=repo_root), repo_root


def main(argv: Sequence[str] | None = None) -> int:
    """Run leakguard scan or hook management command.

    Exit codes:
        0: Command succeeded (or no findings remain after ignore/allowlist rules).
        1: One or more findings remain, or reading input/config/hooks failed.
    """
    raw_argv = list(sys.argv[1:] if argv is None else argv)
    if raw_argv and raw_argv[0] in ("install-hook", "uninstall-hook"):
        return _run_hook_command(raw_argv[0], raw_argv[1:])

    parser = build_parser()
    args = parser.parse_args(raw_argv)

    try:
        mode, input_lines, project_base = _collect_lines(args)
        config = load_project_config(base_dir=project_base, config_path=args.config_path)
    except (DiffReaderError, ConfigError) as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1

    ignore_patterns = load_ignore_patterns(repo_path=project_base)
    kept_lines, ignored_count = filter_ignored_lines(input_lines, ignore_patterns)
    scannable_lines, allowlisted_count = apply_custom_allowlist(kept_lines, config)
    total_ignored = ignored_count + allowlisted_count

    secret_findings = scan_added_lines(scannable_lines)
    pii_prompt_findings = scan_pii_and_prompts(scannable_lines)
    custom_findings = scan_custom_rules(scannable_lines, config.custom_rules)

    # Avoid double-reporting a token as generic `high_entropy_token` when a
    # user-defined custom rule already matched that exact masked token on the line.
    custom_keys = {
        (item.file_path, item.line_number, item.masked_value) for item in custom_findings
    }
    filtered_secrets = [
        item
        for item in secret_findings
        if not (
            item.rule_name == "high_entropy_token"
            and (item.file_path, item.line_number, item.masked_value) in custom_keys
        )
    ]

    findings: list[Finding] = sorted(
        [*filtered_secrets, *pii_prompt_findings, *custom_findings],
        key=lambda item: (item.file_path, item.line_number, item.category, item.rule_name),
    )

    if args.json_output:
        payload = {
            "findings": [_finding_to_dict(item) for item in findings],
            "summary": {
                "mode": mode,
                "scanned_lines": len(scannable_lines),
                "ignored_lines": total_ignored,
                "total_findings": len(findings),
            },
        }
        print(json.dumps(payload, indent=2))
        return 1 if findings else 0

    if not input_lines:
        if mode == "staged":
            print("No newly added lines found in staged changes.")
        else:
            print(f"No scannable lines found in {mode} mode.")
        return 0

    if not findings:
        if total_ignored > 0:
            print(
                f"No secrets, PII, or prompt leaks found across {len(scannable_lines)} "
                f"scanned line(s) ({total_ignored} line(s) ignored)."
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
