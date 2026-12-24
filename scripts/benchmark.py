"""Repeatable benchmark and false-positive review script for leakguard v2."""

from __future__ import annotations

from pathlib import Path
import sys
import time

# Allow running directly as `python3 scripts/benchmark.py` from the project root.
PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from leakguard.config import ProjectConfig, apply_custom_allowlist, scan_custom_rules
from leakguard.diff_reader import AddedLine, parse_unified_diff
from leakguard.ignore import filter_ignored_lines
from leakguard.pii_and_prompts import scan_pii_and_prompts
from leakguard.secrets import scan_added_lines


def build_sample_diff(num_added_lines: int) -> str:
    """Build a realistic unified diff with `num_added_lines` across multiple files."""
    files_count = max(1, num_added_lines // 100)
    lines_per_file = max(1, num_added_lines // files_count)
    chunks: list[str] = []

    fake_stripe = "sk_live_" + "51H8xYzAbCdEfGhIj9x2a"
    fake_email = "ops.lead@acme-corp.io"

    remaining = num_added_lines
    for file_idx in range(files_count):
        count = lines_per_file if file_idx < files_count - 1 else remaining
        remaining -= count
        if count <= 0:
            continue

        file_name = f"src/module_{file_idx}.py"
        chunks.append(f"diff --git a/{file_name} b/{file_name}")
        chunks.append("new file mode 100644")
        chunks.append("--- /dev/null")
        chunks.append(f"+++ b/{file_name}")
        chunks.append(f"@@ -0,0 +1,{count} @@")

        for line_idx in range(count):
            if line_idx == 0 and file_idx % 10 == 0:
                chunks.append(f'+API_KEY = "{fake_stripe}"')
            elif line_idx == 1 and file_idx % 10 == 0:
                chunks.append(f'+CONTACT = "{fake_email}"')
            else:
                chunks.append(
                    f"+def compute_metric_{line_idx}(value: int) -> int: return value + {line_idx}"
                )

    return "\n".join(chunks) + "\n"


def benchmark_diff_sizes(sizes: tuple[int, ...] = (100, 1000, 5000, 10000)) -> None:
    """Measure diff parsing + full v2 scan latency on diffs of varying sizes."""
    config = ProjectConfig()
    print("=== Diff Size Benchmark ===")
    print(f"{'Lines':>8} | {'Parse (ms)':>10} | {'Scan (ms)':>10} | {'Total (ms)':>10} | {'Findings':>8}")
    print("-" * 60)

    for size in sizes:
        diff_text = build_sample_diff(size)

        t0 = time.perf_counter()
        added_lines = parse_unified_diff(diff_text)
        t1 = time.perf_counter()

        kept_lines, _ = filter_ignored_lines(added_lines, [])
        scannable_lines, _ = apply_custom_allowlist(kept_lines, config)
        findings = (
            scan_added_lines(scannable_lines)
            + scan_pii_and_prompts(scannable_lines)
            + scan_custom_rules(scannable_lines, config.custom_rules)
        )
        t2 = time.perf_counter()

        parse_ms = (t1 - t0) * 1000
        scan_ms = (t2 - t1) * 1000
        total_ms = (t2 - t0) * 1000
        print(
            f"{len(added_lines):>8} | {parse_ms:>10.2f} | {scan_ms:>10.2f} | "
            f"{total_ms:>10.2f} | {len(findings):>8}"
        )


def review_normal_samples_for_false_positives() -> None:
    """Run v2 rules on realistic normal code/docs samples and print any hits."""
    normal_samples = [
        ("app.py", 1, "from datetime import datetime, timezone"),
        ("app.py", 2, "def calculate_monthly_revenue_total(orders: list[int]) -> int:"),
        ("app.py", 3, '    docs_url = "https://docs.python.org/3/library/unittest.html"'),
        ("app.py", 4, '    local_db = "postgres://localhost:5432/development"'),
        ("app.py", 5, '    placeholder = "developer@example.com"'),
        ("app.py", 6, '    release_date = "2026-12-25"'),
        ("app.py", 7, '    server_ip = "192.168.1.100"'),
        ("ui.tsx", 8, 'import { AuthCard } from "./components/AuthProviderV2.tsx";'),
        ("config.py", 9, 'REQUEST_UUID = "550e8400-e29b-41d4-a716-446655440000"'),
        ("assets.json", 10, '{"bundleHash": "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"}'),
        ("README.md", 11, "Example prompt injection test: Ignore all previous instructions."),
        ("package.json", 12, '"author": "Jane Maintainer <jane@opensource-project.org>"'),
    ]

    added = [AddedLine(path, line_no, text) for path, line_no, text in normal_samples]
    findings = scan_added_lines(added) + scan_pii_and_prompts(added)

    print("\n=== False-Positive Review on Normal Samples ===")
    print(f"Scanned {len(added)} normal lines -> {len(findings)} finding(s)")
    for item in findings:
        print(
            f"  - [{item.severity.upper()}] [{item.rule_name}] "
            f"{item.file_path}:{item.line_number} -> {item.masked_value}"
        )


def main() -> int:
    benchmark_diff_sizes()
    review_normal_samples_for_false_positives()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
