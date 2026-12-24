"""Smoke test for Stage 9 benchmark and false-positive audit script."""

from __future__ import annotations

from contextlib import redirect_stdout
import io
import unittest

from scripts.benchmark import build_sample_diff, main as benchmark_main


class BenchmarkScriptTests(unittest.TestCase):
    """Verify the repeatable benchmark script runs cleanly and produces expected output."""

    def test_build_sample_diff_and_run_benchmark(self) -> None:
        sample = build_sample_diff(100)
        self.assertIn("diff --git a/src/module_0.py b/src/module_0.py", sample)

        stdout = io.StringIO()
        with redirect_stdout(stdout):
            exit_code = benchmark_main()

        self.assertEqual(exit_code, 0)
        output = stdout.getvalue()
        self.assertIn("Diff Size Benchmark", output)
        self.assertIn("10000", output)
        self.assertIn("False-Positive Review on Normal Samples", output)


if __name__ == "__main__":
    unittest.main()
