"""Unit and integration tests for leakguard.diff_reader and leakguard.cli."""

from __future__ import annotations

from contextlib import redirect_stdout
import io
from pathlib import Path
import subprocess
import tempfile
import unittest

from leakguard.cli import main as cli_main
from leakguard.diff_reader import (
    AddedLine,
    DiffReaderError,
    LOCKFILE_NAMES,
    parse_unified_diff,
    read_staged_added_lines,
)


class ParseUnifiedDiffTests(unittest.TestCase):
    """Tests for parsing unified diff strings."""

    def test_extracts_added_lines_and_tracks_line_numbers(self) -> None:
        diff = """\
diff --git a/app.py b/app.py
index 1111111..2222222 100644
--- a/app.py
+++ b/app.py
@@ -1,4 +1,5 @@
 import os
-OLD_SETTING = "off"
+NEW_SETTING = "on"
+DEBUG = True
 
 def main():
@@ -10,2 +11,3 @@ def main():
     print("start")
+    print("done")
"""
        result = parse_unified_diff(diff)
        self.assertEqual(
            result,
            [
                AddedLine(file_path="app.py", line_number=2, content='NEW_SETTING = "on"'),
                AddedLine(file_path="app.py", line_number=3, content="DEBUG = True"),
                AddedLine(file_path="app.py", line_number=12, content='    print("done")'),
            ],
        )

    def test_ignores_deleted_files_and_no_newline_markers(self) -> None:
        diff = """\
diff --git a/removed.txt b/removed.txt
deleted file mode 100644
index 1111111..0000000
--- a/removed.txt
+++ /dev/null
@@ -1,2 +0,0 @@
-line 1
-line 2
diff --git a/notes.txt b/notes.txt
new file mode 100644
index 0000000..1234567
--- /dev/null
+++ b/notes.txt
@@ -0,0 +1,2 @@
+first line
+second line
\\ No newline at end of file
"""
        result = parse_unified_diff(diff)
        self.assertEqual(
            result,
            [
                AddedLine(file_path="notes.txt", line_number=1, content="first line"),
                AddedLine(file_path="notes.txt", line_number=2, content="second line"),
            ],
        )

    def test_preserves_added_line_starting_with_double_plus(self) -> None:
        diff = """\
diff --git a/counter.c b/counter.c
index 1111111..2222222 100644
--- a/counter.c
+++ b/counter.c
@@ -1 +1,2 @@
 int i = 0;
+++i;
"""
        result = parse_unified_diff(diff)
        self.assertEqual(
            result,
            [AddedLine(file_path="counter.c", line_number=2, content="++i;")],
        )

    def test_skips_binary_files(self) -> None:
        diff = """\
diff --git a/assets/logo.png b/assets/logo.png
new file mode 100644
index 0000000..abcdef0
Binary files /dev/null and b/assets/logo.png differ
diff --git a/src/hello.py b/src/hello.py
new file mode 100644
index 0000000..1234567
--- /dev/null
+++ b/src/hello.py
@@ -0,0 +1 @@
+print("hello")
"""
        result = parse_unified_diff(diff)
        self.assertEqual(
            result,
            [AddedLine(file_path="src/hello.py", line_number=1, content='print("hello")')],
        )

    def test_skips_all_common_lockfiles_even_in_subdirectories(self) -> None:
        chunks = []
        for lockfile in sorted(LOCKFILE_NAMES):
            nested_path = f"packages/sub/{lockfile}"
            chunks.append(
                f"""\
diff --git a/{nested_path} b/{nested_path}
new file mode 100644
index 0000000..1234567
--- /dev/null
+++ b/{nested_path}
@@ -0,0 +1 @@
+"ignored": true
"""
            )
        chunks.append(
            """\
diff --git a/src/config.py b/src/config.py
new file mode 100644
index 0000000..1234567
--- /dev/null
+++ b/src/config.py
@@ -0,0 +1 @@
+APP_NAME = "leakguard"
"""
        )

        result = parse_unified_diff("".join(chunks))
        self.assertEqual(
            result,
            [AddedLine(file_path="src/config.py", line_number=1, content='APP_NAME = "leakguard"')],
        )

    def test_empty_diff_returns_empty_list(self) -> None:
        self.assertEqual(parse_unified_diff(""), [])


class GitIntegrationTests(unittest.TestCase):
    """Integration tests using a real temporary git repository."""

    def _run_git(self, repo: Path, *args: str) -> None:
        subprocess.run(
            ["git", *args],
            cwd=repo,
            check=True,
            capture_output=True,
            text=True,
        )

    def test_reads_real_staged_diff_and_runs_cli(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            repo = Path(tmpdir)
            self._run_git(repo, "init")
            self._run_git(repo, "config", "user.name", "Test User")
            self._run_git(repo, "config", "user.email", "test@example.com")

            main_py = repo / "main.py"
            main_py.write_text("line1\nline2\nline3\n", encoding="utf-8")
            self._run_git(repo, "add", "main.py")
            self._run_git(repo, "commit", "-m", "initial commit")

            # Stage a modification, a lockfile, and a binary file.
            main_py.write_text("line1\nchanged\nadded\nline3\n", encoding="utf-8")
            (repo / "package-lock.json").write_text('{"lockfileVersion": 3}\n', encoding="utf-8")
            (repo / "image.bin").write_bytes(b"\x00\x01\x02\x03\xff\xfe")
            self._run_git(repo, "add", "main.py", "package-lock.json", "image.bin")

            lines = read_staged_added_lines(repo)
            self.assertEqual(
                lines,
                [
                    AddedLine(file_path="main.py", line_number=2, content="changed"),
                    AddedLine(file_path="main.py", line_number=3, content="added"),
                ],
            )

            stdout = io.StringIO()
            with redirect_stdout(stdout):
                exit_code = cli_main(["--repo", str(repo)])

            self.assertEqual(exit_code, 0)
            self.assertEqual(
                stdout.getvalue().splitlines(),
                ["No secrets, PII, or prompt leaks found across 2 added line(s)."],
            )

    def test_non_git_directory_raises_diff_reader_error(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            with self.assertRaises(DiffReaderError):
                read_staged_added_lines(Path(tmpdir))

    def test_nonexistent_repo_path_raises_clear_error(self) -> None:
        missing = Path("/tmp/leakguard_missing_repo_987654")
        with self.assertRaisesRegex(DiffReaderError, "does not exist"):
            read_staged_added_lines(missing)


if __name__ == "__main__":
    unittest.main()
