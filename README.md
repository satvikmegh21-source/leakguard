# leakguard

`leakguard` is a fast, zero-dependency, offline Python CLI that scans your Git diffs and local files for **secrets, PII, and prompt-leak indicators** before they are committed—and masks every finding so raw credentials never appear in terminal or CI logs.

## Features (v1 + v2)

### Core Scanner (v1)
- **Staged Git diff scanning (`--staged`, default)**: inspects only newly added (`+`) lines from `git diff --staged`, tracking exact file paths and line numbers while skipping binary files and lockfiles (`package-lock.json`, `pnpm-lock.yaml`, `yarn.lock`, `poetry.lock`, `Cargo.lock`, `composer.lock`).
- **Secret & credential detection**: catches private key headers (`RSA`/`OPENSSH`/`PGP`), AWS/GitHub/Stripe/AI/Slack/Google/Bearer tokens, database URIs with passwords (including passwords containing `@` and `rediss://`), hardcoded assignments (`password`, `passwd`, `secret`, `token`, `api_key`), and high-entropy random tokens.
- **PII & prompt-leak detection**: flags email addresses (skipping `example.com`/test domains and DB URIs), formatted phone numbers, system prompt headers, override directives, and confidential internal markers.
- **Masked output & CI-ready exits**: prints masked snippets (`sk_live_...9x2a`, `a***h@example.com`, `****`) in readable terminal format or `--json`, exiting with `0` when clean and `1` when issues remain.
- **Ignore controls**: skip paths/globs with `.leakguardignore` or skip individual lines with `leakguard:ignore`.

### Workflow Expansion (v2)
- **Extra scan modes**: scan working-tree edits (`--unstaged`), commit ranges (`--range HEAD~1..HEAD`), or any file/folder directly without Git (`--path <file_or_dir>`).
- **Project configuration**: add custom regex rules (`name`, `pattern`, `severity`, `category`) and project `allowlist` terms/patterns via `.leakguard.json` (Python 3.10+) or `.leakguard.toml` (Python 3.11+).
- **Local Git pre-commit hook**: install or remove a reversible `.git/hooks/pre-commit` hook using `leakguard install-hook` and `leakguard uninstall-hook`.
- **Benchmarks & CI**: includes `scripts/benchmark.py` and GitHub Actions testing across Python 3.10–3.13.

## How to Use on Your Local Machine

Requirements: **Python 3.10+** and **Git** (zero external Python packages needed).

### 1. Install `leakguard` once on your machine

Clone the repository and install it with `pip` (inside a virtual environment, via `pipx`, or globally):

```bash
git clone https://github.com/satvikmegh21-source/leakguard.git
cd leakguard
pip install .
```

*(Tip: If you plan to edit `leakguard` itself, use `pip install -e .` instead. If you prefer not to install it with `pip`, you can run it directly from your cloned folder with `PYTHONPATH=/path/to/leakguard python3 -m leakguard`.)*

### 2. Scan any of your local repositories

Move into **any** Git repository on your machine, stage your changes, and run `leakguard`:

```bash
cd /path/to/your-project
git add .
leakguard
```

Or target another repository from anywhere using `--repo`:

```bash
leakguard --repo /path/to/your-project
```

### 3. Use other local scan modes

```bash
# Scan staged changes (default)
leakguard --staged

# Scan unstaged changes in your working tree before running `git add`
leakguard --unstaged

# Scan a commit range (useful before pushing or in CI)
leakguard --range HEAD~1..HEAD

# Scan a plain file or directory (works even outside a Git repo)
leakguard --path ./src

# Print JSON output for scripts/CI or point to a specific config file
leakguard --staged --json
leakguard --repo /path/to/your-project --config /path/to/.leakguard.json
```

### 4. Auto-scan on every `git commit` (Pre-Commit Hook)

Inside any local Git repository you want to protect automatically:

```bash
cd /path/to/your-project
leakguard install-hook
```

- **Test it**: Stage a test key (for example `sk_live_...`) and run `git commit -m "test"`. `leakguard` blocks the commit (exit code `1`) and leaves no temporary files behind.
- **Temporary bypass**: For an urgent commit after confirming a false positive:
  ```bash
  git commit --no-verify -m "your message"
  ```
- **Remove the hook**:
  ```bash
  leakguard uninstall-hook
  ```
  *(Or delete `.git/hooks/pre-commit` manually.)*

### Exit Codes

- `0` — No findings remain after ignore and allowlist rules.
- `1` — One or more findings remain, or reading input/config/hooks failed.

## Project Configuration (`.leakguard.json` or `.leakguard.toml`)

Place an optional `.leakguard.json` (Python 3.10+) or `.leakguard.toml` (Python 3.11+) in your repository root:

```json
{
  "custom_rules": [
    {
      "name": "internal_corp_key",
      "pattern": "corp_[A-Za-z0-9]{16,}",
      "severity": "critical",
      "category": "secret",
      "description": "Internal Corp API token"
    }
  ],
  "allowlist": {
    "terms": ["corp_example_token"],
    "patterns": ["@staging\\.internal$"]
  }
}
```

## Ignoring Files & Reducing False Positives

Normal code and docs can occasionally look like leaks—for example, 64-character SHA-256 asset hashes triggering `high_entropy_token`, maintainer emails in `package.json`, or prompt-injection examples in docs. Practical ways to reduce noise:

1. **Inline ignore (`leakguard:ignore`)**: Skip a single intentional line:
   ```python
   BUNDLE_HASH = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"  # leakguard:ignore
   ```
2. **`.leakguardignore`**: Skip fixture folders, generated docs, or sample files (supports `#` comments and globs):
   ```text
   tests/fixtures/
   docs/prompt-examples/
   *.example.env
   ```
3. **Config `allowlist`**: Add safe internal domains (`@staging.internal`) or known dummy/hash patterns to `.leakguard.json` / `.leakguard.toml`.

## Project Structure

```text
leakguard/
├── .github/workflows/tests.yml  # CI matrix across Python 3.10–3.13
├── leakguard/
│   ├── __init__.py
│   ├── __main__.py
│   ├── cli.py                   # CLI entrypoint, mode routing, and output formatting
│   ├── config.py                # `.leakguard.json` / `.leakguard.toml` loader & custom rules
│   ├── diff_reader.py           # Staged, unstaged, range, and direct path input readers
│   ├── hooks.py                 # Reversible `.git/hooks/pre-commit` installer/uninstaller
│   ├── ignore.py                # `.leakguardignore` and `leakguard:ignore` filtering
│   ├── masker.py                # Masks secrets, DB passwords, emails, phones, and prompts
│   ├── pii_and_prompts.py       # Email, phone number, and prompt-leak rules
│   └── secrets.py               # Secret patterns, assignments, and entropy/variety check
├── scripts/
│   └── benchmark.py             # Repeatable scan-speed benchmark & false-positive review
├── tests/
│   ├── test_benchmark.py
│   ├── test_config.py
│   ├── test_diff_reader.py
│   ├── test_hooks.py
│   ├── test_ignore_and_cli.py
│   ├── test_pii_and_prompts.py
│   ├── test_scan_modes.py
│   └── test_secrets.py
└── pyproject.toml
```

## Benchmarks & Known Limitations

Run the repeatable benchmark and false-positive audit:

```bash
python3 scripts/benchmark.py
```

On sample generated diffs (Python 3.14), scanning scales linearly: ~`16 ms` for 100 lines, ~`157 ms` for 1,000 lines, and ~`1.6 s` for 10,000 lines.

- **Line-by-line regex + entropy**: Fast and works across every text format without language parsers, but has no AST/semantic context—multi-line secrets can be missed, and documentation or asset hashes can occasionally trigger false positives.
- **Diff modes inspect added lines only**: `--staged`, `--unstaged`, and `--range` do not scan deleted lines or older commits outside the target range (use `--range` or `--path` for broader audits).
- **Local hook enforcement**: A local `.git/hooks/pre-commit` hook protects your machine and can be bypassed with `--no-verify`; pair it with `--range` in CI if team-wide enforcement is required.

## How to Test

```bash
python3 -m unittest discover -s tests -v
```
