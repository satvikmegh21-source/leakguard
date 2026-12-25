# leakguard (v2)

`leakguard` is a fast, zero-dependency, offline Python CLI that scans Git diffs and local files for **secrets, PII, and prompt-leak indicators**—and masks every finding before printing so raw credentials never leak into terminal or CI logs.

## What Version 2 Does

- **Multiple scan targets**:
  - `--staged` *(default)*: newly added lines staged for commit (`git diff --staged`)
  - `--unstaged`: uncommitted changes in your working tree (`git diff`)
  - `--range <rev_range>`: newly added lines across commits (e.g. `HEAD~1..HEAD`)
  - `--path <file_or_dir>`: direct scan of text files/folders (works with or without Git)
- **Built-in detectors**:
  - **Secrets**: private key headers (`RSA`/`OPENSSH`/`PGP`), AWS/GitHub/Stripe/AI/Slack/Google/Bearer tokens, database URIs with passwords, and high-entropy tokens (20+ chars with character variety or 32+ char hex keys).
  - **PII**: email addresses (ignoring `example.com`/test domains and DB URIs) and formatted phone numbers.
  - **Prompt leaks**: system prompt headers, override directives, and confidential internal markers.
- **Custom project config** (`.leakguard.json` or `.leakguard.toml`): add project-specific regex rules (`name`, `pattern`, `severity`, `category`) and `allowlist` terms/patterns without editing core code.
- **Noise controls**: `.leakguardignore` path/glob rules, inline `leakguard:ignore` line markers, and automatic skipping of binary files and common lockfiles (`package-lock.json`, `pnpm-lock.yaml`, `yarn.lock`, `poetry.lock`, `Cargo.lock`, `composer.lock`).
- **Pre-commit integration**: `install-hook` and `uninstall-hook` commands for safe, reversible local `git commit` checks.
- **Output & CI support**: readable terminal output (`[SEVERITY] [category] [rule] file:line`), `--json` structured output, and standard exit codes (`0` clean, `1` findings remain or error).

## Project Structure

```text
leakguard/
├── leakguard/
│   ├── __init__.py
│   ├── __main__.py
│   ├── cli.py              # CLI entrypoint, mode routing, and output formatting
│   ├── config.py           # `.leakguard.json` / `.leakguard.toml` loader & custom rules
│   ├── diff_reader.py      # Staged, unstaged, range, and direct path input readers
│   ├── hooks.py            # Reversible `.git/hooks/pre-commit` installer/uninstaller
│   ├── ignore.py           # `.leakguardignore` and `leakguard:ignore` filtering
│   ├── masker.py           # Masks secrets, DB passwords, emails, phones, and prompts
│   ├── pii_and_prompts.py  # Email, phone number, and prompt-leak rules
│   └── secrets.py          # High-signal secret patterns + entropy/variety check
├── scripts/
│   └── benchmark.py        # Repeatable scan-speed benchmark & false-positive review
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

## Installation

Clone the repository and install locally (requires Python 3.10+ and Git, zero third-party dependencies):

```bash
git clone https://github.com/satvikmegh21-source/leakguard.git
cd leakguard
pip install .
```

*(For development, you can also use `pip install -e .` or run directly via `python3 -m leakguard`.)*

## How to Run

```bash
# Default: scan staged changes
python3 -m leakguard
python3 -m leakguard --staged

# Scan unstaged working-tree changes
python3 -m leakguard --unstaged

# Scan a commit range (great for CI or PR review)
python3 -m leakguard --range HEAD~1..HEAD

# Scan a specific file or directory directly
python3 -m leakguard --path src/

# Machine-readable JSON output or target a specific repo/config
python3 -m leakguard --staged --json
python3 -m leakguard --repo /path/to/repo --config /path/to/.leakguard.json
```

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

Normal code and docs can occasionally look like leaks—for example, 64-character SHA-256 asset hashes triggering `high_entropy_token`, maintainer emails in `package.json`, or prompt-injection examples in `README.md`. Practical ways to reduce noise:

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

## Local Git Pre-Commit Hook

Install a local hook that runs `leakguard --staged` automatically on `git commit`:

```bash
python3 -m leakguard install-hook
```

- **Test it**: Stage a fake key (`sk_live_...`) and run `git commit -m "test"`. Git aborts the commit with exit code `1` and leaves no temporary files behind.
- **Temporary bypass**: For urgent commits after verifying a false positive, use:
  ```bash
  git commit --no-verify -m "your message"
  ```
- **Uninstall completely**:
  ```bash
  python3 -m leakguard uninstall-hook
  ```
  *(Or delete `.git/hooks/pre-commit` manually.)*

## Benchmarks & Known Trade-Offs

Run the repeatable benchmark and false-positive audit:

```bash
python3 scripts/benchmark.py
```

On sample generated diffs (Python 3.14), scanning scales linearly: ~`6.6 ms` for 100 lines, ~`56 ms` for 1,000 lines, and ~`598 ms` for 10,000 lines.

### Honest Limitations

- **Line-by-line regex + entropy**: Fast and works across every text format without language parsers, but has no AST/semantic context—multi-line secrets can be missed, and documentation or asset hashes can occasionally trigger false positives.
- **Diff modes inspect added lines only**: `--staged`, `--unstaged`, and `--range` do not scan deleted lines or older commits outside the target range (use `--range` or `--path` for broader audits).
- **Local hook enforcement**: A local `.git/hooks/pre-commit` hook protects your machine and can be bypassed with `--no-verify`; pair it with `--range` in CI if team-wide enforcement is required.

## How to Test

```bash
python3 -m unittest discover -s tests -v
```
