# leakguard (v1)

`leakguard` is a lightweight, offline Python CLI that scans your **staged Git changes** (`git diff --staged`) before you commit to catch accidental leaks of:

- **Secrets & tokens**: private key headers, AWS/GitHub/Stripe/OpenAI/Slack/Google keys, bearer tokens, database connection strings with credentials, and high-entropy random tokens.
- **Basic PII**: email addresses (ignoring common example/test domains) and formatted phone numbers.
- **Prompt leaks**: system prompt headers, override directives, and internal instruction markers.

All findings are **masked** before printing so raw secrets are never echoed in terminal or CI logs.

## Project Structure

```text
leakguard/
├── leakguard/
│   ├── __init__.py
│   ├── __main__.py
│   ├── cli.py              # CLI entrypoint (--staged, --json, --repo)
│   ├── diff_reader.py      # Runs `git diff --staged` and parses added lines
│   ├── ignore.py           # `.leakguardignore` and `leakguard:ignore` filtering
│   ├── masker.py           # Masks secrets, DB passwords, emails, phones, and prompts
│   ├── pii_and_prompts.py  # Email, phone number, and prompt-leak rules
│   └── secrets.py          # High-signal secret patterns + entropy/variety check
├── tests/
│   ├── __init__.py
│   ├── test_diff_reader.py
│   ├── test_ignore_and_cli.py
│   ├── test_pii_and_prompts.py
│   └── test_secrets.py
└── pyproject.toml
```

## How to Run

Run inside any Git repository with staged changes (`--staged` is the default):

```bash
python3 -m leakguard
python3 -m leakguard --staged
```

Optional flags:

- `--json` — print machine-readable JSON output (`findings` + `summary`)
- `--repo PATH` — scan a specific repository directory instead of the current directory

### Ignoring Intentional False Positives

- **Repository `.leakguardignore`** (at repo root, `#` comments allowed):
  ```text
  tests/fixtures/
  *.example.env
  ```
- **Inline tag** on any line:
  ```python
  TEST_KEY = "sk_live_51H8xYzAbCdEfGhIj9x2a"  # leakguard:ignore
  ```

### Exit Codes

- `0` — No findings remain after ignore rules.
- `1` — One or more findings remain, or Git diff reading failed.

## Known Limitations & Potential False Positives

- **Staged additions only**: Scans newly added (`+`) staged lines; it does not scan historical commits, unstaged working-tree edits, or binary files/common lockfiles (`package-lock.json`, `pnpm-lock.yaml`, `yarn.lock`, `poetry.lock`, `Cargo.lock`, `composer.lock`).
- **Line-by-line scope**: Each added line is evaluated independently without AST parsing, so multi-line secrets or context-dependent code can be missed or misclassified.
- **High-entropy tokens**: Long random-looking strings (20+ chars with mixed character classes or 32+ char hex strings) such as custom IDs or hashes can occasionally trigger `high_entropy_token`.
- **PII & prompt docs**: Maintainer emails, formatted IDs that resemble phone numbers, or documentation/tests describing prompt injection attacks can trigger PII/prompt rules unless skipped via `.leakguardignore` or `leakguard:ignore`.

## How to Test

Run the full unit and Git integration test suite (no external dependencies required):

```bash
python3 -m unittest discover -s tests -v
```
