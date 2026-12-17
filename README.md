# leakguard (Stage 1)

Stage 1 implements the project skeleton and staged git diff parser (`diff_reader`).

## Project Structure

```text
leakguard/
├── leakguard/
│   ├── __init__.py
│   ├── __main__.py
│   ├── cli.py          # Minimal Stage 1 CLI entrypoint
│   └── diff_reader.py  # Runs `git diff --staged` and parses added lines
├── tests/
│   ├── __init__.py
│   └── test_diff_reader.py
└── pyproject.toml
```

## Usage

Run inside a git repository with staged changes:

```bash
python3 -m leakguard
```

Or specify a repository path:

```bash
python3 -m leakguard --repo /path/to/repo
```

## Running Tests

```bash
python3 -m unittest discover -s tests -v
```
