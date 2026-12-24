"""Project configuration loader, custom regex rules, and custom allowlists."""

from __future__ import annotations

from dataclasses import dataclass
import json
from pathlib import Path
import re
from typing import Any, Iterable

from leakguard.diff_reader import AddedLine
from leakguard.masker import mask_secret

try:
    import tomllib  # Python 3.11+
except ModuleNotFoundError:  # pragma: no cover - Python 3.10 fallback
    tomllib = None  # type: ignore[assignment]

JSON_CONFIG_FILENAME = ".leakguard.json"
TOML_CONFIG_FILENAME = ".leakguard.toml"
VALID_SEVERITIES: frozenset[str] = frozenset({"low", "medium", "high", "critical"})
VALID_TOP_LEVEL_KEYS: frozenset[str] = frozenset({"custom_rules", "allowlist"})
VALID_RULE_KEYS: frozenset[str] = frozenset(
    {"name", "pattern", "severity", "category", "description", "case_sensitive"}
)
VALID_ALLOWLIST_KEYS: frozenset[str] = frozenset({"terms", "patterns"})


class ConfigError(RuntimeError):
    """Raised when a project config file cannot be parsed or is invalid."""


@dataclass(frozen=True)
class CustomRule:
    """User-defined regex rule loaded from project configuration."""

    name: str
    pattern: re.Pattern[str]
    severity: str = "medium"
    category: str = "custom"
    description: str = ""


@dataclass(frozen=True)
class CustomFinding:
    """Represents a match produced by a user-defined custom rule (masked)."""

    file_path: str
    line_number: int
    category: str
    rule_name: str
    description: str
    masked_value: str
    severity: str = "medium"


@dataclass(frozen=True)
class ProjectConfig:
    """Merged project configuration for custom rules and custom allowlists."""

    custom_rules: tuple[CustomRule, ...] = ()
    allowlist_terms: tuple[str, ...] = ()
    allowlist_patterns: tuple[re.Pattern[str], ...] = ()
    source_path: Path | None = None


def _parse_raw_config_file(config_file: Path) -> dict[str, Any]:
    try:
        raw_text = config_file.read_text(encoding="utf-8-sig")
    except OSError as exc:
        raise ConfigError(f"Could not read config file '{config_file}': {exc}") from exc

    suffix = config_file.suffix.lower()
    if suffix == ".json":
        try:
            data = json.loads(raw_text)
        except json.JSONDecodeError as exc:
            raise ConfigError(
                f"Invalid JSON in '{config_file}' (line {exc.lineno}, column {exc.colno}): {exc.msg}"
            ) from exc
    elif suffix == ".toml":
        if tomllib is None:
            raise ConfigError(
                f"Cannot read '{config_file}': TOML config requires Python 3.11+ "
                f"(use '{JSON_CONFIG_FILENAME}' on Python 3.10)."
            )
        try:
            data = tomllib.loads(raw_text)
        except tomllib.TOMLDecodeError as exc:
            raise ConfigError(f"Invalid TOML in '{config_file}': {exc}") from exc
    else:
        raise ConfigError(
            f"Unsupported config file extension '{config_file.suffix}'. "
            f"Use '{JSON_CONFIG_FILENAME}' or '{TOML_CONFIG_FILENAME}'."
        )

    if not isinstance(data, dict):
        raise ConfigError(
            f"Config file '{config_file}' must define a JSON object or TOML table at top level."
        )
    return data


def _parse_custom_rules(raw_rules: Any, config_file: Path) -> tuple[CustomRule, ...]:
    if raw_rules is None:
        return ()
    if not isinstance(raw_rules, list):
        raise ConfigError(f"'custom_rules' in '{config_file}' must be a list of rule objects.")

    parsed: list[CustomRule] = []
    for idx, entry in enumerate(raw_rules, start=1):
        if not isinstance(entry, dict):
            raise ConfigError(f"Rule #{idx} in '{config_file}' must be an object/table.")

        unknown_keys = set(entry.keys()) - VALID_RULE_KEYS
        if unknown_keys:
            raise ConfigError(
                f"Unknown key(s) in custom rule #{idx} of '{config_file}': "
                f"{', '.join(sorted(unknown_keys))}."
            )

        name = entry.get("name")
        if not isinstance(name, str) or not name.strip():
            raise ConfigError(f"Custom rule #{idx} in '{config_file}' must have a non-empty 'name'.")
        name = name.strip()

        raw_pattern = entry.get("pattern")
        if not isinstance(raw_pattern, str) or not raw_pattern:
            raise ConfigError(
                f"Custom rule '{name}' in '{config_file}' must have a non-empty 'pattern'."
            )

        case_sensitive = entry.get("case_sensitive", True)
        if not isinstance(case_sensitive, bool):
            raise ConfigError(
                f"'case_sensitive' for rule '{name}' in '{config_file}' must be true or false."
            )

        flags = 0 if case_sensitive else re.IGNORECASE
        try:
            compiled = re.compile(raw_pattern, flags)
        except re.error as exc:
            raise ConfigError(
                f"Invalid regex pattern in custom rule '{name}' of '{config_file}': {exc}"
            ) from exc

        severity_raw = entry.get("severity", "medium")
        if not isinstance(severity_raw, str) or severity_raw.lower() not in VALID_SEVERITIES:
            raise ConfigError(
                f"Invalid severity '{severity_raw}' in rule '{name}' of '{config_file}'. "
                f"Expected one of: {', '.join(sorted(VALID_SEVERITIES))}."
            )
        severity = severity_raw.lower()

        category_raw = entry.get("category", "custom")
        if not isinstance(category_raw, str) or not category_raw.strip():
            raise ConfigError(
                f"'category' for rule '{name}' in '{config_file}' must be a non-empty string."
            )
        category = category_raw.strip()

        description_raw = entry.get("description")
        if description_raw is None:
            description = f"Custom rule '{name}' matched"
        elif isinstance(description_raw, str) and description_raw.strip():
            description = description_raw.strip()
        else:
            raise ConfigError(
                f"'description' for rule '{name}' in '{config_file}' must be a non-empty string."
            )

        parsed.append(
            CustomRule(
                name=name,
                pattern=compiled,
                severity=severity,
                category=category,
                description=description,
            )
        )

    return tuple(parsed)


def _parse_string_list(value: Any, field_name: str, config_file: Path) -> tuple[str, ...]:
    if value is None:
        return ()
    if not isinstance(value, list) or not all(isinstance(item, str) for item in value):
        raise ConfigError(f"'{field_name}' in '{config_file}' must be a list of strings.")
    cleaned = [item for item in value if item]
    return tuple(cleaned)


def _parse_allowlist(
    raw_allowlist: Any,
    config_file: Path,
) -> tuple[tuple[str, ...], tuple[re.Pattern[str], ...]]:
    if raw_allowlist is None:
        return (), ()

    # Allow simple shorthand: `"allowlist": ["term1", "term2"]`
    if isinstance(raw_allowlist, list):
        terms = _parse_string_list(raw_allowlist, "allowlist", config_file)
        return terms, ()

    if not isinstance(raw_allowlist, dict):
        raise ConfigError(
            f"'allowlist' in '{config_file}' must be a list of strings or an object "
            "with 'terms' / 'patterns'."
        )

    unknown_keys = set(raw_allowlist.keys()) - VALID_ALLOWLIST_KEYS
    if unknown_keys:
        raise ConfigError(
            f"Unknown key(s) in 'allowlist' of '{config_file}': {', '.join(sorted(unknown_keys))}."
        )

    terms = _parse_string_list(raw_allowlist.get("terms"), "allowlist.terms", config_file)
    raw_patterns = _parse_string_list(
        raw_allowlist.get("patterns"), "allowlist.patterns", config_file
    )

    compiled_patterns: list[re.Pattern[str]] = []
    for raw_pattern in raw_patterns:
        try:
            compiled_patterns.append(re.compile(raw_pattern))
        except re.error as exc:
            raise ConfigError(
                f"Invalid regex '{raw_pattern}' in 'allowlist.patterns' of '{config_file}': {exc}"
            ) from exc

    return terms, tuple(compiled_patterns)


def find_project_config_file(base_dir: str | Path | None = None) -> Path | None:
    """Locate `.leakguard.json` or `.leakguard.toml` in `base_dir` (if present)."""
    root = Path(base_dir) if base_dir is not None else Path.cwd()
    json_path = root / JSON_CONFIG_FILENAME
    toml_path = root / TOML_CONFIG_FILENAME

    has_json = json_path.is_file()
    has_toml = toml_path.is_file()

    if has_json and has_toml:
        raise ConfigError(
            f"Found both '{JSON_CONFIG_FILENAME}' and '{TOML_CONFIG_FILENAME}' in '{root}'. "
            "Please keep only one config file."
        )
    if has_json:
        return json_path
    if has_toml:
        return toml_path
    return None


def load_project_config(
    base_dir: str | Path | None = None,
    config_path: str | Path | None = None,
) -> ProjectConfig:
    """Load an optional project config file, or an explicit `config_path`."""
    if config_path is not None:
        resolved = Path(config_path)
        if not resolved.is_file():
            raise ConfigError(f"Config file does not exist: {resolved}")
        target_file = resolved
    else:
        target_file = find_project_config_file(base_dir)
        if target_file is None:
            return ProjectConfig()

    data = _parse_raw_config_file(target_file)
    unknown_top = set(data.keys()) - VALID_TOP_LEVEL_KEYS
    if unknown_top:
        raise ConfigError(
            f"Unknown config key(s) in '{target_file}': {', '.join(sorted(unknown_top))}. "
            f"Valid keys: {', '.join(sorted(VALID_TOP_LEVEL_KEYS))}."
        )

    custom_rules = _parse_custom_rules(data.get("custom_rules"), target_file)
    allowlist_terms, allowlist_patterns = _parse_allowlist(data.get("allowlist"), target_file)

    return ProjectConfig(
        custom_rules=custom_rules,
        allowlist_terms=allowlist_terms,
        allowlist_patterns=allowlist_patterns,
        source_path=target_file,
    )


def is_line_allowlisted(line_content: str, config: ProjectConfig) -> bool:
    """Return True if `line_content` matches any custom allowlist term or regex."""
    if any(term in line_content for term in config.allowlist_terms):
        return True
    return any(pattern.search(line_content) for pattern in config.allowlist_patterns)


def apply_custom_allowlist(
    lines: Iterable[AddedLine],
    config: ProjectConfig,
) -> tuple[list[AddedLine], int]:
    """Filter out lines matching project config allowlist terms or patterns."""
    if not config.allowlist_terms and not config.allowlist_patterns:
        line_list = list(lines)
        return line_list, 0

    kept: list[AddedLine] = []
    allowlisted_count = 0
    for item in lines:
        if is_line_allowlisted(item.content, config):
            allowlisted_count += 1
            continue
        kept.append(item)
    return kept, allowlisted_count


def scan_custom_rules(
    added_lines: Iterable[AddedLine],
    custom_rules: Iterable[CustomRule],
) -> list[CustomFinding]:
    """Scan lines against user-defined custom regex rules (with masked output)."""
    rules = tuple(custom_rules)
    if not rules:
        return []

    findings: list[CustomFinding] = []
    for added_line in added_lines:
        for rule in rules:
            for match in rule.pattern.finditer(added_line.content):
                findings.append(
                    CustomFinding(
                        file_path=added_line.file_path,
                        line_number=added_line.line_number,
                        category=rule.category,
                        rule_name=rule.name,
                        description=rule.description,
                        masked_value=mask_secret(match.group(0)),
                        severity=rule.severity,
                    )
                )
    return findings
