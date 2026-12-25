"""Detect high-signal secrets, tokens, credentials, and high-entropy keys in added lines."""

from __future__ import annotations

from dataclasses import dataclass
import math
import re
from typing import Callable, Iterable

from leakguard.diff_reader import AddedLine
from leakguard.masker import mask_connection_string, mask_full_value, mask_secret

MIN_ENTROPY_TOKEN_LENGTH = 20
MIXED_ENTROPY_THRESHOLD = 3.8
HEX_ENTROPY_THRESHOLD = 3.3
MIN_ASSIGNED_SECRET_LENGTH = 6

_HEX_TOKEN_RE = re.compile(r"^[0-9a-fA-F]{32,}$")
_CANDIDATE_TOKEN_RE = re.compile(r"[^\s\"'`(),;\[\]{}<>=]+")
_URL_SCHEME_RE = re.compile(r"^[a-zA-Z][a-zA-Z0-9+.-]*://")
_CODE_FILE_EXT_RE = re.compile(
    r"\.(?:py|js|jsx|ts|tsx|json|ya?ml|toml|md|css|scss|html|go|rs|java|rb|php|txt)$",
    re.IGNORECASE,
)
_DOTTED_IDENTIFIER_NO_DIGITS_RE = re.compile(
    r"^[A-Za-z_]+(?:\.[A-Za-z_]+)+$"
)
_LOWERCASE_PATH_SEGMENT_RE = re.compile(r"^[a-z][a-z0-9_-]*$")

_ASSIGNED_SECRET_RE = re.compile(
    r"(?:[\"']([A-Za-z0-9_.-]*(?:password|passwd|secret|api[_-]?key|token)[A-Za-z0-9_.-]*)[\"']"
    r"|([A-Za-z0-9_.-]*(?:password|passwd|secret|api[_-]?key|token)[A-Za-z0-9_.-]*))"
    r"\s*(?:=|:)\s*"
    r"(?:\"([^\"\r\n]*)\"|'([^'\r\n]*)'|([^\s#;,\]\}]+))",
    re.IGNORECASE,
)

_ENV_OR_CODE_EXPR_RE = re.compile(
    r"^(?:\$\{?\{?|\$[A-Za-z_][A-Za-z0-9_]*|os\.environ|os\.getenv|process\.env|import\.meta\.env|System\.getenv|ENV\[)",  # leakguard:ignore
    re.IGNORECASE,
)
_GITHUB_ACTION_REF_RE = re.compile(
    r"^[a-zA-Z0-9_.-]+/[a-zA-Z0-9_.-]+@v?[0-9]+(?:\.[0-9]+)*$"
)
_DOTTED_CODE_EXPR_RE = re.compile(
    r"^[A-Za-z_][A-Za-z0-9_]*(?:\.[A-Za-z_][A-Za-z0-9_]*)+$"
)
_TYPE_OR_KEYWORD_VALUES: frozenset[str] = frozenset(
    {
        "none",
        "null",
        "nil",
        "undefined",
        "nan",
        "true",
        "false",
        "str",
        "int",
        "float",
        "bool",
        "bytes",
        "any",
        "string",
        "number",
        "boolean",
        "object",
    }
)
_PLACEHOLDER_EXACT: frozenset[str] = frozenset(
    {
        "changeme",
        "change_me",
        "change-me",
        "replace_me",
        "replace-me",
        "replace_this",
        "placeholder",
        "example",
        "dummy",
        "sample",
        "redacted",
        "masked",
        "secret",
        "password",
        "passwd",
        "token",
        "api_key",
        "apikey",
        "your_api_key",
        "your_secret",
        "your_token",
        "your_password",
        "todo",
        "tbd",
        "n/a",
    }
)
_PLACEHOLDER_PREFIXES: tuple[str, ...] = (
    "your_",
    "your-",
    "example_",
    "example-",
    "placeholder_",
    "dummy_",
    "insert_",
    "enter_",
)


@dataclass(frozen=True)
class SecretRule:
    """A named regex rule for detecting a specific kind of secret."""

    name: str
    description: str
    pattern: re.Pattern[str]
    mask_fn: Callable[[re.Match[str]], str]


@dataclass(frozen=True)
class SecretFinding:
    """Represents a detected secret on an added line (with value masked)."""

    file_path: str
    line_number: int
    rule_name: str
    description: str
    masked_value: str
    category: str = "secret"
    severity: str = "high"


def _mask_full_match(match: re.Match[str]) -> str:
    return mask_secret(match.group(0))


def _mask_bearer_match(match: re.Match[str]) -> str:
    token = match.group(1)
    return f"Bearer {mask_secret(token)}"


def _mask_db_uri_match(match: re.Match[str]) -> str:
    return mask_connection_string(match.group(0))


HIGH_SIGNAL_RULES: tuple[SecretRule, ...] = (
    SecretRule(
        name="private_key_header",
        description="Private key header detected",
        pattern=re.compile(r"-----BEGIN (?:[A-Z0-9]+ )?PRIVATE KEY(?: BLOCK)?-----"),
        mask_fn=_mask_full_match,
    ),
    SecretRule(
        name="aws_access_key",
        description="AWS access key ID detected",
        pattern=re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"),
        mask_fn=_mask_full_match,
    ),
    SecretRule(
        name="github_token",
        description="GitHub personal or OAuth token detected",
        pattern=re.compile(r"\b(?:gh[pousr]_[A-Za-z0-9_]{20,}|github_pat_[A-Za-z0-9_]{20,})\b"),
        mask_fn=_mask_full_match,
    ),
    SecretRule(
        name="stripe_key",
        description="Stripe secret or restricted key detected",
        pattern=re.compile(r"\b(?:sk|rk)_(?:live|test)_[0-9A-Za-z]{16,}\b"),
        mask_fn=_mask_full_match,
    ),
    SecretRule(
        name="ai_provider_key",
        description="AI provider API key detected",
        pattern=re.compile(r"\b(?:sk-ant-[A-Za-z0-9_-]{20,}|sk-(?:proj-|svcacct-)?[A-Za-z0-9_-]{20,})\b"),
        mask_fn=_mask_full_match,
    ),
    SecretRule(
        name="slack_token",
        description="Slack API token detected",
        pattern=re.compile(r"\bxox[baprs]-[0-9A-Za-z-]{10,}\b"),
        mask_fn=_mask_full_match,
    ),
    SecretRule(
        name="google_api_key",
        description="Google API key detected",
        pattern=re.compile(r"\bAIza[0-9A-Za-z_-]{35}\b"),
        mask_fn=_mask_full_match,
    ),
    SecretRule(
        name="bearer_token",
        description="Bearer authentication token detected",
        pattern=re.compile(r"\bBearer\s+([A-Za-z0-9._~+/=-]{16,})"),
        mask_fn=_mask_bearer_match,
    ),
    SecretRule(
        name="database_connection_string",
        description="Database connection string with credentials detected",
        pattern=re.compile(
            r"\b(?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|rediss?)://[^:\s/@\"'`]*:[^\s\"'`]+@[^@\s\"'`]+"
        ),
        mask_fn=_mask_db_uri_match,
    ),
)


def shannon_entropy(text: str) -> float:
    """Compute Shannon entropy (bits per character) for `text`."""
    if not text:
        return 0.0

    length = len(text)
    counts: dict[str, int] = {}
    for ch in text:
        counts[ch] = counts.get(ch, 0) + 1

    entropy = 0.0
    for count in counts.values():
        probability = count / length
        entropy -= probability * math.log2(probability)
    return entropy


def count_character_classes(text: str) -> int:
    """Count how many character classes appear in `text` (lower, upper, digit, symbol)."""
    has_lower = any(ch.islower() for ch in text)
    has_upper = any(ch.isupper() for ch in text)
    has_digit = any(ch.isdigit() for ch in text)
    has_symbol = any(not ch.isalnum() for ch in text)
    return sum((has_lower, has_upper, has_digit, has_symbol))


def _looks_like_filesystem_path(token: str) -> bool:
    """Return True if `token` looks like a code/filesystem path rather than a secret."""
    if token.startswith(("./", "../")):
        return True
    if _CODE_FILE_EXT_RE.search(token):
        return True

    if "/" not in token or "+" in token or "=" in token:
        return False

    segments = [seg for seg in token.split("/") if seg]
    # A random token starting with `/` (e.g. `/K8mP2xQ9vL4nR7wZ3cT6yB1f`) has 1 segment.  # leakguard:ignore
    if len(segments) < 2:
        return False

    if not all(re.match(r"^[A-Za-z0-9_.-]+$", seg) for seg in segments):
        return False

    # Ignore slash-separated English/label words in docs with no digits (e.g. AWS/GitHub/Stripe/AI).
    if len(segments) >= 4 and not any(ch.isdigit() for ch in token):
        if max(shannon_entropy(seg) for seg in segments) < 3.0:
            return True

    has_lowercase_dir = any(_LOWERCASE_PATH_SEGMENT_RE.match(seg) for seg in segments)
    if has_lowercase_dir and max(shannon_entropy(seg) for seg in segments) < MIXED_ENTROPY_THRESHOLD:
        return True

    return False


def is_high_entropy_token(token: str) -> bool:
    """Return True if a long non-space token looks random enough to be a secret key."""
    if len(token) < MIN_ENTROPY_TOKEN_LENGTH:
        return False

    # Ignore normal URLs without credentials, GitHub Action refs, dotted code identifiers, and file paths.
    if _URL_SCHEME_RE.match(token) and "@" not in token:
        return False
    if _GITHUB_ACTION_REF_RE.match(token):
        return False
    if _DOTTED_IDENTIFIER_NO_DIGITS_RE.match(token):
        return False
    if _looks_like_filesystem_path(token):
        return False

    classes = count_character_classes(token)

    # Catch long hexadecimal keys (at least 32 chars with both digits and hex letters).
    if _HEX_TOKEN_RE.match(token) and classes >= 2:
        return shannon_entropy(token) >= HEX_ENTROPY_THRESHOLD

    # Require character variety (3+ classes) so normal snake_case / camelCase names stay quiet.
    if classes < 3:
        return False

    return shannon_entropy(token) >= MIXED_ENTROPY_THRESHOLD


def _is_ignored_assigned_value(value: str, is_quoted: bool) -> bool:
    """Return True for empty values, env lookups, type hints, or obvious placeholders."""
    stripped = value.strip()
    if len(stripped) < MIN_ASSIGNED_SECRET_LENGTH:
        return True

    lowered = stripped.lower()
    if lowered in _TYPE_OR_KEYWORD_VALUES or lowered in _PLACEHOLDER_EXACT:
        return True

    if any(lowered.startswith(prefix) for prefix in _PLACEHOLDER_PREFIXES):
        return True

    if (
        (stripped.startswith("<") and stripped.endswith(">"))
        or (stripped.startswith("[") and stripped.endswith("]"))
        or (stripped.startswith("{{") and stripped.endswith("}}"))
    ):
        return True

    if len(set(stripped)) == 1:
        return True

    if _ENV_OR_CODE_EXPR_RE.match(stripped):
        return True

    if not is_quoted:
        if stripped.isdigit():
            return True
        if any(ch in stripped for ch in ("(", ")", "[", "]")):
            return True
        if _DOTTED_CODE_EXPR_RE.match(stripped):
            return True

    return False


def _spans_overlap(start: int, end: int, spans: list[tuple[int, int]]) -> bool:
    return any(start < existing_end and end > existing_start for existing_start, existing_end in spans)


def scan_line(added_line: AddedLine) -> list[SecretFinding]:
    """Scan a single `AddedLine` for high-signal secrets, assigned secrets, and high-entropy tokens."""
    findings: list[SecretFinding] = []
    matched_spans: list[tuple[int, int]] = []
    text = added_line.content

    for rule in HIGH_SIGNAL_RULES:
        for match in rule.pattern.finditer(text):
            matched_spans.append((match.start(), match.end()))
            findings.append(
                SecretFinding(
                    file_path=added_line.file_path,
                    line_number=added_line.line_number,
                    rule_name=rule.name,
                    description=rule.description,
                    masked_value=rule.mask_fn(match),
                )
            )

    for assign_match in _ASSIGNED_SECRET_RE.finditer(text):
        key_name = assign_match.group(1) or assign_match.group(2) or "secret"
        if assign_match.group(3) is not None:
            raw_value = assign_match.group(3)
            val_span = assign_match.span(3)
            is_quoted = True
        elif assign_match.group(4) is not None:
            raw_value = assign_match.group(4)
            val_span = assign_match.span(4)
            is_quoted = True
        else:
            raw_value = assign_match.group(5) or ""
            val_span = assign_match.span(5)
            is_quoted = False

        if _spans_overlap(val_span[0], val_span[1], matched_spans):
            continue
        if _is_ignored_assigned_value(raw_value, is_quoted=is_quoted):
            continue

        matched_spans.append(val_span)
        findings.append(
            SecretFinding(
                file_path=added_line.file_path,
                line_number=added_line.line_number,
                rule_name="assigned_secret",
                description=f"Hardcoded value assigned to '{key_name}'",
                masked_value=mask_full_value(raw_value),
            )
        )

    for token_match in _CANDIDATE_TOKEN_RE.finditer(text):
        start, end = token_match.span()
        if _spans_overlap(start, end, matched_spans):
            continue

        token = token_match.group(0).strip(".:")
        if is_high_entropy_token(token):
            findings.append(
                SecretFinding(
                    file_path=added_line.file_path,
                    line_number=added_line.line_number,
                    rule_name="high_entropy_token",
                    description="High-entropy token detected",
                    masked_value=mask_secret(token),
                    category="secret",
                    severity="medium",
                )
            )

    return findings


def scan_added_lines(added_lines: Iterable[AddedLine]) -> list[SecretFinding]:
    """Scan all newly added staged lines and return any secret findings."""
    all_findings: list[SecretFinding] = []
    for added_line in added_lines:
        all_findings.extend(scan_line(added_line))
    return all_findings
