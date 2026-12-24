"""Detect high-signal secrets, tokens, credentials, and high-entropy keys in added lines."""

from __future__ import annotations

from dataclasses import dataclass
import math
import re
from typing import Callable, Iterable

from leakguard.diff_reader import AddedLine
from leakguard.masker import mask_connection_string, mask_secret

MIN_ENTROPY_TOKEN_LENGTH = 20
MIXED_ENTROPY_THRESHOLD = 3.8
HEX_ENTROPY_THRESHOLD = 3.3

_HEX_TOKEN_RE = re.compile(r"^[0-9a-fA-F]{32,}$")
_CANDIDATE_TOKEN_RE = re.compile(r"[^\s\"'`(),;\[\]{}<>=]+")
_URL_SCHEME_RE = re.compile(r"^[a-zA-Z][a-zA-Z0-9+.-]*://")
_CODE_FILE_EXT_RE = re.compile(
    r"\.(?:py|js|jsx|ts|tsx|json|ya?ml|toml|md|css|scss|html|go|rs|java|rb|php|txt)$",
    re.IGNORECASE,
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
            r"\b(?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|redis)://[^\s:/?#\"'`]+:[^\s/@\"'`]+@[^\s\"'`]+"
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


def is_high_entropy_token(token: str) -> bool:
    """Return True if a long non-space token looks random enough to be a secret key."""
    if len(token) < MIN_ENTROPY_TOKEN_LENGTH:
        return False

    # Ignore normal URLs without credentials and filesystem/source file paths.
    if _URL_SCHEME_RE.match(token) and "@" not in token:
        return False
    if token.startswith(("./", "../", "/")):
        return False
    if _CODE_FILE_EXT_RE.search(token):
        return False

    classes = count_character_classes(token)

    # Catch long hexadecimal keys (at least 32 chars with both digits and hex letters).
    if _HEX_TOKEN_RE.match(token) and classes >= 2:
        return shannon_entropy(token) >= HEX_ENTROPY_THRESHOLD

    # Require character variety (3+ classes) so normal snake_case / camelCase names stay quiet.
    if classes < 3:
        return False

    return shannon_entropy(token) >= MIXED_ENTROPY_THRESHOLD


def _spans_overlap(start: int, end: int, spans: list[tuple[int, int]]) -> bool:
    return any(start < existing_end and end > existing_start for existing_start, existing_end in spans)


def scan_line(added_line: AddedLine) -> list[SecretFinding]:
    """Scan a single `AddedLine` for high-signal secrets and high-entropy tokens."""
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
