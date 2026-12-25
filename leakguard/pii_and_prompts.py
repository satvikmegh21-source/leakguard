"""Detect basic PII (emails, phone numbers) and prompt-leak indicators."""

from __future__ import annotations

from dataclasses import dataclass
import re
from typing import Iterable

from leakguard.diff_reader import AddedLine
from leakguard.masker import mask_email, mask_phone, mask_secret

# Placeholder domains commonly used in docs, tests, and sample configs.
IGNORED_EMAIL_DOMAINS: frozenset[str] = frozenset(
    {
        "example.com",
        "example.org",
        "example.net",
        "test.com",
        "localhost",
        "invalid",
        "local",
    }
)

IGNORED_EMAIL_SUFFIXES: tuple[str, ...] = (
    ".example.com",
    ".example.org",
    ".example.net",
    ".example",
    ".test",
    ".invalid",
    ".local",
)

# Digit-only forms of obvious dummy phone numbers to ignore.
IGNORED_PHONE_DIGITS: frozenset[str] = frozenset(
    {
        "0000000000",
        "1111111111",
        "1234567890",
    }
)

_EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+-]+@([A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+)\b")
_URI_WITH_CREDENTIALS_RE = re.compile(
    r"\b[a-zA-Z][a-zA-Z0-9+.-]*://[^:\s/@\"'`]*:\S+@[^@\s\"'`]+"
)

_PHONE_PATTERNS: tuple[re.Pattern[str], ...] = (
    # International numbers starting with `+country_code`  # leakguard:ignore
    re.compile(r"(?<!\w)\+\d{1,3}(?:[\s.-]?(?:\(\d{2,4}\)|\d{2,5})){2,4}(?!\w)"),
    # North American / 10-digit formatted numbers with separators  # leakguard:ignore
    re.compile(r"(?<!\w)(?:\(\d{3}\)\s?|\d{3}[\s.-])\d{3}[\s.-]\d{4}(?!\w)"),
)


@dataclass(frozen=True)
class PromptLeakRule:
    """A transparent, named regex rule for prompt-leak or sensitive instruction lines."""

    name: str
    description: str
    pattern: re.Pattern[str]
    severity: str = "high"


PROMPT_LEAK_RULES: tuple[PromptLeakRule, ...] = (
    PromptLeakRule(
        name="system_prompt_header",
        description="System prompt header or inline system prompt assignment detected",
        severity="high",
        pattern=re.compile(
            r"(?:"
            r"#{1,4}\s*system\s+(?:prompt|instructions?)"
            r"|<(?:system|system_prompt|system-prompt|instructions)>"
            r"|<<SYS>>"  # leakguard:ignore
            r"|<\|im_start\|>system"
            r"|<\|system\|>"
            r"|BEGIN\s+(?:SYSTEM|HIDDEN)\s+(?:PROMPT|INSTRUCTIONS?)"
            r"|\b(?:SYSTEM_PROMPT|system_prompt|HIDDEN_PROMPT|INTERNAL_INSTRUCTIONS)\s*[:=]\s*[\"'`].{10,}"  # leakguard:ignore
            r")",
            re.IGNORECASE,
        ),
    ),
    PromptLeakRule(
        name="prompt_override_directive",
        description="Hidden instruction override or anti-disclosure directive detected",  # leakguard:ignore
        pattern=re.compile(
            r"(?:"
            r"\b(?:ignore|disregard)\s+(?:all\s+)?(?:previous|prior|above|system)\s+(?:instructions?|rules?|prompts?)\b"
            r"|\boverride\s+(?:the\s+)?system\s+(?:prompt|instructions?|rules?)\b"
            r"|\b(?:never|do\s+not)\s+(?:reveal|disclose|mention|repeat|show)\s+(?:these|this|your|the)\s+(?:system\s+)?(?:prompt|instructions?|rules?)\b"
            r"|\bkeep\s+(?:these|your)\s+(?:system\s+)?(?:prompt|instructions?|rules?)\s+(?:secret|hidden|confidential)\b"
            r")",
            re.IGNORECASE,
        ),
    ),
    PromptLeakRule(
        name="internal_prompt_instruction",
        description="Sensitive internal system instruction indicator detected",  # leakguard:ignore
        severity="medium",
        pattern=re.compile(
            r"\b(?:internal|confidential|hidden|secret)\s+(?:system\s+)?(?:prompt|instructions?|policy|policies)\b",
            re.IGNORECASE,
        ),
    ),
)


@dataclass(frozen=True)
class PiiPromptFinding:
    """Represents a detected PII item or prompt-leak indicator (masked)."""

    file_path: str
    line_number: int
    category: str
    rule_name: str
    description: str
    masked_value: str
    severity: str = "medium"


def is_placeholder_email(email: str) -> bool:
    """Return True if `email` uses an obvious example or test-only domain."""
    if "@" not in email:
        return True

    _, domain = email.lower().rsplit("@", 1)
    if domain in IGNORED_EMAIL_DOMAINS:
        return True
    return domain.endswith(IGNORED_EMAIL_SUFFIXES)


def _is_valid_phone_candidate(candidate: str) -> bool:
    digits = "".join(ch for ch in candidate if ch.isdigit())
    if not (8 <= len(digits) <= 15):
        return False
    if digits in IGNORED_PHONE_DIGITS:
        return False
    # Ignore uniform repeated digits such as 999-999-9999.
    if len(set(digits)) == 1:
        return False
    return True


def _spans_overlap(start: int, end: int, spans: list[tuple[int, int]]) -> bool:
    return any(start < existing_end and end > existing_start for existing_start, existing_end in spans)


def scan_line_for_pii_and_prompts(added_line: AddedLine) -> list[PiiPromptFinding]:
    """Scan a single `AddedLine` for basic PII and prompt-leak indicators."""
    findings: list[PiiPromptFinding] = []
    text = added_line.content

    # Skip `@` inside database/service URIs (scheme://user:pass@host)  # leakguard:ignore
    uri_spans = [match.span() for match in _URI_WITH_CREDENTIALS_RE.finditer(text)]

    # 1. Email addresses
    for match in _EMAIL_RE.finditer(text):
        start, end = match.span()
        if _spans_overlap(start, end, uri_spans):
            continue
        email = match.group(0)
        if is_placeholder_email(email):
            continue
        findings.append(
            PiiPromptFinding(
                file_path=added_line.file_path,
                line_number=added_line.line_number,
                category="pii",
                rule_name="email_address",
                description="Email address detected",
                masked_value=mask_email(email),
            )
        )

    # 2. Phone numbers
    phone_spans: list[tuple[int, int]] = []
    for phone_pattern in _PHONE_PATTERNS:
        for match in phone_pattern.finditer(text):
            start, end = match.span()
            if _spans_overlap(start, end, phone_spans):
                continue
            candidate = match.group(0).strip()
            if not _is_valid_phone_candidate(candidate):
                continue
            phone_spans.append((start, end))
            findings.append(
                PiiPromptFinding(
                    file_path=added_line.file_path,
                    line_number=added_line.line_number,
                    category="pii",
                    rule_name="phone_number",
                    description="Phone number detected",
                    masked_value=mask_phone(candidate),
                )
            )

    # 3. Prompt-leak / sensitive instruction indicators
    for rule in PROMPT_LEAK_RULES:
        for match in rule.pattern.finditer(text):
            matched_text = match.group(0).strip()
            findings.append(
                PiiPromptFinding(
                    file_path=added_line.file_path,
                    line_number=added_line.line_number,
                    category="prompt_leak",
                    rule_name=rule.name,
                    description=rule.description,
                    masked_value=mask_secret(matched_text, prefix_len=8, suffix_len=4),
                    severity=rule.severity,
                )
            )

    return findings


def scan_pii_and_prompts(added_lines: Iterable[AddedLine]) -> list[PiiPromptFinding]:
    """Scan all newly added staged lines for PII and prompt-leak indicators."""
    findings: list[PiiPromptFinding] = []
    for added_line in added_lines:
        findings.extend(scan_line_for_pii_and_prompts(added_line))
    return findings
