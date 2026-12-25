"""Mask sensitive values so raw secrets are never printed in full."""

from __future__ import annotations

import re

_DB_URI_CREDENTIALS_RE = re.compile(
    r"^([a-zA-Z][a-zA-Z0-9+.-]*://)([^:\s/@]*):(\S+)@([^@\s]+)$"
)


def mask_full_value(value: str) -> str:
    """Mask every character of `value` so no partial characters leak."""
    if not value:
        return ""
    return "*" * len(value)


def mask_secret(value: str, prefix_len: int = 4, suffix_len: int = 4) -> str:
    """Return a masked representation of `value` hiding the sensitive middle.

    Example:
        `sk_live_51H8xYzAbCdEf9x2a` -> `sk_live_...9x2a`  # leakguard:ignore
        `AKIAIOSFODNN7EXAMPLE`      -> `AKIA...MPLE`      # leakguard:ignore
        `s3cr3t`                    -> `******`
    """
    if not value:
        return ""

    length = len(value)

    # Very short values are masked completely so nothing usable is revealed.
    if length <= 6:
        return "*" * length

    # Keep short recognizable key prefixes (like `sk_live_`) when long enough.
    effective_prefix = max(0, prefix_len)
    effective_suffix = max(0, suffix_len)
    if length >= 20 and "_" in value[:8]:
        effective_prefix = max(effective_prefix, value[:8].rfind("_") + 1)

    # Guarantee that more than half of the value remains hidden.
    max_total_visible = max(2, (length - 1) // 2)
    if effective_prefix + effective_suffix > max_total_visible:
        effective_prefix = min(effective_prefix, max(1, max_total_visible // 2))
        effective_suffix = min(effective_suffix, max(1, max_total_visible - effective_prefix))

    prefix = value[:effective_prefix] if effective_prefix > 0 else ""
    suffix = value[-effective_suffix:] if effective_suffix > 0 else ""
    return f"{prefix}...{suffix}"


def mask_connection_string(uri: str) -> str:
    """Mask the entire password in a DB connection URI (even if it contains `@`)."""
    match = _DB_URI_CREDENTIALS_RE.match(uri)
    if not match:
        return mask_full_value(uri)

    scheme, username, password, rest = match.groups()
    masked_password = mask_full_value(password) if len(password) <= 8 else "****"
    return f"{scheme}{username}:{masked_password}@{rest}"


def mask_email(email: str) -> str:
    """Mask the local part of an email address while keeping the domain visible.

    Example:
        `alice.smith@example.com` -> `a***h@example.com`
        `jo@example.com`          -> `**@example.com`
    """
    if "@" not in email:
        return mask_secret(email)

    local, domain = email.split("@", 1)
    if len(local) <= 2:
        masked_local = "*" * max(1, len(local))
    elif len(local) <= 4:
        masked_local = f"{local[0]}***"
    else:
        masked_local = f"{local[0]}***{local[-1]}"

    return f"{masked_local}@{domain}"


def mask_phone(phone: str, keep_last_digits: int = 4) -> str:
    """Mask all digits in a phone number except the final few digits.

    Example:
        `+1-415-555-0199` -> `+*-***-***-0199`  # leakguard:ignore
        `415-555-0199`    -> `***-***-0199`     # leakguard:ignore
    """
    digit_indices = [idx for idx, ch in enumerate(phone) if ch.isdigit()]
    if len(digit_indices) <= keep_last_digits:
        return "".join("*" if ch.isdigit() else ch for ch in phone)

    mask_until = len(digit_indices) - keep_last_digits
    indices_to_mask = set(digit_indices[:mask_until])
    return "".join("*" if idx in indices_to_mask else ch for idx, ch in enumerate(phone))

