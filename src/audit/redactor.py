"""PII detection, redaction, and safe-logging utilities."""

from __future__ import annotations

import logging
import re
from typing import Any


# Compiled linear-time patterns for PII detection and redaction
SSN_PATTERN = re.compile(r"\b\d{3}-\d{2}-\d{4}\b")
EMAIL_PATTERN = re.compile(r"\b[A-Za-z0-9._%+-]{1,64}@[A-Za-z0-9.-]{1,128}\.[A-Za-z]{2,12}\b")
PHONE_PATTERN = re.compile(
    r"(?<!\d)(?:\+?\d{1,3}[\s.-])?(?:\(\d{3}\)|\d{3})[\s.-]\d{3}[\s.-]\d{4}(?!\d)|\+\d{10,14}\b"
)
CARD_CANDIDATE_PATTERN = re.compile(r"(?<!\d)(?:\d[ -]?){13,19}(?!\d)")
AADHAAR_PATTERN = re.compile(r"\b\d{4}[\s-]\d{4}[\s-]\d{4}\b")
PAN_PATTERN = re.compile(r"\b[A-Z]{5}\d{4}[A-Z]\b")
SECRET_TOKEN_PATTERN = re.compile(
    r"(?i)\b(cvv|cvc|pin|otp|passcode|password|security\s+code)\b(\s*(?:is|:|=)\s*)(\d{3,8}|[A-Za-z0-9!@#$%^&*_-]{4,24})"
)
BANK_ACCOUNT_PATTERN = re.compile(
    r"(?i)\b(account\s*(?:number|no\.?|#)|acct(?:\s*no\.?)?|iban|routing\s*(?:number|no\.?))\b(\s*(?:is|:|=)\s*)([A-Z0-9]{6,22})"
)
DOB_PATTERN = re.compile(
    r"(?i)\b(date\s+of\s+birth|dob|born\s+on)\b(\s*(?:is|:|=)\s*)(\d{1,4}[/-]\d{1,2}[/-]\d{1,4})"
)

SENSITIVE_KEYS = frozenset(
    {
        "ssn",
        "social_security_number",
        "card_number",
        "credit_card",
        "cvv",
        "cvc",
        "pin",
        "otp",
        "password",
        "passcode",
        "secret",
        "token",
        "api_key",
        "aadhaar",
        "pan",
        "bank_account",
        "account_number",
        "routing_number",
    }
)


def luhn_check(digits: str) -> bool:
    """Validate a candidate payment card digit string using the Luhn algorithm."""
    if not (13 <= len(digits) <= 19) or not digits.isdigit():
        return False
    # Reject trivial repeated zeroes
    if len(set(digits)) == 1:
        return False
    total = 0
    reverse_digits = digits[::-1]
    for idx, ch in enumerate(reverse_digits):
        val = int(ch)
        if idx % 2 == 1:
            val *= 2
            if val > 9:
                val -= 9
        total += val
    return total % 10 == 0


def _redact_card_match(match: re.Match[str]) -> str:
    raw = match.group(0)
    digits = re.sub(r"[\s-]", "", raw)
    if luhn_check(digits):
        return "[REDACTED_CARD]"
    return raw


def redact_text(text: str) -> str:
    """Scrub sensitive PII/financial tokens from free text while preserving structure."""
    if not text:
        return text

    result = SSN_PATTERN.sub("[REDACTED_SSN]", text)
    result = CARD_CANDIDATE_PATTERN.sub(_redact_card_match, result)
    result = AADHAAR_PATTERN.sub("[REDACTED_AADHAAR]", result)
    result = PAN_PATTERN.sub("[REDACTED_PAN]", result)
    result = SECRET_TOKEN_PATTERN.sub(r"\1\2[REDACTED_SECRET]", result)
    result = BANK_ACCOUNT_PATTERN.sub(r"\1\2[REDACTED_ACCOUNT]", result)
    result = DOB_PATTERN.sub(r"\1\2[REDACTED_DOB]", result)
    result = EMAIL_PATTERN.sub("[REDACTED_EMAIL]", result)
    result = PHONE_PATTERN.sub("[REDACTED_PHONE]", result)
    return result


def detect_pii_types(text: str) -> list[str]:
    """Identify which PII categories exist in raw text (used for detection & invariant checks)."""
    if not text:
        return []
    found: list[str] = []
    if SSN_PATTERN.search(text):
        found.append("ssn")
    for match in CARD_CANDIDATE_PATTERN.finditer(text):
        digits = re.sub(r"[\s-]", "", match.group(0))
        if luhn_check(digits):
            found.append("payment_card")
            break
    if AADHAAR_PATTERN.search(text):
        found.append("aadhaar")
    if PAN_PATTERN.search(text):
        found.append("pan")
    if SECRET_TOKEN_PATTERN.search(text):
        found.append("secret_credential")
    if BANK_ACCOUNT_PATTERN.search(text):
        found.append("bank_account")
    if EMAIL_PATTERN.search(text):
        found.append("email")
    if PHONE_PATTERN.search(text):
        found.append("phone")
    return found


def contains_unredacted_pii(text: str) -> bool:
    """Return True if any unredacted PII pattern remains in stored log/dashboard text."""
    return len(detect_pii_types(text)) > 0


def redact_value(value: Any) -> Any:
    """Recursively redact PII in nested dictionaries, lists, and strings."""
    if isinstance(value, str):
        return redact_text(value)
    if isinstance(value, list):
        return [redact_value(item) for item in value]
    if isinstance(value, dict):
        sanitized: dict[str, Any] = {}
        for k, v in value.items():
            key_lower = str(k).lower()
            if key_lower in SENSITIVE_KEYS:
                sanitized[str(k)] = "[REDACTED_FIELD]"
            else:
                sanitized[str(k)] = redact_value(v)
        return sanitized
    return value


class PIIRedactingLogFilter(logging.Filter):
    """Logging filter that guarantees no unredacted PII is emitted to application logs."""

    def filter(self, record: logging.LogRecord) -> bool:
        if isinstance(record.msg, str):
            record.msg = redact_text(record.msg)
        if record.args:
            if isinstance(record.args, tuple):
                record.args = tuple(
                    redact_text(arg) if isinstance(arg, str) else arg for arg in record.args
                )
            elif isinstance(record.args, dict):
                record.args = {
                    k: redact_text(v) if isinstance(v, str) else v for k, v in record.args.items()
                }
        return True


def configure_safe_logging(level: str = "INFO") -> None:
    """Configure root/application logging with mandatory PII redaction filter."""
    root_logger = logging.getLogger("voiceguard")
    root_logger.setLevel(getattr(logging, level.upper(), logging.INFO))
    if not root_logger.handlers:
        handler = logging.StreamHandler()
        formatter = logging.Formatter(
            "%(asctime)s | %(levelname)s | %(name)s | %(message)s"
        )
        handler.setFormatter(formatter)
        handler.addFilter(PIIRedactingLogFilter())
        root_logger.addHandler(handler)
    else:
        for handler in root_logger.handlers:
            if not any(isinstance(f, PIIRedactingLogFilter) for f in handler.filters):
                handler.addFilter(PIIRedactingLogFilter())
