"""PII, credential, and secret redactor for audit logs and LLM/UI payloads."""

from __future__ import annotations

import re
from typing import Any

SENSITIVE_HEADER_NAMES: frozenset[str] = frozenset(
    {
        "authorization",
        "proxy-authorization",
        "cookie",
        "set-cookie",
        "x-api-key",
        "x-auth-token",
        "x-access-token",
    }
)

SENSITIVE_KEY_NAMES: frozenset[str] = frozenset(
    {
        "password",
        "passwd",
        "pwd",
        "secret",
        "token",
        "access_token",
        "refresh_token",
        "jwt",
        "api_key",
        "apikey",
        "passport",
        "passport_no",
        "passport_number",
        "card_number",
        "card_pan",
        "pan",
        "cvv",
        "cvc",
        "ssn",
    }
)

_JWT_RE = re.compile(r"\beyJ[A-Za-z0-9_-]{4,}\.[A-Za-z0-9_-]{4,}\.[A-Za-z0-9_-]*\b")
_BEARER_RE = re.compile(r"(?i)\bBearer\s+[A-Za-z0-9._~+/=-]{8,}")
_EMAIL_RE = re.compile(r"\b[A-Za-z0-9_.+-]+@[A-Za-z0-9-]+\.[A-Za-z0-9-.]+\b")
_CARD_PAN_RE = re.compile(r"\b(?:\d[ -]*?){13,19}\b")
_PASSPORT_KEYED_RE = re.compile(
    r'(?i)("?(?:passport(?:_no|_number)?)"?\s*[:=]\s*"?)([A-Z0-9-]{5,15})("?)'
)
_PASSWORD_KEYED_RE = re.compile(
    r'(?i)("?(?:password|passwd|secret|api_key|token)"?\s*[:=]\s*"?)(?!\[REDACTED)([^"\s,&}{]+)("?)'
)
_HTML_PASSWORD_VALUE_RE = re.compile(
    r'(?i)(<input\b[^>]*?(?:type|id|name)\s*=\s*["\']?password["\']?[^>]*?\bvalue\s*=\s*["\'])(?!\[REDACTED)([^"\']*?)(["\'])'
)
_HTML_VALUE_BEFORE_PASSWORD_RE = re.compile(
    r'(?i)(<input\b[^>]*?\bvalue\s*=\s*["\'])(?!\[REDACTED)([^"\']*?)(["\'][^>]*?(?:type|id|name)\s*=\s*["\']?password["\']?)'
)


def _luhn_or_card_like(digits_only: str) -> bool:
    if not (13 <= len(digits_only) <= 19) or not digits_only.isdigit():
        return False
    # Accept standard Luhn-valid numbers or common synthetic test card prefixes (4/5/3/6)
    total = 0
    reverse_digits = digits_only[::-1]
    for idx, ch in enumerate(reverse_digits):
        d = int(ch)
        if idx % 2 == 1:
            d *= 2
            if d > 9:
                d -= 9
        total += d
    if total % 10 == 0:
        return True
    return digits_only[0] in {"3", "4", "5", "6"} and len(digits_only) in {15, 16}


class Redactor:
    """Recursively masks credentials, JWTs, emails, passport numbers, and card PANs."""

    @staticmethod
    def redact_text(text: str) -> str:
        """Mask sensitive patterns in a raw string."""
        if not text:
            return text

        masked = _JWT_RE.sub("[REDACTED_JWT]", text)
        masked = _BEARER_RE.sub("Bearer [REDACTED_TOKEN]", masked)
        masked = _PASSWORD_KEYED_RE.sub(r"\1[REDACTED]\3", masked)
        masked = _HTML_PASSWORD_VALUE_RE.sub(r"\1[REDACTED]\3", masked)
        masked = _HTML_VALUE_BEFORE_PASSWORD_RE.sub(r"\1[REDACTED]\3", masked)
        masked = _PASSPORT_KEYED_RE.sub(r"\1[REDACTED_PASSPORT]\3", masked)
        masked = _EMAIL_RE.sub("[REDACTED_EMAIL]", masked)

        def _replace_card(match: re.Match[str]) -> str:
            raw = match.group(0)
            digits = re.sub(r"[ -]", "", raw)
            if _luhn_or_card_like(digits):
                return "[REDACTED_CARD]"
            return raw

        masked = _CARD_PAN_RE.sub(_replace_card, masked)
        return masked

    @classmethod
    def redact_headers(cls, headers: dict[str, Any] | None) -> dict[str, str]:
        """Return a copy of headers with sensitive auth/cookie values masked."""
        if not headers:
            return {}
        out: dict[str, str] = {}
        for k, v in headers.items():
            key_str = str(k)
            if key_str.lower() in SENSITIVE_HEADER_NAMES:
                out[key_str] = "[REDACTED]"
            else:
                out[key_str] = cls.redact_text(str(v))
        return out

    @classmethod
    def redact_value(cls, value: Any, key_hint: str | None = None) -> Any:
        """Recursively redact dicts, lists, and strings."""
        if key_hint and key_hint.lower() in SENSITIVE_KEY_NAMES:
            lowered = key_hint.lower()
            if "passport" in lowered:
                return "[REDACTED_PASSPORT]"
            if "card" in lowered or lowered == "pan":
                return "[REDACTED_CARD]"
            if "jwt" in lowered:
                return "[REDACTED_JWT]"
            return "[REDACTED]"

        if isinstance(value, dict):
            return {
                str(k): cls.redact_value(v, key_hint=str(k))
                for k, v in value.items()
            }
        if isinstance(value, list):
            return [cls.redact_value(item) for item in value]
        if isinstance(value, tuple):
            return [cls.redact_value(item) for item in value]
        if isinstance(value, str):
            return cls.redact_text(value)
        return value
