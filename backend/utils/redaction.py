"""
Recursive secret redaction and data-minimization helpers for JARVIS.

Applied across persistence, SSE events, action logs, reports, and LLM context
so credentials, tokens, cookies, and authorization headers never leak through
nested dicts, lists, URLs, or strings.
"""

from __future__ import annotations

import re
from typing import Any, Optional
from urllib.parse import parse_qsl, urlencode, urlparse, urlunparse

REDACTED = "[REDACTED]"

_SENSITIVE_EXACT_KEYS: frozenset[str] = frozenset({
    "password",
    "_password",
    "passwd",
    "pwd",
    "secret",
    "client_secret",
    "token",
    "auth_token",
    "session_token",
    "access_token",
    "refresh_token",
    "id_token",
    "csrf_token",
    "api_key",
    "apikey",
    "authorization",
    "proxy-authorization",
    "cookie",
    "cookies",
    "set-cookie",
    "credential",
    "credentials",
    "_username",
    "username",
    "otp",
    "cvv",
    "cvc",
    "pin",
    "card_number",
    "private_key",
    "bearer",
    "jarvis_session",
})

_SENSITIVE_KEY_SUBSTRINGS: tuple[str, ...] = (
    "password",
    "passwd",
    "secret",
    "api_key",
    "apikey",
    "auth_token",
    "access_token",
    "refresh_token",
    "session_token",
    "sessionid",
    "private_key",
    "authorization",
    "cookie",
    "credential",
)

_SENSITIVE_QUERY_RE = re.compile(
    r"(token|password|passwd|secret|api[_-]?key|access[_-]?token|refresh[_-]?token|credential|session[_-]?token|auth)",
    re.IGNORECASE,
)

_AUTH_HEADER_RE = re.compile(r"\b(Bearer|Basic)\s+[A-Za-z0-9._~+/=-]{8,}", re.IGNORECASE)
_KV_SECRET_RE = re.compile(
    r"((?:password|passwd|token|secret|api[_-]?key|access[_-]?token|authorization|cookie)\s*[:=]\s*['\"]?)([^'\"\s,&;]{3,})",
    re.IGNORECASE,
)
_KNOWN_KEY_PREFIX_RE = re.compile(r"\b(?:gsk_[A-Za-z0-9_-]{12,}|sk-[A-Za-z0-9_-]{16,})\b")


def is_sensitive_key(key: str) -> bool:
    """Return True if a dictionary key name indicates secret/credential data."""
    k = str(key or "").strip().lower()
    if not k:
        return False
    if k in _SENSITIVE_EXACT_KEYS:
        return True
    return any(sub in k for sub in _SENSITIVE_KEY_SUBSTRINGS)


def redact_url(url: str) -> str:
    """Strip embedded credentials and sensitive query parameters from a URL string."""
    if not url or not isinstance(url, str):
        return ""
    raw = url.strip()
    if not (raw.startswith("http://") or raw.startswith("https://")):
        return raw
    try:
        parsed = urlparse(raw)
        netloc = parsed.hostname or ""
        if ":" in netloc and not netloc.startswith("["):
            netloc = f"[{netloc}]"
        try:
            port = parsed.port
        except ValueError:
            port = None
        if port:
            netloc = f"{netloc}:{port}"
        query_items = []
        changed = bool(parsed.username or parsed.password)
        for k, v in parse_qsl(parsed.query, keep_blank_values=True):
            if _SENSITIVE_QUERY_RE.search(k):
                query_items.append((k, REDACTED))
                changed = True
            else:
                query_items.append((k, v))
        if not changed:
            return raw
        return urlunparse((
            parsed.scheme,
            netloc,
            parsed.path,
            parsed.params,
            urlencode(query_items),
            "",
        ))
    except Exception:
        return raw


def redact_text(text: str, extra_secrets: Optional[set[str]] = None) -> str:
    """Scrub auth headers, API key prefixes, key=value secrets, and runtime secret literals."""
    if not text:
        return ""
    out = str(text)
    if "http://" in out or "https://" in out:
        out = re.sub(r"https?://[^\s'\"<>]+", lambda m: redact_url(m.group(0)), out)
    out = _AUTH_HEADER_RE.sub(lambda m: f"{m.group(1)} {REDACTED}", out)
    out = _KNOWN_KEY_PREFIX_RE.sub(REDACTED, out)
    out = _KV_SECRET_RE.sub(lambda m: f"{m.group(1)}{REDACTED}", out)
    if extra_secrets:
        for secret in extra_secrets:
            if secret and len(secret) >= 4 and secret in out:
                out = out.replace(secret, REDACTED)
    return out


def redact_sensitive(
    obj: Any,
    *,
    extra_secrets: Optional[set[str]] = None,
    _depth: int = 0,
    _max_depth: int = 10,
) -> Any:
    """Recursively redact sensitive keys and string values from arbitrary nested structures."""
    if _depth > _max_depth:
        return "[TRUNCATED]"
    if obj is None or isinstance(obj, (bool, int, float)):
        return obj
    if isinstance(obj, str):
        return redact_text(obj, extra_secrets=extra_secrets)
    if isinstance(obj, dict):
        cleaned: dict[str, Any] = {}
        for k, v in obj.items():
            ks = str(k)
            if is_sensitive_key(ks):
                cleaned[ks] = REDACTED
            else:
                cleaned[ks] = redact_sensitive(
                    v,
                    extra_secrets=extra_secrets,
                    _depth=_depth + 1,
                    _max_depth=_max_depth,
                )
        return cleaned
    if isinstance(obj, list):
        return [
            redact_sensitive(item, extra_secrets=extra_secrets, _depth=_depth + 1, _max_depth=_max_depth)
            for item in obj
        ]
    if isinstance(obj, tuple):
        return [
            redact_sensitive(item, extra_secrets=extra_secrets, _depth=_depth + 1, _max_depth=_max_depth)
            for item in obj
        ]
    if isinstance(obj, set):
        return [
            redact_sensitive(item, extra_secrets=extra_secrets, _depth=_depth + 1, _max_depth=_max_depth)
            for item in sorted(obj, key=str)
        ]
    return redact_text(str(obj), extra_secrets=extra_secrets)

