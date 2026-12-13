"""Centralized secret, session token, and credential redaction for audit evidence."""

import re

_SENSITIVE_COOKIE_RE = re.compile(
    r"(?i)\b([a-z0-9_.-]*(?:phpsessid|jsessionid|aspsessionid[a-z0-9_-]*|"
    r"sess(?:ion)?(?:_?id)?|csrf(?:_?token)?|xsrf(?:_?token)?|user_token|"
    r"jwt|auth(?:_?token)?|access_?token|refresh_?token|secret|api_?key)"
    r"[a-z0-9_.-]*)=((?!\[REDACTED\])[^;\s\r\n\"']+)"
)

_AUTH_HEADER_RE = re.compile(
    r"(?i)((?:Authorization|Proxy-Authorization)[ \t]*:[ \t]*(?:Bearer|Basic|Digest|Token)[ \t]+)(?![ \t]*\[REDACTED\])([^\r\n]+)"
)

_TOKEN_HEADER_RE = re.compile(
    r"(?i)((?:X-API-Key|X-Auth-Token|X-CSRF-Token|X-XSRF-Token)[ \t]*:[ \t]*)(?![ \t]*\[REDACTED\])([^\r\n]+)"
)

_HTML_CSRF_NAME_FIRST_RE = re.compile(
    r"(?i)(<input\b[^>]*\bname\s*=\s*['\"](?:user_token|csrf_?token|_csrf|authenticity_token|__RequestVerificationToken)['\"][^>]*\bvalue\s*=\s*['\"])(?!\[REDACTED\])([^'\"]+)(['\"])"
)

_HTML_CSRF_VALUE_FIRST_RE = re.compile(
    r"(?i)(<input\b[^>]*\bvalue\s*=\s*['\"])(?!\[REDACTED\])([^'\"]+)(['\"][^>]*\bname\s*=\s*['\"](?:user_token|csrf_?token|_csrf|authenticity_token|__RequestVerificationToken)['\"])"
)

_SECRET_ASSIGN_RE = re.compile(
    r"(?i)(['\"]?\b(?:db_?password|password|passwd|pwd|secret|api_?key|"
    r"access_?token|refresh_?token|auth_?token|private_?key|user_token|"
    r"csrf_token|xsrf_token|session_?id|phpsessid)\b['\"]?\]?[ \t]*"
    r"(?:=>|=|:)[ \t]*)(['\"]?)(?![ \t]*\[REDACTED\])([^\s'\",;}\]]+)\2"
)


def redact_secrets(text: str) -> str:
    """Mask session IDs, auth headers, CSRF tokens, and credentials while keeping structure."""
    if not text:
        return text
    redacted = _SENSITIVE_COOKIE_RE.sub(r"\1=[REDACTED]", text)
    redacted = _AUTH_HEADER_RE.sub(r"\1[REDACTED]", redacted)
    redacted = _TOKEN_HEADER_RE.sub(r"\1[REDACTED]", redacted)
    redacted = _HTML_CSRF_NAME_FIRST_RE.sub(r"\1[REDACTED]\3", redacted)
    redacted = _HTML_CSRF_VALUE_FIRST_RE.sub(r"\1[REDACTED]\3", redacted)
    redacted = _SECRET_ASSIGN_RE.sub(r"\1\2[REDACTED]\2", redacted)
    return redacted
