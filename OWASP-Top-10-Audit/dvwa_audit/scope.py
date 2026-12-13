"""Target authorization guardrails restricting scans to the local DVWA lab."""

from dataclasses import dataclass
from urllib.parse import urlparse

from dvwa_audit.config import ALLOWED_HOSTS, ALLOWED_PORT, ALLOWED_SCHEMES


class ScopeViolationError(ValueError):
    """Raised when a target falls outside the authorized local DVWA lab scope."""


@dataclass(frozen=True)
class ValidatedTarget:
    """Normalized representation of an authorized local DVWA target."""

    url: str
    scheme: str
    host: str
    port: int


def validate_target(target_url: str) -> ValidatedTarget:
    """Validate that target_url strictly points to the authorized local DVWA lab."""
    if not target_url or not isinstance(target_url, str):
        raise ScopeViolationError("Target URL must be a non-empty string.")

    parsed = urlparse(target_url.strip())
    scheme = parsed.scheme.lower()
    host = (parsed.hostname or "").lower()
    port = parsed.port

    if scheme not in ALLOWED_SCHEMES:
        raise ScopeViolationError(
            f"Unauthorized scheme '{scheme}'. Only {sorted(ALLOWED_SCHEMES)} is permitted."
        )
    if host not in ALLOWED_HOSTS:
        raise ScopeViolationError(
            f"Unauthorized target host '{host}'. Only local DVWA lab hosts {sorted(ALLOWED_HOSTS)} are permitted."
        )
    if port != ALLOWED_PORT:
        raise ScopeViolationError(
            f"Unauthorized port '{port}'. Only DVWA lab port {ALLOWED_PORT} is permitted."
        )
    if parsed.path not in ("", "/"):
        raise ScopeViolationError(
            f"Target URL must be the base DVWA origin without extra path segments: '{target_url}'."
        )

    normalized = f"{scheme}://{host}:{port}"
    return ValidatedTarget(url=normalized, scheme=scheme, host=host, port=port)
