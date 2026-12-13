"""Non-destructive HTTP configuration, cookie, and unauthenticated exposure checks."""

import json
import logging
from dataclasses import dataclass
from pathlib import Path
from urllib.parse import urljoin

import requests
from bs4 import BeautifulSoup

from dvwa_audit.config import HTTP_TIMEOUT_SECONDS
from dvwa_audit.redaction import redact_secrets
from dvwa_audit.scope import ValidatedTarget

SECURITY_HEADERS = (
    "Content-Security-Policy",
    "X-Frame-Options",
    "X-Content-Type-Options",
    "Referrer-Policy",
    "Permissions-Policy",
)

SENSITIVE_ENDPOINTS = (
    "/setup.php",
    "/phpinfo.php",
    "/config/",
    "/php.ini",
    "/robots.txt",
    "/about.php",
    "/instructions.php",
)

_SNIPPET_PATH_PREFIXES = ("/setup.php", "/phpinfo.php", "/config", "/php.ini")


def _extract_safe_snippet(response: requests.Response, max_chars: int = 320) -> tuple[str, bool]:
    """Return a bounded, secret-redacted text snippet and directory-listing indicator."""
    content_type = response.headers.get("Content-Type", "").lower()
    raw_text = response.text or ""
    is_dir_listing = False

    if "html" in content_type:
        soup = BeautifulSoup(raw_text, "html.parser")
        title_text = soup.title.get_text(" ", strip=True) if soup.title else ""
        if title_text.lower().startswith("index of /"):
            is_dir_listing = True
        cleaned = " | ".join(
            line.strip()
            for line in soup.get_text("\n").splitlines()
            if line.strip()
        )
    else:
        cleaned = " | ".join(
            line.strip()
            for line in raw_text.splitlines()
            if line.strip()
        )

    redacted = redact_secrets(cleaned)
    if len(redacted) > max_chars:
        redacted = redacted[: max_chars - 3].rstrip() + "..."
    return redacted, is_dir_listing


@dataclass(frozen=True)
class HttpAuditArtifacts:
    """Raw observations collected during passive HTTP inspection."""

    missing_headers: list[str]
    present_headers: dict[str, str]
    server_header: str
    powered_by_header: str
    cookie_issues: list[dict[str, str]]
    dvwa_security_cookie: str
    has_login_csrf_token: bool
    exposed_endpoints: list[dict[str, str]]
    evidence_file: str


def _inspect_cookies(response: requests.Response) -> tuple[list[dict[str, str]], str]:
    """Inspect Set-Cookie headers for missing HttpOnly, Secure, and SameSite flags."""
    issues: list[dict[str, str]] = []
    dvwa_security = ""

    raw_set_cookies: list[str] = []
    if hasattr(response.raw, "headers") and hasattr(response.raw.headers, "getlist"):
        raw_set_cookies = response.raw.headers.getlist("Set-Cookie")
    elif "Set-Cookie" in response.headers:
        raw_set_cookies = [response.headers["Set-Cookie"]]

    seen_names: set[str] = set()
    for header_val in raw_set_cookies:
        parts = [part.strip() for part in header_val.split(";") if part.strip()]
        if not parts or "=" not in parts[0]:
            continue
        name, value = parts[0].split("=", 1)
        name = name.strip()
        value = value.strip()
        if name == "security":
            dvwa_security = value
        if name in seen_names:
            continue
        seen_names.add(name)

        attrs = {attr.lower() for attr in parts[1:]}
        missing_flags: list[str] = []
        if "httponly" not in attrs:
            missing_flags.append("HttpOnly")
        if "secure" not in attrs:
            missing_flags.append("Secure")
        if not any(attr.startswith("samesite=") for attr in attrs):
            missing_flags.append("SameSite")

        if missing_flags:
            issues.append(
                {
                    "cookie": name,
                    "missing_flags": ", ".join(missing_flags),
                    "raw": redact_secrets(header_val),
                }
            )
    return issues, dvwa_security


def run_http_audit(
    target: ValidatedTarget,
    discovered_paths: list[dict[str, str]],
    evidence_dir: Path,
    logger: logging.Logger,
) -> HttpAuditArtifacts:
    """Perform read-only HTTP inspection of headers, cookies, login form, and endpoint access."""
    session = requests.Session()
    resp = session.get(target.url, timeout=HTTP_TIMEOUT_SECONDS, allow_redirects=True)

    present_headers = {h: resp.headers[h] for h in SECURITY_HEADERS if h in resp.headers}
    missing_headers = [h for h in SECURITY_HEADERS if h not in resp.headers]
    server_header = resp.headers.get("Server", "")
    powered_by_header = resp.headers.get("X-Powered-By", "")

    all_responses = list(resp.history) + [resp]
    cookie_issues: list[dict[str, str]] = []
    dvwa_security = ""
    seen_cookies: set[str] = set()
    for item in all_responses:
        issues, sec_val = _inspect_cookies(item)
        if sec_val:
            dvwa_security = sec_val
        for issue in issues:
            if issue["cookie"] not in seen_cookies:
                seen_cookies.add(issue["cookie"])
                cookie_issues.append(issue)

    soup = BeautifulSoup(resp.text, "html.parser")
    csrf_input = soup.find("input", attrs={"name": "user_token"})
    has_login_csrf_token = csrf_input is not None

    candidate_paths: list[str] = list(SENSITIVE_ENDPOINTS)
    for entry in discovered_paths:
        path = entry["path"]
        if path not in candidate_paths and entry["status"] in ("200", "403"):
            candidate_paths.append(path)

    exposed_endpoints: list[dict[str, str]] = []
    for path in candidate_paths:
        full_url = urljoin(f"{target.url}/", path.lstrip("/"))
        try:
            probe = requests.get(full_url, timeout=HTTP_TIMEOUT_SECONDS, allow_redirects=False)
            location = probe.headers.get("Location", "")
            if probe.status_code == 200:
                entry: dict[str, str] = {
                    "path": path,
                    "status": str(probe.status_code),
                    "location": location,
                }
                if any(path.startswith(prefix) for prefix in _SNIPPET_PATH_PREFIXES):
                    snippet, is_dir_listing = _extract_safe_snippet(probe)
                    entry["snippet"] = snippet
                    if is_dir_listing:
                        entry["directory_listing"] = "true"
                exposed_endpoints.append(entry)
        except requests.RequestException as exc:
            logger.debug("Skipping endpoint check for %s: %s", path, exc)

    evidence_path = evidence_dir / "http_audit.json"
    payload = {
        "final_url": resp.url,
        "status_code": resp.status_code,
        "server_header": server_header,
        "powered_by_header": powered_by_header,
        "present_security_headers": present_headers,
        "missing_security_headers": missing_headers,
        "cookie_issues": cookie_issues,
        "dvwa_security_cookie": dvwa_security,
        "has_login_csrf_token": has_login_csrf_token,
        "unauthenticated_200_endpoints": exposed_endpoints,
    }
    evidence_path.write_text(redact_secrets(json.dumps(payload, indent=2)), encoding="utf-8")
    logger.info("HTTP passive audit completed; saved evidence to %s", evidence_path.name)

    return HttpAuditArtifacts(
        missing_headers=missing_headers,
        present_headers=present_headers,
        server_header=server_header,
        powered_by_header=powered_by_header,
        cookie_issues=cookie_issues,
        dvwa_security_cookie=dvwa_security,
        has_login_csrf_token=has_login_csrf_token,
        exposed_endpoints=exposed_endpoints,
        evidence_file=str(evidence_path),
    )
