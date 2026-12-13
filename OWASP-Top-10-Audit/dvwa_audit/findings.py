"""Normalize raw scanner artifacts into severity-ranked OWASP Top 10 findings."""

from dvwa_audit.models import SEVERITY_ORDER, Finding, OwaspCoverageItem, Severity
from dvwa_audit.scanners.http_audit import HttpAuditArtifacts
from dvwa_audit.scanners.nmap_scan import NmapServiceInfo
from dvwa_audit.scope import ValidatedTarget

_HIGH_RISK_EXPOSED_PATHS = ("/setup.php", "/phpinfo.php", "/config", "/php.ini")


def _normalize_path_key(path: str) -> str:
    """Normalize trailing slashes so /config and /config/ deduplicate consistently."""
    return path.rstrip("/") or "/"


def build_findings(
    target: ValidatedTarget,
    nmap_services: list[NmapServiceInfo],
    discovered_paths: list[dict[str, str]],
    http_artifacts: HttpAuditArtifacts,
    nmap_evidence_file: str,
    gobuster_evidence_file: str,
) -> list[Finding]:
    """Derive deduplicated, severity-assigned findings from collected scan evidence."""
    raw_findings: list[Finding] = []

    if target.scheme == "http":
        raw_findings.append(
            Finding(
                finding_id="",
                title="Unencrypted HTTP Transport in Use",
                owasp_category="A02:2021 - Cryptographic Failures",
                severity=Severity.MEDIUM,
                source="Preflight / HTTP Audit",
                description=(
                    f"The application is served over plaintext HTTP ({target.url}) without TLS, "
                    "exposing credentials and session tokens to interception on untrusted networks."
                ),
                evidence=f"Target scheme: {target.scheme} ({target.url})",
                remediation="Terminate TLS (HTTPS) in front of the application and enforce HSTS.",
                evidence_file=http_artifacts.evidence_file,
            )
        )

    high_risk_exposed = [
        item for item in http_artifacts.exposed_endpoints
        if any(item["path"].startswith(prefix) for prefix in _HIGH_RISK_EXPOSED_PATHS)
    ]
    escalated_keys = {_normalize_path_key(item["path"]) for item in high_risk_exposed}

    if high_risk_exposed:
        evidence_segments: list[str] = []
        has_dir_listing = False
        for item in high_risk_exposed:
            label = f"{item['path']} (HTTP {item['status']}"
            if item.get("directory_listing") == "true":
                label += ", directory listing enabled"
                has_dir_listing = True
            label += ")"
            if item.get("snippet"):
                label += f": \"{item['snippet']}\""
            evidence_segments.append(label)

        dir_note = " Apache directory indexing is also enabled on one or more paths." if has_dir_listing else ""
        raw_findings.append(
            Finding(
                finding_id="",
                title="Sensitive Administrative or Configuration Endpoints Accessible Without Authentication",
                owasp_category="A01:2021 - Broken Access Control",
                severity=Severity.HIGH,
                source="HTTP Audit / Gobuster",
                description=(
                    "Sensitive setup or configuration endpoints returned HTTP 200 OK without requiring "
                    f"authentication, with redacted response snippets confirming exposure.{dir_note}"
                ),
                evidence=" | ".join(evidence_segments),
                remediation=(
                    "Require administrative authentication for setup endpoints, disable Apache directory "
                    "indexing (Options -Indexes), remove .bak backup files from web roots, and block "
                    "direct HTTP access to /config/ and /php.ini."
                ),
                evidence_file=http_artifacts.evidence_file,
            )
        )

    if http_artifacts.dvwa_security_cookie.lower() == "low":
        raw_findings.append(
            Finding(
                finding_id="",
                title="DVWA Security Level Configured to 'Low'",
                owasp_category="A05:2021 - Security Misconfiguration",
                severity=Severity.HIGH,
                source="HTTP Audit",
                description=(
                    "The application issued cookie 'security=low', which in DVWA corresponds to its "
                    "intentionally minimal security profile (module-level input validation was not "
                    "dynamically tested in this passive audit)."
                ),
                evidence="Set-Cookie: security=low observed in HTTP response headers.",
                remediation="Set DVWA security level to 'high' or 'impossible' outside training exercises.",
                evidence_file=http_artifacts.evidence_file,
            )
        )

    if http_artifacts.cookie_issues:
        cookie_summary = "; ".join(
            f"{item['cookie']} missing [{item['missing_flags']}]"
            for item in http_artifacts.cookie_issues
        )
        raw_findings.append(
            Finding(
                finding_id="",
                title="Session and Application Cookies Missing Security Attributes",
                owasp_category="A07:2021 - Identification and Authentication Failures",
                severity=Severity.MEDIUM,
                source="HTTP Audit",
                description=(
                    "Observed cookies lack protective attributes (HttpOnly, Secure, SameSite), "
                    "increasing exposure to client-side script access, plaintext transmission, or CSRF. "
                    "Note: the Secure flag requires HTTPS (see Unencrypted HTTP Transport finding)."
                ),
                evidence=cookie_summary,
                remediation="Set HttpOnly, SameSite=Lax or Strict, and Secure (once HTTPS is enabled).",
                evidence_file=http_artifacts.evidence_file,
            )
        )

    if http_artifacts.missing_headers:
        raw_findings.append(
            Finding(
                finding_id="",
                title="Missing Recommended HTTP Security Headers",
                owasp_category="A05:2021 - Security Misconfiguration",
                severity=Severity.MEDIUM,
                source="HTTP Audit / curl",
                description=(
                    "Responses omit defense-in-depth HTTP headers that mitigate clickjacking, "
                    "MIME-type sniffing, and cross-site scripting."
                ),
                evidence=f"Missing headers: {', '.join(http_artifacts.missing_headers)}",
                remediation=(
                    "Configure Apache to send Content-Security-Policy, X-Frame-Options, "
                    "X-Content-Type-Options: nosniff, Referrer-Policy, and Permissions-Policy."
                ),
                evidence_file=http_artifacts.evidence_file,
            )
        )

    banner_parts: list[str] = []
    if http_artifacts.server_header:
        banner_parts.append(f"HTTP Server: {http_artifacts.server_header}")
    if http_artifacts.powered_by_header:
        banner_parts.append(f"X-Powered-By: {http_artifacts.powered_by_header}")
    for svc in nmap_services:
        if svc.product or svc.version:
            banner_parts.append(
                f"Nmap {svc.port}/{svc.protocol}: {svc.service} ({svc.product} {svc.version})".strip()
            )
    if banner_parts:
        raw_findings.append(
            Finding(
                finding_id="",
                title="Web Server Product and Version Banner Disclosure",
                owasp_category="A05:2021 - Security Misconfiguration",
                severity=Severity.LOW,
                source="Nmap / HTTP Audit",
                description=(
                    "The web server discloses explicit software product and version strings in HTTP "
                    "headers and service banners, aiding reconnaissance. Software lifecycle and "
                    "vulnerability status were not evaluated against a CVE or vendor support database."
                ),
                evidence="; ".join(dict.fromkeys(banner_parts)),
                remediation=(
                    "Configure Apache with 'ServerTokens Prod' and 'ServerSignature Off' to minimize "
                    "banner disclosure, and verify the disclosed version against vendor security advisories."
                ),
                evidence_file=nmap_evidence_file,
            )
        )

    if not http_artifacts.has_login_csrf_token:
        raw_findings.append(
            Finding(
                finding_id="",
                title="Login Form Missing Anti-CSRF Token",
                owasp_category="A07:2021 - Identification and Authentication Failures",
                severity=Severity.LOW,
                source="HTTP Audit",
                description="No 'user_token' hidden CSRF input was detected on the login page.",
                evidence="HTML form inspection found no input[name='user_token'].",
                remediation="Include a per-session unpredictable anti-CSRF token in authentication forms.",
                evidence_file=http_artifacts.evidence_file,
            )
        )

    remaining_paths = [
        entry for entry in discovered_paths
        if _normalize_path_key(entry["path"]) not in escalated_keys
    ]
    if remaining_paths:
        accessible_or_redirected = [
            entry for entry in remaining_paths if entry["status"] != "403"
        ]
        blocked_403 = [entry for entry in remaining_paths if entry["status"] == "403"]
        summary_parts: list[str] = []
        if accessible_or_redirected:
            preview = ", ".join(
                f"{e['path']} ({e['status']})" for e in accessible_or_redirected[:10]
            )
            summary_parts.append(f"Non-403 paths: {preview}")
        if blocked_403:
            blocked_preview = ", ".join(f"{e['path']} (403)" for e in blocked_403[:6])
            summary_parts.append(f"Access-restricted paths: {blocked_preview}")

        raw_findings.append(
            Finding(
                finding_id="",
                title="Additional Application Surface Paths Enumerated",
                owasp_category="Informational - Surface Enumeration",
                severity=Severity.INFO,
                source="Gobuster",
                description=(
                    f"Directory enumeration identified {len(remaining_paths)} additional non-404 path(s) "
                    "excluding endpoints already reported under Broken Access Control. Paths returning "
                    "403 Forbidden indicate functioning access restrictions rather than misconfigurations."
                ),
                evidence="; ".join(summary_parts),
                remediation="Verify whether public informational paths (e.g., /docs/, /external/) are needed.",
                evidence_file=gobuster_evidence_file,
            )
        )

    raw_findings.sort(key=lambda item: (SEVERITY_ORDER[item.severity], item.title))
    numbered: list[Finding] = []
    for index, item in enumerate(raw_findings, start=1):
        numbered.append(
            Finding(
                finding_id=f"OWASP-{index:03d}",
                title=item.title,
                owasp_category=item.owasp_category,
                severity=item.severity,
                source=item.source,
                description=item.description,
                evidence=item.evidence,
                remediation=item.remediation,
                evidence_file=item.evidence_file,
            )
        )
    return numbered


def build_owasp_coverage(
    dvwa_reachable: bool,
    nmap_succeeded: bool,
    gobuster_succeeded: bool,
) -> list[OwaspCoverageItem]:
    """Return an honest OWASP Top 10 (2021) coverage breakdown for this run."""
    if not dvwa_reachable:
        return [
            OwaspCoverageItem(
                category="A01:2021 - A10:2021",
                status="Not Tested",
                notes="Target was unreachable during preflight; no OWASP checks executed.",
            )
        ]

    surface_tool = "Gobuster and HTTP checks" if gobuster_succeeded else "HTTP checks (Gobuster skipped/failed)"
    banner_tool = "Nmap and HTTP headers" if nmap_succeeded else "HTTP headers (Nmap skipped/failed)"

    return [
        OwaspCoverageItem(
            category="A01:2021 - Broken Access Control",
            status="Partially Tested",
            notes=(
                f"Checked unauthenticated HTTP status and snippets on discovered/sensitive endpoints ({surface_tool}). "
                "Authenticated IDOR, privilege escalation, and module authorization were not tested."
            ),
        ),
        OwaspCoverageItem(
            category="A02:2021 - Cryptographic Failures",
            status="Partially Tested",
            notes=(
                "Verified transport scheme (HTTP vs HTTPS) and cookie Secure flag. "
                "TLS cipher suites, password hashing, and sensitive data inside files were not tested."
            ),
        ),
        OwaspCoverageItem(
            category="A03:2021 - Injection",
            status="Not Tested",
            notes="Active SQLi, XSS, and command injection probing are excluded in non-destructive mode.",
        ),
        OwaspCoverageItem(
            category="A04:2021 - Insecure Design",
            status="Not Tested",
            notes="Business-logic flaws, workflow abuse, and rate-limiting design were not tested.",
        ),
        OwaspCoverageItem(
            category="A05:2021 - Security Misconfiguration",
            status="Tested",
            notes=(
                "Inspected HTTP security headers, DVWA security cookie, Apache directory indexing, "
                "server banner disclosure, and exposed surface endpoints."
            ),
        ),
        OwaspCoverageItem(
            category="A06:2021 - Vulnerable and Outdated Components",
            status="Partially Tested",
            notes=(
                f"Captured service/server banners via {banner_tool}. "
                "Automated CVE/EOL database matching and client/PHP dependency checks were not performed."
            ),
        ),
        OwaspCoverageItem(
            category="A07:2021 - Identification and Authentication Failures",
            status="Partially Tested",
            notes=(
                "Checked session cookie attributes (HttpOnly, SameSite, Secure) and login form CSRF token presence. "
                "Default credentials, brute-force/lockout, and session fixation were not tested."
            ),
        ),
        OwaspCoverageItem(
            category="A08:2021 - Software and Data Integrity Failures",
            status="Not Tested",
            notes="Subresource integrity (SRI), deserialization, and deployment integrity were not tested.",
        ),
        OwaspCoverageItem(
            category="A09:2021 - Security Logging and Monitoring Failures",
            status="Not Tested",
            notes="Application/server logging and alerting visibility were not accessible or tested.",
        ),
        OwaspCoverageItem(
            category="A10:2021 - Server-Side Request Forgery (SSRF)",
            status="Not Tested",
            notes="Outbound URL-fetching parameters and SSRF vectors were not tested.",
        ),
    ]
