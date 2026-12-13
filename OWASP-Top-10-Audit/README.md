# OWASP Top 10 Automated Security Auditing Toolkit (DVWA Lab)

Non-destructive Python security auditing toolkit for the local Damn Vulnerable Web Application (DVWA) Docker lab (`http://127.0.0.1:8082`).

---

## Prerequisites & Installation

### System Tools
Ensure the following tools and wordlists are installed and available on `PATH`:
- `python3` (tested on Python 3.14; Python 3.11+ recommended)
- `nmap` (service and version detection)
- `gobuster` (directory and path discovery)
- `curl` (HTTP header and redirect inspection)
- `docker` (to start the local `dvwa` lab container)
- Directory wordlist: `/usr/share/dirb/wordlists/common.txt` (or pass a custom path with `--wordlist`)

### Python Dependencies
From the project root (`OWASP-Top-10-Audit/`), install the required Python packages listed in `requirements.txt`:

```bash
pip install -r requirements.txt
```

Included packages:
- `requests>=2.31.0`
- `jinja2>=3.1.2`
- `beautifulsoup4>=4.12.0`

---

## Project Architecture

```text
OWASP-Top-10-Audit/
├── audit.py                     # CLI entry point and scan orchestrator
├── run_audit.sh                 # One-command wrapper executing audit.py
├── requirements.txt             # Python package dependencies
├── dvwa_audit/
│   ├── config.py                # Target defaults, timeouts, and unique non-overwriting run paths
│   ├── scope.py                 # Strict allowlist guard (127.0.0.1:8082 / localhost:8082 only)
│   ├── redaction.py             # Masks session IDs (PHPSESSID), CSRF tokens, auth headers, and secrets
│   ├── logger.py                # Console and per-run audit.log configuration
│   ├── models.py                # Dataclasses for findings, tool results, OWASP coverage, and reports
│   ├── runner.py                # Timeout-safe subprocess runner with automatic evidence redaction
│   ├── findings.py              # Finding normalization, deduplication, severity assignment, and coverage matrix
│   ├── reporting.py             # Generates Markdown and auto-escaped Jinja2 HTML reports
│   └── scanners/
│       ├── preflight.py         # curl + requests reachability check and DVWA fingerprinting
│       ├── nmap_scan.py         # Non-destructive `nmap -sV -Pn -p 8082` scan and XML parser
│       ├── gobuster_scan.py     # Rate-capped `gobuster dir` enumeration and output parser
│       └── http_audit.py        # Passive inspection of headers, cookies, CSRF form input, and 200 endpoints
├── tests/
│   └── test_audit.py            # Unit tests for scope guard, redaction, parsers, findings, and reporting
├── evidence/                    # Timestamped evidence directories (`evidence/run_<run_id>/`)
└── reports/                     # Timestamped Markdown & HTML reports (`reports/audit_report_<run_id>.{md,html}`)
```

---

## Starting DVWA & Running an Audit

1. **Start the existing DVWA Docker container (if stopped) and verify it is reachable:**

```bash
docker ps -a --filter name=dvwa
docker start dvwa   # only if stopped; do not recreate or delete
curl -sIL http://127.0.0.1:8082 | head -n 15
```

2. **Run an audit from the project root (`OWASP-Top-10-Audit/`):**

```bash
./run_audit.sh
```

Or invoke Python directly with verbose console logging or a custom wordlist:

```bash
python3 audit.py --verbose
python3 audit.py --target http://localhost:8082 --wordlist /usr/share/dirb/wordlists/common.txt
```

---

## Reports & Evidence Output

Every run allocates a unique UTC timestamped run ID (`YYYYMMDD_HHMMSS`, with `_01`, `_02` collision suffixes if needed) so existing files are never overwritten:

- **Evidence Directory:** `evidence/run_<run_id>/`
  - `audit.log`: Full execution log
  - `curl_headers.txt`: Redacted `curl -sSIL` headers
  - `nmap_scan.txt` & `nmap_scan.xml`: Redacted Nmap service/version results
  - `gobuster_dir.txt`: Redacted Gobuster path discovery output
  - `http_audit.json`: Redacted HTTP header, cookie-flag, and sensitive-endpoint snippet JSON
- **Reports:**
  - Markdown: `reports/audit_report_<run_id>.md`
  - HTML: `reports/audit_report_<run_id>.html`
  - Both formats include audit metadata, severity summary counts, numbered findings (`OWASP-001`, ...), an OWASP Top 10 (2021) Coverage table, tool execution status, and discovered paths.

All tool stdout/stderr, cookie `raw` headers, HTML CSRF inputs, and endpoint snippets pass through `dvwa_audit/redaction.py` before being written to disk so session tokens (`PHPSESSID`) and credentials are masked while preserving cookie names and security attributes.

---

## Scope Restrictions & Safety Guardrails

- **Authorized Local Lab Only:** `dvwa_audit/scope.py` enforces an explicit allowlist permitting only `http://127.0.0.1:8082` and `http://localhost:8082`. External hosts, non-`http` schemes, extra URL paths, and other ports are rejected immediately with exit code `2`.
- **Non-Destructive Execution:** Performs read-only HTTP `GET`/`HEAD` requests, single-port Nmap service detection (`-p 8082`), and thread-capped Gobuster directory enumeration (`-t 10`). No brute-force attacks, file uploads, or exploit payloads are sent.
- **No Overwrites:** `dvwa_audit/config.py` and `dvwa_audit/reporting.py` refuse to overwrite pre-existing evidence directories or report files.

---

## Limitations

Because this toolkit conducts **unauthenticated, non-destructive reconnaissance and configuration auditing**, OWASP Top 10 (2021) coverage is intentionally partial:
- **Tested (`A05`):** Security headers, DVWA `security=low` cookie, directory indexing, server banner disclosure, and exposed unauthenticated endpoints.
- **Partially Tested (`A01`, `A02`, `A06`, `A07`):** Unauthenticated endpoint access checks (`A01`), HTTP vs. HTTPS transport (`A02`), product/version banner capture without automated CVE/EOL lookup (`A06`), and session cookie flags / login CSRF token presence (`A07`). Authenticated IDOR, brute force, default credentials, and TLS cipher checks are not performed.
- **Not Tested (`A03`, `A04`, `A08`, `A09`, `A10`):** Injection (SQLi/XSS/command injection), insecure design, software/data integrity failures, logging/monitoring failures, and SSRF are out of scope.

---

## Running Unit Tests

```bash
python3 -m unittest discover -s tests -v
```
