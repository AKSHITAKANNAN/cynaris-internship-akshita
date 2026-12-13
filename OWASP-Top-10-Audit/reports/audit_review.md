# Security Audit Review — Run `20261213_095003`

- **Reviewed Reports:**
  - Markdown: `reports/audit_report_20261213_095003.md`
  - HTML: `reports/audit_report_20261213_095003.html`
- **Reviewed Evidence Directory:** `evidence/run_20261213_095003/` (`audit.log`, `curl_headers.txt`, `nmap_scan.txt`, `nmap_scan.xml`, `gobuster_dir.txt`, `http_audit.json`)
- **Target:** `http://127.0.0.1:8082` (DVWA v1.10 \*Development\*)
- **Review Date (UTC):** 2026-12-13

---

## 1. Report Consistency & Evidence Verification Overview

Both `audit_report_20261213_095003.md` and `audit_report_20261213_095003.html` are consistent with each other and with the raw logs in `evidence/run_20261213_095003/`:
- **Metadata matches:** Run ID `20261213_095003`, UTC timestamp `2026-12-13 09:50:11 UTC`, target `http://127.0.0.1:8082`, server banner `Apache/2.4.25 (Debian)`.
- **Counts match:** `0 Critical`, `2 High`, `3 Medium`, `1 Low`, `1 Info` (`7` total findings).
- **Tool execution matches:** `curl` (exit `0`), `nmap` (exit `0`), and `gobuster` (exit `0`, `12` discovered paths) all succeeded as logged in `audit.log`.
- **HTML encoding check:** Special characters in the HTML report (such as `&#39;`) are safely escaped by Jinja2.

---

## 2. Detailed Finding-by-Finding Verification

### `OWASP-001` — DVWA Security Level Configured to 'Low'
- **Affected Endpoint:** `/` and `/login.php` (`http://127.0.0.1:8082/login.php`)
- **Severity:** High (`A05:2021 - Security Misconfiguration`)
- **Evidence Check:** **Confirmed.**
  - `curl_headers.txt` records `Set-Cookie: security=low` on both the initial `302 Found` response and the subsequent `200 OK` response from `login.php`.
  - `http_audit.json` records `"dvwa_security_cookie": "low"` and `"raw": "security=low"`.
- **Risk:** DVWA's `low` security mode intentionally disables defensive input validation, anti-CSRF checks on modules, and strict filtering, leaving the application maximally exposed to common web attacks.
- **Recommended Remediation:** Switch DVWA security level to `high` or `impossible` (or enforce `impossible` by default in `config.inc.php`) outside controlled training exercises.

### `OWASP-002` — Sensitive Administrative or Diagnostic Endpoints Accessible Without Authentication
- **Affected Endpoints:** `/setup.php`, `/config/`, `/php.ini`
- **Severity:** High (`A01:2021 - Broken Access Control`)
- **Evidence Check:** **Status Confirmed in Run Evidence; Content Verified via Follow-Up Inspection.**
  - `http_audit.json` confirms HTTP `200` unauthenticated responses for `/setup.php`, `/config/`, and `/php.ini`.
  - `gobuster_dir.txt` confirms `config` (`301` → `http://127.0.0.1:8082/config/`) and `php.ini` (`200`, `148` bytes).
  - **Direct response-body verification (follow-up read-only `curl` check):**
    - `/setup.php` serves `Setup :: Damn Vulnerable Web Application (DVWA)` with a `Create / Reset Database` action that resets the database and administrator credentials.
    - `/config/` exposes an Apache `Index of /config` directory listing containing `config.inc.php`, `config.inc.php.bak` (a plaintext-downloadable backup file), and `config.inc.php.dist`.
    - `/php.ini` serves plaintext PHP overrides (`magic_quotes_gpc = Off`, `allow_url_fopen on`, `allow_url_include on`).
- **Risk:** Any unauthenticated user who can reach port `8082` can inspect PHP configuration flags, enumerate/retrieve configuration backup files (`config.inc.php.bak`), or reset the DVWA database and credentials via `/setup.php`.
- **Recommended Remediation:** Require administrative authentication (or restrict by network/IP allowlist) for `/setup.php`, disable Apache directory indexing (`Options -Indexes`), remove `.bak` files from the web root, and block direct HTTP access to `php.ini` and `/config/`.

### `OWASP-003` — Missing Recommended HTTP Security Headers
- **Affected Endpoint:** All inspected HTTP responses (`/`, `/login.php`)
- **Severity:** Medium (`A05:2021 - Security Misconfiguration`)
- **Evidence Check:** **Confirmed.**
  - `curl_headers.txt` and `http_audit.json` show `"present_security_headers": {}` and confirm the absence of `Content-Security-Policy`, `X-Frame-Options`, `X-Content-Type-Options`, `Referrer-Policy`, and `Permissions-Policy`.
- **Risk:** Absence of browser defense-in-depth headers increases susceptibility to clickjacking (`X-Frame-Options` / CSP `frame-ancestors`), MIME-sniffing (`X-Content-Type-Options`), and broader impact from reflected/stored XSS (`Content-Security-Policy`).
- **Recommended Remediation:** Configure Apache `Header always set` directives for `Content-Security-Policy`, `X-Frame-Options: DENY` (or `SAMEORIGIN`), `X-Content-Type-Options: nosniff`, `Referrer-Policy`, and `Permissions-Policy`.

### `OWASP-004` — Session and Application Cookies Missing Security Attributes
- **Affected Endpoint:** `/` and `/login.php` (`Set-Cookie` headers)
- **Severity:** Medium (`A07:2021 - Identification and Authentication Failures`)
- **Evidence Check:** **Confirmed.**
  - `curl_headers.txt` and `http_audit.json` show `PHPSESSID` (`path=/`) and `security=low` both lack `HttpOnly`, `Secure`, and `SameSite`.
  - Additionally, `curl_headers.txt` shows `Set-Cookie: PHPSESSID=...` is emitted twice per response and regenerated between `/` and `/login.php`.
- **Risk:** Missing `HttpOnly` allows JavaScript (e.g., via XSS) to read `PHPSESSID`, missing `SameSite` weakens cross-site request forgery protection, and missing `Secure` permits transmission over unencrypted HTTP.
- **Recommended Remediation:** Enable `session.cookie_httponly = 1`, `session.cookie_samesite = Lax` (or `Strict`), and `session.cookie_secure = 1` once HTTPS is deployed.

### `OWASP-005` — Unencrypted HTTP Transport in Use
- **Affected Endpoint:** `http://127.0.0.1:8082` (`8082/tcp`)
- **Severity:** Medium (`A02:2021 - Cryptographic Failures`)
- **Evidence Check:** **Confirmed.**
  - `curl_headers.txt`, `http_audit.json`, and `nmap_scan.txt` (`8082/tcp open http`) confirm plain HTTP with no HTTPS/TLS listener tested or enforced on port `8082`.
- **Risk:** Credentials submitted on `login.php` and session cookies (`PHPSESSID`) travel in cleartext over the network. (In this specific local loopback setup, exposure is confined to the host unless port `8082` is bound externally or port-forwarded.)
- **Recommended Remediation:** Place the application behind a TLS-terminating reverse proxy (HTTPS), redirect HTTP to HTTPS, and enable `Strict-Transport-Security`.

### `OWASP-006` — Web Server Version Disclosure and Outdated Component Banner
- **Affected Endpoint:** `8082/tcp` and all HTTP responses (`Server` header)
- **Severity:** Low (`A06:2021 - Vulnerable and Outdated Components`)
- **Evidence Check:** **Partially Confirmed (Banner Confirmed; EOL/PHP Claims Unverified by Saved Evidence).**
  - `curl_headers.txt`, `http_audit.json`, and `nmap_scan.txt` confirm `Server: Apache/2.4.25 (Debian)` and `Nmap 8082/tcp: http (Apache httpd 2.4.25)`.
  - `http_audit.json` records `"powered_by_header": ""` (no PHP version was observed in the saved evidence).
- **Risk:** Advertising exact product and version strings aids attacker reconnaissance, and Apache HTTP Server `2.4.25` (Debian 9 / Stretch era) is long past upstream support with known historical CVEs.
- **Recommended Remediation:** Upgrade the container base image/Apache & PHP stack to actively maintained releases and harden Apache with `ServerTokens Prod` and `ServerSignature Off`.

### `OWASP-007` — Application Surface Paths Enumerated via Wordlist Discovery
- **Affected Endpoints:** 12 paths listed in `gobuster_dir.txt` (`/.htpasswd`, `/.hta`, `/.htaccess`, `/config`, `/docs`, `/external`, `/favicon.ico`, `/index.php`, `/php.ini`, `/phpinfo.php`, `/robots.txt`, `/server-status`)
- **Severity:** Info (`A05:2021 - Security Misconfiguration`)
- **Evidence Check:** **Confirmed.**
  - All 12 paths, status codes, sizes, and redirects in the report match `gobuster_dir.txt` verbatim.
- **Risk:** Informational attack-surface inventory. Properly protected paths (`403` on `.htaccess`, `.htpasswd`, `.hta`, `server-status`; `302` to `login.php` on `index.php` and `phpinfo.php`) are mixed here with exposed items (`/config`, `/php.ini`) already escalated in `OWASP-002`.
- **Recommended Remediation:** Review enumerated directories (`/docs/`, `/external/`) for unnecessary public exposure and remove unused documentation/files from production deployments.

---

## 3. False Positives, Duplicates, and Unsupported Conclusions

1. **False Positives:** **None.** All 7 findings correspond to real conditions observed on the DVWA lab.
2. **Duplicates / Overlapping Findings:**
   - **`OWASP-007` overlaps `OWASP-002`:** `/config` and `/php.ini` appear in both `OWASP-002` (High) and `OWASP-007` (Info). Additionally, categorizing an informational Gobuster inventory containing normal `200`/`403`/`302` responses under `A05:2021 - Security Misconfiguration` inflates the `A05` count.
   - **`OWASP-004` vs. `OWASP-005` coupling:** Flagging missing `Secure` on cookies in `OWASP-004` cannot be remediated independently while plaintext HTTP (`OWASP-005`) is in use. Also, `security=low` is a non-secret configuration cookie rather than a session credential, unlike `PHPSESSID`.
3. **Unsupported or Weakly Supported Conclusions in Saved Evidence:**
   - **`OWASP-002` lacked saved response snippets in `http_audit.json`:** The automated run only recorded HTTP status `200` for `/setup.php`, `/config/`, and `/php.ini` without capturing response body evidence (for example, `Index of /config`, `config.inc.php.bak`, or `Create / Reset Database`). Follow-up verification confirmed they are true positives, but the saved evidence alone would not prove sensitivity to an external reviewer.
   - **`OWASP-001` infers weakened controls from cookie state:** `security=low` is proven, but the claim of weakened input validation was inferred from DVWA semantics rather than verified via authenticated module checks.
   - **`OWASP-006` mentions EOL status and upgrading PHP without saved proof:** Apache `2.4.25` is verified, but neither an EOL/CVE lookup nor the PHP version (`X-Powered-By` was empty) was captured in the evidence artifacts.

---

## 4. OWASP Top 10 (2021) Coverage Assessment

Because this toolkit performs **non-destructive, unauthenticated reconnaissance and configuration auditing**, coverage across OWASP Top 10:2021 is intentionally partial:

| OWASP Top 10 (2021) Category | Status in Run `20261213_095003` | Notes / What Was Not Tested |
| :--- | :--- | :--- |
| **A01:2021 – Broken Access Control** | **Partially Tested** | Checked unauthenticated HTTP status (`200` vs `302`) on 12 endpoints. Did **not** test authenticated IDOR, horizontal/vertical privilege escalation, CSRF exploitation, or path traversal. |
| **A02:2021 – Cryptographic Failures** | **Partially Tested** | Checked transport scheme (`http` vs `https`) and `Secure` cookie flag. Did **not** test TLS ciphers/certificates, password hashing strength, or cleartext secret exposure inside `config.inc.php.bak`. |
| **A03:2021 – Injection** | **Not Tested** | No SQLi, Command Injection, XSS (Reflected/Stored/DOM), or template injection tests were run. |
| **A04:2021 – Insecure Design** | **Not Tested** | No business logic, rate-limiting, or workflow design flaws evaluated. |
| **A05:2021 – Security Misconfiguration** | **Tested (Primary)** | Checked security headers, `security=low`, server banner, and paths. Missed automated detection of `Options Indexes` (`config.inc.php.bak`) and Apache `ServerSignature`. |
| **A06:2021 – Vulnerable & Outdated Components** | **Partially Tested** | Captured `Apache/2.4.25` banner via Nmap/HTTP. Did **not** fingerprint PHP/MySQL/JS library versions or query CVE/EOL databases. |
| **A07:2021 – Identification & Authentication Failures** | **Partially Tested** | Checked `PHPSESSID` flags and `login.php` anti-CSRF `user_token` presence. Did **not** test default credentials, brute-force protection/lockout, or session fixation. |
| **A08:2021 – Software & Data Integrity Failures** | **Not Tested** | No SRI, deserialization, or update/integrity verification checks performed. |
| **A09:2021 – Security Logging & Monitoring Failures** | **Not Tested** | Server/application logging, alerting, and audit trail coverage were not inspected. |
| **A10:2021 – Server-Side Request Forgery (SSRF)** | **Not Tested** | No outbound URL-fetch or SSRF parameters tested. |
