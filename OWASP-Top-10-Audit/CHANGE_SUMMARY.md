# Change Summary — OWASP Top 10 Audit Toolkit Improvements

**Date:** 2026-12-13  
**Reference Review:** `reports/audit_review.md`  
**Verified Run ID:** `20261213_095601`

---

## 1. Summary of Changes

1. **Redacted Evidence Snippet Collection (`dvwa_audit/scanners/http_audit.py`)**
   - Added `redact_secrets()` to mask credential-like assignments (`password`, `db_password`, `secret`, `api_key`, `token`, `private_key`, `phpsessid`) and `Authorization: Bearer/Basic` headers with `[REDACTED]`.
   - Added `_extract_safe_snippet()` to capture bounded, readable text snippets (`<= 320` chars) and detect Apache directory indexing (`Index of /...`) for unauthenticated `HTTP 200` sensitive endpoints (`/setup.php`, `/config/`, `/php.ini`, `/phpinfo.php`).
   - Persisted `snippet` and `directory_listing` fields inside `http_audit.json`.

2. **Finding Deduplication & Evidence Grounding (`dvwa_audit/findings.py`)**
   - **`OWASP-002`:** Enriched evidence with redacted snippets and directory-listing status for `/setup.php`, `/config/`, and `/php.ini`.
   - **`OWASP-007`:** Normalized path comparison (`_normalize_path_key`) to exclude endpoints already reported under `OWASP-002` (`/config`, `/php.ini`, `/setup.php`), separated `403` access-restricted paths from non-`403` paths, and reclassified the finding under `Informational - Surface Enumeration`.
   - **`OWASP-006`:** Removed unverified end-of-life and PHP upgrade claims when no CVE/EOL lookup or PHP banner was observed; reframed accurately as `Web Server Product and Version Banner Disclosure` (`A05:2021 - Security Misconfiguration`).
   - **`OWASP-001`:** Clarified that `security=low` reflects DVWA's configured profile rather than dynamic module-level testing.

3. **OWASP Top 10 (2021) Coverage Section (`dvwa_audit/models.py`, `dvwa_audit/findings.py`, `dvwa_audit/reporting.py`, `audit.py`)**
   - Added `OwaspCoverageItem` and `build_owasp_coverage()` covering all 10 `OWASP Top 10:2021` categories (`A01`–`A10`) with explicit `Tested`, `Partially Tested`, and `Not Tested` badges and scope notes.
   - Rendered the coverage table in both Markdown and HTML report templates.

4. **Unit Tests (`tests/test_audit.py`)**
   - Added `test_redact_secrets` and updated `test_build_findings_dedup_banner_and_coverage` to assert secret redaction, `OWASP-002`/`OWASP-007` deduplication, accurate `OWASP-006` wording, and 10-category coverage rendering.

---

## 2. Verification Results

- **Unit Tests:** `python3 -m unittest discover -s tests -v` — **8/8 passed**.
- **Fresh Local DVWA Audit (`./run_audit.sh --verbose`):**
  - Completed with exit code `0` (`run_20261213_095601`), preserving all prior runs (`20261213_094841`, `20261213_094904`, `20261213_095003`) and `reports/audit_review.md`.
  - Generated `reports/audit_report_20261213_095601.md` and `reports/audit_report_20261213_095601.html` with `7` findings (`0 Critical`, `2 High`, `3 Medium`, `1 Low`, `1 Info`) and the 10-category OWASP Top 10 coverage table.
- **Git Status:** No commits or pushes performed.
