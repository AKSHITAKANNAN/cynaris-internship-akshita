# Sensitive Data Exposure Audit Report

- **Target Application:** DVWA
- **Target URL:** http://127.0.0.1:8082
- **Date:** 09 December 2026
- **Auditor:** Akshita
- **Testing Environment:** Kali Linux and Docker

## 1. HTTPS Enforcement and Security Headers

**Method:** Inspected HTTP response headers using curl.

**Observations:**
- HTTP request returned 302 Found.
- Redirect destination was login.php, not HTTPS.
- Strict-Transport-Security header was not observed.
- Secure and HttpOnly cookie flags were not observed.

**Risk:** Session information may be exposed if transmitted over an unencrypted connection.

## 2. Login Form Inspection

**Method:** Inspected the login page HTML using curl.

**Observations:**
- Password input field was present.
- Hidden user_token field was present.
- No login credentials were submitted during this check.

**Limitation:** Password transmission and response exposure were not verified.

## 3. Hardcoded Secrets Inspection

**Method:** Searched the returned homepage HTML for common API-key and secret patterns.

**Observation:** No matching patterns were found in the returned homepage HTML.

**Limitation:** JavaScript bundles and other application endpoints were not inspected.

## 4. Error Handling

**Method:** Requested a nonexistent application page.

**Observations:**
- Server returned HTTP 404 Not Found.
- No stack trace or internal file path was observed.
- Apache server version 2.4.25 was disclosed.

**Risk:** Server-version disclosure may help attackers identify the software for further investigation.

## 5. Remediation Recommendations

1. Enforce HTTPS and configure an appropriate HSTS policy.
2. Set Secure and HttpOnly attributes on session cookies.
3. Protect credentials using TLS and secure password storage.
4. Avoid exposing API keys and secrets in client-side code.
5. Disable unnecessary server-version disclosure.
6. Use generic error responses and keep detailed diagnostics in server-side logs.

## 6. Testing Summary

- [x] Checked HTTP response headers.
- [x] Inspected login page HTML.
- [x] Searched homepage HTML for common secret patterns.
- [x] Checked error handling using a nonexistent route.

**Testing Status:** Basic audit checks completed. Further testing is required for complete verification.

## 7. Additional Remediation and Verification Notes

### Recommended Actions
- Configure HTTPS for all application traffic.
- Enable Secure, HttpOnly, and appropriate SameSite cookie attributes.
- Review all client-side JavaScript files and application endpoints for exposed secrets.
- Hide unnecessary server-version information.
- Retest the application after applying security fixes.

### Audit Limitations
- Testing was performed only against the local DVWA lab.
- No login credentials were submitted.
- Password transmission was not tested.
- No packet capture or Burp Suite interception was performed.
- The secret-pattern search covered only the returned homepage HTML.
- These results do not represent a complete application-wide security assessment.
