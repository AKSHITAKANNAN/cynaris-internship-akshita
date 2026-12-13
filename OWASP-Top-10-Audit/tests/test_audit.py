"""Unit tests for scope guardrails, parsers, finding logic, and non-overwriting storage."""

import logging
import sys
import tempfile
import unittest
from datetime import datetime, timezone
from pathlib import Path

from dvwa_audit.config import create_run_paths
from dvwa_audit.findings import build_findings, build_owasp_coverage
from dvwa_audit.models import AuditReportData, Severity
from dvwa_audit.redaction import redact_secrets
from dvwa_audit.reporting import render_html_report, render_markdown_report, write_reports
from dvwa_audit.runner import run_tool
from dvwa_audit.scanners.gobuster_scan import parse_gobuster_output
from dvwa_audit.scanners.http_audit import HttpAuditArtifacts
from dvwa_audit.scanners.nmap_scan import NmapServiceInfo, parse_nmap_xml
from dvwa_audit.scope import ScopeViolationError, validate_target


class ScopeTests(unittest.TestCase):
    def test_accepts_authorized_local_dvwa_urls(self) -> None:
        self.assertEqual(validate_target("http://127.0.0.1:8082").url, "http://127.0.0.1:8082")
        self.assertEqual(validate_target("http://localhost:8082/").url, "http://localhost:8082")

    def test_rejects_external_or_wrong_port_targets(self) -> None:
        for bad in (
            "https://example.com",
            "http://192.168.1.10:8082",
            "http://127.0.0.1:80",
            "https://127.0.0.1:8082",
            "http://127.0.0.1:8082/login.php",
            "",
        ):
            with self.subTest(target=bad):
                with self.assertRaises(ScopeViolationError):
                    validate_target(bad)


class StorageAndReportingTests(unittest.TestCase):
    def test_create_run_paths_never_overwrites(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            ev = root / "evidence"
            rep = root / "reports"
            ts = datetime(2026, 12, 13, 10, 0, 0, tzinfo=timezone.utc)

            first = create_run_paths(ev, rep, timestamp=ts)
            second = create_run_paths(ev, rep, timestamp=ts)

            self.assertNotEqual(first.run_id, second.run_id)
            self.assertTrue(first.evidence_dir.exists())
            self.assertTrue(second.evidence_dir.exists())

    def test_write_reports_refuses_overwrite(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            md = root / "report.md"
            html = root / "report.html"
            md.write_text("existing", encoding="utf-8")

            report = AuditReportData(
                run_id="test_run",
                timestamp_utc="2026-12-13 10:00:00 UTC",
                target_url="http://127.0.0.1:8082",
                dvwa_reachable=True,
                server_banner="Apache/2.4.25",
            )
            with self.assertRaises(FileExistsError):
                write_reports(report, md, html)


class ParserAndFindingsTests(unittest.TestCase):
    def test_parse_gobuster_output(self) -> None:
        sample = (
            "/login.php            (Status: 200) [Size: 1520]\n"
            "index.php             (Status: 302) [Size: 0] [--> login.php]\n"
            "config                (Status: 301) [Size: 311] [--> http://127.0.0.1:8082/config/]\n"
        )
        parsed = parse_gobuster_output(sample)
        self.assertEqual(len(parsed), 3)
        self.assertEqual(parsed[0]["path"], "/login.php")
        self.assertEqual(parsed[1]["path"], "/index.php")
        self.assertEqual(parsed[1]["redirect"], "login.php")
        self.assertEqual(parsed[2]["path"], "/config")

    def test_parse_nmap_xml(self) -> None:
        xml_content = """<?xml version="1.0"?>
        <nmaprun>
          <host>
            <ports>
              <port protocol="tcp" portid="8082">
                <state state="open"/>
                <service name="http" product="Apache httpd" version="2.4.25"/>
              </port>
            </ports>
          </host>
        </nmaprun>"""
        with tempfile.TemporaryDirectory() as tmp:
            xml_path = Path(tmp) / "nmap.xml"
            xml_path.write_text(xml_content, encoding="utf-8")
            services = parse_nmap_xml(xml_path)
        self.assertEqual(len(services), 1)
        self.assertEqual(services[0].port, 8082)
        self.assertEqual(services[0].product, "Apache httpd")

    def test_redact_secrets(self) -> None:
        raw = (
            "$_DVWA['db_password'] = 'DUMMY_TEST_DB_PASS'; password=DUMMY_TEST_USER_PASS; "
            "Authorization: Bearer DUMMY_TEST_BEARER\n"
            "X-API-Key: DUMMY_TEST_API_KEY\n"
            "Set-Cookie: PHPSESSID=DUMMY_TEST_SESSION_ID; path=/; HttpOnly\n"
            "Set-Cookie: security=low\n"
            "<input type='hidden' name='user_token' value='DUMMY_TEST_CSRF_1' />\n"
            "<input value='DUMMY_TEST_CSRF_2' name='csrf_token' type='hidden' />\n"
            "\"has_login_csrf_token\": true"
        )
        redacted = redact_secrets(raw)
        for dummy in (
            "DUMMY_TEST_DB_PASS",
            "DUMMY_TEST_USER_PASS",
            "DUMMY_TEST_BEARER",
            "DUMMY_TEST_API_KEY",
            "DUMMY_TEST_SESSION_ID",
            "DUMMY_TEST_CSRF_1",
            "DUMMY_TEST_CSRF_2",
        ):
            self.assertNotIn(dummy, redacted)
        self.assertIn("Set-Cookie: PHPSESSID=[REDACTED]; path=/; HttpOnly", redacted)
        self.assertIn("Set-Cookie: security=low", redacted)
        self.assertIn("\"has_login_csrf_token\": true", redacted)
        # Idempotency check (must not produce [REDACTED]]).
        self.assertEqual(redact_secrets(redacted), redacted)
        self.assertNotIn("]]", redacted)

    def test_run_tool_redacts_before_writing_evidence(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            evidence_file = Path(tmp) / "tool_out.txt"
            logger = logging.getLogger("test_runner")
            result = run_tool(
                tool_name="python-echo",
                command=[
                    sys.executable,
                    "-c",
                    "print('Set-Cookie: PHPSESSID=DUMMY_TEST_ECHO_SESSION_ID; path=/')",
                ],
                evidence_path=evidence_file,
                timeout=10,
                logger=logger,
            )
            disk_text = evidence_file.read_text(encoding="utf-8")
            self.assertNotIn("DUMMY_TEST_ECHO_SESSION_ID", disk_text)
            self.assertNotIn("DUMMY_TEST_ECHO_SESSION_ID", result.stdout)
            self.assertIn("PHPSESSID=[REDACTED]; path=/", disk_text)

    def test_build_findings_dedup_banner_and_coverage(self) -> None:
        target = validate_target("http://127.0.0.1:8082")
        artifacts = HttpAuditArtifacts(
            missing_headers=["Content-Security-Policy", "X-Frame-Options"],
            present_headers={},
            server_header="Apache/2.4.25 (Debian)",
            powered_by_header="",
            cookie_issues=[{"cookie": "PHPSESSID", "missing_flags": "HttpOnly, Secure", "raw": ""}],
            dvwa_security_cookie="low",
            has_login_csrf_token=True,
            exposed_endpoints=[
                {
                    "path": "/config/",
                    "status": "200",
                    "location": "",
                    "directory_listing": "true",
                    "snippet": "Index of /config | config.inc.php",
                },
                {
                    "path": "/setup.php",
                    "status": "200",
                    "location": "",
                    "snippet": "Database Setup",
                },
            ],
            evidence_file="evidence/http_audit.json",
        )
        findings = build_findings(
            target=target,
            nmap_services=[
                NmapServiceInfo(
                    port=8082,
                    protocol="tcp",
                    state="open",
                    service="http",
                    product="Apache httpd",
                    version="2.4.25",
                )
            ],
            discovered_paths=[
                {"path": "/config", "status": "301", "size": "314", "redirect": "http://127.0.0.1:8082/config/"},
                {"path": "/setup.php", "status": "200", "size": "4000", "redirect": ""},
                {"path": "/docs", "status": "301", "size": "312", "redirect": "http://127.0.0.1:8082/docs/"},
            ],
            http_artifacts=artifacts,
            nmap_evidence_file="evidence/nmap_scan.txt",
            gobuster_evidence_file="evidence/gobuster_dir.txt",
        )
        self.assertTrue(any(f.severity == Severity.HIGH for f in findings))

        info_findings = [f for f in findings if f.severity == Severity.INFO]
        self.assertEqual(len(info_findings), 1)
        self.assertIn("/docs", info_findings[0].evidence)
        self.assertNotIn("/config", info_findings[0].evidence)
        self.assertNotIn("/setup.php", info_findings[0].evidence)

        banner_finding = next(f for f in findings if "Banner Disclosure" in f.title)
        self.assertNotIn("is end-of-life", banner_finding.description.lower())
        self.assertIn("not evaluated", banner_finding.description.lower())
        self.assertNotIn("php", banner_finding.remediation.lower())

        coverage = build_owasp_coverage(
            dvwa_reachable=True,
            nmap_succeeded=True,
            gobuster_succeeded=True,
        )
        self.assertEqual(len(coverage), 10)
        statuses = {c.status for c in coverage}
        self.assertEqual(statuses, {"Tested", "Partially Tested", "Not Tested"})

        report = AuditReportData(
            run_id="20261213_100000",
            timestamp_utc="2026-12-13 10:00:00 UTC",
            target_url=target.url,
            dvwa_reachable=True,
            server_banner="Apache/2.4.25 (Debian)",
            findings=findings,
            coverage=coverage,
        )
        md = render_markdown_report(report)
        html = render_html_report(report)
        self.assertIn("OWASP-001", md)
        self.assertIn("OWASP Top 10 (2021) Coverage", md)
        self.assertIn("OWASP Top 10 (2021) Coverage", html)
        self.assertIn("Not Tested", html)
        self.assertIn("Index of /config", md)


if __name__ == "__main__":
    unittest.main()
