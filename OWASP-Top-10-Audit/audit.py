#!/usr/bin/env python3
"""CLI entry point for the automated non-destructive DVWA OWASP Top 10 audit."""

import argparse
import sys
from datetime import datetime, timezone
from pathlib import Path

from dvwa_audit.config import DEFAULT_TARGET_URL, DEFAULT_WORDLIST, create_run_paths
from dvwa_audit.findings import build_findings, build_owasp_coverage
from dvwa_audit.logger import setup_logger
from dvwa_audit.models import AuditReportData
from dvwa_audit.reporting import write_reports
from dvwa_audit.scanners.gobuster_scan import run_gobuster_scan
from dvwa_audit.scanners.http_audit import run_http_audit
from dvwa_audit.scanners.nmap_scan import run_nmap_scan
from dvwa_audit.scanners.preflight import run_preflight
from dvwa_audit.scope import ScopeViolationError, validate_target


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    """Parse CLI arguments for the DVWA security audit."""
    parser = argparse.ArgumentParser(
        description="Non-destructive OWASP Top 10 automated security audit for local DVWA lab."
    )
    parser.add_argument(
        "--target",
        default=DEFAULT_TARGET_URL,
        help=f"Authorized local DVWA URL (default: {DEFAULT_TARGET_URL}).",
    )
    parser.add_argument(
        "--wordlist",
        type=Path,
        default=DEFAULT_WORDLIST,
        help=f"Wordlist path for Gobuster directory check (default: {DEFAULT_WORDLIST}).",
    )
    parser.add_argument(
        "--verbose",
        action="store_true",
        help="Enable debug logging on console output.",
    )
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    """Execute the full non-destructive DVWA audit workflow."""
    args = parse_args(argv)

    try:
        target = validate_target(args.target)
    except ScopeViolationError as exc:
        print(f"[BLOCKED] Scope guardrail violation: {exc}", file=sys.stderr)
        return 2

    run_paths = create_run_paths()
    logger = setup_logger(run_paths.log_file, verbose=args.verbose)
    logger.info("Starting audit run %s against %s", run_paths.run_id, target.url)

    warnings: list[str] = []
    tool_results = []

    preflight = run_preflight(target, run_paths.evidence_dir, logger)
    tool_results.append(preflight.curl_result)

    if not preflight.reachable:
        msg = preflight.error or f"DVWA is not reachable at {target.url}"
        warnings.append(msg)
        logger.error("Aborting scan phases: %s", msg)
        report = AuditReportData(
            run_id=run_paths.run_id,
            timestamp_utc=datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC"),
            target_url=target.url,
            dvwa_reachable=False,
            server_banner="",
            tool_results=tool_results,
            coverage=build_owasp_coverage(
                dvwa_reachable=False,
                nmap_succeeded=False,
                gobuster_succeeded=False,
            ),
            warnings=warnings,
        )
        write_reports(report, run_paths.markdown_report, run_paths.html_report)
        logger.info("Failure report written to %s", run_paths.markdown_report)
        return 1

    if not preflight.is_dvwa:
        warnings.append(
            f"Target {target.url} responded (title='{preflight.page_title}') but did not match DVWA signature."
        )

    nmap_result, nmap_services = run_nmap_scan(target, run_paths.evidence_dir, logger)
    tool_results.append(nmap_result)
    if nmap_result.error:
        warnings.append(f"Nmap warning: {nmap_result.error}")

    gobuster_result, discovered_paths = run_gobuster_scan(
        target,
        run_paths.evidence_dir,
        logger,
        wordlist=args.wordlist,
    )
    tool_results.append(gobuster_result)
    if gobuster_result.error:
        warnings.append(f"Gobuster warning: {gobuster_result.error}")

    http_artifacts = run_http_audit(
        target,
        discovered_paths,
        run_paths.evidence_dir,
        logger,
    )

    findings = build_findings(
        target=target,
        nmap_services=nmap_services,
        discovered_paths=discovered_paths,
        http_artifacts=http_artifacts,
        nmap_evidence_file=nmap_result.evidence_file,
        gobuster_evidence_file=gobuster_result.evidence_file,
    )

    coverage = build_owasp_coverage(
        dvwa_reachable=True,
        nmap_succeeded=nmap_result.succeeded,
        gobuster_succeeded=gobuster_result.succeeded,
    )

    report = AuditReportData(
        run_id=run_paths.run_id,
        timestamp_utc=datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC"),
        target_url=target.url,
        dvwa_reachable=True,
        server_banner=preflight.server_banner,
        tool_results=tool_results,
        discovered_paths=discovered_paths,
        findings=findings,
        coverage=coverage,
        warnings=warnings,
    )
    write_reports(report, run_paths.markdown_report, run_paths.html_report)

    logger.info("Audit run %s complete with %d finding(s).", run_paths.run_id, len(findings))
    logger.info("Evidence directory : %s", run_paths.evidence_dir)
    logger.info("Markdown report    : %s", run_paths.markdown_report)
    logger.info("HTML report        : %s", run_paths.html_report)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
