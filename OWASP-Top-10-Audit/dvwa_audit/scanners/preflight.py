"""Preflight reachability and DVWA fingerprinting check."""

import logging
from dataclasses import dataclass
from pathlib import Path

import requests
from bs4 import BeautifulSoup

from dvwa_audit.config import HTTP_TIMEOUT_SECONDS
from dvwa_audit.models import ToolResult
from dvwa_audit.runner import run_tool
from dvwa_audit.scope import ValidatedTarget


@dataclass(frozen=True)
class PreflightStatus:
    """Summary of initial DVWA connectivity and application fingerprint."""

    reachable: bool
    is_dvwa: bool
    initial_status: int | None
    final_status: int | None
    final_url: str
    page_title: str
    server_banner: str
    curl_result: ToolResult
    error: str | None = None


def run_preflight(
    target: ValidatedTarget,
    evidence_dir: Path,
    logger: logging.Logger,
) -> PreflightStatus:
    """Verify DVWA is reachable via curl and requests without modifying target state."""
    curl_evidence = evidence_dir / "curl_headers.txt"
    curl_result = run_tool(
        tool_name="curl",
        command=["curl", "-sSIL", "--max-time", str(HTTP_TIMEOUT_SECONDS), target.url],
        evidence_path=curl_evidence,
        timeout=HTTP_TIMEOUT_SECONDS + 5,
        logger=logger,
    )

    try:
        resp = requests.get(target.url, timeout=HTTP_TIMEOUT_SECONDS, allow_redirects=True)
    except requests.RequestException as exc:
        msg = f"Target {target.url} is unreachable: {exc}"
        logger.error(msg)
        return PreflightStatus(
            reachable=False,
            is_dvwa=False,
            initial_status=None,
            final_status=None,
            final_url=target.url,
            page_title="",
            server_banner="",
            curl_result=curl_result,
            error=msg,
        )

    initial_status = resp.history[0].status_code if resp.history else resp.status_code
    soup = BeautifulSoup(resp.text, "html.parser")
    title_tag = soup.find("title")
    page_title = title_tag.get_text(strip=True) if title_tag else ""
    is_dvwa = "damn vulnerable web application" in resp.text.lower() or "dvwa" in page_title.lower()
    server_banner = resp.headers.get("Server", "Unknown")

    if not is_dvwa:
        logger.warning("Target responded (HTTP %s) but did not match DVWA signature.", resp.status_code)
    else:
        logger.info("DVWA verified at %s (title: %s)", resp.url, page_title)

    return PreflightStatus(
        reachable=True,
        is_dvwa=is_dvwa,
        initial_status=initial_status,
        final_status=resp.status_code,
        final_url=resp.url,
        page_title=page_title,
        server_banner=server_banner,
        curl_result=curl_result,
    )
