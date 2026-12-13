"""Safe Gobuster directory enumeration against the local DVWA lab."""

import logging
import re
from pathlib import Path

from dvwa_audit.config import DEFAULT_WORDLIST, TOOL_TIMEOUT_SECONDS
from dvwa_audit.models import ToolResult
from dvwa_audit.runner import run_tool
from dvwa_audit.scope import ValidatedTarget

_GOBUSTER_LINE_RE = re.compile(
    r"^(?P<path>\S+)\s+\(Status:\s*(?P<status>\d{3})\)(?:\s+\[Size:\s*(?P<size>\d+)\])?(?:\s+\[-->\s*(?P<redirect>[^\]]+)\])?"
)


def parse_gobuster_output(output_text: str) -> list[dict[str, str]]:
    """Parse discovered paths, status codes, sizes, and redirect targets from Gobuster output."""
    entries: list[dict[str, str]] = []
    for raw_line in output_text.splitlines():
        line = raw_line.strip()
        if not line:
            continue
        match = _GOBUSTER_LINE_RE.match(line)
        if not match:
            continue
        raw_path = match.group("path")
        normalized_path = raw_path if raw_path.startswith("/") else f"/{raw_path}"
        entries.append(
            {
                "path": normalized_path,
                "status": match.group("status"),
                "size": match.group("size") or "-",
                "redirect": match.group("redirect") or "",
            }
        )
    return entries


def run_gobuster_scan(
    target: ValidatedTarget,
    evidence_dir: Path,
    logger: logging.Logger,
    wordlist: Path = DEFAULT_WORDLIST,
) -> tuple[ToolResult, list[dict[str, str]]]:
    """Run non-destructive directory discovery with capped concurrency."""
    evidence_file = evidence_dir / "gobuster_dir.txt"
    if not wordlist.exists():
        msg = f"Wordlist not found at {wordlist}; skipping Gobuster scan."
        logger.warning(msg)
        evidence_file.write_text(f"SKIPPED: {msg}\n", encoding="utf-8")
        return (
            ToolResult(
                tool="gobuster",
                command=[],
                returncode=-1,
                stdout="",
                stderr=msg,
                evidence_file=str(evidence_file),
                error=msg,
            ),
            [],
        )

    command = [
        "gobuster",
        "dir",
        "-u",
        target.url,
        "-w",
        str(wordlist),
        "-t",
        "10",
        "--timeout",
        "10s",
        "--no-error",
        "--no-progress",
        "--no-color",
        "-q",
    ]
    result = run_tool(
        tool_name="gobuster",
        command=command,
        evidence_path=evidence_file,
        timeout=TOOL_TIMEOUT_SECONDS,
        logger=logger,
    )
    discovered = parse_gobuster_output(result.stdout)
    logger.info("Gobuster discovered %d path(s)", len(discovered))
    return result, discovered
