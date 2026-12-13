"""Safe subprocess execution wrapper with timeout, logging, and evidence capture."""

import logging
import shutil
import subprocess
from pathlib import Path

from dvwa_audit.models import ToolResult
from dvwa_audit.redaction import redact_secrets


def run_tool(
    tool_name: str,
    command: list[str],
    evidence_path: Path,
    timeout: int,
    logger: logging.Logger,
) -> ToolResult:
    """Run an external CLI binary safely and persist redacted output as evidence."""
    binary = command[0]
    if shutil.which(binary) is None:
        msg = f"Required binary '{binary}' was not found in PATH."
        logger.error(msg)
        evidence_path.write_text(redact_secrets(f"ERROR: {msg}\n"), encoding="utf-8")
        return ToolResult(
            tool=tool_name,
            command=command,
            returncode=-1,
            stdout="",
            stderr=msg,
            evidence_file=str(evidence_path),
            error=msg,
        )

    logger.info("Running %s: %s", tool_name, " ".join(command))
    try:
        proc = subprocess.run(
            command,
            capture_output=True,
            text=True,
            timeout=timeout,
            check=False,
        )
        safe_stdout = redact_secrets(proc.stdout)
        safe_stderr = redact_secrets(proc.stderr)
        raw_content = redact_secrets(
            f"$ {' '.join(command)}\n"
            f"--- EXIT CODE: {proc.returncode} ---\n"
            f"--- STDOUT ---\n{safe_stdout}\n"
            f"--- STDERR ---\n{safe_stderr}\n"
        )
        evidence_path.write_text(raw_content, encoding="utf-8")
        logger.info("%s completed with exit code %d", tool_name, proc.returncode)
        return ToolResult(
            tool=tool_name,
            command=command,
            returncode=proc.returncode,
            stdout=safe_stdout,
            stderr=safe_stderr,
            evidence_file=str(evidence_path),
        )
    except subprocess.TimeoutExpired as exc:
        stdout = redact_secrets(exc.stdout if isinstance(exc.stdout, str) else "")
        stderr = redact_secrets(exc.stderr if isinstance(exc.stderr, str) else "")
        msg = f"{tool_name} timed out after {timeout}s."
        logger.warning(msg)
        evidence_path.write_text(
            redact_secrets(
                f"$ {' '.join(command)}\n--- TIMEOUT ({timeout}s) ---\n{stdout}\n{stderr}\n"
            ),
            encoding="utf-8",
        )
        return ToolResult(
            tool=tool_name,
            command=command,
            returncode=-1,
            stdout=stdout,
            stderr=stderr,
            evidence_file=str(evidence_path),
            timed_out=True,
            error=msg,
        )
    except OSError as exc:
        msg = f"Failed to execute {tool_name}: {exc}"
        logger.error(msg)
        evidence_path.write_text(redact_secrets(f"ERROR: {msg}\n"), encoding="utf-8")
        return ToolResult(
            tool=tool_name,
            command=command,
            returncode=-1,
            stdout="",
            stderr=str(exc),
            evidence_file=str(evidence_path),
            error=msg,
        )
