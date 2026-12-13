"""Configuration constants and non-overwriting run workspace setup."""

from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent.parent
EVIDENCE_ROOT = BASE_DIR / "evidence"
REPORTS_ROOT = BASE_DIR / "reports"

DEFAULT_TARGET_URL = "http://127.0.0.1:8082"
ALLOWED_HOSTS = frozenset({"127.0.0.1", "localhost"})
ALLOWED_PORT = 8082
ALLOWED_SCHEMES = frozenset({"http"})

DEFAULT_WORDLIST = Path("/usr/share/dirb/wordlists/common.txt")
TOOL_TIMEOUT_SECONDS = 90
HTTP_TIMEOUT_SECONDS = 10


@dataclass(frozen=True)
class RunPaths:
    """Isolated, non-overwriting paths for a single audit execution."""

    run_id: str
    evidence_dir: Path
    log_file: Path
    markdown_report: Path
    html_report: Path


def create_run_paths(
    evidence_root: Path = EVIDENCE_ROOT,
    reports_root: Path = REPORTS_ROOT,
    timestamp: datetime | None = None,
) -> RunPaths:
    """Allocate unique evidence directory and report file paths without overwriting."""
    evidence_root.mkdir(parents=True, exist_ok=True)
    reports_root.mkdir(parents=True, exist_ok=True)

    now = timestamp or datetime.now(timezone.utc)
    base_id = now.strftime("%Y%m%d_%H%M%S")

    suffix = 0
    while True:
        run_id = base_id if suffix == 0 else f"{base_id}_{suffix:02d}"
        evidence_dir = evidence_root / f"run_{run_id}"
        md_path = reports_root / f"audit_report_{run_id}.md"
        html_path = reports_root / f"audit_report_{run_id}.html"
        if not evidence_dir.exists() and not md_path.exists() and not html_path.exists():
            evidence_dir.mkdir(parents=True, exist_ok=False)
            return RunPaths(
                run_id=run_id,
                evidence_dir=evidence_dir,
                log_file=evidence_dir / "audit.log",
                markdown_report=md_path,
                html_report=html_path,
            )
        suffix += 1
