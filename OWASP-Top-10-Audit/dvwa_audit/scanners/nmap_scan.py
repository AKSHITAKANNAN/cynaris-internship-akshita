"""Non-destructive Nmap service and version detection for the local DVWA port."""

import logging
import xml.etree.ElementTree as ET
from dataclasses import dataclass
from pathlib import Path

from dvwa_audit.config import TOOL_TIMEOUT_SECONDS
from dvwa_audit.models import ToolResult
from dvwa_audit.redaction import redact_secrets
from dvwa_audit.runner import run_tool
from dvwa_audit.scope import ValidatedTarget


@dataclass(frozen=True)
class NmapServiceInfo:
    """Parsed port and service metadata from Nmap XML output."""

    port: int
    protocol: str
    state: str
    service: str
    product: str
    version: str


def parse_nmap_xml(xml_path: Path) -> list[NmapServiceInfo]:
    """Extract port and service details from an Nmap XML report."""
    if not xml_path.exists():
        return []
    try:
        tree = ET.parse(xml_path)
    except ET.ParseError:
        return []

    services: list[NmapServiceInfo] = []
    for port_elem in tree.findall(".//port"):
        state_elem = port_elem.find("state")
        service_elem = port_elem.find("service")
        port_id = int(port_elem.attrib.get("portid", "0"))
        protocol = port_elem.attrib.get("protocol", "tcp")
        state = state_elem.attrib.get("state", "unknown") if state_elem is not None else "unknown"
        name = service_elem.attrib.get("name", "") if service_elem is not None else ""
        product = service_elem.attrib.get("product", "") if service_elem is not None else ""
        version = service_elem.attrib.get("version", "") if service_elem is not None else ""
        services.append(
            NmapServiceInfo(
                port=port_id,
                protocol=protocol,
                state=state,
                service=name,
                product=product,
                version=version,
            )
        )
    return services


def run_nmap_scan(
    target: ValidatedTarget,
    evidence_dir: Path,
    logger: logging.Logger,
) -> tuple[ToolResult, list[NmapServiceInfo]]:
    """Run Nmap version detection scoped strictly to the authorized DVWA host and port."""
    txt_output = evidence_dir / "nmap_scan.txt"
    xml_output = evidence_dir / "nmap_scan.xml"
    command = [
        "nmap",
        "-sV",
        "-Pn",
        "-p",
        str(target.port),
        "--reason",
        "-oX",
        str(xml_output),
        target.host,
    ]
    result = run_tool(
        tool_name="nmap",
        command=command,
        evidence_path=txt_output,
        timeout=TOOL_TIMEOUT_SECONDS,
        logger=logger,
    )
    if xml_output.exists():
        xml_output.write_text(
            redact_secrets(xml_output.read_text(encoding="utf-8")),
            encoding="utf-8",
        )
    services = parse_nmap_xml(xml_output)
    return result, services
