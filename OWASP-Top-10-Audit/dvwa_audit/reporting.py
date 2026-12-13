"""Markdown and HTML security audit report generation."""

from pathlib import Path

from jinja2 import Environment, select_autoescape

from dvwa_audit.models import AuditReportData, Severity

_HTML_TEMPLATE = """<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <title>OWASP Top 10 Security Audit Report - {{ report.run_id }}</title>
  <style>
    :root {
      --bg: #f8fafc;
      --card: #ffffff;
      --text: #0f172a;
      --muted: #475569;
      --border: #e2e8f0;
      --critical: #991b1b;
      --high: #dc2626;
      --medium: #d97706;
      --low: #2563eb;
      --info: #475569;
    }
    body {
      font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
      background: var(--bg);
      color: var(--text);
      margin: 0;
      padding: 2rem 1rem;
      line-height: 1.55;
    }
    .container {
      max-width: 1040px;
      margin: 0 auto;
    }
    .card {
      background: var(--card);
      border: 1px solid var(--border);
      border-radius: 10px;
      padding: 1.5rem;
      margin-bottom: 1.5rem;
      box-shadow: 0 1px 3px rgba(15, 23, 42, 0.05);
    }
    h1, h2, h3 {
      margin-top: 0;
    }
    .meta-grid {
      display: grid;
      grid-template-columns: repeat(auto-fit, minmax(220px, 1fr));
      gap: 0.75rem;
    }
    .meta-item {
      background: #f1f5f9;
      padding: 0.75rem 1rem;
      border-radius: 6px;
      font-size: 0.92rem;
    }
    .summary-grid {
      display: grid;
      grid-template-columns: repeat(5, minmax(90px, 1fr));
      gap: 0.75rem;
      text-align: center;
    }
    .sev-box {
      border-radius: 8px;
      padding: 0.85rem 0.5rem;
      border: 1px solid var(--border);
      background: #fff;
    }
    .sev-count {
      font-size: 1.6rem;
      font-weight: 700;
    }
    .badge {
      display: inline-block;
      padding: 0.2rem 0.6rem;
      border-radius: 999px;
      color: #fff;
      font-size: 0.78rem;
      font-weight: 600;
      text-transform: uppercase;
    }
    .badge-Critical { background: var(--critical); }
    .badge-High { background: var(--high); }
    .badge-Medium { background: var(--medium); }
    .badge-Low { background: var(--low); }
    .badge-Info { background: var(--info); }
    .cov-Tested { background: #15803d; }
    .cov-Partially { background: #d97706; }
    .cov-Not { background: #64748b; }
    table {
      width: 100%;
      border-collapse: collapse;
      font-size: 0.92rem;
    }
    th, td {
      text-align: left;
      padding: 0.6rem 0.75rem;
      border-bottom: 1px solid var(--border);
      vertical-align: top;
    }
    th {
      background: #f1f5f9;
      font-weight: 600;
    }
    code {
      background: #f1f5f9;
      padding: 0.15rem 0.35rem;
      border-radius: 4px;
      font-size: 0.86rem;
      word-break: break-word;
    }
    .finding {
      border-left: 4px solid var(--border);
      padding-left: 1rem;
      margin-bottom: 1.25rem;
    }
    .finding-Critical { border-left-color: var(--critical); }
    .finding-High { border-left-color: var(--high); }
    .finding-Medium { border-left-color: var(--medium); }
    .finding-Low { border-left-color: var(--low); }
    .finding-Info { border-left-color: var(--info); }
  </style>
</head>
<body>
  <div class="container">
    <div class="card">
      <h1>OWASP Top 10 Automated Security Audit Report</h1>
      <p style="color: var(--muted); margin-bottom: 1rem;">
        Non-destructive authorized assessment against the local DVWA lab environment.
      </p>
      <div class="meta-grid">
        <div class="meta-item"><strong>Run ID:</strong> {{ report.run_id }}</div>
        <div class="meta-item"><strong>Timestamp (UTC):</strong> {{ report.timestamp_utc }}</div>
        <div class="meta-item"><strong>Target URL:</strong> <code>{{ report.target_url }}</code></div>
        <div class="meta-item"><strong>Server Banner:</strong> <code>{{ report.server_banner or "Unknown" }}</code></div>
      </div>
    </div>

    <div class="card">
      <h2>Executive Summary</h2>
      <div class="summary-grid">
        {% for sev in severities %}
        <div class="sev-box">
          <div class="sev-count">{{ counts[sev] }}</div>
          <div><span class="badge badge-{{ sev }}">{{ sev }}</span></div>
        </div>
        {% endfor %}
      </div>
      {% if report.warnings %}
      <div style="margin-top: 1rem;">
        <strong>Run Warnings:</strong>
        <ul>
          {% for warning in report.warnings %}
          <li>{{ warning }}</li>
          {% endfor %}
        </ul>
      </div>
      {% endif %}
    </div>

    <div class="card">
      <h2>Detailed Findings ({{ report.findings | length }})</h2>
      {% if report.findings %}
      {% for f in report.findings %}
      <div class="finding finding-{{ f.severity.value }}">
        <h3>
          <span class="badge badge-{{ f.severity.value }}">{{ f.severity.value }}</span>
          {{ f.finding_id }}: {{ f.title }}
        </h3>
        <p><strong>OWASP Category:</strong> {{ f.owasp_category }} | <strong>Source:</strong> {{ f.source }}</p>
        <p>{{ f.description }}</p>
        <p><strong>Evidence:</strong> <code>{{ f.evidence }}</code></p>
        <p><strong>Remediation:</strong> {{ f.remediation }}</p>
        {% if f.evidence_file %}
        <p style="color: var(--muted); font-size: 0.85rem;"><strong>Artifact:</strong> <code>{{ f.evidence_file }}</code></p>
        {% endif %}
      </div>
      {% endfor %}
      {% else %}
      <p>No security findings were recorded.</p>
      {% endif %}
    </div>

    <div class="card">
      <h2>OWASP Top 10 (2021) Coverage</h2>
      {% if report.coverage %}
      <table>
        <thead>
          <tr>
            <th>Category</th>
            <th>Status</th>
            <th>Scope &amp; Assessment Notes</th>
          </tr>
        </thead>
        <tbody>
          {% for c in report.coverage %}
          <tr>
            <td><strong>{{ c.category }}</strong></td>
            <td>
              {% set cov_cls = "cov-Tested" if c.status == "Tested" else ("cov-Partially" if c.status == "Partially Tested" else "cov-Not") %}
              <span class="badge {{ cov_cls }}">{{ c.status }}</span>
            </td>
            <td>{{ c.notes }}</td>
          </tr>
          {% endfor %}
        </tbody>
      </table>
      {% else %}
      <p>No coverage metadata recorded.</p>
      {% endif %}
    </div>

    <div class="card">
      <h2>Tool Execution Summary</h2>
      <table>
        <thead>
          <tr>
            <th>Tool</th>
            <th>Status</th>
            <th>Exit Code</th>
            <th>Evidence File</th>
          </tr>
        </thead>
        <tbody>
          {% for t in report.tool_results %}
          <tr>
            <td>{{ t.tool }}</td>
            <td>{{ "OK" if t.succeeded else (t.error or "Non-zero exit") }}</td>
            <td>{{ t.returncode }}</td>
            <td><code>{{ t.evidence_file }}</code></td>
          </tr>
          {% endfor %}
        </tbody>
      </table>
    </div>

    <div class="card">
      <h2>Discovered Paths ({{ report.discovered_paths | length }})</h2>
      {% if report.discovered_paths %}
      <table>
        <thead>
          <tr>
            <th>Path</th>
            <th>Status</th>
            <th>Size</th>
            <th>Redirect</th>
          </tr>
        </thead>
        <tbody>
          {% for p in report.discovered_paths %}
          <tr>
            <td><code>{{ p.path }}</code></td>
            <td>{{ p.status }}</td>
            <td>{{ p.size }}</td>
            <td><code>{{ p.redirect or "-" }}</code></td>
          </tr>
          {% endfor %}
        </tbody>
      </table>
      {% else %}
      <p>No paths discovered or Gobuster produced no matches.</p>
      {% endif %}
    </div>
  </div>
</body>
</html>
"""


def render_markdown_report(report: AuditReportData) -> str:
    """Render a clean Markdown security audit report."""
    counts = report.severity_counts()
    lines: list[str] = [
        f"# OWASP Top 10 Security Audit Report ({report.run_id})",
        "",
        "## Audit Metadata",
        f"- **Run ID:** `{report.run_id}`",
        f"- **Timestamp (UTC):** {report.timestamp_utc}",
        f"- **Target URL:** `{report.target_url}`",
        f"- **DVWA Reachable:** {'Yes' if report.dvwa_reachable else 'No'}",
        f"- **Server Banner:** `{report.server_banner or 'Unknown'}`",
        "",
        "## Severity Summary",
        "| Critical | High | Medium | Low | Info | Total |",
        "| :---: | :---: | :---: | :---: | :---: | :---: |",
        (
            f"| {counts['Critical']} | {counts['High']} | {counts['Medium']} "
            f"| {counts['Low']} | {counts['Info']} | {len(report.findings)} |"
        ),
        "",
    ]

    if report.warnings:
        lines.append("## Run Warnings")
        for warning in report.warnings:
            lines.append(f"- {warning}")
        lines.append("")

    lines.append("## Findings")
    if not report.findings:
        lines.append("No findings were generated during this run.")
        lines.append("")
    else:
        for finding in report.findings:
            lines.extend(
                [
                    f"### [{finding.severity.value}] {finding.finding_id}: {finding.title}",
                    f"- **OWASP Category:** {finding.owasp_category}",
                    f"- **Source:** {finding.source}",
                    f"- **Description:** {finding.description}",
                    f"- **Evidence:** `{finding.evidence}`",
                    f"- **Remediation:** {finding.remediation}",
                    f"- **Artifact:** `{finding.evidence_file}`" if finding.evidence_file else "",
                    "",
                ]
            )

    lines.extend(
        [
            "## OWASP Top 10 (2021) Coverage",
            "| Category | Status | Scope & Assessment Notes |",
            "| --- | :---: | --- |",
        ]
    )
    if not report.coverage:
        lines.append("| - | Not Recorded | No coverage metadata recorded. |")
    else:
        for cov in report.coverage:
            lines.append(f"| {cov.category} | {cov.status} | {cov.notes} |")
    lines.append("")

    lines.extend(
        [
            "## Tool Execution Summary",
            "| Tool | Status | Exit Code | Evidence File |",
            "| --- | --- | :---: | --- |",
        ]
    )
    for tool in report.tool_results:
        status = "OK" if tool.succeeded else (tool.error or "Non-zero exit")
        lines.append(
            f"| {tool.tool} | {status} | {tool.returncode} | `{tool.evidence_file}` |"
        )
    lines.append("")

    lines.append(f"## Discovered Paths ({len(report.discovered_paths)})")
    if not report.discovered_paths:
        lines.append("No paths discovered.")
    else:
        lines.extend(
            [
                "| Path | Status | Size | Redirect |",
                "| --- | :---: | ---: | --- |",
            ]
        )
        for entry in report.discovered_paths:
            redirect = entry["redirect"] or "-"
            lines.append(
                f"| `{entry['path']}` | {entry['status']} | {entry['size']} | `{redirect}` |"
            )
    lines.append("")
    return "\n".join(line for line in lines if line is not None)


def render_html_report(report: AuditReportData) -> str:
    """Render an auto-escaped HTML security audit report using Jinja2."""
    env = Environment(autoescape=select_autoescape(["html", "xml"]))
    template = env.from_string(_HTML_TEMPLATE)
    return template.render(
        report=report,
        counts=report.severity_counts(),
        severities=[s.value for s in Severity],
    )


def write_reports(report: AuditReportData, md_path: Path, html_path: Path) -> None:
    """Write Markdown and HTML reports without overwriting pre-existing files."""
    if md_path.exists() or html_path.exists():
        raise FileExistsError(
            f"Refusing to overwrite existing report file(s): {md_path}, {html_path}"
        )
    md_path.write_text(render_markdown_report(report), encoding="utf-8")
    html_path.write_text(render_html_report(report), encoding="utf-8")
