"""
Offline, deterministic report renderer for SENTINEL (no external AI calls).

Produces plain-text (.txt), Markdown (.md), printable HTML (.html), and PDF (.pdf)
reports directly from local scan results without transmitting any data to third-party
AI providers.
"""

from __future__ import annotations

import html as html_lib
import io
import textwrap
from datetime import UTC, datetime
from typing import Any

from sentinel_dast._version import __version__

_SEVERITY_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}

DEFAULT_NOT_TESTED: list[str] = [
    "Multi-role business logic, payment/refund/coupon abuse, and cross-tenant IDOR/BOLA require manual or authenticated integration testing.",
    "Denial-of-service (DoS), load/stress testing, and destructive state-changing actions are out of scope by design.",
    "Cloud IAM runtime policies, production SIEM/alerting delivery, and physical/social engineering controls are not evaluated automatically.",
]


def _resolve_not_tested(scan: dict[str, Any]) -> list[str]:
    custom = scan.get("not_tested")
    if isinstance(custom, list) and custom:
        return [str(item) for item in custom if str(item).strip()]
    return list(DEFAULT_NOT_TESTED)


def _top_priority_actions(vulns: list[dict[str, Any]], limit: int = 3) -> list[dict[str, str]]:
    """Return up to 3 highest-severity deduplicated priority remediation items."""
    seen: set[str] = set()
    top: list[dict[str, str]] = []
    for v in vulns:
        title = str(v.get("title", "Finding")).strip()
        key = title.lower()
        if key in seen:
            continue
        seen.add(key)
        top.append(
            {
                "severity": str(v.get("severity", "info")).upper(),
                "title": title,
                "remediation": str(
                    v.get("remediation")
                    or "Review finding details and apply least-privilege / input validation controls."
                ).strip(),
            }
        )
        if len(top) >= limit:
            break
    return top


def extract_scan_vulnerabilities(scan: dict[str, Any]) -> list[dict[str, Any]]:
    """Flatten and severity-sort vulnerabilities from a stored scan dictionary."""
    vulns: list[dict[str, Any]] = []
    if isinstance(scan.get("results"), list):
        for mod in scan.get("results", []):
            if not isinstance(mod, dict):
                continue
            mod_name = mod.get("module", "unknown")
            for v in mod.get("vulnerabilities", []) or []:
                if not isinstance(v, dict):
                    continue
                item = dict(v)
                item.setdefault("module", mod_name)
                vulns.append(item)
    elif isinstance(scan.get("vulnerabilities"), list):
        for v in scan.get("vulnerabilities", []):
            if isinstance(v, dict):
                vulns.append(dict(v))

    vulns.sort(key=lambda item: _SEVERITY_ORDER.get(str(item.get("severity", "info")).lower(), 5))
    return vulns


def compute_severity_counts(vulns: list[dict[str, Any]]) -> dict[str, int]:
    """Count findings by severity level."""
    counts = {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0}
    for v in vulns:
        sev = str(v.get("severity", "info")).lower().strip()
        counts[sev] = counts.get(sev, 0) + 1
    return counts


def _resolve_meta(scan: dict[str, Any], scan_id: str | None = None) -> tuple[str, str, str]:
    sid = str(scan_id or scan.get("scan_id") or "local-scan")
    target = str(scan.get("url") or scan.get("target") or "Unknown")
    completed = str(
        scan.get("completed_at") or scan.get("timestamp") or scan.get("saved_at") or datetime.now(UTC).isoformat()
    )
    return sid, target, completed


def render_plain_txt_report(scan: dict[str, Any], scan_id: str | None = None) -> str:
    """Render a clean, offline plain-text (.txt) security assessment report."""
    sid, target, completed = _resolve_meta(scan, scan_id)
    vulns = extract_scan_vulnerabilities(scan)
    counts = compute_severity_counts(vulns)

    bar = "=" * 78
    sep = "-" * 78
    lines = [
        bar,
        f"SENTINEL SECURITY ASSESSMENT REPORT (OFFLINE / NO AI)  v{__version__}",
        bar,
        f"Scan ID        : {sid}",
        f"Target         : {target}",
        f"Completed      : {completed}",
        f"Total Findings : {len(vulns)}",
        "",
        "SEVERITY SUMMARY",
        sep,
        (
            f"Critical: {counts['critical']}  |  High: {counts['high']}  |  "
            f"Medium: {counts['medium']}  |  Low: {counts['low']}  |  Info: {counts['info']}"
        ),
        "",
        "DETAILED FINDINGS",
        sep,
    ]

    if not vulns:
        lines.append("No vulnerabilities were recorded for this scan.")
    else:
        for idx, v in enumerate(vulns, start=1):
            sev = str(v.get("severity", "info")).upper()
            title = str(v.get("title", "Finding"))
            module = str(v.get("module", "unknown"))
            cwe = str(v.get("cwe_id") or "N/A")
            cvss = v.get("cvss_score")
            cvss_str = f"{cvss}" if cvss not in (None, "", 0) else "N/A"
            lines.append(f"[{idx}] [{sev}] {title}")
            lines.append(f"    Module : {module} | CWE: {cwe} | CVSS: {cvss_str}")
            desc = str(v.get("description") or "").strip()
            if desc:
                lines.append(f"    Detail : {desc}")
            rem = str(v.get("remediation") or "").strip()
            if rem:
                lines.append(f"    Fix    : {rem}")
            lines.append("")

    top_actions = _top_priority_actions(vulns)
    if top_actions:
        lines.append("TOP 3 PRIORITY FIXES")
        lines.append(sep)
        for idx, act in enumerate(top_actions, start=1):
            lines.append(f"{idx}. [{act['severity']}] {act['title']}")
            lines.append(f"   Action: {act['remediation']}")
        lines.append("")

    lines.append("NOT TESTED / OUT OF SCOPE")
    lines.append(sep)
    for item in _resolve_not_tested(scan):
        lines.append(f"- {item}")
    lines.append("")

    lines.append(bar)
    lines.append("Generated locally by SENTINEL Offline Report Engine (zero external AI calls).")
    return "\n".join(lines) + "\n"


def render_markdown_report(scan: dict[str, Any], scan_id: str | None = None) -> str:
    """Render a clean, offline Markdown (.md) security assessment report."""
    sid, target, completed = _resolve_meta(scan, scan_id)
    vulns = extract_scan_vulnerabilities(scan)
    counts = compute_severity_counts(vulns)

    lines = [
        f"# SENTINEL Security Report — `{sid}`",
        "",
        "> Generated locally by SENTINEL Offline Report Engine (no external AI calls).",
        "",
        f"- **Target:** `{target}`",
        f"- **Completed:** `{completed}`",
        f"- **Engine Version:** `{__version__}`",
        f"- **Total Findings:** {len(vulns)}",
        "",
        "## Severity Breakdown",
        "",
        "| Critical | High | Medium | Low | Info |",
        "|---:|---:|---:|---:|---:|",
        f"| {counts['critical']} | {counts['high']} | {counts['medium']} | {counts['low']} | {counts['info']} |",
        "",
        "## Findings",
        "",
    ]

    if not vulns:
        lines.append("_No findings recorded for this scan._")
    else:
        for idx, v in enumerate(vulns, start=1):
            sev = str(v.get("severity", "info")).upper()
            title = str(v.get("title", "Finding"))
            module = str(v.get("module", "unknown"))
            cwe = str(v.get("cwe_id") or "N/A")
            cvss = v.get("cvss_score")
            cvss_str = f" · **CVSS:** `{cvss}`" if cvss not in (None, "", 0) else ""
            lines.append(f"### {idx}. [{sev}] {title}")
            lines.append(f"- **Module:** `{module}` · **CWE:** `{cwe}`{cvss_str}")
            if v.get("description"):
                lines.append(f"- **Description:** {v['description']}")
            if v.get("remediation"):
                lines.append(f"- **Remediation:** {v['remediation']}")
            lines.append("")

    top_actions = _top_priority_actions(vulns)
    if top_actions:
        lines.append("## Top 3 Priority Fixes")
        lines.append("")
        for idx, act in enumerate(top_actions, start=1):
            lines.append(f"{idx}. **[{act['severity']}] {act['title']}** — {act['remediation']}")
        lines.append("")

    lines.append("## Not Tested / Out of Scope")
    lines.append("")
    for item in _resolve_not_tested(scan):
        lines.append(f"- {item}")
    lines.append("")

    return "\n".join(lines) + "\n"


def render_html_report(scan: dict[str, Any], scan_id: str | None = None) -> str:
    """Render a clean, printable offline HTML report (also used as PDF source)."""
    sid, target, completed = _resolve_meta(scan, scan_id)
    vulns = extract_scan_vulnerabilities(scan)
    counts = compute_severity_counts(vulns)

    sev_colors = {
        "CRITICAL": "#b91c1c",
        "HIGH": "#c2410c",
        "MEDIUM": "#a16207",
        "LOW": "#1d4ed8",
        "INFO": "#475569",
    }

    rows_list: list[str] = []
    for v in vulns:
        sev = str(v.get("severity", "info")).upper()
        color = sev_colors.get(sev, "#475569")
        desc = html_lib.escape(str(v.get("description", "")))
        rem = html_lib.escape(str(v.get("remediation", "")))
        rows_list.append(
            "<tr>"
            f'<td><span style="display:inline-block;padding:2px 7px;border-radius:4px;color:#fff;'
            f'background:{color};font-size:11px;font-weight:700">{html_lib.escape(sev)}</span></td>'
            f"<td><strong>{html_lib.escape(str(v.get('title', 'Finding')))}</strong>"
            + (f"<div style='color:#4b5563;font-size:12px;margin-top:4px'>{desc}</div>" if desc else "")
            + "</td>"
            f"<td><code>{html_lib.escape(str(v.get('module', 'unknown')))}</code></td>"
            f"<td><code>{html_lib.escape(str(v.get('cwe_id') or 'N/A'))}</code></td>"
            f"<td>{rem or '—'}</td>"
            "</tr>"
        )
    rows = "".join(rows_list) or '<tr><td colspan="5">No findings recorded.</td></tr>'

    top_actions = _top_priority_actions(vulns)
    top_html = ""
    if top_actions:
        top_items = "".join(
            f"<li><strong>[{html_lib.escape(a['severity'])}] {html_lib.escape(a['title'])}</strong> — "
            f"{html_lib.escape(a['remediation'])}</li>"
            for a in top_actions
        )
        top_html = f"<h2 style='font-size:15px;margin-top:20px'>Top 3 Priority Fixes</h2><ol>{top_items}</ol>"

    scope_items = "".join(f"<li>{html_lib.escape(item)}</li>" for item in _resolve_not_tested(scan))
    scope_html = f"<h2 style='font-size:15px;margin-top:18px'>Not Tested / Out of Scope</h2><ul>{scope_items}</ul>"

    return (
        "<!DOCTYPE html><html lang='en'><head><meta charset='UTF-8'>"
        f"<title>SENTINEL Report {html_lib.escape(sid)}</title>"
        "<style>"
        "@page { size: A4; margin: 18mm; }"
        "body{font-family:-apple-system,BlinkMacSystemFont,'Segoe UI',Roboto,sans-serif;max-width:1040px;"
        "margin:24px auto;color:#111827;line-height:1.5;font-size:13px}"
        "h1{font-size:22px;margin:0 0 6px;color:#0f172a}"
        ".meta{color:#475569;font-size:12px;margin-bottom:16px}"
        ".kpis{display:flex;gap:10px;margin:14px 0 20px;flex-wrap:wrap}"
        ".kpi{border:1px solid #e2e8f0;border-radius:6px;padding:8px 14px;min-width:90px;background:#f8fafc}"
        ".kpi strong{display:block;font-size:18px;color:#0f172a}"
        ".kpi span{font-size:11px;color:#64748b;text-transform:uppercase}"
        "table{width:100%;border-collapse:collapse;margin-top:12px}"
        "th,td{border:1px solid #d1d5db;padding:8px 10px;text-align:left;vertical-align:top;font-size:12px}"
        "th{background:#f1f5f9;font-weight:600;color:#0f172a}"
        "code{background:#f1f5f9;padding:1px 4px;border-radius:3px;font-size:11px}"
        ".footer{margin-top:20px;font-size:11px;color:#64748b;border-top:1px solid #e2e8f0;padding-top:10px}"
        "</style></head><body>"
        "<h1>SENTINEL Security Assessment Report</h1>"
        f"<div class='meta'><strong>Scan ID:</strong> <code>{html_lib.escape(sid)}</code> · "
        f"<strong>Target:</strong> <code>{html_lib.escape(target)}</code> · "
        f"<strong>Completed:</strong> <code>{html_lib.escape(completed)}</code> · "
        f"<strong>Mode:</strong> Offline (No AI)</div>"
        "<div class='kpis'>"
        f"<div class='kpi'><strong>{len(vulns)}</strong><span>Total</span></div>"
        f"<div class='kpi'><strong>{counts['critical']}</strong><span>Critical</span></div>"
        f"<div class='kpi'><strong>{counts['high']}</strong><span>High</span></div>"
        f"<div class='kpi'><strong>{counts['medium']}</strong><span>Medium</span></div>"
        f"<div class='kpi'><strong>{counts['low']}</strong><span>Low</span></div>"
        f"<div class='kpi'><strong>{counts['info']}</strong><span>Info</span></div>"
        "</div>"
        "<table><thead><tr><th>Severity</th><th>Finding</th><th>Module</th><th>CWE</th><th>Remediation</th></tr></thead>"
        f"<tbody>{rows}</tbody></table>"
        f"{top_html}{scope_html}"
        f"<div class='footer'>Generated locally by SENTINEL v{html_lib.escape(__version__)} "
        "Offline Report Engine — zero external AI calls.</div>"
        "</body></html>"
    )


def _pdf_escape(text: str) -> str:
    ascii_safe = text.encode("latin-1", "replace").decode("latin-1")
    return ascii_safe.replace("\\", "\\\\").replace("(", "\\(").replace(")", "\\)")


def _build_minimal_pdf(plain_text: str) -> bytes:
    """Zero-dependency valid PDF 1.4 generator fallback for plain-text reports."""
    wrapped_lines: list[str] = []
    for raw_line in plain_text.splitlines():
        if not raw_line:
            wrapped_lines.append("")
        else:
            wrapped_lines.extend(textwrap.wrap(raw_line, width=92) or [""])

    lines_per_page = 54
    pages = [wrapped_lines[i : i + lines_per_page] for i in range(0, max(1, len(wrapped_lines)), lines_per_page)]

    objects: list[bytes] = []
    # Obj 1: Catalog, Obj 2: Pages, Obj 3: Font
    objects.append(b"<< /Type /Catalog /Pages 2 0 R >>")
    page_obj_ids = [4 + idx * 2 for idx in range(len(pages))]
    kids = " ".join(f"{pid} 0 R" for pid in page_obj_ids).encode("ascii")
    objects.append(b"<< /Type /Pages /Kids [" + kids + b"] /Count " + str(len(pages)).encode("ascii") + b" >>")
    objects.append(b"<< /Type /Font /Subtype /Type1 /BaseFont /Courier >>")

    for idx, page_lines in enumerate(pages):
        content_obj_id = 5 + idx * 2
        page_dict = (
            f"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 595 842] "
            f"/Resources << /Font << /F1 3 0 R >> >> /Contents {content_obj_id} 0 R >>"
        ).encode("ascii")
        objects.append(page_dict)

        stream_cmds = ["BT", "/F1 9 Tf", "40 800 Td", "13 TL"]
        for line in page_lines:
            stream_cmds.append(f"({_pdf_escape(line)}) Tj T*")
        stream_cmds.append("ET")
        stream_bytes = "\n".join(stream_cmds).encode("latin-1", "replace")
        content_dict = (
            b"<< /Length " + str(len(stream_bytes)).encode("ascii") + b" >>\nstream\n" + stream_bytes + b"\nendstream"
        )
        objects.append(content_dict)

    buf = io.BytesIO()
    buf.write(b"%PDF-1.4\n")
    offsets: list[int] = [0]
    for obj_num, obj_body in enumerate(objects, start=1):
        offsets.append(buf.tell())
        buf.write(f"{obj_num} 0 obj\n".encode("ascii"))
        buf.write(obj_body)
        buf.write(b"\nendobj\n")

    xref_pos = buf.tell()
    buf.write(f"xref\n0 {len(objects) + 1}\n".encode("ascii"))
    buf.write(b"0000000000 65535 f \n")
    for off in offsets[1:]:
        buf.write(f"{off:010d} 00000 n \n".encode("ascii"))
    buf.write(f"trailer\n<< /Size {len(objects) + 1} /Root 1 0 R >>\nstartxref\n{xref_pos}\n%%EOF\n".encode("ascii"))
    return buf.getvalue()


def render_pdf_report(scan: dict[str, Any], scan_id: str | None = None) -> bytes:
    """Render an offline PDF (.pdf) security report without any external AI calls.

    Uses WeasyPrint when available for styled HTML-to-PDF output, falls back to
    ReportLab, and finally to a zero-dependency PDF 1.4 renderer so PDF export
    always succeeds in any environment.
    """
    html_doc = render_html_report(scan, scan_id=scan_id)
    try:
        from weasyprint import HTML  # type: ignore[import-not-found]

        pdf_bytes = HTML(string=html_doc).write_pdf()
        if pdf_bytes and pdf_bytes.startswith(b"%PDF"):
            return pdf_bytes
    except Exception:
        pass

    plain_text = render_plain_txt_report(scan, scan_id=scan_id)
    try:
        from reportlab.lib.pagesizes import A4  # type: ignore[import-not-found]
        from reportlab.pdfgen import canvas  # type: ignore[import-not-found]

        buffer = io.BytesIO()
        c = canvas.Canvas(buffer, pagesize=A4)
        _, height = A4
        y = height - 42
        c.setFont("Courier", 9)
        for raw_line in plain_text.splitlines():
            for seg in textwrap.wrap(raw_line, width=92) or [""]:
                if y < 42:
                    c.showPage()
                    c.setFont("Courier", 9)
                    y = height - 42
                c.drawString(36, y, seg)
                y -= 13
        c.save()
        return buffer.getvalue()
    except Exception:
        pass

    return _build_minimal_pdf(plain_text)
