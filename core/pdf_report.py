"""PDF rendering for analyst-facing AutoSploit session reports."""

from __future__ import annotations

from html import escape
from pathlib import Path
from typing import Any

from reportlab.lib import colors
from reportlab.lib.enums import TA_CENTER
from reportlab.lib.pagesizes import A4, landscape
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.lib.units import mm
from reportlab.platypus import (
    Paragraph,
    SimpleDocTemplate,
    Spacer,
    Table,
    TableStyle,
)


INK = colors.HexColor("#17233B")
BLUE = colors.HexColor("#2456A6")
PALE_BLUE = colors.HexColor("#EAF0F9")
PALE_GRAY = colors.HexColor("#F3F5F8")
MUTED = colors.HexColor("#5E6B7C")
GREEN = colors.HexColor("#16794B")
RED = colors.HexColor("#B42318")
AMBER = colors.HexColor("#9A6700")


def _text(value: Any) -> str:
    text = escape(str(value if value is not None else ""))
    return text.replace("\n", "<br/>") or "—"


def _bounded_text(value: Any, limit: int = 600) -> str:
    text = str(value if value is not None else "")
    if len(text) <= limit:
        return text
    return text[:limit].rstrip() + "..."


def _paragraph(value: Any, style: ParagraphStyle) -> Paragraph:
    return Paragraph(_text(value), style)


def _section(title: str, styles: dict[str, ParagraphStyle]) -> list[Any]:
    return [Spacer(1, 5 * mm), Paragraph(_text(title), styles["SectionTitle"]), Spacer(1, 2 * mm)]


def _table(rows: list[list[Any]], widths: list[float], repeat_rows: int = 1) -> Table:
    table = Table(rows, colWidths=widths, repeatRows=repeat_rows, hAlign="LEFT")
    table.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, 0), INK),
        ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
        ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
        ("FONTSIZE", (0, 0), (-1, -1), 8),
        ("LEADING", (0, 0), (-1, -1), 10),
        ("VALIGN", (0, 0), (-1, -1), "TOP"),
        ("LEFTPADDING", (0, 0), (-1, -1), 6),
        ("RIGHTPADDING", (0, 0), (-1, -1), 6),
        ("TOPPADDING", (0, 0), (-1, -1), 5),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 5),
        ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.white, PALE_GRAY]),
        ("GRID", (0, 0), (-1, -1), 0.25, colors.HexColor("#D9E0E8")),
    ]))
    return table


def _draw_page(canvas: Any, doc: Any, report_id: str) -> None:
    canvas.saveState()
    width, height = doc.pagesize
    canvas.setFillColor(INK)
    canvas.rect(0, height - 7 * mm, width, 7 * mm, stroke=0, fill=1)
    canvas.setStrokeColor(colors.HexColor("#D9E0E8"))
    canvas.line(doc.leftMargin, 13 * mm, width - doc.rightMargin, 13 * mm)
    canvas.setFont("Helvetica", 8)
    canvas.setFillColor(MUTED)
    canvas.drawString(doc.leftMargin, 8 * mm, f"AutoSploit v2  |  {report_id}")
    canvas.drawRightString(width - doc.rightMargin, 8 * mm, f"Page {doc.page}")
    canvas.restoreState()


def write_pdf_report(session: Any, path: str | Path) -> Path:
    """Write a clean, paginated PDF report based on a RunSessionState."""
    output = Path(path)
    styles = getSampleStyleSheet()
    styles.add(ParagraphStyle(
        name="ReportTitle", parent=styles["Title"], fontName="Helvetica-Bold",
        fontSize=25, leading=29, textColor=INK, alignment=TA_CENTER, spaceAfter=4,
    ))
    styles.add(ParagraphStyle(
        name="Subtitle", parent=styles["Normal"], fontSize=10, leading=14,
        textColor=MUTED, alignment=TA_CENTER,
    ))
    styles.add(ParagraphStyle(
        name="SectionTitle", parent=styles["Heading2"], fontName="Helvetica-Bold",
        fontSize=14, leading=17, textColor=BLUE, spaceBefore=4,
    ))
    styles.add(ParagraphStyle(
        name="BodySmall", parent=styles["BodyText"], fontSize=8.5,
        leading=12, textColor=INK,
    ))
    styles.add(ParagraphStyle(
        name="Cell", parent=styles["BodyText"], fontSize=7.5,
        leading=9.5, textColor=INK,
    ))
    styles.add(ParagraphStyle(
        name="CellWhite", parent=styles["Cell"], textColor=colors.white,
        fontName="Helvetica-Bold",
    ))
    styles.add(ParagraphStyle(
        name="Callout", parent=styles["BodyText"], fontSize=9,
        leading=13, textColor=INK, backColor=PALE_BLUE,
        borderColor=BLUE, borderWidth=0.5, borderPadding=8,
    ))

    targets = list(session.targets.values())
    services = [(host, svc) for host in targets for svc in host.ports.values()]
    open_services = [(host, svc) for host, svc in services if svc.state == "open"]
    up_hosts = [host for host in targets if host.reachability == "up"]
    app_fingerprints = [
        (host.ip, svc.port, clue)
        for host, svc in open_services
        for clue in svc.clues
        if clue.kind == "web_application"
    ]
    status_counts: dict[str, int] = {}
    for verdict in session.verdicts:
        status = verdict.status.value if hasattr(verdict.status, "value") else str(verdict.status)
        status_counts[status] = status_counts.get(status, 0) + 1

    doc = SimpleDocTemplate(
        str(output), pagesize=landscape(A4), rightMargin=16 * mm,
        leftMargin=16 * mm, topMargin=17 * mm, bottomMargin=19 * mm,
        title=f"AutoSploit Analyst Report — {session.run_id}",
        author="AutoSploit v2",
    )
    story: list[Any] = [Spacer(1, 14 * mm)]
    story.append(Paragraph("SECURITY ASSESSMENT", styles["ReportTitle"]))
    story.append(Paragraph("AutoSploit v2 analyst report", styles["Subtitle"]))
    story.append(Spacer(1, 5 * mm))
    story.append(Paragraph(
        f"Run ID: <b>{_text(session.run_id)}</b> &nbsp;&nbsp; "
        f"Started: {_text(session.started_at)} &nbsp;&nbsp; "
        f"Workspace: {_text(session.workspace)} &nbsp;&nbsp; "
        f"Mode: {'Dry run' if session.dry_run else 'Assessment'}",
        styles["Subtitle"],
    ))
    story.append(Spacer(1, 10 * mm))

    metrics = [
        ("TARGETS", len(targets)),
        ("RESPONSIVE", len(up_hosts)),
        ("OPEN SERVICES", len(open_services)),
        ("CANDIDATES", len(session.candidates)),
        ("VERDICTS", len(session.verdicts)),
    ]
    cards = []
    for label, value in metrics:
        cards.append(Table(
            [[Paragraph(str(value), ParagraphStyle(
                name=f"Metric{label}", fontName="Helvetica-Bold", fontSize=21,
                leading=24, textColor=INK, alignment=TA_CENTER,
            ))], [Paragraph(label, ParagraphStyle(
                name=f"MetricLabel{label}", fontName="Helvetica-Bold", fontSize=7,
                leading=9, textColor=MUTED, alignment=TA_CENTER,
            ))]],
            colWidths=[46 * mm], rowHeights=[12 * mm, 7 * mm],
            style=TableStyle([
                ("BACKGROUND", (0, 0), (-1, -1), PALE_GRAY),
                ("BOX", (0, 0), (-1, -1), 0.5, colors.HexColor("#D9E0E8")),
                ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
            ]),
        ))
    card_row = Table([cards], colWidths=[50 * mm] * len(cards), hAlign="CENTER")
    card_row.setStyle(TableStyle([("VALIGN", (0, 0), (-1, -1), "TOP")]))
    story.append(card_row)
    story.extend(_section("Executive summary", styles))
    if session.verdicts:
        summary = ", ".join(f"{count} {status.replace('_', ' ')}" for status, count in sorted(status_counts.items()))
        summary_text = f"Verification produced {summary}."
    elif session.candidates:
        summary_text = f"{len(session.candidates)} candidate module(s) were identified; verification produced no verdicts."
    elif open_services:
        if app_fingerprints:
            app_names = ", ".join(dict.fromkeys(clue.value for _, _, clue in app_fingerprints))
            summary_text = (
                f"Detected web application(s): {app_names}. No matching Metasploit candidates "
                "were identified, so no application-specific vulnerability checks ran. "
                "This is not a clean bill of health."
            )
        else:
            summary_text = "Open services were discovered, but no candidate modules met the configured matching criteria."
    elif targets:
        summary_text = "No open services were identified. Review host reachability and scan coverage below."
    else:
        summary_text = "No host records were returned for this run."
    story.append(Paragraph(_text(summary_text), styles["Callout"]))
    if session.errors:
        story.append(Spacer(1, 3 * mm))
        story.append(Paragraph(
            f"This run recorded {len(session.errors)} error(s). See Run notes for details.",
            styles["BodySmall"],
        ))

    story.extend(_section("Scan scope and coverage", styles))
    coverage_rows = [
        [_paragraph("Setting", styles["CellWhite"]), _paragraph("Value", styles["CellWhite"])],
        [_paragraph("Nmap profile", styles["Cell"]), _paragraph(session.scan_profile, styles["Cell"])],
        [_paragraph("Port scope", styles["Cell"]), _paragraph(session.scan_scope, styles["Cell"])],
        [
            _paragraph("Targeted vulnerability checks", styles["Cell"]),
            _paragraph("Enabled" if session.vulnerability_checks_enabled else "Not requested", styles["Cell"]),
        ],
    ]
    story.append(_table(coverage_rows, [58 * mm, 224 * mm]))
    story.extend(_section("Vulnerability intelligence (not confirmation)", styles))
    vulnerability_rows = [[
        _paragraph("CVE", styles["CellWhite"]),
        _paragraph("Target / service", styles["CellWhite"]),
        _paragraph("Applicability", styles["CellWhite"]),
        _paragraph("Local module availability", styles["CellWhite"]),
        _paragraph("Evidence", styles["CellWhite"]),
    ]]
    for finding in session.vulnerability_findings[:40]:
        modules = finding.get("local_msf_modules") or []
        evidence = list(finding.get("evidence") or [])
        sources = finding.get("evidence_sources") or []
        if sources:
            evidence.append("Sources: " + ", ".join(map(str, sources)))
        vulnerability_rows.append([
            _paragraph(_bounded_text(finding.get("cve_id", ""), 80), styles["Cell"]),
            _paragraph(_bounded_text(finding.get("target", ""), 120), styles["Cell"]),
            _paragraph(_bounded_text(finding.get("status", "unknown"), 80), styles["Cell"]),
            _paragraph(_bounded_text(", ".join(map(str, modules[:5])) or "No local match", 300), styles["Cell"]),
            _paragraph(_bounded_text("; ".join(map(str, evidence)), 500), styles["Cell"]),
        ])
    if len(session.vulnerability_findings) > 40:
        vulnerability_rows.append([
            _paragraph(f"{len(session.vulnerability_findings) - 40} additional finding(s) are in the JSON report.", styles["Cell"]),
            *[_paragraph("—", styles["Cell"])] * 4,
        ])
    if len(vulnerability_rows) == 1:
        vulnerability_rows.append([
            _paragraph("No CVE/service applicability records were produced.", styles["Cell"]),
            *[_paragraph("—", styles["Cell"])] * 4,
        ])
    story.append(_table(vulnerability_rows, [35 * mm, 44 * mm, 42 * mm, 76 * mm, 85 * mm]))
    relevant_events = [
        event for event in session.scan_events
        if any(token in event.lower() for token in (
            "nmap pass", "deep-probing", "clue follow-up", "targeted vulnerability",
            "timed out", "skipped", "could not run", "invalid or incomplete xml",
            "metasploit verification",
        ))
    ]
    if relevant_events:
        event_rows = [[
            _paragraph("Scan event", styles["CellWhite"]),
        ]]
        event_rows.extend([[_paragraph(event, styles["Cell"])] for event in relevant_events[:150]])
        if len(relevant_events) > 150:
            event_rows.append([_paragraph(
                f"{len(relevant_events) - 150} additional scan events are available in the JSON report.",
                styles["Cell"],
            )])
        story.append(_table(event_rows, [282 * mm]))
    elif not session.scan_events:
        story.append(Paragraph("No Nmap stage events were recorded.", styles["BodySmall"]))

    story.extend(_section("Host and service inventory", styles))
    host_rows: list[list[Any]] = [[_paragraph(x, styles["CellWhite"]) for x in
                                  ("Host", "Reachability", "OS", "Open services", "Other discovered ports")]]
    for host in targets:
        host_open = [svc for svc in host.ports.values() if svc.state == "open"]
        host_other = [svc for svc in host.ports.values() if svc.state != "open"]
        reach = {
            "up": "Responded",
            "down": "Nmap reports down",
            "no_response": "No discovery response",
        }.get(host.reachability, host.reachability)
        open_text = "\n".join(
            f"{svc.port}/{svc.protocol}  {svc.service_name or svc.family.value}"
            + (f" — {' '.join(x for x in (svc.product, svc.version) if x)}" if svc.product or svc.version else "")
            for svc in sorted(host_open, key=lambda item: (item.port, item.protocol))
        ) or "No open services identified"
        other_text = ", ".join(
            f"{svc.port}/{svc.protocol} {svc.state}"
            for svc in sorted(host_other, key=lambda item: (item.port, item.protocol))
        ) or "—"
        host_rows.append([
            _paragraph(host.ip + (f"\n{host.hostname}" if host.hostname else ""), styles["Cell"]),
            _paragraph(reach, styles["Cell"]),
            _paragraph(f"{host.os_name} ({host.os_accuracy}%)" if host.os_name else "Not identified", styles["Cell"]),
            _paragraph(open_text, styles["Cell"]),
            _paragraph(other_text, styles["Cell"]),
        ])
    if len(host_rows) == 1:
        host_rows.append([_paragraph("No target data", styles["Cell"])] +
                         [_paragraph("—", styles["Cell"])] * 4)
    story.append(_table(host_rows, [37 * mm, 38 * mm, 45 * mm, 91 * mm, 48 * mm]))

    if app_fingerprints:
        story.extend(_section("Web application fingerprints", styles))
        app_rows = [[_paragraph(x, styles["CellWhite"]) for x in
                     ("Target", "Application", "Version", "Observed settings")]]
        for ip, port, clue in app_fingerprints:
            version = str(clue.metadata.get("version") or "Not identified")
            settings = [
                setting.value
                for host, svc in open_services
                if host.ip == ip and svc.port == port
                for setting in svc.clues
                if setting.kind == "web_app_setting"
                and setting.metadata.get("application") == clue.value
            ]
            app_rows.append([
                _paragraph(f"{ip}:{port}", styles["Cell"]),
                _paragraph(clue.value, styles["Cell"]),
                _paragraph(version, styles["Cell"]),
                _paragraph(", ".join(dict.fromkeys(settings)) or "—", styles["Cell"]),
            ])
        story.append(_table(app_rows, [50 * mm, 55 * mm, 40 * mm, 95 * mm]))

    story.extend(_section("Exploit candidates", styles))
    if session.candidates:
        rows = [[_paragraph(x, styles["CellWhite"]) for x in
                 ("Target", "Score", "Module", "Rank / category / scope", "Evidence and match basis")]]
        for cand in sorted(session.candidates, key=lambda item: item.score, reverse=True):
            evidence = list(cand.reasons)
            if cand.matched_cves:
                evidence.append("Target CVEs matched: " + ", ".join(cand.matched_cves[:20]))
            if cand.module_cves:
                evidence.append("Module CVE references: " + ", ".join(cand.module_cves[:20]))
                if len(cand.module_cves) > 20:
                    evidence.append(f"... {len(cand.module_cves) - 20} additional CVE references")
            evidence += [f"Product: {cand.matched_product} {cand.matched_version}".strip()]
            rows.append([
                _paragraph(f"{cand.target_ip}:{cand.port}/{cand.protocol}", styles["Cell"]),
                _paragraph(f"{cand.score:.1f}", styles["Cell"]),
                _paragraph(cand.module, styles["Cell"]),
                _paragraph(
                    f"{cand.module_rank} / {cand.module_type} / {cand.module_scope}",
                    styles["Cell"],
                ),
                _paragraph(_bounded_text("\n".join(item for item in evidence if item), 1200), styles["Cell"]),
            ])
        story.append(_table(rows, [43 * mm, 17 * mm, 77 * mm, 38 * mm, 84 * mm]))
    else:
        story.append(Paragraph("No candidate modules were produced.", styles["BodySmall"]))

    story.extend(_section("Verification results", styles))
    if session.verdicts:
        rows = [[_paragraph(x, styles["CellWhite"]) for x in
                 ("Target / module", "Status", "Confidence", "Method", "Analyst summary", "Evidence")]]
        for verdict in session.verdicts:
            cand = verdict.candidate
            status = verdict.status.value if hasattr(verdict.status, "value") else str(verdict.status)
            status_color = GREEN if "vulnerable" in status else RED if status == "not_vulnerable" else AMBER
            verdict_style = ParagraphStyle(
                name=f"Verdict{len(rows)}", parent=styles["Cell"],
                textColor=status_color, fontName="Helvetica-Bold",
            )
            rows.append([
                _paragraph(f"{cand.target_ip}:{cand.port}/{cand.protocol}\n{cand.module}", styles["Cell"]),
                _paragraph(status.replace("_", " "), verdict_style),
                _paragraph(str(getattr(verdict.confidence, "value", verdict.confidence)), styles["Cell"]),
                _paragraph(_bounded_text(verdict.method, 120), styles["Cell"]),
                _paragraph(_bounded_text(verdict.summary, 500), styles["Cell"]),
                _paragraph("\n".join(_bounded_text(item, 300) for item in verdict.evidence[:10]), styles["Cell"]),
            ])
        story.append(_table(rows, [45 * mm, 24 * mm, 22 * mm, 30 * mm, 75 * mm, 64 * mm]))
    else:
        story.append(Paragraph("No verification verdicts were produced.", styles["BodySmall"]))

    if session.exploit_results:
        story.extend(_section("Authorized execution results", styles))
        rows = [[_paragraph(x, styles["CellWhite"]) for x in ("Target", "Module", "Result details")]]
        for result in session.exploit_results:
            rows.append([
                _paragraph(f"{result.get('target_ip', '—')}:{result.get('port', '—')}", styles["Cell"]),
                _paragraph(result.get("module", "—"), styles["Cell"]),
                _paragraph("\n".join(f"{key}: {value}" for key, value in result.items()), styles["Cell"]),
            ])
        story.append(_table(rows, [43 * mm, 68 * mm, 154 * mm]))

    story.extend(_section("Run notes", styles))
    notes = list(session.errors)
    if not notes:
        notes = ["No run errors were recorded."]
    notes.extend([
        f"Run mode: {'dry run' if session.dry_run else 'assessment'}.",
        "Discovery results reflect the ports and probes selected for this run; lack of a finding does not prove a host or service is secure.",
    ])
    for note in notes:
        story.append(Paragraph(f"• {_text(note)}", styles["BodySmall"]))
        story.append(Spacer(1, 1.5 * mm))

    def draw(canvas: Any, document: Any) -> None:
        _draw_page(canvas, document, session.run_id)

    doc.build(story, onFirstPage=draw, onLaterPages=draw)
    return output
