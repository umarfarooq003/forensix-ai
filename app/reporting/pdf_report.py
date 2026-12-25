"""PDF incident report generation with ReportLab.

Produces an 18-section DFIR report suitable for a SOC handover or a portfolio
demonstration.  Nothing is invented: every section renders values taken from the
report payload, and empty sections say so explicitly.
"""
from __future__ import annotations

from datetime import datetime
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence

from app.config import settings
from app.utils.logging import get_logger

logger = get_logger(__name__)

SEVERITY_COLOURS = {
    "critical": "#8B0000",
    "high": "#C1440E",
    "medium": "#B8860B",
    "low": "#2F6F4F",
    "informational": "#43566B",
}


def reportlab_available() -> bool:
    """True when ReportLab can be imported."""
    try:
        import reportlab  # type: ignore  # noqa: F401

        return True
    except Exception:  # pragma: no cover
        return False


def _escape(text: Any, limit: int = 4000) -> str:
    """Escape text for ReportLab's mini-HTML paragraph markup."""
    value = "" if text is None else str(text)
    value = (value.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;"))
    if len(value) > limit:
        value = value[:limit] + " [...]"
    return value.replace("\n", "<br/>")


def generate_pdf(
    payload: Dict[str, Any], output_path: Optional[Path] = None
) -> Path:
    """Render the report payload as a PDF and return the file path."""
    if not reportlab_available():
        raise RuntimeError(
            "ReportLab is not installed. Install it with 'pip install reportlab' to "
            "generate PDF reports; JSON and CSV export remain available."
        )

    from reportlab.lib import colors
    from reportlab.lib.enums import TA_JUSTIFY
    from reportlab.lib.pagesizes import A4
    from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
    from reportlab.lib.units import mm
    from reportlab.platypus import (
        KeepTogether, PageBreak, Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle,
    )

    case = payload["case"]
    report_meta = payload["report"]
    case_id = case["case_id"]

    if output_path is None:
        stamp = datetime.now().strftime("%Y%m%d_%H%M%S")
        settings.reports_dir.mkdir(parents=True, exist_ok=True)
        output_path = settings.reports_dir / f"{case_id}_report_{stamp}.pdf"
    output_path = Path(output_path)
    output_path.parent.mkdir(parents=True, exist_ok=True)

    styles = getSampleStyleSheet()
    body = ParagraphStyle("FxBody", parent=styles["BodyText"], fontSize=9,
                          leading=12.5, alignment=TA_JUSTIFY, spaceAfter=5)
    small = ParagraphStyle("FxSmall", parent=body, fontSize=7.6, leading=10)
    h1 = ParagraphStyle("FxH1", parent=styles["Heading1"], fontSize=15, leading=19,
                        textColor=colors.HexColor("#15293D"), spaceBefore=12, spaceAfter=7)
    h2 = ParagraphStyle("FxH2", parent=styles["Heading2"], fontSize=11, leading=14,
                        textColor=colors.HexColor("#1F4068"), spaceBefore=9, spaceAfter=5)
    title_style = ParagraphStyle("FxTitle", parent=styles["Title"], fontSize=19, leading=24,
                                 textColor=colors.HexColor("#15293D"))
    banner = ParagraphStyle("FxBanner", parent=body, fontSize=9.5, leading=13,
                            textColor=colors.HexColor("#8B0000"))

    story: List[Any] = []
    section = [0]

    def heading(text: str) -> None:
        section[0] += 1
        story.append(Paragraph(f"{section[0]}. {_escape(text)}", h1))

    def para(text: str, style=body) -> None:
        story.append(Paragraph(_escape(text), style))

    def bullets(items: Sequence[Any], style=body) -> None:
        if not items:
            story.append(Paragraph("<i>None recorded.</i>", style))
            return
        for item in items:
            story.append(Paragraph(f"&bull;&nbsp; {_escape(item, 1200)}", style))

    def table(rows: List[List[Any]], widths: List[float], font_size: float = 7.4,
              header: bool = True) -> None:
        wrapped: List[List[Any]] = []
        for index, row in enumerate(rows):
            style = small if index or not header else ParagraphStyle(
                "FxTh", parent=small, fontSize=font_size, textColor=colors.white)
            wrapped.append([Paragraph(_escape(cell, 900), style) for cell in row])
        tbl = Table(wrapped, colWidths=widths, repeatRows=1 if header else 0)
        commands = [
            ("GRID", (0, 0), (-1, -1), 0.25, colors.HexColor("#B7C2CC")),
            ("VALIGN", (0, 0), (-1, -1), "TOP"),
            ("LEFTPADDING", (0, 0), (-1, -1), 3),
            ("RIGHTPADDING", (0, 0), (-1, -1), 3),
            ("TOPPADDING", (0, 0), (-1, -1), 2.5),
            ("BOTTOMPADDING", (0, 0), (-1, -1), 2.5),
        ]
        if header:
            commands += [
                ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#1F4068")),
                ("ROWBACKGROUNDS", (0, 1), (-1, -1),
                 [colors.white, colors.HexColor("#F2F5F8")]),
            ]
        tbl.setStyle(TableStyle(commands))
        story.append(tbl)
        story.append(Spacer(1, 4 * mm))

    def _page_furniture(canvas, doc) -> None:
        canvas.saveState()
        canvas.setFont("Helvetica", 7)
        canvas.setFillColor(colors.HexColor("#5A6B7B"))
        canvas.drawString(18 * mm, 10 * mm,
                          f"{report_meta['tool']} - {case_id} - CONFIDENTIAL")
        canvas.drawRightString(192 * mm, 10 * mm, f"Page {doc.page}")
        canvas.setStrokeColor(colors.HexColor("#B7C2CC"))
        canvas.line(18 * mm, 13 * mm, 192 * mm, 13 * mm)
        canvas.restoreState()

    # ---------------------------------------------------------------- cover
    story.append(Spacer(1, 18 * mm))
    story.append(Paragraph(_escape(report_meta["title"]), title_style))
    story.append(Spacer(1, 6 * mm))
    if report_meta.get("contains_synthetic_evidence"):
        para(
            "SYNTHETIC DEMONSTRATION CASE - the evidence in this case was generated for "
            "training and demonstration. It does not describe a real incident and must "
            "not be used for operational decisions.", banner,
        )
        story.append(Spacer(1, 4 * mm))

    assessment = payload["severity_assessment"]
    table([
        ["Field", "Value"],
        ["Case ID", case["case_id"]],
        ["Case title", case["title"]],
        ["Category", case["category"]],
        ["Priority", case["priority"]],
        ["Status", case["status"]],
        ["Lead analyst", case["analyst"]],
        ["Case opened", case["created_at"]],
        ["Report generated", report_meta["generated_at"]],
        ["Report generated by", report_meta["generated_by"]],
        ["Overall severity", str(assessment["severity"]).upper()],
        ["Overall confidence", assessment["confidence"]],
        ["Evidence items", payload["statistics"]["evidence_count"]],
        ["Findings", payload["statistics"]["finding_count"]],
        ["Indicators extracted", payload["statistics"]["ioc_count"]],
        ["ATT&CK techniques mapped", payload["statistics"]["technique_count"]],
    ], [45 * mm, 129 * mm], header=True)

    para(payload["classification_note"], small)
    story.append(PageBreak())

    # ------------------------------------------------- 1. executive summary
    heading("Executive summary")
    para(payload["executive_summary"])
    if payload.get("ai_investigation"):
        para(
            f"Investigation engine: {payload['ai_investigation']['engine']}"
            + (f" (model {payload['ai_investigation']['model']})"
               if payload["ai_investigation"].get("model") else "")
            + f", completed {payload['ai_investigation']['created_at']}.",
            small,
        )

    # ------------------------------------------------- 2. investigation details
    heading("Investigation details")
    para(case["description"] or "No case description was recorded.")
    table([
        ["Attribute", "Value"],
        ["Case ID", case["case_id"]],
        ["Opened", case["created_at"]],
        ["Last updated", case["updated_at"]],
        ["Closed", case["closed_at"] or "still open"],
        ["Priority", case["priority"]],
        ["Status", case["status"]],
        ["Analyst", case["analyst"]],
    ], [45 * mm, 129 * mm])

    # ------------------------------------------------- 3. scope
    heading("Investigation scope")
    story.append(Paragraph("In scope", h2))
    bullets(payload["scope"]["in_scope"])
    story.append(Paragraph("Out of scope", h2))
    bullets(payload["scope"]["out_of_scope"])
    para(payload["scope"]["authorisation_note"], small)

    # ------------------------------------------------- 4. evidence inventory
    heading("Evidence inventory")
    inventory = payload["evidence_inventory"]
    if inventory:
        table(
            [["Evidence ID", "Filename", "Type", "Size (bytes)", "Status", "Collected by",
              "Uploaded (UTC)"]]
            + [[e["evidence_id"], e["filename"], e["type"], e["size_bytes"], e["status"],
                e["collected_by"], e["uploaded_at"]] for e in inventory],
            [26 * mm, 38 * mm, 22 * mm, 20 * mm, 20 * mm, 22 * mm, 26 * mm],
        )
        failed = [e for e in inventory if e["status"] in {"parse_failed", "unsupported"}]
        if failed:
            story.append(Paragraph("Evidence that could not be parsed", h2))
            bullets([f"{e['evidence_id']} ({e['filename']}): "
                     f"{e['parse_error'] or 'reason not recorded'}" for e in failed])
    else:
        para("No evidence has been registered to this case.")

    # ------------------------------------------------- 5. integrity
    heading("Evidence integrity")
    para(payload["integrity"]["note"], small)
    if payload["integrity"]["hashes"]:
        table(
            [["Evidence ID", "SHA-256 (integrity hash of record)", "MD5 (identification only)"]]
            + [[h["evidence_id"], h["sha256"], h["md5"]]
               for h in payload["integrity"]["hashes"]],
            [26 * mm, 96 * mm, 52 * mm],
        )
        verification_rows = [["Evidence ID", "Stage", "Algorithm", "Matches baseline",
                              "Recorded (UTC)"]]
        for item in payload["integrity"]["hashes"]:
            for check in item["verifications"]:
                verification_rows.append([
                    item["evidence_id"], check["stage"], check["algorithm"],
                    "yes" if check["matches_baseline"] else
                    ("no" if check["matches_baseline"] is False else "not compared"),
                    check["recorded_at"],
                ])
        if len(verification_rows) > 1:
            story.append(Paragraph("Integrity verification log", h2))
            table(verification_rows, [26 * mm, 32 * mm, 24 * mm, 32 * mm, 60 * mm])
    else:
        para("No hashes recorded.")

    # ------------------------------------------------- 6. methodology
    heading("Analysis methodology")
    bullets(payload["methodology"])

    # ------------------------------------------------- 7. findings
    heading("Findings")
    findings = payload["findings"]
    if findings:
        breakdown = payload["statistics"]["severity_breakdown"]
        table(
            [["Severity", "Count"]]
            + [[level, breakdown.get(level, 0)] for level in
               ("critical", "high", "medium", "low", "informational")],
            [45 * mm, 129 * mm],
        )
        significant = [f for f in findings if f["indicator_category"] != "informational"]
        story.append(Paragraph(
            f"Detailed findings ({len(significant)} of {len(findings)} are above "
            "informational level)", h2))
        for finding in sorted(significant, key=lambda f: -f["risk_score"])[:40]:
            colour = SEVERITY_COLOURS.get(finding["severity"], "#43566B")
            block = [
                Paragraph(
                    f"<font color='{colour}'><b>[{finding['severity'].upper()}]</b></font> "
                    f"<b>{_escape(finding['title'], 300)}</b>", body),
                Paragraph(
                    f"<b>Classification:</b> {_escape(finding['classification'])} | "
                    f"<b>Confidence:</b> {_escape(finding['confidence'])} | "
                    f"<b>Risk score:</b> {finding['risk_score']} | "
                    f"<b>Module:</b> {_escape(finding['module'])} | "
                    f"<b>Finding ID:</b> {_escape(finding['finding_id'])}", small),
            ]
            if finding.get("description"):
                block.append(Paragraph(
                    f"<b>Detail:</b> {_escape(finding['description'], 1200)}", small))
            block.append(Paragraph(
                f"<b>Why this was flagged:</b> "
                f"{_escape(finding['detection_reason'], 1600)}", small))
            context_bits = [
                f"evidence {finding['evidence_id']}" if finding.get("evidence_id") else "",
                f"reference {finding['evidence_reference']}"
                if finding.get("evidence_reference") else "",
                f"event ID {finding['event_id']}" if finding.get("event_id") else "",
                f"user {finding['username']}" if finding.get("username") else "",
                f"host {finding['hostname']}" if finding.get("hostname") else "",
                f"source IP {finding['source_ip']}" if finding.get("source_ip") else "",
                f"observed {finding['occurred_at']}" if finding.get("occurred_at") else "",
            ]
            context = ", ".join(bit for bit in context_bits if bit)
            if context:
                block.append(Paragraph(f"<b>Evidence reference:</b> {_escape(context)}", small))
            if finding.get("timestamp_uncertain"):
                block.append(Paragraph(
                    "<b>Note:</b> the timestamp for this finding is uncertain.", small))
            block.append(Spacer(1, 2.5 * mm))
            story.append(KeepTogether(block))
    else:
        para("No findings were produced from the evidence supplied.")

    # ------------------------------------------------- 8. alerts
    heading("Correlated alerts")
    alerts = payload["alerts"]
    if alerts:
        for alert in alerts:
            colour = SEVERITY_COLOURS.get(alert["severity"], "#43566B")
            story.append(KeepTogether([
                Paragraph(
                    f"<font color='{colour}'><b>[{alert['severity'].upper()}]</b></font> "
                    f"<b>{_escape(alert['title'])}</b> "
                    f"(risk {alert['risk_score']}, confidence {alert['confidence']})", body),
                Paragraph(_escape(alert["description"], 2000), small),
                Paragraph(f"<b>Rationale:</b> {_escape(alert['rationale'], 1200)}", small),
                Spacer(1, 2.5 * mm),
            ]))
    else:
        para("No alerts were raised above the informational threshold.")

    # ------------------------------------------------- 9. IOCs
    heading("Indicators of compromise")
    iocs = payload["iocs"]
    if iocs:
        para(
            "Indicators marked 'non-public' are private, loopback, reserved or "
            "documentation addresses. They are excluded from external reputation lookups "
            "so internal topology is never disclosed.", small,
        )
        table(
            [["Type", "Value", "Count", "Scope", "Confidence", "First seen", "Last seen",
              "Source"]]
            + [[i["ioc_type"], i["value"], i["occurrences"],
                "public" if i["is_public"] else "non-public", i["confidence"],
                i["first_seen"] or "unknown", i["last_seen"] or "unknown",
                i["source_evidence"] or "unknown"] for i in iocs[:120]],
            [17 * mm, 46 * mm, 11 * mm, 18 * mm, 18 * mm, 22 * mm, 22 * mm, 20 * mm],
        )
        enriched = [i for i in iocs if i.get("enrichment")]
        if enriched:
            story.append(Paragraph("External enrichment results", h2))
            table(
                [["Indicator", "Provider", "Result", "Looked up (UTC)"]]
                + [[i["value"], (i["enrichment"] or {}).get("provider", "unknown"),
                    str((i["enrichment"] or {}).get("message", ""))[:160],
                    (i["enrichment"] or {}).get("looked_up_at", "unknown")]
                   for i in enriched[:40]],
                [48 * mm, 24 * mm, 70 * mm, 32 * mm],
            )
    else:
        para("No indicators were extracted from the evidence supplied.")

    # ------------------------------------------------- 10. MITRE
    heading("MITRE ATT&CK mapping")
    mappings = payload["mitre_mappings"]
    dataset = payload["mitre_dataset"]
    para(
        f"Techniques were resolved against the local reference dataset "
        f"({dataset.get('technique_count', 0)} techniques, version "
        f"{dataset.get('dataset_version', 'unknown')}). A technique is only listed when "
        "the finding text or indicator category supports it; no mapping is forced.", small,
    )
    if mappings:
        by_tactic: Dict[str, List[str]] = {}
        for mapping in mappings:
            for tactic in str(mapping["tactic"]).split(", "):
                label = f"{mapping['technique_id']} - {mapping['technique_name']}"
                bucket = by_tactic.setdefault(tactic, [])
                if label not in bucket:
                    bucket.append(label)
        table(
            [["Tactic", "Techniques"]]
            + [[tactic, "; ".join(items)] for tactic, items in sorted(by_tactic.items())],
            [42 * mm, 132 * mm],
        )
        story.append(Paragraph("Mapping justifications", h2))
        seen: set = set()
        rows = [["Technique", "Confidence", "Why this mapping applies", "Supporting evidence"]]
        for mapping in mappings:
            key = (mapping["technique_id"], mapping["supporting_evidence"])
            if key in seen:
                continue
            seen.add(key)
            rows.append([
                f"{mapping['technique_id']} {mapping['technique_name']}",
                mapping["confidence"],
                mapping["rationale"][:520],
                mapping["supporting_evidence"] or "see findings section",
            ])
        table(rows, [34 * mm, 18 * mm, 86 * mm, 36 * mm])
    else:
        para("No technique mapping was supported by the evidence.")

    # ------------------------------------------------- 11. timeline
    heading("Incident timeline")
    summary = payload["timeline_summary"]
    para(
        f"{summary['total_events']} event(s) were reconstructed. "
        f"{summary['events_with_timestamp']} carry a parsed timestamp and "
        f"{summary['events_with_uncertain_timestamp']} are uncertain. "
        f"First event: {summary['first_event'] or 'unknown'}. "
        f"Last event: {summary['last_event'] or 'unknown'}. "
        "Timestamps are normalised to UTC; the original value from each source is kept in "
        "the JSON and CSV exports.",
    )
    timeline = payload["timeline"]
    if timeline:
        table(
            [["Time (UTC)", "Type", "Severity", "Source", "Description", "Reference"]]
            + [[e["occurred_at"] or "time unknown", e["event_type"], e["severity"],
                e["source"], e["description"], e["raw_reference"] or ""]
               for e in timeline[:150]],
            [28 * mm, 24 * mm, 17 * mm, 24 * mm, 62 * mm, 19 * mm],
        )
        if len(timeline) > 150:
            para(f"{len(timeline) - 150} further event(s) are in the CSV and JSON exports.",
                 small)
        sequences = payload["correlated_sequences"]
        if sequences:
            story.append(Paragraph("Correlated sequences", h2))
            bullets([
                f"{s['pattern']} - {s['explanation']} (events {s['gap_seconds']} seconds "
                "apart)" for s in sequences[:12]
            ])
        gaps = payload["evidence_gaps"]
        if gaps:
            story.append(Paragraph("Periods with no recorded activity", h2))
            bullets([f"{g['from']} to {g['to']} ({g['gap_minutes']} minutes): {g['note']}"
                     for g in gaps[:10]])
    else:
        para("No timeline events were produced.")

    # ------------------------------------------------- 12. severity
    heading("Severity and risk assessment")
    para(assessment.get("explanation", ""))
    table([
        ["Attribute", "Value"],
        ["Overall severity", str(assessment["severity"]).upper()],
        ["Overall confidence", assessment["confidence"]],
        ["Impact score (0-100)", assessment["impact_score"]],
        ["Risk score (impact x confidence)", assessment["risk_score"]],
        ["Finding classification", assessment["finding_class"]],
    ], [60 * mm, 114 * mm])
    if assessment.get("reasons"):
        story.append(Paragraph("Contributing factors", h2))
        bullets(assessment["reasons"])

    # ------------------------------------------------- 13. hypotheses
    heading("Investigation hypotheses")
    para(
        "The statements below are hypotheses, not findings. Each one lists what would "
        "confirm it, what would refute it, and which evidence is missing.", small,
    )
    hypotheses = payload["hypotheses"]
    if hypotheses:
        for index, item in enumerate(hypotheses, start=1):
            story.append(KeepTogether([
                Paragraph(f"<b>Hypothesis {index}:</b> {_escape(item['hypothesis'])}", body),
                Paragraph(f"<b>Supporting evidence:</b> "
                          f"{_escape(item.get('supporting_evidence'))}", small),
                Paragraph(f"<b>Would confirm:</b> {_escape(item.get('would_confirm'))}", small),
                Paragraph(f"<b>Would refute:</b> {_escape(item.get('would_refute'))}", small),
                Paragraph(f"<b>Evidence gaps:</b> "
                          f"{_escape('; '.join(item.get('evidence_gaps', [])))}", small),
                Spacer(1, 2.5 * mm),
            ]))
    else:
        para("No hypotheses were generated.")

    # ------------------------------------------------- 14. limitations
    heading("Confidence and limitations")
    bullets(payload["limitations"])

    # ------------------------------------------------- 15. recommendations
    heading("Recommended remediation")
    para(
        "Every action below requires human approval before execution. This platform does "
        "not perform containment, eradication or any change to an affected system.", small,
    )
    recs = payload["recommendations"]
    if recs:
        table(
            [["Priority", "Recommended action", "Rationale", "Approval"]]
            + [[r.get("priority", "medium"), r.get("action", ""), r.get("rationale", ""),
                r.get("requires_approval", "yes")] for r in recs],
            [18 * mm, 66 * mm, 72 * mm, 18 * mm],
        )
    else:
        para("No recommendations were produced.")

    # ------------------------------------------------- 16. chain of custody
    heading("Chain of custody")
    custody = payload["chain_of_custody"]
    if custody:
        table(
            [["Recorded (UTC)", "Action", "Actor", "Evidence", "Details"]]
            + [[c["recorded_at"], c["action"], c["actor"], c["evidence_id"] or "case-level",
                c["details"] or ""] for c in custody[:120]],
            [30 * mm, 32 * mm, 20 * mm, 26 * mm, 66 * mm],
        )
    else:
        para("No custody records were written.")

    # ------------------------------------------------- 17. notes & agents
    heading("Analyst notes and investigation record")
    notes = payload["analyst_notes"]
    if notes:
        table(
            [["Recorded (UTC)", "Author", "Note"]]
            + [[n["created_at"], n["author"], n["content"]] for n in notes[:40]],
            [30 * mm, 24 * mm, 120 * mm],
        )
    else:
        para("No analyst notes were recorded for this case.")

    ai = payload.get("ai_investigation")
    if ai:
        story.append(Paragraph("Agent execution record", h2))
        table(
            [["Agent", "Engine", "Duration (s)"]]
            + [[name, result.get("engine", "unknown"),
                result.get("duration_seconds", 0)]
               for name, result in ai.get("agent_results", {}).items()],
            [50 * mm, 60 * mm, 64 * mm],
        )

    # ------------------------------------------------- 18. conclusion
    heading("Conclusion")
    para(payload["conclusion"])
    story.append(Spacer(1, 4 * mm))
    para(
        f"Report generated by {report_meta['tool']} at {report_meta['generated_at']} "
        f"for case {case_id}. This document is confidential and intended for the "
        "investigating team.", small,
    )

    document = SimpleDocTemplate(
        str(output_path), pagesize=A4,
        leftMargin=18 * mm, rightMargin=18 * mm, topMargin=16 * mm, bottomMargin=18 * mm,
        title=report_meta["title"], author=report_meta["generated_by"],
        subject=f"DFIR report for {case_id}",
    )
    document.build(story, onFirstPage=_page_furniture, onLaterPages=_page_furniture)
    logger.info("PDF report written to %s", output_path)
    return output_path
