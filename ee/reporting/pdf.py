"""Pure-Python ReportLab PDF renderer for Enterprise Edition white-label reports."""

from __future__ import annotations

import io
import re
from typing import Any, Optional
from xml.sax.saxutils import escape as _xml_escape

from reportlab.lib import colors
from reportlab.lib.pagesizes import letter
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.lib.units import inch
from reportlab.platypus import (
    Image as RLImage,
    PageBreak,
    Paragraph,
    SimpleDocTemplate,
    Spacer,
    Table,
    TableStyle,
)

from ee.reporting.branding import (
    TLP_COLORS,
    BrandingConfig,
    extract_deliverable_sections,
    load_branding,
    resolve_logo_png,
)

__all__ = ["render_pdf"]


_SHA256_RE = re.compile(r"^[0-9a-fA-F]{64}$")
_COLON_WORD_BREAK_RE = re.compile(r"\b(HAS_[A-Z_]+):(?=[A-Za-z_])")
_TIGHT_COMMA_BREAK_RE = re.compile(r",(?=[A-Za-z])")


def _p(text: Any, style: ParagraphStyle, max_len: int = 500) -> Paragraph:
    raw = str(text if text is not None else "")[:max_len]
    return Paragraph(_xml_escape(raw), style)


def _format_cell_paragraph(text: Any, style: ParagraphStyle, max_len: int = 360) -> Paragraph:
    """Format table cell text safely with clean SHA-256 and semantic wrapping."""
    raw = str(text if text is not None else "")
    stripped = raw.strip()
    if _SHA256_RE.match(stripped):
        return Paragraph(f"{_xml_escape(stripped[:32])}<br/>{_xml_escape(stripped[32:])}", style)
    escaped = _xml_escape(raw[:max_len])
    escaped = _COLON_WORD_BREAK_RE.sub(lambda m: f"{m.group(1)}:\u200b", escaped)
    escaped = _TIGHT_COMMA_BREAK_RE.sub(",\u200b", escaped)
    return Paragraph(escaped, style)


def _styled_table(
    headers: list[str],
    rows: list[list[Any]],
    col_widths: list[float],
    *,
    header_bg: colors.Color,
    cell_style: ParagraphStyle,
    header_style: ParagraphStyle,
) -> Table:
    data = [[_p(h, header_style, 80) for h in headers]]
    for row in rows:
        data.append([
            cell if isinstance(cell, Paragraph) else _format_cell_paragraph(cell, cell_style, 360)
            for cell in row
        ])
    tbl = Table(data, colWidths=col_widths, repeatRows=1)
    tbl.setStyle(
        TableStyle([
            ("BACKGROUND", (0, 0), (-1, 0), header_bg),
            ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
            ("VALIGN", (0, 0), (-1, -1), "TOP"),
            ("GRID", (0, 0), (-1, -1), 0.4, colors.HexColor("#CBD5E1")),
            ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.white, colors.HexColor("#F8FAFC")]),
            ("LEFTPADDING", (0, 0), (-1, -1), 5),
            ("RIGHTPADDING", (0, 0), (-1, -1), 5),
            ("TOPPADDING", (0, 0), (-1, -1), 4),
            ("BOTTOMPADDING", (0, 0), (-1, -1), 4),
        ])
    )
    return tbl


def render_pdf(
    dossier: dict[str, Any],
    branding: Optional[BrandingConfig | dict[str, Any] | str] = None,
    *,
    redact_pii: bool = False,
) -> bytes:
    """Render an evidence-cited, branded consultancy PDF report."""
    cfg = load_branding(branding)
    logo_info = resolve_logo_png(cfg)
    data = extract_deliverable_sections(dossier, cfg, redact_pii=redact_pii)

    primary = colors.HexColor(cfg.primary_color)
    accent = colors.HexColor(cfg.accent_color)
    tlp_bg = colors.HexColor(TLP_COLORS.get(cfg.tlp, "#B45309"))

    styles = getSampleStyleSheet()
    title_style = ParagraphStyle(
        "EETitle",
        parent=styles["Title"],
        fontSize=20,
        leading=24,
        textColor=primary,
        spaceAfter=6,
    )
    subtitle_style = ParagraphStyle(
        "EESubtitle",
        parent=styles["Normal"],
        fontSize=10,
        leading=14,
        textColor=colors.HexColor("#475569"),
        spaceAfter=10,
    )
    h1_style = ParagraphStyle(
        "EEH1",
        parent=styles["Heading1"],
        fontSize=13,
        leading=17,
        textColor=primary,
        spaceBefore=12,
        spaceAfter=6,
    )
    h2_style = ParagraphStyle(
        "EEH2",
        parent=styles["Heading2"],
        fontSize=10.5,
        leading=14,
        textColor=accent,
        spaceBefore=8,
        spaceAfter=4,
    )
    body_style = ParagraphStyle(
        "EEBody",
        parent=styles["Normal"],
        fontSize=9,
        leading=12.5,
        textColor=colors.HexColor("#0F172A"),
    )
    cell_style = ParagraphStyle(
        "EECell",
        parent=styles["Normal"],
        fontSize=7.5,
        leading=9.8,
        textColor=colors.HexColor("#0F172A"),
    )
    header_cell_style = ParagraphStyle(
        "EEHeaderCell",
        parent=styles["Normal"],
        fontSize=7.5,
        leading=9.8,
        textColor=colors.white,
    )

    buf = io.BytesIO()
    doc = SimpleDocTemplate(
        buf,
        pagesize=letter,
        leftMargin=0.6 * inch,
        rightMargin=0.6 * inch,
        topMargin=0.75 * inch,
        bottomMargin=0.65 * inch,
        title=f"{cfg.report_title} ({data['target_id']})",
        author=cfg.agency_name,
    )

    tlp_text = cfg.tlp
    footer_text = cfg.confidentiality_footer
    eng_label = data["roe"]["engagement_id"] or data["target_id"]

    def _draw_chrome(canvas, doc_obj) -> None:
        canvas.saveState()
        width, height = letter
        # Top TLP strip
        canvas.setFillColor(tlp_bg)
        canvas.rect(0.6 * inch, height - 0.45 * inch, width - 1.2 * inch, 0.22 * inch, stroke=0, fill=1)
        canvas.setFillColor(colors.white)
        canvas.setFont("Helvetica-Bold", 8.5)
        canvas.drawString(0.7 * inch, height - 0.38 * inch, tlp_text)
        canvas.setFont("Helvetica", 8)
        canvas.drawRightString(width - 0.7 * inch, height - 0.38 * inch, f"{cfg.agency_name[:40]} | {eng_label[:40]}")
        # Footer
        canvas.setStrokeColor(colors.HexColor("#CBD5E1"))
        canvas.line(0.6 * inch, 0.48 * inch, width - 0.6 * inch, 0.48 * inch)
        canvas.setFillColor(colors.HexColor("#475569"))
        canvas.setFont("Helvetica", 7.5)
        canvas.drawString(0.6 * inch, 0.33 * inch, footer_text[:95])
        canvas.drawRightString(width - 0.6 * inch, 0.33 * inch, f"Page {doc_obj.page}")
        canvas.restoreState()

    story: list[Any] = []
    usable_w = letter[0] - 1.2 * inch

    # ── Cover Page ──────────────────────────────────────────────────────
    if logo_info is not None:
        logo_png, (lw, lh) = logo_info
        target_w = min(2.0 * inch, usable_w * 0.4)
        scale = target_w / max(1, lw)
        rl_logo = RLImage(io.BytesIO(logo_png), width=target_w, height=max(0.3 * inch, min(1.1 * inch, lh * scale)))
        rl_logo.hAlign = "LEFT"
        story.append(rl_logo)
        story.append(Spacer(1, 0.14 * inch))

    story.append(_p(cfg.agency_name, h2_style))
    story.append(_p(cfg.report_title, title_style))
    redacted_note = " | PII REDACTED FOR EXTERNAL SHARING" if data["redacted"] else ""
    if data["delivery_status"]:
        redacted_note += f" | Delivery status {data['delivery_status'].upper()}"
    story.append(_p(f"{cfg.tlp} | Case {data['target_id']} | Generated {data['generated_at']}{redacted_note}", subtitle_style))
    if data["redacted"]:
        story.append(_p(
            "Privacy notice: Automated PII redaction is best-effort and requires human review before external release.",
            body_style,
        ))

    meta_rows = [
        ["Client", cfg.client_name, "Assessor / Consultancy", f"{cfg.assessor_name} ({cfg.agency_name})"],
        ["Engagement ID", data["roe"]["engagement_id"] or "n/a", "SOW Reference", cfg.sow_reference or data["roe"]["sow_reference_sha256"]],
        ["Target Case ID", data["target_id"], "Classification", cfg.tlp],
    ]
    story.append(_styled_table(
        ["Engagement Field", "Value", "Engagement Field", "Value"],
        meta_rows,
        [usable_w * 0.2, usable_w * 0.3, usable_w * 0.2, usable_w * 0.3],
        header_bg=primary,
        cell_style=cell_style,
        header_style=header_cell_style,
    ))
    story.append(Spacer(1, 0.16 * inch))

    # RoE Attestation Box
    story.append(_p("Rules of Engagement (RoE) Attestation", h2_style))
    roe = data["roe"]
    roe_status_label = "SIGNED ROE ATTACHED" if roe["attached"] else "NO SIGNED ROE ENVELOPE (UNATTESTED)"
    roe_rows = [
        ["Attestation Status", roe_status_label, "RoE Envelope ID", roe["roe_id"]],
        ["Approved By", roe["approved_by"], "Signer Key ID", roe["signer_key_id"]],
        ["Operational Profile", f"{roe['profile']} (cap: {roe['profile_cap']})", "Allowed Domains", roe["allow_domains"]],
        ["Valid Window (UTC)", f"{roe['valid_from']} -> {roe['valid_until']}", "SOW SHA-256", roe["sow_reference_sha256"]],
    ]
    story.append(_styled_table(
        ["Control", "Detail", "Control", "Detail"],
        roe_rows,
        [usable_w * 0.2, usable_w * 0.3, usable_w * 0.2, usable_w * 0.3],
        header_bg=accent,
        cell_style=cell_style,
        header_style=header_cell_style,
    ))
    story.append(PageBreak())

    # ── 1. Executive Risk Scorecard ─────────────────────────────────────
    story.append(_p("1. Executive Risk Scorecard", h1_style))
    sc = data["scorecard"]
    score_rows = [
        ["Highest Severity", sc["highest_severity"], "Peak Correlated Risk Score", f"{sc['max_risk_score']}/10.0"],
        ["Correlated Attack-Path Findings", str(sc["correlated_finding_count"]), "Vulnerability Entities", str(sc["vulnerability_count"])],
        ["Resolved Entities", str(sc["entity_count"]), "Evidence Artifacts (SHA-256)", str(sc["artifact_count"])],
        ["Confirmed / Corroborated Claims", f"{sc['confirmed_count']} / {sc['corroborated_count']}", "Single-Source / Contradicted", f"{sc['single_source_count']} / {sc['contradiction_count']}"],
    ]
    story.append(_styled_table(
        ["Metric", "Value", "Metric", "Value"],
        score_rows,
        [usable_w * 0.28, usable_w * 0.22, usable_w * 0.28, usable_w * 0.22],
        header_bg=primary,
        cell_style=cell_style,
        header_style=header_cell_style,
    ))

    # ── 2. Top Correlated Attack-Path Findings ──────────────────────────
    story.append(_p("2. Top Correlated Attack-Path Findings", h1_style))
    if data["findings"]:
        finding_rows = [
            [
                f.get("rule_id", ""),
                f.get("title", ""),
                f"{str(f.get('severity', '')).upper()} ({f.get('risk_score', '')})",
                f.get("epistemic_status", ""),
                f"{f.get('evidence_summary', '')} — Remediation: {f.get('remediation', '')}",
                ", ".join(f.get("cited_artifact_ids") or []) or "n/a",
            ]
            for f in data["findings"]
        ]
        story.append(_styled_table(
            ["Rule", "Title", "Severity / Risk", "Status", "Attack Summary & Remediation", "Cited Artifacts"],
            finding_rows,
            [usable_w * 0.19, usable_w * 0.16, usable_w * 0.12, usable_w * 0.13, usable_w * 0.26, usable_w * 0.14],
            header_bg=primary,
            cell_style=cell_style,
            header_style=header_cell_style,
        ))
    else:
        story.append(_p("No deterministic correlation rules fired on this case.", body_style))

    # ── 3. Prioritized CVE / EPSS / KEV Exposure Table ──────────────────
    story.append(_p("3. Prioritized CVE / EPSS / CISA KEV Table", h1_style))
    if data["cve_rows"]:
        cve_table_rows = [
            [
                r["cve"],
                r["severity"],
                r["cvss_v3"],
                r["epss_score"],
                r["cisa_kev"],
                r["due_date"],
                f"{r['targets']} [{r['artifacts']}]",
            ]
            for r in data["cve_rows"]
        ]
        story.append(_styled_table(
            ["CVE / Finding", "Sev", "CVSS", "EPSS", "KEV", "Due Date", "Affected Target [Artifacts]"],
            cve_table_rows,
            [usable_w * 0.18, usable_w * 0.09, usable_w * 0.07, usable_w * 0.08, usable_w * 0.07, usable_w * 0.13, usable_w * 0.38],
            header_bg=accent,
            cell_style=cell_style,
            header_style=header_cell_style,
        ))
    else:
        story.append(_p("No enriched vulnerability/CVE records recorded.", body_style))

    # ── 4. Evidence-Cited Claims & Entities ─────────────────────────────
    story.append(_p("4. Evidence-Cited Claims & Key Entities", h1_style))
    if data["evidence_claims"]:
        claim_rows = [
            [c["entity"], c["predicate"], c["object"], f"{c['status']} ({c['confidence']})", f"[{c['artifacts']}]"]
            for c in data["evidence_claims"]
        ]
        story.append(_styled_table(
            ["Entity", "Predicate", "Object / Value", "Epistemic", "Citations"],
            claim_rows,
            [usable_w * 0.21, usable_w * 0.19, usable_w * 0.22, usable_w * 0.17, usable_w * 0.21],
            header_bg=primary,
            cell_style=cell_style,
            header_style=header_cell_style,
        ))
    else:
        story.append(_p("No evidence claims recorded.", body_style))

    # ── 5. Contradictions & Collection Gaps ─────────────────────────────
    story.append(_p("5. Contradictions & Collection Gaps", h1_style))
    gaps = data["collection_gaps"]
    failed = gaps.get("failed_runs") or []
    hyps = gaps.get("unresolved_hypotheses") or []
    story.append(_p(
        f"Contradictions: {len(data['contradictions'])} | Failed Tool Runs: {len(failed)} | "
        f"Unresolved Hypotheses: {len(hyps)} | Never-Succeeded Tools: {', '.join(gaps.get('tools_that_never_succeeded') or []) or 'none'}",
        body_style,
    ))
    if data["contradictions"]:
        con_rows = [
            [
                c.get("contradiction_id", ""),
                (c.get("subject") or {}).get("value", ""),
                c.get("predicate", ""),
                "resolved" if c.get("resolved") else "UNRESOLVED",
            ]
            for c in data["contradictions"][:20]
        ]
        story.append(_styled_table(
            ["Contradiction ID", "Subject", "Predicate", "State"],
            con_rows,
            [usable_w * 0.22, usable_w * 0.34, usable_w * 0.28, usable_w * 0.16],
            header_bg=primary,
            cell_style=cell_style,
            header_style=header_cell_style,
        ))

    # ── 6. SHA-256 Evidence Appendix ────────────────────────────────────
    story.append(_p("6. Cryptographic SHA-256 Evidence Appendix", h1_style))
    if data["artifacts"]:
        art_rows = [
            [
                a.get("artifact_id", ""),
                a.get("source_tool", ""),
                a.get("timestamp_utc", ""),
                a.get("epistemic_status", ""),
                a.get("raw_output_sha256", ""),
            ]
            for a in data["artifacts"]
        ]
        sha_header = (
            "Raw Output sha256 (redacted per-export reference)"
            if data["redacted"]
            else "Raw Output SHA-256"
        )
        story.append(_styled_table(
            ["Artifact ID", "Tool", "Timestamp (UTC)", "Status", sha_header],
            art_rows,
            [usable_w * 0.17, usable_w * 0.11, usable_w * 0.22, usable_w * 0.17, usable_w * 0.33],
            header_bg=primary,
            cell_style=cell_style,
            header_style=header_cell_style,
        ))
    else:
        story.append(_p("No provenance artifacts recorded.", body_style))

    doc.build(story, onFirstPage=_draw_chrome, onLaterPages=_draw_chrome)
    return buf.getvalue()
