"""Editable native-Word-styled DOCX renderer for Enterprise Edition reports."""

from __future__ import annotations

import io
import re
from typing import Any, Optional

from docx import Document
from docx.oxml import OxmlElement, parse_xml
from docx.oxml.ns import nsdecls
from docx.shared import Inches, Pt, RGBColor

from ee.reporting.branding import (
    BrandingConfig,
    extract_deliverable_sections,
    load_branding,
    resolve_logo_png,
)

__all__ = ["render_docx"]


_SHA256_RE = re.compile(r"^[0-9a-fA-F]{64}$")
_ZEBRA_ROW_HEX = "F8FAFC"


def _rgb(hex_color: str) -> RGBColor:
    cleaned = hex_color.lstrip("#")
    return RGBColor(int(cleaned[0:2], 16), int(cleaned[2:4], 16), int(cleaned[4:6], 16))


def _shade_cell(cell, hex_color: str) -> None:
    tc_pr = cell._tc.get_or_add_tcPr()
    shd = parse_xml(f'<w:shd {nsdecls("w")} w:fill="{hex_color.lstrip("#")}"/>')
    tc_pr.append(shd)


def _set_cell_margins(
    cell,
    *,
    top: int = 80,
    bottom: int = 80,
    left: int = 120,
    right: int = 120,
) -> None:
    tc_pr = cell._tc.get_or_add_tcPr()
    tc_mar = parse_xml(
        f'<w:tcMar {nsdecls("w")}>'
        f'<w:top w:w="{int(top)}" w:type="dxa"/>'
        f'<w:left w:w="{int(left)}" w:type="dxa"/>'
        f'<w:bottom w:w="{int(bottom)}" w:type="dxa"/>'
        f'<w:right w:w="{int(right)}" w:type="dxa"/>'
        "</w:tcMar>"
    )
    tc_pr.append(tc_mar)


def _populate_body_cell(para, raw_text: str) -> None:
    para.paragraph_format.space_before = Pt(0)
    para.paragraph_format.space_after = Pt(0)
    cleaned = raw_text.strip()
    if _SHA256_RE.match(cleaned):
        r1 = para.add_run(cleaned[:32])
        r1.font.name = "Consolas"
        r1.font.size = Pt(8)
        r1.add_break()
        r2 = para.add_run(cleaned[32:])
        r2.font.name = "Consolas"
        r2.font.size = Pt(8)
        return
    run = para.add_run(raw_text)
    run.font.size = Pt(9)


def _mark_header_row(row) -> None:
    tr_pr = row._tr.get_or_add_trPr()
    tr_pr.append(OxmlElement("w:tblHeader"))
    tr_pr.append(OxmlElement("w:cantSplit"))


def _add_native_table(
    doc: Document,
    headers: list[str],
    rows: list[list[Any]],
    *,
    header_hex: str,
) -> None:
    table = doc.add_table(rows=1 + len(rows), cols=len(headers))
    table.style = "Table Grid"
    table.autofit = True

    hdr_row = table.rows[0]
    _mark_header_row(hdr_row)
    for idx, title in enumerate(headers):
        cell = hdr_row.cells[idx]
        _set_cell_margins(cell, top=80, bottom=80, left=120, right=120)
        _shade_cell(cell, header_hex)
        para = cell.paragraphs[0]
        para.paragraph_format.space_before = Pt(0)
        para.paragraph_format.space_after = Pt(0)
        run = para.add_run(str(title))
        run.bold = True
        run.font.color.rgb = RGBColor(255, 255, 255)
        run.font.size = Pt(9)

    for r_idx, row_vals in enumerate(rows, start=1):
        row = table.rows[r_idx]
        tr_pr = row._tr.get_or_add_trPr()
        tr_pr.append(OxmlElement("w:cantSplit"))
        zebra = (r_idx % 2 == 0)
        for c_idx, val in enumerate(row_vals):
            cell = row.cells[c_idx]
            _set_cell_margins(cell, top=80, bottom=80, left=120, right=120)
            if zebra:
                _shade_cell(cell, _ZEBRA_ROW_HEX)
            _populate_body_cell(cell.paragraphs[0], str(val if val is not None else ""))


def render_docx(
    dossier: dict[str, Any],
    branding: Optional[BrandingConfig | dict[str, Any] | str] = None,
    *,
    redact_pii: bool = False,
) -> bytes:
    """Render an editable Word (.docx) consultancy deliverable using native Word styles."""
    cfg = load_branding(branding)
    logo_info = resolve_logo_png(cfg)
    data = extract_deliverable_sections(dossier, cfg, redact_pii=redact_pii)

    doc = Document()
    primary_rgb = _rgb(cfg.primary_color)
    accent_rgb = _rgb(cfg.accent_color)

    normal_style = doc.styles["Normal"]
    normal_style.font.name = "Calibri"
    normal_style.font.size = Pt(10.5)

    for heading_name, color in (("Heading 1", primary_rgb), ("Heading 2", accent_rgb), ("Heading 3", primary_rgb)):
        if heading_name in doc.styles:
            doc.styles[heading_name].font.color.rgb = color

    # Native section header/footer (no floating frames).
    section = doc.sections[0]
    eng_label = data["roe"]["engagement_id"] or data["target_id"]
    section.header.paragraphs[0].text = f"{cfg.tlp} | {cfg.agency_name} | {eng_label}"
    section.footer.paragraphs[0].text = cfg.confidentiality_footer

    # ── Cover Block ─────────────────────────────────────────────────────
    if logo_info is not None:
        logo_png, _dims = logo_info
        doc.add_picture(io.BytesIO(logo_png), width=Inches(1.6))

    p_agency = doc.add_paragraph(style="Heading 2")
    p_agency.add_run(cfg.agency_name)

    p_title = doc.add_paragraph(style="Title")
    p_title.add_run(cfg.report_title)

    redacted_tag = " [PII REDACTED]" if data["redacted"] else ""
    if data["delivery_status"]:
        redacted_tag += f" | Delivery status {data['delivery_status'].upper()}"
    doc.add_paragraph(
        f"{cfg.tlp} — Case: {data['target_id']} | Generated: {data['generated_at']}{redacted_tag}"
    )
    if data["redacted"]:
        doc.add_paragraph(
            "Privacy notice: Automated PII redaction is best-effort and requires human review before external release."
        )

    _add_native_table(
        doc,
        ["Engagement Attribute", "Value"],
        [
            ["Agency / Consultancy", cfg.agency_name],
            ["Client Organization", cfg.client_name],
            ["Assessor", cfg.assessor_name],
            ["Engagement ID", data["roe"]["engagement_id"] or "n/a"],
            ["SOW Reference", cfg.sow_reference or data["roe"]["sow_reference_sha256"]],
            ["Classification", cfg.tlp],
        ],
        header_hex=cfg.primary_color,
    )

    doc.add_heading("Rules of Engagement (RoE) Attestation", level=2)
    roe = data["roe"]
    _add_native_table(
        doc,
        ["RoE Control", "Attested Value"],
        [
            ["Attestation Status", "SIGNED ROE ATTACHED" if roe["attached"] else "NO SIGNED ROE ENVELOPE (UNATTESTED)"],
            ["RoE Envelope ID", roe["roe_id"]],
            ["Approved By", roe["approved_by"]],
            ["Signer Key ID", roe["signer_key_id"]],
            ["Operational Profile", f"{roe['profile']} (cap: {roe['profile_cap']})"],
            ["Allowed Domains", roe["allow_domains"]],
            ["Valid Window (UTC)", f"{roe['valid_from']} -> {roe['valid_until']}"],
            ["SOW Reference SHA-256", roe["sow_reference_sha256"]],
        ],
        header_hex=cfg.accent_color,
    )
    doc.add_page_break()

    # ── 1. Executive Risk Scorecard ─────────────────────────────────────
    doc.add_heading("1. Executive Risk Scorecard", level=1)
    sc = data["scorecard"]
    _add_native_table(
        doc,
        ["Metric", "Value", "Metric", "Value"],
        [
            ["Highest Severity", sc["highest_severity"], "Peak Risk Score", f"{sc['max_risk_score']}/10.0"],
            ["Correlated Findings", sc["correlated_finding_count"], "Vulnerabilities", sc["vulnerability_count"]],
            ["Resolved Entities", sc["entity_count"], "Evidence Artifacts", sc["artifact_count"]],
            ["Confirmed / Corroborated", f"{sc['confirmed_count']} / {sc['corroborated_count']}", "Single-Source / Contradicted", f"{sc['single_source_count']} / {sc['contradiction_count']}"],
        ],
        header_hex=cfg.primary_color,
    )

    # ── 2. Top Correlated Attack-Path Findings ──────────────────────────
    doc.add_heading("2. Top Correlated Attack-Path Findings", level=1)
    if data["findings"]:
        for idx, finding in enumerate(data["findings"], start=1):
            cites = ", ".join(finding.get("cited_artifact_ids") or []) or "n/a"
            doc.add_heading(
                f"2.{idx} [{str(finding.get('severity', '')).upper()} | {finding.get('risk_score', '')}] {finding.get('title', '')}",
                level=2,
            )
            doc.add_paragraph(
                f"Rule: {finding.get('rule_id', '')} | Epistemic Status: {finding.get('epistemic_status', '')} | "
                f"Citations: [{cites}]"
            )
            doc.add_paragraph(f"Evidence Summary: {finding.get('evidence_summary', '')}")
            for step in finding.get("attack_path") or []:
                doc.add_paragraph(str(step), style="List Bullet")
            doc.add_paragraph(f"Remediation: {finding.get('remediation', '')}")
    else:
        doc.add_paragraph("No deterministic correlation rules fired on this case.")

    # ── 3. Prioritized CVE / EPSS / KEV Table ───────────────────────────
    doc.add_heading("3. Prioritized CVE / EPSS / CISA KEV Table", level=1)
    if data["cve_rows"]:
        _add_native_table(
            doc,
            ["CVE / Finding", "Severity", "CVSS v3", "EPSS", "CISA KEV", "Due Date", "Affected Targets [Artifacts]"],
            [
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
            ],
            header_hex=cfg.accent_color,
        )
    else:
        doc.add_paragraph("No enriched vulnerability/CVE records recorded.")

    # ── 4. Evidence-Cited Claims & Entities ─────────────────────────────
    doc.add_heading("4. Evidence-Cited Claims & Key Entities", level=1)
    if data["evidence_claims"]:
        _add_native_table(
            doc,
            ["Entity", "Predicate", "Object / Value", "Epistemic", "Citations"],
            [
                [c["entity"], c["predicate"], c["object"], f"{c['status']} ({c['confidence']})", f"[{c['artifacts']}]"]
                for c in data["evidence_claims"]
            ],
            header_hex=cfg.primary_color,
        )
    else:
        doc.add_paragraph("No evidence claims recorded.")

    # ── 5. Contradictions & Collection Gaps ─────────────────────────────
    doc.add_heading("5. Contradictions & Collection Gaps", level=1)
    gaps = data["collection_gaps"]
    failed = gaps.get("failed_runs") or []
    hyps = gaps.get("unresolved_hypotheses") or []
    doc.add_paragraph(
        f"Contradictions: {len(data['contradictions'])} | Failed Tool Runs: {len(failed)} | "
        f"Unresolved Hypotheses: {len(hyps)} | Never-Succeeded Tools: "
        f"{', '.join(gaps.get('tools_that_never_succeeded') or []) or 'none'}"
    )
    if data["contradictions"]:
        _add_native_table(
            doc,
            ["Contradiction ID", "Subject", "Predicate", "State"],
            [
                [
                    c.get("contradiction_id", ""),
                    (c.get("subject") or {}).get("value", ""),
                    c.get("predicate", ""),
                    "resolved" if c.get("resolved") else "UNRESOLVED",
                ]
                for c in data["contradictions"][:20]
            ],
            header_hex=cfg.primary_color,
        )

    # ── 6. SHA-256 Evidence Appendix ────────────────────────────────────
    doc.add_heading("6. Cryptographic SHA-256 Evidence Appendix", level=1)
    if data["artifacts"]:
        sha_header = (
            "Raw Output sha256 (redacted per-export reference)"
            if data["redacted"]
            else "Raw Output SHA-256"
        )
        _add_native_table(
            doc,
            ["Artifact ID", "Tool", "Timestamp (UTC)", "Status", sha_header],
            [
                [
                    a.get("artifact_id", ""),
                    a.get("source_tool", ""),
                    a.get("timestamp_utc", ""),
                    a.get("epistemic_status", ""),
                    a.get("raw_output_sha256", ""),
                ]
                for a in data["artifacts"]
            ],
            header_hex=cfg.primary_color,
        )
    else:
        doc.add_paragraph("No provenance artifacts recorded.")

    buf = io.BytesIO()
    doc.save(buf)
    return buf.getvalue()
