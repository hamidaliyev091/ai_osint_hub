"""Deterministic parser for nuclei ``-jsonl`` vulnerability discovery output."""

from __future__ import annotations

import json
import re

from hub.models import EdgeType, EntityType
from hub.tools.base import EntityCandidate, ParseOutput, RelationCandidate, infer_value_type

__all__ = ["parse"]
PARSER_VERSION = "2.2.0"

_CONFIDENCE_BY_SEVERITY = {
    "critical": 0.90,
    "high": 0.85,
    "medium": 0.78,
    "low": 0.70,
    "info": 0.60,
}


def _subject_for(raw: str, fallback: str) -> tuple[EntityType, str]:
    text = (raw or fallback or "").strip()
    if not text:
        return EntityType.DOMAIN, ""
    if text.startswith(("http://", "https://")):
        return EntityType.URL, text
    try:
        return infer_value_type(text), text
    except ValueError:
        return EntityType.DOMAIN, text


def parse(raw_stdout: str, target: str = "") -> ParseOutput:
    """Parse nuclei JSONL findings into VULNERABILITY entities & relations."""
    text = raw_stdout or ""
    if not text.strip():
        return ParseOutput(warnings=["nuclei_scan: empty stdout"], parser_version=PARSER_VERSION)

    entities: list[EntityCandidate] = []
    relations: list[RelationCandidate] = []
    warnings: list[str] = []
    seen_findings: set[str] = set()
    seen_urls: set[str] = set()

    for line in text.splitlines():
        raw = line.strip()
        if not raw or not raw.startswith("{"):
            continue
        try:
            obj = json.loads(raw)
        except ValueError as exc:
            warnings.append(f"nuclei_scan: malformed JSONL line: {exc}")
            continue
        if not isinstance(obj, dict):
            continue

        template_id = str(obj.get("template-id") or obj.get("templateID") or "").strip()
        info = obj.get("info") if isinstance(obj.get("info"), dict) else {}
        title = str(info.get("name") or template_id or "Nuclei Finding").strip()
        severity = str(info.get("severity") or obj.get("severity") or "info").strip().lower()
        classification = (
            info.get("classification") if isinstance(info.get("classification"), dict) else {}
        )
        cve_raw = classification.get("cve-id")
        if isinstance(cve_raw, list) and cve_raw:
            cve_id = str(cve_raw[0]).strip().upper()
        elif isinstance(cve_raw, str) and cve_raw.strip():
            cve_id = cve_raw.strip().upper()
        else:
            cve_id = ""

        matched_at = str(obj.get("matched-at") or obj.get("url") or obj.get("host") or "").strip()
        matcher = str(obj.get("matcher-name") or "").strip()
        description = str(info.get("description") or "").strip()

        finding_id = cve_id or template_id or re.sub(r"\s+", "-", title.lower())
        vuln_label = f"{finding_id}: {title}" if finding_id and finding_id.lower() not in title.lower() else title
        dedupe_key = f"{vuln_label.lower()}|{matched_at.lower()}"
        if not vuln_label or dedupe_key in seen_findings:
            continue
        seen_findings.add(dedupe_key)

        conf = _CONFIDENCE_BY_SEVERITY.get(severity, 0.65)
        evidence = f"nuclei [{severity}] {vuln_label}" + (f" at {matched_at}" if matched_at else "")
        attrs: dict[str, object] = {
            "severity": severity,
            "template_id": template_id,
        }
        if cve_id:
            attrs["cve"] = cve_id
        if matched_at:
            attrs["matched_at"] = matched_at
        if matcher:
            attrs["matcher"] = matcher

        entities.append(
            EntityCandidate(
                type=EntityType.VULNERABILITY,
                value=vuln_label[:200],
                confidence=conf,
                metadata={
                    "template_id": template_id,
                    "severity": severity,
                    "cve": cve_id,
                    "matched_at": matched_at,
                    "description": description[:400],
                },
                evidence=evidence[:400],
                attributes=attrs,
            )
        )

        if matched_at.startswith(("http://", "https://")) and matched_at not in seen_urls:
            seen_urls.add(matched_at)
            entities.append(
                EntityCandidate(
                    type=EntityType.URL,
                    value=matched_at,
                    confidence=0.80,
                    evidence=evidence[:400],
                )
            )

        subj_type, subj_val = _subject_for(matched_at, target)
        if subj_val:
            relations.append(
                RelationCandidate(
                    subject_type=subj_type,
                    subject_value=subj_val,
                    predicate=EdgeType.HAS_VULNERABILITY,
                    object_type=EntityType.VULNERABILITY,
                    object_value=vuln_label[:200],
                    confidence=conf,
                    evidence=evidence[:400],
                )
            )

    if not entities:
        warnings.append("nuclei_scan: no vulnerability findings parsed")
    return ParseOutput(
        entities=entities,
        relations=relations,
        warnings=warnings,
        parser_version=PARSER_VERSION,
    )
