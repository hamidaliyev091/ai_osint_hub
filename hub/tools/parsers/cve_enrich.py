"""Deterministic parser for cve_enrich NVD/EPSS/KEV enrichment."""

from __future__ import annotations

import json

from hub.models import EntityType
from hub.tools.base import EntityCandidate, ParseOutput

__all__ = ["parse"]
PARSER_VERSION = "3.0.0"


def parse(raw_stdout: str, target: str = "") -> ParseOutput:
    try:
        return _parse(raw_stdout, target)
    except Exception as exc:  # noqa: BLE001
        return ParseOutput(
            warnings=[f"cve_enrich parser error: {type(exc).__name__}: {exc}"],
            parser_version=PARSER_VERSION,
        )


def _parse(raw_stdout: str, target: str) -> ParseOutput:
    text = (raw_stdout or "").strip()
    if not text:
        return ParseOutput(warnings=["empty stdout"], parser_version=PARSER_VERSION)
    data = json.loads(text)
    if not isinstance(data, dict):
        return ParseOutput(warnings=["cve_enrich payload must be object"], parser_version=PARSER_VERSION)

    cve_id = str(data.get("cve_id") or "").strip().upper()
    if not cve_id:
        return ParseOutput(parser_version=PARSER_VERSION)

    vuln_val = str(data.get("target") or target or cve_id).strip()
    origin = str(data.get("upstream_origin") or "nvd_epss_kev")

    attrs: dict[str, object] = {
        "cve": cve_id,
        "cisa_kev": "true" if data.get("cisa_kev") else "false",
    }
    if data.get("cvss_v3") is not None:
        attrs["cvss_v3"] = f"{float(data['cvss_v3']):.1f}"
    if data.get("epss_score") is not None:
        attrs["epss_score"] = f"{float(data['epss_score']):.4f}"
    if data.get("epss_percentile") is not None:
        attrs["epss_percentile"] = f"{float(data['epss_percentile']):.4f}"
    if data.get("due_date"):
        attrs["due_date"] = str(data["due_date"])
    if data.get("ransomware_use"):
        attrs["ransomware_use"] = str(data["ransomware_use"])

    conf = 0.95 if data.get("cisa_kev") else 0.88
    parts = [cve_id]
    if "cvss_v3" in attrs:
        parts.append(f"CVSS={attrs['cvss_v3']}")
    if "epss_score" in attrs:
        parts.append(f"EPSS={attrs['epss_score']}")
    if data.get("cisa_kev"):
        parts.append("CISA-KEV")
    evidence = " ".join(parts)

    entity = EntityCandidate(
        type=EntityType.VULNERABILITY,
        value=vuln_val[:200],
        confidence=conf,
        evidence=evidence,
        upstream_origin=origin,
        attributes=attrs,
        metadata={
            "cve": cve_id,
            "cwes": data.get("cwes") or [],
            "description": str(data.get("description") or "")[:400],
        },
    )
    return ParseOutput(entities=[entity], relations=[], parser_version=PARSER_VERSION)
