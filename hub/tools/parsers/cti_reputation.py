"""Deterministic parser for P1 CTI reputation feeds."""

from __future__ import annotations

import json

from hub.models import EdgeType, EntityType
from hub.tools.base import EntityCandidate, ParseOutput, RelationCandidate

__all__ = ["parse"]
PARSER_VERSION = "3.0.0"


def parse(raw_stdout: str, target: str = "") -> ParseOutput:
    try:
        return _parse(raw_stdout, target)
    except Exception as exc:  # noqa: BLE001
        return ParseOutput(
            warnings=[f"cti_reputation parser error: {type(exc).__name__}: {exc}"],
            parser_version=PARSER_VERSION,
        )


def _parse(raw_stdout: str, target: str) -> ParseOutput:
    text = (raw_stdout or "").strip()
    if not text:
        return ParseOutput(warnings=["empty stdout"], parser_version=PARSER_VERSION)
    data = json.loads(text)
    if not isinstance(data, dict):
        return ParseOutput(warnings=["cti_reputation payload must be object"], parser_version=PARSER_VERSION)

    subj_val = str(data.get("target") or target or "").strip()
    if not subj_val:
        return ParseOutput(parser_version=PARSER_VERSION)
    kind = str(data.get("target_kind") or ("ip" if subj_val.replace(".", "").isdigit() else "domain")).lower()
    subj_type = EntityType.IP if kind == "ip" else EntityType.DOMAIN
    origin = str(data.get("upstream_origin") or data.get("source") or "cti_reputation")
    malicious = bool(data.get("malicious"))

    attrs: dict[str, object] = {
        "reputation_source": origin,
        "malicious": "true" if malicious else "false",
    }
    if data.get("classification"):
        attrs["reputation_tag"] = str(data["classification"])
    if data.get("abuse_score") is not None:
        attrs["abuse_score"] = str(data["abuse_score"])
    if data.get("pulse_count") is not None:
        attrs["pulse_count"] = str(data["pulse_count"])

    evidence = f"CTI feed {origin}: {subj_val} malicious={malicious}"
    entities = [
        EntityCandidate(
            type=subj_type,
            value=subj_val,
            confidence=0.88 if malicious else 0.75,
            evidence=evidence,
            upstream_origin=origin,
            attributes=attrs,
        )
    ]
    relations: list[RelationCandidate] = []

    for ip in data.get("ips") or []:
        ip_s = str(ip).strip()
        if not ip_s or ip_s == subj_val:
            continue
        entities.append(
            EntityCandidate(
                type=EntityType.IP,
                value=ip_s,
                confidence=0.80,
                evidence=f"{origin} resolved {subj_val} -> {ip_s}",
                upstream_origin=origin,
            )
        )
        relations.append(
            RelationCandidate(
                subject_type=subj_type,
                subject_value=subj_val,
                predicate=EdgeType.RESOLVES_TO,
                object_type=EntityType.IP,
                object_value=ip_s,
                confidence=0.80,
                evidence=f"{origin} resolution",
                upstream_origin=origin,
            )
        )

    for url in data.get("urls") or []:
        url_s = str(url).strip()
        if not url_s:
            continue
        entities.append(
            EntityCandidate(
                type=EntityType.URL,
                value=url_s,
                confidence=0.75,
                evidence=f"{origin} observed URL {url_s}",
                upstream_origin=origin,
            )
        )
        relations.append(
            RelationCandidate(
                subject_type=subj_type,
                subject_value=subj_val,
                predicate=EdgeType.ASSOCIATED_WITH,
                object_type=EntityType.URL,
                object_value=url_s,
                confidence=0.75,
                evidence=f"{origin} observed URL",
                upstream_origin=origin,
            )
        )

    return ParseOutput(entities=entities, relations=relations, parser_version=PARSER_VERSION)
