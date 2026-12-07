"""Deterministic parser for subdomain_takeover outputs."""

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
            warnings=[f"subdomain_takeover parser error: {type(exc).__name__}: {exc}"],
            parser_version=PARSER_VERSION,
        )


def _parse(raw_stdout: str, target: str) -> ParseOutput:
    text = (raw_stdout or "").strip()
    if not text:
        return ParseOutput(warnings=["empty stdout"], parser_version=PARSER_VERSION)
    data = json.loads(text)
    if not isinstance(data, dict):
        return ParseOutput(warnings=["subdomain_takeover output must be an object"], parser_version=PARSER_VERSION)

    sub = str(data.get("subdomain") or target or "").strip().lower()
    if not sub:
        return ParseOutput(parser_version=PARSER_VERSION)

    origin = str(data.get("upstream_origin") or "subdomain_takeover")
    provider = str(data.get("provider") or "").strip()
    cname = str(data.get("matched_record") or (data.get("cname_targets") or [""])[0] or "").strip()
    confirmed = bool(data.get("takeover_confirmed"))
    probed_url = str(data.get("probed_url") or "").strip()
    status_code = data.get("status_code")

    entities: list[EntityCandidate] = []
    relations: list[RelationCandidate] = []

    if confirmed and provider:
        vuln_val = f"Subdomain Takeover ({provider}): {sub}"
        evidence = f"Dangling {provider} endpoint for {sub}" + (f" (CNAME={cname})" if cname else "")
        entities.append(
            EntityCandidate(
                type=EntityType.SUBDOMAIN,
                value=sub,
                confidence=0.90,
                evidence=evidence,
                upstream_origin=origin,
            )
        )
        entities.append(
            EntityCandidate(
                type=EntityType.VULNERABILITY,
                value=vuln_val,
                confidence=0.92,
                evidence=evidence,
                upstream_origin=origin,
                attributes={
                    "severity": "high",
                    "takeover": "true",
                    "provider": provider,
                    "cname": cname,
                    "probed_url": probed_url,
                    "status_code": str(status_code or ""),
                },
                metadata={"provider": provider, "cname": cname, "probed_url": probed_url},
            )
        )
        relations.append(
            RelationCandidate(
                subject_type=EntityType.SUBDOMAIN,
                subject_value=sub,
                predicate=EdgeType.HAS_VULNERABILITY,
                object_type=EntityType.VULNERABILITY,
                object_value=vuln_val,
                confidence=0.92,
                evidence=evidence,
                upstream_origin=origin,
            )
        )
        svc_val = f"{provider}:{cname or sub}"
        entities.append(
            EntityCandidate(
                type=EntityType.SERVICE,
                value=svc_val,
                confidence=0.80,
                evidence=evidence,
                upstream_origin=origin,
                attributes={"provider": provider},
            )
        )
        relations.append(
            RelationCandidate(
                subject_type=EntityType.SUBDOMAIN,
                subject_value=sub,
                predicate=EdgeType.ASSOCIATED_WITH,
                object_type=EntityType.SERVICE,
                object_value=svc_val,
                confidence=0.80,
                evidence=evidence,
                upstream_origin=origin,
            )
        )
    elif provider and cname:
        svc_val = f"{provider}:{cname}"
        evidence = f"CNAME on {sub} points to {provider} ({cname})"
        entities.append(
            EntityCandidate(
                type=EntityType.SERVICE,
                value=svc_val,
                confidence=0.70,
                evidence=evidence,
                upstream_origin=origin,
                attributes={"provider": provider, "cname": cname},
            )
        )
        relations.append(
            RelationCandidate(
                subject_type=EntityType.SUBDOMAIN,
                subject_value=sub,
                predicate=EdgeType.ASSOCIATED_WITH,
                object_type=EntityType.SERVICE,
                object_value=svc_val,
                confidence=0.70,
                evidence=evidence,
                upstream_origin=origin,
            )
        )

    return ParseOutput(entities=entities, relations=relations, parser_version=PARSER_VERSION)
