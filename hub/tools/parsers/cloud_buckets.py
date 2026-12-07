"""Deterministic parser for cloud_buckets exposure discovery."""

from __future__ import annotations

import json

from hub.models import EdgeType, EntityType
from hub.tools.base import EntityCandidate, ParseOutput, RelationCandidate, infer_value_type

__all__ = ["parse"]
PARSER_VERSION = "3.0.0"


def parse(raw_stdout: str, target: str = "") -> ParseOutput:
    try:
        return _parse(raw_stdout, target)
    except Exception as exc:  # noqa: BLE001
        return ParseOutput(
            warnings=[f"cloud_buckets parser error: {type(exc).__name__}: {exc}"],
            parser_version=PARSER_VERSION,
        )


def _parse(raw_stdout: str, target: str) -> ParseOutput:
    text = (raw_stdout or "").strip()
    if not text:
        return ParseOutput(warnings=["empty stdout"], parser_version=PARSER_VERSION)
    data = json.loads(text)
    if not isinstance(data, dict):
        return ParseOutput(warnings=["cloud_buckets payload must be object"], parser_version=PARSER_VERSION)

    subj_val = str(data.get("target") or target or "").strip()
    if not subj_val:
        return ParseOutput(parser_version=PARSER_VERSION)
    try:
        subj_type = infer_value_type(subj_val)
    except ValueError:
        subj_type = EntityType.ORGANIZATION
    if subj_type not in {EntityType.DOMAIN, EntityType.SUBDOMAIN, EntityType.ORGANIZATION}:
        subj_type = EntityType.ORGANIZATION

    origin = str(data.get("upstream_origin") or "cloud_buckets")
    entities: list[EntityCandidate] = []
    relations: list[RelationCandidate] = []

    for item in data.get("findings") or []:
        if not isinstance(item, dict):
            continue
        url = str(item.get("url") or "").strip()
        provider = str(item.get("provider") or "cloud").strip()
        exposure = str(item.get("exposure") or "exists_private").strip().lower()
        status = int(item.get("status_code") or 0)
        if not url:
            continue

        evidence = f"{provider} bucket probe {url} -> HTTP {status} ({exposure})"
        entities.append(
            EntityCandidate(
                type=EntityType.URL,
                value=url,
                confidence=0.88 if exposure != "exists_private" else 0.70,
                evidence=evidence,
                upstream_origin=origin,
                attributes={"provider": provider, "exposure": exposure},
            )
        )
        svc_val = f"{provider}:{url.split('//', 1)[-1].split('/', 1)[0]}"
        entities.append(
            EntityCandidate(
                type=EntityType.SERVICE,
                value=svc_val,
                confidence=0.80,
                evidence=evidence,
                upstream_origin=origin,
                attributes={"provider": provider, "exposure": exposure},
            )
        )
        relations.append(
            RelationCandidate(
                subject_type=subj_type,
                subject_value=subj_val,
                predicate=EdgeType.ASSOCIATED_WITH,
                object_type=EntityType.URL,
                object_value=url,
                confidence=0.85,
                evidence=evidence,
                upstream_origin=origin,
            )
        )

        if exposure in {"public_listable", "public_readable"}:
            sev = "high" if exposure == "public_listable" else "medium"
            vuln_val = f"Public Cloud Bucket ({provider}, {exposure}): {url}"
            entities.append(
                EntityCandidate(
                    type=EntityType.VULNERABILITY,
                    value=vuln_val[:200],
                    confidence=0.90 if exposure == "public_listable" else 0.80,
                    evidence=evidence,
                    upstream_origin=origin,
                    attributes={
                        "severity": sev,
                        "exposure": exposure,
                        "provider": provider,
                        "bucket_url": url,
                    },
                )
            )
            relations.append(
                RelationCandidate(
                    subject_type=subj_type,
                    subject_value=subj_val,
                    predicate=EdgeType.HAS_VULNERABILITY,
                    object_type=EntityType.VULNERABILITY,
                    object_value=vuln_val[:200],
                    confidence=0.90,
                    evidence=evidence,
                    upstream_origin=origin,
                )
            )

    return ParseOutput(entities=entities, relations=relations, parser_version=PARSER_VERSION)
