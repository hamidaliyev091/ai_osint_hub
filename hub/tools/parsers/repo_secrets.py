"""Deterministic parser for repo_secrets outputs (strictly secret-masked)."""

from __future__ import annotations

import json

from hub.models import EdgeType, EntityType
from hub.tools.base import EntityCandidate, ParseOutput, RelationCandidate
from hub.tools.builtin.repo_secrets import mask_secret

__all__ = ["parse"]
PARSER_VERSION = "3.0.0"


def parse(raw_stdout: str, target: str = "") -> ParseOutput:
    try:
        return _parse(raw_stdout, target)
    except Exception as exc:  # noqa: BLE001
        return ParseOutput(
            warnings=[f"repo_secrets parser error: {type(exc).__name__}: {exc}"],
            parser_version=PARSER_VERSION,
        )


def _parse(raw_stdout: str, target: str) -> ParseOutput:
    text = (raw_stdout or "").strip()
    if not text:
        return ParseOutput(warnings=["empty stdout"], parser_version=PARSER_VERSION)
    data = json.loads(text)
    if not isinstance(data, dict):
        return ParseOutput(warnings=["repo_secrets payload must be object"], parser_version=PARSER_VERSION)

    subj_val = str(data.get("target") or target or "").strip()
    if not subj_val:
        return ParseOutput(parser_version=PARSER_VERSION)
    subj_type = EntityType.URL if subj_val.startswith(("http://", "https://")) else EntityType.REPOSITORY
    origin = str(data.get("upstream_origin") or "repo_secrets")

    entities: list[EntityCandidate] = []
    relations: list[RelationCandidate] = []

    for item in data.get("findings") or []:
        if not isinstance(item, dict):
            continue
        kind = str(item.get("secret_type") or "secret").strip()
        sev = str(item.get("severity") or "high").strip().lower()
        digest = str(item.get("secret_sha256") or "").strip().lower()
        preview = str(item.get("masked_preview") or "***").strip()
        if len(preview) > 12 and "..." not in preview and not preview.startswith("[REDACTED"):
            preview = mask_secret(preview)
        loc = str(item.get("location") or subj_val).strip()
        line = str(item.get("line") or "").strip()
        if not digest:
            continue

        cred_val = f"{kind}:{preview}#{digest[:8]}"
        vuln_val = f"Exposed Secret ({kind}) #{digest[:8]} in {subj_val}"
        evidence = f"{kind} detected at {loc}" + (f":{line}" if line else "") + f" ({preview}, sha256={digest[:12]})"

        entities.append(
            EntityCandidate(
                type=EntityType.CREDENTIAL,
                value=cred_val[:200],
                confidence=0.88,
                evidence=evidence,
                upstream_origin=origin,
                attributes={
                    "secret_type": kind,
                    "secret_sha256": digest,
                    "masked_preview": preview,
                    "location": loc,
                },
            )
        )
        entities.append(
            EntityCandidate(
                type=EntityType.VULNERABILITY,
                value=vuln_val[:200],
                confidence=0.90,
                evidence=evidence,
                upstream_origin=origin,
                attributes={
                    "severity": sev,
                    "secret_type": kind,
                    "secret_sha256": digest,
                    "location": loc,
                },
            )
        )
        relations.append(
            RelationCandidate(
                subject_type=subj_type,
                subject_value=subj_val,
                predicate=EdgeType.EXPOSED_IN,
                object_type=EntityType.CREDENTIAL,
                object_value=cred_val[:200],
                confidence=0.88,
                evidence=evidence,
                upstream_origin=origin,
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
