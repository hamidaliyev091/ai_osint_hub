"""Deterministic parser for doc_metadata (PDF / OOXML forensic outputs)."""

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
            warnings=[f"doc_metadata parser error: {type(exc).__name__}: {exc}"],
            parser_version=PARSER_VERSION,
        )


def _parse(raw_stdout: str, target: str) -> ParseOutput:
    text = (raw_stdout or "").strip()
    if not text:
        return ParseOutput(warnings=["empty stdout"], parser_version=PARSER_VERSION)
    data = json.loads(text)
    if not isinstance(data, dict):
        return ParseOutput(warnings=["doc_metadata payload must be object"], parser_version=PARSER_VERSION)

    source = str(data.get("source") or target or "").strip()
    origin = str(data.get("upstream_origin") or "doc_metadata")
    sha256 = str(data.get("sha256") or "").strip().lower()
    fmt = str(data.get("format") or "document").strip()
    software = [str(s) for s in (data.get("software") or []) if s]
    internal_paths = [str(p) for p in (data.get("internal_paths") or []) if p]

    subj_type = EntityType.URL if source.startswith(("http://", "https://")) else EntityType.HASH
    subj_val = source if source.startswith(("http://", "https://")) else (sha256 or source)
    if not subj_val:
        return ParseOutput(parser_version=PARSER_VERSION)

    entities: list[EntityCandidate] = []
    relations: list[RelationCandidate] = []

    base_ev = f"{fmt} metadata from {source or sha256}" + (
        f" (software={', '.join(software[:2])})" if software else ""
    )
    if sha256:
        hash_attrs: dict[str, object] = {"format": fmt}
        if software:
            hash_attrs["software"] = "; ".join(software[:3])
        if internal_paths:
            hash_attrs["doc_leak"] = "true"
            hash_attrs["internal_paths"] = "; ".join(internal_paths[:5])
        entities.append(
            EntityCandidate(
                type=EntityType.HASH,
                value=sha256,
                confidence=0.95,
                evidence=base_ev,
                upstream_origin=origin,
                attributes=hash_attrs,
                metadata={"internal_paths": internal_paths, "software": software},
            )
        )
        if subj_type is EntityType.URL:
            relations.append(
                RelationCandidate(
                    subject_type=EntityType.URL,
                    subject_value=subj_val,
                    predicate=EdgeType.ASSOCIATED_WITH,
                    object_type=EntityType.HASH,
                    object_value=sha256,
                    confidence=0.95,
                    evidence=base_ev,
                    upstream_origin=origin,
                )
            )

    for author in data.get("authors") or []:
        name = str(author).strip()
        if not name:
            continue
        entities.append(
            EntityCandidate(
                type=EntityType.PERSON,
                value=name,
                confidence=0.80,
                evidence=f"Document author in {source or sha256}",
                upstream_origin=origin,
                attributes={"internal_paths": "; ".join(internal_paths[:3])} if internal_paths else {},
            )
        )
        relations.append(
            RelationCandidate(
                subject_type=EntityType.PERSON,
                subject_value=name,
                predicate=EdgeType.MENTIONED_IN,
                object_type=subj_type,
                object_value=subj_val,
                confidence=0.80,
                evidence=f"Author metadata in {source or sha256}",
                upstream_origin=origin,
            )
        )

    for uname in data.get("usernames") or []:
        val = str(uname).strip()
        if not val:
            continue
        entities.append(
            EntityCandidate(
                type=EntityType.USERNAME,
                value=val,
                confidence=0.78,
                evidence=f"Internal OS user path in {source or sha256}",
                upstream_origin=origin,
                attributes={"doc_leak": "true", "internal_paths": "; ".join(internal_paths[:5])},
            )
        )
        relations.append(
            RelationCandidate(
                subject_type=EntityType.USERNAME,
                subject_value=val,
                predicate=EdgeType.EXPOSED_IN,
                object_type=subj_type,
                object_value=subj_val,
                confidence=0.78,
                evidence=f"User path leaked in {source or sha256}",
                upstream_origin=origin,
            )
        )

    for org in data.get("organizations") or []:
        val = str(org).strip()
        if not val:
            continue
        entities.append(
            EntityCandidate(
                type=EntityType.ORGANIZATION,
                value=val,
                confidence=0.82,
                evidence=f"Company metadata in {source or sha256}",
                upstream_origin=origin,
            )
        )
        relations.append(
            RelationCandidate(
                subject_type=EntityType.ORGANIZATION,
                subject_value=val,
                predicate=EdgeType.MENTIONED_IN,
                object_type=subj_type,
                object_value=subj_val,
                confidence=0.82,
                evidence=f"Company metadata in {source or sha256}",
                upstream_origin=origin,
            )
        )

    for email in data.get("emails") or []:
        val = str(email).strip().lower()
        if not val:
            continue
        entities.append(
            EntityCandidate(
                type=EntityType.EMAIL,
                value=val,
                confidence=0.85,
                evidence=f"Email extracted from document {source or sha256}",
                upstream_origin=origin,
            )
        )
        relations.append(
            RelationCandidate(
                subject_type=EntityType.EMAIL,
                subject_value=val,
                predicate=EdgeType.MENTIONED_IN,
                object_type=subj_type,
                object_value=subj_val,
                confidence=0.85,
                evidence=f"Email extracted from document {source or sha256}",
                upstream_origin=origin,
            )
        )

    for link in data.get("urls") or []:
        val = str(link).strip()
        if not val or val == subj_val:
            continue
        entities.append(
            EntityCandidate(
                type=EntityType.URL,
                value=val,
                confidence=0.75,
                evidence=f"URL embedded in document {source or sha256}",
                upstream_origin=origin,
            )
        )
        relations.append(
            RelationCandidate(
                subject_type=EntityType.URL,
                subject_value=val,
                predicate=EdgeType.MENTIONED_IN,
                object_type=subj_type,
                object_value=subj_val,
                confidence=0.75,
                evidence=f"Embedded hyperlink in {source or sha256}",
                upstream_origin=origin,
            )
        )

    return ParseOutput(entities=entities, relations=relations, parser_version=PARSER_VERSION)
