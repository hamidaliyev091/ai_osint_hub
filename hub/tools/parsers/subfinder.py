"""Deterministic parser for subfinder stdout (JSONL or hostname lines)."""

from __future__ import annotations

import json
import re

from hub.erkg.resolution import normalize_domain
from hub.models import EdgeType, EntityType
from hub.tools.base import EntityCandidate, ParseOutput, RelationCandidate

__all__ = ["parse"]
PARSER_VERSION = "2.2.0"

_HOST_RE = re.compile(
    r"^[a-z0-9](?:[a-z0-9\-]*[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9\-]*[a-z0-9])?)+$",
    re.IGNORECASE,
)


def parse(raw_stdout: str, target: str = "") -> ParseOutput:
    """Parse subfinder ``-silent -json`` JSONL or raw hostname lines cleanly."""
    text = raw_stdout or ""
    if not text.strip():
        return ParseOutput(warnings=["subfinder: empty stdout"], parser_version=PARSER_VERSION)

    root_domain = normalize_domain(target) if target else ""
    entities: list[EntityCandidate] = []
    relations: list[RelationCandidate] = []
    seen_hosts: set[str] = set()
    warnings: list[str] = []

    for line in text.splitlines():
        raw_line = line.strip()
        if not raw_line:
            continue
        host = ""
        source = ""
        input_domain = root_domain
        if raw_line.startswith("{"):
            try:
                obj = json.loads(raw_line)
            except ValueError as exc:
                warnings.append(f"subfinder: malformed JSON line: {exc}")
                continue
            if not isinstance(obj, dict):
                continue
            host = normalize_domain(str(obj.get("host") or obj.get("subdomain") or ""))
            source = str(obj.get("source") or "").strip()
            if not source and isinstance(obj.get("sources"), list) and obj["sources"]:
                source = str(obj["sources"][0] or "").strip()
            if obj.get("input"):
                input_domain = normalize_domain(str(obj.get("input")))
        else:
            candidate = raw_line.split()[0].strip().lstrip("*.")
            if _HOST_RE.match(candidate):
                host = normalize_domain(candidate)

        if not host or not _HOST_RE.match(host) or host in seen_hosts:
            continue
        seen_hosts.add(host)

        is_root = bool(input_domain and host == input_domain)
        etype = EntityType.DOMAIN if is_root else EntityType.SUBDOMAIN
        meta = {"source": source} if source else {}
        if input_domain:
            meta["root_domain"] = input_domain
        evidence = f"subfinder: {host}" + (f" (source={source})" if source else "")
        entities.append(
            EntityCandidate(
                type=etype,
                value=host,
                confidence=0.85,
                metadata=meta,
                evidence=evidence,
                attributes={"discovery_source": source} if source else {},
                upstream_origin=source,
            )
        )
        if input_domain and host != input_domain and host.endswith(f".{input_domain}"):
            relations.append(
                RelationCandidate(
                    subject_type=EntityType.SUBDOMAIN,
                    subject_value=host,
                    predicate=EdgeType.SUBDOMAIN_OF,
                    object_type=EntityType.DOMAIN,
                    object_value=input_domain,
                    confidence=0.85,
                    evidence=evidence,
                    upstream_origin=source,
                )
            )

    if not entities:
        warnings.append("subfinder: no hosts parsed")
    return ParseOutput(
        entities=entities,
        relations=relations,
        warnings=warnings,
        parser_version=PARSER_VERSION,
    )
