"""Deterministic parser for ffuf ``-json`` web content discovery output."""

from __future__ import annotations

import json
from urllib.parse import urlsplit

from hub.models import EdgeType, EntityType
from hub.tools.base import EntityCandidate, ParseOutput, RelationCandidate

__all__ = ["parse"]
PARSER_VERSION = "2.2.0"


def parse(raw_stdout: str, target: str = "") -> ParseOutput:
    """Parse ffuf JSON/JSONL output into URL entities & host links."""
    text = (raw_stdout or "").strip()
    if not text:
        return ParseOutput(warnings=["ffuf_fuzz: empty stdout"], parser_version=PARSER_VERSION)

    records: list[dict] = []
    warnings: list[str] = []
    try:
        parsed = json.loads(text)
        if isinstance(parsed, dict) and isinstance(parsed.get("results"), list):
            records = [r for r in parsed["results"] if isinstance(r, dict)]
        elif isinstance(parsed, dict) and parsed.get("url"):
            records = [parsed]
        elif isinstance(parsed, list):
            records = [r for r in parsed if isinstance(r, dict)]
    except ValueError:
        for line in text.splitlines():
            s = line.strip()
            if s.startswith("{"):
                try:
                    obj = json.loads(s)
                except ValueError:
                    continue
                if isinstance(obj, dict):
                    if isinstance(obj.get("results"), list):
                        records.extend(r for r in obj["results"] if isinstance(r, dict))
                    elif obj.get("url"):
                        records.append(obj)

    entities: list[EntityCandidate] = []
    relations: list[RelationCandidate] = []
    seen_urls: set[str] = set()
    clean_target = (target or "").strip().rstrip("/")
    target_host = urlsplit(clean_target).hostname if "://" in clean_target else clean_target.split("/")[0]

    for rec in records:
        url = str(rec.get("url") or "").strip()
        if not url or not url.startswith(("http://", "https://")) or url in seen_urls:
            continue
        seen_urls.add(url)
        status = rec.get("status")
        length = rec.get("length")
        word = ""
        if isinstance(rec.get("input"), dict):
            word = str(rec["input"].get("FUZZ") or "").strip()
        conf = 0.85 if status in (200, 204) else 0.70
        evidence = f"ffuf [{status}] {url}" + (f" (len={length})" if length is not None else "")
        attrs = {}
        if status is not None:
            attrs["status_code"] = int(status)
        if length is not None:
            attrs["content_length"] = int(length)
        if word:
            attrs["fuzz_word"] = word
        entities.append(
            EntityCandidate(
                type=EntityType.URL,
                value=url,
                confidence=conf,
                metadata=dict(attrs),
                evidence=evidence[:400],
                attributes=attrs,
            )
        )
        host = (urlsplit(url).hostname or target_host or "").lower()
        if host:
            relations.append(
                RelationCandidate(
                    subject_type=EntityType.URL,
                    subject_value=url,
                    predicate=EdgeType.FOUND_IN,
                    object_type=EntityType.DOMAIN,
                    object_value=host,
                    confidence=conf,
                    evidence=evidence[:400],
                )
            )

    if not entities:
        warnings.append("ffuf_fuzz: no discovered URLs parsed")
    return ParseOutput(
        entities=entities,
        relations=relations,
        warnings=warnings,
        parser_version=PARSER_VERSION,
    )
