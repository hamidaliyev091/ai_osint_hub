"""Deterministic parser for reverse_image_search collector output.

All visual reverse-image hits are investigative leads ONLY (``direct=False``,
confidence <= 0.45) — never identity proof.
"""

from __future__ import annotations

import json
from urllib.parse import urlsplit

from hub.extractors import extract_usernames_from_urls
from hub.models import EdgeType, EntityType
from hub.tools.base import EntityCandidate, ParseOutput, RelationCandidate

__all__ = ["parse"]
PARSER_VERSION = "2.2.0"


def parse(raw_stdout: str, target: str = "") -> ParseOutput:
    """Parse reverse-image JSON results into bounded URL/DOMAIN/SOCIAL_PROFILE leads."""
    text = (raw_stdout or "").strip()
    if not text:
        return ParseOutput(warnings=["reverse_image_search: empty stdout"], parser_version=PARSER_VERSION)
    try:
        data = json.loads(text)
    except ValueError as exc:
        return ParseOutput(
            warnings=[f"reverse_image_search: invalid JSON: {exc}"],
            parser_version=PARSER_VERSION,
        )
    if not isinstance(data, dict):
        return ParseOutput(
            warnings=["reverse_image_search: unexpected payload"],
            parser_version=PARSER_VERSION,
        )

    matches = data.get("matches")
    if not isinstance(matches, list):
        matches = []

    provider = str(data.get("provider") or "reverse_image").strip()
    source_ref = str(data.get("source_hash") or data.get("image_url") or target or "").strip()
    entities: list[EntityCandidate] = []
    relations: list[RelationCandidate] = []
    seen_urls: set[str] = set()
    seen_domains: set[str] = set()
    warnings: list[str] = []

    for item in matches[:25]:
        if not isinstance(item, dict):
            continue
        url = str(item.get("url") or item.get("link") or "").strip()
        if not url.startswith(("http://", "https://")) or url in seen_urls:
            continue
        seen_urls.add(url)
        title = str(item.get("title") or "").strip()
        score = float(item.get("score") or 0.40)
        conf = max(0.10, min(0.45, round(score, 2)))
        host = (urlsplit(url).hostname or "").lower().removeprefix("www.")
        evidence = f"[{provider}] Visual lead: {url}" + (f" ({title[:80]})" if title else "")

        entities.append(
            EntityCandidate(
                type=EntityType.URL,
                value=url,
                confidence=conf,
                metadata={
                    "provider": provider,
                    "title": title[:200],
                    "provenance": "VISUAL_REVERSE_LEAD",
                    "lead_only": True,
                },
                evidence=evidence[:400],
                direct=False,
            )
        )
        if host and host not in seen_domains:
            seen_domains.add(host)
            entities.append(
                EntityCandidate(
                    type=EntityType.DOMAIN,
                    value=host,
                    confidence=conf,
                    metadata={"provider": provider, "lead_only": True},
                    evidence=evidence[:400],
                    direct=False,
                )
            )
        if source_ref:
            subj_type = (
                EntityType.URL if source_ref.startswith(("http://", "https://"))
                else EntityType.HASH
            )
            relations.append(
                RelationCandidate(
                    subject_type=subj_type,
                    subject_value=source_ref,
                    predicate=EdgeType.ASSOCIATED_WITH,
                    object_type=EntityType.URL,
                    object_value=url,
                    confidence=conf,
                    evidence=evidence[:400],
                    direct=False,
                )
            )
        for hint in extract_usernames_from_urls([url]):
            entities.append(
                EntityCandidate(
                    type=EntityType.SOCIAL_PROFILE,
                    value=url,
                    confidence=conf,
                    metadata={
                        "site": hint["platform"],
                        "handle": hint["username"],
                        "provider": provider,
                        "lead_only": True,
                    },
                    evidence=evidence[:400],
                    direct=False,
                )
            )

    if not entities:
        warnings.append("reverse_image_search: no visual matches returned")
    return ParseOutput(
        entities=entities,
        relations=relations,
        warnings=warnings,
        parser_version=PARSER_VERSION,
    )
