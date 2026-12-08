"""Deterministic parser for ffuf ``-json`` web content discovery output."""

from __future__ import annotations

import json
from urllib.parse import urlsplit

from hub.models import EdgeType, EntityType
from hub.tools.base import EntityCandidate, ParseOutput, RelationCandidate

__all__ = ["parse", "WILDCARD_REPEAT_THRESHOLD"]
PARSER_VERSION = "2.3.0"
WILDCARD_REPEAT_THRESHOLD = 8


def _as_int(value: object) -> int | None:
    if value is None or isinstance(value, bool):
        return None
    try:
        return int(value)
    except (TypeError, ValueError):
        return None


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

    normalized_records: list[tuple[str, int | None, int | None, str]] = []
    signature_paths: dict[tuple[int, int], set[str]] = {}
    signature_counts: dict[tuple[int, int], int] = {}

    for rec in records:
        url = str(rec.get("url") or "").strip()
        if not url or not url.startswith(("http://", "https://")) or url in seen_urls:
            continue
        seen_urls.add(url)
        status = _as_int(rec.get("status"))
        length = _as_int(rec.get("length"))
        word = ""
        if isinstance(rec.get("input"), dict):
            word = str(rec["input"].get("FUZZ") or "").strip()
        normalized_records.append((url, status, length, word))
        if status is not None and length is not None:
            sig = (status, length)
            path_key = word.lower() if word else (urlsplit(url).path or "/").lower()
            signature_paths.setdefault(sig, set()).add(path_key)
            signature_counts[sig] = signature_counts.get(sig, 0) + 1

    wildcard_sigs = {
        sig for sig, paths in signature_paths.items()
        if len(paths) >= WILDCARD_REPEAT_THRESHOLD
    }
    for sig in sorted(wildcard_sigs):
        status_val, length_val = sig
        warnings.append(
            f"ffuf_fuzz: suppressed {signature_counts[sig]} wildcard/soft-{status_val} "
            f"responses sharing status={status_val}, content_length={length_val} "
            f"(>= {WILDCARD_REPEAT_THRESHOLD} distinct paths)"
        )

    for url, status, length, word in normalized_records:
        if status is not None and length is not None and (status, length) in wildcard_sigs:
            continue
        conf = 0.85 if status in (200, 204) else 0.70
        evidence = f"ffuf [{status}] {url}" + (f" (len={length})" if length is not None else "")
        attrs = {}
        if status is not None:
            attrs["status_code"] = status
        if length is not None:
            attrs["content_length"] = length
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
