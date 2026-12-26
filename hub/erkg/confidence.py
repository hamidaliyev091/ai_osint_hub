"""Deterministic epistemic scoring — confidence + status from evidence sources.

Rules (fixed by the architecture spec, fully deterministic):
  * 0 independent sources → HYPOTHESIS (or COLLECTION_FAILURE for failed runs).
  * 1 independent source  → SINGLE_SOURCE_LEAD, confidence = min(0.65, 0.10 + 0.60*reliability)
  * 2+ independent sources → CORROBORATED, confidence = 0.85 + 0.05*(n-2)
                             + 0.15*(avg_reliability-0.5), capped at 0.99
  * CONFIRMED requires corroboration (>=2 independent sources), confidence >= 0.90
    and all supporting sources direct (not inferred).
  * Any functional contradiction → CONTRADICTED with confidence 0.30.

"Independent" means different canonical upstream origins. Repeated evidence
from the same origin never counts as extra corroboration.
"""

from __future__ import annotations

from hub.models import ClaimSource, EpistemicStatus

SEED_SOURCE = "seed"
SEED_RELIABILITY = 0.90
DEFAULT_RELIABILITY = 0.60
CONTRADICTED_CONFIDENCE = 0.30
HYPOTHESIS_CONFIDENCE = 0.30
CONFIRMED_MIN_CONFIDENCE = 0.90

_UPSTREAM_ALIASES: dict[str, str] = {
    "crtsh": "upstream:crt.sh",
    "crt.sh": "upstream:crt.sh",
    "certspotter": "upstream:certspotter",
    "hackertarget": "upstream:hackertarget",
    "rapiddns": "upstream:rapiddns",
    "subdomaincenter": "upstream:subdomaincenter",
    "threatcrowd": "upstream:threatcrowd",
    "urlscan": "upstream:urlscan.io",
    "urlscan.io": "upstream:urlscan.io",
    "wayback": "upstream:web.archive.org",
    "web.archive.org": "upstream:web.archive.org",
    "otx": "upstream:otx.alienvault.com",
    "alienvault": "upstream:otx.alienvault.com",
    "alienvault_otx": "upstream:otx.alienvault.com",
    "shodan": "upstream:shodan",
    "virustotal": "upstream:virustotal",
    "censys": "upstream:censys",
    "securitytrails": "upstream:securitytrails",
    "dnsdumpster": "upstream:dnsdumpster",
    "anubis": "upstream:anubis",
    "active_dns": "upstream:active_dns",
    "dns_resolve": "upstream:active_dns",
    "active_tls": "upstream:active_tls",
    "tls_handshake": "upstream:active_tls",
    "rdap": "upstream:rdap",
    "whois": "upstream:whois",
}

_TOOL_DEFAULT_UPSTREAMS: dict[str, str] = {
    "crtsh_lookup": "upstream:crt.sh",
    "dns_lookup": "upstream:active_dns",
    "tls_cert": "upstream:active_tls",
    "rdap_lookup": "upstream:rdap",
    "whois_lookup": "upstream:whois",
    "subdomain_takeover": "upstream:subdomain_takeover",
    "cloud_buckets": "upstream:cloud_buckets",
    "repo_secrets": "upstream:repo_secrets",
    "doc_metadata": "upstream:doc_metadata",
    "cve_enrich": "upstream:nvd_epss_kev",
    "urlscan_lookup": "upstream:urlscan.io",
    "greynoise_lookup": "upstream:greynoise.io",
    "abuseipdb_lookup": "upstream:abuseipdb.com",
    "otx_lookup": "upstream:otx.alienvault.com",
}


def canonical_upstream(source: ClaimSource) -> str:
    """Return the canonical upstream origin key for corroboration counting.

    Tools mirroring the same upstream dataset (e.g., ``crtsh_lookup`` and
    ``subfinder(source="crtsh")``) collapse to one upstream key so mirror
    amplification cannot fabricate corroboration.
    """
    tool = (source.source_tool or "unknown").strip().lower() or "unknown"
    if tool == SEED_SOURCE:
        return SEED_SOURCE
    origin = (source.upstream_origin or "").strip().lower()
    if origin.startswith("upstream:"):
        origin = origin[len("upstream:"):].strip()
    if not origin:
        default = _TOOL_DEFAULT_UPSTREAMS.get(tool)
        return default if default is not None else f"tool:{tool}"
    if origin.startswith("tool:"):
        return origin
    return _UPSTREAM_ALIASES.get(origin, f"upstream:{origin}")


_EXTERNAL_SCANNER_RELIABILITIES: dict[str, float] = {
    "bbot": 0.78,
    "nuclei": 0.90,
}


def reliability_for_tool(tool_id: str) -> float:
    """Look up declared reliability in the capability registry (falls back)."""
    if not tool_id:
        return DEFAULT_RELIABILITY
    lowered = tool_id.strip().lower()
    if lowered == SEED_SOURCE:
        return SEED_RELIABILITY
    try:
        from hub.tools.capabilities import get_tool

        cap = get_tool(tool_id)
        if cap is not None:
            return cap.reliability
    except Exception:  # noqa: BLE001 - registry import must never break scoring
        pass
    return _EXTERNAL_SCANNER_RELIABILITIES.get(lowered, DEFAULT_RELIABILITY)


def unique_sources(sources: list[ClaimSource]) -> dict[str, ClaimSource]:
    """Collapse sources to one per independent canonical upstream origin."""
    collapsed: dict[str, ClaimSource] = {}
    for source in sources:
        key = canonical_upstream(source)
        current = collapsed.get(key)
        if current is None or source.reliability > current.reliability or (
            source.reliability == current.reliability and source.direct and not current.direct
        ):
            collapsed[key] = source
    return collapsed


def single_source_confidence(reliability: float) -> float:
    return round(min(0.65, 0.10 + 0.60 * max(0.0, min(1.0, reliability))), 2)


def corroborated_confidence(sources: list[ClaimSource]) -> float:
    unique = unique_sources(sources)
    if len(unique) < 2:
        return single_source_confidence(next(iter(unique.values())).reliability
                                        if unique else DEFAULT_RELIABILITY)
    avg = sum(s.reliability for s in unique.values()) / len(unique)
    bonus_n = 0.05 * max(0, len(unique) - 2)
    bonus_rel = 0.15 * (avg - 0.5)
    return round(max(0.85, min(0.99, 0.85 + bonus_n + bonus_rel)), 2)


def assess(sources: list[ClaimSource], *,
           contradicted: bool = False,
           hypothesis_confidence: float = HYPOTHESIS_CONFIDENCE
           ) -> tuple[EpistemicStatus, float]:
    """Return the deterministic (status, confidence) for a claim given its sources."""
    if contradicted:
        return EpistemicStatus.CONTRADICTED, CONTRADICTED_CONFIDENCE
    unique = unique_sources(sources)
    if not unique:
        confidence = round(max(0.0, min(0.40, hypothesis_confidence)), 2)
        return EpistemicStatus.HYPOTHESIS, confidence
    # User-supplied seeds guide collection but never count as independent
    # collector corroboration: CORROBORATED / CONFIRMED require >= 2 real tools.
    collectors = {
        key: source for key, source in unique.items() if key != SEED_SOURCE
    }
    if not collectors:
        return EpistemicStatus.SINGLE_SOURCE_LEAD, single_source_confidence(
            unique[SEED_SOURCE].reliability
        )
    if len(collectors) == 1:
        source = next(iter(collectors.values()))
        return EpistemicStatus.SINGLE_SOURCE_LEAD, single_source_confidence(
            source.reliability
        )
    collector_list = list(collectors.values())
    confidence = corroborated_confidence(collector_list)
    all_direct = all(s.direct for s in collector_list)
    if all_direct and confidence >= CONFIRMED_MIN_CONFIDENCE:
        return EpistemicStatus.CONFIRMED, confidence
    return EpistemicStatus.CORROBORATED, confidence


def is_satisfied(status: EpistemicStatus) -> bool:
    return status in (EpistemicStatus.CONFIRMED, EpistemicStatus.CORROBORATED)


def is_unverified(status: EpistemicStatus) -> bool:
    return status in (EpistemicStatus.HYPOTHESIS, EpistemicStatus.SINGLE_SOURCE_LEAD)


_STATUS_RANK = {
    EpistemicStatus.CONFIRMED: 5,
    EpistemicStatus.CORROBORATED: 4,
    EpistemicStatus.SINGLE_SOURCE_LEAD: 3,
    EpistemicStatus.HYPOTHESIS: 2,
    EpistemicStatus.CONTRADICTED: 1,
    EpistemicStatus.COLLECTION_FAILURE: 0,
}


def status_rank(status: EpistemicStatus) -> int:
    return _STATUS_RANK.get(status, 0)


def confidence_explanation(sources: list[ClaimSource]) -> dict:
    """Human-readable provenance math for reports."""
    unique = unique_sources(sources)
    collectors = {
        key: source for key, source in unique.items() if key != SEED_SOURCE
    }
    effective = collectors if collectors else unique
    status, confidence = assess(sources)
    return {
        "status": status.value,
        "confidence": confidence,
        "independent_sources": sorted(effective),
        "source_tools": sorted(
            {(s.source_tool or "unknown").strip().lower() for s in effective.values()}
        ),
        "source_reliabilities": {k: round(v.reliability, 3) for k, v in effective.items()},
        "rule": (
            "no_evidence" if not effective else
            "single_source_cap_0.65" if len(effective) == 1 else
            "corroboration_bonus_0.85_base"
        ),
        "contradicted": status == EpistemicStatus.CONTRADICTED,
    }


__all__ = [
    "SEED_SOURCE",
    "SEED_RELIABILITY",
    "DEFAULT_RELIABILITY",
    "CONTRADICTED_CONFIDENCE",
    "HYPOTHESIS_CONFIDENCE",
    "CONFIRMED_MIN_CONFIDENCE",
    "reliability_for_tool",
    "canonical_upstream",
    "unique_sources",
    "single_source_confidence",
    "corroborated_confidence",
    "assess",
    "is_satisfied",
    "is_unverified",
    "status_rank",
    "confidence_explanation",
]
