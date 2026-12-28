"""Deterministic epistemic scoring — confidence + status from evidence sources.

Policy v2.0.0 separates support eligibility from numerical scoring:
  * Precedence: CONTRADICTED (0.30) -> COLLECTION_FAILURE (0.0) ->
    HYPOTHESIS (<= 0.40, or empty sources).
  * SEED_SOURCE and AI_INFERRED never count as independent collector support.
    Seed-only claims stay SINGLE_SOURCE_LEAD (<= 0.65); AI_INFERRED-only claims
    stay HYPOTHESIS (<= 0.40).
  * Qualifying non-seed collector origins require documented or registry_default
    reliability >= 0.40 and known directness (directness_basis != "unknown").
    Fallback/hint/unknown reliability alone never qualifies.
  * Corroboration eligibility requires >= 2 qualifying independent origins AND
    (>= 1 direct qualifying origin >= 0.60 OR >= 2 indirect qualifying origins
    >= 0.80).
  * Eligible claims score with corroborated_confidence(qualifying_origins).
    Rule 11: all_direct checks every collector origin (including non-qualifying)
    so indirect evidence is never discarded to manufacture CONFIRMED.
    all_direct and confidence >= 0.90 -> CONFIRMED, else CORROBORATED.
  * Ineligible collector claims stay SINGLE_SOURCE_LEAD capped at 0.65.

"Independent" means different canonical upstream origins. Repeated evidence
from the same origin never counts as extra corroboration.
"""

from __future__ import annotations

from typing import Any, Literal
from urllib.parse import urlsplit

from hub.models import ClaimSource, EpistemicStatus, PROVENANCE_AI_INFERRED

ASSESSMENT_POLICY_VERSION = "2.0.0"
LEGACY_ASSESSMENT_POLICY_VERSION = "1.0.0"
MIN_QUALIFYING_RELIABILITY = 0.40
MIN_DIRECT_QUALIFYING_RELIABILITY = 0.60
MIN_INDIRECT_QUALIFYING_RELIABILITY = 0.80

SEED_SOURCE = "seed"
SEED_RELIABILITY = 0.90
DEFAULT_RELIABILITY = 0.60
CONTRADICTED_CONFIDENCE = 0.30
HYPOTHESIS_CONFIDENCE = 0.30
CONFIRMED_MIN_CONFIDENCE = 0.90

ReliabilityBasis = Literal["documented", "registry_default", "unknown"]

_AI_INFERRED_LOWER = PROVENANCE_AI_INFERRED.lower()
_QUALIFYING_BASES = frozenset({"documented", "registry_default"})
_BASIS_RANK: dict[str, int] = {
    "documented": 3,
    "registry_default": 2,
    "confidence_hint": 1,
    "unknown": 0,
}

_UPSTREAM_ALIASES: dict[str, str] = {
    "crt": "upstream:crt.sh",
    "crt_sh": "upstream:crt.sh",
    "crtsh": "upstream:crt.sh",
    "virustotal.com": "upstream:virustotal",
    "virustotal_api": "upstream:virustotal",
    "shodan.io": "upstream:shodan",
    "shodan_dns": "upstream:shodan",
    "censys.io": "upstream:censys",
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
    "anubisdb": "upstream:anubis",
    "active_dns": "upstream:active_dns",
    "dns_resolve": "upstream:active_dns",
    "dnsresolve": "upstream:active_dns",
    "dnsbrute": "upstream:active_dns",
    "dnscommonsrv": "upstream:active_dns",
    "active_tls": "upstream:active_tls",
    "tls_handshake": "upstream:active_tls",
    "sslcert": "upstream:active_tls",
    "httpx": "upstream:active_http",
    "wappalyzer": "upstream:active_http",
    "whatweb": "upstream:active_http",
    "portscan": "upstream:active_portscan",
    "masscan": "upstream:active_portscan",
    "naabu": "upstream:active_portscan",
    "nmap": "upstream:active_portscan",
    "nuclei": "upstream:nuclei",
    "chaos": "upstream:chaos",
    "bevigil": "upstream:bevigil",
    "binaryedge": "upstream:binaryedge",
    "bufferover": "upstream:bufferover",
    "c99": "upstream:c99",
    "fullhunt": "upstream:fullhunt",
    "github": "upstream:github",
    "github_codesearch": "upstream:github",
    "github_org": "upstream:github",
    "hunter": "upstream:hunter.io",
    "hunterio": "upstream:hunter.io",
    "leakix": "upstream:leakix",
    "netlas": "upstream:netlas",
    "passivetotal": "upstream:passivetotal",
    "riddler": "upstream:riddler",
    "robtex": "upstream:robtex",
    "threatminer": "upstream:threatminer",
    "viewdns": "upstream:viewdns",
    "buckets_aws": "upstream:cloud_buckets",
    "buckets_azure": "upstream:cloud_buckets",
    "buckets_gcp": "upstream:cloud_buckets",
    "rdap": "upstream:rdap",
    "whois": "upstream:whois",
}

_TOOL_DEFAULT_UPSTREAMS: dict[str, str] = {
    "crtsh_lookup": "upstream:crt.sh",
    "wayback_cdx": "upstream:web.archive.org",
    "virustotal_lookup": "upstream:virustotal",
    "shodan_lookup": "upstream:shodan",
    "censys_lookup": "upstream:censys",
    # Record the actual service on each contribution. Different front ends
    # alone are not evidence of independent underlying records.
    "pgp_keyserver": "upstream:pgp_keyserver",
    "asn_bgp_lookup": "upstream:asn_bgp_lookup",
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


def _normalized_tool(source: ClaimSource) -> str:
    return (source.source_tool or "unknown").strip().lower() or "unknown"


def _is_ai_inferred(source: ClaimSource) -> bool:
    return _normalized_tool(source) == _AI_INFERRED_LOWER


_AGGREGATORS = frozenset({"theharvester", "subfinder", "amass", "bbot"})


def _origin_label(raw: str) -> str:
    label = raw.strip().lower().removeprefix("upstream:").strip()
    if "://" in label:
        try:
            parts = urlsplit(label)
            if parts.scheme not in {"http", "https"} or not parts.hostname:
                return ""
            label = parts.hostname
        except ValueError:
            return ""
    return label.rstrip("/.")


def canonical_upstream(source: ClaimSource) -> str:
    """Return the canonical upstream origin key for corroboration counting.

    Tools mirroring the same upstream dataset (e.g., ``crtsh_lookup`` and
    ``subfinder(source="crtsh")``) collapse to one upstream key so mirror
    amplification cannot fabricate corroboration.
    """
    tool = _normalized_tool(source)
    if tool == SEED_SOURCE:
        return SEED_SOURCE
    if tool in _TOOL_DEFAULT_UPSTREAMS:
        return _TOOL_DEFAULT_UPSTREAMS[tool]
    origin = _origin_label(source.upstream_origin or "")
    if tool in _AGGREGATORS:
        return _UPSTREAM_ALIASES.get(origin, f"unattributed:{tool}")
    if not origin:
        return f"tool:{tool}"
    if origin.startswith("tool:"):
        return origin
    return _UPSTREAM_ALIASES.get(origin, f"upstream:{origin}")


_EXTERNAL_SCANNER_RELIABILITIES: dict[str, float] = {
    "bbot": 0.78,
    "nuclei": 0.90,
}


def reliability_for_tool_with_basis(tool_id: str) -> tuple[float, ReliabilityBasis]:
    """Look up declared reliability and provenance basis for a tool id."""
    if not tool_id:
        return DEFAULT_RELIABILITY, "unknown"
    lowered = tool_id.strip().lower()
    if not lowered or lowered == _AI_INFERRED_LOWER:
        return DEFAULT_RELIABILITY, "unknown"
    if lowered == SEED_SOURCE:
        return SEED_RELIABILITY, "registry_default"
    try:
        from hub.tools.capabilities import get_tool

        cap = get_tool(tool_id)
        if cap is not None:
            return cap.reliability, "registry_default"
    except Exception:  # noqa: BLE001 - registry import must never break scoring
        pass
    if lowered in _EXTERNAL_SCANNER_RELIABILITIES:
        return _EXTERNAL_SCANNER_RELIABILITIES[lowered], "registry_default"
    return DEFAULT_RELIABILITY, "unknown"


def reliability_for_tool(tool_id: str) -> float:
    """Look up declared reliability in the capability registry (falls back)."""
    return reliability_for_tool_with_basis(tool_id)[0]


def is_qualifying_source(source: ClaimSource) -> tuple[bool, str]:
    """Return ``(qualifying, reason)`` for independent corroboration eligibility."""
    tool = _normalized_tool(source)
    if tool == SEED_SOURCE:
        return False, "seed_source"
    if tool == _AI_INFERRED_LOWER:
        return False, "ai_inferred"
    if canonical_upstream(source).startswith("unattributed:"):
        return False, "unknown_upstream"
    basis = source.reliability_basis or "unknown"
    if basis not in _QUALIFYING_BASES:
        return False, f"reliability_basis_{basis}"
    if (source.directness_basis or "unknown") == "unknown":
        return False, "directness_unknown"
    if source.reliability < MIN_QUALIFYING_RELIABILITY:
        return False, "reliability_below_min"
    return True, "qualifying"


def has_unknown_collector_provenance(sources: list[ClaimSource]) -> bool:
    """True when any non-seed, non-AI_INFERRED collector has unknown basis."""
    for source in sources:
        if canonical_upstream(source) == SEED_SOURCE or _is_ai_inferred(source):
            continue
        if (source.reliability_basis or "unknown") == "unknown":
            return True
        if (source.directness_basis or "unknown") == "unknown":
            return True
    return False


def _source_preference_key(source: ClaimSource) -> tuple[Any, ...]:
    """Order-independent preference key (smaller tuple wins)."""
    qualifying, _ = is_qualifying_source(source)
    basis = source.reliability_basis or "unknown"
    directness_known = (source.directness_basis or "unknown") != "unknown"
    return (
        0 if qualifying else 1,
        -float(source.reliability),
        -_BASIS_RANK.get(basis, 0),
        0 if (source.direct and directness_known) else 1,
        0 if directness_known else 1,
        source.artifact_id or "",
        _normalized_tool(source),
        (source.upstream_origin or "").strip().lower(),
        source.snippet or "",
        source.observed_at or "",
    )


def unique_sources(sources: list[ClaimSource]) -> dict[str, ClaimSource]:
    """Collapse sources deterministically to one representative per canonical origin."""
    collapsed: dict[str, ClaimSource] = {}
    collapsed_keys: dict[str, tuple[Any, ...]] = {}
    for source in sources:
        key = canonical_upstream(source)
        pref = _source_preference_key(source)
        current_pref = collapsed_keys.get(key)
        if current_pref is None or pref < current_pref:
            collapsed[key] = source
            collapsed_keys[key] = pref
    return {key: collapsed[key] for key in sorted(collapsed)}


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


def assess_detailed(
    sources: list[ClaimSource],
    *,
    contradicted: bool = False,
    hypothesis: bool = False,
    hypothesis_confidence: float = HYPOTHESIS_CONFIDENCE,
    collection_failure: bool = False,
) -> dict[str, Any]:
    """Return full deterministic policy v2.0.0 assessment and explanation."""
    unique = unique_sources(sources)
    collectors = {
        key: source
        for key, source in unique.items()
        if key != SEED_SOURCE and not _is_ai_inferred(source)
    }
    collector_record_count = sum(
        1
        for source in sources
        if canonical_upstream(source) != SEED_SOURCE and not _is_ai_inferred(source)
    )
    qualifying: dict[str, ClaimSource] = {}
    non_qualifying_reasons: dict[str, str] = {}
    for key, source in unique.items():
        ok, reason = is_qualifying_source(source)
        if ok:
            qualifying[key] = source
        else:
            non_qualifying_reasons[key] = reason

    effective = collectors if collectors else unique
    reliability_basis_by_origin = {
        key: (source.reliability_basis or "unknown")
        for key, source in unique.items()
    }
    directness_by_origin = {
        key: (
            "unknown"
            if (source.directness_basis or "unknown") == "unknown"
            else ("direct" if source.direct else "indirect")
        )
        for key, source in unique.items()
    }

    eligibility_met = False
    if contradicted:
        status = EpistemicStatus.CONTRADICTED
        confidence = CONTRADICTED_CONFIDENCE
        rule = "contradicted"
        display_label = "Contradicted"
        eligibility_reason = "unresolved_functional_conflict"
    elif collection_failure:
        status = EpistemicStatus.COLLECTION_FAILURE
        confidence = 0.0
        rule = "collection_failure"
        display_label = "Collection failure"
        eligibility_reason = "collection_failure"
    elif hypothesis or not unique:
        status = EpistemicStatus.HYPOTHESIS
        confidence = round(max(0.0, min(0.40, hypothesis_confidence)), 2)
        rule = "no_evidence" if not unique else "explicit_hypothesis"
        display_label = "Hypothesis"
        eligibility_reason = "no_evidence" if not unique else "explicit_hypothesis"
    elif not collectors:
        if SEED_SOURCE in unique:
            status = EpistemicStatus.SINGLE_SOURCE_LEAD
            confidence = single_source_confidence(unique[SEED_SOURCE].reliability)
            rule = "seed_only"
            display_label = "Single-source lead (seed only)"
            eligibility_reason = "seed_only"
        else:
            status = EpistemicStatus.HYPOTHESIS
            confidence = round(max(0.0, min(0.40, hypothesis_confidence)), 2)
            rule = "ai_inferred_only"
            display_label = "Hypothesis"
            eligibility_reason = "ai_inferred_only"
    else:
        has_direct_anchor = any(
            s.direct and s.reliability >= MIN_DIRECT_QUALIFYING_RELIABILITY
            for s in qualifying.values()
        )
        strong_indirect_count = sum(
            1
            for s in qualifying.values()
            if not s.direct and s.reliability >= MIN_INDIRECT_QUALIFYING_RELIABILITY
        )
        eligibility_met = (
            len(qualifying) >= 2
            and (has_direct_anchor or strong_indirect_count >= 2)
        )
        if not eligibility_met:
            score_pool = qualifying.values() if qualifying else collectors.values()
            max_rel = max(s.reliability for s in score_pool)
            status = EpistemicStatus.SINGLE_SOURCE_LEAD
            confidence = single_source_confidence(max_rel)
            if (
                len(collectors) == 1
                and len(qualifying) == 1
                and collector_record_count == 1
            ):
                rule = "single_source_cap_0.65"
                display_label = "Single-source lead"
                eligibility_reason = "single_qualifying_origin"
            else:
                rule = "insufficient_independent_support"
                display_label = "Insufficient independent support"
                if not qualifying:
                    eligibility_reason = "no_qualifying_sources"
                elif len(qualifying) == 1:
                    eligibility_reason = "insufficient_qualifying_origins"
                else:
                    eligibility_reason = "insufficient_direct_or_strong_indirect_support"
        else:
            confidence = corroborated_confidence(list(qualifying.values()))
            # Rule 11: never discard indirect or unknown-directness evidence to confirm.
            all_direct = all(
                s.direct and (s.directness_basis or "unknown") != "unknown"
                for s in collectors.values()
            )
            rule = "corroboration_bonus_0.85_base"
            if all_direct and confidence >= CONFIRMED_MIN_CONFIDENCE:
                status = EpistemicStatus.CONFIRMED
                display_label = "Confirmed"
                eligibility_reason = "eligible_all_direct_confirmed"
            else:
                status = EpistemicStatus.CORROBORATED
                display_label = "Corroborated"
                eligibility_reason = "eligible_corroborated"

    return {
        "policy_version": ASSESSMENT_POLICY_VERSION,
        "status": status.value,
        "confidence": confidence,
        "rule": rule,
        "display_label": display_label,
        "eligibility_met": eligibility_met,
        "eligibility_reason": eligibility_reason,
        "independent_sources": sorted(collectors),
        "qualifying_sources": sorted(qualifying),
        "non_qualifying_sources": sorted(non_qualifying_reasons),
        "non_qualifying_reasons": dict(sorted(non_qualifying_reasons.items())),
        "source_tools": sorted({_normalized_tool(s) for s in effective.values()}),
        "source_reliabilities": {
            k: round(v.reliability, 3) for k, v in sorted(effective.items())
        },
        "reliability_basis_by_origin": reliability_basis_by_origin,
        "directness_by_origin": directness_by_origin,
        "contributing_record_count": len(sources),
        "contradicted": bool(contradicted),
        "collection_failure": bool(collection_failure),
    }


def assess(
    sources: list[ClaimSource],
    *,
    contradicted: bool = False,
    hypothesis: bool = False,
    hypothesis_confidence: float = HYPOTHESIS_CONFIDENCE,
    collection_failure: bool = False,
) -> tuple[EpistemicStatus, float]:
    """Return the deterministic (status, confidence) for a claim given its sources."""
    detail = assess_detailed(
        sources,
        contradicted=contradicted,
        hypothesis=hypothesis,
        hypothesis_confidence=hypothesis_confidence,
        collection_failure=collection_failure,
    )
    return EpistemicStatus(detail["status"]), detail["confidence"]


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


def confidence_explanation(
    sources: list[ClaimSource],
    *,
    contradicted: bool = False,
    hypothesis: bool = False,
    hypothesis_confidence: float = HYPOTHESIS_CONFIDENCE,
    collection_failure: bool = False,
) -> dict[str, Any]:
    """Human-readable provenance math sharing the exact assess_detailed context."""
    return assess_detailed(
        sources,
        contradicted=contradicted,
        hypothesis=hypothesis,
        hypothesis_confidence=hypothesis_confidence,
        collection_failure=collection_failure,
    )


__all__ = [
    "ASSESSMENT_POLICY_VERSION",
    "LEGACY_ASSESSMENT_POLICY_VERSION",
    "MIN_QUALIFYING_RELIABILITY",
    "MIN_DIRECT_QUALIFYING_RELIABILITY",
    "MIN_INDIRECT_QUALIFYING_RELIABILITY",
    "SEED_SOURCE",
    "SEED_RELIABILITY",
    "DEFAULT_RELIABILITY",
    "CONTRADICTED_CONFIDENCE",
    "HYPOTHESIS_CONFIDENCE",
    "CONFIRMED_MIN_CONFIDENCE",
    "reliability_for_tool_with_basis",
    "reliability_for_tool",
    "is_qualifying_source",
    "has_unknown_collector_provenance",
    "canonical_upstream",
    "unique_sources",
    "single_source_confidence",
    "corroborated_confidence",
    "assess_detailed",
    "assess",
    "is_satisfied",
    "is_unverified",
    "status_rank",
    "confidence_explanation",
]
