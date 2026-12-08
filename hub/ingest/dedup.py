"""Three-tier deterministic deduplication, truncation-safe diffing, and correlation."""

from __future__ import annotations

import hashlib
import json
from typing import Optional

from hub.ingest.models import Confidence, Finding, FindingStatus, ScannerKind, Severity
from hub.ingest.normalize import normalize_url_origin_and_path

__all__ = [
    "compute_finding_fingerprint",
    "compute_correlation_keys",
    "compute_effective_confidence",
    "compute_effective_severity",
    "next_status_on_seen",
    "should_auto_mitigate",
]


def compute_finding_fingerprint(
    tool: ScannerKind,
    asset_key: str,
    *,
    matched_url: str = "",
    template_id: str = "",
    matcher_name: str = "",
    protocol: str = "tcp",
    port: Optional[int] = None,
    script_id: str = "",
    cve_or_table_key: str = "",
    finding_name: str = "",
) -> str:
    """Tier 2 stable fingerprint SHA-256 over immutable identity tuples only."""
    asset_norm = (asset_key or "").strip().lower()
    if tool == ScannerKind.NUCLEI:
        loc = normalize_url_origin_and_path(matched_url) or asset_norm
        tuple_payload: list[object] = [
            "nuclei",
            asset_norm,
            loc,
            template_id.strip().lower(),
            matcher_name.strip().lower(),
        ]
    elif tool == ScannerKind.NMAP:
        tuple_payload = [
            "nmap",
            asset_norm,
            protocol.strip().lower() or "tcp",
            int(port or 0),
            script_id.strip().lower(),
            cve_or_table_key.strip().lower(),
        ]
    else:
        loc = normalize_url_origin_and_path(matched_url)
        if not loc:
            loc = f"{protocol.strip().lower() or 'tcp'}:{int(port)}" if port else asset_norm
        tuple_payload = [
            "bbot",
            asset_norm,
            loc,
            finding_name.strip().lower(),
        ]

    encoded = json.dumps(tuple_payload, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    return hashlib.sha256(encoded).hexdigest()


def compute_correlation_keys(
    service_port: Optional[int],
    cve_ids: list[str],
    cpe_23: list[str],
) -> list[str]:
    """Tier 3 correlation keys joining findings by ``(asset, port, CVE)`` or ``(asset, CPE 2.3)``."""
    keys: list[str] = []
    if cve_ids:
        port_part = int(service_port or 0)
        for cve in cve_ids:
            norm_cve = cve.strip().upper()
            if norm_cve:
                k = f"cve:{norm_cve}:{port_part}"
                if k not in keys:
                    keys.append(k)
        return keys

    for cpe in cpe_23:
        norm_cpe = cpe.strip().lower()
        if norm_cpe:
            k = f"cpe:{norm_cpe}"
            if k not in keys:
                keys.append(k)
    return keys


def compute_effective_confidence(findings: list[Finding]) -> Confidence:
    """Elevate confidence to CONFIRMED when an active check validates a passive alert."""
    if not findings:
        return Confidence.UNKNOWN
    if any(f.confidence == Confidence.CONFIRMED for f in findings):
        return Confidence.CONFIRMED

    has_passive = any(f.tool == ScannerKind.NMAP for f in findings)
    has_active_nuclei = any(f.tool == ScannerKind.NUCLEI for f in findings)
    has_strong_bbot = any(
        f.tool == ScannerKind.BBOT and f.confidence in (Confidence.HIGH, Confidence.CONFIRMED)
        for f in findings
    )
    if has_passive and (has_active_nuclei or has_strong_bbot):
        return Confidence.CONFIRMED

    return max((f.confidence for f in findings), key=lambda c: c.rank)


def compute_effective_severity(findings: list[Finding]) -> Severity:
    """Return the maximum severity among linked findings."""
    if not findings:
        return Severity.INFO
    return max((f.severity for f in findings), key=lambda s: s.rank)


def next_status_on_seen(current_status: FindingStatus) -> FindingStatus:
    """Transition finding/service status when observed again in a subsequent scan."""
    if current_status == FindingStatus.MITIGATED:
        return FindingStatus.REOPENED
    if current_status in (FindingStatus.FALSE_POSITIVE, FindingStatus.RISK_ACCEPTED):
        return current_status
    return current_status


def should_auto_mitigate(current_status: FindingStatus, *, truncated: bool) -> bool:
    """Return True iff an absent open/reopened record may safely transition to MITIGATED."""
    if truncated:
        return False
    return current_status in (FindingStatus.OPEN, FindingStatus.REOPENED)
