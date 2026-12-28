"""Case-level external scanner ingestion bridge into ERKG, Custody, Audit & Attack Paths."""

from __future__ import annotations

import hashlib
import io
import os
import re
from pathlib import Path
from typing import Any, Optional
from urllib.parse import urlsplit

from pydantic import BaseModel, ConfigDict, Field

from hub.correlation.engine import evaluate_correlation
from hub.erkg import confidence as epistemic
from hub.erkg.ingestion import EvidenceIngestor, invocation_hash
from hub.erkg.store import ERKGStore
from hub.ingest.bbot_parser import parse_bbot_stream
from hub.ingest.models import (
    Asset,
    Confidence,
    Finding,
    FindingEvidence,
    FindingStatus,
    ParsedAssetRecord,
    ParsedFindingRecord,
    ParsedScanMetadata,
    ParsedServiceRecord,
    ScannerKind,
    Service,
    SniffedFormat,
)
from hub.ingest.nmap_parser import DEFAULT_MAX_BYTES, parse_nmap_stream
from hub.ingest.normalize import normalize_ip
from hub.ingest.nuclei_parser import parse_nuclei_stream
from hub.ingest.pipeline import IngestionPipeline, UnsupportedFormatError
from hub.ingest.redact import redact_evidence_text, redact_raw_artifact_bytes
from hub.ingest.scope import ScopeGate
from hub.ingest.sniff import SNIFF_PREFIX_BYTES, sniff_format
from hub.ingest.store import EngagementStore
from hub.models import (
    ClaimSource,
    EdgeType,
    EntityType,
    EpistemicStatus,
    ErrorCode,
    EvidenceArtifact,
    PolicyAuditEvent,
    ScopeConfig,
    short_id,
    utc_now,
)
from hub.security.policy import host_explicitly_allowlisted, is_third_party_platform_host
from hub.security.roe import is_within_roe_window, verify_roe
from hub.tools.base import EntityCandidate, ParseOutput, RelationCandidate

__all__ = [
    "StrictScopeViolationError",
    "RoEValidationError",
    "CaseIngestSummary",
    "ingest_scanner_into_case",
]


class RoEValidationError(PermissionError):
    """Raised when an attached signed RoE fails signature, trust, or time-window validation."""


class StrictScopeViolationError(PermissionError):
    """Raised under strict scope mode when any scanned record violates Case/RoE boundaries."""

    def __init__(self, message: str, *, summary: dict[str, Any]) -> None:
        super().__init__(message)
        self.summary = summary


class CaseIngestSummary(BaseModel):
    """Structured API/CLI response for Case external scanner ingestion."""

    model_config = ConfigDict(extra="forbid")

    case_id: str
    engagement_id: str
    scan_run_id: str = ""
    artifact_id: str = ""
    raw_upload_sha256: str
    stored_artifact_sha256: str
    redactions_applied: int = 0
    idempotent_replay: bool = False
    scanner: str
    parsed_records: int = 0
    in_scope_assets: int = 0
    in_scope_services: int = 0
    in_scope_findings: int = 0
    quarantined_out_of_scope: int = 0
    correlated_issues: int = 0
    attack_paths_triggered: int = 0
    attack_paths: list[dict[str, Any]] = Field(default_factory=list)
    truncated: bool = False
    malformed_lines: int = 0
    strict_scope: bool = False
    warnings: list[str] = Field(default_factory=list)


def _canonical_source_tool(scanner: ScannerKind) -> str:
    if scanner == ScannerKind.NUCLEI:
        return "nuclei_scan"
    return scanner.value


def _artifact_extension(fmt: SniffedFormat) -> str:
    if fmt == SniffedFormat.NMAP_XML:
        return "xml"
    if fmt == SniffedFormat.NUCLEI_JSON_ARRAY:
        return "json"
    return "jsonl"


def _atomic_write_bytes(path: Path, data: bytes) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(f".{path.name}.tmp.{os.getpid()}")
    tmp.write_bytes(data)
    os.replace(tmp, path)


def _resolve_sniffed_format(
    raw_bytes: bytes,
    scanner_hint: Optional[str],
    filename: str = "",
) -> SniffedFormat:
    fmt = sniff_format(raw_bytes[:SNIFF_PREFIX_BYTES])
    hint = (scanner_hint or "").strip().lower()
    ext = Path(filename).suffix.lower() if filename else ""
    fname_lower = Path(filename).name.lower() if filename else ""
    if fmt == SniffedFormat.UNKNOWN_XML:
        raise UnsupportedFormatError("Unrecognized XML payload (expected Nmap XML)")
    if fmt == SniffedFormat.UNKNOWN:
        is_blank = len(raw_bytes.strip()) == 0
        if hint == "nuclei":
            return SniffedFormat.NUCLEI_JSONL
        if hint == "bbot" and is_blank:
            return SniffedFormat.BBOT_JSONL
        if not hint and ext in (".jsonl", ".ndjson") and is_blank:
            return SniffedFormat.BBOT_JSONL if "bbot" in fname_lower else SniffedFormat.NUCLEI_JSONL
        raise UnsupportedFormatError("Unsupported or unrecognized scanner artifact content")
    if hint:
        if hint == "nmap" and fmt != SniffedFormat.NMAP_XML:
            raise UnsupportedFormatError(f"Scanner hint 'nmap' mismatches sniffed format {fmt.value}")
        if hint == "nuclei" and fmt not in (SniffedFormat.NUCLEI_JSONL, SniffedFormat.NUCLEI_JSON_ARRAY):
            raise UnsupportedFormatError(f"Scanner hint 'nuclei' mismatches sniffed format {fmt.value}")
        if hint == "bbot" and fmt != SniffedFormat.BBOT_JSONL:
            raise UnsupportedFormatError(f"Scanner hint 'bbot' mismatches sniffed format {fmt.value}")
    return fmt


def _parse_for_precheck(
    raw_bytes: bytes,
    fmt: SniffedFormat,
    *,
    max_bytes: int,
) -> tuple[ParsedScanMetadata, list[ParsedAssetRecord], list[ParsedServiceRecord], list[ParsedFindingRecord]]:
    bio = io.BytesIO(raw_bytes)
    if fmt == SniffedFormat.NMAP_XML:
        return parse_nmap_stream(bio, max_bytes=max_bytes)
    if fmt in (SniffedFormat.NUCLEI_JSONL, SniffedFormat.NUCLEI_JSON_ARRAY):
        return parse_nuclei_stream(bio, fmt=fmt, max_total_bytes=max_bytes)
    if fmt == SniffedFormat.BBOT_JSONL:
        return parse_bbot_stream(bio, max_total_bytes=max_bytes)
    raise UnsupportedFormatError(f"Unsupported sniffed format: {fmt.value}")


def _count_precheck_quarantined(
    gate: ScopeGate,
    scan_meta: ParsedScanMetadata,
    p_assets: list[ParsedAssetRecord],
    p_services: list[ParsedServiceRecord],
    p_findings: list[ParsedFindingRecord],
) -> int:
    quarantined = 0
    for pa in p_assets:
        dec = gate.evaluate_target(
            pa.raw_target,
            scanner=scan_meta.scanner,
            ip=pa.ip,
            hostnames=pa.hostnames,
            input_host=pa.input_host,
            matched_url=pa.matched_url,
            scope_distance=pa.scope_distance,
        )
        if not dec.allowed:
            quarantined += 1
    for ps in p_services:
        dec = gate.evaluate_target(
            ps.raw_target,
            scanner=scan_meta.scanner,
            ip=ps.ip,
            hostnames=ps.hostnames,
            input_host=ps.input_host,
            matched_url=ps.url,
            scope_distance=ps.scope_distance,
        )
        if not dec.allowed:
            quarantined += 1
    for pf in p_findings:
        dec = gate.evaluate_target(
            pf.raw_target,
            scanner=scan_meta.scanner,
            ip=pf.ip,
            hostnames=pf.hostnames,
            input_host=pf.input_host,
            matched_url=pf.matched_url,
            scope_distance=pf.scope_distance,
        )
        if not dec.allowed:
            quarantined += 1
    return quarantined


def _validate_case_roe(scope: ScopeConfig) -> tuple[str, str, str]:
    if scope.require_signed_roe and scope.roe is None:
        raise RoEValidationError("Case requires a signed RoE envelope, but none is attached")
    if scope.roe is None:
        return "", "", "none"
    res = verify_roe(
        scope.roe,
        trusted_pubkeys=scope.trusted_roe_pubkeys or None,
        allow_widen_env=False,
    )
    if not res.signature_valid:
        raise RoEValidationError(f"Case RoE signature validation failed: {res.reason}")
    if res.trust_status != "verified_trusted":
        raise RoEValidationError(
            f"Case RoE signer is not pinned as trusted ({res.trust_status}): {res.reason}"
        )
    in_window, window_reason = is_within_roe_window(scope.roe)
    if not in_window:
        raise RoEValidationError(f"Case RoE is outside authorized time window: {window_reason}")
    return scope.roe.roe_id, (res.signer_key_id or scope.roe.signer_key_id), res.trust_status


def _is_denied_third_party(host: str, scope: ScopeConfig) -> bool:
    if not host:
        return False
    return is_third_party_platform_host(host) and not host_explicitly_allowlisted(host, scope)


def _service_label(svc: Service) -> str:
    base = (svc.service_name or svc.product or "unknown").strip().lower()
    if base == "unknown" and svc.product:
        base = svc.product.strip().lower()
    return f"{base}:{svc.port}/{svc.protocol}"


def _extract_tls_sha256(tls_cert: dict[str, Any]) -> str:
    if not isinstance(tls_cert, dict):
        return ""
    fps = tls_cert.get("fingerprints")
    if isinstance(fps, dict):
        sha = str(fps.get("sha256") or "").strip().lower()
        if sha:
            return sha
    return str(tls_cert.get("sha256") or "").strip().lower()


def _normalize_vuln_severity(sev: str) -> str:
    return str(sev or "info").strip().lower()


def _safe_locator(scanner: ScannerKind, asset: Asset, svc: Optional[Service], finding: Optional[Finding]) -> str:
    parts = [f"scanner={scanner.value}", f"asset={asset.canonical_key}"]
    if svc is not None:
        parts.append(f"port={svc.port}/{svc.protocol}")
    if finding is not None:
        if finding.cve_ids:
            parts.append(f"cve={finding.cve_ids[0]}")
        elif finding.matcher_name:
            parts.append(f"matcher={finding.matcher_name}")
        if finding.matched_url:
            parts.append(f"matched_url={finding.matched_url}")
        parts.append(f"title={finding.title[:120]}")
    return redact_evidence_text(" ".join(parts))[:400]


def _resolve_single_bbot_origin(modules: set[str]) -> str:
    """Return BBOT module name when all records share one canonical upstream, else ''."""
    cleaned = {str(m or "").strip().lower() for m in modules if str(m or "").strip()}
    if not cleaned:
        return ""
    canonical_keys = {
        epistemic.canonical_upstream(
            ClaimSource(
                source_tool="bbot",
                upstream_origin=mod,
                artifact_id="bbot_probe",
            )
        )
        for mod in cleaned
    }
    if len(canonical_keys) == 1:
        return sorted(cleaned)[0]
    return ""


def _build_erkg_parse_output(
    *,
    scanner: ScannerKind,
    scope: ScopeConfig,
    gate: ScopeGate,
    scan_run_id: str,
    assets: list[Asset],
    services: list[Service],
    findings: list[Finding],
    evidences_by_finding: dict[str, FindingEvidence],
    warnings: list[str],
    parsed_assets: list[ParsedAssetRecord] = (),  # type: ignore[assignment]
    parsed_services: list[ParsedServiceRecord] = (),  # type: ignore[assignment]
    parsed_findings: list[ParsedFindingRecord] = (),  # type: ignore[assignment]
) -> ParseOutput:
    """Project normalized in-scope ledger entities into canonical ERKG candidates."""
    entities: list[EntityCandidate] = []
    relations: list[RelationCandidate] = []
    seen_entities: set[tuple[str, str]] = set()
    seen_relations: set[tuple[str, str, str, str, str]] = set()

    assets_by_id = {a.id: a for a in assets}
    services_by_id = {s.id: s for s in services}

    bbot_mods_by_host: dict[str, set[str]] = {}
    bbot_mods_by_svc: dict[tuple[str, str, int], set[str]] = {}
    bbot_mods_by_finding: dict[tuple[str, str], set[str]] = {}
    if scanner == ScannerKind.BBOT:
        for pa in parsed_assets:
            mod = str(pa.source_module or "").strip().lower()
            if not mod:
                continue
            for key in (pa.ip, *pa.hostnames, *pa.resolved_hosts, pa.raw_target):
                norm = str(key or "").strip().lower()
                if norm:
                    bbot_mods_by_host.setdefault(norm, set()).add(mod)
        for ps in parsed_services:
            mod = str(ps.source_module or "").strip().lower()
            if not mod:
                continue
            for key in (ps.ip, ps.host, *ps.hostnames, ps.raw_target):
                norm = str(key or "").strip().lower()
                if norm:
                    bbot_mods_by_host.setdefault(norm, set()).add(mod)
                    bbot_mods_by_svc.setdefault((norm, ps.protocol, ps.port), set()).add(mod)
        for pf in parsed_findings:
            mod = str(pf.source_module or "").strip().lower()
            if not mod:
                continue
            for key in (pf.ip, pf.input_host, *pf.hostnames, pf.raw_target):
                norm = str(key or "").strip().lower()
                if norm:
                    bbot_mods_by_host.setdefault(norm, set()).add(mod)
                    bbot_mods_by_finding.setdefault((norm, pf.title.strip().lower()), set()).add(mod)

    def _bbot_origin_for_asset(asset: Asset) -> str:
        if scanner != ScannerKind.BBOT:
            return ""
        mods: set[str] = set()
        for key in (asset.canonical_key, asset.canonical_ip, *asset.hostnames):
            norm = str(key or "").strip().lower()
            if norm:
                mods.update(bbot_mods_by_host.get(norm, ()))
        if not mods and isinstance(asset.host_metadata, dict):
            raw_mods = asset.host_metadata.get("bbot_modules")
            if isinstance(raw_mods, list):
                mods.update(str(m or "").strip().lower() for m in raw_mods if m)
        return _resolve_single_bbot_origin(mods)

    def _bbot_origin_for_service(asset: Asset, svc: Service) -> str:
        if scanner != ScannerKind.BBOT:
            return ""
        mods: set[str] = set()
        for key in (asset.canonical_key, asset.canonical_ip, *asset.hostnames):
            norm = str(key or "").strip().lower()
            if norm:
                mods.update(bbot_mods_by_svc.get((norm, svc.protocol, svc.port), ()))
        return _resolve_single_bbot_origin(mods) or _bbot_origin_for_asset(asset)

    def _bbot_origin_for_finding(asset: Asset, f: Finding) -> str:
        if scanner != ScannerKind.BBOT:
            return ""
        mods: set[str] = set()
        t_low = str(f.title or "").strip().lower()
        for key in (asset.canonical_key, asset.canonical_ip, *asset.hostnames):
            norm = str(key or "").strip().lower()
            if norm:
                mods.update(bbot_mods_by_finding.get((norm, t_low), ()))
        return _resolve_single_bbot_origin(mods) or _bbot_origin_for_asset(asset)

    # Open services & active findings touched in this scan run determine the active host anchors
    run_services = [
        s
        for s in services
        if s.last_seen_run_id == scan_run_id
        and s.status != FindingStatus.MITIGATED
        and str(s.state or "").strip().lower() in {"open", "open|filtered"}
    ]
    run_findings = [
        f
        for f in findings
        if f.last_seen_run_id == scan_run_id
        and f.status not in {FindingStatus.MITIGATED, FindingStatus.FALSE_POSITIVE}
    ]
    active_asset_ids = {s.asset_id for s in run_services} | {f.asset_id for f in run_findings}
    # For asset discovery scans (e.g., BBOT passive enumeration without findings/services), include all assets
    target_assets = (
        [a for a in assets if a.id in active_asset_ids]
        if active_asset_ids
        else list(assets)
    )

    # TLS cert hashes discovered per asset (for Rule 08 shared_infra_cluster)
    asset_tls_hashes: dict[str, str] = {}
    for svc in run_services:
        sha = _extract_tls_sha256(svc.tls_cert)
        if sha and svc.asset_id not in asset_tls_hashes:
            asset_tls_hashes[svc.asset_id] = sha

    def _add_entity(cand: EntityCandidate) -> None:
        key = (cand.type.value, cand.value.lower())
        if key in seen_entities:
            return
        seen_entities.add(key)
        entities.append(cand)

    def _add_relation(rel: RelationCandidate) -> None:
        key = (
            rel.subject_type.value,
            rel.subject_value.lower(),
            rel.predicate.value,
            rel.object_type.value,
            rel.object_value.lower(),
        )
        if key in seen_relations:
            return
        seen_relations.add(key)
        relations.append(rel)

    def _asset_hosts_and_primary(asset: Asset) -> tuple[list[tuple[EntityType, str]], Optional[tuple[EntityType, str]]]:
        hosts: list[tuple[EntityType, str]] = []
        primary: Optional[tuple[EntityType, str]] = None
        if asset.canonical_ip:
            hosts.append((EntityType.IP, asset.canonical_ip))
            primary = (EntityType.IP, asset.canonical_ip)
        for raw_hn in asset.hostnames:
            hn = str(raw_hn or "").strip().lower()
            if not hn or normalize_ip(hn) is not None:
                continue
            if _is_denied_third_party(hn, scope) or not gate.is_hostname_permitted(hn):
                continue
            htype = EntityType.DOMAIN
            hosts.append((htype, hn))
            if primary is None:
                primary = (htype, hn)
        if primary is None and asset.canonical_key:
            ck = asset.canonical_key.strip().lower()
            if normalize_ip(ck) is not None:
                primary = (EntityType.IP, ck)
                hosts.append(primary)
            elif not _is_denied_third_party(ck, scope) and gate.is_hostname_permitted(ck):
                primary = (EntityType.DOMAIN, ck)
                hosts.append(primary)
        return hosts, primary

    # Directness rule: BBOT discovery/passive findings stay direct=False unless CONFIRMED;
    # Nmap & Nuclei active/direct scan observations are direct=True.
    def _is_direct_finding(f: Finding) -> bool:
        if scanner == ScannerKind.BBOT:
            return f.confidence == Confidence.CONFIRMED
        return True

    for asset in target_assets:
        hosts, primary = _asset_hosts_and_primary(asset)
        tls_sha = asset_tls_hashes.get(asset.id, "")
        os_cpe = str(asset.os_cpe_23 or "").strip()
        locator = _safe_locator(scanner, asset, None, None)
        asset_origin = _bbot_origin_for_asset(asset)

        ip_val = asset.canonical_ip
        for htype, hval in hosts:
            attrs: dict[str, Any] = {}
            if tls_sha:
                attrs["tls_sha256"] = tls_sha
            if os_cpe and htype == EntityType.IP:
                attrs["os_cpe_23"] = os_cpe
            _add_entity(
                EntityCandidate(
                    type=htype,
                    value=hval,
                    confidence=0.90 if scanner != ScannerKind.BBOT else 0.78,
                    evidence=locator,
                    attributes=attrs,
                    direct=(scanner != ScannerKind.BBOT),
                    upstream_origin=asset_origin,
                )
            )
            if ip_val and htype != EntityType.IP:
                _add_relation(
                    RelationCandidate(
                        subject_type=htype,
                        subject_value=hval,
                        predicate=EdgeType.RESOLVES_TO,
                        object_type=EntityType.IP,
                        object_value=ip_val,
                        confidence=0.90 if scanner != ScannerKind.BBOT else 0.78,
                        evidence=locator,
                        direct=(scanner != ScannerKind.BBOT),
                        upstream_origin=asset_origin,
                    )
                )

    for svc in run_services:
        asset = assets_by_id.get(svc.asset_id)
        if asset is None:
            continue
        hosts, primary = _asset_hosts_and_primary(asset)
        if primary is None:
            continue
        port_val = f"{svc.port}/{svc.protocol}"
        svc_val = _service_label(svc)
        locator = _safe_locator(scanner, asset, svc, None)
        svc_origin = _bbot_origin_for_service(asset, svc)

        # LF-11: keep PORT strictly lean (port, protocol, state only)
        port_attrs = {"port": svc.port, "protocol": svc.protocol, "state": svc.state}
        _add_entity(
            EntityCandidate(
                type=EntityType.PORT,
                value=port_val,
                confidence=0.90,
                metadata=dict(port_attrs),
                attributes=dict(port_attrs),
                evidence=locator,
                direct=True,
                upstream_origin=svc_origin,
            )
        )

        # Rich service banner/product/version/CPE/title/TLS cert strictly on SERVICE
        svc_name = (svc.service_name or "unknown").strip().lower()
        svc_attrs: dict[str, Any] = {
            "port": svc.port,
            "protocol": svc.protocol,
            "service_name": svc_name,
        }
        if svc.product:
            svc_attrs["product"] = redact_evidence_text(svc.product)
        if svc.version:
            svc_attrs["version"] = redact_evidence_text(svc.version)
        if svc.tunnel:
            svc_attrs["tunnel"] = redact_evidence_text(svc.tunnel)
        if svc.http_title:
            svc_attrs["http_title"] = redact_evidence_text(svc.http_title)[:200]
        if svc.cpe_23:
            svc_attrs["cpe_23"] = svc.cpe_23[0]
        tls_sha = _extract_tls_sha256(svc.tls_cert)
        if tls_sha:
            svc_attrs["tls_sha256"] = tls_sha

        svc_meta = dict(svc_attrs)
        svc_meta["state"] = svc.state
        if svc.cpe_23:
            svc_meta["cpe_23_list"] = list(svc.cpe_23)
        if svc.tls_cert:
            svc_meta["tls_cert"] = svc.tls_cert

        _add_entity(
            EntityCandidate(
                type=EntityType.SERVICE,
                value=svc_val,
                confidence=0.90,
                metadata=svc_meta,
                attributes=svc_attrs,
                evidence=locator,
                direct=True,
                upstream_origin=svc_origin,
            )
        )

        # Connect Host -> PORT / SERVICE and SERVICE -> ASSOCIATED_WITH -> PORT
        for htype, hval in hosts[:2]:
            _add_relation(
                RelationCandidate(
                    subject_type=htype,
                    subject_value=hval,
                    predicate=EdgeType.ASSOCIATED_WITH,
                    object_type=EntityType.PORT,
                    object_value=port_val,
                    confidence=0.90,
                    evidence=locator,
                    direct=True,
                    upstream_origin=svc_origin,
                )
            )
            _add_relation(
                RelationCandidate(
                    subject_type=htype,
                    subject_value=hval,
                    predicate=EdgeType.ASSOCIATED_WITH,
                    object_type=EntityType.SERVICE,
                    object_value=svc_val,
                    confidence=0.90,
                    evidence=locator,
                    direct=True,
                    upstream_origin=svc_origin,
                )
            )
        _add_relation(
            RelationCandidate(
                subject_type=EntityType.SERVICE,
                subject_value=svc_val,
                predicate=EdgeType.ASSOCIATED_WITH,
                object_type=EntityType.PORT,
                object_value=port_val,
                confidence=0.90,
                evidence=locator,
                direct=True,
                upstream_origin=svc_origin,
            )
        )

    for f in run_findings:
        asset = assets_by_id.get(f.asset_id)
        if asset is None:
            continue
        hosts, primary = _asset_hosts_and_primary(asset)
        if primary is None:
            continue
        svc = services_by_id.get(f.service_id) if f.service_id else None
        ev = evidences_by_finding.get(f.id)
        locator = _safe_locator(scanner, asset, svc, f)
        finding_origin = _bbot_origin_for_finding(asset, f)
        direct_flag = _is_direct_finding(f)
        sev_lower = _normalize_vuln_severity(f.severity.value)
        clean_title = redact_evidence_text(f.title)

        url_candidate_ok = False
        matched_url = str(f.matched_url or "").strip()
        if matched_url.startswith(("http://", "https://")):
            try:
                uhost = (urlsplit(matched_url).hostname or "").strip().lower()
            except ValueError:
                uhost = ""
            if uhost and not _is_denied_third_party(uhost, scope) and gate.is_url_permitted(matched_url):
                url_candidate_ok = True
                url_attrs: dict[str, Any] = {}
                if ev is not None and ev.redacted_response:
                    status_match = re.match(r"^HTTP/\d(?:\.\d)?\s+(\d{3})\b", ev.redacted_response.lstrip())
                    if status_match:
                        url_attrs["status_code"] = status_match.group(1)
                if "public" in clean_title.lower() and (
                    "bucket" in clean_title.lower() or "s3" in clean_title.lower() or "blob" in clean_title.lower()
                ):
                    url_attrs["exposure"] = "public_listable"
                _add_entity(
                    EntityCandidate(
                        type=EntityType.URL,
                        value=matched_url,
                        confidence=0.85 if direct_flag else 0.70,
                        evidence=locator,
                        attributes=url_attrs,
                        direct=direct_flag,
                        upstream_origin=finding_origin,
                    )
                )
                _add_relation(
                    RelationCandidate(
                        subject_type=primary[0],
                        subject_value=primary[1],
                        predicate=EdgeType.ASSOCIATED_WITH,
                        object_type=EntityType.URL,
                        object_value=matched_url,
                        confidence=0.85 if direct_flag else 0.70,
                        evidence=locator,
                        direct=direct_flag,
                        upstream_origin=finding_origin,
                    )
                )

        vuln_targets = [cve.upper() for cve in f.cve_ids if cve] or [clean_title[:200]]
        raw_sum = (ev.raw_summary if ev else "").lower()

        for vlabel in vuln_targets:
            vuln_attrs: dict[str, Any] = {
                "severity": sev_lower,
                "template_id": redact_evidence_text(f.matcher_name or f.tool.value or ""),
            }
            if f.cve_ids:
                vuln_attrs["cve"] = vlabel if vlabel.startswith("CVE-") else f.cve_ids[0].upper()
            if f.cvss_score is not None:
                vuln_attrs["cvss_v3"] = f.cvss_score
            if f.epss_score is not None:
                vuln_attrs["epss_score"] = f.epss_score
            if "cisa_kev" in raw_sum or "cisa-kev" in raw_sum or "kev" in clean_title.lower():
                vuln_attrs["cisa_kev"] = "true"
            if f.cwe_ids:
                vuln_attrs["cwe"] = ", ".join(f.cwe_ids)
            if url_candidate_ok:
                vuln_attrs["matched_at"] = matched_url
            if "takeover" in clean_title.lower():
                vuln_attrs["takeover"] = "true"
            if "bucket" in clean_title.lower() and ("public" in clean_title.lower() or "public" in raw_sum):
                vuln_attrs["exposure"] = "public_listable"

            vuln_meta = {
                "severity": sev_lower,
                "title": clean_title,
                "cve": vuln_attrs.get("cve", ""),
                "cvss_v3": f.cvss_score,
                "epss_score": f.epss_score,
                "matched_at": matched_url if url_candidate_ok else "",
                "status": f.status.value,
            }

            _add_entity(
                EntityCandidate(
                    type=EntityType.VULNERABILITY,
                    value=vlabel,
                    confidence=0.90 if direct_flag else 0.72,
                    metadata=vuln_meta,
                    attributes=vuln_attrs,
                    evidence=locator,
                    direct=direct_flag,
                    upstream_origin=finding_origin,
                )
            )
            for htype, hval in hosts:
                _add_relation(
                    RelationCandidate(
                        subject_type=htype,
                        subject_value=hval,
                        predicate=EdgeType.HAS_VULNERABILITY,
                        object_type=EntityType.VULNERABILITY,
                        object_value=vlabel,
                        confidence=0.90 if direct_flag else 0.72,
                        evidence=locator,
                        direct=direct_flag,
                        upstream_origin=finding_origin,
                    )
                )
            if url_candidate_ok:
                _add_relation(
                    RelationCandidate(
                        subject_type=EntityType.URL,
                        subject_value=matched_url,
                        predicate=EdgeType.HAS_VULNERABILITY,
                        object_type=EntityType.VULNERABILITY,
                        object_value=vlabel,
                        confidence=0.90 if direct_flag else 0.72,
                        evidence=locator,
                        direct=direct_flag,
                        upstream_origin=finding_origin,
                    )
                )

    return ParseOutput(entities=entities, relations=relations, warnings=list(warnings))


def _append_ingest_audit_event(
    erkg_store: ERKGStore,
    *,
    case_id: str,
    profile: str,
    scanner: ScannerKind,
    allowed: bool,
    rule_reason_code: str,
    error_code: Optional[str],
    roe_id: str,
    roe_signer_key_id: str,
    roe_trust_status: str,
    raw_upload_sha256: str,
    stored_artifact_sha256: str,
    redactions_applied: int,
    parsed_records: int,
    quarantined_out_of_scope: int,
    truncated: bool,
    malformed_lines: int,
    strict_scope: bool,
) -> PolicyAuditEvent:
    now = utc_now()
    event_id = short_id("paudit", case_id, rule_reason_code, raw_upload_sha256, now)
    details = {
        "roe_id": roe_id,
        "raw_upload_sha256": raw_upload_sha256,
        "stored_artifact_sha256": stored_artifact_sha256,
        "redactions_applied": int(redactions_applied),
        "scanner": scanner.value,
        "parsed_records": int(parsed_records),
        "quarantined_out_of_scope": int(quarantined_out_of_scope),
        "truncated": bool(truncated),
        "malformed_lines": int(malformed_lines),
        "strict_scope": bool(strict_scope),
    }
    event = PolicyAuditEvent(
        seq=0,
        event_id=event_id,
        investigation_id=case_id,
        timestamp_utc=now,
        tool_id=f"ingest_{scanner.value}",
        entity_id="",
        execution_mode="INGEST",
        impact_level="external_import",
        profile=profile,
        allowed=allowed,
        error_code=error_code,
        rule_reason_code=rule_reason_code,
        params_sha256=raw_upload_sha256,
        targets_sha256=stored_artifact_sha256 or raw_upload_sha256,
        roe_id=roe_id,
        roe_signer_key_id=roe_signer_key_id,
        roe_trust_status=roe_trust_status,
        details=details,
        prev_hash="",
        entry_hash="",
    )
    return erkg_store.append_policy_event(case_id, event=event)


def ingest_scanner_into_case(
    service: Any,
    case_id: str,
    raw_bytes: bytes,
    *,
    filename: str = "",
    strict_scope: bool = False,
    scanner_hint: Optional[str] = None,
    engagement_store: Optional[EngagementStore] = None,
    max_bytes: int = DEFAULT_MAX_BYTES,
) -> CaseIngestSummary:
    """Ingest a scanner output file into both ``engagements.sqlite3`` and the Case ERKG."""
    if len(raw_bytes) > max_bytes:
        raise ValueError(f"Upload stream exceeded {max_bytes} byte limit")

    eng = service.engine()
    try:
        erkg_store = eng.open_store(case_id)
    except Exception as exc:
        raise LookupError(f"investigation not found: {case_id}") from exc

    owns_store = False
    if engagement_store is None:
        ledger_path = Path(eng.state_root()).resolve() / "engagements.sqlite3"
        engagement_store = EngagementStore(ledger_path)
        owns_store = True

    try:
        inv = erkg_store.get_investigation(case_id)
        if inv is None:
            raise LookupError(f"investigation not found: {case_id}")
        scope = inv.config.scope

        # Phase A: hash, sniff, scrub raw custody bytes, validate RoE & pre-evaluate scope (ZERO DB writes)
        raw_upload_sha256 = hashlib.sha256(raw_bytes).hexdigest()
        fmt = _resolve_sniffed_format(raw_bytes, scanner_hint, filename=filename)
        effective_hint = scanner_hint
        if not effective_hint:
            if fmt == SniffedFormat.NUCLEI_JSONL:
                effective_hint = "nuclei"
            elif fmt == SniffedFormat.BBOT_JSONL:
                effective_hint = "bbot"
        redacted_bytes, redactions_applied = redact_raw_artifact_bytes(raw_bytes)
        stored_artifact_sha256 = hashlib.sha256(redacted_bytes).hexdigest()

        # Tier 1: Strict Idempotent Replay before any mutation
        existing_eng = engagement_store.get_engagement_by_case_id(case_id)
        if existing_eng is not None:
            existing_run = engagement_store.get_scan_run_by_sha256(existing_eng.id, raw_upload_sha256)
            if existing_run is not None:
                _validate_case_roe(scope)
                replay_tool = _canonical_source_tool(existing_run.scanner)
                replay_id = short_id("art", case_id, replay_tool, stored_artifact_sha256)
                existing_arts = erkg_store.list_artifacts(case_id)
                matching_art = next(
                    (a for a in existing_arts if a.artifact_id == replay_id
                     and a.raw_output_sha256 == stored_artifact_sha256),
                    None,
                )
                if matching_art is None:
                    raise ValueError("Prior import has no matching case evidence. Review both stores before retrying.")
                raw_dir = eng.paths(case_id).raw.resolve()
                expected_name = (
                    f"ingest_{existing_run.scanner.value}_{stored_artifact_sha256[:16]}"
                    f".{_artifact_extension(fmt)}"
                )
                raw_path = (raw_dir / expected_name).resolve()
                if matching_art.raw_output_path != f"raw/{expected_name}" or raw_path.parent != raw_dir:
                    raise ValueError("Prior import evidence has an unexpected path. Review the case before retrying.")
                try:
                    with raw_path.open("rb") as saved:
                        saved_digest = hashlib.file_digest(saved, "sha256").hexdigest()
                except OSError as exc:
                    raise ValueError("Prior import evidence cannot be read. Review the case before retrying.") from exc
                if saved_digest != stored_artifact_sha256:
                    raise ValueError("Prior import evidence differs from its recorded digest. Review the case before retrying.")
                attack_paths = [
                    f.model_dump(mode="json") for f in evaluate_correlation(erkg_store, case_id)
                ]
                return CaseIngestSummary(
                    case_id=case_id,
                    engagement_id=existing_eng.id,
                    scan_run_id=existing_run.id,
                    artifact_id=matching_art.artifact_id,
                    raw_upload_sha256=raw_upload_sha256,
                    stored_artifact_sha256=stored_artifact_sha256,
                    redactions_applied=redactions_applied,
                    idempotent_replay=True,
                    scanner=existing_run.scanner.value,
                    parsed_records=existing_run.parsed_records,
                    in_scope_assets=len(engagement_store.list_assets(existing_eng.id)),
                    in_scope_services=len(engagement_store.list_services(existing_eng.id)),
                    in_scope_findings=len(engagement_store.list_findings(existing_eng.id)),
                    quarantined_out_of_scope=existing_run.quarantined_out_of_scope,
                    correlated_issues=len(engagement_store.list_correlated_issues(existing_eng.id)),
                    attack_paths_triggered=len(attack_paths),
                    attack_paths=attack_paths,
                    truncated=existing_run.truncated,
                    malformed_lines=existing_run.malformed_lines,
                    strict_scope=strict_scope,
                    warnings=list(existing_run.warnings),
                )

        roe_id, roe_signer_key_id, roe_trust_status = _validate_case_roe(scope)
        pre_gate = ScopeGate.from_scope_config(scope, engagement_id=case_id)
        scan_meta, p_assets, p_services, p_findings = _parse_for_precheck(
            raw_bytes, fmt, max_bytes=max_bytes
        )
        pre_quarantined = _count_precheck_quarantined(
            pre_gate, scan_meta, p_assets, p_services, p_findings
        )

        if strict_scope and pre_quarantined > 0:
            _append_ingest_audit_event(
                erkg_store,
                case_id=case_id,
                profile=scope.profile.value,
                scanner=scan_meta.scanner,
                allowed=False,
                rule_reason_code="ingest_rejected_strict_scope",
                error_code=ErrorCode.SCOPE_BLOCKED.value,
                roe_id=roe_id,
                roe_signer_key_id=roe_signer_key_id,
                roe_trust_status=roe_trust_status,
                raw_upload_sha256=raw_upload_sha256,
                stored_artifact_sha256="",
                redactions_applied=redactions_applied,
                parsed_records=scan_meta.parsed_records,
                quarantined_out_of_scope=pre_quarantined,
                truncated=scan_meta.truncated,
                malformed_lines=scan_meta.malformed_lines,
                strict_scope=True,
            )
            reject_summary = CaseIngestSummary(
                case_id=case_id,
                engagement_id=existing_eng.id if existing_eng is not None else "",
                raw_upload_sha256=raw_upload_sha256,
                stored_artifact_sha256="",
                redactions_applied=redactions_applied,
                idempotent_replay=False,
                scanner=scan_meta.scanner.value,
                parsed_records=scan_meta.parsed_records,
                quarantined_out_of_scope=pre_quarantined,
                truncated=scan_meta.truncated,
                malformed_lines=scan_meta.malformed_lines,
                strict_scope=True,
                warnings=list(scan_meta.warnings),
            ).model_dump(mode="json")
            raise StrictScopeViolationError(
                f"Strict RoE scope rejected {scan_meta.scanner.value} import: "
                f"{pre_quarantined} record(s) fell outside authorized scope",
                summary=reject_summary,
            )

        # Phase B: Commit case-linked Engagement, redacted ProofPack artifact, ERKG & audit chain
        linked_eng = engagement_store.get_or_create_engagement_for_case(
            case_id,
            client_name=inv.title or case_id,
            roe_reference=roe_id,
        )
        gate = ScopeGate.from_scope_config(scope, engagement_id=linked_eng.id)
        engagement_store.replace_scope_rules(linked_eng.id, gate.compiled_rules)

        pipeline = IngestionPipeline(engagement_store)
        import_res = pipeline.ingest_bytes(
            linked_eng.id,
            raw_bytes,
            scanner_hint=effective_hint,
            max_bytes=max_bytes,
            scope_gate=gate,
        )

        raw_filename = f"ingest_{scan_meta.scanner.value}_{stored_artifact_sha256[:16]}.{_artifact_extension(fmt)}"
        raw_rel_path = f"raw/{raw_filename}"
        raw_disk_path = eng.paths(case_id).raw / raw_filename
        _atomic_write_bytes(raw_disk_path, redacted_bytes)

        source_tool = _canonical_source_tool(scan_meta.scanner)
        ts_now = utc_now()
        artifact_id = short_id("art", case_id, source_tool, stored_artifact_sha256)
        snippet_preview = redact_evidence_text(
            f"External {scan_meta.scanner.value} scan: parsed={import_res.scan_run.parsed_records}, "
            f"assets={import_res.in_scope_assets}, services={import_res.in_scope_services}, "
            f"findings={import_res.in_scope_findings}, quarantined={import_res.quarantined_out_of_scope}"
        )
        artifact = EvidenceArtifact(
            artifact_id=artifact_id,
            investigation_id=case_id,
            source_tool=source_tool,
            invocation_params_hash=invocation_hash(
                source_tool,
                {"case_id": case_id, "raw_upload_sha256": raw_upload_sha256},
            ),
            timestamp_utc=ts_now,
            raw_evidence_snippet=snippet_preview,
            raw_output_sha256=stored_artifact_sha256,
            parser_version="3.0.0",
            epistemic_status=EpistemicStatus.SINGLE_SOURCE_LEAD,
            confidence=epistemic.reliability_for_tool(source_tool),
            raw_output_path=raw_rel_path,
            stdout_bytes=len(redacted_bytes),
            truncated=import_res.scan_run.truncated,
        )

        assets = engagement_store.list_assets(linked_eng.id)
        services = engagement_store.list_services(linked_eng.id)
        findings = engagement_store.list_findings(linked_eng.id)
        evidences_by_finding: dict[str, FindingEvidence] = {}
        for f in findings:
            ev_list = engagement_store.list_finding_evidence(f.id)
            match_ev = next((e for e in ev_list if e.scan_run_id == import_res.scan_run.id), None)
            if match_ev is not None:
                evidences_by_finding[f.id] = match_ev
            elif ev_list:
                evidences_by_finding[f.id] = ev_list[-1]

        parse_output = _build_erkg_parse_output(
            scanner=scan_meta.scanner,
            scope=scope,
            gate=gate,
            scan_run_id=import_res.scan_run.id,
            assets=assets,
            services=services,
            findings=findings,
            evidences_by_finding=evidences_by_finding,
            warnings=import_res.warnings,
            parsed_assets=p_assets,
            parsed_services=p_services,
            parsed_findings=p_findings,
        )

        with erkg_store.transaction():
            erkg_store.add_artifact(artifact)
            ingestor = EvidenceIngestor(erkg_store)
            ingestor.ingest(
                case_id,
                parse_output,
                artifact_id=artifact.artifact_id,
                tool_id=source_tool,
                accepted_types=[
                    EntityType.IP,
                    EntityType.DOMAIN,
                    EntityType.SUBDOMAIN,
                    EntityType.PORT,
                    EntityType.SERVICE,
                    EntityType.URL,
                    EntityType.VULNERABILITY,
                ],
                timestamp=ts_now,
            )
            _append_ingest_audit_event(
                erkg_store,
                case_id=case_id,
                profile=scope.profile.value,
                scanner=scan_meta.scanner,
                allowed=True,
                rule_reason_code="INGEST_ALLOWED",
                error_code=None,
                roe_id=roe_id,
                roe_signer_key_id=roe_signer_key_id,
                roe_trust_status=roe_trust_status,
                raw_upload_sha256=raw_upload_sha256,
                stored_artifact_sha256=stored_artifact_sha256,
                redactions_applied=redactions_applied,
                parsed_records=import_res.scan_run.parsed_records,
                quarantined_out_of_scope=import_res.quarantined_out_of_scope,
                truncated=import_res.scan_run.truncated,
                malformed_lines=import_res.scan_run.malformed_lines,
                strict_scope=strict_scope,
            )

        correlated_issues = engagement_store.list_correlated_issues(linked_eng.id)
        attack_paths = [
            f.model_dump(mode="json") for f in evaluate_correlation(erkg_store, case_id)
        ]

        return CaseIngestSummary(
            case_id=case_id,
            engagement_id=linked_eng.id,
            scan_run_id=import_res.scan_run.id,
            artifact_id=artifact.artifact_id,
            raw_upload_sha256=raw_upload_sha256,
            stored_artifact_sha256=stored_artifact_sha256,
            redactions_applied=redactions_applied,
            idempotent_replay=False,
            scanner=scan_meta.scanner.value,
            parsed_records=import_res.scan_run.parsed_records,
            in_scope_assets=import_res.in_scope_assets,
            in_scope_services=import_res.in_scope_services,
            in_scope_findings=import_res.in_scope_findings,
            quarantined_out_of_scope=import_res.quarantined_out_of_scope,
            correlated_issues=len(correlated_issues),
            attack_paths_triggered=len(attack_paths),
            attack_paths=attack_paths,
            truncated=import_res.scan_run.truncated,
            malformed_lines=import_res.scan_run.malformed_lines,
            strict_scope=strict_scope,
            warnings=list(import_res.warnings),
        )
    finally:
        erkg_store.close()
        if owns_store:
            engagement_store.close()
