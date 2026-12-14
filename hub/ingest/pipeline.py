"""End-to-end streaming ingestion pipeline: sniff -> parse -> redact -> scope -> dedup -> store."""

from __future__ import annotations

import hashlib
import io
import tempfile
from pathlib import Path
from typing import Any, BinaryIO, Optional

from hub.ingest.bbot_parser import parse_bbot_stream
from hub.ingest.dedup import (
    compute_correlation_keys,
    compute_effective_confidence,
    compute_effective_severity,
    compute_finding_fingerprint,
    next_status_on_seen,
    should_auto_mitigate,
)
from hub.ingest.models import (
    Asset,
    CorrelatedIssue,
    DiffSummary,
    Finding,
    FindingEvidence,
    FindingStatus,
    ImportResult,
    OutOfScopeObservation,
    ParsedAssetRecord,
    ParsedFindingRecord,
    ParsedScanMetadata,
    ParsedServiceRecord,
    ScanRun,
    ScannerKind,
    Service,
    SniffedFormat,
    utc_now_iso,
)
from hub.ingest.nmap_parser import DEFAULT_MAX_BYTES, parse_nmap_stream
from hub.ingest.normalize import (
    cpe22_to_23,
    normalize_confidence,
    normalize_hostname,
    normalize_ip,
    normalize_severity,
    normalize_url_origin_and_path,
)
from hub.ingest.nuclei_parser import parse_nuclei_stream
from hub.ingest.redact import redact_evidence_text
from hub.ingest.scope import ScopeGate
from hub.ingest.sniff import SNIFF_PREFIX_BYTES, sniff_format
from hub.ingest.store import EngagementStore

__all__ = [
    "EngagementNotFoundError",
    "StreamSizeLimitError",
    "UnsupportedFormatError",
    "IngestionPipeline",
]

_SPOOL_THRESHOLD_BYTES = 1_048_576  # 1 MiB RAM spool before rolling to disk
_CHUNK_BYTES = 65536


class EngagementNotFoundError(LookupError):
    """Raised when an import targets an unknown engagement ID."""


class UnsupportedFormatError(ValueError):
    """Raised when content-first sniffing cannot recognize Nmap/Nuclei/BBOT output."""


class StreamSizeLimitError(ValueError):
    """Raised when uploaded stream exceeds the configured byte limit."""


def _merge_metadata(dst: dict[str, Any], src: dict[str, Any]) -> dict[str, Any]:
    merged = dict(dst)
    for k, v in src.items():
        if v is None or v == "" or v == [] or v == {}:
            continue
        if isinstance(v, dict) and isinstance(merged.get(k), dict):
            nested = dict(merged[k])
            nested.update(v)
            merged[k] = nested
        elif isinstance(v, list) and isinstance(merged.get(k), list):
            items = list(merged[k])
            for elem in v:
                if elem not in items:
                    items.append(elem)
            merged[k] = items
        else:
            merged[k] = v
    return merged


class IngestionPipeline:
    """Transactional orchestrator for hardened multi-scanner ingestion."""

    def __init__(self, store: EngagementStore) -> None:
        self.store = store

    def ingest_bytes(
        self,
        engagement_id: str,
        data: bytes,
        *,
        scanner_hint: Optional[str] = None,
        max_bytes: int = DEFAULT_MAX_BYTES,
        scope_gate: Optional[ScopeGate] = None,
    ) -> ImportResult:
        return self.ingest_stream(
            engagement_id,
            io.BytesIO(data),
            scanner_hint=scanner_hint,
            max_bytes=max_bytes,
            scope_gate=scope_gate,
        )

    def ingest_file(
        self,
        engagement_id: str,
        path: str | Path,
        *,
        scanner_hint: Optional[str] = None,
        max_bytes: int = DEFAULT_MAX_BYTES,
        scope_gate: Optional[ScopeGate] = None,
    ) -> ImportResult:
        with Path(path).open("rb") as fh:
            return self.ingest_stream(
                engagement_id,
                fh,
                scanner_hint=scanner_hint,
                max_bytes=max_bytes,
                scope_gate=scope_gate,
            )

    def ingest_stream(
        self,
        engagement_id: str,
        stream: BinaryIO,
        *,
        scanner_hint: Optional[str] = None,
        max_bytes: int = DEFAULT_MAX_BYTES,
        scope_gate: Optional[ScopeGate] = None,
    ) -> ImportResult:
        eng = self.store.get_engagement(engagement_id)
        if eng is None:
            raise EngagementNotFoundError(f"Engagement not found: {engagement_id}")

        hasher = hashlib.sha256()
        prefix_buf = bytearray()
        total_bytes = 0
        has_non_ws = False

        with tempfile.SpooledTemporaryFile(max_size=_SPOOL_THRESHOLD_BYTES, mode="w+b") as spool:
            while True:
                chunk = stream.read(_CHUNK_BYTES)
                if not chunk:
                    break
                if not has_non_ws and chunk.strip():
                    has_non_ws = True
                total_bytes += len(chunk)
                if total_bytes > max_bytes:
                    raise StreamSizeLimitError(f"Upload stream exceeded {max_bytes} byte limit")
                hasher.update(chunk)
                if len(prefix_buf) < SNIFF_PREFIX_BYTES:
                    needed = SNIFF_PREFIX_BYTES - len(prefix_buf)
                    prefix_buf.extend(chunk[:needed])
                spool.write(chunk)

            artifact_sha256 = hasher.hexdigest()

            # Tier 1: Upload Idempotency
            existing_run = self.store.get_scan_run_by_sha256(engagement_id, artifact_sha256)
            if existing_run is not None:
                return ImportResult(
                    engagement_id=engagement_id,
                    scan_run=existing_run,
                    idempotent_duplicate=True,
                    warnings=list(existing_run.warnings),
                )

            fmt = sniff_format(bytes(prefix_buf))
            hint = (scanner_hint or "").strip().lower()
            if fmt == SniffedFormat.UNKNOWN_XML:
                raise UnsupportedFormatError("Unrecognized XML payload (expected Nmap XML)")
            if fmt == SniffedFormat.UNKNOWN:
                if hint == "nuclei":
                    fmt = SniffedFormat.NUCLEI_JSONL
                elif hint == "bbot" and not has_non_ws:
                    fmt = SniffedFormat.BBOT_JSONL
                else:
                    raise UnsupportedFormatError(
                        "Unsupported or unrecognized scanner artifact content"
                    )

            spool.seek(0)
            if fmt == SniffedFormat.NMAP_XML:
                scan_meta, p_assets, p_services, p_findings = parse_nmap_stream(
                    spool, max_bytes=max_bytes
                )
            elif fmt in (SniffedFormat.NUCLEI_JSONL, SniffedFormat.NUCLEI_JSON_ARRAY):
                scan_meta, p_assets, p_services, p_findings = parse_nuclei_stream(
                    spool, fmt=fmt, max_total_bytes=max_bytes
                )
            elif fmt == SniffedFormat.BBOT_JSONL:
                scan_meta, p_assets, p_services, p_findings = parse_bbot_stream(
                    spool, max_total_bytes=max_bytes
                )
            else:
                raise UnsupportedFormatError(f"Unsupported sniffed format: {fmt.value}")

        return self._commit_parsed_scan(
            engagement_id=engagement_id,
            artifact_sha256=artifact_sha256,
            scan_meta=scan_meta,
            parsed_assets=p_assets,
            parsed_services=p_services,
            parsed_findings=p_findings,
            scope_gate=scope_gate,
        )

    def _commit_parsed_scan(
        self,
        *,
        engagement_id: str,
        artifact_sha256: str,
        scan_meta: ParsedScanMetadata,
        parsed_assets: list[ParsedAssetRecord],
        parsed_services: list[ParsedServiceRecord],
        parsed_findings: list[ParsedFindingRecord],
        scope_gate: Optional[ScopeGate] = None,
    ) -> ImportResult:
        diff = DiffSummary()
        in_scope_asset_ids: set[str] = set()
        in_scope_service_ids: set[str] = set()
        in_scope_finding_ids: set[str] = set()
        quarantine_rows: list[OutOfScopeObservation] = []

        scan_run = ScanRun(
            engagement_id=engagement_id,
            scanner=scan_meta.scanner,
            scanner_version=scan_meta.scanner_version,
            artifact_sha256=artifact_sha256,
            started_at=scan_meta.started_at or utc_now_iso(),
            truncated=scan_meta.truncated,
            total_records=scan_meta.total_records,
            parsed_records=scan_meta.parsed_records,
            malformed_lines=scan_meta.malformed_lines,
            banner_lines_skipped=scan_meta.banner_lines_skipped,
            zero_findings_warning=scan_meta.zero_findings_warning,
            redacted_args=scan_meta.redacted_args,
            warnings=list(scan_meta.warnings),
        )

        with self.store.transaction():
            # Double-check idempotency inside transaction
            existing_inside = self.store.get_scan_run_by_sha256(engagement_id, artifact_sha256)
            if existing_inside is not None:
                return ImportResult(
                    engagement_id=engagement_id,
                    scan_run=existing_inside,
                    idempotent_duplicate=True,
                    warnings=list(existing_inside.warnings),
                )

            if scope_gate is not None:
                gate = scope_gate
            else:
                scope_rules = self.store.list_scope_rules(engagement_id)
                gate = ScopeGate(scope_rules)

            # Preload existing engagement state once for O(1) resolution inside 1 transaction
            existing_assets = self.store.list_assets(engagement_id)
            assets_by_id: dict[str, Asset] = {a.id: a for a in existing_assets}
            assets_by_key: dict[str, Asset] = {a.canonical_key: a for a in existing_assets}
            ip_to_asset: dict[str, Asset] = {
                a.canonical_ip: a for a in existing_assets if a.canonical_ip
            }
            host_to_asset: dict[str, Asset] = {}
            for a in existing_assets:
                for hn in a.hostnames:
                    host_to_asset.setdefault(hn, a)

            existing_services = self.store.list_services(engagement_id)
            services_by_id: dict[str, Service] = {s.id: s for s in existing_services}
            services_by_tuple: dict[tuple[str, str, int], Service] = {
                (s.asset_id, s.protocol, s.port): s for s in existing_services
            }

            existing_findings = self.store.list_findings(engagement_id)
            findings_by_id: dict[str, Finding] = {f.id: f for f in existing_findings}
            findings_by_fp: dict[str, Finding] = {
                f.fingerprint_sha256: f for f in existing_findings
            }

            existing_issues = self.store.list_correlated_issues(engagement_id)
            issues_by_id: dict[str, CorrelatedIssue] = {iss.id: iss for iss in existing_issues}
            issues_by_key: dict[tuple[str, str], CorrelatedIssue] = {
                (iss.asset_id, iss.correlation_key): iss for iss in existing_issues
            }
            issue_to_findings: dict[str, list[Finding]] = {}
            for f in existing_findings:
                if f.correlated_issue_id:
                    issue_to_findings.setdefault(f.correlated_issue_id, []).append(f)

            dirty_assets: dict[str, Asset] = {}
            dirty_services: dict[str, Service] = {}
            dirty_findings: dict[str, Finding] = {}
            dirty_issues: dict[str, CorrelatedIssue] = {}
            new_evidences: list[FindingEvidence] = []

            def _resolve_or_create_asset(
                raw_target: str,
                ip_raw: Optional[str],
                hostnames_raw: list[str],
                os_cpe_raw: Optional[str] = None,
                host_meta: Optional[dict[str, Any]] = None,
            ) -> Asset:
                ip_norm = normalize_ip(ip_raw)
                norm_hosts: list[str] = []
                for h in hostnames_raw:
                    nh = normalize_hostname(h)
                    if nh and normalize_ip(nh) is None and nh not in norm_hosts:
                        if gate.is_hostname_permitted(nh):
                            norm_hosts.append(nh)

                target_ip = ip_norm
                if not target_ip:
                    target_ip = normalize_ip(raw_target)
                if not norm_hosts and not target_ip:
                    cand_h = normalize_hostname(raw_target)
                    if cand_h:
                        norm_hosts.append(cand_h)

                canonical_key = target_ip or (norm_hosts[0] if norm_hosts else normalize_hostname(raw_target))
                matched: Optional[Asset] = None
                if target_ip and target_ip in ip_to_asset:
                    matched = ip_to_asset[target_ip]
                if matched is None:
                    for hn in norm_hosts:
                        if hn in host_to_asset:
                            matched = host_to_asset[hn]
                            break
                if matched is None and canonical_key in assets_by_key:
                    matched = assets_by_key[canonical_key]

                os_cpe_23 = cpe22_to_23(os_cpe_raw) if os_cpe_raw else None

                if matched is None:
                    asset = Asset(
                        engagement_id=engagement_id,
                        canonical_key=canonical_key,
                        canonical_ip=target_ip,
                        hostnames=norm_hosts,
                        os_cpe_23=os_cpe_23,
                        host_metadata=host_meta or {},
                    )
                    assets_by_id[asset.id] = asset
                    assets_by_key[asset.canonical_key] = asset
                    if asset.canonical_ip:
                        ip_to_asset[asset.canonical_ip] = asset
                    for hn in asset.hostnames:
                        host_to_asset.setdefault(hn, asset)
                    dirty_assets[asset.id] = asset
                    return asset

                # Merge onto existing canonical asset
                merged_hosts = list(matched.hostnames)
                changed = False
                for hn in norm_hosts:
                    if hn not in merged_hosts:
                        merged_hosts.append(hn)
                        host_to_asset.setdefault(hn, matched)
                        changed = True
                if target_ip and not matched.canonical_ip:
                    matched.canonical_ip = target_ip
                    ip_to_asset[target_ip] = matched
                    changed = True
                if os_cpe_23 and not matched.os_cpe_23:
                    matched.os_cpe_23 = os_cpe_23
                    changed = True
                if host_meta:
                    matched.host_metadata = _merge_metadata(matched.host_metadata, host_meta)
                    changed = True
                if changed:
                    matched.hostnames = merged_hosts
                    dirty_assets[matched.id] = matched
                return matched

            def _resolve_or_upsert_service(
                asset: Asset,
                protocol: str,
                port: int,
                *,
                state: str = "open",
                service_name: str = "unknown",
                tunnel: str = "",
                product: str = "",
                version: str = "",
                cpe_raw: list[str] = (),  # type: ignore[assignment]
                tls_cert: dict[str, Any] | None = None,
                http_title: str = "",
            ) -> Service:
                norm_cpes = [
                    c for c in (cpe22_to_23(raw) for raw in cpe_raw) if c is not None
                ]
                svc_key = (asset.id, protocol, port)
                existing = services_by_tuple.get(svc_key)
                if existing is None:
                    svc = Service(
                        engagement_id=engagement_id,
                        asset_id=asset.id,
                        protocol=protocol,  # type: ignore[arg-type]
                        port=port,
                        state=state,
                        service_name=service_name or "unknown",
                        tunnel=tunnel,
                        product=product,
                        version=version,
                        cpe_23=sorted(set(norm_cpes)),
                        tls_cert=tls_cert or {},
                        http_title=http_title,
                        status=FindingStatus.OPEN,
                        first_seen_run_id=scan_run.id,
                        last_seen_run_id=scan_run.id,
                    )
                    services_by_id[svc.id] = svc
                    services_by_tuple[svc_key] = svc
                    dirty_services[svc.id] = svc
                    diff.new_services += 1
                    return svc

                prev_status = existing.status
                new_status = next_status_on_seen(prev_status)
                if prev_status == FindingStatus.MITIGATED and new_status == FindingStatus.REOPENED:
                    diff.reopened_services += 1

                merged_cpes = sorted(set(existing.cpe_23) | set(norm_cpes))
                existing.state = state
                if service_name and service_name != "unknown":
                    existing.service_name = service_name
                if tunnel:
                    existing.tunnel = tunnel
                if product:
                    existing.product = product
                if version:
                    existing.version = version
                existing.cpe_23 = merged_cpes
                if tls_cert:
                    existing.tls_cert = tls_cert
                if http_title:
                    existing.http_title = http_title
                existing.status = new_status
                existing.last_seen_run_id = scan_run.id
                dirty_services[existing.id] = existing
                return existing

            def _record_quarantine(
                raw_target: str,
                reason,
                scope_distance: Optional[int],
                detail: str,
            ) -> None:
                quarantine_rows.append(
                    OutOfScopeObservation(
                        engagement_id=engagement_id,
                        scan_run_id=scan_run.id,
                        scanner=scan_meta.scanner,
                        raw_target=raw_target[:500] or "unknown",
                        reason=reason,
                        scope_distance=scope_distance,
                        summary=redact_evidence_text(detail)[:500],
                    )
                )

            # 1. Process Parsed Assets
            for pa in parsed_assets:
                decision = gate.evaluate_target(
                    pa.raw_target,
                    scanner=scan_meta.scanner,
                    ip=pa.ip,
                    hostnames=pa.hostnames,
                    input_host=pa.input_host,
                    matched_url=pa.matched_url,
                    scope_distance=pa.scope_distance,
                )
                if not decision.allowed:
                    _record_quarantine(
                        pa.raw_target, decision.reason, pa.scope_distance, decision.detail
                    )
                    continue
                asset = _resolve_or_create_asset(
                    pa.raw_target,
                    pa.ip,
                    pa.hostnames,
                    os_cpe_raw=pa.os_cpe_raw,
                    host_meta=pa.host_metadata,
                )
                in_scope_asset_ids.add(asset.id)

            # 2. Process Parsed Services
            for ps in parsed_services:
                decision = gate.evaluate_target(
                    ps.raw_target,
                    scanner=scan_meta.scanner,
                    ip=ps.ip,
                    hostnames=ps.hostnames,
                    input_host=ps.input_host,
                    matched_url=ps.url,
                    scope_distance=ps.scope_distance,
                )
                if not decision.allowed:
                    _record_quarantine(
                        ps.raw_target, decision.reason, ps.scope_distance, decision.detail
                    )
                    continue
                asset = _resolve_or_create_asset(
                    ps.host or ps.raw_target,
                    ps.ip,
                    ps.hostnames,
                    host_meta=ps.host_metadata,
                )
                in_scope_asset_ids.add(asset.id)
                svc = _resolve_or_upsert_service(
                    asset,
                    ps.protocol,
                    ps.port,
                    state=ps.state,
                    service_name=ps.service_name,
                    tunnel=ps.tunnel,
                    product=ps.product,
                    version=ps.version,
                    cpe_raw=ps.cpe_raw,
                    tls_cert=ps.tls_cert,
                    http_title=ps.http_title,
                )
                in_scope_service_ids.add(svc.id)

            # 3. Process Parsed Findings + Tier 2 Deduplication + Tier 3 Correlation
            for pf in parsed_findings:
                decision = gate.evaluate_target(
                    pf.raw_target,
                    scanner=scan_meta.scanner,
                    ip=pf.ip,
                    hostnames=pf.hostnames,
                    input_host=pf.input_host,
                    matched_url=pf.matched_url,
                    scope_distance=pf.scope_distance,
                )
                if not decision.allowed:
                    _record_quarantine(
                        pf.raw_target, decision.reason, pf.scope_distance, decision.detail
                    )
                    continue

                asset = _resolve_or_create_asset(
                    pf.input_host or pf.raw_target,
                    pf.ip,
                    pf.hostnames,
                )
                in_scope_asset_ids.add(asset.id)

                svc: Optional[Service] = None
                if pf.port is not None and 1 <= pf.port <= 65535:
                    svc = services_by_tuple.get((asset.id, pf.protocol, pf.port))
                    if svc is None:
                        svc = _resolve_or_upsert_service(asset, pf.protocol, pf.port)
                    in_scope_service_ids.add(svc.id)

                norm_cpes = sorted({
                    c for c in (cpe22_to_23(raw) for raw in pf.cpe_raw) if c is not None
                })
                norm_matched_url = normalize_url_origin_and_path(pf.matched_url)
                fp = compute_finding_fingerprint(
                    pf.scanner,
                    asset.canonical_key,
                    matched_url=norm_matched_url,
                    template_id=pf.template_id,
                    matcher_name=pf.matcher_name,
                    protocol=pf.protocol,
                    port=pf.port,
                    script_id=pf.script_id,
                    cve_or_table_key=pf.cve_or_table_key,
                    finding_name=pf.title,
                )

                sev = normalize_severity(pf.severity)
                conf = normalize_confidence(pf.confidence)
                existing_f = findings_by_fp.get(fp)

                if existing_f is None:
                    finding = Finding(
                        engagement_id=engagement_id,
                        asset_id=asset.id,
                        service_id=svc.id if svc else None,
                        correlated_issue_id=None,
                        tool=pf.scanner,
                        fingerprint_sha256=fp,
                        title=pf.title,
                        severity=sev,
                        confidence=conf,
                        status=FindingStatus.OPEN,
                        cve_ids=list(pf.cve_ids),
                        cwe_ids=list(pf.cwe_ids),
                        cvss_score=pf.cvss_score,
                        cvss_vector=pf.cvss_vector,
                        epss_score=pf.epss_score,
                        epss_percentile=pf.epss_percentile,
                        cpe_23=norm_cpes,
                        matched_url=norm_matched_url,
                        matcher_name=pf.matcher_name,
                        first_seen_run_id=scan_run.id,
                        last_seen_run_id=scan_run.id,
                    )
                    findings_by_id[finding.id] = finding
                    findings_by_fp[fp] = finding
                    diff.new_findings += 1
                else:
                    finding = existing_f
                    prev_status = finding.status
                    new_status = next_status_on_seen(prev_status)
                    if prev_status == FindingStatus.MITIGATED and new_status == FindingStatus.REOPENED:
                        diff.reopened_findings += 1
                    else:
                        diff.refreshed_findings += 1
                    finding.status = new_status
                    finding.last_seen_run_id = scan_run.id
                    if svc and not finding.service_id:
                        finding.service_id = svc.id
                    if sev.rank > finding.severity.rank:
                        finding.severity = sev
                    if conf.rank > finding.confidence.rank:
                        finding.confidence = conf
                    finding.cve_ids = sorted(set(finding.cve_ids) | set(pf.cve_ids))
                    finding.cwe_ids = sorted(set(finding.cwe_ids) | set(pf.cwe_ids))
                    finding.cpe_23 = sorted(set(finding.cpe_23) | set(norm_cpes))
                    if pf.cvss_score is not None:
                        finding.cvss_score = pf.cvss_score
                    if pf.epss_score is not None:
                        finding.epss_score = pf.epss_score

                # Tier 3: Lossless Cross-Tool Correlation
                corr_keys = compute_correlation_keys(
                    svc.port if svc else pf.port,
                    finding.cve_ids,
                    finding.cpe_23,
                )
                if corr_keys:
                    corr_key = corr_keys[0]
                    issue = issues_by_key.get((asset.id, corr_key))
                    if issue is None:
                        issue = CorrelatedIssue(
                            engagement_id=engagement_id,
                            asset_id=asset.id,
                            service_id=svc.id if svc else None,
                            correlation_key=corr_key,
                            title=f"{finding.cve_ids[0]} ({finding.title})"
                            if finding.cve_ids
                            else finding.title,
                            effective_severity=finding.severity,
                            effective_confidence=finding.confidence,
                            manual_override=False,
                        )
                        issues_by_id[issue.id] = issue
                        issues_by_key[(asset.id, corr_key)] = issue
                        issue_to_findings[issue.id] = [finding]
                        finding.correlated_issue_id = issue.id
                        dirty_issues[issue.id] = issue
                        diff.correlated_issues_created += 1
                    else:
                        # Respect manual overrides if finding was already explicitly curated
                        if not issue.manual_override:
                            if finding.correlated_issue_id is None:
                                finding.correlated_issue_id = issue.id
                            linked = issue_to_findings.setdefault(issue.id, [])
                            if all(lf.id != finding.id for lf in linked):
                                linked.append(finding)
                            issue.effective_severity = compute_effective_severity(linked)
                            issue.effective_confidence = compute_effective_confidence(linked)
                            dirty_issues[issue.id] = issue
                            diff.correlated_issues_updated += 1

                dirty_findings[finding.id] = finding
                in_scope_finding_ids.add(finding.id)

                new_evidences.append(
                    FindingEvidence(
                        finding_id=finding.id,
                        scan_run_id=scan_run.id,
                        redacted_request=pf.redacted_request,
                        redacted_response=pf.redacted_response,
                        redacted_curl=pf.redacted_curl,
                        extracted_results=pf.extracted_results,
                        oob_interaction=pf.oob_interaction,
                        bbot_discovery_path=pf.bbot_discovery_path,
                        bbot_parent_chain=pf.bbot_parent_chain,
                        raw_summary=pf.raw_summary,
                    )
                )

            # 4. Truncation-safe mitigation diffing across covered assets
            if not scan_meta.truncated and in_scope_asset_ids:
                if scan_meta.scanner == ScannerKind.NMAP:
                    for svc in list(services_by_id.values()):
                        if (
                            svc.asset_id in in_scope_asset_ids
                            and svc.id not in in_scope_service_ids
                            and should_auto_mitigate(svc.status, truncated=False)
                        ):
                            svc.status = FindingStatus.MITIGATED
                            dirty_services[svc.id] = svc
                            diff.mitigated_services += 1

                for f in list(findings_by_id.values()):
                    if (
                        f.tool == scan_meta.scanner
                        and f.asset_id in in_scope_asset_ids
                        and f.id not in in_scope_finding_ids
                        and should_auto_mitigate(f.status, truncated=False)
                    ):
                        f.status = FindingStatus.MITIGATED
                        dirty_findings[f.id] = f
                        diff.mitigated_findings += 1

            # 5. Persist everything atomically in one transaction
            scan_run.quarantined_out_of_scope = len(quarantine_rows)
            self.store.insert_scan_run(scan_run)
            self.store.upsert_assets(dirty_assets.values())
            self.store.upsert_services(dirty_services.values())
            self.store.upsert_correlated_issues(dirty_issues.values())
            self.store.upsert_findings(dirty_findings.values())
            self.store.insert_finding_evidences(new_evidences)
            self.store.insert_out_of_scope(quarantine_rows)

        return ImportResult(
            engagement_id=engagement_id,
            scan_run=scan_run,
            idempotent_duplicate=False,
            in_scope_assets=len(in_scope_asset_ids),
            in_scope_services=len(in_scope_service_ids),
            in_scope_findings=len(in_scope_finding_ids),
            quarantined_out_of_scope=len(quarantine_rows),
            diff=diff,
            warnings=list(scan_run.warnings),
        )
