"""Dual-schema BBOT 2.x and 3.0 NDJSON streaming parser."""

from __future__ import annotations

import io
from typing import Any, BinaryIO, Optional
from urllib.parse import urlsplit

from hub.ingest.json_stream import (
    MAX_JSON_DEPTH,
    MAX_LINE_BYTES,
    MAX_STREAM_BYTES,
    StreamStats,
    iter_jsonl_stream,
)
from hub.ingest.models import (
    ParsedAssetRecord,
    ParsedFindingRecord,
    ParsedScanMetadata,
    ParsedServiceRecord,
    ScannerKind,
)
from hub.ingest.normalize import (
    normalize_confidence,
    normalize_cve_ids,
    normalize_hostname,
    normalize_ip,
    normalize_severity,
    parse_host_port,
)
from hub.ingest.redact import redact_dict, redact_evidence_text

__all__ = ["parse_bbot_stream", "parse_bbot_bytes"]


def _extract_payload(event: dict[str, Any]) -> Any:
    """BBOT 3.0 stores dicts in ``data_json`` and strings in ``data``; 2.x used ``data``."""
    data_json = event.get("data_json")
    if data_json is not None:
        return data_json
    return event.get("data")


def _extract_uuid(event: dict[str, Any]) -> str:
    uuid_val = event.get("uuid")
    if uuid_val:
        return str(uuid_val)
    ev_id = str(event.get("id") or "")
    ts = str(event.get("timestamp") or "")
    return f"{ev_id}:{ts}" if (ev_id or ts) else ""


def _extract_str_list(raw: Any) -> list[str]:
    if not isinstance(raw, list):
        return []
    return [redact_evidence_text(item) for item in raw if item is not None]


def _extract_scope_distance(event: dict[str, Any]) -> Optional[int]:
    val = event.get("scope_distance")
    if isinstance(val, int):
        return val
    if isinstance(val, str) and val.lstrip("-").isdigit():
        return int(val)
    return None


def _host_and_port_from_event(event: dict[str, Any], payload: Any) -> tuple[str, Optional[int], str]:
    raw_host = ""
    port: Optional[int] = None
    url_str = ""

    if isinstance(payload, dict):
        url_str = str(payload.get("full_url") or payload.get("url") or "").strip()
        raw_host = str(payload.get("host") or "").strip()
        if payload.get("port") is not None and str(payload.get("port")).isdigit():
            port = int(str(payload.get("port")))
    elif isinstance(payload, str):
        text = payload.strip()
        if "://" in text:
            url_str = text
        else:
            raw_host = text

    if not raw_host and event.get("host"):
        raw_host = str(event.get("host") or "").strip()
    if port is None and event.get("port") is not None and str(event.get("port")).isdigit():
        port = int(str(event.get("port")))

    if url_str and "://" in url_str:
        try:
            parsed = urlsplit(url_str)
            if parsed.hostname and not raw_host:
                raw_host = parsed.hostname
            if port is None:
                if parsed.port:
                    port = parsed.port
                elif parsed.scheme == "http":
                    port = 80
                elif parsed.scheme == "https":
                    port = 443
        except ValueError:
            pass

    if raw_host:
        h, p = parse_host_port(raw_host)
        raw_host = h
        if port is None:
            port = p

    if port is not None and not (1 <= port <= 65535):
        port = None

    return raw_host, port, url_str


def parse_bbot_stream(
    stream: BinaryIO,
    *,
    max_line_bytes: int = MAX_LINE_BYTES,
    max_depth: int = MAX_JSON_DEPTH,
    max_total_bytes: int = MAX_STREAM_BYTES,
) -> tuple[ParsedScanMetadata, list[ParsedAssetRecord], list[ParsedServiceRecord], list[ParsedFindingRecord]]:
    """Parse BBOT 2.x and 3.0 NDJSON (``output.json``) streams cleanly."""
    stats = StreamStats()
    assets: list[ParsedAssetRecord] = []
    services: list[ParsedServiceRecord] = []
    findings: list[ParsedFindingRecord] = []
    scanner_version = ""

    for event in iter_jsonl_stream(
        stream,
        stats,
        max_line_bytes=max_line_bytes,
        max_depth=max_depth,
        max_total_bytes=max_total_bytes,
    ):
        ev_type = str(event.get("type") or "").strip().upper()
        if not ev_type:
            continue

        payload = _extract_payload(event)
        ev_uuid = _extract_uuid(event)
        scope_distance = _extract_scope_distance(event)
        scope_desc = str(event.get("scope_description") or "").strip()
        discovery_ctx = redact_evidence_text(event.get("discovery_context") or "")
        discovery_path = _extract_str_list(event.get("discovery_path"))
        parent_chain = _extract_str_list(event.get("parent_chain"))
        raw_host_meta = event.get("host_metadata")
        host_meta = redact_dict(raw_host_meta) if isinstance(raw_host_meta, dict) else {}
        raw_mod = event.get("module")
        source_module = raw_mod.strip().lower() if isinstance(raw_mod, str) else ""
        if source_module:
            mods = list(host_meta.get("bbot_modules") or []) if isinstance(host_meta.get("bbot_modules"), list) else []
            if source_module not in mods:
                mods.append(source_module)
            host_meta["bbot_modules"] = mods
        hosts = event.get("resolved_hosts")
        if hosts is None:
            hosts = []
        if not isinstance(hosts, list) or any(not isinstance(h, str) for h in hosts):
            stats.reject_field("resolved_hosts")
            continue
        resolved_hosts = [normalize_hostname(h) for h in hosts if h.strip()]

        if ev_type == "SCAN":
            if isinstance(payload, dict) and payload.get("version"):
                scanner_version = str(payload.get("version"))
            continue
        if ev_type in ("FINISHED", "SEED", "TARGET"):
            continue

        # ── Host / Asset events ──
        if ev_type in ("DNS_NAME", "IP_ADDRESS", "VHOST", "VIRTUAL_HOST", "ASN"):
            host_norm, _, _ = _host_and_port_from_event(event, payload)
            ip = normalize_ip(host_norm)
            hostnames: list[str] = []
            if host_norm and ip is None:
                hostnames.append(host_norm)
            if ev_type in ("VHOST", "VIRTUAL_HOST") and isinstance(payload, dict):
                vhost_name = normalize_hostname(str(payload.get("virtual_host") or ""))
                if vhost_name and vhost_name not in hostnames:
                    hostnames.append(vhost_name)
                if payload.get("ip") and not ip:
                    ip = normalize_ip(str(payload.get("ip")))
                host_meta.setdefault("virtual_hosts", [])
                if vhost_name and vhost_name not in host_meta["virtual_hosts"]:
                    host_meta["virtual_hosts"].append(vhost_name)

            # Attach resolved IPs from resolved_hosts when DNS_NAME
            for rh in resolved_hosts:
                rh_ip = normalize_ip(rh)
                if rh_ip and not ip:
                    ip = rh_ip
                    break

            raw_target = (
                str(payload) if isinstance(payload, str) else (host_norm or ip or str(event.get("host") or ""))
            ).strip()
            if not raw_target:
                continue
            assets.append(
                ParsedAssetRecord(
                    raw_target=raw_target,
                    ip=ip,
                    hostnames=hostnames,
                    resolved_hosts=resolved_hosts,
                    host_metadata=host_meta,
                    scope_distance=scope_distance,
                    scope_description=scope_desc,
                    event_uuid=ev_uuid,
                    discovery_context=discovery_ctx,
                    discovery_path=discovery_path,
                    parent_chain=parent_chain,
                    source_module=source_module,
                )
            )
            continue

        # ── Port events (TCP / UDP with bracketed IPv6 support) ──
        if ev_type in ("OPEN_TCP_PORT", "OPEN_UDP_PORT"):
            proto = "udp" if ev_type == "OPEN_UDP_PORT" else "tcp"
            host_norm, port, _ = _host_and_port_from_event(event, payload)
            if not host_norm or port is None:
                continue
            ip = normalize_ip(host_norm)
            if ip is None:
                for rh in resolved_hosts:
                    ip = normalize_ip(rh)
                    if ip:
                        break
            hostnames = [host_norm] if (host_norm and normalize_ip(host_norm) is None) else []
            services.append(
                ParsedServiceRecord(
                    raw_target=str(payload) if isinstance(payload, str) else host_norm,
                    host=host_norm,
                    ip=ip,
                    hostnames=hostnames,
                    protocol=proto,  # type: ignore[arg-type]
                    port=port,
                    state="open",
                    service_name="unknown",
                    scope_distance=scope_distance,
                    event_uuid=ev_uuid,
                    host_metadata=host_meta,
                    source_module=source_module,
                )
            )
            continue

        # ── URL / HTTP_RESPONSE / TECHNOLOGY / PROTOCOL / WAF / STORAGE_BUCKET ──
        if ev_type in ("URL", "URL_UNVERIFIED", "HTTP_RESPONSE", "TECHNOLOGY", "PROTOCOL", "WAF", "STORAGE_BUCKET"):
            host_norm, port, url_str = _host_and_port_from_event(event, payload)
            ip = normalize_ip(host_norm)
            if ip is None:
                for rh in resolved_hosts:
                    ip = normalize_ip(rh)
                    if ip:
                        break
            hostnames = [host_norm] if (host_norm and normalize_ip(host_norm) is None) else []

            cpe_raw: list[str] = []
            product = ""
            http_title = ""
            http_status: Optional[int] = None
            service_name = "http" if port == 80 else ("https" if port == 443 else "unknown")
            scripts_meta: dict[str, Any] = {}

            if isinstance(payload, dict):
                if ev_type == "TECHNOLOGY":
                    tech_val = str(payload.get("technology") or "").strip()
                    cpe_field = str(payload.get("cpe") or "").strip()
                    for cand in (cpe_field, tech_val):
                        if cand.lower().startswith("cpe:") and cand not in cpe_raw:
                            cpe_raw.append(cand)
                    product = tech_val
                    if port is None:
                        port = 443 if url_str.startswith("https://") else 80
                elif ev_type == "HTTP_RESPONSE":
                    http_title = redact_evidence_text(payload.get("title") or payload.get("http_title") or "")
                    sc = payload.get("status_code") or payload.get("status")
                    if str(sc or "").isdigit():
                        http_status = int(str(sc))
                    scripts_meta["http_response"] = redact_dict({
                        k: v for k, v in payload.items() if k in ("url", "status_code", "title", "header", "headers", "body")
                    })
                elif ev_type == "PROTOCOL":
                    service_name = str(payload.get("protocol") or "unknown").strip().lower() or "unknown"
                elif ev_type == "WAF":
                    scripts_meta["waf"] = redact_evidence_text(payload.get("waf") or "")
                elif ev_type == "STORAGE_BUCKET":
                    scripts_meta["storage_bucket"] = redact_evidence_text(payload.get("name") or "")

            if port is not None:
                services.append(
                    ParsedServiceRecord(
                        raw_target=url_str or host_norm,
                        host=host_norm,
                        ip=ip,
                        hostnames=hostnames,
                        protocol="tcp",
                        port=port,
                        state="open",
                        service_name=service_name,
                        tunnel="ssl" if (port == 443 or url_str.startswith("https://")) else "",
                        product=product,
                        cpe_raw=cpe_raw,
                        http_title=http_title,
                        http_status=http_status,
                        scripts=scripts_meta,
                        url=redact_evidence_text(url_str),
                        scope_distance=scope_distance,
                        event_uuid=ev_uuid,
                        host_metadata=host_meta,
                        source_module=source_module,
                    )
                )
            elif host_norm or ip:
                assets.append(
                    ParsedAssetRecord(
                        raw_target=url_str or host_norm or (ip or ""),
                        ip=ip,
                        hostnames=hostnames,
                        resolved_hosts=resolved_hosts,
                        host_metadata=host_meta,
                        scope_distance=scope_distance,
                        scope_description=scope_desc,
                        event_uuid=ev_uuid,
                        discovery_context=discovery_ctx,
                        discovery_path=discovery_path,
                        parent_chain=parent_chain,
                        source_module=source_module,
                    )
                )
            continue

        # ── Vulnerability / Finding events (BBOT 2.x VULNERABILITY + BBOT 3.0 FINDING) ──
        if ev_type in ("FINDING", "VULNERABILITY"):
            data_dict = payload if isinstance(payload, dict) else {"description": str(payload or "")}
            host_norm, port, url_str = _host_and_port_from_event(event, data_dict)
            ip = normalize_ip(host_norm)
            if ip is None:
                for rh in resolved_hosts:
                    ip = normalize_ip(rh)
                    if ip:
                        break
            hostnames = [host_norm] if (host_norm and normalize_ip(host_norm) is None) else []

            invalid = next((field for field in ("severity", "confidence")
                            if data_dict.get(field) is not None and not isinstance(data_dict[field], str)), None)
            if invalid:
                stats.reject_field(invalid)
                continue
            sev = normalize_severity(data_dict.get("severity"))
            conf = normalize_confidence(data_dict.get("confidence"))
            description = redact_evidence_text(data_dict.get("description") or "")
            name = str(
                data_dict.get("name")
                or data_dict.get("title")
                or (description[:120] if description else "BBOT Finding")
            ).strip()
            cves = normalize_cve_ids(data_dict.get("cves") or data_dict.get("cve") or name + " " + description)

            raw_target = url_str or host_norm or (ip or "")
            if not raw_target:
                continue

            findings.append(
                ParsedFindingRecord(
                    scanner=ScannerKind.BBOT,
                    raw_target=raw_target,
                    input_host=host_norm or (ip or ""),
                    ip=ip,
                    hostnames=hostnames,
                    protocol="tcp",
                    port=port,
                    title=name[:300],
                    severity=sev.value,
                    confidence=conf.value,
                    cve_ids=cves,
                    matched_url=redact_evidence_text(url_str),
                    bbot_discovery_path=discovery_path,
                    bbot_parent_chain=parent_chain,
                    raw_summary=redact_evidence_text(
                        f"bbot {ev_type} [{sev.value}/{conf.value}] {name}: {description}"
                    ),
                    scope_distance=scope_distance,
                    passive_only=False,
                    event_uuid=ev_uuid,
                    source_module=source_module,
                )
            )
            continue

    zero_warning = len(assets) == 0 and len(services) == 0 and len(findings) == 0
    warnings = list(stats.warnings)
    if zero_warning and not any("0 findings" in w or "0 events" in w for w in warnings):
        warnings.append(
            "BBOT output yielded 0 events; an empty BBOT stream does not prove scan completion"
        )
    metadata = ParsedScanMetadata(
        scanner=ScannerKind.BBOT,
        scanner_version=scanner_version,
        total_records=stats.total_lines,
        parsed_records=len(assets) + len(services) + len(findings),
        malformed_lines=stats.malformed_lines,
        banner_lines_skipped=stats.banner_lines_skipped,
        oversized_lines_skipped=stats.oversized_lines_skipped,
        zero_findings_warning=zero_warning,
        warnings=warnings,
    )
    return metadata, assets, services, findings


def parse_bbot_bytes(
    data: bytes,
    *,
    max_line_bytes: int = MAX_LINE_BYTES,
    max_depth: int = MAX_JSON_DEPTH,
    max_total_bytes: int = MAX_STREAM_BYTES,
) -> tuple[ParsedScanMetadata, list[ParsedAssetRecord], list[ParsedServiceRecord], list[ParsedFindingRecord]]:
    """Convenience wrapper parsing an in-memory BBOT NDJSON byte buffer."""
    return parse_bbot_stream(
        io.BytesIO(data),
        max_line_bytes=max_line_bytes,
        max_depth=max_depth,
        max_total_bytes=max_total_bytes,
    )
