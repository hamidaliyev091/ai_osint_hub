"""Streaming Nuclei v3 (-j/-jsonl and -je JSON array) parser with secret redaction."""

from __future__ import annotations

import io
from typing import Any, BinaryIO, Optional
from urllib.parse import urlsplit

from hub.ingest.json_stream import (
    MAX_JSON_DEPTH,
    MAX_LINE_BYTES,
    MAX_STREAM_BYTES,
    StreamStats,
    iter_json_array_stream,
    iter_jsonl_stream,
)
from hub.ingest.models import (
    Confidence,
    ParsedAssetRecord,
    ParsedFindingRecord,
    ParsedScanMetadata,
    ParsedServiceRecord,
    ScannerKind,
    SniffedFormat,
)
from hub.ingest.normalize import (
    normalize_cve_ids,
    normalize_cwe_ids,
    normalize_hostname,
    normalize_ip,
    normalize_severity,
    parse_host_port,
)
from hub.ingest.redact import redact_dict, redact_evidence_text
from hub.ingest.sniff import sniff_format

__all__ = ["parse_nuclei_stream", "parse_nuclei_bytes"]


def _as_float(val: Any) -> Optional[float]:
    if val is None or isinstance(val, bool):
        return None
    try:
        return float(val)
    except (TypeError, ValueError):
        return None


def _as_str_list(val: Any) -> list[str]:
    if val is None:
        return []
    if isinstance(val, (list, tuple)):
        return [redact_evidence_text(item) for item in val if item is not None]
    return [redact_evidence_text(val)]


def _extract_host_port_scheme(obj: dict[str, Any]) -> tuple[str, str, Optional[int], str]:
    """Return ``(input_host_name, matched_target_host, port, scheme)``."""
    raw_host = str(obj.get("host") or "").strip()
    raw_url = str(obj.get("url") or "").strip()
    matched_at = str(obj.get("matched-at") or raw_url or raw_host).strip()
    scheme = str(obj.get("scheme") or "").strip().lower()

    input_hostname = ""
    if "://" in raw_host:
        try:
            parsed_in = urlsplit(raw_host)
            input_hostname = normalize_hostname(parsed_in.hostname or "")
            if not scheme:
                scheme = (parsed_in.scheme or "").lower()
        except ValueError:
            input_hostname = normalize_hostname(raw_host)
    elif raw_host:
        h, _ = parse_host_port(raw_host)
        input_hostname = normalize_hostname(h)

    port: Optional[int] = None
    raw_port = obj.get("port")
    if isinstance(raw_port, int) and 1 <= raw_port <= 65535:
        port = raw_port
    elif isinstance(raw_port, str) and raw_port.strip().isdigit():
        candidate = int(raw_port.strip())
        if 1 <= candidate <= 65535:
            port = candidate

    matched_hostname = input_hostname
    for url_cand in (matched_at, raw_url):
        if "://" in url_cand:
            try:
                parsed = urlsplit(url_cand)
                if parsed.hostname:
                    matched_hostname = normalize_hostname(parsed.hostname)
                if not scheme and parsed.scheme:
                    scheme = parsed.scheme.lower()
                if port is None and parsed.port:
                    port = parsed.port
                break
            except ValueError:
                pass
        elif url_cand:
            h, p = parse_host_port(url_cand)
            if h:
                matched_hostname = h
            if port is None and p is not None:
                port = p

    if port is None and scheme in ("http", "https"):
        port = 80 if scheme == "http" else 443

    return input_hostname, matched_hostname, port, scheme


def _process_event(
    obj: dict[str, Any],
    *,
    assets_by_key: dict[str, ParsedAssetRecord],
    services_by_key: dict[tuple[str, str, int], ParsedServiceRecord],
    findings: list[ParsedFindingRecord],
) -> None:
    if obj.get("matcher-status") is False:
        return

    template_id = str(obj.get("template-id") or obj.get("templateID") or "").strip()
    matcher_name = str(obj.get("matcher-name") or "").strip()
    extractor_name = str(obj.get("extractor-name") or "").strip()
    info = obj.get("info") if isinstance(obj.get("info"), dict) else {}
    classification = info.get("classification") if isinstance(info.get("classification"), dict) else {}

    title = str(info.get("name") or template_id or "Nuclei Finding").strip()
    severity = normalize_severity(info.get("severity") or obj.get("severity"))
    cve_ids = normalize_cve_ids(classification.get("cve-id") or obj.get("cve-id"))
    cwe_ids = normalize_cwe_ids(classification.get("cwe-id") or obj.get("cwe-id"))
    cvss_score = _as_float(classification.get("cvss-score"))
    cvss_vector = str(classification.get("cvss-metrics") or "").strip()
    epss_score = _as_float(classification.get("epss-score"))
    epss_percentile = _as_float(classification.get("epss-percentile"))

    cpe_raw_field = classification.get("cpe")
    cpe_raw: list[str] = []
    if isinstance(cpe_raw_field, list):
        cpe_raw = [str(c).strip() for c in cpe_raw_field if c]
    elif isinstance(cpe_raw_field, str) and cpe_raw_field.strip():
        cpe_raw = [c.strip() for c in cpe_raw_field.split(",") if c.strip()]

    input_hostname, matched_hostname, port, scheme = _extract_host_port_scheme(obj)
    raw_input_ip = normalize_ip(input_hostname) if input_hostname else None
    raw_matched_ip = normalize_ip(matched_hostname) if matched_hostname else None
    is_redirect = bool(input_hostname and matched_hostname and matched_hostname != input_hostname)

    ip = raw_matched_ip if is_redirect else normalize_ip(str(obj.get("ip") or ""))
    if not is_redirect:
        if ip is None and raw_matched_ip is not None:
            ip = raw_matched_ip
        if ip is None and raw_input_ip is not None:
            ip = raw_input_ip

    hostnames: list[str] = []
    # Do not merge input_hostname onto a cross-host redirected destination (prevents OOS host smuggling)
    hostname_sources = (matched_hostname,) if is_redirect else (matched_hostname, input_hostname)
    for hn in hostname_sources:
        if hn and normalize_ip(hn) is None and hn not in hostnames:
            hostnames.append(hn)

    matched_at = str(obj.get("matched-at") or obj.get("url") or obj.get("host") or "").strip()
    redacted_matched_url = redact_evidence_text(matched_at)
    input_host_val = input_hostname or (normalize_ip(str(obj.get("ip") or "")) or "")
    raw_target = matched_at or matched_hostname or input_hostname or ip or ""
    asset_key = ip or matched_hostname or input_hostname or raw_target
    asset_bucket = f"redirect:{input_host_val}->{asset_key}" if (is_redirect and asset_key) else asset_key

    if asset_key:
        existing_asset = assets_by_key.get(asset_bucket)
        if existing_asset is None:
            assets_by_key[asset_bucket] = ParsedAssetRecord(
                raw_target=asset_key,
                input_host=input_host_val,
                matched_url=redacted_matched_url,
                ip=ip,
                hostnames=list(hostnames),
            )
        else:
            for hn in hostnames:
                if hn not in existing_asset.hostnames:
                    existing_asset.hostnames.append(hn)
            if ip and not existing_asset.ip:
                existing_asset.ip = ip
            if not existing_asset.input_host and input_host_val:
                existing_asset.input_host = input_host_val
            if not existing_asset.matched_url and redacted_matched_url:
                existing_asset.matched_url = redacted_matched_url

    proto_raw = str(obj.get("type") or "http").strip().lower()
    protocol = "udp" if proto_raw == "dns" and port == 53 else "tcp"
    if port is not None and 1 <= port <= 65535 and asset_key:
        svc_key = (asset_bucket, protocol, port)
        if svc_key not in services_by_key:
            svc_name = scheme or ("https" if port == 443 else ("http" if port == 80 else proto_raw or "unknown"))
            services_by_key[svc_key] = ParsedServiceRecord(
                raw_target=raw_target,
                input_host=input_host_val,
                host=matched_hostname or input_hostname or (ip or ""),
                ip=ip,
                hostnames=list(hostnames),
                protocol=protocol,  # type: ignore[arg-type]
                port=port,
                state="open",
                service_name=svc_name,
                tunnel="ssl" if scheme == "https" else "",
                cpe_raw=list(cpe_raw),
                url=redacted_matched_url if matched_at.startswith(("http://", "https://")) else "",
            )

    redacted_request = redact_evidence_text(obj.get("request") or "")
    redacted_response = redact_evidence_text(obj.get("response") or "")
    redacted_curl = redact_evidence_text(obj.get("curl-command") or "")
    extracted_results = _as_str_list(obj.get("extracted-results"))
    raw_interaction = obj.get("interaction")
    oob_interaction = redact_dict(raw_interaction) if isinstance(raw_interaction, dict) else {}

    confidence = Confidence.CONFIRMED if oob_interaction else Confidence.HIGH
    summary = redact_evidence_text(
        f"nuclei [{severity.value}] {template_id}"
        + (f":{matcher_name}" if matcher_name else "")
        + (f" at {matched_at}" if matched_at else "")
    )

    findings.append(
        ParsedFindingRecord(
            scanner=ScannerKind.NUCLEI,
            raw_target=raw_target,
            input_host=input_hostname or (ip or ""),
            ip=ip,
            hostnames=hostnames,
            protocol=protocol,  # type: ignore[arg-type]
            port=port,
            title=title[:300],
            severity=severity.value,
            confidence=confidence.value,
            template_id=template_id,
            matcher_name=matcher_name,
            extractor_name=extractor_name,
            cve_ids=cve_ids,
            cwe_ids=cwe_ids,
            cvss_score=cvss_score,
            cvss_vector=cvss_vector,
            epss_score=epss_score,
            epss_percentile=epss_percentile,
            cpe_raw=cpe_raw,
            matched_url=redact_evidence_text(matched_at),
            redacted_request=redacted_request,
            redacted_response=redacted_response,
            redacted_curl=redacted_curl,
            extracted_results=extracted_results,
            oob_interaction=oob_interaction,
            raw_summary=summary,
            passive_only=False,
        )
    )


class _PrependedStream:
    """Replays already-sniffed prefix bytes seamlessly before reading remainder of stream."""

    def __init__(self, prefix: bytes, inner: BinaryIO) -> None:
        self._buf = io.BytesIO(prefix)
        self._inner = inner

    def read(self, size: int = -1) -> bytes:
        if size == 0:
            return b""
        data = self._buf.read(size)
        if size is not None and size > 0 and len(data) < size:
            more = self._inner.read(size - len(data))
            return data + more
        if size is None or size < 0:
            return data + self._inner.read()
        return data

    def readline(self, limit: int = -1) -> bytes:
        line = self._buf.readline(limit)
        if line and line.endswith(b"\n"):
            return line
        if limit is not None and limit >= 0 and len(line) >= limit:
            return line
        rem = -1 if (limit is None or limit < 0) else (limit - len(line))
        more = self._inner.readline(rem)
        return line + more


def parse_nuclei_stream(
    stream: BinaryIO,
    *,
    fmt: Optional[SniffedFormat] = None,
    max_line_bytes: int = MAX_LINE_BYTES,
    max_depth: int = MAX_JSON_DEPTH,
    max_total_bytes: int = MAX_STREAM_BYTES,
) -> tuple[ParsedScanMetadata, list[ParsedAssetRecord], list[ParsedServiceRecord], list[ParsedFindingRecord]]:
    """Parse Nuclei v3 JSONL or JSON array streams with banner tolerance and redaction."""
    effective_stream: BinaryIO = stream
    if fmt is None:
        prefix = stream.read(16 * 1024)
        fmt = sniff_format(prefix)
        effective_stream = _PrependedStream(prefix, stream)  # type: ignore[assignment]

    stats = StreamStats()
    assets_by_key: dict[str, ParsedAssetRecord] = {}
    services_by_key: dict[tuple[str, str, int], ParsedServiceRecord] = {}
    findings: list[ParsedFindingRecord] = []

    iterator = (
        iter_json_array_stream(
            effective_stream,
            stats,
            max_item_bytes=max_line_bytes,
            max_depth=max_depth,
            max_total_bytes=max_total_bytes,
        )
        if fmt == SniffedFormat.NUCLEI_JSON_ARRAY
        else iter_jsonl_stream(
            effective_stream,
            stats,
            max_line_bytes=max_line_bytes,
            max_depth=max_depth,
            max_total_bytes=max_total_bytes,
        )
    )

    for event in iterator:
        info = event.get("info")
        nested = info.get("severity") if isinstance(info, dict) else None
        if any(v is not None and not isinstance(v, str) for v in (nested, event.get("severity"))):
            stats.reject_field("severity")
            continue
        _process_event(
            event,
            assets_by_key=assets_by_key,
            services_by_key=services_by_key,
            findings=findings,
        )

    zero_warning = len(findings) == 0
    warnings = list(stats.warnings)
    if zero_warning:
        warnings.append(
            "Nuclei output yielded 0 findings; an empty Nuclei stream does not prove scan completion"
        )
    if stats.banner_lines_skipped > 0:
        warnings.append(f"Skipped {stats.banner_lines_skipped} non-JSON CLI banner line(s)")

    metadata = ParsedScanMetadata(
        scanner=ScannerKind.NUCLEI,
        total_records=stats.total_lines,
        parsed_records=len(findings),
        malformed_lines=stats.malformed_lines,
        banner_lines_skipped=stats.banner_lines_skipped,
        oversized_lines_skipped=stats.oversized_lines_skipped,
        zero_findings_warning=zero_warning,
        warnings=warnings,
    )
    return (
        metadata,
        list(assets_by_key.values()),
        list(services_by_key.values()),
        findings,
    )


def parse_nuclei_bytes(
    data: bytes,
    *,
    fmt: Optional[SniffedFormat] = None,
    max_line_bytes: int = MAX_LINE_BYTES,
    max_depth: int = MAX_JSON_DEPTH,
    max_total_bytes: int = MAX_STREAM_BYTES,
) -> tuple[ParsedScanMetadata, list[ParsedAssetRecord], list[ParsedServiceRecord], list[ParsedFindingRecord]]:
    """Convenience wrapper parsing an in-memory Nuclei JSON/JSONL byte buffer."""
    return parse_nuclei_stream(
        io.BytesIO(data),
        fmt=fmt,
        max_line_bytes=max_line_bytes,
        max_depth=max_depth,
        max_total_bytes=max_total_bytes,
    )
