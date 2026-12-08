"""Zero-dependency streaming pyexpat Nmap XML (-oX) parser with sub-8 MiB blowup defense."""

from __future__ import annotations

import io
import re
import xml.etree.ElementTree as ET  # nosec B405 - used solely for bounded per-host nodes, never fromstring/parse
from typing import Any, BinaryIO, Iterator, Optional
from xml.parsers import expat  # nosec B405 - hardened with strict DOCTYPE/entity handlers

from hub.ingest.models import (
    Confidence,
    ParsedAssetRecord,
    ParsedFindingRecord,
    ParsedScanMetadata,
    ParsedServiceRecord,
    ScannerKind,
)
from hub.ingest.normalize import normalize_ip
from hub.ingest.redact import redact_evidence_text, redact_nmap_args

__all__ = [
    "DEFAULT_MAX_BYTES",
    "DEFAULT_MAX_DEPTH",
    "DEFAULT_MAX_HOST_CHARS",
    "NmapParseError",
    "SafeNmapStreamParser",
    "XMLSecurityError",
    "parse_nmap_bytes",
    "parse_nmap_stream",
]

DEFAULT_MAX_BYTES = 100 * 1024 * 1024
DEFAULT_MAX_DEPTH = 32
DEFAULT_MAX_HOST_CHARS = 256 * 1024
_CHUNK_BYTES = 64 * 1024

_ACTIVE_PORT_STATES = frozenset({"open", "open|filtered"})
_ALL_PORT_STATES = frozenset({
    "open",
    "closed",
    "filtered",
    "unfiltered",
    "open|filtered",
    "closed|filtered",
})
_SAN_ITEM_RE = re.compile(r"\b(?:DNS|IP Address)\s*:\s*([^,\s]+)", re.IGNORECASE)


class XMLSecurityError(ValueError):
    """Raised when an untrusted XML payload attempts DTD, entity, or depth/size abuse."""


class NmapParseError(ValueError):
    """Raised when an Nmap XML stream is structurally invalid with zero recoverable hosts."""


def _parse_nse_node(node: ET.Element) -> Any:
    """Recursively convert Nmap NSE ``<table>`` / ``<elem>`` XML nodes into Python structures."""
    children = [child for child in node if child.tag in ("table", "elem")]
    if not children:
        text = (node.text or "").strip()
        return redact_evidence_text(text) if text else ""

    keyed: dict[str, Any] = {}
    items: list[Any] = []
    for child in children:
        val = _parse_nse_node(child) if child.tag == "table" else redact_evidence_text((child.text or "").strip())
        key = child.get("key")
        if key is not None:
            if key in keyed:
                existing = keyed[key]
                if isinstance(existing, list):
                    existing.append(val)
                else:
                    keyed[key] = [existing, val]
            else:
                keyed[key] = val
        else:
            items.append(val)

    if keyed and not items:
        return keyed
    if items and not keyed:
        return items
    keyed["_items"] = items
    return keyed


def _extract_ssl_cert(script_elem: ET.Element) -> dict[str, Any]:
    """Extract structured ``ssl-cert`` fields while isolating fingerprints from sig_algorithm."""
    parsed = _parse_nse_node(script_elem)
    if not isinstance(parsed, dict):
        return {"raw": redact_evidence_text(script_elem.get("output") or "")}

    subject_raw = parsed.get("subject") if isinstance(parsed.get("subject"), dict) else {}
    sans: list[str] = []
    extensions = parsed.get("extensions")
    ext_items = extensions if isinstance(extensions, list) else ([extensions] if isinstance(extensions, dict) else [])
    for ext in ext_items:
        if not isinstance(ext, dict):
            continue
        name = str(ext.get("name") or "")
        if "Subject Alternative Name" in name:
            val_text = str(ext.get("value") or "")
            for san_match in _SAN_ITEM_RE.findall(val_text):
                cleaned = san_match.strip()
                if cleaned and cleaned not in sans:
                    sans.append(cleaned)

    subject: dict[str, Any] = dict(subject_raw)
    if sans:
        subject["SANs"] = sans

    issuer = parsed.get("issuer") if isinstance(parsed.get("issuer"), dict) else {}
    validity = parsed.get("validity") if isinstance(parsed.get("validity"), dict) else {}
    pubkey = parsed.get("pubkey") if isinstance(parsed.get("pubkey"), dict) else {}
    sig_algorithm = str(parsed.get("sig_algorithm") or parsed.get("sig_algo") or "").strip()

    fingerprints: dict[str, str] = {}
    for fp_key in ("md5", "sha1", "sha256"):
        fp_val = parsed.get(fp_key)
        if fp_val:
            fingerprints[fp_key] = str(fp_val).strip()

    return {
        "subject": subject,
        "issuer": issuer,
        "validity": validity,
        "pubkey": pubkey,
        "sig_algorithm": sig_algorithm,
        "fingerprints": fingerprints,
    }


def _cvss_to_severity(cvss: Optional[float]) -> str:
    if cvss is None:
        return "INFO"
    if cvss >= 9.0:
        return "CRITICAL"
    if cvss >= 7.0:
        return "HIGH"
    if cvss >= 4.0:
        return "MEDIUM"
    if cvss > 0.0:
        return "LOW"
    return "INFO"


def _as_bool(val: Any) -> bool:
    if isinstance(val, bool):
        return val
    return str(val or "").strip().lower() in ("true", "1", "yes")


def _as_float(val: Any) -> Optional[float]:
    try:
        return float(val)
    except (TypeError, ValueError):
        return None


def _extract_vulners(
    script_elem: ET.Element,
    *,
    raw_target: str,
    ip: Optional[str],
    hostnames: list[str],
    protocol: str,
    port: int,
    service_cpes: list[str],
) -> list[ParsedFindingRecord]:
    """Extract structured ``vulners`` NSE findings (passive version-banner matches)."""
    parsed = _parse_nse_node(script_elem)
    if not isinstance(parsed, dict):
        return []

    findings: list[ParsedFindingRecord] = []
    for table_key, entries in parsed.items():
        if table_key == "_items":
            continue
        cpe_list = [table_key] if str(table_key).lower().startswith("cpe:") else list(service_cpes)

        entry_list: list[dict[str, Any]] = []
        if isinstance(entries, list):
            entry_list = [item for item in entries if isinstance(item, dict)]
        elif isinstance(entries, dict):
            if "id" in entries:
                entry_list = [entries]
            else:
                for sub_id, sub_val in entries.items():
                    if isinstance(sub_val, dict):
                        copied = dict(sub_val)
                        copied.setdefault("id", sub_id)
                        entry_list.append(copied)

        for entry in entry_list:
            vuln_id = str(entry.get("id") or "").strip()
            if not vuln_id:
                continue
            cvss = _as_float(entry.get("cvss"))
            is_exploit = _as_bool(entry.get("is_exploit"))
            sev = _cvss_to_severity(cvss)
            conf = Confidence.MEDIUM.value if is_exploit else Confidence.LOW.value
            cves = [vuln_id.upper()] if vuln_id.upper().startswith("CVE-") else []
            key_suffix = f"{table_key}:{vuln_id}".lower()
            findings.append(
                ParsedFindingRecord(
                    scanner=ScannerKind.NMAP,
                    raw_target=raw_target,
                    input_host=raw_target,
                    ip=ip,
                    hostnames=list(hostnames),
                    protocol=protocol,  # type: ignore[arg-type]
                    port=port,
                    title=f"vulners {vuln_id} ({table_key})",
                    severity=sev,
                    confidence=conf,
                    script_id="vulners",
                    cve_or_table_key=key_suffix,
                    cve_ids=cves,
                    cvss_score=cvss,
                    cpe_raw=cpe_list,
                    raw_summary=redact_evidence_text(
                        f"vulners passive match {vuln_id} cvss={cvss} exploit={is_exploit} cpe={table_key}"
                    ),
                    passive_only=True,
                    is_exploit=is_exploit,
                )
            )
    return findings


def _extract_http_title(script_elem: ET.Element) -> dict[str, Any]:
    parsed = _parse_nse_node(script_elem)
    if isinstance(parsed, dict):
        title = str(parsed.get("title") or "").strip()
        redirect_url = str(parsed.get("redirect_url") or "").strip()
        status_raw = parsed.get("status")
        status_int = int(status_raw) if str(status_raw or "").isdigit() else None
        return {
            "title": title,
            "redirect_url": redirect_url,
            "status": status_int,
        }
    output = redact_evidence_text((script_elem.get("output") or "").strip())
    return {"title": output.splitlines()[0] if output else "", "redirect_url": "", "status": None}


def _extract_smb_os_discovery(script_elem: ET.Element) -> dict[str, Any]:
    parsed = _parse_nse_node(script_elem)
    out_text = redact_evidence_text(script_elem.get("output") or "")
    if not isinstance(parsed, dict):
        return {"raw": out_text}
    ad: dict[str, Any] = {}
    for src_key, dst_key in (
        ("os", "os"),
        ("cpe", "cpe"),
        ("computer", "computer_name"),
        ("computer_name", "computer_name"),
        ("server", "computer_name"),
        ("fqdn", "fqdn"),
        ("domain_dns", "domain_dns"),
        ("forest_dns", "forest_dns"),
        ("workgroup", "workgroup"),
    ):
        val = parsed.get(src_key)
        if val and dst_key not in ad:
            ad[dst_key] = val
    ad["raw"] = out_text
    return ad


class SafeNmapStreamParser:
    """Hardened O(1)-memory ``pyexpat`` streaming parser for Nmap XML (``-oX``)."""

    def __init__(
        self,
        *,
        max_bytes: int = DEFAULT_MAX_BYTES,
        max_depth: int = DEFAULT_MAX_DEPTH,
        max_host_chars: int = DEFAULT_MAX_HOST_CHARS,
    ) -> None:
        self.max_bytes = max_bytes
        self.max_depth = max_depth
        self.max_host_chars = max_host_chars
        self.metadata = ParsedScanMetadata(scanner=ScannerKind.NMAP)

    def _build_host_records(
        self, host_elem: ET.Element
    ) -> tuple[Optional[ParsedAssetRecord], list[ParsedServiceRecord], list[ParsedFindingRecord]]:
        host_metadata: dict[str, Any] = {}
        status_elem = host_elem.find("status")
        if status_elem is not None:
            host_metadata["status"] = {
                "state": (status_elem.get("state") or "").strip(),
                "reason": (status_elem.get("reason") or "").strip(),
            }

        ipv4_addrs: list[str] = []
        ipv6_addrs: list[str] = []
        mac_addrs: list[str] = []
        for addr_elem in host_elem.findall("address"):
            addr = (addr_elem.get("addr") or "").strip()
            addr_type = (addr_elem.get("addrtype") or "ipv4").strip().lower()
            if not addr:
                continue
            if addr_type == "ipv4":
                norm = normalize_ip(addr)
                if norm and norm not in ipv4_addrs:
                    ipv4_addrs.append(norm)
            elif addr_type == "ipv6":
                norm = normalize_ip(addr)
                if norm and norm not in ipv6_addrs:
                    ipv6_addrs.append(norm)
            elif addr_type == "mac":
                mac_addrs.append(addr.lower())

        primary_ip = ipv4_addrs[0] if ipv4_addrs else (ipv6_addrs[0] if ipv6_addrs else None)
        if mac_addrs:
            host_metadata["mac"] = mac_addrs[0]
        all_ips = ipv4_addrs + ipv6_addrs
        if len(all_ips) > 1:
            host_metadata["additional_ips"] = all_ips[1:]

        hostnames: list[str] = []
        for hn in host_elem.findall("hostnames/hostname"):
            name = (hn.get("name") or "").strip()
            if name and name not in hostnames:
                hostnames.append(name)

        os_cpe_raw: Optional[str] = None
        best_acc = -1
        for osmatch in host_elem.findall("os/osmatch"):
            acc_str = osmatch.get("accuracy") or "0"
            acc = int(acc_str) if acc_str.isdigit() else 0
            for osclass in osmatch.findall("osclass"):
                for cpe_elem in osclass.findall("cpe"):
                    cpe_val = (cpe_elem.text or "").strip()
                    if cpe_val and acc >= best_acc:
                        os_cpe_raw = cpe_val
                        best_acc = acc
            if osmatch.get("name") and acc >= best_acc:
                host_metadata["os_match"] = osmatch.get("name")

        # Host-level NSE scripts (e.g. smb-os-discovery)
        for script_elem in host_elem.findall("hostscript/script"):
            sid = (script_elem.get("id") or "").strip()
            if not sid:
                continue
            if sid == "smb-os-discovery":
                ad_info = _extract_smb_os_discovery(script_elem)
                host_metadata["ad"] = ad_info
                if ad_info.get("cpe") and not os_cpe_raw:
                    os_cpe_raw = str(ad_info["cpe"])
                if ad_info.get("fqdn") and str(ad_info["fqdn"]) not in hostnames:
                    hostnames.append(str(ad_info["fqdn"]))
            else:
                host_metadata.setdefault("scripts", {})[sid] = _parse_nse_node(script_elem)

        # Extraports summaries (distinguish firewalled ranges from unprobed hosts)
        extraports_list: list[dict[str, Any]] = []
        for ep in host_elem.findall("ports/extraports"):
            reasons: list[dict[str, Any]] = []
            for er in ep.findall("extrareasons"):
                reasons.append({
                    "reason": (er.get("reason") or "").strip(),
                    "count": int(er.get("count") or 0) if str(er.get("count") or "").isdigit() else 0,
                    "proto": (er.get("proto") or "").strip(),
                    "ports": (er.get("ports") or "").strip(),
                })
            ep_count = ep.get("count") or "0"
            extraports_list.append({
                "state": (ep.get("state") or "").strip(),
                "count": int(ep_count) if str(ep_count).isdigit() else 0,
                "reasons": reasons,
            })
        if extraports_list:
            host_metadata["extraports"] = extraports_list

        raw_target = primary_ip or (hostnames[0] if hostnames else "")
        if not raw_target:
            return None, [], []

        asset = ParsedAssetRecord(
            raw_target=raw_target,
            ip=primary_ip,
            hostnames=hostnames,
            os_cpe_raw=os_cpe_raw,
            host_metadata=host_metadata,
        )

        services: list[ParsedServiceRecord] = []
        findings: list[ParsedFindingRecord] = []
        port_state_counts: dict[str, int] = {}

        for port_elem in host_elem.findall("ports/port"):
            state_elem = port_elem.find("state")
            state_val = (state_elem.get("state") or "").strip().lower() if state_elem is not None else "unknown"
            if state_val in _ALL_PORT_STATES:
                port_state_counts[state_val] = port_state_counts.get(state_val, 0) + 1
            if state_val not in _ACTIVE_PORT_STATES:
                continue

            port_id_str = (port_elem.get("portid") or "").strip()
            if not port_id_str.isdigit():
                continue
            port_num = int(port_id_str)
            if not (1 <= port_num <= 65535):
                continue

            proto_raw = (port_elem.get("protocol") or "tcp").strip().lower()
            proto = proto_raw if proto_raw in ("tcp", "udp", "sctp", "ip") else "tcp"

            svc_elem = port_elem.find("service")
            service_name = "unknown"
            tunnel = ""
            product = ""
            version = ""
            extrainfo = ""
            conf_val: Optional[int] = None
            method = ""
            service_cpes: list[str] = []
            if svc_elem is not None:
                service_name = (svc_elem.get("name") or "unknown").strip().lower() or "unknown"
                tunnel = (svc_elem.get("tunnel") or "").strip().lower()
                product = (svc_elem.get("product") or "").strip()
                version = (svc_elem.get("version") or "").strip()
                extrainfo = (svc_elem.get("extrainfo") or "").strip()
                method = (svc_elem.get("method") or "").strip().lower()
                conf_str = (svc_elem.get("conf") or "").strip()
                conf_val = int(conf_str) if conf_str.isdigit() else None
                for cpe_elem in svc_elem.findall("cpe"):
                    cpe_txt = (cpe_elem.text or "").strip()
                    if cpe_txt and cpe_txt not in service_cpes:
                        service_cpes.append(cpe_txt)

            tls_cert: dict[str, Any] = {}
            http_title = ""
            http_redirect_url = ""
            http_status: Optional[int] = None
            scripts_meta: dict[str, Any] = {}

            for script_elem in port_elem.findall("script"):
                sid = (script_elem.get("id") or "").strip()
                if not sid:
                    continue
                if sid == "ssl-cert":
                    tls_cert = _extract_ssl_cert(script_elem)
                    scripts_meta[sid] = tls_cert
                elif sid == "http-title":
                    http_info = _extract_http_title(script_elem)
                    http_title = str(http_info.get("title") or "")
                    http_redirect_url = str(http_info.get("redirect_url") or "")
                    http_status = http_info.get("status")
                    scripts_meta[sid] = http_info
                elif sid == "vulners":
                    vulners_findings = _extract_vulners(
                        script_elem,
                        raw_target=raw_target,
                        ip=primary_ip,
                        hostnames=hostnames,
                        protocol=proto,
                        port=port_num,
                        service_cpes=service_cpes,
                    )
                    findings.extend(vulners_findings)
                    scripts_meta[sid] = {
                        "count": len(vulners_findings),
                        "cves": [f.cve_ids[0] for f in vulners_findings if f.cve_ids],
                    }
                else:
                    scripts_meta[sid] = _parse_nse_node(script_elem)

            services.append(
                ParsedServiceRecord(
                    raw_target=raw_target,
                    host=raw_target,
                    ip=primary_ip,
                    hostnames=hostnames,
                    protocol=proto,  # type: ignore[arg-type]
                    port=port_num,
                    state=state_val,
                    service_name=service_name,
                    tunnel=tunnel,
                    product=product,
                    version=version,
                    extrainfo=extrainfo,
                    conf=conf_val,
                    method=method,
                    cpe_raw=service_cpes,
                    tls_cert=tls_cert,
                    http_title=http_title,
                    http_redirect_url=http_redirect_url,
                    http_status=http_status,
                    scripts=scripts_meta,
                    host_metadata=host_metadata,
                )
            )

        if port_state_counts:
            host_metadata["port_state_counts"] = port_state_counts

        return asset, services, findings

    def iter_hosts(
        self, stream: BinaryIO
    ) -> Iterator[tuple[ParsedAssetRecord, list[ParsedServiceRecord], list[ParsedFindingRecord]]]:
        """Stream and yield each completed Nmap ``<host>`` immediately on ``</host>``."""
        self.metadata = ParsedScanMetadata(scanner=ScannerKind.NMAP)
        parser = expat.ParserCreate("UTF-8")
        if hasattr(parser, "SetReparseDeferralEnabled"):
            parser.SetReparseDeferralEnabled(False)

        depth = 0
        host_chars = 0
        elem_stack: list[ET.Element] = []
        completed_batch: list[
            tuple[ParsedAssetRecord, list[ParsedServiceRecord], list[ParsedFindingRecord]]
        ] = []
        hosts_completed = 0
        saw_nmaprun_start = False
        saw_nmaprun_end = False
        security_error: Optional[XMLSecurityError] = None

        def _abort(msg: str) -> None:
            nonlocal security_error
            security_error = XMLSecurityError(msg)
            raise security_error

        def on_doctype(
            doctype_name: str,
            _system_id: Optional[str],
            _public_id: Optional[str],
            has_internal_subset: bool,
        ) -> None:
            if has_internal_subset:
                _abort("XML internal DTD subsets are forbidden")
            if doctype_name != "nmaprun":
                _abort(f"Forbidden DOCTYPE {doctype_name!r}; only 'nmaprun' is allowed")

        def on_entity_decl(*_args: Any) -> None:
            _abort("XML entity declarations are forbidden")

        def on_unparsed_entity_decl(*_args: Any) -> None:
            _abort("XML unparsed entity declarations are forbidden")

        def on_external_entity_ref(*_args: Any) -> int:
            _abort("XML external entity references are forbidden")
            return 0

        def on_start_element(name: str, attrs: dict[str, str]) -> None:
            nonlocal depth, host_chars, saw_nmaprun_start
            depth += 1
            if depth > self.max_depth:
                _abort(f"XML nesting depth exceeded maximum allowed ({self.max_depth})")

            if depth == 1 and name == "nmaprun":
                saw_nmaprun_start = True
                self.metadata.scanner_version = (attrs.get("version") or "").strip()
                self.metadata.started_at = (attrs.get("startstr") or attrs.get("start") or "").strip()
                self.metadata.redacted_args = redact_nmap_args(attrs.get("args") or "")
                return

            if depth == 2 and name in ("host", "runstats"):
                host_chars = 0
                elem_stack.append(ET.Element(name, attrib=dict(attrs)))
            elif elem_stack:
                child = ET.SubElement(elem_stack[-1], name, attrib=dict(attrs))
                elem_stack.append(child)

        def on_char_data(data: str) -> None:
            nonlocal host_chars
            if not elem_stack or not data:
                return
            host_chars += len(data)
            if host_chars > self.max_host_chars:
                _abort(f"Per-host XML character buffer exceeded {self.max_host_chars} characters")
            current = elem_stack[-1]
            if len(current):
                last = current[-1]
                last.tail = (last.tail or "") + data
            else:
                current.text = (current.text or "") + data

        def on_end_element(name: str) -> None:
            nonlocal depth, hosts_completed, saw_nmaprun_end
            if elem_stack:
                elem = elem_stack.pop()
                if depth == 2 and name == "host" and not elem_stack:
                    try:
                        asset, services, findings = self._build_host_records(elem)
                    finally:
                        elem.clear()
                    hosts_completed += 1
                    self.metadata.total_records += 1
                    if asset is not None:
                        self.metadata.parsed_records += 1
                        completed_batch.append((asset, services, findings))
                elif depth == 2 and name == "runstats" and not elem_stack:
                    elem.clear()
            if depth == 1 and name == "nmaprun":
                saw_nmaprun_end = True
            depth -= 1

        parser.StartDoctypeDeclHandler = on_doctype
        parser.EntityDeclHandler = on_entity_decl
        parser.UnparsedEntityDeclHandler = on_unparsed_entity_decl
        parser.ExternalEntityRefHandler = on_external_entity_ref
        parser.StartElementHandler = on_start_element
        parser.CharacterDataHandler = on_char_data
        parser.EndElementHandler = on_end_element

        total_bytes = 0
        try:
            while True:
                chunk = stream.read(_CHUNK_BYTES)
                if not chunk:
                    parser.Parse(b"", True)
                    break
                total_bytes += len(chunk)
                if total_bytes > self.max_bytes:
                    raise XMLSecurityError(f"Nmap XML stream exceeded {self.max_bytes} byte limit")
                parser.Parse(chunk, False)
                while completed_batch:
                    yield completed_batch.pop(0)
        except XMLSecurityError:
            raise
        except expat.ExpatError as exc:
            if security_error is not None:
                raise security_error
            while completed_batch:
                yield completed_batch.pop(0)
            if hosts_completed > 0:
                self.metadata.truncated = True
                self.metadata.warnings.append(
                    f"Truncated Nmap XML recovered {hosts_completed} completed hosts: {exc}"
                )
            else:
                raise NmapParseError(f"Invalid Nmap XML with no completed hosts: {exc}") from exc

        while completed_batch:
            yield completed_batch.pop(0)

        if saw_nmaprun_start and not saw_nmaprun_end and hosts_completed > 0 and not self.metadata.truncated:
            self.metadata.truncated = True
            self.metadata.warnings.append(
                f"Truncated Nmap XML missing </nmaprun>; recovered {hosts_completed} hosts"
            )
        if not saw_nmaprun_start and hosts_completed == 0:
            raise NmapParseError("Stream does not contain a root <nmaprun> element")
        if hosts_completed == 0:
            self.metadata.zero_findings_warning = True
            self.metadata.warnings.append("Nmap XML contains 0 host elements")


def parse_nmap_stream(
    stream: BinaryIO,
    *,
    max_bytes: int = DEFAULT_MAX_BYTES,
    max_depth: int = DEFAULT_MAX_DEPTH,
    max_host_chars: int = DEFAULT_MAX_HOST_CHARS,
) -> tuple[ParsedScanMetadata, list[ParsedAssetRecord], list[ParsedServiceRecord], list[ParsedFindingRecord]]:
    """Parse an Nmap XML stream and return scan metadata plus normalized records."""
    parser = SafeNmapStreamParser(
        max_bytes=max_bytes,
        max_depth=max_depth,
        max_host_chars=max_host_chars,
    )
    assets: list[ParsedAssetRecord] = []
    services: list[ParsedServiceRecord] = []
    findings: list[ParsedFindingRecord] = []
    for asset, svc_list, fnd_list in parser.iter_hosts(stream):
        assets.append(asset)
        services.extend(svc_list)
        findings.extend(fnd_list)
    return parser.metadata, assets, services, findings


def parse_nmap_bytes(
    data: bytes,
    *,
    max_bytes: int = DEFAULT_MAX_BYTES,
    max_depth: int = DEFAULT_MAX_DEPTH,
    max_host_chars: int = DEFAULT_MAX_HOST_CHARS,
) -> tuple[ParsedScanMetadata, list[ParsedAssetRecord], list[ParsedServiceRecord], list[ParsedFindingRecord]]:
    """Convenience wrapper parsing an in-memory Nmap XML byte buffer."""
    return parse_nmap_stream(
        io.BytesIO(data),
        max_bytes=max_bytes,
        max_depth=max_depth,
        max_host_chars=max_host_chars,
    )
