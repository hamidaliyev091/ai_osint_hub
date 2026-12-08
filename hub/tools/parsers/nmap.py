"""Parse nmap stdout into the v2 ParseOutput contract.

Supports nmap XML output (``-oX -``) via the hardened zero-dependency
``SafeNmapStreamParser`` and grepable output (``-oG -``).
Every open port yields a ``service`` entity (``ssh:22/tcp``) and a ``port``
entity (``22/tcp``); the scanned host ``ip`` is related to both with
``ASSOCIATED_WITH``.  ``port``/``protocol``/``service_name`` are carried as
structured attributes.  Pure and deterministic: no network, no file access.
"""

from __future__ import annotations

import re
from typing import Optional

from hub.ingest.nmap_parser import NmapParseError, XMLSecurityError, parse_nmap_bytes
from hub.models import EdgeType, EntityType
from hub.tools.base import EntityCandidate, ParseOutput, RelationCandidate

__all__ = ["parse"]

_GREPABLE_IP_RE = re.compile(r"^Host:\s+(\S+)")


def _evidence(raw: str, needle: str) -> str:
    """Return the raw output line containing ``needle`` (needle as fallback)."""
    for line in raw.splitlines():
        if needle in line:
            return line.strip()
    return needle


def _as_int(value: str) -> Optional[int]:
    try:
        return int(value)
    except (TypeError, ValueError):
        return None


def _add_port_entities(
    host_ip: str,
    port_id: str,
    protocol: str,
    service_name: str,
    evidence: str,
    entities: list[EntityCandidate],
    relations: list[RelationCandidate],
    seen: set[tuple[str, str]],
    extra_metadata: Optional[dict] = None,
) -> None:
    """Create lean PORT entities and banner/version-bearing SERVICE entities."""
    port_num = _as_int(port_id)
    service_value = f"{service_name}:{port_id}/{protocol}"
    port_value = f"{port_id}/{protocol}"

    # LF-11: keep PORT lean (no service_name/product/version/banner duplication)
    port_only_metadata: dict = {
        "port": port_num,
        "protocol": protocol,
        "state": "open",
    }
    if host_ip:
        port_only_metadata["host"] = host_ip
    port_only_attributes = {
        "port": port_num,
        "protocol": protocol,
        "state": "open",
    }

    cleaned_extra = {k: v for k, v in (extra_metadata or {}).items() if v}
    service_metadata = {
        **port_only_metadata,
        "service_name": service_name,
        **cleaned_extra,
    }
    service_attributes = {
        "port": port_num,
        "protocol": protocol,
        "service_name": service_name,
        **cleaned_extra,
    }

    entity_type_service = EntityType.SERVICE
    service_key = (entity_type_service.value, service_value.lower())
    if service_key not in seen:
        seen.add(service_key)
        entities.append(
            EntityCandidate(
                type=entity_type_service,
                value=service_value,
                confidence=0.90,
                metadata=service_metadata,
                evidence=evidence,
                attributes=service_attributes,
            )
        )
    port_key = (EntityType.PORT.value, port_value.lower())
    if port_key not in seen:
        seen.add(port_key)
        entities.append(
            EntityCandidate(
                type=EntityType.PORT,
                value=port_value,
                confidence=0.90,
                metadata=port_only_metadata,
                evidence=evidence,
                attributes=port_only_attributes,
            )
        )
    if not host_ip:
        return
    relations.append(
        RelationCandidate(
            subject_type=EntityType.IP,
            subject_value=host_ip,
            predicate=EdgeType.ASSOCIATED_WITH,
            object_type=EntityType.SERVICE,
            object_value=service_value,
            confidence=0.90,
            evidence=evidence,
            metadata={"port": port_num, "protocol": protocol},
        )
    )
    relations.append(
        RelationCandidate(
            subject_type=EntityType.IP,
            subject_value=host_ip,
            predicate=EdgeType.ASSOCIATED_WITH,
            object_type=EntityType.PORT,
            object_value=port_value,
            confidence=0.90,
            evidence=evidence,
            metadata={"port": port_num, "protocol": protocol},
        )
    )


def _parse_xml_streamed(
    raw: str,
    target: str,
    entities: list[EntityCandidate],
    relations: list[RelationCandidate],
    seen: set[tuple[str, str]],
    warnings: list[str],
) -> bool:
    try:
        meta, p_assets, p_services, _ = parse_nmap_bytes(raw.encode("utf-8", errors="replace"))
    except (XMLSecurityError, NmapParseError) as exc:
        warnings.append(f"nmap xml rejected/incomplete: {exc}")
        return False

    warnings.extend(meta.warnings)
    for asset in p_assets:
        ip_val = asset.ip
        if not ip_val:
            continue
        evidence = _evidence(raw, f'addr="{ip_val}"')
        metadata: dict = {"discovery": "nmap_scan"}
        if asset.hostnames:
            metadata["hostnames"] = asset.hostnames
        key = (EntityType.IP.value, ip_val.lower())
        if key not in seen:
            seen.add(key)
            entities.append(
                EntityCandidate(
                    type=EntityType.IP,
                    value=ip_val,
                    confidence=0.95,
                    metadata=metadata,
                    evidence=evidence,
                )
            )

    for svc in p_services:
        if svc.state != "open":
            continue
        host_ip = svc.ip or (target or "").strip()
        extra = {
            "product": svc.product,
            "version": svc.version,
            "extrainfo": svc.extrainfo,
        }
        evidence = _evidence(raw, f'portid="{svc.port}"')
        _add_port_entities(
            host_ip,
            str(svc.port),
            svc.protocol,
            svc.service_name,
            evidence,
            entities,
            relations,
            seen,
            extra,
        )
    return True


def _parse_grepable(
    raw: str,
    target: str,
    entities: list[EntityCandidate],
    relations: list[RelationCandidate],
    seen: set[tuple[str, str]],
) -> None:
    _ = target
    for line in raw.splitlines():
        stripped = line.strip()
        if not stripped.startswith("Host:"):
            continue
        host_match = _GREPABLE_IP_RE.match(stripped)
        if not host_match:
            continue
        host_ip = host_match.group(1).strip()
        evidence = stripped
        key = (EntityType.IP.value, host_ip.lower())
        if key not in seen:
            seen.add(key)
            entities.append(
                EntityCandidate(
                    type=EntityType.IP,
                    value=host_ip,
                    confidence=0.95,
                    metadata={"discovery": "nmap_grepable"},
                    evidence=evidence,
                )
            )
        ports_marker = stripped.find("Ports:")
        if ports_marker < 0:
            continue
        ports_str = stripped[ports_marker + len("Ports:") :].strip()
        for entry in ports_str.split(","):
            fields = entry.strip().split("/")
            if len(fields) < 3:
                continue
            port_id, state, protocol = fields[0].strip(), fields[1].strip(), fields[2].strip()
            if state != "open" or not port_id.isdigit():
                continue
            service_name = fields[4].strip().lower() if len(fields) > 4 else ""
            service_name = service_name or "unknown"
            version = fields[6].strip() if len(fields) > 6 else ""
            _add_port_entities(
                host_ip,
                port_id,
                protocol or "tcp",
                service_name,
                evidence,
                entities,
                relations,
                seen,
                {"version": version},
            )


def parse(raw_stdout: str, target: str = "") -> ParseOutput:
    """Parse nmap XML/grepable stdout. Never raises on garbage or hostile XML input."""
    text = raw_stdout or ""
    if not text.strip():
        return ParseOutput(warnings=["nmap: empty stdout"])

    entities: list[EntityCandidate] = []
    relations: list[RelationCandidate] = []
    warnings: list[str] = []
    seen: set[tuple[str, str]] = set()
    xml_ok = False

    if "<nmaprun" in text or text.lstrip().startswith(("<?xml", "<!DOCTYPE")):
        xml_ok = _parse_xml_streamed(text, target, entities, relations, seen, warnings)

    if not xml_ok:
        _parse_grepable(text, target, entities, relations, seen)

    if not entities:
        if not warnings:
            warnings.append("nmap: no hosts or open ports recognised")
        return ParseOutput(warnings=warnings)
    return ParseOutput(entities=entities, relations=relations, warnings=warnings)
