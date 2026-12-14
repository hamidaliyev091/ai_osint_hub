"""Deterministic parser for the builtin DNS resolver (A/AAAA + extended records)."""

from __future__ import annotations

import ipaddress
import json
import re
from typing import Any

from hub.erkg.resolution import normalize_domain
from hub.models import EdgeType, EntityType
from hub.tools.base import EntityCandidate, ParseOutput, RelationCandidate, infer_value_type

__all__ = ["parse"]
PARSER_VERSION = "2.2.0"

_TXT_VERIFY_MARKERS: tuple[tuple[str, str], ...] = (
    ("google-site-verification=", "Google Workspace / Search Console"),
    ("ms=", "Microsoft 365"),
    ("apple-domain-verification=", "Apple Business / Developer"),
    ("atlassian-domain-verification=", "Atlassian"),
    ("facebook-domain-verification=", "Meta"),
    ("docusign=", "DocuSign"),
    ("protonmail-verification=", "Proton"),
    ("stripe-verification=", "Stripe"),
    ("adobe-idp-site-verification=", "Adobe"),
)
_SPF_INCLUDE_RE = re.compile(r"\binclude:([a-z0-9._\-]+\.[a-z]{2,})\b", re.IGNORECASE)
_DMARC_POLICY_RE = re.compile(r"\bp=([a-z]+)\b", re.IGNORECASE)
_CAA_QUOTED_RE = re.compile(r'"([^"]+)"')


def _strip_quotes(text: str) -> str:
    s = (text or "").strip()
    if len(s) >= 2 and s.startswith('"') and s.endswith('"'):
        s = s[1:-1]
    return s.replace('" "', "").strip()


def _extract_hostname_value(raw: str, rrtype: str) -> tuple[str, str]:
    text = (raw or "").strip()
    meta = ""
    if rrtype == "MX":
        parts = text.split(None, 1)
        if len(parts) == 2 and parts[0].isdigit():
            meta = parts[0]
            text = parts[1]
    elif rrtype == "SOA":
        parts = text.split()
        if parts:
            text = parts[0]
    host = normalize_domain(text.rstrip("."))
    return host, meta


def parse(raw_stdout: str, target: str = "") -> ParseOutput:
    """Parse collector stdout; never raises (warnings instead)."""
    try:
        return _parse(raw_stdout, target)
    except Exception as exc:  # noqa: BLE001 - a parser must never crash a run
        return ParseOutput(
            warnings=[f"dns_lookup parser error: {type(exc).__name__}: {exc}"],
            parser_version=PARSER_VERSION,
        )


def _parse(raw_stdout: str, target: str) -> ParseOutput:
    warnings: list[str] = []
    text = (raw_stdout or "").strip()
    if not text:
        return ParseOutput(warnings=["empty stdout"], parser_version=PARSER_VERSION)
    try:
        data = json.loads(text)
    except (TypeError, ValueError) as exc:
        return ParseOutput(
            warnings=[f"invalid JSON from dns_lookup: {exc}"],
            parser_version=PARSER_VERSION,
        )
    if not isinstance(data, dict):
        return ParseOutput(
            warnings=[f"unexpected dns_lookup payload: {type(data).__name__}"],
            parser_version=PARSER_VERSION,
        )

    resolved_target = str(data.get("target") or target or "").strip()
    subject_type = EntityType.DOMAIN
    if resolved_target:
        try:
            subject_type = infer_value_type(resolved_target)
        except ValueError:
            subject_type = EntityType.DOMAIN

    addresses = data.get("addresses")
    if addresses is None:
        addresses = []
    elif not isinstance(addresses, list):
        warnings.append("missing 'addresses' list in dns_lookup output")
        addresses = []

    entities: list[EntityCandidate] = []
    relations: list[RelationCandidate] = []
    for item in addresses:
        if not isinstance(item, dict):
            warnings.append("dropped non-object address record")
            continue
        ip_value = str(item.get("ip") or "").strip()
        family = str(item.get("family") or "").strip()
        if not ip_value:
            warnings.append("dropped address record without 'ip'")
            continue
        try:
            ipaddress.ip_address(ip_value)
        except ValueError:
            warnings.append(f"dropped invalid IP address {ip_value!r}")
            continue
        evidence = f"DNS resolve {resolved_target or 'target'} -> {ip_value}" + (
            f" ({family})" if family else ""
        )
        entities.append(
            EntityCandidate(
                type=EntityType.IP,
                value=ip_value,
                confidence=0.85,
                metadata={"family": family, "resolved_from": resolved_target},
                evidence=evidence,
                upstream_origin="active_dns",
            )
        )
        if resolved_target:
            relations.append(
                RelationCandidate(
                    subject_type=subject_type,
                    subject_value=resolved_target,
                    predicate=EdgeType.RESOLVES_TO,
                    object_type=EntityType.IP,
                    object_value=ip_value,
                    confidence=0.85,
                    evidence=evidence,
                    upstream_origin="active_dns",
                )
            )

    records = data.get("records")
    seen_hosts: set[tuple[str, str]] = set()
    seen_services: set[str] = set()
    domain_attrs: dict[str, Any] = {}
    parsed_extended = False

    if isinstance(records, dict):
        for rrtype in ("MX", "NS", "CNAME", "PTR"):
            entries = records.get(rrtype)
            if not isinstance(entries, list):
                continue
            for raw_entry in entries:
                host, extra = _extract_hostname_value(str(raw_entry), rrtype)
                if not host or "." not in host:
                    continue
                parsed_extended = True
                obj_type = EntityType.DOMAIN if rrtype == "PTR" else EntityType.SUBDOMAIN
                if (rrtype, host) not in seen_hosts:
                    seen_hosts.add((rrtype, host))
                    ev = f"DNS {rrtype} {resolved_target or 'target'} -> {host}" + (
                        f" (priority={extra})" if extra else ""
                    )
                    entities.append(
                        EntityCandidate(
                            type=obj_type,
                            value=host,
                            confidence=0.85,
                            metadata={"record_type": rrtype, "priority": extra}
                            if extra
                            else {"record_type": rrtype},
                            evidence=ev,
                            upstream_origin="active_dns",
                        )
                    )
                    if resolved_target and host != resolved_target.lower():
                        pred = (
                            EdgeType.RESOLVES_TO
                            if rrtype in {"CNAME", "PTR"}
                            else EdgeType.ASSOCIATED_WITH
                        )
                        relations.append(
                            RelationCandidate(
                                subject_type=subject_type,
                                subject_value=resolved_target,
                                predicate=pred,
                                object_type=obj_type,
                                object_value=host,
                                confidence=0.85,
                                evidence=ev,
                                upstream_origin="active_dns",
                            )
                        )

        soa_list = records.get("SOA")
        if isinstance(soa_list, list) and soa_list:
            parsed_extended = True
            soa_host, _ = _extract_hostname_value(str(soa_list[0]), "SOA")
            if soa_host:
                domain_attrs["soa_primary"] = soa_host

        caa_list = records.get("CAA")
        if isinstance(caa_list, list) and caa_list:
            parsed_extended = True
            issuers: list[str] = []
            for entry in caa_list:
                match = _CAA_QUOTED_RE.search(str(entry))
                issuers.append(match.group(1) if match else str(entry).strip())
            if issuers:
                domain_attrs["caa_records"] = ", ".join(issuers[:10])

        txt_entries = []
        if isinstance(records.get("TXT"), list):
            txt_entries.extend(str(item) for item in records["TXT"])
        if isinstance(records.get("DMARC"), list):
            for item in records["DMARC"]:
                txt_entries.append(str(item))

        spf_includes: list[str] = []
        verifications: list[str] = []
        dmarc_policies: list[str] = []
        for raw_txt in txt_entries:
            cleaned = _strip_quotes(raw_txt)
            if not cleaned:
                continue
            parsed_extended = True
            lowered = cleaned.lower()
            if "v=spf1" in lowered:
                domain_attrs["spf_record"] = cleaned[:1024]
                for inc in _SPF_INCLUDE_RE.findall(cleaned):
                    inc_host = normalize_domain(inc)
                    if inc_host and inc_host not in spf_includes:
                        spf_includes.append(inc_host)
            if "v=dmarc1" in lowered:
                domain_attrs["dmarc_record"] = cleaned[:1024]
                pm = _DMARC_POLICY_RE.search(cleaned)
                if pm:
                    dmarc_policies.append(pm.group(1).lower())
            for prefix, svc_name in _TXT_VERIFY_MARKERS:
                if prefix.lower() in lowered:
                    verifications.append(svc_name)
                    if svc_name not in seen_services:
                        seen_services.add(svc_name)
                        entities.append(
                            EntityCandidate(
                                type=EntityType.SERVICE,
                                value=svc_name,
                                confidence=0.80,
                                metadata={"record_type": "TXT", "verification": cleaned[:160]},
                                evidence=f"DNS TXT verification token for {svc_name}",
                                upstream_origin="active_dns",
                            )
                        )
                        if resolved_target:
                            relations.append(
                                RelationCandidate(
                                    subject_type=subject_type,
                                    subject_value=resolved_target,
                                    predicate=EdgeType.ASSOCIATED_WITH,
                                    object_type=EntityType.SERVICE,
                                    object_value=svc_name,
                                    confidence=0.80,
                                    evidence=f"DNS TXT verifies {svc_name}",
                                    upstream_origin="active_dns",
                                )
                            )
        if spf_includes:
            domain_attrs["spf_includes"] = ", ".join(spf_includes[:15])
        if dmarc_policies:
            domain_attrs["dmarc_policy"] = dmarc_policies[0]
        if verifications:
            domain_attrs["txt_verifications"] = ", ".join(dict.fromkeys(verifications))

    if domain_attrs and resolved_target:
        entities.append(
            EntityCandidate(
                type=subject_type,
                value=resolved_target,
                confidence=0.85,
                attributes=domain_attrs,
                evidence=f"DNS extended attributes for {resolved_target}",
                upstream_origin="active_dns",
            )
        )

    if not entities and not parsed_extended:
        warnings.append("no DNS address records parsed")
    return ParseOutput(
        entities=entities,
        relations=relations,
        warnings=warnings,
        parser_version=PARSER_VERSION,
    )
