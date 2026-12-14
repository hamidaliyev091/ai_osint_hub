"""Deterministic parser for the builtin TLS certificate collector.

Input (collector stdout)::

    {"host": "example.com", "version": "TLSv1.3",
     "subject": {"commonName": "example.com"},
     "issuer": {"organizationName": "DigiCert Inc", "commonName": "R3"},
     "subjectAltName": [["DNS", "example.com"], ["DNS", "www.example.com"]],
     "notBefore": "Jan  1 00:00:00 2026 GMT",
     "notAfter": "Apr  1 00:00:00 2026 GMT"}

Output: a SUBDOMAIN entity per DNS SAN, an ORGANIZATION entity for the issuer
``O``, and ``<host> ASSOCIATED_WITH <organization>``.
"""

from __future__ import annotations

import json

from hub.models import EdgeType, EntityType
from hub.tools.base import EntityCandidate, ParseOutput, RelationCandidate, infer_value_type

__all__ = ["parse"]
PARSER_VERSION = "2.0.0"
MAX_EVIDENCE = 400

_ORG_KEYS = ("organizationName", "O", "organization")


def parse(raw_stdout: str, target: str = "") -> ParseOutput:
    """Parse collector stdout; never raises (warnings instead)."""
    try:
        return _parse(raw_stdout, target)
    except Exception as exc:  # noqa: BLE001 - a parser must never crash a run
        return ParseOutput(
            warnings=[f"tls_cert parser error: {type(exc).__name__}: {exc}"],
            parser_version=PARSER_VERSION,
        )


def _as_mapping(value: object) -> dict[str, str]:
    """getpeercert() RDN fields can arrive as a dict or list of pairs."""
    if isinstance(value, dict):
        return {str(key): str(item) for key, item in value.items()}
    mapping: dict[str, str] = {}
    if isinstance(value, list):
        for item in value:
            if isinstance(item, (list, tuple)) and len(item) == 2:
                mapping[str(item[0])] = str(item[1])
    return mapping


def _extract_org(mapping: dict[str, str]) -> str:
    for key in _ORG_KEYS:
        value = mapping.get(key)
        if value and str(value).strip():
            return str(value).strip()
    return ""


def _organization(issuer: dict[str, str], subject: dict[str, str]) -> str:
    return _extract_org(issuer) or _extract_org(subject)


def _clean_san(value: str) -> tuple[str, bool]:
    """Return (canonical host, was_wildcard) for a DNS SAN."""
    text = value.strip().lower().rstrip(".")
    wildcard = text.startswith("*.")
    if wildcard:
        text = text[2:]
    return text, wildcard


def _parse(raw_stdout: str, target: str) -> ParseOutput:
    warnings: list[str] = []
    text = (raw_stdout or "").strip()
    if not text:
        return ParseOutput(warnings=["empty stdout"], parser_version=PARSER_VERSION)
    try:
        data = json.loads(text)
    except (TypeError, ValueError) as exc:
        return ParseOutput(warnings=[f"invalid JSON from tls_cert: {exc}"],
                           parser_version=PARSER_VERSION)
    if not isinstance(data, dict):
        return ParseOutput(warnings=[f"unexpected tls_cert payload: {type(data).__name__}"],
                           parser_version=PARSER_VERSION)

    host = str(data.get("host") or target or "").strip().lower().rstrip(".")
    subject = _as_mapping(data.get("subject"))
    issuer = _as_mapping(data.get("issuer"))
    version = str(data.get("version") or "").strip()
    verified = bool(data.get("verified", True))
    verify_error = str(data.get("verification_error") or "").strip()
    not_before = str(data.get("notBefore") or "").strip()
    not_after = str(data.get("notAfter") or "").strip()
    valid_window = (f"notBefore={not_before}; notAfter={not_after}"
                    if not_before or not_after else "")
    issuer_org = _extract_org(issuer)
    subject_org = _extract_org(subject)
    organization = issuer_org or subject_org
    is_third_party_issuer = bool(
        issuer_org and (not subject_org or issuer_org.lower() != subject_org.lower())
    )
    key_bits = data.get("key_bits")
    key_bits_int = key_bits if (isinstance(key_bits, int) and not isinstance(key_bits, bool) and key_bits > 0) else None
    key_type = str(data.get("key_type") or "").strip()
    sig_algorithm = str(data.get("sig_algorithm") or "").strip()
    fps = data.get("fingerprints") if isinstance(data.get("fingerprints"), dict) else {}
    tls_sha256 = str(fps.get("sha256") or data.get("sha256") or "").strip().lower()
    is_expired = (data.get("expired") is True) or (not verified and "expired" in verify_error.lower())

    host_attrs: dict[str, object] = {"tls_verified": verified}
    if version:
        host_attrs["tls_version"] = version
    if not_before:
        host_attrs["tls_not_before"] = not_before
    if not_after:
        host_attrs["tls_not_after"] = not_after
    if key_bits_int is not None:
        host_attrs["tls_key_bits"] = key_bits_int
    if key_type:
        host_attrs["tls_key_type"] = key_type
    if sig_algorithm:
        host_attrs["tls_sig_algorithm"] = sig_algorithm
    if tls_sha256:
        host_attrs["tls_sha256"] = tls_sha256
    if is_expired or "expired" in data:
        host_attrs["tls_expired"] = is_expired
    if verify_error:
        host_attrs["tls_verification_error"] = verify_error[:240]

    entities: list[EntityCandidate] = []
    relations: list[RelationCandidate] = []
    san_entities_by_value: dict[str, EntityCandidate] = {}
    seen_sans: set[str] = set()
    raw_sans = data.get("subjectAltName")
    if isinstance(raw_sans, list):
        for pair in raw_sans:
            if not isinstance(pair, (list, tuple)) or len(pair) < 2:
                warnings.append("dropped malformed subjectAltName entry")
                continue
            kind, raw_value = str(pair[0]).strip(), str(pair[1]).strip()
            if kind.upper() != "DNS" or not raw_value:
                continue
            san_host, wildcard = _clean_san(raw_value)
            if not san_host or san_host in seen_sans:
                continue
            seen_sans.add(san_host)
            evidence = (f"TLS certificate SAN DNS={raw_value}"
                        + (" (wildcard)" if wildcard else "")
                        + (f"; issuer O={organization}" if organization else "")
                        + ("" if verified else "; verified=False")
                        + (f"; {valid_window}" if valid_window else ""))
            meta: dict[str, object] = {
                "wildcard": wildcard,
                "raw_san": raw_value,
                "issuer": organization,
                "verified": verified,
            }
            if verify_error:
                meta["verification_error"] = verify_error
            attrs: dict[str, object] = {"tls_verified": verified}
            if san_host == host:
                attrs = dict(host_attrs)
                if tls_sha256:
                    meta["tls_sha256"] = tls_sha256
                if sig_algorithm:
                    meta["sig_algorithm"] = sig_algorithm
                if key_bits_int is not None:
                    meta["key_bits"] = key_bits_int
            cand = EntityCandidate(
                type=EntityType.SUBDOMAIN,
                value=san_host,
                confidence=0.80 if verified else 0.70,
                metadata=meta,
                attributes=attrs,
                evidence=evidence[:MAX_EVIDENCE],
                upstream_origin="active_tls",
            )
            entities.append(cand)
            san_entities_by_value[san_host] = cand
    else:
        warnings.append("missing 'subjectAltName' list in tls_cert output")

    host_type = EntityType.DOMAIN
    if host:
        try:
            host_type = infer_value_type(host)
        except ValueError:
            host_type = EntityType.DOMAIN
        if host not in san_entities_by_value:
            host_ev = (f"TLS certificate for {host}"
                       + (f"; subject CN={subject.get('commonName')}" if subject.get("commonName") else "")
                       + (f"; issuer O={organization}" if organization else "")
                       + ("" if verified else "; verified=False")
                       + (f"; {valid_window}" if valid_window else ""))
            host_meta: dict[str, object] = {
                "issuer": organization,
                "verified": verified,
                "version": version,
                "not_before": not_before,
                "not_after": not_after,
            }
            if verify_error:
                host_meta["verification_error"] = verify_error
            if tls_sha256:
                host_meta["tls_sha256"] = tls_sha256
            if sig_algorithm:
                host_meta["sig_algorithm"] = sig_algorithm
            if key_bits_int is not None:
                host_meta["key_bits"] = key_bits_int
            entities.append(EntityCandidate(
                type=host_type,
                value=host,
                confidence=0.80 if verified else 0.70,
                metadata=host_meta,
                attributes=dict(host_attrs),
                evidence=host_ev[:MAX_EVIDENCE],
                upstream_origin="active_tls",
            ))

    if organization:
        org_evidence = (f"TLS certificate issuer O={organization}"
                        + (f"; issuer CN={issuer.get('commonName')}" if issuer.get("commonName") else "")
                        + ("" if verified else "; verified=False")
                        + (f"; {valid_window}" if valid_window else ""))
        org_meta: dict[str, object] = {
            "issuer": issuer,
            "version": version,
            "not_before": not_before,
            "not_after": not_after,
            "verified": verified,
        }
        if is_third_party_issuer:
            org_meta["pivotable"] = False
            org_meta["org_role"] = "tls_issuer"
        elif subject_org:
            org_meta["org_role"] = "tls_self_signed_subject" if issuer_org else "tls_subject"
        if verify_error:
            org_meta["verification_error"] = verify_error
        entities.append(EntityCandidate(
            type=EntityType.ORGANIZATION,
            value=organization,
            confidence=0.80 if verified else 0.70,
            metadata=org_meta,
            attributes={"tls_verified": verified},
            evidence=org_evidence[:MAX_EVIDENCE],
            upstream_origin="active_tls",
        ))
        if host:
            relations.append(RelationCandidate(
                subject_type=host_type,
                subject_value=host,
                predicate=EdgeType.ASSOCIATED_WITH,
                object_type=EntityType.ORGANIZATION,
                object_value=organization,
                confidence=0.70,
                evidence=org_evidence[:MAX_EVIDENCE],
                upstream_origin="active_tls",
            ))
    else:
        warnings.append("no issuer organization found in tls_cert output")

    if host and is_expired:
        vuln_val = f"Expired TLS certificate ({host})"
        vuln_ev = (f"TLS certificate expired for {host}"
                   + (f" (notAfter={not_after})" if not_after else "")
                   + (f"; {verify_error}" if verify_error else ""))
        entities.append(EntityCandidate(
            type=EntityType.VULNERABILITY,
            value=vuln_val,
            confidence=0.90,
            metadata={
                "severity": "medium",
                "category": "tls_expired",
                "host": host,
                "not_after": not_after,
                "tls_sha256": tls_sha256,
            },
            attributes={
                "severity": "medium",
                "tls_expired": "true",
                **({"not_after": not_after} if not_after else {}),
                **({"tls_sha256": tls_sha256} if tls_sha256 else {}),
            },
            evidence=vuln_ev[:MAX_EVIDENCE],
            upstream_origin="active_tls",
        ))
        relations.append(RelationCandidate(
            subject_type=host_type,
            subject_value=host,
            predicate=EdgeType.HAS_VULNERABILITY,
            object_type=EntityType.VULNERABILITY,
            object_value=vuln_val,
            confidence=0.90,
            evidence=vuln_ev[:MAX_EVIDENCE],
            upstream_origin="active_tls",
        ))

    sig_lower = sig_algorithm.lower()
    if host and sig_lower and ("md5" in sig_lower or "sha1" in sig_lower):
        weak_val = f"Weak TLS signature algorithm ({sig_algorithm}) on {host}"
        weak_ev = f"TLS certificate uses weak signature algorithm {sig_algorithm} on {host}"
        entities.append(EntityCandidate(
            type=EntityType.VULNERABILITY,
            value=weak_val,
            confidence=0.90,
            metadata={"severity": "medium", "category": "weak_tls_sig", "sig_algorithm": sig_algorithm},
            attributes={"severity": "medium", "tls_sig_algorithm": sig_algorithm},
            evidence=weak_ev[:MAX_EVIDENCE],
            upstream_origin="active_tls",
        ))
        relations.append(RelationCandidate(
            subject_type=host_type,
            subject_value=host,
            predicate=EdgeType.HAS_VULNERABILITY,
            object_type=EntityType.VULNERABILITY,
            object_value=weak_val,
            confidence=0.90,
            evidence=weak_ev[:MAX_EVIDENCE],
            upstream_origin="active_tls",
        ))

    if not entities:
        warnings.append("no TLS certificate entities parsed")
    return ParseOutput(entities=entities, relations=relations, warnings=warnings,
                       parser_version=PARSER_VERSION)
