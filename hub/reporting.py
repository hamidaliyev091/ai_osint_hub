"""Evidence-cited intelligence dossier (Spec 5).

Every finding in the Markdown/JSON dossier cites one or more immutable
``[artifact_id]`` records and states its epistemic status. A dedicated section
lists collection gaps, dead ends and unverified hypotheses so the reader knows
what the investigation did *not* establish.

The dossier is deterministic for a fixed database + ``generated_at`` timestamp:
enough to diff two runs of the same investigation.
"""

from __future__ import annotations

import copy
import importlib
import json
import re
from collections import defaultdict
from pathlib import Path
from typing import Any, Iterable, Optional

from hub import __version__ as HUB_VERSION
from hub.erkg.confidence import (
    ASSESSMENT_POLICY_VERSION,
    confidence_explanation,
    has_unknown_collector_provenance,
    unique_sources,
)
from hub.erkg.graph import GraphView
from hub.erkg.store import ERKGStore
from hub.models import (
    Claim,
    ClaimSource,
    Contradiction,
    Entity,
    EntityType,
    EpistemicStatus,
    EvidenceArtifact,
    ExecutionStatus,
    HypothesisStatus,
    SCHEMA_VERSION,
    utc_now,
)
from hub.privacy import (
    DIGEST_KEYS,
    EXIF_IDENTITY_KEYS,
    ExportRedaction,
    HANDLE_KEYS,
    LOCATION_KEYS,
    PATH_KEYS,
    PRIVATE_TYPES,
)
from hub.security.quarantine import detect_injection, sanitize_untrusted
from hub.security.redaction import scrub_proxy_credentials

DOSSIER_VERSION = "2.0.0"
REDACTION_LIMITATION_NOTICE = (
    "Automated PII redaction is best-effort and requires human review before external release; "
    "pattern- and entity-based scrubbing cannot guarantee zero leakage in arbitrary free text."
)
EE_REPORT_MEDIA_TYPES: dict[str, str] = {
    "pdf": "application/pdf",
    "docx": "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
}
_PRESERVED_DOSSIER_KEYS = frozenset({
    "rule_id",
    "target_id",
    "roe_id",
    "signer_key_id",
    "sow_reference_sha256",
    "type",
    "status",
    "epistemic_status",
    "severity",
    "predicate",
    "schema_version",
    "dossier_version",
    "assessment_policy_version",
    "stored_policy_version",
    "policy_version",
    "basis",
    "delivery_status",
})
_REMAPPED_RECORD_ID_KEYS: dict[str, str] = {
    "claim_id": "claim",
    "claim_a": "claim",
    "claim_b": "claim",
    "target_claim_id": "claim",
    "excluded_claim_ids": "claim",
    "winning_claim_id": "claim",
    "artifact_id": "art",
    "artifact_ids": "art",
    "cited_artifact_ids": "art",
    "closing_artifact_id": "art",
    "created_by_artifact": "art",
    "contradiction_id": "con",
    "unresolved_contradictions": "con",
    "hypothesis_id": "hyp",
    "finding_id": "find",
    "insight_id": "ins",
    "objective_id": "obj",
    "event_id": "paudit",
    "cluster_id": "vis",
}
_ENTITY_ID_KEYS = frozenset({
    "entity_id",
    "subject_id",
    "object_id",
    "target_entity_id",
    "seed_entity_ids",
    "entity_ids",
    "matched_entity_ids",
    "entity_a",
    "entity_b",
})
_BLINDED_DIGEST_KEYS = DIGEST_KEYS
_KEEP_DICT_KEYS = (
    _PRESERVED_DOSSIER_KEYS
    | frozenset(_REMAPPED_RECORD_ID_KEYS)
    | _ENTITY_ID_KEYS
    | _BLINDED_DIGEST_KEYS
    | PATH_KEYS
    | LOCATION_KEYS
    | HANDLE_KEYS
    | EXIF_IDENTITY_KEYS
)


class EEUnavailableError(RuntimeError):
    """Raised when white-label EE deliverables are absent/uninstalled (501) or unlicensed (402)."""

    def __init__(self, message: str, *, http_status: int = 501) -> None:
        super().__init__(message)
        self.http_status = http_status


_ABSOLUTE_LOCAL_PATH_RE = re.compile(
    r"(?<![A-Za-z0-9_])[A-Za-z]:(?:\\|/)[^\s\"'<>|,)\];]+"
    r"|(?<![A-Za-z0-9_.:/])/(?:Users|home|tmp|var|opt|root|mnt|srv|private)/[^\s\"'<>|,)\];]+"
)
_INTERNAL_LOCAL_PATH_RE = re.compile(
    r"(?<![A-Za-z0-9_.:/-])(?:media|raw)/[A-Za-z0-9._-]+"
)
_REDACTED_PATH_KEYS = PATH_KEYS


class _RedactedDossier(dict):
    """In-memory handoff to renderers. Serialized input always requires re-scrubbing."""


def redact_dossier_pii(
    dossier: dict[str, Any], *, _privacy: ExportRedaction | None = None
) -> dict[str, Any]:
    """Scrub PII/workstation paths and per-export-remap all record IDs and raw digests."""
    privacy = _privacy or ExportRedaction()
    copy_doc = copy.deepcopy(dossier)
    for ent in copy_doc.get("entities") or []:
        if ent.get("entity_id"):
            privacy.entity_id(ent["entity_id"], ent.get("type", ""))
        if ent.get("type") == "hash" and ent.get("value"):
            privacy.remember_digest(ent["value"], tag="sha256")

    def _preregister(node: Any, key_hint: str = "") -> None:
        low_key = key_hint.lower()
        if isinstance(node, str):
            if low_key in _REMAPPED_RECORD_ID_KEYS:
                privacy.record_id(node, _REMAPPED_RECORD_ID_KEYS[low_key])
            elif low_key in _ENTITY_ID_KEYS:
                privacy.entity_id(node)
            elif low_key in _BLINDED_DIGEST_KEYS:
                privacy.remember_digest(node, tag=low_key)
            return
        if isinstance(node, list):
            for item in node:
                _preregister(item, key_hint)
            return
        if isinstance(node, dict):
            if node.get("entity_id") and node.get("type"):
                privacy.entity_id(str(node["entity_id"]), str(node["type"]))
            for k, v in node.items():
                _preregister(v, str(k))

    _preregister(copy_doc)
    privacy.learn(copy_doc)

    def _scrub_value(val: Any, key_hint: str = "") -> Any:
        low_key = key_hint.lower()
        if low_key in _PRESERVED_DOSSIER_KEYS:
            return val
        if low_key in _REMAPPED_RECORD_ID_KEYS:
            prefix = _REMAPPED_RECORD_ID_KEYS[low_key]
            if isinstance(val, str):
                return privacy.record_id(val, prefix) if val else val
            if isinstance(val, list):
                return [
                    privacy.record_id(item, prefix)
                    if isinstance(item, str) and item
                    else _scrub_value(item, key_hint)
                    for item in val
                ]
        if low_key in _ENTITY_ID_KEYS:
            if isinstance(val, str):
                return privacy.entity_id(val) if val else val
            if isinstance(val, list):
                return [
                    privacy.entity_id(item)
                    if isinstance(item, str) and item
                    else _scrub_value(item, key_hint)
                    for item in val
                ]
        if low_key in _BLINDED_DIGEST_KEYS and val:
            if isinstance(val, str):
                return privacy.remember_digest(val, tag=low_key)
            if isinstance(val, list):
                return [
                    privacy.remember_digest(item, tag=low_key)
                    if isinstance(item, str)
                    else _scrub_value(item, key_hint)
                    for item in val
                ]
        if low_key in LOCATION_KEYS | HANDLE_KEYS | EXIF_IDENTITY_KEYS and val:
            return privacy.value(val, low_key)
        if low_key in _REDACTED_PATH_KEYS and val:
            return "[REDACTED:LOCAL_PATH]"
        if isinstance(val, str):
            scrubbed = privacy.text(val)
            scrubbed = _ABSOLUTE_LOCAL_PATH_RE.sub("[REDACTED:LOCAL_PATH]", scrubbed)
            return _INTERNAL_LOCAL_PATH_RE.sub("[REDACTED:LOCAL_PATH]", scrubbed)
        if isinstance(val, list):
            return [_scrub_value(item, key_hint) for item in val]
        if isinstance(val, dict):
            out_dict = {
                (
                    k
                    if str(k).lower() in _KEEP_DICT_KEYS
                    else privacy.text(k)
                ): _scrub_value(item, str(k))
                for k, item in val.items()
            }
            if out_dict.get("type") in PRIVATE_TYPES and "value" in out_dict:
                mask = f"[REDACTED:{PRIVATE_TYPES[out_dict['type']]}]"
                out_dict["value"] = mask
                if "display_value" in out_dict:
                    out_dict["display_value"] = mask
                if out_dict.get("aliases"):
                    out_dict["aliases"] = [mask]
                if out_dict.get("raw_values"):
                    out_dict["raw_values"] = [mask]
            elif out_dict.get("type") == "hash" and isinstance(out_dict.get("value"), str):
                out_dict["value"] = privacy.remember_digest(out_dict["value"], tag="sha256")
                if isinstance(out_dict.get("display_value"), str):
                    out_dict["display_value"] = out_dict["value"]
            pred = str(out_dict.get("predicate") or "")
            if (
                pred.upper().startswith("HAS_ATTRIBUTE:")
                and isinstance(out_dict.get("object"), dict)
                and "literal" in out_dict["object"]
                and out_dict["object"]["literal"]
            ):
                attr_l = pred.split(":", 1)[1].strip().lower()
                lit = out_dict["object"]["literal"]
                if attr_l in _REDACTED_PATH_KEYS:
                    out_dict["object"]["literal"] = "[REDACTED:LOCAL_PATH]"
                elif attr_l in EXIF_IDENTITY_KEYS:
                    out_dict["object"]["literal"] = "[REDACTED:METADATA]"
                elif attr_l in LOCATION_KEYS:
                    out_dict["object"]["literal"] = "[REDACTED:LOCATION]"
                elif attr_l in HANDLE_KEYS:
                    out_dict["object"]["literal"] = "[REDACTED:HANDLE]"
                elif attr_l in _BLINDED_DIGEST_KEYS and isinstance(lit, str):
                    out_dict["object"]["literal"] = privacy.remember_digest(lit, tag=attr_l)
            return out_dict
        return val

    redacted = _RedactedDossier(_scrub_value(copy_doc))
    if isinstance(redacted.get("summary"), dict):
        redacted["summary"]["redacted"] = True
    return redacted


def _dispatch_ee_report(
    dossier: dict[str, Any],
    *,
    fmt: str,
    branding: Any = None,
    redact_pii: bool = False,
    license_path: Optional[str] = None,
    license_pubkey: Optional[str] = None,
) -> bytes:
    """Lazy zero-hard-import bridge into ``ee.reporting`` (never top-level imported)."""
    try:
        ee_rep = importlib.import_module("ee.reporting")
        ee_lic = importlib.import_module("ee.licensing")
    except (ModuleNotFoundError, ImportError) as exc:
        raise EEUnavailableError(
            f"Enterprise Edition reporting module/dependency unavailable ({getattr(exc, 'name', exc)}). "
            "Install `ai-osint-hub[ee]` alongside the `ee/` commercial package.",
            http_status=501,
        ) from exc
    try:
        return ee_rep.export_ee_report(
            dossier,
            fmt=fmt,
            branding=branding,
            redact_pii=redact_pii,
            license_path=license_path,
            public_key=license_pubkey,
        )
    except ee_lic.LicenseError as exc:
        raise EEUnavailableError(str(exc), http_status=402) from exc
    except (ModuleNotFoundError, ImportError) as exc:
        raise EEUnavailableError(
            f"Optional EE dependency {getattr(exc, 'name', exc)!r} is missing. Install with `pip install 'ai-osint-hub[ee]'`.",
            http_status=501,
        ) from exc
_MAX_MD_VALUE = 200
INTERNAL_INTAKE_ATTRIBUTE_KEYS = frozenset({"clue_field", "clue_source", "provenance"})
_REDACTED_DIGEST_DISPLAY_LABELS: dict[str, str] = {
    "sha256": "sha256 (redacted per-export reference)",
    "phash": "phash (redacted per-export reference)",
}


def _display_attr_key(key: str, *, redacted: bool) -> str:
    """Relabel blinded sha256/phash attribute keys in human-readable redacted reports."""
    if not redacted:
        return key
    return _REDACTED_DIGEST_DISPLAY_LABELS.get(str(key or "").strip().lower(), key)


def _display_predicate(predicate: str, *, redacted: bool) -> str:
    """Relabel blinded HAS_ATTRIBUTE:sha256/phash predicates in redacted reports."""
    if not redacted:
        return predicate
    text = str(predicate or "")
    if text.upper().startswith("HAS_ATTRIBUTE:"):
        prefix, attr = text.split(":", 1)
        mapped = _REDACTED_DIGEST_DISPLAY_LABELS.get(attr.strip().lower())
        if mapped:
            return f"{prefix}:{mapped}"
    return text
_DOSSIER_FAVICON_DATA_URI = (
    "data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 32 32'%3E"
    "%3Crect width='32' height='32' rx='6' fill='%23282828'/%3E"
    "%3Ccircle cx='16' cy='16' r='9' fill='none' stroke='%23af3a03' stroke-width='2.5'/%3E"
    "%3Ccircle cx='16' cy='16' r='3.5' fill='%23fbf1c7'/%3E"
    "%3Cpath d='M16 3v5M16 24v5M3 16h5M24 16h5' stroke='%23d5c4a1' stroke-width='2' stroke-linecap='round'/%3E"
    "%3C/svg%3E"
)


def is_internal_intake_attribute(key: str) -> bool:
    """True for internal seed-intake bookkeeping attributes hidden from client Findings."""
    return str(key or "").strip().lower() in INTERNAL_INTAKE_ATTRIBUTE_KEYS


def is_internal_intake_claim(predicate: str) -> bool:
    """True when ``predicate`` encodes an internal seed-intake bookkeeping attribute."""
    text = str(predicate or "")
    if not text.upper().startswith("HAS_ATTRIBUTE:"):
        return False
    return is_internal_intake_attribute(text.split(":", 1)[1])


def is_visible_finding_claim(predicate: str) -> bool:
    """True when a claim belongs in client-facing Findings and status summaries."""
    pred = str(predicate or "")
    return pred != "IDENTIFIED_AS" and not is_internal_intake_claim(pred)


def review_counts(claims: list[Claim], contradictions: list[Contradiction]) -> dict[str, int]:
    """Count stored claims, dossier findings, and open disagreements."""
    open_conflicts = [item for item in contradictions if not item.resolved]
    return {
        "stored_claim_count": len(claims),
        "reportable_claim_count": sum(is_visible_finding_claim(claim.predicate) for claim in claims),
        "open_conflict_count": len(open_conflicts),
        "open_conflict_claim_count": len({
            claim_id for item in open_conflicts for claim_id in (item.claim_a, item.claim_b)
        }),
    }


def _extract_roe_attestation(investigation: dict[str, Any]) -> Optional[dict[str, str]]:
    """Normalized RoE attestation fields when an investigation carries a signed RoE."""
    scope = investigation.get("scope") or {}
    roe = scope.get("roe")
    if not isinstance(roe, dict):
        return None
    allow_domains = roe.get("allow_domains") or scope.get("allow_domains") or []
    return {
        "roe_id": str(roe.get("roe_id") or ""),
        "client_name": str(roe.get("client_name") or ""),
        "engagement_id": str(roe.get("engagement_id") or investigation.get("target_id") or ""),
        "approved_by": str(roe.get("approved_by") or ""),
        "signer_key_id": str(roe.get("signer_key_id") or ""),
        "profile": str(scope.get("profile") or "standard"),
        "profile_cap": str(roe.get("profile_cap") or scope.get("profile") or "standard"),
        "allow_domains": ", ".join(str(d) for d in allow_domains if d) or "none",
        "valid_from": str(roe.get("valid_from") or ""),
        "valid_until": str(roe.get("valid_until") or ""),
        "sow_reference_sha256": str(roe.get("sow_reference_sha256") or ""),
    }

_STATUS_ORDER = {
    EpistemicStatus.CONFIRMED: 0,
    EpistemicStatus.CORROBORATED: 1,
    EpistemicStatus.SINGLE_SOURCE_LEAD: 2,
    EpistemicStatus.HYPOTHESIS: 3,
    EpistemicStatus.CONTRADICTED: 4,
    EpistemicStatus.COLLECTION_FAILURE: 5,
}

_ENTITY_ORDER = [
    "person", "email", "username", "phone", "domain", "subdomain", "ip", "asn",
    "organization", "repository", "social_profile", "breach_record",
    "crypto_address", "service", "credential", "hash", "port", "location", "url",
    "vulnerability",
]


# ════════════════════════════════════════════════════════════════════════
# Dossier construction (JSON)
# ════════════════════════════════════════════════════════════════════════

def _safe(value: Any, max_len: int = _MAX_MD_VALUE) -> str:
    try:
        return sanitize_untrusted(str(value), max_len=max_len)
    except Exception:  # noqa: BLE001 - reporting must never crash
        return str(value)[:max_len]


def _artifact_summary(artifact: EvidenceArtifact) -> dict[str, Any]:
    return {
        "artifact_id": artifact.artifact_id,
        "source_tool": artifact.source_tool,
        "invocation_params_hash": artifact.invocation_params_hash,
        "timestamp_utc": artifact.timestamp_utc,
        "raw_output_sha256": artifact.raw_output_sha256,
        "parser_version": artifact.parser_version,
        "epistemic_status": artifact.epistemic_status.value,
        "confidence": round(artifact.confidence, 3),
        "raw_evidence_snippet": _safe(artifact.raw_evidence_snippet, 1000),
        "injection_flags": detect_injection(artifact.raw_evidence_snippet),
        "raw_output_path": artifact.raw_output_path,
        "stdout_bytes": artifact.stdout_bytes,
        "truncated": artifact.truncated,
    }


def _claim_payload(claim: Claim, entity_index: dict[str, Entity],
                   artifact_index: dict[str, EvidenceArtifact],
                   claim_sources: Optional[list[ClaimSource]] = None) -> dict[str, Any]:
    artifacts = [
        _artifact_summary(artifact_index[artifact_id])
        for artifact_id in claim.artifact_ids if artifact_id in artifact_index
    ]
    if claim.object_id is not None:
        object_payload: Any = {
            "entity_id": claim.object_id,
            "entity": (entity_index[claim.object_id].summary()
                       if claim.object_id in entity_index else None),
        }
    else:
        object_payload = {"literal": claim.object_literal}
    sources_list = claim_sources if claim_sources is not None else []
    independent_origins = sorted(unique_sources(sources_list).keys()) if sources_list else []
    contributing_tools = (
        sorted({s.source_tool for s in sources_list})
        if sources_list
        else list(claim.independent_sources)
    )
    stored_status = claim.status.value
    stored_confidence = round(claim.confidence, 3)
    explanation = confidence_explanation(
        sources_list,
        contradicted=(claim.status == EpistemicStatus.CONTRADICTED),
        hypothesis=(claim.status == EpistemicStatus.HYPOTHESIS),
        hypothesis_confidence=claim.confidence,
        collection_failure=(claim.status == EpistemicStatus.COLLECTION_FAILURE),
    )
    has_unknown_provenance = has_unknown_collector_provenance(sources_list)
    differs_from_stored = (
        explanation["status"] != stored_status
        or round(float(explanation["confidence"]), 3) != stored_confidence
    )
    legacy_assessment = bool(differs_from_stored or has_unknown_provenance)
    return {
        "claim_id": claim.claim_id,
        "predicate": claim.predicate,
        "object": object_payload,
        "status": stored_status,
        "confidence": stored_confidence,
        "independent_sources": claim.independent_sources,
        "independent_origins": independent_origins,
        "contributing_tools": contributing_tools,
        "artifact_ids": list(claim.artifact_ids),
        "evidence": [
            {
                "artifact_id": artifact["artifact_id"],
                "source_tool": artifact["source_tool"],
                "snippet": artifact["raw_evidence_snippet"],
                "injection_flags": artifact["injection_flags"],
            }
            for artifact in artifacts
        ],
        "direct": claim.direct,
        "first_seen": claim.first_seen,
        "updated_at": claim.updated_at,
        "stored_policy_version": "legacy/unknown",
        "assessment_policy_version": ASSESSMENT_POLICY_VERSION,
        "legacy_assessment": legacy_assessment,
        "assessment_has_unknown_provenance": has_unknown_provenance,
        "assessment_differs_from_stored": differs_from_stored,
        "assessment_explanation": explanation,
    }


def _normalize_excluded_conflicts(
    excluded_conflicts: Optional[Iterable[Any]],
) -> Optional[dict[str, dict[str, Any]]]:
    if excluded_conflicts is None:
        return None
    mapping: dict[str, dict[str, Any]] = {}
    for item in excluded_conflicts:
        raw = item.model_dump(mode="json") if hasattr(item, "model_dump") else dict(item)
        cid = str(raw.get("contradiction_id") or "").strip()
        if not cid:
            continue
        mapping[cid] = {
            "contradiction_id": cid,
            "reason": str(raw.get("reason") or "").strip(),
            "excluded_claim_ids": sorted({str(x) for x in (raw.get("excluded_claim_ids") or []) if x}),
            "recorded_at": str(raw.get("recorded_at") or ""),
            "basis": str(raw.get("basis") or "reporting_exclusion"),
        }
    return mapping


def build_dossier(store: ERKGStore, target_id: str, *,
                  generated_at: Optional[str] = None,
                  excluded_conflicts: Optional[Iterable[Any]] = None) -> dict[str, Any]:
    """Build the full structured dossier. Raises KeyError for unknown target."""
    investigation = store.get_investigation(target_id)
    if investigation is None:
        raise KeyError(f"investigation not found: {target_id}")
    graph = GraphView(store, target_id, investigation.seed_entity_ids)
    entities = store.list_entities(target_id)
    claims = store.list_claims(target_id)
    artifacts = store.list_artifacts(target_id)
    ledger = store.list_ledger(target_id)
    hypotheses = store.list_hypotheses(target_id)
    contradictions = store.list_contradictions(target_id)
    entity_index = {entity.entity_id: entity for entity in entities}
    artifact_index = {artifact.artifact_id: artifact for artifact in artifacts}
    claim_index = {claim.claim_id: claim for claim in claims}
    sources_by_claim = {
        claim.claim_id: store.get_claim_sources(claim.claim_id)
        for claim in claims
    }

    excl_map = _normalize_excluded_conflicts(excluded_conflicts)
    excluded_claim_ids: set[str] = set()
    active_excluded_disagreements: list[dict[str, Any]] = []
    if excl_map is not None:
        for contradiction in sorted(contradictions, key=lambda c: c.contradiction_id):
            if contradiction.resolved or contradiction.contradiction_id not in excl_map:
                continue
            decision = excl_map[contradiction.contradiction_id]
            pair = sorted([contradiction.claim_a, contradiction.claim_b])
            excluded_claim_ids.update(pair)
            subj = entity_index.get(contradiction.subject_id)
            ca = claim_index.get(contradiction.claim_a)
            cb = claim_index.get(contradiction.claim_b)
            active_excluded_disagreements.append({
                "contradiction_id": contradiction.contradiction_id,
                "basis": "reporting_exclusion",
                "reason": _safe(decision["reason"], 1000),
                "recorded_at": decision["recorded_at"],
                "excluded_claim_ids": pair,
                "subject": subj.summary() if subj else {"entity_id": contradiction.subject_id},
                "predicate": contradiction.predicate,
                "claim_a": (
                    _claim_payload(ca, entity_index, artifact_index, sources_by_claim.get(ca.claim_id))
                    if ca else None
                ),
                "claim_b": (
                    _claim_payload(cb, entity_index, artifact_index, sources_by_claim.get(cb.claim_id))
                    if cb else None
                ),
            })

    claims_by_subject: dict[str, list[Claim]] = defaultdict(list)
    for claim in claims:
        claims_by_subject[claim.subject_id].append(claim)

    entity_payloads: list[dict[str, Any]] = []
    for entity in sorted(entities, key=lambda e: (
            _ENTITY_ORDER.index(e.type.value) if e.type.value in _ENTITY_ORDER else 99,
            e.canonical_value)):
        subject_claims = sorted(
            [
                c for c in claims_by_subject.get(entity.entity_id, [])
                if c.claim_id not in excluded_claim_ids
            ],
            key=lambda c: (_STATUS_ORDER.get(c.status, 9), c.predicate, c.claim_id),
        )
        attributes = {}
        for claim in subject_claims:
            if claim.predicate.startswith("HAS_ATTRIBUTE:"):
                attributes[claim.predicate.split(":", 1)[1]] = claim.object_literal
        entity_payloads.append({
            "entity_id": entity.entity_id,
            "type": entity.type.value,
            "value": _safe(entity.canonical_value),
            "display_value": _safe(entity.display_value),
            "aliases": [_safe(alias) for alias in entity.aliases[:10]],
            "raw_values": [_safe(value) for value in entity.raw_values[:10]],
            "first_seen": entity.first_seen,
            "last_seen": entity.last_seen,
            "attributes": attributes,
            "claims": [
                _claim_payload(
                    claim,
                    entity_index,
                    artifact_index,
                    sources_by_claim.get(claim.claim_id),
                )
                for claim in subject_claims
            ],
        })

    relationships = []
    for claim in claims:
        if claim.object_id is None or claim.claim_id in excluded_claim_ids:
            continue
        subject = entity_index.get(claim.subject_id)
        obj = entity_index.get(claim.object_id)
        if subject is None or obj is None:
            continue
        relationships.append({
            "claim_id": claim.claim_id,
            "subject": subject.summary(),
            "predicate": claim.predicate,
            "object": obj.summary(),
            "status": claim.status.value,
            "confidence": round(claim.confidence, 3),
            "artifact_ids": list(claim.artifact_ids),
        })
    relationships.sort(key=lambda r: (r["subject"]["entity_id"], r["predicate"],
                                      r["object"]["entity_id"]))

    contradiction_payloads = []
    for contradiction in contradictions:
        claim_a = claim_index.get(contradiction.claim_a)
        claim_b = claim_index.get(contradiction.claim_b)
        subject = entity_index.get(contradiction.subject_id)
        con_payload: dict[str, Any] = {
            "contradiction_id": contradiction.contradiction_id,
            "subject": subject.summary() if subject else {"entity_id": contradiction.subject_id},
            "predicate": contradiction.predicate,
            "created_at": contradiction.created_at,
            "resolved": contradiction.resolved,
            "claim_a": (
                _claim_payload(
                    claim_a,
                    entity_index,
                    artifact_index,
                    sources_by_claim.get(claim_a.claim_id),
                )
                if claim_a else None
            ),
            "claim_b": (
                _claim_payload(
                    claim_b,
                    entity_index,
                    artifact_index,
                    sources_by_claim.get(claim_b.claim_id),
                )
                if claim_b else None
            ),
        }
        if excl_map is not None:
            is_excl = (not contradiction.resolved) and (contradiction.contradiction_id in excl_map)
            con_payload["excluded_from_report"] = is_excl
            con_payload["exclusion_reason"] = (
                _safe(excl_map[contradiction.contradiction_id]["reason"], 1000) if is_excl else ""
            )
        contradiction_payloads.append(con_payload)

    failed_runs = [entry for entry in ledger
                   if entry.status in (ExecutionStatus.ERROR, ExecutionStatus.TIMEOUT)]
    empty_runs = [entry for entry in ledger if entry.status == ExecutionStatus.EMPTY]
    unresolved_hypotheses = [hypothesis for hypothesis in hypotheses
                             if hypothesis.status in (HypothesisStatus.OPEN,
                                                      HypothesisStatus.INCONCLUSIVE)]
    collection_gaps = {
        "failed_runs": [{
            "tool_id": entry.tool_id,
            "entity_id": entry.entity_id,
            "status": entry.status.value,
            "error_code": entry.error_code.value if entry.error_code else None,
            "error_message": _safe(entry.error_message, 500),
            "run_at": entry.run_at,
            "artifact_id": entry.artifact_id,
        } for entry in failed_runs],
        "empty_runs": [{
            "tool_id": entry.tool_id,
            "entity_id": entry.entity_id,
            "error_code": entry.error_code.value if entry.error_code else None,
            "run_at": entry.run_at,
        } for entry in empty_runs],
        "unresolved_hypotheses": [{
            "hypothesis_id": hypothesis.hypothesis_id,
            "type": hypothesis.hypothesis_type.value,
            "status": hypothesis.status.value,
            "question": _safe(hypothesis.question, 500),
            "target_entity_id": hypothesis.target_entity_id,
            "proposed_tool_ids": hypothesis.proposed_tool_ids,
            "rationale": _safe(hypothesis.rationale, 500),
        } for hypothesis in unresolved_hypotheses],
        "unresolved_contradictions": [
            contradiction["contradiction_id"]
            for contradiction in contradiction_payloads if not contradiction["resolved"]
        ],
        "tools_that_never_succeeded": sorted({
            entry.tool_id for entry in ledger
            if entry.status in (ExecutionStatus.ERROR, ExecutionStatus.TIMEOUT)
        } - {entry.tool_id for entry in ledger
             if entry.status == ExecutionStatus.SUCCESS}),
    }

    visible_claims = [claim for claim in claims if is_visible_finding_claim(claim.predicate)]
    claim_status_counts: dict[str, int] = {}
    for claim in visible_claims:
        claim_status_counts[claim.status.value] = \
            claim_status_counts.get(claim.status.value, 0) + 1
    entity_type_counts: dict[str, int] = {}
    for entity in entities:
        entity_type_counts[entity.type.value] = \
            entity_type_counts.get(entity.type.value, 0) + 1
    ledger_status_counts: dict[str, int] = {}
    for entry in ledger:
        ledger_status_counts[entry.status.value] = \
            ledger_status_counts.get(entry.status.value, 0) + 1
    hypothesis_status_counts: dict[str, int] = {}
    for hypothesis in hypotheses:
        hypothesis_status_counts[hypothesis.status.value] = \
            hypothesis_status_counts.get(hypothesis.status.value, 0) + 1

    tool_activity: dict[str, dict[str, int]] = defaultdict(lambda: defaultdict(int))
    for entry in ledger:
        tool_activity[entry.tool_id][entry.status.value] += 1

    ai_insights: list[dict[str, Any]] = []
    if hasattr(store, "list_ai_insights"):
        try:
            for row in store.list_ai_insights(target_id) or []:
                ai_insights.append({
                    "insight_id": str(row.get("insight_id", "")),
                    "iteration": int(row.get("iteration", 0) or 0),
                    "provider": _safe(row.get("provider", ""), 80),
                    "model": _safe(row.get("model", ""), 120),
                    "kind": _safe(row.get("kind", "reflection"), 80),
                    "summary": _safe(row.get("summary", ""), 2000),
                    "epistemic_provenance": _safe(
                        row.get("epistemic_provenance", "AI_INFERRED"), 40),
                    "cited_artifact_ids": [
                        str(aid) for aid in (row.get("cited_artifact_ids") or []) if aid
                    ],
                    "created_at": str(row.get("created_at", "")),
                })
        except Exception:  # noqa: BLE001 - optional AI table must not break dossier
            ai_insights = []

    vulnerabilities: list[dict[str, Any]] = []
    vuln_edges = [
        rel for rel in relationships if rel.get("predicate") == "HAS_VULNERABILITY"
    ]
    for ent in entities:
        if ent.type == EntityType.VULNERABILITY:
            ent_claims = claims_by_subject.get(ent.entity_id, [])
            best_claim = ent_claims[0] if ent_claims else None
            attrs = {}
            for c in ent_claims:
                if c.predicate.startswith("HAS_ATTRIBUTE:") and c.object_literal is not None:
                    attrs[c.predicate.split(":", 1)[1]] = _safe(c.object_literal, 200)
            vulnerabilities.append({
                "entity_id": ent.entity_id,
                "value": _safe(ent.canonical_value, 200),
                "display_value": _safe(ent.display_value, 200),
                "severity": str(attrs.get("severity") or (ent.metadata or {}).get("severity") or "info"),
                "template_id": str(attrs.get("template_id") or (ent.metadata or {}).get("template_id") or ""),
                "matched_at": str(attrs.get("matched_at") or (ent.metadata or {}).get("matched_at") or ""),
                "status": best_claim.status.value if best_claim else EpistemicStatus.SINGLE_SOURCE_LEAD.value,
                "confidence": round(best_claim.confidence, 3) if best_claim else 0.5,
                "artifact_ids": list(best_claim.artifact_ids) if best_claim else ([ent.created_by_artifact] if ent.created_by_artifact else []),
            })
    for rel in vuln_edges:
        subj_val = _safe((rel.get("subject") or {}).get("value", ""), 160)
        obj_id = (rel.get("object") or {}).get("entity_id")
        for v in vulnerabilities:
            if v["entity_id"] == obj_id and subj_val and subj_val not in v.get("affected_targets", []):
                v.setdefault("affected_targets", []).append(subj_val)

    visual_assets: list[dict[str, Any]] = []
    seen_visual_files: set[str] = set()
    seen_visual_shas: set[str] = set()

    def _dossier_visual_priority(ent: Entity) -> tuple:
        m = ent.metadata or {}
        return (
            0 if m.get("media_asset") else 1,
            0 if ent.type == EntityType.URL else 1,
            0 if m.get("filename") else 1,
            0 if m.get("source_label") else 1,
            ent.first_seen,
            ent.entity_id,
        )

    for ent in sorted(entities, key=_dossier_visual_priority):
        meta = dict(ent.metadata or {})
        if not (meta.get("media_asset") or meta.get("media_file") or (ent.type == EntityType.URL and (meta.get("phash") or meta.get("dhash")))):
            continue
        raw_file = str(meta.get("filename") or meta.get("media_file") or "").strip()
        canon_file = Path(raw_file).name if raw_file else ""
        if canon_file in {".", ".."}:
            canon_file = ""
        file_key = canon_file.lower()
        sha_val = str(meta.get("sha256") or (ent.canonical_value if ent.type == EntityType.HASH and len(ent.canonical_value) == 64 else "")).strip().lower()
        if file_key and file_key in seen_visual_files:
            continue
        if sha_val and ent.type == EntityType.HASH and not meta.get("media_asset") and sha_val in seen_visual_shas:
            continue
        if sha_val and sha_val in seen_visual_shas and not file_key:
            continue
        if file_key:
            seen_visual_files.add(file_key)
        if sha_val:
            seen_visual_shas.add(sha_val)
        gps = meta.get("gps")
        visual_assets.append({
            "entity_id": ent.entity_id,
            "filename": _safe(canon_file or raw_file, 160),
            "source_tool": _safe(meta.get("source_tool") or meta.get("source_label") or "", 60),
            "sha256": sha_val or str(meta.get("sha256") or (ent.canonical_value if ent.type == EntityType.HASH else "")),
            "phash": str(meta.get("phash") or ""),
            "dhash": str(meta.get("dhash") or ""),
            "width": meta.get("width"),
            "height": meta.get("height"),
            "has_gps": bool(meta.get("has_gps") or gps),
            "gps_coords": _safe((gps or {}).get("coords") if isinstance(gps, dict) else "", 80),
            "ocr_text": _safe(meta.get("ocr_text") or "", 500),
            "clip_embedding_available": bool(meta.get("clip_embedding") or meta.get("clip_embedding_available")),
            "injection_detected": bool(meta.get("injection_detected")),
            "artifact_ids": [ent.created_by_artifact] if ent.created_by_artifact else [],
        })

    from hub.correlation import evaluate_correlation
    from hub.erkg.analytics import correlate_visual_assets

    visual_correlations = correlate_visual_assets(graph)
    correlated_findings = [
        f.model_dump(mode="json") for f in evaluate_correlation(store, target_id)
    ]

    scope_payload = investigation.config.scope.model_dump(mode="json")
    if scope_payload.get("proxy_url"):
        scope_payload["proxy_url"] = scrub_proxy_credentials(scope_payload["proxy_url"])

    summary_payload: dict[str, Any] = {
        "entity_count": len(entities),
        "entity_types": entity_type_counts,
        "claim_count": len(visible_claims),
        "total_claim_count": len(claims),
        "claim_statuses": claim_status_counts,
        "relationship_count": len(relationships),
        "artifact_count": len(artifacts),
        "contradiction_count": len(contradictions),
        **review_counts(claims, contradictions),
        "vulnerability_count": len(vulnerabilities),
        "correlated_finding_count": len(correlated_findings),
        "visual_asset_count": len(visual_assets),
        "ledger_statuses": ledger_status_counts,
        "hypothesis_statuses": hypothesis_status_counts,
        "graph": graph.summary(),
        "objectives": [objective.model_dump(mode="json")
                       for objective in investigation.objectives],
    }
    if excl_map is not None:
        included_count = sum(1 for c in visible_claims if c.claim_id not in excluded_claim_ids)
        summary_payload["included_claim_count"] = included_count
        summary_payload["excluded_conflict_claim_count"] = len(excluded_claim_ids)
        summary_payload["excluded_conflict_count"] = len(active_excluded_disagreements)

    dossier_payload: dict[str, Any] = {
        "dossier_version": DOSSIER_VERSION,
        "schema_version": SCHEMA_VERSION,
        "generated_at": generated_at or utc_now(),
        "investigation": {
            "target_id": investigation.target_id,
            "status": investigation.status.value,
            "stop_reason": investigation.stop_reason,
            "created_at": investigation.created_at,
            "updated_at": investigation.updated_at,
            "iterations": investigation.iteration_count,
            "tool_calls": investigation.tool_calls,
            "seed_entity_ids": investigation.seed_entity_ids,
            "scope": scope_payload,
            "budgets": investigation.config.budgets.model_dump(mode="json"),
            "pivot_weights": investigation.config.weights.model_dump(mode="json"),
            "min_pivot_threshold": investigation.config.min_pivot_threshold,
        },
        "summary": summary_payload,
        "entities": entity_payloads,
        "relationships": relationships,
        "contradictions": contradiction_payloads,
        "hypotheses": [{
            "hypothesis_id": hypothesis.hypothesis_id,
            "type": hypothesis.hypothesis_type.value,
            "question": _safe(hypothesis.question, 500),
            "status": hypothesis.status.value,
            "target_entity_id": hypothesis.target_entity_id,
            "proposed_tool_ids": hypothesis.proposed_tool_ids,
            "rationale": _safe(hypothesis.rationale, 500),
            "closing_note": _safe(hypothesis.closing_note, 300),
        } for hypothesis in hypotheses],
        "collection_gaps": collection_gaps,
        "tool_activity": {tool: dict(counts)
                          for tool, counts in sorted(tool_activity.items())},
        "provenance_artifacts": [_artifact_summary(artifact) for artifact in artifacts],
        "ai_insights": ai_insights,
        "vulnerabilities": vulnerabilities,
        "correlated_findings": correlated_findings,
        "visual_assets": visual_assets,
        "visual_correlations": visual_correlations,
    }
    if excl_map is not None:
        dossier_payload["excluded_disagreements"] = active_excluded_disagreements
    return dossier_payload


# ════════════════════════════════════════════════════════════════════════
# Markdown rendering
# ════════════════════════════════════════════════════════════════════════

def _md_value(value: Any, max_len: int = _MAX_MD_VALUE) -> str:
    text = _safe(value, max_len)
    text = text.replace("`", "'").replace("\r", " ").replace("\n", " ")
    return text


def _md_cell(value: Any, max_len: int = _MAX_MD_VALUE) -> str:
    """Keep evidence literal and inside a single Markdown table cell."""
    text = _md_value(value, max_len)
    return re.sub(r"([\\|\[\]<>*~])", r"\\\1", text)


def _cite(artifact_ids: Iterable[str]) -> str:
    ids = [artifact_id for artifact_id in artifact_ids if artifact_id]
    if not ids:
        return "_no artifact_"
    return "[" + ", ".join(ids) + "]"


def render_markdown(dossier: dict[str, Any]) -> str:
    investigation = dossier["investigation"]
    summary = dossier["summary"]
    is_redacted = bool(summary.get("redacted"))
    lines: list[str] = []
    target_id = investigation["target_id"]
    scope = investigation.get("scope") or {}
    roe_info = _extract_roe_attestation(investigation)
    scoped_domains = (
        (roe_info or {}).get("allow_domains")
        if roe_info is not None
        else (", ".join(scope.get("allow_domains") or []) or "n/a")
    )

    lines += [
        f"# Intelligence Dossier — `{target_id}`",
        "",
        "> Evidence-cited OSINT report. Every finding below cites its immutable "
        "[artifact_id] and states its epistemic status. Single-source claims are "
        "leads, not facts.",
        *([f"> **Privacy notice:** {REDACTION_LIMITATION_NOTICE}"]
          if summary.get("redacted") else []),
        "",
        "| Field | Value |",
        "|---|---|",
        *([f"| Delivery status | **{_md_cell(summary['delivery_status']).upper()}** |"]
          if summary.get("delivery_status") else []),
        f"| Target | `{_md_cell(target_id)}` |",
        f"| Run status | **{investigation['status']}** |",
        f"| Stop reason | `{_md_cell(investigation['stop_reason'] or 'n/a')}` |",
        f"| Generated | {dossier['generated_at']} |",
        f"| Iterations / tool calls | {investigation['iterations']} / "
        f"{investigation['tool_calls']} |",
        f"| Entities / edges | {summary['entity_count']} / {summary['relationship_count']} |",
        f"| Stored claims | {summary['stored_claim_count']} |",
        f"| Reportable claims | {summary['reportable_claim_count']} |",
        f"| Evidence artifacts | {summary['artifact_count']} |",
        f"| Open conflicts | {summary['open_conflict_count']} |",
        f"| Claims in open conflicts | {summary['open_conflict_claim_count']} |",
        f"| Scope (allowed domains) | {_md_cell(scoped_domains)} |",
        "",
    ]
    if roe_info is not None:
        lines += [
            "### Rules of Engagement (RoE) Attestation",
            "",
            "| Control | Attested Value |",
            "|---|---|",
            "| Attestation Status | SIGNED ROE ATTACHED |",
            f"| RoE Envelope ID | `{_md_cell(roe_info['roe_id'])}` |",
            f"| Client / Engagement | {_md_cell(roe_info['client_name'] or 'n/a')} · `{_md_cell(roe_info['engagement_id'])}` |",
            f"| Approved By | {_md_cell(roe_info['approved_by'] or 'n/a')} |",
            f"| Signer Key ID | `{_md_cell(roe_info['signer_key_id'] or 'n/a')}` |",
            f"| Profile / Cap | `{_md_cell(roe_info['profile'])}` (cap: `{_md_cell(roe_info['profile_cap'])}`) |",
            f"| Allowed Domains | `{_md_cell(roe_info['allow_domains'])}` |",
            f"| Valid Window (UTC) | `{_md_cell(roe_info['valid_from'] or 'n/a')}` → `{_md_cell(roe_info['valid_until'] or 'n/a')}` |",
            f"| SOW Reference SHA-256 | `{_md_cell(roe_info['sow_reference_sha256'] or 'n/a')}` |",
            "",
        ]
    section_no = 0

    def next_sec() -> int:
        nonlocal section_no
        section_no += 1
        return section_no

    lines += [
        f"## {next_sec()}. Executive Summary",
        "",
        "| Epistemic status | Claims |",
        "|---|---|",
    ]
    for status in ("CONFIRMED", "CORROBORATED", "SINGLE_SOURCE_LEAD",
                   "HYPOTHESIS", "CONTRADICTED", "COLLECTION_FAILURE"):
        lines.append(f"| {status} | {summary['claim_statuses'].get(status, 0)} |")
    entity_types = summary.get("entity_types") or {}
    entity_coverage = ", ".join(
        f"{entity_type}: {entity_types[entity_type]}"
        for entity_type in sorted(entity_types)
    ) or "none"
    lines += [
        "",
        f"**Entity coverage:** {entity_coverage}",
        "",
        "**Core objectives:**",
        "",
    ]
    objectives = summary.get("objectives") or []
    if objectives:
        for objective in objectives:
            mark = "x" if objective.get("achieved") else " "
            lines.append(f"- [{mark}] {objective.get('description', '')} "
                         f"— `{objective.get('status', '')}`")
    else:
        lines.append("- _no objectives recorded_")
    lines.append("")

    # ── 2. Findings ──
    lines += [f"## {next_sec()}. Findings (evidence-cited)", ""]
    typed: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for entity in dossier["entities"]:
        typed[entity["type"]].append(entity)
    if not typed:
        lines.append("_No entities were collected._")
        lines.append("")
    for entity_type in sorted(typed, key=lambda t: (
            _ENTITY_ORDER.index(t) if t in _ENTITY_ORDER else 99, t)):
        group = typed[entity_type]
        lines.append(f"### {entity_type.replace('_', ' ').title()} ({len(group)})")
        lines.append("")
        for entity in group[:50]:
            attributes = {
                key: value
                for key, value in (entity.get("attributes") or {}).items()
                if not is_internal_intake_attribute(key)
            }
            attribute_text = ""
            if attributes:
                attr_items = list(attributes.items())
                attribute_text = " — " + ", ".join(
                    f"`{_md_value(_display_attr_key(key, redacted=is_redacted))}={_md_value(value, 60)}`"
                    for key, value in attr_items[:6])
                if len(attr_items) > 6:
                    attribute_text += f" (+{len(attr_items) - 6} more)"
            lines.append(f"- **`{_md_value(entity['value'])}`** "
                         f"(`{entity['entity_id']}`){attribute_text}")
            visible_claims = [
                claim
                for claim in entity.get("claims", [])
                if is_visible_finding_claim(str(claim.get("predicate") or ""))
            ]
            for claim in visible_claims:
                if "entity" in claim["object"] and claim["object"].get("entity"):
                    object_text = (f"{claim['object']['entity']['type']}:"
                                   f"{_md_value(claim['object']['entity']['value'])}")
                elif "literal" in claim["object"]:
                    object_text = f"`{_md_value(claim['object']['literal'], 80)}`"
                else:
                    object_text = str(claim["object"].get("entity_id", "?"))
                pred_label = _display_predicate(str(claim["predicate"]), redacted=is_redacted)
                lines.append(
                    f"  - `{pred_label}` → {object_text} — "
                    f"**{claim['status']}** (confidence {claim['confidence']:.2f}; "
                    f"sources: {', '.join(claim['independent_sources']) or 'none'}) "
                    f"{_cite(claim['artifact_ids'])}")
        if len(group) > 50:
            rem = len(group) - 50
            lines.append(
                f"- _… {rem} more {entity_type.replace('_', ' ')} "
                f"entit{'y' if rem == 1 else 'ies'} in JSON dossier_"
            )
        lines.append("")

    # ── 3. Relationships ──
    lines += [f"## {next_sec()}. Relationship Map (evidence-cited edges)", ""]
    relationships = dossier["relationships"]
    if not relationships:
        lines.append("_No relationship claims recorded._")
    else:
        lines += ["| Subject | Predicate | Object | Status | Conf. | Evidence |",
                  "|---|---|---|---|---|---|"]
        for relationship in relationships[:100]:
            subject = relationship["subject"]
            obj = relationship["object"]
            lines.append(
                f"| `{_md_cell(subject['value'], 60)}` | {_md_cell(relationship['predicate'])} | "
                f"`{_md_cell(obj['value'], 60)}` | {relationship['status']} | "
                f"{relationship['confidence']:.2f} | "
                f"{_cite(relationship['artifact_ids'])} |")
        if len(relationships) > 100:
            lines.append(f"\n_… {len(relationships) - 100} more edges in JSON dossier._")
    lines.append("")

    # ── 4. Contradictions ──
    lines += [f"## {next_sec()}. Contradictions", ""]
    contradictions = dossier["contradictions"]
    if not contradictions:
        lines.append("_No functional contradictions detected between sources._")
    else:
        for contradiction in contradictions:
            subject = contradiction["subject"]
            subject_text = (f"{subject.get('type', '?')}:"
                            f"{_md_value(subject.get('value', subject.get('entity_id'))) }")
            con_pred = _display_predicate(str(contradiction["predicate"]), redacted=is_redacted)
            lines.append(f"### `{contradiction['contradiction_id']}` — "
                         f"{contrast(contradiction, redacted=is_redacted)}")
            lines.append("")
            lines.append(f"Subject: `{subject_text}` · predicate "
                         f"`{con_pred}` · "
                         f"{'resolved' if contradiction['resolved'] else '**unresolved**'}")
            lines.append("")
            for label in ("claim_a", "claim_b"):
                claim = contradiction.get(label)
                if not claim:
                    continue
                values = claim["object"].get("literal")
                if values is None and claim["object"].get("entity"):
                    values = claim["object"]["entity"].get("value")
                lines.append(
                    f"- {label}: `{_md_value(values, 120)}` — **{claim['status']}** "
                    f"(confidence {claim['confidence']:.2f}; "
                    f"sources: {', '.join(claim['independent_sources']) or 'none'}) "
                    f"{_cite(claim['artifact_ids'])}")
            lines.append("")
    lines.append("")

    excluded_disagreements = dossier.get("excluded_disagreements") or []
    if excluded_disagreements:
        lines += [
            f"## {next_sec()}. Excluded Disagreements & Limitations",
            "",
            "> Reporting exclusion removes both sides of a disagreement from active Findings "
            "and Relationships. It is a reporting choice and does not adjudicate truth or make "
            "either claim true.",
            "",
        ]
        for excl in excluded_disagreements:
            subject = excl.get("subject") or {}
            subject_text = (
                f"{subject.get('type', '?')}:"
                f"{_md_value(subject.get('value', subject.get('entity_id', '')))}"
            )
            excl_pred = _display_predicate(str(excl.get("predicate") or ""), redacted=is_redacted)
            lines += [
                f"### `{excl['contradiction_id']}` — Excluded (`{excl.get('basis', 'reporting_exclusion')}`)",
                "",
                f"Subject: `{subject_text}` · predicate `{excl_pred}` · "
                f"Excluded claim IDs: {', '.join(f'`{c}`' for c in excl.get('excluded_claim_ids') or [])}",
                "",
                f"**Reason:** {_md_value(excl.get('reason') or '', 1000)}",
                "",
            ]
            for label in ("claim_a", "claim_b"):
                claim = excl.get(label)
                if not claim:
                    continue
                values = claim["object"].get("literal")
                if values is None and claim["object"].get("entity"):
                    values = claim["object"]["entity"].get("value")
                lines.append(
                    f"- {label} (`{claim['claim_id']}`): `{_md_value(values, 120)}` — "
                    f"**{claim['status']}** {_cite(claim['artifact_ids'])}"
                )
            lines.append("")

    # ── 5. Gaps / dead ends / unverified hypotheses ──
    gaps = dossier["collection_gaps"]
    gaps_sec = next_sec()
    lines += [f"## {gaps_sec}. Collection Gaps, Dead Ends & Unverified Hypotheses", ""]
    lines += [f"### {gaps_sec}.1 Failed collections", ""]
    if gaps["failed_runs"]:
        lines += ["| Tool | Entity | Status | Error code | Artifact |",
                  "|---|---|---|---|---|"]
        for run in gaps["failed_runs"]:
            lines.append(f"| {_md_cell(run['tool_id'])} | `{_md_cell(run['entity_id'], 60)}` | "
                         f"{run['status']} | {run['error_code'] or 'n/a'} | "
                         f"{_cite([run['artifact_id']])} |")
    else:
        lines.append("_None._")
    lines += ["", f"### {gaps_sec}.2 Empty results (dead ends)", ""]
    if gaps["empty_runs"]:
        for run in gaps["empty_runs"]:
            lines.append(f"- {run['tool_id']} on `{_md_value(run['entity_id'], 80)}` "
                         f"— EMPTY at {run['run_at']}")
    else:
        lines.append("_None._")
    lines += ["", f"### {gaps_sec}.3 Unverified / unresolved hypotheses", ""]
    if gaps["unresolved_hypotheses"]:
        for hypothesis in gaps["unresolved_hypotheses"]:
            lines.append(f"- **[{hypothesis['status']}] "
                         f"{hypothesis['type']}** — {hypothesis['question']} "
                         f"(tools: {', '.join(hypothesis['proposed_tool_ids']) or 'n/a'})")
    else:
        lines.append("_All hypotheses were answered or ruled out._")
    lines += ["", f"### {gaps_sec}.4 Unresolved contradictions", ""]
    if gaps["unresolved_contradictions"]:
        for contradiction_id in gaps["unresolved_contradictions"]:
            lines.append(f"- `{contradiction_id}`")
    else:
        lines.append("_None._")
    lines += ["", f"### {gaps_sec}.5 Tools with no successful collection", ""]
    if gaps["tools_that_never_succeeded"]:
        lines.append("- " + ", ".join(gaps["tools_that_never_succeeded"]))
    else:
        lines.append("_None._")
    lines.append("")

    # ── 6. Provenance appendix ──
    lines += [f"## {next_sec()}. Provenance Appendix — Immutable Evidence Artifacts", ""]
    artifacts = dossier["provenance_artifacts"]
    if not artifacts:
        lines.append("_No artifacts recorded._")
    else:
        sha_col = "sha256 (redacted per-export reference)" if is_redacted else "SHA-256"
        lines += [f"| Artifact | Tool | Params hash | Timestamp | {sha_col} | Parser | "
                  "Status | Conf. | Snippet |",
                  "|---|---|---|---|---|---|---|---|---|"]
        for artifact in artifacts[:200]:
            lines.append(
                f"| `{_md_cell(artifact['artifact_id'])}` | {_md_cell(artifact['source_tool'])} | "
                f"`{artifact['invocation_params_hash'][:16]}` | "
                f"{artifact['timestamp_utc']} | "
                f"`{artifact['raw_output_sha256'][:16]}…` | "
                f"{_md_cell(artifact['parser_version'])} | {artifact['epistemic_status']} | "
                f"{artifact['confidence']:.2f} | "
                f"{_md_cell(artifact['raw_evidence_snippet'], 100)} |")
        if len(artifacts) > 200:
            lines.append(f"\n_… {len(artifacts) - 200} more artifacts in JSON dossier._")
    lines.append("")

    # ── 7. Method ──
    lines += [
        f"## {next_sec()}. Method & Epistemic Model", "",
        "- **CONFIRMED** — ≥2 independent tools agree, deterministic confidence ≥0.90, "
        "all sources direct.",
        "- **CORROBORATED** — ≥2 independent tools agree (confidence ≥0.85).",
        "- **SINGLE_SOURCE_LEAD** — exactly one source; confidence capped at 0.65. "
        "Treat as a lead to verify, not a fact.",
        "- **HYPOTHESIS** — planner-generated, no evidence artifact yet.",
        "- **CONTRADICTED** — functional claims disagree; confidence 0.30; both values "
        "are reported above.",
        "- **COLLECTION_FAILURE** — run failed; recorded as a collection gap.",
        "",
        "External OSINT text is treated as untrusted: control characters are stripped, "
        "literal `<untrusted_osint_data>` tag escapes are neutralized and snippets are "
        "truncated in this dossier.",
        "",
    ]

    ai_insights = dossier.get("ai_insights") or []
    if ai_insights:
        lines += [
            f"## {next_sec()}. AI-Assisted Reflection & Hypotheses (AI_INFERRED — Requires Verification)",
            "",
            "> Advisory AI synthesis generated from quarantined OSINT evidence. "
            "Treat every item below as `AI_INFERRED` until corroborated by deterministic tools.",
            "",
        ]
        for insight in ai_insights:
            prov = _md_value(insight.get("epistemic_provenance") or "AI_INFERRED", 40)
            provider = _md_value(insight.get("provider") or "unknown", 60)
            model = _md_value(insight.get("model") or "unknown", 80)
            kind = _md_value(insight.get("kind") or "reflection", 60)
            summary_txt = _md_value(insight.get("summary") or "", 1000)
            cites = _cite(insight.get("cited_artifact_ids") or [])
            lines.append(
                f"- **[{prov}]** `{kind}` ({provider}/{model}, iter {insight.get('iteration', 0)}): "
                f"{summary_txt} {cites}"
            )
        lines.append("")

    vulnerabilities = dossier.get("vulnerabilities") or []
    if vulnerabilities:
        lines += [
            f"## {next_sec()}. Security & Vulnerability Findings",
            "",
            "| Finding | Severity | Status | Affected targets | Evidence |",
            "|---|---|---|---|---|",
        ]
        for vuln in vulnerabilities:
            raw_targets = vuln.get("affected_targets") or []
            if raw_targets:
                targets = ", ".join(_md_cell(t, 60) for t in raw_targets[:5])
                if len(raw_targets) > 5:
                    targets += f" (+{len(raw_targets) - 5} more)"
            else:
                targets = _md_cell(vuln.get("matched_at") or "—", 60)
            lines.append(
                f"| `{_md_cell(vuln.get('value'), 80)}` | {_md_cell(vuln.get('severity', 'info'), 20)} "
                f"| {vuln.get('status')} | {targets} | {_cite(vuln.get('artifact_ids') or [])} |"
            )
        lines.append("")

    visual_assets = dossier.get("visual_assets") or []
    visual_corr = dossier.get("visual_correlations") or []
    if visual_assets or visual_corr:
        lines += [f"## {next_sec()}. Visual Forensics & Image Correlation", ""]
        if visual_assets:
            vis_sha_col = "sha256 (redacted per-export reference)" if is_redacted else "SHA-256"
            vis_phash_col = "phash (redacted per-export reference)" if is_redacted else "pHash"
            lines += [
                f"| Asset | {vis_sha_col} | {vis_phash_col} | GPS | OCR / Signals | Evidence |",
                "|---|---|---|---|---|---|",
            ]
            for asset in visual_assets[:50]:
                gps_txt = _md_cell(asset.get("gps_coords") or ("yes" if asset.get("has_gps") else "—"), 40)
                sig_txt = _md_cell(asset.get("ocr_text") or ("prompt_injection" if asset.get("injection_detected") else "—"), 80)
                lines.append(
                    f"| `{_md_cell(asset.get('filename') or asset.get('entity_id'), 60)}` "
                    f"| `{str(asset.get('sha256', ''))[:12]}…` "
                    f"| `{_md_cell(asset.get('phash') or '—', 20)}` "
                    f"| {gps_txt} | {sig_txt} | {_cite(asset.get('artifact_ids') or [])} |"
                )
            if len(visual_assets) > 50:
                lines.append(f"\n_… {len(visual_assets) - 50} more visual asset(s) in JSON dossier._")
            lines.append("")
        if visual_corr:
            lines += [
                "### Visual similarity leads (requires verification)",
                "",
                "> Perceptual hash and CLIP similarity clusters are investigative leads only.",
                "",
            ]
            for corr in visual_corr[:30]:
                match_types = ", ".join(corr.get("match_types") or [])
                lines.append(
                    f"- `{_md_value(corr.get('cluster_id'), 40)}` ({match_types}): "
                    f"{len(corr.get('entity_ids') or [])} asset(s) — "
                    f"max score={corr.get('max_score', 0.0)}"
                )
            if len(visual_corr) > 30:
                lines.append(
                    f"- _… {len(visual_corr) - 30} more visual similarity cluster(s) in JSON dossier_"
                )
            lines.append("")

    correlated = dossier.get("correlated_findings") or []
    if correlated:
        lines += [
            f"## {next_sec()}. Correlated Attack-Path Findings",
            "",
            "| Rule | Title | Severity | Risk | Status | Summary | Evidence |",
            "|---|---|---|---:|---|---|---|",
        ]
        for cf in correlated:
            lines.append(
                f"| `{_md_cell(cf.get('rule_id'), 40)}` | {_md_cell(cf.get('title'), 80)} "
                f"| {_md_cell(cf.get('severity'), 16)} | {float(cf.get('risk_score') or 0.0):.1f} "
                f"| {cf.get('epistemic_status')} | {_md_cell(cf.get('evidence_summary'), 90)} "
                f"| {_cite(cf.get('cited_artifact_ids') or [])} |"
            )
        lines.append("")

    return "\n".join(lines)


def contrast(contradiction: dict[str, Any], *, redacted: bool = False) -> str:
    """Short description of what the contradiction is about."""
    subject = contradiction.get("subject") or {}
    pred = _display_predicate(str(contradiction.get("predicate") or ""), redacted=redacted)
    return (f"two sources disagree on `{pred}` for "
            f"`{_md_value(subject.get('value', subject.get('entity_id', '')), 80)}`")


def render_json(dossier: dict[str, Any]) -> str:
    return json.dumps(dossier, indent=2, ensure_ascii=False, default=str)


def _h(value: Any, max_len: int = 400) -> str:
    import html as html_module

    return html_module.escape(_safe(value, max_len))


def render_html(dossier: dict[str, Any]) -> str:
    """Standalone, editorial print-ready HTML dossier (Gruvbox Material Light + print CSS)."""
    investigation = dossier["investigation"]
    summary = dossier["summary"]
    is_redacted = bool(summary.get("redacted"))
    target_id = investigation["target_id"]
    generated_at = dossier["generated_at"]
    parts: list[str] = []
    head = """<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; img-src data:;">
<meta name="viewport" content="width=device-width,initial-scale=1">
<link rel="icon" type="image/svg+xml" href="__FAVICON__">
<title>Intelligence Dossier — __TARGET__</title>
<style>
:root {
  color-scheme: light;
  --canvas: #fbf1c7;
  --surface: #f9f5d7;
  --inset: #f2e5bc;
  --ink: #282828;
  --ink-body: #3c3836;
  --muted: #665c54;
  --line: #d5c4a1;
  --accent: #af3a03;
  --green: #427b58;
  --olive: #79740e;
  --ochre: #b57614;
  --crimson: #9d0006;
  --slate: #076678;
}
* { box-sizing: border-box; }
body {{
  margin: 0;
  font: 14px/1.55 "Inter", "Segoe UI", system-ui, -apple-system, Roboto, Helvetica, Arial, sans-serif;
  background: var(--canvas);
  color: var(--ink-body);
}}
main {{ max-width: 1120px; margin: 0 auto; padding: 32px 24px 64px; }}
.doc-header {{
  background: var(--surface);
  border: 1px solid var(--line);
  border-top: 4px solid var(--accent);
  border-radius: 8px;
  padding: 24px;
  margin-bottom: 24px;
}}
.kicker {{
  font-size: 11px;
  font-weight: 700;
  letter-spacing: 0.08em;
  text-transform: uppercase;
  color: var(--accent);
  margin-bottom: 8px;
}}
h1 {{ font-size: 26px; margin: 0 0 8px; color: var(--ink); letter-spacing: -0.01em; }}
h2 {{
  margin: 32px 0 16px;
  padding: 8px 0;
  border-bottom: 1px solid var(--line);
  font-size: 18px;
  color: var(--ink);
  letter-spacing: -0.005em;
}}
h3 {{ margin: 24px 0 8px; font-size: 14.5px; color: var(--ink); font-weight: 700; }}
.meta {{
  color: var(--muted);
  font-size: 12px;
  font-family: ui-monospace, "Cascadia Mono", Consolas, monospace;
  font-variant-numeric: tabular-nums;
}}
.mono {{
  font-family: ui-monospace, "Cascadia Mono", Consolas, monospace;
  font-variant-numeric: tabular-nums;
}}
.badge {{
  display: inline-block;
  padding: 2px 8px;
  border-radius: 4px;
  font-size: 11px;
  font-weight: 700;
  letter-spacing: 0.03em;
  border: 1px solid var(--line);
  background: var(--inset);
  color: var(--ink-body);
  font-family: ui-monospace, "Cascadia Mono", Consolas, monospace;
  font-variant-numeric: tabular-nums;
}}
.CONFIRMED {{ background: #e8eed8; color: var(--green); border-color: #8ea67c; }}
.CORROBORATED {{ background: #e8eed8; color: var(--olive); border-color: #a39e4b; }}
.SINGLE_SOURCE_LEAD {{ background: #f6ead0; color: var(--ochre); border-color: #d7a64f; }}
.HYPOTHESIS {{ background: var(--inset); color: var(--muted); border-color: var(--line); }}
.CONTRADICTED {{ background: #f6e0dc; color: var(--crimson); border-color: #c96e6b; }}
.COLLECTION_FAILURE {{ background: #f2e2dc; color: var(--crimson); border-color: var(--line); }}
.AI_INFERRED {{ background: #e2ecef; color: var(--slate); border-color: #7ca5ae; }}
.grid {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(160px, 1fr)); gap: 16px; margin-bottom: 16px; }}
.card {{
  background: var(--surface);
  border: 1px solid var(--line);
  border-radius: 8px;
  padding: 16px;
}}
.card b {{
  display: block;
  font-size: 24px;
  color: var(--ink);
  font-family: ui-monospace, "Cascadia Mono", Consolas, monospace;
  font-variant-numeric: tabular-nums;
  margin-bottom: 4px;
}}
.card span {{ font-size: 12px; color: var(--muted); text-transform: uppercase; letter-spacing: 0.05em; }}
table {{
  width: 100%;
  border-collapse: collapse;
  margin: 8px 0 24px;
  font-size: 12.5px;
  background: var(--surface);
  border: 1px solid var(--line);
}}
th, td {{
  text-align: left;
  padding: 8px 12px;
  border-bottom: 1px solid var(--line);
  vertical-align: top;
}}
th {{
  background: var(--inset);
  color: var(--ink);
  font-weight: 700;
  font-size: 11.5px;
  text-transform: uppercase;
  letter-spacing: 0.04em;
}}
code {{
  background: var(--inset);
  border: 1px solid var(--line);
  border-radius: 4px;
  padding: 1px 6px;
  font-size: 12px;
  color: var(--ink);
  font-family: ui-monospace, "Cascadia Mono", Consolas, monospace;
  font-variant-numeric: tabular-nums;
  word-break: break-all;
}}
.claim {{ margin: 6px 0 6px 16px; padding-left: 8px; border-left: 2px solid var(--line); }}
.artifact {{ color: var(--muted); font-size: 11px; }}
ul {{ margin: 8px 0; padding-left: 24px; max-width: 75ch; }}
li {{ margin: 4px 0; }}
p {{ max-width: 75ch; }}
.muted {{ color: var(--muted); }}
.snippet {{
  background: var(--inset);
  border-left: 3px solid var(--accent);
  padding: 8px 12px;
  margin: 4px 0;
  font-family: ui-monospace, "Cascadia Mono", Consolas, monospace;
  font-variant-numeric: tabular-nums;
  font-size: 11.5px;
  white-space: pre-wrap;
  word-break: break-word;
  color: var(--ink-body);
}}
.ai-panel {{
  background: var(--surface);
  border: 1px solid #7ca5ae;
  border-left: 4px solid var(--slate);
  border-radius: 8px;
  padding: 16px;
  margin: 16px 0;
}}
.ai-item {{
  padding: 12px 0;
  border-bottom: 1px solid var(--line);
}}
.ai-item:last-child {{ border-bottom: none; padding-bottom: 0; }}
footer {{
  margin-top: 40px;
  padding-top: 16px;
  border-top: 1px solid var(--line);
  color: var(--muted);
  font-size: 11px;
  font-family: ui-monospace, "Cascadia Mono", Consolas, monospace;
  font-variant-numeric: tabular-nums;
}}
@media print {{
  @page {{ margin: 14mm; size: auto; }}
  body {{ background: #ffffff !important; color: #282828 !important; font-size: 10.5pt; line-height: 1.45; }}
  main {{ max-width: none; padding: 0; }}
  .no-print {{ display: none !important; }}
  .doc-header, .card, table, .ai-panel {{ background: #ffffff !important; border-color: #bdae93; break-inside: avoid; page-break-inside: avoid; }}
  .claim, .snippet {{ break-inside: avoid; page-break-inside: avoid; }}
  th, .snippet, code {{ background: #f9f5d7 !important; color: #282828 !important; border-color: #bdae93; }}
  h1, h2, h3 {{ color: #282828; border-color: #bdae93; break-after: avoid; page-break-after: avoid; }}
  thead {{ display: table-header-group; }}
  tr {{ break-inside: avoid; page-break-inside: avoid; }}
  .badge {{ border-color: #665c54; color: #282828 !important; background: #f2e5bc !important; }}
  a {{ color: #282828; text-decoration: underline; }}
  footer {{ margin-top: 20px; border-color: #bdae93; color: #504945; }}
}}
</style></head><body><main>
""".replace("{{", "{").replace("}}", "}").replace("__TARGET__", _h(target_id)).replace("__FAVICON__", _DOSSIER_FAVICON_DATA_URI)
    parts.append(head)
    parts.append('<div class="doc-header">')
    parts.append('<div class="kicker">Evidence-Cited Intelligence Dossier</div>')
    parts.append(f"<h1>Intelligence Dossier — <code>{_h(target_id)}</code></h1>")
    if summary.get("delivery_status"):
        parts.append(f"<p>Delivery status <strong>{_h(summary['delivery_status'].upper())}</strong></p>")
    if summary.get("redacted"):
        parts.append(f'<p class="muted"><b>Privacy notice:</b> {_h(REDACTION_LIMITATION_NOTICE)}</p>')
    parts.append(
        f'<div class="meta">Generated {_h(generated_at)} · status '
        f'<b>{_h(investigation.get("status"))}</b> · stop reason '
        f'<code>{_h(investigation.get("stop_reason"))}</code> · '
        f'{_h(investigation.get("iterations"))} iterations · '
        f'{_h(investigation.get("tool_calls"))} tool calls</div></div>')

    roe_info = _extract_roe_attestation(investigation)
    if roe_info is not None:
        parts.append('<div class="doc-header" style="border-top-color:var(--slate)">')
        parts.append('<div class="kicker" style="color:var(--slate)">Rules of Engagement (RoE) Attestation</div>')
        parts.append(
            "<table><tr><th>Control</th><th>Attested Value</th></tr>"
            f"<tr><td>Attestation Status</td><td><span class=\"badge CONFIRMED\">SIGNED ROE ATTACHED</span></td></tr>"
            f"<tr><td>RoE Envelope ID</td><td><code>{_h(roe_info['roe_id'])}</code></td></tr>"
            f"<tr><td>Client / Engagement</td><td>{_h(roe_info['client_name'] or 'n/a')} · <code>{_h(roe_info['engagement_id'])}</code></td></tr>"
            f"<tr><td>Approved By</td><td>{_h(roe_info['approved_by'] or 'n/a')}</td></tr>"
            f"<tr><td>Signer Key ID</td><td><code>{_h(roe_info['signer_key_id'] or 'n/a')}</code></td></tr>"
            f"<tr><td>Operational Profile</td><td><code>{_h(roe_info['profile'])}</code> (cap: <code>{_h(roe_info['profile_cap'])}</code>)</td></tr>"
            f"<tr><td>Allowed Domains</td><td><code>{_h(roe_info['allow_domains'])}</code></td></tr>"
            f"<tr><td>Valid Window (UTC)</td><td><code>{_h(roe_info['valid_from'] or 'n/a')}</code> → <code>{_h(roe_info['valid_until'] or 'n/a')}</code></td></tr>"
            f"<tr><td>SOW Reference SHA-256</td><td><code>{_h(roe_info['sow_reference_sha256'] or 'n/a')}</code></td></tr>"
            "</table></div>"
        )

    section_no = 0

    def next_sec() -> int:
        nonlocal section_no
        section_no += 1
        return section_no

    # Summary cards.
    counters = [
        ("Entities", summary.get("entity_count", 0)),
        ("Stored claims", summary.get("stored_claim_count", 0)),
        ("Reportable claims", summary.get("reportable_claim_count", 0)),
        ("Relationships", summary.get("relationship_count", 0)),
        ("Evidence artifacts", summary.get("artifact_count", 0)),
        ("Open conflicts", summary.get("open_conflict_count", 0)),
        ("Claims in open conflicts", summary.get("open_conflict_claim_count", 0)),
    ]
    parts.append(f'<h2>{next_sec()}. Executive Summary</h2><div class="grid">')
    for label, value in counters:
        parts.append(f'<div class="card"><b>{_h(value)}</b><span>{_h(label)}</span></div>')
    parts.append("</div>")
    parts.append("<h3>Claim status distribution</h3><table><tr><th>Status</th><th>Claims</th></tr>")
    statuses = summary.get("claim_statuses") or {}
    for status in ("CONFIRMED", "CORROBORATED", "SINGLE_SOURCE_LEAD", "HYPOTHESIS",
                   "CONTRADICTED", "COLLECTION_FAILURE"):
        parts.append(f'<tr><td><span class="badge {status}">{status}</span></td>'
                     f'<td>{_h(statuses.get(status, 0))}</td></tr>')
    parts.append("</table>")
    entity_types = summary.get("entity_types") or {}
    if entity_types:
        chips = " ".join(
            f'<span class="badge">{_h(entity_type)}: {_h(entity_types[entity_type])}</span>'
            for entity_type in sorted(entity_types)
        )
        parts.append(f'<p><b>Entity coverage:</b> {chips}</p>')
    objectives = summary.get("objectives") or []
    if objectives:
        parts.append("<h3>Core objectives</h3><ul>")
        for objective in objectives:
            achieved = "✅" if objective.get("achieved") else "◻"
            parts.append(f"<li>{achieved} {_h(objective.get('description'))} — "
                         f"<code>{_h(objective.get('status'))}</code></li>")
        parts.append("</ul>")

    # Findings.
    parts.append(f"<h2>{next_sec()}. Findings (evidence-cited)</h2>")
    entities = dossier.get("entities") or []
    if not entities:
        parts.append('<p class="muted">No entities were collected.</p>')
    grouped: dict[str, list[dict[str, Any]]] = {}
    for entity in entities:
        grouped.setdefault(str(entity.get("type")), []).append(entity)
    for entity_type, group in grouped.items():
        parts.append(f"<h3>{_h(entity_type.replace('_', ' ').title())} ({len(group)})</h3>")
        for entity in group[:100]:
            attributes = {
                k: v
                for k, v in (entity.get("attributes") or {}).items()
                if not is_internal_intake_attribute(k)
            }
            attr_text = ""
            if attributes:
                attr_items = list(attributes.items())
                attr_text = " — " + ", ".join(
                    f"<code>{_h(_display_attr_key(k, redacted=is_redacted), 60)}={_h(v, 80)}</code>"
                    for k, v in attr_items[:6])
                if len(attr_items) > 6:
                    attr_text += f' <span class="muted">(+{len(attr_items) - 6} more)</span>'
            parts.append(f"<div><b>{_h(entity.get('value'))}</b>"
                         f"{attr_text}</div>")
            visible_claims = [
                claim
                for claim in (entity.get("claims") or [])
                if is_visible_finding_claim(str(claim.get("predicate") or ""))
            ]
            for claim in visible_claims:
                obj = claim.get("object") or {}
                if isinstance(obj.get("entity"), dict):
                    object_text = (f"{_h(obj['entity'].get('type'))}:"
                                   f"{_h(obj['entity'].get('value'))}")
                elif "literal" in obj:
                    object_text = f"<code>{_h(obj.get('literal'), 120)}</code>"
                else:
                    object_text = _h(obj.get("entity_id", "?"))
                claim_ev = claim.get("evidence") or []
                artifacts = ", ".join(
                    f"<code>{_h(a.get('artifact_id'))}</code>"
                    for a in claim_ev[:4])
                if len(claim_ev) > 4:
                    artifacts += f" (+{len(claim_ev) - 4} more)"
                pred_label = _display_predicate(str(claim.get("predicate") or ""), redacted=is_redacted)
                parts.append(
                    f'<div class="claim">↳ <code>{_h(pred_label)}</code> '
                    f'→ {object_text} <span class="badge {_h(claim.get("status"))}">'
                    f'{_h(claim.get("status"))}</span> '
                    f'<span class="muted">conf {_h(claim.get("confidence"))} · '
                    f'sources {_h(", ".join(claim.get("independent_sources") or []))}</span> '
                    f'<span class="artifact">{artifacts}</span></div>')
        if len(group) > 100:
            rem = len(group) - 100
            parts.append(
                f'<p class="muted">… {rem} more {_h(entity_type.replace("_", " "))} '
                f'entit{"y" if rem == 1 else "ies"} in JSON dossier.</p>'
            )

    # Relationships.
    parts.append(f"<h2>{next_sec()}. Relationship Map</h2>")
    relationships = dossier.get("relationships") or []
    if not relationships:
        parts.append('<p class="muted">No relationship claims recorded.</p>')
    else:
        parts.append("<table><tr><th>Subject</th><th>Predicate</th><th>Object</th>"
                     "<th>Status</th><th>Conf.</th><th>Evidence</th></tr>")
        for relationship in relationships[:250]:
            subject = relationship.get("subject") or {}
            obj = relationship.get("object") or {}
            rel_aids = relationship.get("artifact_ids") or []
            cites = ", ".join(f"<code>{_h(a)}</code>" for a in rel_aids[:3])
            if len(rel_aids) > 3:
                cites += f" (+{len(rel_aids) - 3} more)"
            parts.append(
                f"<tr><td>{_h(subject.get('value'), 120)}</td>"
                f"<td><code>{_h(relationship.get('predicate'))}</code></td>"
                f"<td>{_h(obj.get('value'), 120)}</td>"
                f'<td><span class="badge {_h(relationship.get("status"))}">'
                f'{_h(relationship.get("status"))}</span></td>'
                f"<td>{_h(relationship.get('confidence'))}</td>"
                f"<td>{cites}</td></tr>")
        parts.append("</table>")
        if len(relationships) > 250:
            parts.append(
                f'<p class="muted">… {len(relationships) - 250} more edge(s) in JSON dossier.</p>'
            )

    # Contradictions.
    parts.append(f"<h2>{next_sec()}. Contradictions</h2>")
    contradictions = dossier.get("contradictions") or []
    if not contradictions:
        parts.append('<p class="muted">No functional contradictions detected.</p>')
    for contradiction in contradictions:
        subject = contradiction.get("subject") or {}
        con_pred = _display_predicate(str(contradiction.get("predicate") or ""), redacted=is_redacted)
        parts.append(f"<h3><code>{_h(contradiction.get('contradiction_id'))}</code> — "
                     f"{_h(subject.get('value', subject.get('entity_id')))} · "
                     f"<code>{_h(con_pred)}</code></h3>")
        for label in ("claim_a", "claim_b"):
            claim = contradiction.get(label) or {}
            obj = claim.get("object") or {}
            value = obj.get("literal")
            if value is None and isinstance(obj.get("entity"), dict):
                value = obj["entity"].get("value")
            claim_aids = claim.get("artifact_ids") or []
            cites = ", ".join(f"<code>{_h(a)}</code>" for a in claim_aids[:3])
            if len(claim_aids) > 3:
                cites += f" (+{len(claim_aids) - 3} more)"
            parts.append(
                f'<div class="claim">{_h(label)}: <code>{_h(value, 160)}</code> '
                f'<span class="badge CONTRADICTED">CONTRADICTED</span> '
                f'<span class="artifact">{cites}</span></div>')

    excluded_disagreements = dossier.get("excluded_disagreements") or []
    if excluded_disagreements:
        parts.append(f"<h2>{next_sec()}. Excluded Disagreements &amp; Limitations</h2>")
        parts.append(
            '<p class="muted">Reporting exclusion removes both sides of a disagreement '
            "from active Findings and Relationships. It is a reporting choice and does "
            "not adjudicate truth or make either claim true.</p>"
        )
        for excl in excluded_disagreements:
            subject = excl.get("subject") or {}
            excl_ids = ", ".join(
                f"<code>{_h(cid)}</code>" for cid in (excl.get("excluded_claim_ids") or [])
            )
            excl_pred = _display_predicate(str(excl.get("predicate") or ""), redacted=is_redacted)
            parts.append(
                f"<h3><code>{_h(excl.get('contradiction_id'))}</code> — "
                f"{_h(subject.get('value', subject.get('entity_id')))} · "
                f"<code>{_h(excl_pred)}</code></h3>"
                f"<p><b>Excluded claim IDs:</b> {excl_ids}<br>"
                f"<b>Basis:</b> <code>{_h(excl.get('basis', 'reporting_exclusion'))}</code><br>"
                f"<b>Reason:</b> {_h(excl.get('reason') or '', 1000)}</p>"
            )
            for label in ("claim_a", "claim_b"):
                claim = excl.get(label) or {}
                obj = claim.get("object") or {}
                value = obj.get("literal")
                if value is None and isinstance(obj.get("entity"), dict):
                    value = obj["entity"].get("value")
                claim_aids = claim.get("artifact_ids") or []
                cites = ", ".join(f"<code>{_h(a)}</code>" for a in claim_aids[:3])
                if len(claim_aids) > 3:
                    cites += f" (+{len(claim_aids) - 3} more)"
                parts.append(
                    f'<div class="claim">{_h(label)} (<code>{_h(claim.get("claim_id"))}</code>): '
                    f'<code>{_h(value, 160)}</code> <span class="badge CONTRADICTED">CONTRADICTED</span> '
                    f'<span class="artifact">{cites}</span></div>'
                )

    # Gaps.
    gaps = dossier.get("collection_gaps") or {}
    parts.append(f"<h2>{next_sec()}. Collection Gaps, Dead Ends &amp; Unverified Hypotheses</h2>")
    parts.append("<h3>Failed collections</h3>")
    if gaps.get("failed_runs"):
        parts.append("<table><tr><th>Tool</th><th>Entity</th><th>Status</th>"
                     "<th>Error code</th><th>Artifact</th></tr>")
        for run in gaps["failed_runs"]:
            parts.append(f"<tr><td>{_h(run.get('tool_id'))}</td>"
                         f"<td><code>{_h(run.get('entity_id'), 120)}</code></td>"
                         f"<td>{_h(run.get('status'))}</td>"
                         f"<td>{_h(run.get('error_code'))}</td>"
                         f"<td><code>{_h(run.get('artifact_id'))}</code></td></tr>")
        parts.append("</table>")
    else:
        parts.append('<p class="muted">None.</p>')
    parts.append("<h3>Empty results (dead ends)</h3>")
    if gaps.get("empty_runs"):
        parts.append("<ul>")
        for run in gaps["empty_runs"]:
            parts.append(f"<li>{_h(run.get('tool_id'))} on "
                         f"<code>{_h(run.get('entity_id'), 120)}</code> — EMPTY</li>")
        parts.append("</ul>")
    else:
        parts.append('<p class="muted">None.</p>')
    parts.append("<h3>Unresolved hypotheses</h3>")
    if gaps.get("unresolved_hypotheses"):
        parts.append("<ul>")
        for hypothesis in gaps["unresolved_hypotheses"]:
            parts.append(f"<li><b>{_h(hypothesis.get('status'))}</b> · "
                         f"{_h(hypothesis.get('type'))} — "
                         f"{_h(hypothesis.get('question'))}</li>")
        parts.append("</ul>")
    else:
        parts.append('<p class="muted">All hypotheses were answered or ruled out.</p>')
    parts.append("<h3>Unresolved contradictions</h3>")
    unresolved = gaps.get("unresolved_contradictions") or []
    parts.append("<ul>" + "".join(f"<li><code>{_h(c)}</code></li>"
                                  for c in unresolved) + "</ul>"
                 if unresolved else '<p class="muted">None.</p>')

    # Provenance.
    parts.append(f"<h2>{next_sec()}. Provenance Appendix — Immutable Evidence Artifacts</h2>")
    artifacts = dossier.get("provenance_artifacts") or []
    if not artifacts:
        parts.append('<p class="muted">No artifacts recorded.</p>')
    else:
        sha_th = "sha256 (redacted per-export reference)" if is_redacted else "SHA-256"
        parts.append("<table><tr><th>Artifact</th><th>Tool</th><th>Params hash</th>"
                     f"<th>Timestamp</th><th>{sha_th}</th><th>Parser</th>"
                     "<th>Status</th><th>Snippet</th></tr>")
        for artifact in artifacts[:300]:
            parts.append(
                f"<tr><td><code>{_h(artifact.get('artifact_id'))}</code></td>"
                f"<td>{_h(artifact.get('source_tool'))}</td>"
                f"<td><code>{_h(str(artifact.get('invocation_params_hash'))[:16])}</code></td>"
                f"<td>{_h(artifact.get('timestamp_utc'))}</td>"
                f"<td><code>{_h(str(artifact.get('raw_output_sha256'))[:20])}…</code></td>"
                f"<td>{_h(artifact.get('parser_version'))}</td>"
                f"<td>{_h(artifact.get('epistemic_status'))}</td>"
                f'<td><div class="snippet">{_h(artifact.get("raw_evidence_snippet"), 300)}'
                f"</div></td></tr>")
        parts.append("</table>")
        if len(artifacts) > 300:
            parts.append(
                f'<p class="muted">… {len(artifacts) - 300} more artifact(s) in JSON dossier.</p>'
            )

    parts.append(
        f"<h2>{next_sec()}. Method &amp; Epistemic Model</h2>"
        "<ul>"
        "<li><b>CONFIRMED</b> — ≥2 independent tools agree, confidence ≥0.90, direct sources.</li>"
        "<li><b>CORROBORATED</b> — ≥2 independent tools agree (confidence ≥0.85).</li>"
        "<li><b>SINGLE_SOURCE_LEAD</b> — one source; confidence capped at 0.65. A lead, not a fact.</li>"
        "<li><b>HYPOTHESIS</b> — planner-generated, no artifact yet.</li>"
        "<li><b>CONTRADICTED</b> — functional claims disagree; confidence 0.30; both values shown.</li>"
        "<li><b>COLLECTION_FAILURE</b> — run failed; recorded as a collection gap.</li>"
        "</ul><p class=\"muted\">External OSINT text is treated as untrusted: control "
        f"characters are stripped and snippets are truncated. This dossier is generated "
        f"by AI OSINT Hub v{_h(HUB_VERSION)}.</p>"
    )

    ai_insights = dossier.get("ai_insights") or []
    if ai_insights:
        parts.append(
            f"<h2>{next_sec()}. AI-Assisted Reflection &amp; Hypotheses "
            "(AI_INFERRED — Requires Verification)</h2>"
            '<div class="ai-panel">'
            '<p class="muted" style="margin-top:0">Advisory AI synthesis over '
            "quarantined evidence. All items carry <code>AI_INFERRED</code> provenance "
            "and require deterministic tool corroboration.</p>"
        )
        for insight in ai_insights:
            prov = insight.get("epistemic_provenance") or "AI_INFERRED"
            valid_cites = [aid for aid in (insight.get("cited_artifact_ids") or []) if aid]
            cites = ", ".join(
                f"<code>{_h(aid)}</code>"
                for aid in valid_cites[:12]
            )
            if len(valid_cites) > 12:
                cites += f" (+{len(valid_cites) - 12} more)"
            parts.append('<div class="ai-item">')
            parts.append(
                f'<div><span class="badge AI_INFERRED">{_h(prov, 40)}</span> '
                f'<code>{_h(insight.get("kind") or "reflection", 60)}</code> '
                f'<span class="meta">{_h(insight.get("provider") or "unknown", 60)}/'
                f'{_h(insight.get("model") or "unknown", 80)} · '
                f'iter {_h(insight.get("iteration", 0))} · '
                f'{_h(insight.get("created_at") or "", 64)}</span></div>'
            )
            parts.append(
                f'<p style="margin:8px 0 4px">{_h(insight.get("summary") or "", 2000)}</p>'
            )
            if cites:
                parts.append(f'<div class="artifact">Cited artifacts: {cites}</div>')
            parts.append("</div>")
        parts.append("</div>")

    vulnerabilities = dossier.get("vulnerabilities") or []
    if vulnerabilities:
        parts.append(f"<h2>{next_sec()}. Security &amp; Vulnerability Findings</h2>")
        parts.append("<table><tr><th>Finding</th><th>Severity</th><th>Status</th><th>Targets</th><th>Evidence</th></tr>")
        for vuln in vulnerabilities:
            raw_targets = vuln.get("affected_targets") or []
            if raw_targets:
                targets = ", ".join(_h(t, 80) for t in raw_targets[:5])
                if len(raw_targets) > 5:
                    targets += f" (+{len(raw_targets) - 5} more)"
            else:
                targets = _h(vuln.get("matched_at") or "—", 80)
            vuln_aids = vuln.get("artifact_ids") or []
            cites = ", ".join(f"<code>{_h(aid)}</code>" for aid in vuln_aids[:8])
            if len(vuln_aids) > 8:
                cites += f" (+{len(vuln_aids) - 8} more)"
            parts.append(
                f"<tr><td><code>{_h(vuln.get('value'), 120)}</code></td>"
                f"<td>{_h(vuln.get('severity', 'info'), 24)}</td>"
                f"<td><span class=\"badge {_h(vuln.get('status'))}\">{_h(vuln.get('status'))}</span></td>"
                f"<td>{targets}</td><td>{cites}</td></tr>"
            )
        parts.append("</table>")

    visual_assets = dossier.get("visual_assets") or []
    visual_corr = dossier.get("visual_correlations") or []
    if visual_assets or visual_corr:
        parts.append(f"<h2>{next_sec()}. Visual Forensics &amp; Image Correlation</h2>")
        if visual_assets:
            vis_sha_th = "sha256 (redacted per-export reference)" if is_redacted else "SHA-256"
            vis_phash_th = "phash (redacted per-export reference)" if is_redacted else "pHash"
            parts.append(
                f"<table><tr><th>Asset</th><th>{vis_sha_th}</th><th>{vis_phash_th}</th>"
                "<th>GPS</th><th>OCR / Signals</th><th>Evidence</th></tr>"
            )
            for asset in visual_assets[:50]:
                gps_txt = _h(asset.get("gps_coords") or ("yes" if asset.get("has_gps") else "—"), 60)
                sig_txt = _h(asset.get("ocr_text") or ("prompt_injection" if asset.get("injection_detected") else "—"), 120)
                asset_aids = asset.get("artifact_ids") or []
                cites = ", ".join(f"<code>{_h(aid)}</code>" for aid in asset_aids[:6])
                if len(asset_aids) > 6:
                    cites += f" (+{len(asset_aids) - 6} more)"
                parts.append(
                    f"<tr><td><code>{_h(asset.get('filename') or asset.get('entity_id'), 80)}</code></td>"
                    f"<td><code>{_h(str(asset.get('sha256', ''))[:16])}…</code></td>"
                    f"<td><code>{_h(asset.get('phash') or '—', 20)}</code></td>"
                    f"<td>{gps_txt}</td><td>{sig_txt}</td><td>{cites}</td></tr>"
                )
            parts.append("</table>")
            if len(visual_assets) > 50:
                parts.append(
                    f'<p class="muted">… {len(visual_assets) - 50} more visual asset(s) in JSON dossier.</p>'
                )
        if visual_corr:
            parts.append('<p class="muted">Visual similarity correlations (pHash / CLIP cosine) are investigative leads requiring analyst verification.</p><ul>')
            for corr in visual_corr[:30]:
                types_txt = ", ".join(corr.get("match_types") or [])
                parts.append(
                    f"<li><code>{_h(corr.get('cluster_id'), 40)}</code> ({_h(types_txt, 60)}) — "
                    f"{_h(len(corr.get('entity_ids') or []))} asset(s) · "
                    f"max score={_h(corr.get('max_score', 0.0))}</li>"
                )
            parts.append("</ul>")
            if len(visual_corr) > 30:
                parts.append(
                    f'<p class="muted">… {len(visual_corr) - 30} more visual similarity cluster(s) in JSON dossier.</p>'
                )

    correlated = dossier.get("correlated_findings") or []
    if correlated:
        parts.append(f"<h2>{next_sec()}. Correlated Attack-Path Findings</h2>")
        parts.append(
            "<table><tr><th>Rule</th><th>Title</th><th>Severity</th><th>Risk</th>"
            "<th>Status</th><th>Summary</th><th>Evidence</th></tr>"
        )
        for cf in correlated:
            cf_aids = cf.get("cited_artifact_ids") or []
            cites = ", ".join(
                f"<code>{_h(aid)}</code>" for aid in cf_aids[:8]
            )
            if len(cf_aids) > 8:
                cites += f" (+{len(cf_aids) - 8} more)"
            parts.append(
                f"<tr><td><code>{_h(cf.get('rule_id'), 50)}</code></td>"
                f"<td>{_h(cf.get('title'), 100)}</td>"
                f"<td>{_h(cf.get('severity'), 24)}</td>"
                f"<td>{_h(round(float(cf.get('risk_score') or 0.0), 1))}</td>"
                f"<td><span class=\"badge {_h(cf.get('epistemic_status'))}\">{_h(cf.get('epistemic_status'))}</span></td>"
                f"<td>{_h(cf.get('evidence_summary'), 140)}</td><td>{cites}</td></tr>"
            )
        parts.append("</table>")

    parts.append(
        f"<footer>AI OSINT Hub v{_h(HUB_VERSION)} · dossier schema {_h(DOSSIER_VERSION)} "
        f"· generated {_h(generated_at)}</footer>"
    )
    parts.append("</main></body></html>")
    return "".join(parts)


def write_report(store: ERKGStore, target_id: str, *, fmt: str = "md",
                 out_path: Optional[str] = None,
                 generated_at: Optional[str] = None,
                 branding: Any = None,
                 redact_pii: bool = False,
                 license_path: Optional[str] = None,
                 license_pubkey: Optional[str] = None,
                 excluded_conflicts: Optional[Iterable[Any]] = None,
                 delivery_status: Optional[str] = None,
                 _privacy: ExportRedaction | None = None) -> dict[str, Any]:
    """Build and optionally persist a dossier (OSS md/json/html or EE pdf/docx)."""
    dossier = build_dossier(
        store,
        target_id,
        generated_at=generated_at,
        excluded_conflicts=excluded_conflicts,
    )
    if delivery_status in {"draft", "approved"}:
        dossier["summary"]["delivery_status"] = delivery_status
    if redact_pii:
        dossier = redact_dossier_pii(dossier, _privacy=_privacy)

    kind = str(fmt or "md").strip().lower()
    if kind in EE_REPORT_MEDIA_TYPES:
        raw_bytes = _dispatch_ee_report(
            dossier,
            fmt=kind,
            branding=branding,
            redact_pii=redact_pii,
            license_path=license_path,
            license_pubkey=license_pubkey,
        )
        path = None
        if out_path:
            destination = Path(out_path)
            destination.parent.mkdir(parents=True, exist_ok=True)
            destination.write_bytes(raw_bytes)
            path = str(destination.resolve())
        return {
            "target_id": target_id,
            "format": kind,
            "content": "",
            "content_bytes": raw_bytes,
            "bytes": len(raw_bytes),
            "media_type": EE_REPORT_MEDIA_TYPES[kind],
            "dossier": dossier,
            "path": path,
            "redacted": bool(redact_pii),
        }

    if kind == "json":
        content = render_json(dossier)
        media_type = "application/json"
    elif kind == "md":
        content = render_markdown(dossier)
        media_type = "text/markdown"
    elif kind == "html":
        content = render_html(dossier)
        media_type = "text/html"
    else:
        raise ValueError(
            f"unsupported report format: {fmt!r} (expected 'md', 'json', 'html', 'pdf', or 'docx')")
    path = None
    if out_path:
        destination = Path(out_path)
        destination.parent.mkdir(parents=True, exist_ok=True)
        destination.write_text(content, encoding="utf-8")
        path = str(destination.resolve())
    return {
        "target_id": target_id,
        "format": kind,
        "content": content,
        "bytes": len(content.encode("utf-8")),
        "media_type": media_type,
        "dossier": dossier,
        "path": path,
        "redacted": bool(redact_pii),
    }


__all__ = [
    "DOSSIER_VERSION",
    "REDACTION_LIMITATION_NOTICE",
    "EE_REPORT_MEDIA_TYPES",
    "EEUnavailableError",
    "INTERNAL_INTAKE_ATTRIBUTE_KEYS",
    "is_internal_intake_attribute",
    "is_internal_intake_claim",
    "is_visible_finding_claim",
    "build_dossier",
    "redact_dossier_pii",
    "render_markdown",
    "render_json",
    "render_html",
    "write_report",
]
