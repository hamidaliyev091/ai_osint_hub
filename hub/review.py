"""Read-only review projections, reporting exclusions, and single-revision freeze (Card 10).

Design rules:
  * Zero SQLite schema migrations (SCHEMA_VERSION stays "2.0.0") and zero writes
    during ``list_case_summaries()`` or ``case_review()`` (opened ``?mode=ro``).
  * Reporting exclusions live solely in ``<case_dir>/review_decisions.json`` and
    never mutate ERKG claims, statuses, confidence scores, or citations.
  * ``freeze_case_for_delivery()`` snapshots SQLite via ``backup()`` and copies
    contained ``raw/`` + ``media/`` files once into a temp staging dir, verifies
    the staged snapshot fingerprint (TOCTOU guard), and renders both report and
    optional ``.osintcase.zip`` from that exact same frozen revision.
"""

from __future__ import annotations

import hashlib
import json
import os
import shutil
import sqlite3
import tempfile
from functools import wraps
from pathlib import Path
from typing import Any, Literal, Optional

from pydantic import BaseModel, ConfigDict, Field, field_validator

from hub.erkg.confidence import (
    ASSESSMENT_POLICY_VERSION,
    canonical_upstream,
    confidence_explanation,
    has_unknown_collector_provenance,
    reliability_for_tool_with_basis,
    unique_sources,
)
from hub.erkg.store import ERKGStore
from hub.models import (
    ClaimSource,
    Contradiction,
    Entity,
    EntityType,
    EpistemicStatus,
    EvidenceArtifact,
    utc_now,
)
from hub.privacy import ExportRedaction
from hub.reporting import is_visible_finding_claim, write_report
from hub.security.file_lock import LockTimeout, atomic_write, file_lock
from hub.security.redaction import scrub_proxy_credentials

REVIEW_DECISIONS_FILENAME = "review_decisions.json"
REVIEW_DECISIONS_VERSION = "1.0.0"

_CONTROL_FILES = frozenset({
    "erkg.sqlite3",
    "erkg.sqlite3-wal",
    "erkg.sqlite3-shm",
    REVIEW_DECISIONS_FILENAME,
    "latest_receipt_ref.json",
})
_SECRET_KEY_NAMES = frozenset({"vault.key"})
_SECRET_KEY_EXTENSIONS = frozenset({".key", ".pem"})
_REDACT_MARKERS = ("[REDACTED:", "***REDACTED***")

Audience = Literal["client_redacted", "internal_review"]
ReviewState = Literal[
    "check_case",
    "in_progress",
    "needs_review",
    "review_report",
    "ready_to_prepare",
    "review_changes",
]
LatestReceiptRefStatus = Literal["absent", "current", "stale", "corrupt"]
AvailabilityKind = Literal[
    "exact_match",
    "missing_file",
    "changed_bytes",
    "metadata_only",
    "path_outside_case",
]
TransformationKind = Literal["none", "redacted", "truncated", "media_linked"]
DeliveryTrustStatus = Literal[
    "verified_trusted",
    "self_signed_unpinned",
    "unsigned",
    "invalid",
    "unavailable",
    "unknown",
]

_NEXT_ACTIONS: dict[str, str] = {
    "check_case": "Inspect case integrity",
    "in_progress": "Wait for run or cancel",
    "needs_review": "Review open disagreement",
    "review_changes": "Review changes since approval",
    "ready_to_prepare": "Prepare approved delivery",
    "review_report": "Review report selection",
}


# ════════════════════════════════════════════════════════════════════════
# Exceptions
# ════════════════════════════════════════════════════════════════════════

class ReviewError(ValueError):
    """Base error for invalid review state or decisions."""


class ReviewNotFoundError(LookupError):
    """Raised when a case or contradiction does not exist."""


class ReviewDecisionsError(ReviewError):
    """Raised when review_decisions.json exists but is corrupt or invalid."""


class StaleSnapshotError(ReviewError):
    """Raised when the live or staged snapshot no longer matches expectations."""


class FreezeBlockedError(ReviewError):
    """Raised when strict freeze is blocked by integrity, run, or conflict state."""


# ════════════════════════════════════════════════════════════════════════
# Pydantic v2 Projection Models
# ════════════════════════════════════════════════════════════════════════

class RedactionProfile(BaseModel):
    """Independent privacy choices for report generation and optional archive export."""

    model_config = ConfigDict(extra="forbid")

    report_redact_pii: bool = True
    include_archive: bool = False
    archive_redact_pii: bool = True
    keep_stripped_media: bool = False


class ArtifactIdentityProjection(BaseModel):
    """Byte-level identity verification for one recorded EvidenceArtifact."""

    model_config = ConfigDict(extra="forbid")

    artifact_id: str
    source_tool: str
    raw_output_path: Optional[str] = None
    recorded_sha256: str = ""
    recorded_bytes: int = Field(default=0, ge=0)
    actual_sha256: Optional[str] = None
    actual_bytes: Optional[int] = Field(default=None, ge=0)
    availability: AvailabilityKind
    transformation: TransformationKind = "none"
    byte_match: bool = False


class ClaimReviewDetail(BaseModel):
    """Single-claim evidence and reporting projection for private review."""

    model_config = ConfigDict(extra="forbid")

    claim_id: str
    subject_id: str
    subject_label: str
    predicate: str
    object_id: Optional[str] = None
    object_literal: Optional[Any] = None
    object_display: str
    status: str
    confidence: float = Field(ge=0.0, le=1.0)
    canonical_origin_count: int = Field(ge=0)
    independent_origins: list[str] = Field(default_factory=list)
    contributing_records: list[dict[str, Any]] = Field(default_factory=list)
    artifact_refs: list[ArtifactIdentityProjection] = Field(default_factory=list)
    direct: bool = False
    unresolved_conflict_id: Optional[str] = None
    excluded_from_report: bool = False
    exclusion_reason: str = ""
    assessment_policy_version: str = ASSESSMENT_POLICY_VERSION
    legacy_assessment: bool = False
    assessment_explanation: dict[str, Any] = Field(default_factory=dict)


class ConflictExclusionDecision(BaseModel):
    """Reporting-only exclusion covering both sides of an unresolved contradiction."""

    model_config = ConfigDict(extra="forbid")

    contradiction_id: str
    reason: str = Field(min_length=1, max_length=1000)
    excluded_claim_ids: list[str] = Field(default_factory=list)
    recorded_at: str
    basis: Literal["reporting_exclusion"] = "reporting_exclusion"

    @field_validator("reason", mode="before")
    @classmethod
    def _clean_reason(cls, value: Any) -> str:
        text = str(value or "").strip()
        if not text:
            raise ValueError("exclusion reason must not be empty")
        if len(text) > 1000:
            raise ValueError("exclusion reason must be <= 1000 characters")
        return text

    @field_validator("excluded_claim_ids", mode="after")
    @classmethod
    def _sort_unique_ids(cls, value: list[str]) -> list[str]:
        return sorted({str(item) for item in value if item})


class ReviewSnapshot(BaseModel):
    """Deterministic snapshot describing a case revision, reporting choices, and approval."""

    model_config = ConfigDict(extra="forbid")

    target_id: str
    decisions_revision: int = 0
    case_revision_fingerprint: str
    snapshot_fingerprint: str
    generated_at: str
    run_status: str
    review_state: ReviewState
    integrity_issues: list[str] = Field(default_factory=list)
    audience: Audience = "client_redacted"
    redaction_profile: RedactionProfile = Field(default_factory=RedactionProfile)
    assessment_policy_version: str = ASSESSMENT_POLICY_VERSION
    included_claim_revisions: dict[str, str] = Field(default_factory=dict)
    excluded_categories: dict[str, int] = Field(default_factory=dict)
    excluded_conflicts: list[ConflictExclusionDecision] = Field(default_factory=list)
    conflict_dispositions: list[dict[str, Any]] = Field(default_factory=list)
    report_affecting_content_hash: str
    artifact_references: list[ArtifactIdentityProjection] = Field(default_factory=list)
    limitations: list[str] = Field(default_factory=list)
    approved: bool = False
    approved_snapshot_fingerprint: Optional[str] = None
    approved_at: Optional[str] = None
    stale_reasons: list[str] = Field(default_factory=list)
    latest_receipt_ref: Optional[dict[str, Any]] = None
    latest_receipt_ref_status: LatestReceiptRefStatus = "absent"
    latest_receipt_ref_warning: Optional[str] = None


class CaseSummaryProjection(BaseModel):
    """Lightweight read-only inbox summary row for Card 13 parity."""

    model_config = ConfigDict(extra="forbid")

    target_id: str
    display_title: str
    last_meaningful_update: Optional[str] = None
    run_status: str = "unknown"
    review_state: ReviewState
    open_conflict_count: int = Field(default=0, ge=0)
    stored_claim_count: int = Field(default=0, ge=0)
    reportable_claim_count: int = Field(default=0, ge=0)
    next_action: str
    latest_receipt_ref: Optional[dict[str, Any]] = None
    latest_receipt_ref_status: LatestReceiptRefStatus = "absent"
    latest_receipt_ref_warning: Optional[str] = None
    error_detail: Optional[str] = None


class DeliveryResultProjection(BaseModel):
    """Immutable descriptor of files produced from one frozen snapshot revision."""

    model_config = ConfigDict(extra="forbid")

    snapshot_fingerprint: str
    files: list[dict[str, Any]] = Field(default_factory=list)
    archive_digest: Optional[str] = None
    issued_at: str
    signer_key_id: str = ""
    trust_status: DeliveryTrustStatus = "unsigned"
    verification_result: dict[str, Any] = Field(default_factory=dict)


# ════════════════════════════════════════════════════════════════════════
# Canonical hashing & atomic JSON persistence
# ════════════════════════════════════════════════════════════════════════

def _sha256_canonical(payload: Any) -> str:
    raw = json.dumps(
        payload,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
        default=str,
    ).encode("utf-8")
    return hashlib.sha256(raw).hexdigest()


def _sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _default_decisions() -> dict[str, Any]:
    return {
        "version": REVIEW_DECISIONS_VERSION,
        "revision": 0,
        "updated_at": None,
        "audience": "client_redacted",
        "redaction_profile": RedactionProfile().model_dump(mode="json"),
        "exclusions": {},
        "approval": None,
    }


def _decisions_path(case_dir: Path) -> Path:
    return case_dir / REVIEW_DECISIONS_FILENAME


def _validate_target_id_segment(target_id: str) -> str:
    clean = str(target_id or "").strip()
    if (
        not clean
        or clean in {".", ".."}
        or ".." in clean
        or "/" in clean
        or "\\" in clean
        or ":" in clean
        or "\x00" in clean
    ):
        raise ReviewError(f"invalid target_id: {target_id!r}")
    return clean


def _safe_case_dir(inv_root: Path, target_id: str) -> Path:
    clean = _validate_target_id_segment(target_id)
    root = inv_root.resolve()
    candidate = (root / clean).resolve()
    if candidate.parent != root:
        raise ReviewError(f"invalid target_id: {target_id!r}")
    return candidate


def _write_decisions_atomic(case_dir: Path, payload: dict[str, Any]) -> None:
    case_dir.mkdir(parents=True, exist_ok=True)
    target = _decisions_path(case_dir)
    if target.is_symlink():
        raise ReviewDecisionsError("review_decisions.json must not be a symlink")
    current, _ = load_review_decisions(case_dir, strict=True)
    if current["revision"] != payload["revision"]:
        raise StaleSnapshotError("Review decisions changed. Reload the review.")
    updated = dict(payload, revision=current["revision"] + 1)
    data = json.dumps(updated, indent=2, sort_keys=True, ensure_ascii=False).encode("utf-8")
    atomic_write(target, data)


def _locked_review(operation):
    """One lock owner per mutation or delivery, including the final publication."""
    @wraps(operation)
    def locked(inv_root, target_id, *args, **kwargs):
        if not kwargs.get("strict", True) and kwargs.get("sign_key") is not None:
            raise ReviewError("Draft deliveries cannot be signed")
        case_dir = _safe_case_dir(inv_root, target_id)
        if not (case_dir / "erkg.sqlite3").is_file():
            raise ReviewNotFoundError(f"investigation not found: {target_id}")
        try:
            with file_lock(_decisions_path(case_dir)):
                expected = kwargs.get("expected_revision")
                if expected is not None:
                    current, _ = load_review_decisions(case_dir, strict=True)
                    if type(expected) is not int or expected != current["revision"]:
                        raise StaleSnapshotError("Review decisions changed. Reload the review.")
                return operation(inv_root, target_id, *args, **kwargs)
        except LockTimeout:
            raise StaleSnapshotError("Review is busy. Reload and retry.") from None

    return locked


def load_review_decisions(
    case_dir: Path, *, strict: bool = False
) -> tuple[dict[str, Any], Optional[str]]:
    """Load reporting-only review choices from ``<case_dir>/review_decisions.json``."""
    path = _decisions_path(case_dir)
    if not path.exists() and not path.is_symlink():
        return _default_decisions(), None
    if path.is_symlink() or not path.is_file():
        err = f"invalid_review_decisions: {REVIEW_DECISIONS_FILENAME} is not a regular file"
        if strict:
            raise ReviewDecisionsError(err)
        return _default_decisions(), err
    try:
        raw = json.loads(path.read_text(encoding="utf-8"))
        if not isinstance(raw, dict):
            raise ValueError("root must be a JSON object")
        audience_raw = raw.get("audience", "client_redacted")
        if audience_raw not in {"client_redacted", "internal_review"}:
            raise ValueError(f"unsupported audience {audience_raw!r}")
        profile = RedactionProfile.model_validate(raw.get("redaction_profile") or {})
        exclusions_raw = raw.get("exclusions") or {}
        if not isinstance(exclusions_raw, dict):
            raise ValueError("exclusions must be an object")
        exclusions: dict[str, dict[str, Any]] = {}
        for cid, entry in exclusions_raw.items():
            if not isinstance(entry, dict):
                raise ValueError(f"exclusion entry for {cid!r} must be an object")
            decision = ConflictExclusionDecision.model_validate({
                "contradiction_id": str(entry.get("contradiction_id") or cid),
                "reason": entry.get("reason", ""),
                "excluded_claim_ids": list(entry.get("excluded_claim_ids") or []),
                "recorded_at": str(entry.get("recorded_at") or ""),
                "basis": entry.get("basis") or "reporting_exclusion",
            })
            if decision.contradiction_id != str(cid):
                raise ValueError(f"exclusion key mismatch for {cid!r}")
            exclusions[decision.contradiction_id] = decision.model_dump(mode="json")
        approval_raw = raw.get("approval")
        approval: Optional[dict[str, Any]] = None
        if approval_raw is not None:
            if not isinstance(approval_raw, dict):
                raise ValueError("approval must be an object or null")
            fp = str(approval_raw.get("approved_snapshot_fingerprint") or "").strip()
            if not fp:
                raise ValueError("approval missing approved_snapshot_fingerprint")
            approval_profile = RedactionProfile.model_validate(
                approval_raw.get("redaction_profile") or profile.model_dump(mode="json")
            )
            approval = {
                "approved_snapshot_fingerprint": fp,
                "approved_at": str(approval_raw.get("approved_at") or ""),
                "audience": str(approval_raw.get("audience") or audience_raw),
                "redaction_profile": approval_profile.model_dump(mode="json"),
                "approved_components": (
                    dict(approval_raw.get("approved_components") or {})
                    if isinstance(approval_raw.get("approved_components"), dict)
                    else {}
                ),
            }
        revision = raw.get("revision", 0)
        if type(revision) is not int or revision < 0:
            raise ValueError("revision must be a non-negative integer")
        normalized = {
            "revision": revision,
            "version": str(raw.get("version") or REVIEW_DECISIONS_VERSION),
            "updated_at": str(raw.get("updated_at") or "") or None,
            "audience": audience_raw,
            "redaction_profile": profile.model_dump(mode="json"),
            "exclusions": exclusions,
            "approval": approval,
        }
        return normalized, None
    except (OSError, UnicodeDecodeError, ValueError, TypeError) as exc:
        err = f"invalid_review_decisions: {exc}"
        if strict:
            raise ReviewDecisionsError(err) from exc
        return _default_decisions(), err


def load_case_exclusions(case_dir: Path) -> Optional[list[dict[str, Any]]]:
    """Return active exclusion dicts for ``svc.report()``; ``None`` if absent/empty.

    Fails closed (raises ``ReviewDecisionsError``) if ``review_decisions.json``
    exists and is corrupt so previews never silently ignore intended exclusions.
    """
    decisions, _ = load_review_decisions(case_dir, strict=True)
    exclusions = decisions.get("exclusions") or {}
    if not exclusions:
        return None
    return [exclusions[key] for key in sorted(exclusions)]


# ════════════════════════════════════════════════════════════════════════
# Strictly read-only SQLite inspection (zero schema migrations / writes)
# ════════════════════════════════════════════════════════════════════════

def _open_ro_sqlite(db_path: Path) -> sqlite3.Connection:
    uri = f"{db_path.resolve().as_uri()}?mode=ro"
    conn = sqlite3.connect(uri, uri=True, timeout=5.0)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA query_only = ON;")
    conn.execute("PRAGMA trusted_schema = OFF;")
    return conn


def _table_exists(conn: sqlite3.Connection, table: str) -> bool:
    return (
        conn.execute(
            "SELECT 1 FROM sqlite_master WHERE type='table' AND name=?",
            (table,),
        ).fetchone()
        is not None
    )


def _table_cols(conn: sqlite3.Connection, table: str) -> set[str]:
    if not _table_exists(conn, table):
        return set()
    return {str(r[1]) for r in conn.execute(f"PRAGMA table_info({table})").fetchall()}  # nosec B608 - fixed literals


def _json_loads_safe(raw: Any, default: Any) -> Any:
    if raw is None or raw == "":
        return default
    try:
        return json.loads(raw)
    except (ValueError, TypeError):
        return default


def _load_case_data_ro(case_dir: Path, target_id: str) -> dict[str, Any]:
    """Read one case strictly read-only without invoking ERKGStore schema migration."""
    db_path = case_dir / "erkg.sqlite3"
    if not db_path.exists():
        raise FileNotFoundError(f"missing erkg.sqlite3 for {target_id}")
    if db_path.is_symlink() or not db_path.is_file():
        raise sqlite3.DatabaseError(f"invalid erkg.sqlite3 for {target_id}")

    conn = _open_ro_sqlite(db_path)
    try:
        integrity_issues: list[str] = []
        if not _table_exists(conn, "investigations"):
            return {"missing_investigation": True, "integrity_issues": ["missing_investigations_table"]}
        inv_cols = _table_cols(conn, "investigations")
        inv_row = conn.execute(
            "SELECT * FROM investigations WHERE target_id=?",
            (target_id,),
        ).fetchone()
        if inv_row is None:
            return {"missing_investigation": True, "integrity_issues": [f"missing_investigation_row:{target_id}"]}

        title = str(inv_row["title"] or "").strip() if "title" in inv_cols else ""
        config_data = _json_loads_safe(inv_row["config_json"] if "config_json" in inv_cols else "{}", {})
        if not isinstance(config_data, dict):
            config_data = {}
        objectives_raw = _json_loads_safe(
            inv_row["objectives_json"] if "objectives_json" in inv_cols else "[]",
            [],
        )
        run_status = str(inv_row["status"] if "status" in inv_cols else "unknown") or "unknown"
        stop_reason = (inv_row["stop_reason"] if "stop_reason" in inv_cols else None)
        created_at = str(inv_row["created_at"] if "created_at" in inv_cols else "") or ""
        updated_at = str(inv_row["updated_at"] if "updated_at" in inv_cols else "") or ""

        entities: list[Entity] = []
        if _table_exists(conn, "entities"):
            for r in conn.execute("SELECT * FROM entities WHERE investigation_id=?", (target_id,)).fetchall():
                entities.append(Entity(
                    entity_id=str(r["entity_id"]),
                    investigation_id=str(r["investigation_id"]),
                    type=EntityType.coerce(r["type"]),
                    canonical_value=str(r["canonical_value"]),
                    display_value=str(r["display_value"]),
                    aliases=list(_json_loads_safe(r["aliases_json"], [])),
                    raw_values=list(_json_loads_safe(r["raw_values_json"], [])),
                    first_seen=str(r["first_seen"]),
                    last_seen=str(r["last_seen"]),
                    created_by_artifact=r["created_by_artifact"],
                    metadata=dict(_json_loads_safe(r["metadata_json"], {})),
                ))

        artifacts: list[EvidenceArtifact] = []
        if _table_exists(conn, "artifacts"):
            for r in conn.execute("SELECT * FROM artifacts WHERE investigation_id=?", (target_id,)).fetchall():
                artifacts.append(EvidenceArtifact(
                    artifact_id=str(r["artifact_id"]),
                    investigation_id=str(r["investigation_id"]),
                    source_tool=str(r["source_tool"]),
                    invocation_params_hash=str(r["invocation_params_hash"]),
                    timestamp_utc=str(r["timestamp_utc"]),
                    raw_evidence_snippet=str(r["raw_evidence_snippet"] or ""),
                    raw_output_sha256=str(r["raw_output_sha256"]),
                    parser_version=str(r["parser_version"]),
                    epistemic_status=EpistemicStatus(str(r["epistemic_status"])),
                    confidence=float(r["confidence"]),
                    raw_output_path=r["raw_output_path"],
                    stdout_bytes=int(r["stdout_bytes"] or 0),
                    truncated=bool(r["truncated"]),
                ))

        claims_raw = (
            conn.execute("SELECT * FROM claims WHERE investigation_id=?", (target_id,)).fetchall()
            if _table_exists(conn, "claims")
            else []
        )
        sources_by_claim: dict[str, list[ClaimSource]] = {}
        artifact_ids_by_claim: dict[str, list[str]] = {}
        ca_cols = _table_cols(conn, "claim_artifacts")
        if claims_raw and ca_cols:
            claim_ids = [str(r["claim_id"]) for r in claims_raw]
            has_upstream = "upstream_origin" in ca_cols
            for idx in range(0, len(claim_ids), 500):
                chunk = claim_ids[idx: idx + 500]
                placeholders = ",".join("?" for _ in chunk)
                rows = conn.execute(
                    f"SELECT * FROM claim_artifacts WHERE claim_id IN ({placeholders})",  # nosec B608 - '?' only
                    chunk,
                ).fetchall()
                for r in rows:
                    cid = str(r["claim_id"])
                    aid = str(r["artifact_id"] or "")
                    tool = str(r["source_tool"] or "")
                    upstream = str(r["upstream_origin"] or "") if has_upstream else ""
                    rel, rel_basis = reliability_for_tool_with_basis(tool)
                    sources_by_claim.setdefault(cid, []).append(ClaimSource(
                        source_tool=tool,
                        upstream_origin=upstream,
                        reliability=rel,
                        reliability_basis=rel_basis,
                        artifact_id=aid,
                        direct=bool(r["direct"]),
                        snippet=str(r["snippet"] or ""),
                    ))
                    if aid:
                        artifact_ids_by_claim.setdefault(cid, []).append(aid)

        # Keep raw claim tuples so corrupted/non-hypothesis missing-citation rows
        # surface as check_case instead of raising Pydantic ValidationError.
        claims: list[dict[str, Any]] = []
        for r in claims_raw:
            cid = str(r["claim_id"])
            status_val = str(r["status"])
            obj_lit = _json_loads_safe(r["object_literal"], r["object_literal"]) if r["object_literal"] is not None else None
            aids = list(artifact_ids_by_claim.get(cid, []))
            if not aids and status_val != EpistemicStatus.HYPOTHESIS.value:
                integrity_issues.append(f"claim_missing_citations:{cid}")
            claims.append({
                "claim_id": cid,
                "subject_id": str(r["subject_id"]),
                "predicate": str(r["predicate"]),
                "object_id": r["object_id"],
                "object_literal": obj_lit,
                "status": status_val,
                "confidence": float(r["confidence"]),
                "artifact_ids": aids,
                "independent_sources": list(_json_loads_safe(r["independent_sources_json"], [])),
                "first_seen": str(r["first_seen"]),
                "updated_at": str(r["updated_at"]),
                "direct": bool(r["direct"]),
            })

        contradictions: list[Contradiction] = []
        c_cols = _table_cols(conn, "contradictions")
        if c_cols:
            has_win = "winning_claim_id" in c_cols
            has_note = "resolution_note" in c_cols
            has_res_at = "resolved_at" in c_cols
            for r in conn.execute("SELECT * FROM contradictions WHERE investigation_id=?", (target_id,)).fetchall():
                contradictions.append(Contradiction(
                    contradiction_id=str(r["contradiction_id"]),
                    investigation_id=str(r["investigation_id"]),
                    subject_id=str(r["subject_id"]),
                    predicate=str(r["predicate"]),
                    claim_a=str(r["claim_a"]),
                    claim_b=str(r["claim_b"]),
                    created_at=str(r["created_at"]),
                    resolved=bool(r["resolved"]),
                    winning_claim_id=(r["winning_claim_id"] if has_win else None),
                    resolution_note=(str(r["resolution_note"] or "") if has_note else ""),
                    resolved_at=(r["resolved_at"] if has_res_at else None),
                ))

        hypotheses_rows: list[dict[str, Any]] = []
        if _table_exists(conn, "hypotheses"):
            for r in conn.execute("SELECT * FROM hypotheses WHERE investigation_id=?", (target_id,)).fetchall():
                hypotheses_rows.append({
                    "hypothesis_id": str(r["hypothesis_id"]),
                    "type": str(r["hypothesis_type"]),
                    "status": str(r["status"]),
                    "question": str(r["question"]),
                    "target_entity_id": r["target_entity_id"],
                    "closing_note": str(r["closing_note"] or ""),
                })

        ledger_rows: list[dict[str, Any]] = []
        if _table_exists(conn, "execution_ledger"):
            for r in conn.execute("SELECT * FROM execution_ledger WHERE investigation_id=?", (target_id,)).fetchall():
                ledger_rows.append({
                    "tool_id": str(r["tool_id"]),
                    "entity_id": str(r["entity_id"]),
                    "param_hash": str(r["param_hash"]),
                    "status": str(r["status"]),
                    "error_code": r["error_code"],
                    "artifact_id": r["artifact_id"],
                })

        ai_insights_rows: list[dict[str, Any]] = []
        if _table_exists(conn, "ai_insights"):
            for r in conn.execute("SELECT * FROM ai_insights WHERE investigation_id=?", (target_id,)).fetchall():
                ai_insights_rows.append({
                    "insight_id": str(r["insight_id"]),
                    "summary": str(r["summary"] or ""),
                    "cited_artifact_ids": list(_json_loads_safe(r["cited_artifact_ids_json"], [])),
                    "epistemic_provenance": str(r["epistemic_provenance"] or "AI_INFERRED"),
                })

        audit_event_count = 0
        if _table_exists(conn, "policy_audit_log"):
            row = conn.execute(
                "SELECT COUNT(*) FROM policy_audit_log WHERE investigation_id=?",
                (target_id,),
            ).fetchone()
            audit_event_count = int(row[0]) if row else 0

        return {
            "missing_investigation": False,
            "integrity_issues": integrity_issues,
            "target_id": target_id,
            "title": title,
            "run_status": run_status,
            "stop_reason": stop_reason,
            "created_at": created_at,
            "updated_at": updated_at,
            "config": config_data,
            "objectives": objectives_raw if isinstance(objectives_raw, list) else [],
            "entities": entities,
            "artifacts": artifacts,
            "claims": claims,
            "sources_by_claim": sources_by_claim,
            "contradictions": contradictions,
            "hypotheses": hypotheses_rows,
            "ledger": ledger_rows,
            "ai_insights": ai_insights_rows,
            "audit_event_count": audit_event_count,
        }
    finally:
        conn.close()


# ════════════════════════════════════════════════════════════════════════
# Artifact path containment & byte-identity verification
# ════════════════════════════════════════════════════════════════════════

def _has_symlink_component(base: Path, rel: Path) -> bool:
    current = base
    for part in rel.parts:
        current = current / part
        if current.is_symlink():
            return True
    return False


def _resolve_contained_relpath(raw_path: str, base_dir: Path) -> Optional[Path]:
    """Return case-relative ``Path`` if ``raw_path`` stays strictly inside ``base_dir``.

    Rejects traversal, escaping symlinks, and DB/control files.
    """
    text = str(raw_path or "").strip()
    if not text or "\x00" in text:
        return None
    base_resolved = base_dir.resolve()
    p = Path(text)
    if p.is_absolute():
        try:
            # First lexical containment check against resolved base_dir and raw base_dir
            # to catch symlink escapes via resolved targets.
            resolved = p.resolve()
            rel = resolved.relative_to(base_resolved)
        except ValueError:
            return None
        try:
            raw_rel = p.relative_to(base_resolved)
            if _has_symlink_component(base_resolved, raw_rel):
                return None
        except ValueError:
            # p used an un-normalized alias (e.g. Windows short path or non-resolved parent):
            # require the resolved path still has no symlink inside base_resolved.
            if p.is_symlink():
                return None
    else:
        if any(part == ".." for part in p.parts):
            return None
        candidate = base_resolved / p
        if _has_symlink_component(base_resolved, p):
            return None
        try:
            resolved = candidate.resolve()
            rel = resolved.relative_to(base_resolved)
        except ValueError:
            return None

    if not rel.parts:
        return None
    leaf_low = rel.name.lower()
    if rel.as_posix().lower() in _CONTROL_FILES or leaf_low in _CONTROL_FILES:
        return None
    if leaf_low in _SECRET_KEY_NAMES or rel.suffix.lower() in _SECRET_KEY_EXTENSIONS:
        return None
    return rel


def _classify_transformation(
    art: EvidenceArtifact, media_linked_artifact_ids: set[str]
) -> TransformationKind:
    snippet = art.raw_evidence_snippet or ""
    if any(marker in snippet for marker in _REDACT_MARKERS):
        return "redacted"
    if art.truncated:
        return "truncated"
    if art.source_tool == "media_forensics" or art.artifact_id in media_linked_artifact_ids:
        return "media_linked"
    return "none"


def _project_artifact(
    art: EvidenceArtifact,
    case_dir: Path,
    media_linked_artifact_ids: set[str],
    *,
    path_remap_root: Optional[Path] = None,
) -> ArtifactIdentityProjection:
    transformation = _classify_transformation(art, media_linked_artifact_ids)
    recorded_sha = str(art.raw_output_sha256 or "").strip().lower()
    recorded_bytes = int(art.stdout_bytes or 0)
    raw_path = art.raw_output_path

    if raw_path is None or not str(raw_path).strip():
        return ArtifactIdentityProjection(
            artifact_id=art.artifact_id,
            source_tool=art.source_tool,
            raw_output_path=None,
            recorded_sha256=recorded_sha,
            recorded_bytes=recorded_bytes,
            actual_sha256=None,
            actual_bytes=None,
            availability="metadata_only",
            transformation=transformation,
            byte_match=False,
        )

    containment_base = path_remap_root if path_remap_root is not None else case_dir
    rel = _resolve_contained_relpath(str(raw_path), containment_base)
    if rel is None:
        return ArtifactIdentityProjection(
            artifact_id=art.artifact_id,
            source_tool=art.source_tool,
            raw_output_path=str(raw_path),
            recorded_sha256=recorded_sha,
            recorded_bytes=recorded_bytes,
            actual_sha256=None,
            actual_bytes=None,
            availability="path_outside_case",
            transformation=transformation,
            byte_match=False,
        )

    rel_posix = rel.as_posix()
    # Read strictly from case_dir (staged_case when path_remap_root is live_case_dir).
    target_root = case_dir.resolve()
    if _has_symlink_component(target_root, rel):
        return ArtifactIdentityProjection(
            artifact_id=art.artifact_id,
            source_tool=art.source_tool,
            raw_output_path=rel_posix,
            recorded_sha256=recorded_sha,
            recorded_bytes=recorded_bytes,
            actual_sha256=None,
            actual_bytes=None,
            availability="path_outside_case",
            transformation=transformation,
            byte_match=False,
        )
    target_file = target_root / rel
    if not target_file.exists() or not target_file.is_file():
        return ArtifactIdentityProjection(
            artifact_id=art.artifact_id,
            source_tool=art.source_tool,
            raw_output_path=rel_posix,
            recorded_sha256=recorded_sha,
            recorded_bytes=recorded_bytes,
            actual_sha256=None,
            actual_bytes=None,
            availability="missing_file",
            transformation=transformation,
            byte_match=False,
        )

    try:
        with target_file.open("rb") as fh:
            actual_sha = hashlib.file_digest(fh, "sha256").hexdigest().lower()
            actual_bytes = int(os.fstat(fh.fileno()).st_size)
    except OSError:
        return ArtifactIdentityProjection(
            artifact_id=art.artifact_id,
            source_tool=art.source_tool,
            raw_output_path=rel_posix,
            recorded_sha256=recorded_sha,
            recorded_bytes=recorded_bytes,
            actual_sha256=None,
            actual_bytes=None,
            availability="missing_file",
            transformation=transformation,
            byte_match=False,
        )

    exact = (actual_sha == recorded_sha and actual_bytes == recorded_bytes)
    return ArtifactIdentityProjection(
        artifact_id=art.artifact_id,
        source_tool=art.source_tool,
        raw_output_path=rel_posix,
        recorded_sha256=recorded_sha,
        recorded_bytes=recorded_bytes,
        actual_sha256=actual_sha,
        actual_bytes=actual_bytes,
        availability="exact_match" if exact else "changed_bytes",
        transformation=transformation,
        byte_match=exact,
    )


def _missing_artifact_stub(artifact_id: str) -> ArtifactIdentityProjection:
    return ArtifactIdentityProjection(
        artifact_id=artifact_id,
        source_tool="unknown",
        raw_output_path=None,
        recorded_sha256="",
        recorded_bytes=0,
        actual_sha256=None,
        actual_bytes=None,
        availability="missing_file",
        transformation="none",
        byte_match=False,
    )


# ════════════════════════════════════════════════════════════════════════
# Snapshot computation & review state precedence
# ════════════════════════════════════════════════════════════════════════

def _claim_object_display(claim: dict[str, Any], entity_index: dict[str, Entity]) -> str:
    obj_id = claim.get("object_id")
    if obj_id is not None:
        ent = entity_index.get(obj_id)
        if ent is not None:
            return f"{ent.type.value}:{ent.canonical_value}"
        return str(obj_id)
    return json.dumps(claim.get("object_literal"), sort_keys=True, default=str)


def _sanitize_scope_for_hash(config: dict[str, Any]) -> dict[str, Any]:
    scope = dict(config.get("scope") or {})
    if scope.get("proxy_url"):
        scope["proxy_url"] = scrub_proxy_credentials(str(scope["proxy_url"]))
    return scope


def _compute_stale_reasons(
    approved_components: dict[str, Any],
    current_components: dict[str, Any],
) -> list[str]:
    if not approved_components:
        return ["approval predates component digests; re-approval required"]
    labels = (
        ("entities_hash", "entities changed since approval"),
        ("claims_hash", "included claims or citations changed since approval"),
        ("artifacts_hash", "artifact bytes or availability changed since approval"),
        ("conflicts_hash", "conflict dispositions changed since approval"),
        ("context_hash", "case run context or scope changed since approval"),
        ("exclusions_hash", "conflict exclusions or reasons changed since approval"),
        ("reporting_profile_hash", "audience or redaction profile changed since approval"),
        ("assessment_policy_version", "assessment policy version changed since approval"),
    )
    reasons = [
        label
        for key, label in labels
        if approved_components.get(key) != current_components.get(key)
    ]
    return reasons or ["review selection changed since approval"]


def _last_meaningful_update(data: dict[str, Any], decisions: dict[str, Any]) -> Optional[str]:
    candidates: list[str] = []
    inv_ts = data.get("updated_at") or data.get("created_at") or ""
    if inv_ts:
        candidates.append(str(inv_ts))
    for c in data.get("claims") or []:
        if c.get("updated_at"):
            candidates.append(str(c["updated_at"]))
    for con in data.get("contradictions") or []:
        if con.resolved_at:
            candidates.append(str(con.resolved_at))
    if decisions.get("updated_at"):
        candidates.append(str(decisions["updated_at"]))
    return max(candidates) if candidates else None


def _compute_review_snapshot(
    case_dir: Path,
    target_id: str,
    *,
    audience_override: Optional[Audience] = None,
    redaction_override: Optional[RedactionProfile] = None,
    include_claim_details: bool = True,
    path_remap_root: Optional[Path] = None,
) -> tuple[ReviewSnapshot, list[ClaimReviewDetail], CaseSummaryProjection]:
    """Compute exact ReviewSnapshot, optional ClaimReviewDetail list, and CaseSummaryProjection."""
    generated_at = utc_now()
    decisions, decisions_err = load_review_decisions(case_dir, strict=False)
    audience: Audience = audience_override or decisions["audience"]  # type: ignore[assignment]
    profile = redaction_override or RedactionProfile.model_validate(decisions["redaction_profile"])
    from hub.receipt import inspect_latest_receipt_ref

    try:
        data = _load_case_data_ro(case_dir, target_id)
    except (FileNotFoundError, sqlite3.Error, OSError, ValueError) as exc:
        err = f"{type(exc).__name__}: {exc}"
        empty_fp = _sha256_canonical({"target_id": target_id, "error": err})
        issues = [f"unreadable_database: {err}"]
        if decisions_err:
            issues.append(decisions_err)
        receipt_ref, receipt_ref_status, receipt_ref_warning = inspect_latest_receipt_ref(
            case_dir,
            current_snapshot_fingerprint=None,
        )
        early_limitations = ["Case database could not be opened read-only."]
        if receipt_ref_status == "corrupt":
            early_limitations.append(
                "Latest delivery receipt reference (latest_receipt_ref.json) is corrupted or unreadable; issue a new signed delivery to regenerate it."
            )
        snap = ReviewSnapshot(
            target_id=target_id,
            case_revision_fingerprint=empty_fp,
            snapshot_fingerprint=empty_fp,
            generated_at=generated_at,
            run_status="unknown",
            review_state="check_case",
            integrity_issues=issues,
            audience=audience,
            redaction_profile=profile,
            report_affecting_content_hash=empty_fp,
            limitations=early_limitations,
            approved=False,
            latest_receipt_ref=receipt_ref,
            latest_receipt_ref_status=receipt_ref_status,
            latest_receipt_ref_warning=receipt_ref_warning,
        )
        summary = CaseSummaryProjection(
            target_id=target_id,
            display_title=f"Case {target_id}",
            last_meaningful_update=decisions.get("updated_at"),
            run_status="unknown",
            review_state="check_case",
            next_action=_NEXT_ACTIONS["check_case"],
            latest_receipt_ref=receipt_ref,
            latest_receipt_ref_status=receipt_ref_status,
            latest_receipt_ref_warning=receipt_ref_warning,
            error_detail=err,
        )
        return snap, [], summary

    integrity_issues: list[str] = list(data.get("integrity_issues") or [])
    if decisions_err:
        integrity_issues.append(decisions_err)
    if data.get("missing_investigation"):
        err = "; ".join(integrity_issues) or "missing investigation row"
        empty_fp = _sha256_canonical({"target_id": target_id, "error": err})
        receipt_ref, receipt_ref_status, receipt_ref_warning = inspect_latest_receipt_ref(
            case_dir,
            current_snapshot_fingerprint=None,
        )
        early_limitations = ["Investigation metadata row is missing from erkg.sqlite3."]
        if receipt_ref_status == "corrupt":
            early_limitations.append(
                "Latest delivery receipt reference (latest_receipt_ref.json) is corrupted or unreadable; issue a new signed delivery to regenerate it."
            )
        snap = ReviewSnapshot(
            target_id=target_id,
            case_revision_fingerprint=empty_fp,
            snapshot_fingerprint=empty_fp,
            generated_at=generated_at,
            run_status="unknown",
            review_state="check_case",
            integrity_issues=integrity_issues,
            audience=audience,
            redaction_profile=profile,
            report_affecting_content_hash=empty_fp,
            limitations=early_limitations,
            approved=False,
            latest_receipt_ref=receipt_ref,
            latest_receipt_ref_status=receipt_ref_status,
            latest_receipt_ref_warning=receipt_ref_warning,
        )
        summary = CaseSummaryProjection(
            target_id=target_id,
            display_title=f"Case {target_id}",
            last_meaningful_update=decisions.get("updated_at"),
            run_status="unknown",
            review_state="check_case",
            next_action=_NEXT_ACTIONS["check_case"],
            latest_receipt_ref=receipt_ref,
            latest_receipt_ref_status=receipt_ref_status,
            latest_receipt_ref_warning=receipt_ref_warning,
            error_detail=err,
        )
        return snap, [], summary

    entities: list[Entity] = data["entities"]
    entity_index = {e.entity_id: e for e in entities}
    artifacts: list[EvidenceArtifact] = data["artifacts"]
    claims: list[dict[str, Any]] = data["claims"]
    sources_by_claim: dict[str, list[ClaimSource]] = data["sources_by_claim"]
    contradictions: list[Contradiction] = data["contradictions"]
    run_status = str(data["run_status"] or "unknown")

    media_linked_artifact_ids = {
        str(e.created_by_artifact)
        for e in entities
        if e.created_by_artifact
        and ((e.metadata or {}).get("media_asset") or (e.metadata or {}).get("media_file"))
    }
    artifact_proj_map: dict[str, ArtifactIdentityProjection] = {}
    for art in sorted(artifacts, key=lambda a: a.artifact_id):
        proj = _project_artifact(
            art,
            case_dir,
            media_linked_artifact_ids,
            path_remap_root=path_remap_root,
        )
        artifact_proj_map[art.artifact_id] = proj
        if proj.availability in {"missing_file", "changed_bytes", "path_outside_case"}:
            integrity_issues.append(f"artifact_{proj.availability}:{art.artifact_id}")

    # Referential checks (orphan claim endpoints + missing artifact rows).
    missing_art_stubs: dict[str, ArtifactIdentityProjection] = {}
    for cl in claims:
        cid = cl["claim_id"]
        if cl["subject_id"] not in entity_index:
            integrity_issues.append(f"orphan_claim_subject:{cid}")
        if cl["object_id"] is not None and cl["object_id"] not in entity_index:
            integrity_issues.append(f"orphan_claim_object:{cid}")
        for aid in cl["artifact_ids"]:
            if aid not in artifact_proj_map:
                integrity_issues.append(f"missing_artifact_row:{cid}:{aid}")
                missing_art_stubs.setdefault(aid, _missing_artifact_stub(aid))

    integrity_issues = sorted(set(integrity_issues))
    all_artifact_refs = sorted(
        [*artifact_proj_map.values(), *missing_art_stubs.values()],
        key=lambda a: a.artifact_id,
    )

    # Contradictions & reporting exclusions (keep both sides intact in ERKG).
    raw_exclusions: dict[str, dict[str, Any]] = decisions.get("exclusions") or {}
    contradiction_by_id = {c.contradiction_id: c for c in contradictions}
    excluded_conflicts: list[ConflictExclusionDecision] = []
    active_excluded_claim_reasons: dict[str, str] = {}
    unresolved_claim_conflict: dict[str, str] = {}
    stale_exclusion_ids: list[str] = []

    for con in sorted(contradictions, key=lambda c: c.contradiction_id):
        if not con.resolved:
            unresolved_claim_conflict[con.claim_a] = con.contradiction_id
            unresolved_claim_conflict[con.claim_b] = con.contradiction_id

    for cid in sorted(raw_exclusions):
        entry = raw_exclusions[cid]
        con = contradiction_by_id.get(cid)
        if con is not None:
            decision = ConflictExclusionDecision(
                contradiction_id=cid,
                reason=entry["reason"],
                excluded_claim_ids=sorted([con.claim_a, con.claim_b]),
                recorded_at=entry["recorded_at"],
                basis="reporting_exclusion",
            )
            excluded_conflicts.append(decision)
            if not con.resolved:
                for claim_id in decision.excluded_claim_ids:
                    active_excluded_claim_reasons[claim_id] = decision.reason
            else:
                stale_exclusion_ids.append(cid)
        else:
            decision = ConflictExclusionDecision.model_validate(entry)
            excluded_conflicts.append(decision)
            stale_exclusion_ids.append(cid)

    excluded_map = {d.contradiction_id: d for d in excluded_conflicts}
    conflict_dispositions = [
        {
            "contradiction_id": con.contradiction_id,
            "claim_a": con.claim_a,
            "claim_b": con.claim_b,
            "resolved": bool(con.resolved),
            "winning_claim_id": con.winning_claim_id,
            "resolution_note": con.resolution_note,
            "excluded": con.contradiction_id in excluded_map,
            "exclusion_reason": excluded_map[con.contradiction_id].reason if con.contradiction_id in excluded_map else "",
        }
        for con in sorted(contradictions, key=lambda c: c.contradiction_id)
    ]

    # Per-claim revision fingerprints & optional ClaimReviewDetail list.
    claim_rev_map: dict[str, str] = {}
    included_claim_revisions: dict[str, str] = {}
    internal_excluded_count = 0
    excluded_conflict_claim_count = 0
    unresolved_conflict_claim_count = 0
    legacy_assessment_count = 0
    claim_details: list[ClaimReviewDetail] = []

    for cl in sorted(claims, key=lambda c: c["claim_id"]):
        cid = cl["claim_id"]
        subj_ent = entity_index.get(cl["subject_id"])
        subject_label = (
            f"{subj_ent.type.value}:{subj_ent.display_value or subj_ent.canonical_value}"
            if subj_ent is not None
            else cl["subject_id"]
        )
        obj_display = _claim_object_display(cl, entity_index)
        sources_list = sources_by_claim.get(cid, [])
        sorted_sources = sorted(
            (
                {
                    "source_tool": s.source_tool,
                    "upstream_origin": s.upstream_origin,
                    "artifact_id": s.artifact_id,
                    "direct": bool(s.direct),
                    "snippet": s.snippet,
                }
                for s in sources_list
            ),
            key=lambda x: (x["source_tool"], x["upstream_origin"], x["artifact_id"], int(x["direct"]), x["snippet"]),
        )
        rev_fp = _sha256_canonical({
            "claim_id": cid,
            "subject_id": cl["subject_id"],
            "subject_label": subject_label,
            "predicate": cl["predicate"],
            "object_id": cl["object_id"],
            "object_literal": cl["object_literal"],
            "status": cl["status"],
            "confidence": round(float(cl["confidence"]), 3),
            "direct": bool(cl["direct"]),
            "artifact_ids": sorted(cl["artifact_ids"]),
            "sources": sorted_sources,
        })
        claim_rev_map[cid] = rev_fp

        is_visible = is_visible_finding_claim(cl["predicate"])
        excl_conflict_reason = active_excluded_claim_reasons.get(cid, "")
        open_con_id = unresolved_claim_conflict.get(cid)
        if not is_visible:
            internal_excluded_count += 1
            excluded_from_report = True
            exclusion_reason = "internal_predicate"
        elif excl_conflict_reason:
            excluded_conflict_claim_count += 1
            excluded_from_report = True
            exclusion_reason = f"reporting_exclusion: {excl_conflict_reason}"
        else:
            excluded_from_report = False
            exclusion_reason = ""
            included_claim_revisions[cid] = rev_fp
            if open_con_id is not None:
                unresolved_conflict_claim_count += 1

        stored_status = cl["status"]
        stored_conf = round(float(cl["confidence"]), 3)
        explanation = confidence_explanation(
            sources_list,
            contradicted=(stored_status == EpistemicStatus.CONTRADICTED.value),
            hypothesis=(stored_status == EpistemicStatus.HYPOTHESIS.value),
            hypothesis_confidence=float(cl["confidence"]),
            collection_failure=(stored_status == EpistemicStatus.COLLECTION_FAILURE.value),
        )
        has_unknown_prov = has_unknown_collector_provenance(sources_list)
        differs = (
            explanation["status"] != stored_status
            or round(float(explanation["confidence"]), 3) != stored_conf
        )
        is_legacy = bool(differs or has_unknown_prov)
        if is_legacy:
            legacy_assessment_count += 1

        if include_claim_details:
            indep_origins = list(explanation.get("independent_sources") or [])
            contributing = [
                {
                    "source_tool": s.source_tool,
                    "upstream_origin": s.upstream_origin,
                    "canonical_origin": canonical_upstream(s),
                    "artifact_id": s.artifact_id,
                    "reliability": round(float(s.reliability), 3),
                    "reliability_basis": s.reliability_basis or "unknown",
                    "direct": bool(s.direct),
                    "directness_basis": s.directness_basis or "unknown",
                    "snippet": (s.snippet or "")[:500],
                    "observed_at": s.observed_at,
                }
                for s in sorted(
                    sources_list,
                    key=lambda x: (x.artifact_id, x.source_tool, x.upstream_origin),
                )
            ]
            art_refs = [
                artifact_proj_map.get(aid) or missing_art_stubs.get(aid) or _missing_artifact_stub(aid)
                for aid in cl["artifact_ids"]
            ]
            # Validate unique origin count matches confidence engine semantics.
            _ = unique_sources(sources_list)
            claim_details.append(ClaimReviewDetail(
                claim_id=cid,
                subject_id=cl["subject_id"],
                subject_label=subject_label,
                predicate=cl["predicate"],
                object_id=cl["object_id"],
                object_literal=cl["object_literal"],
                object_display=obj_display,
                status=stored_status,
                confidence=stored_conf,
                canonical_origin_count=len(indep_origins),
                independent_origins=indep_origins,
                contributing_records=contributing,
                artifact_refs=art_refs,
                direct=bool(cl["direct"]),
                unresolved_conflict_id=open_con_id,
                excluded_from_report=excluded_from_report,
                exclusion_reason=exclusion_reason,
                assessment_policy_version=ASSESSMENT_POLICY_VERSION,
                legacy_assessment=is_legacy,
                assessment_explanation=explanation,
            ))

    # Component hashes (workstation-path-, title-, and timestamp-independent).
    entities_hash = _sha256_canonical([
        {
            "entity_id": e.entity_id,
            "type": e.type.value,
            "canonical_value": e.canonical_value,
            "display_value": e.display_value,
            "aliases": list(e.aliases),
            "metadata": e.metadata,
        }
        for e in sorted(entities, key=lambda x: x.entity_id)
    ])
    claims_hash = _sha256_canonical(claim_rev_map)
    artifacts_hash = _sha256_canonical([
        {
            "artifact_id": a.artifact_id,
            "source_tool": a.source_tool,
            "recorded_sha256": a.recorded_sha256,
            "recorded_bytes": a.recorded_bytes,
            "actual_sha256": a.actual_sha256,
            "actual_bytes": a.actual_bytes,
            "availability": a.availability,
            "transformation": a.transformation,
            "rel_path_or_basename": a.raw_output_path,
        }
        for a in all_artifact_refs
    ])
    conflicts_hash = _sha256_canonical([
        {
            "contradiction_id": con.contradiction_id,
            "subject_id": con.subject_id,
            "predicate": con.predicate,
            "claim_a": con.claim_a,
            "claim_b": con.claim_b,
            "resolved": bool(con.resolved),
            "winning_claim_id": con.winning_claim_id,
            "resolution_note": con.resolution_note,
        }
        for con in sorted(contradictions, key=lambda c: c.contradiction_id)
    ])
    context_hash = _sha256_canonical({
        "run_status": run_status,
        "stop_reason": data.get("stop_reason"),
        "objectives": data.get("objectives") or [],
        "hypotheses": sorted(
            data.get("hypotheses") or [],
            key=lambda h: str(h.get("hypothesis_id") or ""),
        ),
        "ledger": sorted(
            data.get("ledger") or [],
            key=lambda entry: (str(entry.get("tool_id")), str(entry.get("entity_id")), str(entry.get("param_hash"))),
        ),
        "ai_insights": sorted(
            data.get("ai_insights") or [],
            key=lambda i: str(i.get("insight_id") or ""),
        ),
        "scope": _sanitize_scope_for_hash(data.get("config") or {}),
    })
    case_revision_fingerprint = _sha256_canonical({
        "v": "review-case-rev/1",
        "target_id": target_id,
        "entities_hash": entities_hash,
        "claims_hash": claims_hash,
        "artifacts_hash": artifacts_hash,
        "conflicts_hash": conflicts_hash,
        "context_hash": context_hash,
    })
    exclusions_hash = _sha256_canonical([
        {
            "contradiction_id": d.contradiction_id,
            "claim_ids": d.excluded_claim_ids,
            "reason": d.reason,
        }
        for d in excluded_conflicts
    ])
    reporting_profile_hash = _sha256_canonical({
        "audience": audience,
        "redaction_profile": profile.model_dump(mode="json"),
    })
    report_affecting_content_hash = _sha256_canonical({
        "v": "report-content/1",
        "case_revision_fingerprint": case_revision_fingerprint,
        "exclusions_hash": exclusions_hash,
        "reporting_profile_hash": reporting_profile_hash,
        "assessment_policy_version": ASSESSMENT_POLICY_VERSION,
    })
    snapshot_fingerprint = _sha256_canonical({
        "v": "review-snapshot/2",
        "case_revision_fingerprint": case_revision_fingerprint,
        "included_claim_revisions": included_claim_revisions,
        "exclusions_hash": exclusions_hash,
        "reporting_profile_hash": reporting_profile_hash,
        "assessment_policy_version": ASSESSMENT_POLICY_VERSION,
        "integrity_issues": integrity_issues,
    })

    # Limitations (deterministic, honest caveats).
    limitations: list[str] = []
    meta_only_n = sum(1 for a in all_artifact_refs if a.availability == "metadata_only")
    if meta_only_n:
        limitations.append(f"{meta_only_n} artifact(s) are metadata-only (no raw file path recorded for byte check).")
    truncated_n = sum(1 for a in all_artifact_refs if a.transformation == "truncated")
    if truncated_n:
        limitations.append(f"{truncated_n} artifact(s) were truncated during collection.")
    media_linked_n = sum(1 for a in all_artifact_refs if a.transformation == "media_linked")
    if media_linked_n:
        limitations.append(
            f"{media_linked_n} media-linked artifact(s) hash their JSON metadata description, not companion image bytes."
        )
    if legacy_assessment_count:
        limitations.append(
            f"{legacy_assessment_count} claim(s) carry legacy or unknown reliability/directness provenance."
        )
    open_non_excluded = [
        con for con in contradictions
        if not con.resolved and con.contradiction_id not in excluded_map
    ]
    if run_status == "active" and open_non_excluded:
        limitations.append(f"{len(open_non_excluded)} unresolved contradiction(s) open while run is active.")
    if run_status in {"terminated", "failed"}:
        limitations.append(f"Run ended with status '{run_status}'; collection coverage may be incomplete.")
    active_excl_n = sum(
        1 for d in excluded_conflicts
        if d.contradiction_id in contradiction_by_id and not contradiction_by_id[d.contradiction_id].resolved
    )
    if active_excl_n:
        limitations.append(
            f"{active_excl_n} unresolved disagreement(s) excluded from active report findings as a reporting choice (does not establish truth)."
        )
    for sid in stale_exclusion_ids:
        limitations.append(
            f"Excluded disagreement {sid} is already resolved or no longer present; review and clear stale exclusion."
        )
    if int(data.get("audit_event_count") or 0) == 0:
        limitations.append("No policy audit events recorded.")
    scope_dict = (data.get("config") or {}).get("scope") or {}
    if not isinstance(scope_dict.get("roe"), dict):
        limitations.append("Authorization document (RoE) absent.")

    receipt_ref, receipt_ref_status, receipt_ref_warning = inspect_latest_receipt_ref(
        case_dir,
        current_snapshot_fingerprint=snapshot_fingerprint,
    )
    if receipt_ref_status == "corrupt":
        limitations.append(
            "Latest delivery receipt reference (latest_receipt_ref.json) is corrupted or unreadable; issue a new signed delivery to regenerate it."
        )
    elif receipt_ref_status == "stale":
        limitations.append(
            "Latest delivery receipt reference (latest_receipt_ref.json) points to a different snapshot than the current case state."
        )

    # Approval & Decision 2 precedence.
    approval = decisions.get("approval")
    approved_fp = approval.get("approved_snapshot_fingerprint") if isinstance(approval, dict) else None
    approved_at = approval.get("approved_at") if isinstance(approval, dict) else None
    approved_components = approval.get("approved_components") if isinstance(approval, dict) else {}
    current_components = {
        "case_revision_fingerprint": case_revision_fingerprint,
        "entities_hash": entities_hash,
        "claims_hash": claims_hash,
        "artifacts_hash": artifacts_hash,
        "conflicts_hash": conflicts_hash,
        "context_hash": context_hash,
        "exclusions_hash": exclusions_hash,
        "reporting_profile_hash": reporting_profile_hash,
        "assessment_policy_version": ASSESSMENT_POLICY_VERSION,
    }
    stale_reasons: list[str] = []
    profile_matches = bool(
        approval and approval["audience"] == audience
        and approval["redaction_profile"] == profile.model_dump(mode="json")
    )
    if approved_fp and (approved_fp != snapshot_fingerprint or not profile_matches):
        stale_reasons = _compute_stale_reasons(approved_components, current_components)

    if integrity_issues:
        review_state: ReviewState = "check_case"
    elif run_status == "active":
        review_state = "in_progress"
    elif open_non_excluded:
        review_state = "needs_review"
    elif approved_fp and (approved_fp != snapshot_fingerprint or not profile_matches):
        review_state = "review_changes"
    elif approved_fp and approved_fp == snapshot_fingerprint:
        review_state = "ready_to_prepare"
    else:
        review_state = "review_report"

    approved = (review_state == "ready_to_prepare" and approved_fp == snapshot_fingerprint)

    snapshot = ReviewSnapshot(
        target_id=target_id,
        decisions_revision=decisions["revision"],
        case_revision_fingerprint=case_revision_fingerprint,
        snapshot_fingerprint=snapshot_fingerprint,
        generated_at=generated_at,
        run_status=run_status,
        review_state=review_state,
        integrity_issues=integrity_issues,
        audience=audience,
        redaction_profile=profile,
        assessment_policy_version=ASSESSMENT_POLICY_VERSION,
        included_claim_revisions=included_claim_revisions,
        excluded_categories={
            "internal_predicate": internal_excluded_count,
            "excluded_conflict_claims": excluded_conflict_claim_count,
            "unresolved_conflict_claims": unresolved_conflict_claim_count,
        },
        excluded_conflicts=excluded_conflicts,
        conflict_dispositions=conflict_dispositions,
        report_affecting_content_hash=report_affecting_content_hash,
        artifact_references=all_artifact_refs,
        limitations=limitations,
        approved=approved,
        approved_snapshot_fingerprint=approved_fp,
        approved_at=approved_at,
        stale_reasons=stale_reasons,
        latest_receipt_ref=receipt_ref,
        latest_receipt_ref_status=receipt_ref_status,
        latest_receipt_ref_warning=receipt_ref_warning,
    )

    counts = {
        "stored_claim_count": len(claims),
        "reportable_claim_count": sum(1 for c in claims if is_visible_finding_claim(c["predicate"])),
        "open_conflict_count": sum(1 for con in contradictions if not con.resolved),
    }
    display_title = (data.get("title") or "").strip() or f"Case {target_id}"
    next_action = _NEXT_ACTIONS[review_state]
    if review_state == "needs_review" and len(open_non_excluded) != 1:
        next_action = f"Review {len(open_non_excluded)} open disagreements"

    summary = CaseSummaryProjection(
        target_id=target_id,
        display_title=display_title,
        last_meaningful_update=_last_meaningful_update(data, decisions),
        run_status=run_status,
        review_state=review_state,
        open_conflict_count=counts["open_conflict_count"],
        stored_claim_count=counts["stored_claim_count"],
        reportable_claim_count=counts["reportable_claim_count"],
        next_action=next_action,
        latest_receipt_ref=receipt_ref,
        latest_receipt_ref_status=receipt_ref_status,
        latest_receipt_ref_warning=receipt_ref_warning,
        error_detail="; ".join(integrity_issues[:3]) if integrity_issues else None,
    )
    return snapshot, claim_details, summary


# ════════════════════════════════════════════════════════════════════════
# Public operations called by InvestigationService
# ════════════════════════════════════════════════════════════════════════

def list_case_summaries(inv_root: Path) -> dict[str, Any]:
    """Read-only summary inbox across all case directories under ``inv_root``."""
    from hub.receipt import inspect_latest_receipt_ref

    root = inv_root.resolve()
    summaries: list[CaseSummaryProjection] = []
    if root.exists():
        for entry in sorted(root.iterdir(), key=lambda p: p.name):
            if not entry.is_dir():
                continue
            target_id = entry.name
            db_path = entry / "erkg.sqlite3"
            if db_path.exists() or db_path.is_symlink():
                _, _, summary = _compute_review_snapshot(
                    entry,
                    target_id,
                    include_claim_details=False,
                )
                summaries.append(summary)
            elif (
                (entry / REVIEW_DECISIONS_FILENAME).exists()
                or (entry / "raw").exists()
                or (entry / "media").exists()
            ):
                receipt_ref, receipt_ref_status, receipt_ref_warning = inspect_latest_receipt_ref(
                    entry,
                    current_snapshot_fingerprint=None,
                )
                summaries.append(CaseSummaryProjection(
                    target_id=target_id,
                    display_title=f"Case {target_id}",
                    last_meaningful_update=None,
                    run_status="unknown",
                    review_state="check_case",
                    next_action=_NEXT_ACTIONS["check_case"],
                    latest_receipt_ref=receipt_ref,
                    latest_receipt_ref_status=receipt_ref_status,
                    latest_receipt_ref_warning=receipt_ref_warning,
                    error_detail="missing erkg.sqlite3",
                ))

    # Sort by last_meaningful_update DESC (unknowns last), then target_id ASC.
    summaries.sort(key=lambda s: (0 if s.last_meaningful_update else 1, s.target_id))
    summaries.sort(key=lambda s: s.last_meaningful_update or "", reverse=True)
    return {
        "status": "ok",
        "count": len(summaries),
        "cases": [s.model_dump(mode="json") for s in summaries],
    }


def case_review(
    inv_root: Path,
    target_id: str,
    *,
    audience: Optional[Audience] = None,
    redaction_profile: Optional[RedactionProfile | dict[str, Any]] = None,
) -> dict[str, Any]:
    """Compute read-only ``ReviewSnapshot`` and ``ClaimReviewDetail`` entries."""
    case_dir = _safe_case_dir(inv_root, target_id)
    if not case_dir.is_dir():
        raise ReviewNotFoundError(f"investigation not found: {target_id}")
    profile = (
        redaction_profile
        if isinstance(redaction_profile, RedactionProfile)
        else (RedactionProfile.model_validate(redaction_profile) if redaction_profile is not None else None)
    )
    snap, details, _ = _compute_review_snapshot(
        case_dir,
        target_id,
        audience_override=audience,
        redaction_override=profile,
        include_claim_details=True,
    )
    return {
        "status": "ok",
        "target_id": target_id,
        "snapshot": snap.model_dump(mode="json"),
        "claims": [d.model_dump(mode="json") for d in details],
    }


@_locked_review
def exclude_conflict(
    inv_root: Path,
    target_id: str,
    contradiction_id: str,
    *,
    reason: str,
    expected_revision: Optional[int] = None,
) -> dict[str, Any]:
    """Record a reporting-only exclusion covering both claims of an open contradiction."""
    case_dir = _safe_case_dir(inv_root, target_id)
    if not (case_dir / "erkg.sqlite3").exists():
        raise ReviewNotFoundError(f"investigation not found: {target_id}")
    decisions, _ = load_review_decisions(case_dir, strict=True)
    data = _load_case_data_ro(case_dir, target_id)
    if data.get("missing_investigation"):
        raise ReviewNotFoundError(f"investigation not found: {target_id}")

    con = next((c for c in data["contradictions"] if c.contradiction_id == contradiction_id), None)
    if con is None:
        raise ReviewNotFoundError(f"contradiction not found: {contradiction_id}")
    if con.resolved:
        raise ReviewError(f"contradiction already resolved: {contradiction_id}")

    now = utc_now()
    decision = ConflictExclusionDecision(
        contradiction_id=con.contradiction_id,
        reason=reason,
        excluded_claim_ids=sorted([con.claim_a, con.claim_b]),
        recorded_at=now,
        basis="reporting_exclusion",
    )
    decisions["exclusions"][con.contradiction_id] = decision.model_dump(mode="json")
    decisions["updated_at"] = now
    # Intentionally preserve any existing approval record so review_state moves to review_changes.
    _write_decisions_atomic(case_dir, decisions)
    snap, _, _ = _compute_review_snapshot(case_dir, target_id, include_claim_details=False)
    return {
        "status": "ok",
        "target_id": target_id,
        "exclusion": decision.model_dump(mode="json"),
        "snapshot": snap.model_dump(mode="json"),
    }


@_locked_review
def clear_conflict_exclusion(
    inv_root: Path,
    target_id: str,
    contradiction_id: str,
    *,
    expected_revision: Optional[int] = None,
) -> dict[str, Any]:
    """Remove a reporting exclusion without altering ERKG claims or adjudication."""
    case_dir = _safe_case_dir(inv_root, target_id)
    if not (case_dir / "erkg.sqlite3").exists():
        raise ReviewNotFoundError(f"investigation not found: {target_id}")
    decisions, _ = load_review_decisions(case_dir, strict=True)
    exclusions = decisions.get("exclusions") or {}
    if contradiction_id not in exclusions:
        raise ReviewNotFoundError(f"conflict exclusion not found: {contradiction_id}")
    exclusions.pop(contradiction_id)
    decisions["exclusions"] = exclusions
    decisions["updated_at"] = utc_now()
    # Keep existing approval so clearing an exclusion invalidates approval -> review_changes / needs_review.
    _write_decisions_atomic(case_dir, decisions)
    snap, _, _ = _compute_review_snapshot(case_dir, target_id, include_claim_details=False)
    return {
        "status": "ok",
        "target_id": target_id,
        "cleared": contradiction_id,
        "snapshot": snap.model_dump(mode="json"),
    }


def _current_components_for_approval(case_dir: Path, target_id: str, snap: ReviewSnapshot) -> dict[str, Any]:
    data = _load_case_data_ro(case_dir, target_id)
    entities: list[Entity] = data["entities"]
    claims: list[dict[str, Any]] = data["claims"]
    sources_by_claim: dict[str, list[ClaimSource]] = data["sources_by_claim"]
    entity_index = {e.entity_id: e for e in entities}
    claim_rev_map: dict[str, str] = {}
    for cl in sorted(claims, key=lambda c: c["claim_id"]):
        cid = cl["claim_id"]
        subj_ent = entity_index.get(cl["subject_id"])
        subject_label = (
            f"{subj_ent.type.value}:{subj_ent.display_value or subj_ent.canonical_value}"
            if subj_ent is not None
            else cl["subject_id"]
        )
        sorted_sources = sorted(
            (
                {
                    "source_tool": s.source_tool,
                    "upstream_origin": s.upstream_origin,
                    "artifact_id": s.artifact_id,
                    "direct": bool(s.direct),
                    "snippet": s.snippet,
                }
                for s in sources_by_claim.get(cid, [])
            ),
            key=lambda x: (x["source_tool"], x["upstream_origin"], x["artifact_id"], int(x["direct"]), x["snippet"]),
        )
        claim_rev_map[cid] = _sha256_canonical({
            "claim_id": cid,
            "subject_id": cl["subject_id"],
            "subject_label": subject_label,
            "predicate": cl["predicate"],
            "object_id": cl["object_id"],
            "object_literal": cl["object_literal"],
            "status": cl["status"],
            "confidence": round(float(cl["confidence"]), 3),
            "direct": bool(cl["direct"]),
            "artifact_ids": sorted(cl["artifact_ids"]),
            "sources": sorted_sources,
        })
    return {
        "case_revision_fingerprint": snap.case_revision_fingerprint,
        "entities_hash": _sha256_canonical([
            {
                "entity_id": e.entity_id,
                "type": e.type.value,
                "canonical_value": e.canonical_value,
                "display_value": e.display_value,
                "aliases": list(e.aliases),
                "metadata": e.metadata,
            }
            for e in sorted(entities, key=lambda x: x.entity_id)
        ]),
        "claims_hash": _sha256_canonical(claim_rev_map),
        "artifacts_hash": _sha256_canonical([
            {
                "artifact_id": a.artifact_id,
                "source_tool": a.source_tool,
                "recorded_sha256": a.recorded_sha256,
                "recorded_bytes": a.recorded_bytes,
                "actual_sha256": a.actual_sha256,
                "actual_bytes": a.actual_bytes,
                "availability": a.availability,
                "transformation": a.transformation,
                "rel_path_or_basename": a.raw_output_path,
            }
            for a in snap.artifact_references
        ]),
        "conflicts_hash": _sha256_canonical([
            {
                "contradiction_id": con.contradiction_id,
                "subject_id": con.subject_id,
                "predicate": con.predicate,
                "claim_a": con.claim_a,
                "claim_b": con.claim_b,
                "resolved": bool(con.resolved),
                "winning_claim_id": con.winning_claim_id,
                "resolution_note": con.resolution_note,
            }
            for con in sorted(data["contradictions"], key=lambda c: c.contradiction_id)
        ]),
        "context_hash": _sha256_canonical({
            "run_status": data["run_status"],
            "stop_reason": data.get("stop_reason"),
            "objectives": data.get("objectives") or [],
            "hypotheses": sorted(
                data.get("hypotheses") or [],
                key=lambda h: str(h.get("hypothesis_id") or ""),
            ),
            "ledger": sorted(
                data.get("ledger") or [],
                key=lambda entry: (str(entry.get("tool_id")), str(entry.get("entity_id")), str(entry.get("param_hash"))),
            ),
            "ai_insights": sorted(
                data.get("ai_insights") or [],
                key=lambda i: str(i.get("insight_id") or ""),
            ),
            "scope": _sanitize_scope_for_hash(data.get("config") or {}),
        }),
        "exclusions_hash": _sha256_canonical([
            {
                "contradiction_id": d.contradiction_id,
                "claim_ids": d.excluded_claim_ids,
                "reason": d.reason,
            }
            for d in snap.excluded_conflicts
        ]),
        "reporting_profile_hash": _sha256_canonical({
            "audience": snap.audience,
            "redaction_profile": snap.redaction_profile.model_dump(mode="json"),
        }),
        "assessment_policy_version": snap.assessment_policy_version,
    }


@_locked_review
def approve_review_snapshot(
    inv_root: Path,
    target_id: str,
    *,
    expected_snapshot_fingerprint: str,
    audience: Optional[Audience] = None,
    redaction_profile: Optional[RedactionProfile | dict[str, Any]] = None,
    expected_revision: Optional[int] = None,
) -> dict[str, Any]:
    """Record approval for the exact current snapshot fingerprint."""
    case_dir = _safe_case_dir(inv_root, target_id)
    if not (case_dir / "erkg.sqlite3").exists():
        raise ReviewNotFoundError(f"investigation not found: {target_id}")
    expected = str(expected_snapshot_fingerprint or "").strip()
    if not expected:
        raise ReviewError("expected_snapshot_fingerprint is required")

    decisions, _ = load_review_decisions(case_dir, strict=True)
    profile = (
        redaction_profile
        if isinstance(redaction_profile, RedactionProfile)
        else (RedactionProfile.model_validate(redaction_profile) if redaction_profile is not None else None)
    )
    snap, _, _ = _compute_review_snapshot(
        case_dir,
        target_id,
        audience_override=audience,
        redaction_override=profile,
        include_claim_details=False,
    )
    if snap.review_state == "check_case":
        raise FreezeBlockedError(f"cannot approve case in check_case state: {snap.integrity_issues}")
    if snap.review_state == "in_progress":
        raise FreezeBlockedError("cannot approve case while run is in_progress")
    if snap.review_state == "needs_review":
        raise FreezeBlockedError("cannot approve case with unresolved non-excluded conflicts")
    if snap.snapshot_fingerprint != expected:
        raise StaleSnapshotError(
            f"snapshot fingerprint mismatch: expected {expected}, current {snap.snapshot_fingerprint}"
        )

    now = utc_now()
    components = _current_components_for_approval(case_dir, target_id, snap)
    decisions["audience"] = snap.audience
    decisions["redaction_profile"] = snap.redaction_profile.model_dump(mode="json")
    decisions["approval"] = {
        "approved_snapshot_fingerprint": snap.snapshot_fingerprint,
        "approved_at": now,
        "audience": snap.audience,
        "redaction_profile": snap.redaction_profile.model_dump(mode="json"),
        "approved_components": components,
    }
    decisions["updated_at"] = now
    _write_decisions_atomic(case_dir, decisions)
    approved_snap, _, _ = _compute_review_snapshot(case_dir, target_id, include_claim_details=False)
    return {
        "status": "ok",
        "target_id": target_id,
        "snapshot": approved_snap.model_dump(mode="json"),
    }


def _backup_sqlite_ro(src_db: Path, dst_db: Path) -> None:
    dst_db.parent.mkdir(parents=True, exist_ok=True)
    src_conn = _open_ro_sqlite(src_db)
    dst_conn = sqlite3.connect(str(dst_db))
    try:
        src_conn.backup(dst_conn)
        dst_conn.execute("PRAGMA journal_mode=DELETE;")
        dst_conn.commit()
    finally:
        dst_conn.close()
        src_conn.close()


def _stage_case_revision(live_case_dir: Path, staged_case_dir: Path) -> None:
    staged_case_dir.mkdir(parents=True, exist_ok=True)
    _backup_sqlite_ro(live_case_dir / "erkg.sqlite3", staged_case_dir / "erkg.sqlite3")
    for subdir in ("raw", "media"):
        src_dir = live_case_dir / subdir
        if not src_dir.is_dir() or src_dir.is_symlink():
            continue
        dst_dir = staged_case_dir / subdir
        dst_dir.mkdir(parents=True, exist_ok=True)
        for child in sorted(src_dir.iterdir(), key=lambda p: p.name):
            if child.is_symlink() or not child.is_file():
                continue
            name_low = child.name.lower()
            if name_low in _SECRET_KEY_NAMES or child.suffix.lower() in _SECRET_KEY_EXTENSIONS:
                continue
            shutil.copyfile(child, dst_dir / child.name)
    dec_src = _decisions_path(live_case_dir)
    if dec_src.is_file() and not dec_src.is_symlink():
        shutil.copyfile(dec_src, _decisions_path(staged_case_dir))


def _check_release(case_dir: Path, snapshot: ReviewSnapshot, *, strict: bool) -> None:
    """A case writer outside the review lock may have advanced the SQLite case."""
    current, _, _ = _compute_review_snapshot(
        case_dir,
        snapshot.target_id,
        audience_override=snapshot.audience,
        redaction_override=snapshot.redaction_profile,
        include_claim_details=False,
    )
    if (
        current.snapshot_fingerprint != snapshot.snapshot_fingerprint
        or current.decisions_revision != snapshot.decisions_revision
        or (strict and not (current.approved and snapshot.approved))
    ):
        raise StaleSnapshotError("Case or approval changed during delivery. Reload the review.")


def _freeze_case_for_delivery(
    inv_root: Path,
    target_id: str,
    *,
    fmt: str = "md",
    expected_snapshot_fingerprint: Optional[str] = None,
    audience: Optional[Audience] = None,
    redaction_profile: Optional[RedactionProfile | dict[str, Any]] = None,
    strict: bool = True,
    sign_key: bytes | str | Path | None = None,
    signer_key_id: Optional[str] = None,
    branding: Any = None,
    license_path: Optional[str] = None,
    license_pubkey: Optional[str] = None,
    trusted_pubkey: bytes | str | Path | None = None,
    roe_trusted_pubkeys: Any = None,
    delivery_id: Optional[str] = None,
    opaque_filenames: bool = False,
    expected_revision: Optional[int] = None,
) -> dict[str, Any]:
    """Freeze one SQLite + file revision and generate report + optional archive from it."""
    case_dir = _safe_case_dir(inv_root, target_id)
    if not (case_dir / "erkg.sqlite3").exists():
        raise ReviewNotFoundError(f"investigation not found: {target_id}")
    # Always fail closed if review_decisions.json exists and is corrupt (even for drafts),
    # matching svc.report() so draft preparation cannot silently drop conflict exclusions.
    load_review_decisions(case_dir, strict=True)
    profile = (
        redaction_profile
        if isinstance(redaction_profile, RedactionProfile)
        else (RedactionProfile.model_validate(redaction_profile) if redaction_profile is not None else None)
    )

    live_snap, _, _ = _compute_review_snapshot(
        case_dir,
        target_id,
        audience_override=audience,
        redaction_override=profile,
        include_claim_details=False,
    )
    if expected_snapshot_fingerprint is not None and live_snap.snapshot_fingerprint != expected_snapshot_fingerprint:
        raise StaleSnapshotError(
            f"snapshot fingerprint mismatch: expected {expected_snapshot_fingerprint}, live {live_snap.snapshot_fingerprint}"
        )
    if strict:
        if live_snap.review_state in {"check_case", "in_progress", "needs_review"}:
            raise FreezeBlockedError(f"cannot freeze case in state '{live_snap.review_state}'")
        if not live_snap.approved:
            raise StaleSnapshotError(
                f"current selection is not approved (review_state='{live_snap.review_state}')"
            )

    issued_at = utc_now()
    eff_profile = live_snap.redaction_profile
    with tempfile.TemporaryDirectory(prefix="osint_freeze_") as tmp_dir:
        staged_root = Path(tmp_dir)
        staged_case = staged_root / target_id
        _stage_case_revision(case_dir, staged_case)
        load_review_decisions(staged_case, strict=True)

        staged_snap, _, _ = _compute_review_snapshot(
            staged_case,
            target_id,
            audience_override=live_snap.audience,
            redaction_override=eff_profile,
            include_claim_details=False,
            path_remap_root=case_dir,
        )
        if (
            staged_snap.snapshot_fingerprint != live_snap.snapshot_fingerprint
            or staged_snap.decisions_revision != live_snap.decisions_revision
            or (strict and not staged_snap.approved)
        ):
            raise StaleSnapshotError(
                "case changed during freeze staging; aborting to avoid split report/archive"
            )
        if expected_snapshot_fingerprint is not None and staged_snap.snapshot_fingerprint != expected_snapshot_fingerprint:
            raise StaleSnapshotError("staged snapshot no longer matches expected_snapshot_fingerprint")

        excl_payload = (
            [d.model_dump(mode="json") for d in staged_snap.excluded_conflicts]
            if staged_snap.excluded_conflicts
            else None
        )
        privacy = ExportRedaction()
        frozen_store = ERKGStore(
            staged_case / "erkg.sqlite3",
            investigation_id=target_id,
            auto_schema=False,
        )
        try:
            report_result = write_report(
                frozen_store,
                target_id,
                fmt=fmt,
                generated_at=issued_at,
                branding=branding,
                redact_pii=eff_profile.report_redact_pii,
                _privacy=privacy,
                delivery_status="approved" if strict else "draft",
                license_path=license_path,
                license_pubkey=license_pubkey,
                excluded_conflicts=excl_payload,
            )
        finally:
            frozen_store.close()

        report_bytes = report_result.get("content_bytes")
        if report_bytes is None:
            report_bytes = str(report_result.get("content") or "").encode("utf-8")
        if opaque_filenames:
            from hub.receipt import generate_delivery_id
            import re as _re

            prefix = str(delivery_id or "").strip() or generate_delivery_id()
            if not _re.fullmatch(r"dlv_[0-9a-f]{16}", prefix):
                raise ReviewError(f"invalid opaque delivery_id: {delivery_id!r}")
        else:
            prefix = "".join(ch if ch.isalnum() or ch in {"-", "_"} else "_" for ch in target_id) or "case"
        report_filename = f"{prefix}-report.{report_result['format']}"
        files: list[dict[str, Any]] = [{
            "role": "report",
            "filename": report_filename,
            "sha256": _sha256_bytes(report_bytes),
            "bytes": len(report_bytes),
            "format": report_result["format"],
        }]

        archive_bytes: Optional[bytes] = None
        archive_manifest: Optional[dict[str, Any]] = None
        archive_digest: Optional[str] = None
        out_signer_key_id = ""
        trust_status: DeliveryTrustStatus = "unsigned"
        verification_result: dict[str, Any] = {
            "scope": "report_only",
            "archive_included": False,
            "report_verified": False,
            "note": "No detached delivery receipt generated; archive not included.",
        }

        if eff_profile.include_archive:
            from hub.bundle import export_case_bundle, verify_case_bundle

            _check_release(case_dir, staged_snap, strict=strict)
            archive_bytes, archive_manifest = export_case_bundle(
                None,
                target_id,
                investigations_dir=staged_root,
                redact_pii=eff_profile.archive_redact_pii,
                _privacy=privacy,
                keep_stripped_media=eff_profile.keep_stripped_media,
                sign_key=sign_key,
                signer_key_id=signer_key_id,
            )
            archive_digest = _sha256_bytes(archive_bytes)
            archive_filename = f"{prefix}.osintcase.zip"
            files.append({
                "role": "archive",
                "filename": archive_filename,
                "sha256": archive_digest,
                "bytes": len(archive_bytes),
                "format": "osintcase.zip",
            })
            vrep = verify_case_bundle(
                archive_bytes,
                trusted_pubkey=trusted_pubkey,
                roe_trusted_pubkeys=roe_trusted_pubkeys,
            )
            out_signer_key_id = vrep.signer_key_id or ""
            trust_status = vrep.trust_status
            verification_result = {
                "scope": "archive_only",
                "archive_included": True,
                "report_verified": False,
                "bundle_verification": vrep.model_dump(mode="json"),
            }

        _check_release(case_dir, staged_snap, strict=strict)
        _, staged_claim_details, _ = _compute_review_snapshot(
            staged_case,
            target_id,
            audience_override=live_snap.audience,
            redaction_override=eff_profile,
            include_claim_details=True,
            path_remap_root=case_dir,
        )
        staged_legacy_count = sum(1 for c in staged_claim_details if c.legacy_assessment)
        staged_meta_only_count = sum(
            1 for a in staged_snap.artifact_references if a.availability == "metadata_only"
        )
        staged_truncated_count = sum(
            1 for a in staged_snap.artifact_references if a.transformation == "truncated"
        )
        staged_excluded_conflict_count = sum(
            1 for d in staged_snap.conflict_dispositions if d.get("excluded") and not d.get("resolved")
        )

    delivery = DeliveryResultProjection(
        snapshot_fingerprint=staged_snap.snapshot_fingerprint,
        files=files,
        archive_digest=archive_digest,
        issued_at=issued_at,
        signer_key_id=out_signer_key_id,
        trust_status=trust_status,
        verification_result=verification_result,
    )
    return {
        "status": "complete",
        "target_id": target_id,
        "draft": not strict,
        "snapshot": staged_snap.model_dump(mode="json"),
        "delivery": delivery.model_dump(mode="json"),
        "report": {
            "format": report_result["format"],
            "media_type": report_result["media_type"],
            "content": report_result.get("content", ""),
            "content_bytes": report_bytes,
            "bytes": len(report_bytes),
            "redacted": bool(report_result.get("redacted", eff_profile.report_redact_pii)),
        },
        "archive_bytes": archive_bytes,
        "archive_manifest": archive_manifest,
        "legacy_assessment_count": staged_legacy_count,
        "metadata_only_artifact_count": staged_meta_only_count,
        "truncated_artifact_count": staged_truncated_count,
        "excluded_conflict_count": staged_excluded_conflict_count,
    }


# Receipt preparation already owns the same lock when calling the inner function.
freeze_case_for_delivery = _locked_review(_freeze_case_for_delivery)


__all__ = [
    "REVIEW_DECISIONS_FILENAME",
    "REVIEW_DECISIONS_VERSION",
    "Audience",
    "ReviewState",
    "LatestReceiptRefStatus",
    "ReviewError",
    "ReviewNotFoundError",
    "ReviewDecisionsError",
    "StaleSnapshotError",
    "FreezeBlockedError",
    "RedactionProfile",
    "ArtifactIdentityProjection",
    "ClaimReviewDetail",
    "ConflictExclusionDecision",
    "ReviewSnapshot",
    "CaseSummaryProjection",
    "DeliveryResultProjection",
    "load_review_decisions",
    "load_case_exclusions",
    "list_case_summaries",
    "case_review",
    "exclude_conflict",
    "clear_conflict_exclusion",
    "approve_review_snapshot",
    "freeze_case_for_delivery",
]
