"""Portable OSINT case bundles (``.osintcase.zip``) with strict security validation.

Provides WAL-safe SQLite snapshot export (with optional PII/secret redaction)
and hardened ZIP import defending against Zip-Slip, symlinks, decompression
bombs, spoofed ZIP headers, and corrupted/tampered databases.
"""

from __future__ import annotations

import hashlib
import io
import json
import os
import re
import secrets
import shutil
import sqlite3
import tempfile
import zipfile
from pathlib import Path
from typing import Any, Literal, Optional

from pydantic import BaseModel, ConfigDict, Field

from hub.erkg.store import default_home
from hub.models import PolicyAuditEvent, RoEEnvelope, utc_now
from hub.privacy import ExportRedaction, PRIVATE_TYPES, redact_pii_json, redact_pii_text
from hub.security.roe import env_trusted_pubkeys, resolve_trusted_pubkeys, verify_roe
from hub.security.signing import (
    GENESIS_HASH,
    chain_hash,
    key_fingerprint,
    load_private_key,
    parse_public_key,
    public_key_b64_from_private,
    sign_bytes,
    verify_bytes,
)

BUNDLE_FORMAT = "ai-osint-hub-case-bundle"
BUNDLE_FORMAT_VERSION = "2.0.0"
PROOFPACK_FORMAT_VERSION = "3.0.0"
SUPPORTED_BUNDLE_VERSIONS = frozenset({BUNDLE_FORMAT_VERSION, PROOFPACK_FORMAT_VERSION})
BUNDLE_EXTENSION = ".osintcase.zip"

MAX_BUNDLE_BYTES = 50 * 1024 * 1024
MAX_UNCOMPRESSED_BYTES = 150 * 1024 * 1024
MAX_COMPRESSION_RATIO = 50.0
MAX_BUNDLE_MEMBERS = 500

_CHUNK_BYTES = 64 * 1024
_TARGET_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$")
_SAFE_RAW_NAME_RE = re.compile(r"^[A-Za-z0-9._-]{1,200}$")

_TEXT_RAW_EXTENSIONS = frozenset({
    ".txt", ".json", ".jsonl", ".ndjson", ".log", ".md", ".csv", ".tsv", ".xml", ".html", ".yaml", ".yml",
})
_SECRET_KEY_EXTENSIONS = frozenset({".key", ".pem"})
_SECRET_KEY_NAMES = frozenset({"vault.key"})
_SAFE_MEDIA_EXTENSIONS = frozenset({
    ".png", ".jpg", ".jpeg", ".webp", ".gif", ".ico",
})


def _validate_target_id(target_id: Any) -> str:
    text = str(target_id or "").strip()
    if (
        not text
        or text in {".", ".."}
        or ".." in text
        or "/" in text
        or "\\" in text
        or ":" in text
        or "\x00" in text
        or not _TARGET_ID_RE.match(text)
    ):
        raise ValueError(f"Invalid target_id: {target_id!r}")
    return text


def _resolve_export_case_dir(
    state_root: Path | str | None,
    target_id: str,
    investigations_dir: Path | str | None = None,
) -> Path:
    if investigations_dir is not None:
        inv_root = Path(investigations_dir).expanduser().resolve()
        candidate = inv_root / target_id
        if (candidate / "erkg.sqlite3").is_file():
            return candidate
        raise FileNotFoundError(f"Investigation {target_id!r} not found under {inv_root}")

    if state_root is None:
        inv_root = (default_home() / "investigations").resolve()
        candidate = inv_root / target_id
        if (candidate / "erkg.sqlite3").is_file():
            return candidate
        raise FileNotFoundError(f"Investigation {target_id!r} not found under {inv_root}")

    root = Path(state_root).expanduser().resolve()
    candidates = [
        root / "investigations" / target_id,
        root / target_id,
    ]
    for cand in candidates:
        if (cand / "erkg.sqlite3").is_file():
            return cand
    raise FileNotFoundError(f"Investigation {target_id!r} not found under {root}")


def _resolve_import_inv_dir(
    state_root: Path | str | None,
    investigations_dir: Path | str | None = None,
) -> Path:
    if investigations_dir is not None:
        return Path(investigations_dir).expanduser().resolve()
    if state_root is None:
        return (default_home() / "investigations").resolve()
    root = Path(state_root).expanduser().resolve()
    if root.name == "investigations":
        return root
    return (root / "investigations").resolve()


def _table_exists(conn: sqlite3.Connection, table_name: str) -> bool:
    row = conn.execute(
        "SELECT 1 FROM sqlite_master WHERE type='table' AND name=?",
        (table_name,),
    ).fetchone()
    return row is not None


def _scrub_raw_output_path(raw_path: Optional[str], *, omit_media: bool = False) -> Optional[str]:
    """Normalize safe relative case paths and drop absolute/temp paths or omitted media."""
    text = str(raw_path or "").strip()
    if not text:
        return None
    norm = text.replace("\\", "/")
    match = re.search(r"(?:^|/)(raw|media)/([A-Za-z0-9._-]+)$", norm)
    if match:
        subdir, name = match.group(1), match.group(2)
        if _SAFE_RAW_NAME_RE.match(name) and name not in {".", ".."}:
            if omit_media and Path(name).suffix.lower() in _SAFE_MEDIA_EXTENSIONS:
                return None
            return f"{subdir}/{name}"
    if "/" in norm or ":" in norm or norm.startswith("~"):
        return None
    if _SAFE_RAW_NAME_RE.match(norm) and norm not in {".", ".."}:
        if omit_media and Path(norm).suffix.lower() in _SAFE_MEDIA_EXTENSIONS:
            return None
        return norm
    return None


def _scrub_sqlite_copy(db_path: Path, privacy: ExportRedaction, *, omit_media: bool = False) -> None:
    """Scrub PII/secrets and per-export-remap all IDs & raw digests inside a temporary DB copy."""
    conn = sqlite3.connect(str(db_path))
    conn.row_factory = sqlite3.Row
    try:
        conn.execute("PRAGMA trusted_schema = OFF;")
        conn.execute("PRAGMA foreign_keys = OFF;")
        conn.execute("BEGIN IMMEDIATE")

        # 1. Pre-register all entity/record IDs, raw digests, and private literals before mutating.
        for row in conn.execute("SELECT * FROM entities"):
            privacy.entity_id(row["entity_id"], row["type"])
            if row["created_by_artifact"]:
                privacy.record_id(row["created_by_artifact"], "art")
            if str(row["type"] or "").lower() == "hash":
                privacy.remember_digest(row["canonical_value"], tag="sha256")
            privacy.learn({
                "type": row["type"], "value": row["canonical_value"], "display_value": row["display_value"],
                "aliases": json.loads(row["aliases_json"]), "raw_values": json.loads(row["raw_values_json"]),
                "metadata": json.loads(row["metadata_json"]),
            })
        for row in conn.execute("SELECT artifact_id, invocation_params_hash, raw_output_sha256 FROM artifacts"):
            privacy.record_id(row["artifact_id"], "art")
            privacy.remember_digest(row["raw_output_sha256"], length=64, tag="raw_output_sha256")
            privacy.remember_digest(row["invocation_params_hash"], tag="invocation_params_hash")
        for row in conn.execute("SELECT claim_id, predicate, object_literal FROM claims"):
            privacy.record_id(row["claim_id"], "claim")
            if row["object_literal"] is not None:
                privacy.learn({"predicate": row["predicate"], "object": {"literal": json.loads(row["object_literal"])}})
        if _table_exists(conn, "contradictions"):
            for row in conn.execute("SELECT contradiction_id FROM contradictions"):
                privacy.record_id(row["contradiction_id"], "con")
        if _table_exists(conn, "hypotheses"):
            for row in conn.execute("SELECT hypothesis_id FROM hypotheses"):
                privacy.record_id(row["hypothesis_id"], "hyp")
        if _table_exists(conn, "ai_insights"):
            for row in conn.execute("SELECT insight_id, payload_json FROM ai_insights"):
                privacy.record_id(row["insight_id"], "ins")
                try:
                    privacy.learn(json.loads(row["payload_json"] or "{}"))
                except ValueError:
                    pass
        for row in conn.execute("SELECT param_hash FROM execution_ledger"):
            privacy.remember_digest(row["param_hash"], tag="param_hash")
        inv_cols = {
            r[1] for r in conn.execute("PRAGMA table_info(investigations)").fetchall()
        }
        if "objectives_json" in inv_cols:
            for row in conn.execute("SELECT objectives_json FROM investigations"):
                try:
                    objs = json.loads(row["objectives_json"] or "[]")
                except ValueError:
                    objs = []
                if isinstance(objs, list):
                    for obj in objs:
                        if isinstance(obj, dict) and obj.get("objective_id"):
                            privacy.record_id(str(obj["objective_id"]), "obj")
        if _table_exists(conn, "policy_audit_log"):
            for row in conn.execute("SELECT event_id, params_sha256, targets_sha256 FROM policy_audit_log"):
                privacy.record_id(row["event_id"], "paudit")
                privacy.remember_digest(row["params_sha256"], length=64, tag="params_sha256")
                privacy.remember_digest(row["targets_sha256"], length=64, tag="targets_sha256")

        # 2. Rewrite investigations, artifacts, entities, claims, contradictions, ledger, hypotheses, iterations, insights.
        if "seed_entity_ids_json" in inv_cols:
            for row in conn.execute("SELECT target_id, seed_entity_ids_json FROM investigations").fetchall():
                conn.execute(
                    "UPDATE investigations SET seed_entity_ids_json=? WHERE target_id=?",
                    (privacy.json(row["seed_entity_ids_json"]), row["target_id"]),
                )
        has_title = "title" in inv_cols
        sel_cols = "target_id, raw_input, config_json, stop_reason, objectives_json" + (", title" if has_title else "")
        for row in conn.execute(f"SELECT {sel_cols} FROM investigations").fetchall():  # nosec B608 - sel_cols built from fixed literals only
            if has_title:
                conn.execute(
                    """UPDATE investigations
                       SET raw_input=?, config_json=?, stop_reason=?, objectives_json=?, title=?
                       WHERE target_id=?""",
                    (
                        privacy.text(row["raw_input"]),
                        privacy.json(row["config_json"]),
                        privacy.text(row["stop_reason"]) if row["stop_reason"] is not None else None,
                        privacy.json(row["objectives_json"]),
                        privacy.text(row["title"]) if row["title"] else "",
                        row["target_id"],
                    ),
                )
            else:
                conn.execute(
                    """UPDATE investigations
                       SET raw_input=?, config_json=?, stop_reason=?, objectives_json=?
                       WHERE target_id=?""",
                    (
                        privacy.text(row["raw_input"]),
                        privacy.json(row["config_json"]),
                        privacy.text(row["stop_reason"]) if row["stop_reason"] is not None else None,
                        privacy.json(row["objectives_json"]),
                        row["target_id"],
                    ),
                )

        art_cols = {
            r[1] for r in conn.execute("PRAGMA table_info(artifacts)").fetchall()
        }
        if "raw_output_path" in art_cols:
            for row in conn.execute(
                "SELECT rowid, artifact_id, invocation_params_hash, raw_output_sha256, "
                "raw_evidence_snippet, raw_output_path FROM artifacts"
            ).fetchall():
                clean_path = _scrub_raw_output_path(row["raw_output_path"], omit_media=omit_media)
                if clean_path:
                    path = Path(clean_path)
                    clean_path = path.with_name(privacy.filename(path.name)).as_posix()
                conn.execute(
                    """UPDATE artifacts
                       SET artifact_id=?, invocation_params_hash=?, raw_output_sha256=?,
                           raw_evidence_snippet=?, raw_output_path=?
                       WHERE rowid=?""",
                    (
                        privacy.record_id(row["artifact_id"], "art"),
                        privacy.remember_digest(row["invocation_params_hash"], tag="invocation_params_hash"),
                        privacy.remember_digest(row["raw_output_sha256"], length=64, tag="raw_output_sha256"),
                        privacy.text(row["raw_evidence_snippet"]),
                        clean_path,
                        row["rowid"],
                    ),
                )
        else:
            for row in conn.execute(
                "SELECT rowid, artifact_id, invocation_params_hash, raw_output_sha256, "
                "raw_evidence_snippet FROM artifacts"
            ).fetchall():
                conn.execute(
                    """UPDATE artifacts
                       SET artifact_id=?, invocation_params_hash=?, raw_output_sha256=?,
                           raw_evidence_snippet=?
                       WHERE rowid=?""",
                    (
                        privacy.record_id(row["artifact_id"], "art"),
                        privacy.remember_digest(row["invocation_params_hash"], tag="invocation_params_hash"),
                        privacy.remember_digest(row["raw_output_sha256"], length=64, tag="raw_output_sha256"),
                        privacy.text(row["raw_evidence_snippet"]),
                        row["rowid"],
                    ),
                )

        # Preserve UNIQUE (investigation_id, type, canonical_value) if multiple entities redact.
        seen_canonical: set[tuple[str, str, str]] = set()
        for row in conn.execute(
            "SELECT rowid, entity_id, investigation_id, type, canonical_value, display_value, "
            "aliases_json, raw_values_json, created_by_artifact, metadata_json FROM entities ORDER BY entity_id"
        ).fetchall():
            etype_l = str(row["type"] or "").lower()
            orig_canon = row["canonical_value"]
            if etype_l in PRIVATE_TYPES:
                new_canon = new_display = f"[REDACTED:{PRIVATE_TYPES[etype_l]}]"
            elif etype_l == "hash":
                blinded = privacy.remember_digest(orig_canon, tag="sha256")
                new_canon = blinded if blinded != orig_canon else privacy.text(orig_canon)
                new_display = privacy.remember_digest(row["display_value"], tag="sha256")
                if new_display == row["display_value"]:
                    new_display = privacy.text(row["display_value"])
            else:
                new_canon = privacy.text(orig_canon)
                new_display = privacy.text(row["display_value"])
            key = (row["investigation_id"], row["type"], new_canon)
            if key in seen_canonical:
                new_canon = f"{new_canon}#{secrets.token_hex(8)}"
                key = (row["investigation_id"], row["type"], new_canon)
            seen_canonical.add(key)
            new_created_art = (
                privacy.record_id(row["created_by_artifact"], "art")
                if row["created_by_artifact"]
                else None
            )
            conn.execute(
                """UPDATE entities
                   SET entity_id=?, canonical_value=?, display_value=?, aliases_json=?,
                       raw_values_json=?, created_by_artifact=?, metadata_json=?
                   WHERE rowid=?""",
                (
                    privacy.entity_id(row["entity_id"], row["type"]),
                    new_canon,
                    new_display,
                    privacy.json(row["aliases_json"]),
                    privacy.json(row["raw_values_json"]),
                    new_created_art,
                    privacy.json(row["metadata_json"]),
                    row["rowid"],
                ),
            )

        seen_aliases: set[tuple[str, str]] = set()
        for row in conn.execute(
            "SELECT rowid, investigation_id, alias_key, entity_id FROM entity_aliases ORDER BY rowid"
        ).fetchall():
            orig_alias = row["alias_key"]
            new_alias = privacy.text(orig_alias)
            akey = (row["investigation_id"], new_alias)
            if akey in seen_aliases:
                new_alias = f"{new_alias}#{secrets.token_hex(8)}"
                akey = (row["investigation_id"], new_alias)
            seen_aliases.add(akey)
            conn.execute(
                "UPDATE entity_aliases SET alias_key=?, entity_id=? WHERE rowid=?",
                (new_alias, privacy.entity_id(row["entity_id"]), row["rowid"]),
            )

        for row in conn.execute(
            "SELECT rowid, claim_id, subject_id, predicate, object_id, object_literal FROM claims"
        ).fetchall():
            new_lit = (
                privacy.json(row["object_literal"], row["predicate"].removeprefix("HAS_ATTRIBUTE:"))
                if row["object_literal"] is not None
                else None
            )
            conn.execute(
                """UPDATE claims
                   SET claim_id=?, subject_id=?, object_id=?, object_literal=?
                   WHERE rowid=?""",
                (
                    privacy.record_id(row["claim_id"], "claim"),
                    privacy.entity_id(row["subject_id"]),
                    privacy.entity_id(row["object_id"]) if row["object_id"] else None,
                    new_lit,
                    row["rowid"],
                ),
            )

        for row in conn.execute("SELECT rowid, claim_id, artifact_id, snippet FROM claim_artifacts").fetchall():
            conn.execute(
                "UPDATE claim_artifacts SET claim_id=?, artifact_id=?, snippet=? WHERE rowid=?",
                (
                    privacy.record_id(row["claim_id"], "claim"),
                    privacy.record_id(row["artifact_id"], "art"),
                    privacy.text(row["snippet"]),
                    row["rowid"],
                ),
            )

        if _table_exists(conn, "contradictions"):
            con_cols = {r[1] for r in conn.execute("PRAGMA table_info(contradictions)").fetchall()}
            has_win = "winning_claim_id" in con_cols
            has_note = "resolution_note" in con_cols
            sel = "rowid, contradiction_id, subject_id, claim_a, claim_b"
            if has_win:
                sel += ", winning_claim_id"
            if has_note:
                sel += ", resolution_note"
            for row in conn.execute(f"SELECT {sel} FROM contradictions").fetchall():  # nosec B608 - fixed col names
                sets = ["contradiction_id=?", "subject_id=?", "claim_a=?", "claim_b=?"]
                params: list[Any] = [
                    privacy.record_id(row["contradiction_id"], "con"),
                    privacy.entity_id(row["subject_id"]),
                    privacy.record_id(row["claim_a"], "claim"),
                    privacy.record_id(row["claim_b"], "claim"),
                ]
                if has_win:
                    sets.append("winning_claim_id=?")
                    params.append(
                        privacy.record_id(row["winning_claim_id"], "claim")
                        if row["winning_claim_id"]
                        else None
                    )
                if has_note:
                    sets.append("resolution_note=?")
                    params.append(
                        privacy.text(row["resolution_note"])
                        if row["resolution_note"]
                        else ""
                    )
                params.append(row["rowid"])
                conn.execute(
                    f"UPDATE contradictions SET {', '.join(sets)} WHERE rowid=?",  # nosec B608 - fixed col names
                    params,
                )

        for row in conn.execute(
            "SELECT rowid, entity_id, param_hash, artifact_id, error_message FROM execution_ledger"
        ).fetchall():
            conn.execute(
                """UPDATE execution_ledger
                   SET entity_id=?, param_hash=?, artifact_id=?, error_message=?
                   WHERE rowid=?""",
                (
                    privacy.entity_id(row["entity_id"]) if row["entity_id"] else row["entity_id"],
                    privacy.remember_digest(row["param_hash"], tag="param_hash"),
                    privacy.record_id(row["artifact_id"], "art") if row["artifact_id"] else None,
                    privacy.text(row["error_message"]) if row["error_message"] else "",
                    row["rowid"],
                ),
            )

        if _table_exists(conn, "hypotheses"):
            hyp_cols = {r[1] for r in conn.execute("PRAGMA table_info(hypotheses)").fetchall()}
            has_tcl = "target_claim_id" in hyp_cols
            has_cart = "closing_artifact_id" in hyp_cols
            sel = "rowid, hypothesis_id, target_entity_id, question, rationale, closing_note"
            if has_tcl:
                sel += ", target_claim_id"
            if has_cart:
                sel += ", closing_artifact_id"
            for row in conn.execute(f"SELECT {sel} FROM hypotheses").fetchall():  # nosec B608 - fixed col names
                sets = [
                    "hypothesis_id=?",
                    "target_entity_id=?",
                    "question=?",
                    "rationale=?",
                    "closing_note=?",
                ]
                params = [
                    privacy.record_id(row["hypothesis_id"], "hyp"),
                    privacy.entity_id(row["target_entity_id"]) if row["target_entity_id"] else None,
                    privacy.text(row["question"]),
                    privacy.text(row["rationale"]),
                    privacy.text(row["closing_note"]),
                ]
                if has_tcl:
                    sets.append("target_claim_id=?")
                    params.append(
                        privacy.record_id(row["target_claim_id"], "claim")
                        if row["target_claim_id"]
                        else None
                    )
                if has_cart:
                    sets.append("closing_artifact_id=?")
                    params.append(
                        privacy.record_id(row["closing_artifact_id"], "art")
                        if row["closing_artifact_id"]
                        else None
                    )
                params.append(row["rowid"])
                conn.execute(
                    f"UPDATE hypotheses SET {', '.join(sets)} WHERE rowid=?",  # nosec B608 - fixed col names
                    params,
                )

        for row in conn.execute("SELECT rowid, record_json FROM iterations").fetchall():
            conn.execute(
                "UPDATE iterations SET record_json=? WHERE rowid=?",
                (privacy.json(row["record_json"]), row["rowid"]),
            )

        if _table_exists(conn, "ai_insights"):
            for row in conn.execute(
                "SELECT rowid, insight_id, summary, payload_json, cited_artifact_ids_json FROM ai_insights"
            ).fetchall():
                conn.execute(
                    """UPDATE ai_insights
                       SET insight_id=?, summary=?, payload_json=?, cited_artifact_ids_json=?
                       WHERE rowid=?""",
                    (
                        privacy.record_id(row["insight_id"], "ins"),
                        privacy.text(row["summary"]),
                        privacy.json(row["payload_json"]),
                        privacy.json(row["cited_artifact_ids_json"], "cited_artifact_ids"),
                        row["rowid"],
                    ),
                )

        conn.execute("COMMIT")
        # Rebuild database pages so scrubbed PII cannot linger in SQLite freelist pages.
        conn.execute("VACUUM")
    finally:
        conn.close()


def _sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _atomic_write_bytes(path: Path, data: bytes) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(f".{path.name}.tmp.{os.getpid()}")
    tmp.write_bytes(data)
    os.replace(tmp, path)


def _row_to_policy_event(row: sqlite3.Row) -> PolicyAuditEvent:
    raw_details = row["details_json"] if "details_json" in row.keys() else "{}"
    try:
        details = json.loads(raw_details or "{}")
        if not isinstance(details, dict):
            details = {}
    except ValueError:
        details = {}
    return PolicyAuditEvent(
        seq=int(row["seq"]),
        event_id=str(row["event_id"]),
        investigation_id=str(row["investigation_id"]),
        timestamp_utc=str(row["timestamp_utc"]),
        tool_id=str(row["tool_id"]),
        entity_id=str(row["entity_id"] or ""),
        execution_mode=str(row["execution_mode"] or ""),
        impact_level=str(row["impact_level"] or ""),
        profile=str(row["profile"] or ""),
        allowed=bool(row["allowed"]),
        error_code=row["error_code"],
        rule_reason_code=str(row["rule_reason_code"]),
        params_sha256=str(row["params_sha256"]),
        targets_sha256=str(row["targets_sha256"]),
        roe_id=str(row["roe_id"] or ""),
        roe_signer_key_id=str(row["roe_signer_key_id"] or ""),
        roe_trust_status=str(row["roe_trust_status"] or ""),
        details=details,
        prev_hash=str(row["prev_hash"]),
        entry_hash=str(row["entry_hash"]),
    )


def _load_case_roe_and_audit(
    db_path: Path,
    target_id: str,
) -> tuple[Optional[dict[str, Any]], list[PolicyAuditEvent]]:
    roe_dict: Optional[dict[str, Any]] = None
    events: list[PolicyAuditEvent] = []
    conn = sqlite3.connect(str(db_path))
    conn.row_factory = sqlite3.Row
    try:
        conn.execute("PRAGMA trusted_schema = OFF;")
        if _table_exists(conn, "investigations"):
            row = conn.execute(
                "SELECT config_json FROM investigations WHERE target_id=?",
                (target_id,),
            ).fetchone()
            if row is not None and row["config_json"]:
                try:
                    cfg = json.loads(row["config_json"])
                    if isinstance(cfg, dict):
                        scope_raw = cfg.get("scope")
                        if isinstance(scope_raw, dict) and isinstance(scope_raw.get("roe"), dict):
                            roe_dict = scope_raw["roe"]
                except ValueError:
                    pass
        if _table_exists(conn, "policy_audit_log"):
            rows = conn.execute(
                "SELECT * FROM policy_audit_log WHERE investigation_id=? ORDER BY seq ASC",
                (target_id,),
            ).fetchall()
            events = [_row_to_policy_event(r) for r in rows]
    finally:
        conn.close()
    return roe_dict, events


def _verify_audit_events(events: list[PolicyAuditEvent]) -> tuple[bool, list[str], str]:
    errors: list[str] = []
    expected_prev = GENESIS_HASH
    for idx, event in enumerate(events, start=1):
        if event.seq != idx:
            errors.append(f"policy_audit_log seq mismatch at index {idx}: got {event.seq}")
        if event.prev_hash != expected_prev:
            errors.append(
                f"policy_audit_log seq {event.seq} prev_hash mismatch: expected {expected_prev}, got {event.prev_hash}"
            )
        recomputed = chain_hash(event.prev_hash, event.hashable_payload())
        if event.entry_hash != recomputed:
            errors.append(
                f"policy_audit_log seq {event.seq} entry_hash mismatch: expected {recomputed}, got {event.entry_hash}"
            )
        expected_prev = event.entry_hash
    return (len(errors) == 0, errors, expected_prev)


def _scrub_and_rechain_audit_rows(
    db_path: Path,
    events: list[PolicyAuditEvent],
    privacy: ExportRedaction,
) -> tuple[list[PolicyAuditEvent], bool]:
    """Scrub PII, remap event IDs, and blind audit hashes, then re-chain."""
    if not events:
        return [], False

    changed = False
    scrubbed_candidates: list[PolicyAuditEvent] = []
    for ev in events:
        updates: dict[str, Any] = {}
        new_event_id = privacy.record_id(ev.event_id, "paudit")
        if new_event_id != ev.event_id:
            updates["event_id"] = new_event_id
        for digest_field in ("params_sha256", "targets_sha256"):
            orig_digest = getattr(ev, digest_field)
            if isinstance(orig_digest, str) and orig_digest:
                blinded = privacy.remember_digest(orig_digest, length=64, tag=digest_field)
                if blinded != orig_digest:
                    updates[digest_field] = blinded
        if isinstance(ev.entity_id, str) and ev.entity_id:
            new_eid = (
                privacy.entity_id(ev.entity_id)
                if ev.entity_id in privacy._ids
                else privacy.text(ev.entity_id)
            )
            if new_eid != ev.entity_id:
                updates["entity_id"] = new_eid
        for field_name in (
            "tool_id",
            "execution_mode",
            "impact_level",
            "profile",
            "error_code",
            "rule_reason_code",
            "roe_id",
            "roe_signer_key_id",
            "roe_trust_status",
        ):
            orig_val = getattr(ev, field_name)
            if isinstance(orig_val, str) and orig_val:
                new_val = privacy.text(orig_val)
                if new_val != orig_val:
                    updates[field_name] = new_val
        if ev.details:
            new_details = privacy.value(ev.details)
            if isinstance(new_details, dict) and new_details != ev.details:
                updates["details"] = new_details
        if updates:
            changed = True
            scrubbed_candidates.append(ev.model_copy(update=updates))
        else:
            raw_line = json.dumps(ev.model_dump(mode="json"), sort_keys=True, ensure_ascii=False)
            if privacy.text(raw_line) != raw_line:
                changed = True
            scrubbed_candidates.append(ev)

    if not changed:
        return list(events), False

    rechained: list[PolicyAuditEvent] = []
    prev_hash = GENESIS_HASH
    for idx, ev in enumerate(scrubbed_candidates, start=1):
        updated = ev.model_copy(update={"seq": idx, "prev_hash": prev_hash, "entry_hash": ""})
        entry_hash = chain_hash(prev_hash, updated.hashable_payload())
        rechained.append(updated.model_copy(update={"entry_hash": entry_hash}))
        prev_hash = entry_hash

    conn = sqlite3.connect(str(db_path))
    try:
        conn.execute("PRAGMA trusted_schema = OFF;")
        cols = {row[1] for row in conn.execute("PRAGMA table_info(policy_audit_log)").fetchall()}
        has_details = "details_json" in cols
        conn.execute("BEGIN IMMEDIATE")
        for ev in rechained:
            if has_details:
                conn.execute(
                    """
                    UPDATE policy_audit_log
                    SET event_id=?, tool_id=?, entity_id=?, execution_mode=?, impact_level=?,
                        profile=?, error_code=?, rule_reason_code=?, params_sha256=?,
                        targets_sha256=?, roe_id=?, roe_signer_key_id=?, roe_trust_status=?,
                        details_json=?, prev_hash=?, entry_hash=?
                    WHERE investigation_id=? AND seq=?
                    """,
                    (
                        ev.event_id,
                        ev.tool_id,
                        ev.entity_id,
                        ev.execution_mode,
                        ev.impact_level,
                        ev.profile,
                        ev.error_code,
                        ev.rule_reason_code,
                        ev.params_sha256,
                        ev.targets_sha256,
                        ev.roe_id,
                        ev.roe_signer_key_id,
                        ev.roe_trust_status,
                        json.dumps(ev.details or {}, sort_keys=True, ensure_ascii=False),
                        ev.prev_hash,
                        ev.entry_hash,
                        ev.investigation_id,
                        int(ev.seq),
                    ),
                )
            else:
                conn.execute(
                    """
                    UPDATE policy_audit_log
                    SET event_id=?, tool_id=?, entity_id=?, execution_mode=?, impact_level=?,
                        profile=?, error_code=?, rule_reason_code=?, params_sha256=?,
                        targets_sha256=?, roe_id=?, roe_signer_key_id=?, roe_trust_status=?,
                        prev_hash=?, entry_hash=?
                    WHERE investigation_id=? AND seq=?
                    """,
                    (
                        ev.event_id,
                        ev.tool_id,
                        ev.entity_id,
                        ev.execution_mode,
                        ev.impact_level,
                        ev.profile,
                        ev.error_code,
                        ev.rule_reason_code,
                        ev.params_sha256,
                        ev.targets_sha256,
                        ev.roe_id,
                        ev.roe_signer_key_id,
                        ev.roe_trust_status,
                        ev.prev_hash,
                        ev.entry_hash,
                        ev.investigation_id,
                        int(ev.seq),
                    ),
                )
        conn.execute("COMMIT")
        conn.execute("VACUUM")
    finally:
        conn.close()

    return rechained, True


class VerificationReport(BaseModel):
    """Cryptographic + structural verification report for a case bundle / ProofPack."""

    model_config = ConfigDict(extra="forbid")

    valid: bool
    version: str = ""
    format: str = ""
    target_id: str = ""
    signed: bool = False
    signature_valid: bool = False
    trusted_key_verified: bool = False
    self_signed_consistent: bool = False
    trust_status: Literal["verified_trusted", "self_signed_unpinned", "unsigned", "invalid"] = "invalid"
    signer_key_id: str = ""
    public_key_b64: str = ""
    chain_valid: bool = False
    chain_event_count: int = 0
    chain_head_sha256: str = GENESIS_HASH
    audit_chain_redacted: bool = False
    roe_present: bool = False
    roe_id: str = ""
    roe_trust_status: Literal["verified_trusted", "self_signed_unpinned", "unsigned", "invalid"] = "unsigned"
    roe_trusted_key_verified: bool = False
    roe_self_signed_consistent: bool = False
    files_verified: int = 0
    errors: list[str] = Field(default_factory=list)
    warnings: list[str] = Field(default_factory=list)


def export_case_bundle(
    state_root: Path | str | None,
    target_id: str,
    out_path: Path | str | None = None,
    *,
    redact_pii: bool = False,
    keep_stripped_media: bool = False,
    investigations_dir: Path | str | None = None,
    sign_key: bytes | str | Path | None = None,
    signer_key_id: str | None = None,
    _privacy: ExportRedaction | None = None,
) -> tuple[bytes, dict[str, Any]]:
    """Export an investigation into a self-contained, SHA-256-verified ``.osintcase.zip``."""
    from hub.tools.visual_harvester import strip_image_metadata

    tid = _validate_target_id(target_id)
    case_dir = _resolve_export_case_dir(state_root, tid, investigations_dir=investigations_dir)
    src_db = case_dir / "erkg.sqlite3"
    if not src_db.is_file():
        raise FileNotFoundError(f"Missing erkg.sqlite3 for {tid!r}")

    loaded_priv = load_private_key(sign_key) if sign_key is not None else None
    derived_pub_b64 = public_key_b64_from_private(loaded_priv) if loaded_priv is not None else ""
    effective_key_id = (
        (str(signer_key_id).strip() if signer_key_id else "") or key_fingerprint(derived_pub_b64)
        if loaded_priv is not None
        else ""
    )

    omitted_media_count = 0
    stripped_media_count = 0
    audit_chain_redacted = False
    with tempfile.TemporaryDirectory(prefix="osint_bundle_export_") as tmp_dir:
        tmp_path = Path(tmp_dir)
        staged_db = tmp_path / "erkg.sqlite3"

        src_conn = sqlite3.connect(str(src_db), timeout=5.0)
        dst_conn = sqlite3.connect(str(staged_db))
        try:
            src_conn.backup(dst_conn)
            dst_conn.execute("PRAGMA journal_mode=DELETE;")
            dst_conn.commit()
        finally:
            dst_conn.close()
            src_conn.close()

        roe_dict, audit_events = _load_case_roe_and_audit(staged_db, tid)

        privacy = _privacy or ExportRedaction()
        if redact_pii:
            _scrub_sqlite_copy(staged_db, privacy, omit_media=not keep_stripped_media)
            if roe_dict and privacy.value(roe_dict) != roe_dict:
                raise ValueError("Signed authorization contains private data. Prepare a report-only delivery.")
            if audit_events:
                audit_events, audit_chain_redacted = _scrub_and_rechain_audit_rows(
                    staged_db, audit_events, privacy
                )

        db_bytes = staged_db.read_bytes()
        files_manifest: dict[str, dict[str, Any]] = {
            "erkg.sqlite3": {
                "sha256": _sha256_bytes(db_bytes),
                "size": len(db_bytes),
            }
        }
        archive_entries: list[tuple[str, bytes]] = [("erkg.sqlite3", db_bytes)]

        if loaded_priv is not None or audit_events:
            jsonl_lines = [
                json.dumps(
                    ev.model_dump(mode="json"),
                    sort_keys=True,
                    separators=(",", ":"),
                    ensure_ascii=False,
                )
                for ev in audit_events
            ]
            jsonl_bytes = ("\n".join(jsonl_lines) + ("\n" if jsonl_lines else "")).encode("utf-8")
            files_manifest["policy_audit_log.jsonl"] = {
                "sha256": _sha256_bytes(jsonl_bytes),
                "size": len(jsonl_bytes),
            }
            archive_entries.append(("policy_audit_log.jsonl", jsonl_bytes))

        if roe_dict is not None:
            roe_bytes = json.dumps(roe_dict, indent=2, sort_keys=True, ensure_ascii=False).encode("utf-8")
            files_manifest["roe.json"] = {
                "sha256": _sha256_bytes(roe_bytes),
                "size": len(roe_bytes),
            }
            archive_entries.append(("roe.json", roe_bytes))

        raw_dir = case_dir / "raw"
        if raw_dir.is_dir():
            for child in sorted(raw_dir.iterdir(), key=lambda p: p.name):
                if child.is_symlink() or not child.is_file():
                    continue
                if child.name.lower() in _SECRET_KEY_NAMES or child.suffix.lower() in _SECRET_KEY_EXTENSIONS:
                    continue
                if not _SAFE_RAW_NAME_RE.match(child.name) or child.name in {".", ".."}:
                    continue
                is_media_ext = child.suffix.lower() in _SAFE_MEDIA_EXTENSIONS
                if is_media_ext and redact_pii and not keep_stripped_media:
                    omitted_media_count += 1
                    continue
                raw_bytes = child.read_bytes()
                if is_media_ext and redact_pii and keep_stripped_media:
                    try:
                        raw_bytes = strip_image_metadata(raw_bytes)
                        stripped_media_count += 1
                    except ValueError:
                        omitted_media_count += 1
                        continue
                elif redact_pii and child.suffix.lower() in _TEXT_RAW_EXTENSIONS:
                    text = raw_bytes.decode("utf-8", errors="replace")
                    if child.suffix.lower() == ".json":
                        text = privacy.json(text)
                    elif child.suffix.lower() in {".jsonl", ".ndjson"}:
                        text = "\n".join(privacy.json(line) for line in text.splitlines())
                    else:
                        text = privacy.text(text)
                    raw_bytes = text.encode("utf-8")
                elif redact_pii:
                    raise ValueError("Cannot safely redact a binary attachment. Prepare a report-only delivery.")
                name = privacy.filename(child.name) if redact_pii else child.name
                arc_name = f"raw/{name}"
                files_manifest[arc_name] = {
                    "sha256": _sha256_bytes(raw_bytes),
                    "size": len(raw_bytes),
                }
                archive_entries.append((arc_name, raw_bytes))

        media_dir = case_dir / "media"
        if media_dir.is_dir():
            for child in sorted(media_dir.iterdir(), key=lambda p: p.name):
                if child.is_symlink() or not child.is_file():
                    continue
                if not _SAFE_RAW_NAME_RE.match(child.name) or child.name in {".", ".."}:
                    continue
                if child.suffix.lower() not in _SAFE_MEDIA_EXTENSIONS:
                    continue
                if redact_pii and not keep_stripped_media:
                    omitted_media_count += 1
                    continue
                media_bytes = child.read_bytes()
                if redact_pii and keep_stripped_media:
                    try:
                        media_bytes = strip_image_metadata(media_bytes)
                        stripped_media_count += 1
                    except ValueError:
                        omitted_media_count += 1
                        continue
                name = privacy.filename(child.name) if redact_pii else child.name
                arc_name = f"media/{name}"
                files_manifest[arc_name] = {
                    "sha256": _sha256_bytes(media_bytes),
                    "size": len(media_bytes),
                }
                archive_entries.append((arc_name, media_bytes))

        extra_meta_entries = 2 if loaded_priv is not None else 1
        if len(archive_entries) + extra_meta_entries > MAX_BUNDLE_MEMBERS:
            raise ValueError(
                f"Bundle member count ({len(archive_entries) + extra_meta_entries}) exceeds MAX_BUNDLE_MEMBERS ({MAX_BUNDLE_MEMBERS})"
            )

        total_uncompressed = sum(len(data) for _, data in archive_entries)
        if total_uncompressed > MAX_UNCOMPRESSED_BYTES:
            raise ValueError(
                f"Uncompressed case size ({total_uncompressed} bytes) exceeds MAX_UNCOMPRESSED_BYTES"
            )

        chain_head_sha256 = audit_events[-1].entry_hash if audit_events else GENESIS_HASH
        manifest: dict[str, Any] = {
            "format": BUNDLE_FORMAT,
            "version": PROOFPACK_FORMAT_VERSION if loaded_priv is not None else BUNDLE_FORMAT_VERSION,
            "target_id": tid,
            "exported_at": utc_now(),
            "redacted": bool(redact_pii),
            "keep_stripped_media": bool(keep_stripped_media),
            "omitted_media_count": omitted_media_count,
            "stripped_media_count": stripped_media_count,
            "signed": bool(loaded_priv is not None),
            "chain_head_sha256": chain_head_sha256,
            "policy_audit_event_count": len(audit_events),
            "audit_chain_redacted": bool(audit_chain_redacted),
            "files": files_manifest,
        }
        if roe_dict is not None:
            manifest["roe_id"] = str(roe_dict.get("roe_id") or "")
            manifest["roe_signer_key_id"] = str(roe_dict.get("signer_key_id") or "")
        if loaded_priv is not None:
            manifest["signature_algorithm"] = "ed25519"
            manifest["signer_key_id"] = effective_key_id
            manifest["public_key_b64"] = derived_pub_b64

        manifest_bytes = json.dumps(manifest, indent=2, sort_keys=True).encode("utf-8")
        sig_bytes: Optional[bytes] = None
        if loaded_priv is not None:
            sig_bytes = sign_bytes(manifest_bytes, loaded_priv).encode("ascii")

        buf = io.BytesIO()
        with zipfile.ZipFile(buf, mode="w", compression=zipfile.ZIP_DEFLATED, compresslevel=6) as zf:
            zf.writestr("manifest.json", manifest_bytes)
            if sig_bytes is not None:
                zf.writestr("manifest.sig", sig_bytes)
            for arc_name, data in archive_entries:
                zf.writestr(arc_name, data)

        zip_bytes = buf.getvalue()
        if len(zip_bytes) > MAX_BUNDLE_BYTES:
            raise ValueError(
                f"Bundle size ({len(zip_bytes)} bytes) exceeds MAX_BUNDLE_BYTES ({MAX_BUNDLE_BYTES})"
            )

    if out_path is not None:
        _atomic_write_bytes(Path(out_path), zip_bytes)

    return zip_bytes, manifest


def _validate_archive_member(info: zipfile.ZipInfo) -> str:
    name = info.filename
    if not name or "\x00" in name or "\\" in name or ":" in name or name.startswith("/"):
        raise ValueError(f"Unsafe bundle member path: {name!r}")
    if info.is_dir() or name.endswith("/"):
        raise ValueError(f"Unexpected directory entry in bundle: {name!r}")

    unix_mode = (info.external_attr >> 16) & 0o170000
    if unix_mode == 0o120000:
        raise ValueError(f"Symlink entry rejected in bundle: {name!r}")
    if unix_mode not in (0, 0o100000):
        raise ValueError(f"Unsupported special file mode in bundle: {name!r}")

    parts = name.split("/")
    if any(part in {"", ".", ".."} or ".." in part for part in parts):
        raise ValueError(f"Path traversal rejected in bundle member: {name!r}")
    leaf = Path(parts[-1])
    if leaf.name.lower() in _SECRET_KEY_NAMES or leaf.suffix.lower() in _SECRET_KEY_EXTENSIONS:
        raise ValueError(f"Secret key material rejected in bundle: {name!r}")

    if name in {"manifest.json", "manifest.sig", "erkg.sqlite3", "roe.json", "policy_audit_log.jsonl"}:
        return name
    if len(parts) == 2 and parts[0] == "raw" and _SAFE_RAW_NAME_RE.match(parts[1]):
        return name
    if (
        len(parts) == 2
        and parts[0] == "media"
        and _SAFE_RAW_NAME_RE.match(parts[1])
        and Path(parts[1]).suffix.lower() in _SAFE_MEDIA_EXTENSIONS
    ):
        return name
    raise ValueError(f"Unexpected bundle member path: {name!r}")


def _rewrite_db_target_id(db_path: Path, old_id: str, new_id: str) -> None:
    try:
        conn = sqlite3.connect(str(db_path))
    except sqlite3.Error as exc:
        raise ValueError(f"Invalid SQLite database in bundle: {exc}") from exc
    conn.row_factory = sqlite3.Row
    try:
        conn.execute("PRAGMA trusted_schema = OFF;")
        conn.execute("PRAGMA foreign_keys = OFF;")
        conn.execute("BEGIN IMMEDIATE")

        row = conn.execute(
            "SELECT config_json FROM investigations WHERE target_id=?",
            (old_id,),
        ).fetchone()
        if row is not None:
            try:
                cfg = json.loads(row["config_json"] or "{}")
                if isinstance(cfg, dict):
                    cfg["target_id"] = new_id
                cfg_json = json.dumps(cfg, ensure_ascii=False)
            except ValueError:
                cfg_json = row["config_json"]
            conn.execute(
                "UPDATE investigations SET target_id=?, config_json=? WHERE target_id=?",
                (new_id, cfg_json, old_id),
            )

        for table in (
            "artifacts",
            "entities",
            "entity_aliases",
            "claims",
            "contradictions",
            "execution_ledger",
            "hypotheses",
            "iterations",
        ):
            if _table_exists(conn, table):
                # `table` is constrained to the hardcoded allowlist tuple above.
                conn.execute(
                    f"UPDATE {table} SET investigation_id=? WHERE investigation_id=?",  # nosec B608
                    (new_id, old_id),
                )
        if _table_exists(conn, "ai_insights"):
            conn.execute(
                "UPDATE ai_insights SET investigation_id=? WHERE investigation_id=?",
                (new_id, old_id),
            )
        if _table_exists(conn, "policy_audit_log"):
            rows = conn.execute(
                "SELECT * FROM policy_audit_log WHERE investigation_id=? ORDER BY seq ASC",
                (old_id,),
            ).fetchall()
            prev_hash = GENESIS_HASH
            for idx, r in enumerate(rows, start=1):
                ev = _row_to_policy_event(r).model_copy(
                    update={"investigation_id": new_id, "seq": idx, "prev_hash": prev_hash, "entry_hash": ""}
                )
                entry_hash = chain_hash(prev_hash, ev.hashable_payload())
                conn.execute(
                    "UPDATE policy_audit_log SET investigation_id=?, seq=?, prev_hash=?, entry_hash=? "
                    "WHERE investigation_id=? AND seq=?",
                    (new_id, idx, prev_hash, entry_hash, old_id, int(r["seq"])),
                )
                prev_hash = entry_hash
        conn.execute("COMMIT")
    except sqlite3.Error as exc:
        raise ValueError(f"Invalid SQLite database in bundle: {exc}") from exc
    finally:
        conn.close()


def _verify_sqlite_integrity(db_path: Path, expected_target_id: str) -> None:
    try:
        conn = sqlite3.connect(str(db_path))
    except sqlite3.Error as exc:
        raise ValueError(f"Invalid SQLite database in bundle: {exc}") from exc
    try:
        conn.execute("PRAGMA trusted_schema = OFF;")
        # A structurally valid SQLite file can still contain active schema
        # objects. No supported case schema uses these, even before rename.
        if conn.execute(
            "SELECT 1 FROM sqlite_master WHERE type IN ('trigger', 'view') LIMIT 1"
        ).fetchone():
            raise ValueError("Bundle database cannot contain triggers or views")
        rows = conn.execute("PRAGMA integrity_check;").fetchall()
        if not rows or len(rows) != 1 or str(rows[0][0]).lower() != "ok":
            raise ValueError(f"SQLite integrity_check failed: {rows}")
        if not _table_exists(conn, "investigations"):
            raise ValueError("Bundle database missing 'investigations' table")
        inv_row = conn.execute(
            "SELECT target_id FROM investigations WHERE target_id=?",
            (expected_target_id,),
        ).fetchone()
        if inv_row is None:
            raise ValueError(f"Bundle database missing investigation {expected_target_id!r}")
    except sqlite3.Error as exc:
        raise ValueError(f"Invalid SQLite database in bundle: {exc}") from exc
    finally:
        conn.close()


def _open_bundle_stream(source: bytes | Path | str) -> tuple[io.BytesIO | Path, int]:
    if isinstance(source, (bytes, bytearray)):
        raw_zip = bytes(source)
        if len(raw_zip) > MAX_BUNDLE_BYTES:
            raise ValueError(f"Bundle exceeds MAX_BUNDLE_BYTES ({MAX_BUNDLE_BYTES})")
        return io.BytesIO(raw_zip), len(raw_zip)
    src_path = Path(source).expanduser()
    if not src_path.is_file():
        raise FileNotFoundError(f"Bundle not found: {src_path}")
    zip_source_bytes = src_path.stat().st_size
    if zip_source_bytes > MAX_BUNDLE_BYTES:
        raise ValueError(f"Bundle exceeds MAX_BUNDLE_BYTES ({MAX_BUNDLE_BYTES})")
    return src_path, zip_source_bytes


def _flatten_key_args(*items: Any) -> list[Any]:
    out: list[Any] = []
    for item in items:
        if item is None:
            continue
        if isinstance(item, (list, tuple, set)):
            out.extend(list(item))
        else:
            out.append(item)
    return out


def _extract_and_verify_bundle(
    zip_stream: io.BytesIO | Path,
    zip_source_bytes: int,
    staged_case: Path,
    *,
    public_key_pem: bytes | str | Path | None = None,
    bundle_pubkey: bytes | str | Path | None = None,
    trusted_pubkey: bytes | str | Path | None = None,
    roe_trusted_pubkeys: Any = None,
    require_signature: bool = False,
) -> tuple[VerificationReport, Optional[dict[str, Any]]]:
    """Extract ZIP members safely into ``staged_case`` and run full structural + crypto verification."""
    errors: list[str] = []
    warnings: list[str] = []

    try:
        zf = zipfile.ZipFile(zip_stream, mode="r")
    except zipfile.BadZipFile as exc:
        return (
            VerificationReport(
                valid=False,
                trust_status="invalid",
                chain_valid=False,
                errors=[f"Invalid ZIP archive: {exc}"],
            ),
            None,
        )

    seen_names: set[str] = set()
    extracted_hashes: dict[str, tuple[str, int]] = {}
    try:
        with zf:
            infos = zf.infolist()
            if len(infos) > MAX_BUNDLE_MEMBERS:
                raise ValueError(
                    f"Bundle member count ({len(infos)}) exceeds MAX_BUNDLE_MEMBERS ({MAX_BUNDLE_MEMBERS})"
                )

            total_declared = 0
            for info in infos:
                clean_name = _validate_archive_member(info)
                if clean_name in seen_names:
                    raise ValueError(f"Duplicate bundle member rejected: {clean_name!r}")
                seen_names.add(clean_name)

                if info.file_size < 0:
                    raise ValueError(f"Negative file size in bundle: {clean_name!r}")
                total_declared += info.file_size
                if total_declared > MAX_UNCOMPRESSED_BYTES:
                    raise ValueError(
                        f"Declared uncompressed size exceeds MAX_UNCOMPRESSED_BYTES ({MAX_UNCOMPRESSED_BYTES})"
                    )
                if info.compress_size == 0 and info.file_size > 0:
                    raise ValueError(f"Suspicious zero compressed size for non-empty entry: {clean_name!r}")
                if info.compress_size > 0 and (info.file_size / info.compress_size) > MAX_COMPRESSION_RATIO:
                    raise ValueError(
                        f"Compression ratio exceeds MAX_COMPRESSION_RATIO ({MAX_COMPRESSION_RATIO}) for {clean_name!r}"
                    )

            if "manifest.json" not in seen_names or "erkg.sqlite3" not in seen_names:
                raise ValueError("Bundle must contain 'manifest.json' and 'erkg.sqlite3'")

            total_actual = 0
            staged_root_resolved = staged_case.resolve()
            for info in infos:
                dest_file = (staged_case / info.filename).resolve()
                if not dest_file.is_relative_to(staged_root_resolved):
                    raise ValueError(f"Escaping path rejected: {info.filename!r}")
                dest_file.parent.mkdir(parents=True, exist_ok=True)

                hasher = hashlib.sha256()
                entry_actual = 0
                with zf.open(info, mode="r") as src_fh, dest_file.open("wb") as dst_fh:
                    while True:
                        chunk = src_fh.read(_CHUNK_BYTES)
                        if not chunk:
                            break
                        entry_actual += len(chunk)
                        total_actual += len(chunk)
                        if total_actual > MAX_UNCOMPRESSED_BYTES:
                            raise ValueError(
                                f"Streamed uncompressed bytes exceed MAX_UNCOMPRESSED_BYTES ({MAX_UNCOMPRESSED_BYTES})"
                            )
                        if info.compress_size == 0 and entry_actual > 0:
                            raise ValueError(
                                f"Streamed data exceeds zero compressed size for {info.filename!r}"
                            )
                        if info.compress_size > 0 and (entry_actual / info.compress_size) > MAX_COMPRESSION_RATIO:
                            raise ValueError(
                                f"Streamed compression ratio exceeds MAX_COMPRESSION_RATIO for {info.filename!r}"
                            )
                        if zip_source_bytes > 0 and (total_actual / zip_source_bytes) > MAX_COMPRESSION_RATIO:
                            raise ValueError("Overall bundle compression ratio exceeds MAX_COMPRESSION_RATIO")
                        hasher.update(chunk)
                        dst_fh.write(chunk)

                if entry_actual != info.file_size:
                    raise ValueError(
                        f"ZIP header size mismatch for {info.filename!r}: "
                        f"declared={info.file_size}, actual={entry_actual}"
                    )
                if info.filename not in {"manifest.json", "manifest.sig"}:
                    extracted_hashes[info.filename] = (hasher.hexdigest(), entry_actual)
    except ValueError as exc:
        return (
            VerificationReport(
                valid=False,
                trust_status="invalid",
                chain_valid=False,
                errors=[str(exc)],
            ),
            None,
        )

    manifest_path = staged_case / "manifest.json"
    try:
        manifest_bytes = manifest_path.read_bytes()
        manifest = json.loads(manifest_bytes.decode("utf-8"))
    except (OSError, UnicodeDecodeError, ValueError) as exc:
        return (
            VerificationReport(
                valid=False,
                trust_status="invalid",
                chain_valid=False,
                errors=[f"Invalid manifest.json: {exc}"],
            ),
            None,
        )

    if not isinstance(manifest, dict):
        return (
            VerificationReport(
                valid=False,
                trust_status="invalid",
                chain_valid=False,
                errors=["manifest.json must be a JSON object"],
            ),
            None,
        )

    fmt = str(manifest.get("format") or "")
    version = str(manifest.get("version") or "")
    if fmt != BUNDLE_FORMAT:
        errors.append(f"Unsupported bundle format: {fmt!r}")
    if version not in SUPPORTED_BUNDLE_VERSIONS:
        errors.append(f"Unsupported bundle version: {version!r}")

    orig_target_id = ""
    try:
        orig_target_id = _validate_target_id(manifest.get("target_id"))
    except ValueError as exc:
        errors.append(str(exc))

    manifest_files = manifest.get("files")
    if not isinstance(manifest_files, dict) or "erkg.sqlite3" not in manifest_files:
        errors.append("manifest.json missing valid 'files' mapping")
        manifest_files = {}

    if manifest_files:
        extra_unhashed = sorted(set(extracted_hashes.keys()) - set(manifest_files.keys()))
        missing_from_archive = sorted(set(manifest_files.keys()) - set(extracted_hashes.keys()))
        if extra_unhashed:
            errors.append(
                f"Unexpected unhashed files in bundle not listed in manifest.json: {extra_unhashed}"
            )
        if missing_from_archive:
            errors.append(f"Bundle contents missing manifest.json entries: {missing_from_archive}")

    files_verified = 0
    for rel_path, meta in manifest_files.items():
        if not isinstance(meta, dict):
            errors.append(f"Invalid manifest entry for {rel_path!r}")
            continue
        if rel_path not in extracted_hashes:
            errors.append(f"Manifest entry missing from archive: {rel_path!r}")
            continue
        actual_sha, actual_size = extracted_hashes[rel_path]
        if str(meta.get("sha256") or "").lower() != actual_sha:
            errors.append(f"SHA-256 verification failed for {rel_path!r}")
            continue
        try:
            expected_size = int(meta.get("size", -1))
        except (TypeError, ValueError):
            expected_size = -1
        if expected_size != actual_size:
            errors.append(f"Byte size verification failed for {rel_path!r}")
            continue
        if rel_path.startswith("media/"):
            from hub.tools.visual_harvester import MAX_VISUAL_BYTES, validate_image_bytes

            raw_media = (staged_case / rel_path).read_bytes()
            if len(raw_media) > MAX_VISUAL_BYTES:
                errors.append(f"Media entry exceeds MAX_VISUAL_BYTES: {rel_path!r}")
                continue
            ok, reason, _fmt, _ext = validate_image_bytes(raw_media)
            if not ok:
                errors.append(f"Invalid media image {rel_path!r}: {reason}")
                continue
        files_verified += 1

    staged_db = staged_case / "erkg.sqlite3"
    db_ok = True
    if orig_target_id:
        try:
            _verify_sqlite_integrity(staged_db, orig_target_id)
        except ValueError as exc:
            db_ok = False
            errors.append(str(exc))
    else:
        db_ok = False

    db_events: list[PolicyAuditEvent] = []
    if db_ok:
        try:
            _db_roe, db_events = _load_case_roe_and_audit(staged_db, orig_target_id)
        except (sqlite3.Error, ValueError) as exc:
            db_ok = False
            errors.append(f"Failed reading policy_audit_log from erkg.sqlite3: {exc}")

    chain_valid = True
    chain_event_count = 0
    chain_head_sha256 = GENESIS_HASH
    audit_chain_redacted = bool(manifest.get("audit_chain_redacted", False))

    if "policy_audit_log.jsonl" in seen_names:
        jsonl_path = staged_case / "policy_audit_log.jsonl"
        try:
            raw_jsonl = jsonl_path.read_text(encoding="utf-8")
            parsed_events = [
                PolicyAuditEvent.model_validate_json(line)
                for line in raw_jsonl.splitlines()
                if line.strip()
            ]
        except (OSError, UnicodeDecodeError, ValueError) as exc:
            chain_valid = False
            errors.append(f"Invalid policy_audit_log.jsonl: {exc}")
            parsed_events = []
        if chain_valid:
            c_ok, c_errs, head_hash = _verify_audit_events(parsed_events)
            chain_event_count = len(parsed_events)
            chain_head_sha256 = head_hash
            if not c_ok:
                chain_valid = False
                errors.extend(c_errs)
            if "policy_audit_event_count" in manifest:
                try:
                    expected_count = int(manifest.get("policy_audit_event_count") or 0)
                except (TypeError, ValueError):
                    expected_count = -1
                if expected_count != chain_event_count:
                    chain_valid = False
                    errors.append(
                        f"manifest policy_audit_event_count mismatch: expected {expected_count}, got {chain_event_count}"
                    )
            if "chain_head_sha256" in manifest:
                expected_head = str(manifest.get("chain_head_sha256") or "")
                if expected_head != chain_head_sha256:
                    chain_valid = False
                    errors.append(
                        f"manifest chain_head_sha256 mismatch: expected {expected_head}, got {chain_head_sha256}"
                    )
            if db_ok and parsed_events != db_events:
                chain_valid = False
                errors.append("policy_audit_log.jsonl does not match erkg.sqlite3 policy_audit_log table")
    else:
        expected_manifest_count = 0
        if "policy_audit_event_count" in manifest:
            try:
                expected_manifest_count = int(manifest.get("policy_audit_event_count") or 0)
            except (TypeError, ValueError):
                expected_manifest_count = -1
        if expected_manifest_count != 0 or db_events:
            chain_valid = False
            errors.append("Missing policy_audit_log.jsonl for bundle with recorded policy audit events")
        elif "chain_head_sha256" in manifest and str(manifest.get("chain_head_sha256") or "") != GENESIS_HASH:
            chain_valid = False
            errors.append("manifest chain_head_sha256 is non-genesis without policy_audit_log.jsonl")

    env_pins: list[str] = []
    pinned_keys: list[str] = []
    roe_pins: list[str] = []
    pinned_key_error = False
    try:
        env_pins = env_trusted_pubkeys()
        explicit_bundle_pins = _flatten_key_args(bundle_pubkey, public_key_pem, trusted_pubkey)
        if explicit_bundle_pins:
            pinned_keys = resolve_trusted_pubkeys(explicit_bundle_pins, include_env=False)
        else:
            pinned_keys = list(env_pins)

        explicit_roe_pins = _flatten_key_args(roe_trusted_pubkeys)
        if explicit_roe_pins:
            roe_pins = resolve_trusted_pubkeys(explicit_roe_pins, include_env=False)
        elif env_pins:
            roe_pins = list(env_pins)
        else:
            shared_pins = _flatten_key_args(trusted_pubkey)
            roe_pins = (
                resolve_trusted_pubkeys(shared_pins, include_env=False) if shared_pins else []
            )
    except ValueError as exc:
        pinned_key_error = True
        errors.append(f"Invalid trusted public key parameter: {exc}")

    roe_present = False
    roe_id = str(manifest.get("roe_id") or "")
    roe_trust_status: Literal["verified_trusted", "self_signed_unpinned", "unsigned", "invalid"] = "unsigned"
    roe_trusted_key_verified = False
    roe_self_signed_consistent = False
    if "roe.json" in seen_names:
        roe_present = True
        try:
            roe_obj = RoEEnvelope.model_validate_json((staged_case / "roe.json").read_text(encoding="utf-8"))
            roe_id = roe_obj.roe_id
            if roe_obj.signature_b64 or roe_obj.public_key_b64:
                roe_res = verify_roe(
                    roe_obj,
                    trusted_pubkeys=roe_pins or None,
                    include_env=False,
                )
                roe_trust_status = roe_res.trust_status
                roe_trusted_key_verified = roe_res.trusted_key_verified
                roe_self_signed_consistent = roe_res.self_signed_consistent
                if roe_res.trust_status == "invalid":
                    errors.append(f"Invalid roe.json signature: {roe_res.reason}")
                elif roe_pins and roe_res.trust_status != "verified_trusted":
                    errors.append(
                        f"roe.json signer is {roe_res.trust_status} and does not match pinned RoE trusted key(s)"
                    )
            else:
                roe_trust_status = "unsigned"
                if roe_pins:
                    errors.append("roe.json is unsigned while trusted RoE key(s) are pinned")
        except (OSError, UnicodeDecodeError, ValueError) as exc:
            roe_trust_status = "invalid"
            errors.append(f"Invalid roe.json: {exc}")

    sig_present = "manifest.sig" in seen_names
    if sig_present and not bool(manifest.get("signed")) and version == BUNDLE_FORMAT_VERSION:
        errors.append("Unexpected manifest.sig present on bundle declaring signed=False and v2.0.0")
    is_signed = bool(manifest.get("signed")) or version == PROOFPACK_FORMAT_VERSION or sig_present
    signed = False
    signature_valid = False
    trusted_key_verified = False
    self_signed_consistent = False
    trust_status: Literal["verified_trusted", "self_signed_unpinned", "unsigned", "invalid"] = "invalid"
    signer_key_id = str(manifest.get("signer_key_id") or "")
    manifest_pub_b64 = ""
    raw_pub = str(manifest.get("public_key_b64") or "").strip()

    if is_signed:
        signed = True
        if not sig_present:
            trust_status = "invalid"
            errors.append("Signed bundle is missing manifest.sig")
        else:
            try:
                sig_b64 = (staged_case / "manifest.sig").read_text(encoding="utf-8", errors="strict").strip()
            except (OSError, UnicodeDecodeError) as exc:
                sig_b64 = ""
                errors.append(f"Invalid manifest.sig encoding: {exc}")

            if raw_pub:
                try:
                    _pub_obj, manifest_pub_b64, _emb_kid = parse_public_key(raw_pub)
                except ValueError as exc:
                    manifest_pub_b64 = ""
                    errors.append(f"Invalid manifest public_key_b64: {exc}")

            if sig_b64 and manifest_pub_b64:
                self_signed_consistent = verify_bytes(manifest_bytes, sig_b64, manifest_pub_b64)
            if sig_b64 and pinned_keys:
                for pk in pinned_keys:
                    if (not manifest_pub_b64 or pk == manifest_pub_b64) and verify_bytes(manifest_bytes, sig_b64, pk):
                        trusted_key_verified = True
                        if not manifest_pub_b64:
                            manifest_pub_b64 = pk
                        break

            if pinned_key_error:
                trust_status = "invalid"
            elif pinned_keys:
                if trusted_key_verified:
                    signature_valid = True
                    trust_status = "verified_trusted"
                elif self_signed_consistent:
                    signature_valid = True
                    trust_status = "self_signed_unpinned"
                    errors.append("Bundle signature is self-signed but not signed by any pinned trusted key")
                else:
                    signature_valid = False
                    trust_status = "invalid"
                    errors.append("Bundle Ed25519 signature verification failed")
            else:
                if self_signed_consistent:
                    signature_valid = True
                    trust_status = "self_signed_unpinned"
                    warnings.append(
                        "Bundle signature verified against embedded public_key_b64 only; no trusted key pinned"
                    )
                else:
                    signature_valid = False
                    trust_status = "invalid"
                    errors.append("Bundle Ed25519 signature verification failed")
    else:
        signed = False
        trust_status = "unsigned"
        if require_signature:
            errors.append("Unsigned bundle rejected because require_signature=True")
        elif pinned_keys:
            warnings.append("Trusted public key configured, but bundle is unsigned")

    if not signer_key_id and manifest_pub_b64:
        signer_key_id = key_fingerprint(manifest_pub_b64)

    valid = len(errors) == 0
    if not valid and trust_status == "verified_trusted":
        trust_status = "invalid"

    report = VerificationReport(
        valid=valid,
        version=version,
        format=fmt,
        target_id=orig_target_id,
        signed=signed,
        signature_valid=signature_valid,
        trusted_key_verified=trusted_key_verified,
        self_signed_consistent=self_signed_consistent,
        trust_status=trust_status,
        signer_key_id=signer_key_id,
        public_key_b64=manifest_pub_b64,
        chain_valid=chain_valid,
        chain_event_count=chain_event_count,
        chain_head_sha256=chain_head_sha256,
        audit_chain_redacted=audit_chain_redacted,
        roe_present=roe_present,
        roe_id=roe_id,
        roe_trust_status=roe_trust_status,
        roe_trusted_key_verified=roe_trusted_key_verified,
        roe_self_signed_consistent=roe_self_signed_consistent,
        files_verified=files_verified,
        errors=errors,
        warnings=warnings,
    )
    return report, manifest


def verify_case_bundle(
    source: bytes | Path | str,
    *,
    public_key_pem: bytes | str | Path | None = None,
    bundle_pubkey: bytes | str | Path | None = None,
    trusted_pubkey: bytes | str | Path | None = None,
    roe_trusted_pubkeys: Any = None,
    require_signature: bool = False,
) -> VerificationReport:
    """Independently verify ZIP integrity, file hashes, hash chain, RoE, and Ed25519 signature."""
    try:
        zip_stream, zip_source_bytes = _open_bundle_stream(source)
    except ValueError as exc:
        return VerificationReport(
            valid=False,
            trust_status="invalid",
            chain_valid=False,
            errors=[str(exc)],
        )

    with tempfile.TemporaryDirectory(prefix="osint_bundle_verify_") as tmp_dir:
        report, _manifest = _extract_and_verify_bundle(
            zip_stream,
            zip_source_bytes,
            Path(tmp_dir) / "case",
            public_key_pem=public_key_pem,
            bundle_pubkey=bundle_pubkey,
            trusted_pubkey=trusted_pubkey,
            roe_trusted_pubkeys=roe_trusted_pubkeys,
            require_signature=require_signature,
        )
        return report


def import_case_bundle(
    state_root: Path | str | None,
    source: bytes | Path | str,
    *,
    overwrite: bool = False,
    new_target_id: str | None = None,
    investigations_dir: Path | str | None = None,
    require_signature: bool = False,
    trusted_pubkey: bytes | str | Path | None = None,
) -> dict[str, Any]:
    """Validate and atomically import a ``.osintcase.zip`` bundle into ``investigations/<target_id>/``."""
    zip_stream, zip_source_bytes = _open_bundle_stream(source)

    inv_root = _resolve_import_inv_dir(state_root, investigations_dir=investigations_dir)
    inv_root.mkdir(parents=True, exist_ok=True)

    with tempfile.TemporaryDirectory(dir=inv_root, prefix=".import_staging_") as staging_parent:
        staged_case = Path(staging_parent) / "case"
        staged_case.mkdir(parents=True, exist_ok=True)
        (staged_case / "raw").mkdir(exist_ok=True)
        (staged_case / "media").mkdir(exist_ok=True)
        (staged_case / "scratch").mkdir(exist_ok=True)

        report, manifest = _extract_and_verify_bundle(
            zip_stream,
            zip_source_bytes,
            staged_case,
            trusted_pubkey=trusted_pubkey,
            require_signature=require_signature,
        )
        if not report.valid or manifest is None:
            raise ValueError("; ".join(report.errors) or "Bundle verification failed")

        orig_target_id = _validate_target_id(manifest.get("target_id"))
        final_target_id = (
            _validate_target_id(new_target_id) if new_target_id is not None else orig_target_id
        )
        manifest_files = manifest.get("files") or {}

        for artifact_file in ("manifest.json", "manifest.sig", "roe.json", "policy_audit_log.jsonl"):
            (staged_case / artifact_file).unlink(missing_ok=True)

        staged_db = staged_case / "erkg.sqlite3"
        if final_target_id != orig_target_id:
            _rewrite_db_target_id(staged_db, orig_target_id, final_target_id)
            _verify_sqlite_integrity(staged_db, final_target_id)

        dest_dir = (inv_root / final_target_id).resolve()
        if not dest_dir.is_relative_to(inv_root.resolve()) or dest_dir == inv_root.resolve():
            raise ValueError(f"Resolved destination escapes investigations root: {dest_dir}")

        if dest_dir.exists():
            if not overwrite:
                raise FileExistsError(
                    f"Investigation {final_target_id!r} already exists at {dest_dir}"
                )
            backup_dir = Path(staging_parent) / "prev_backup"
            os.replace(str(dest_dir), str(backup_dir))
            try:
                os.replace(str(staged_case), str(dest_dir))
            except BaseException:
                if backup_dir.exists() and not dest_dir.exists():
                    os.replace(str(backup_dir), str(dest_dir))
                raise
            shutil.rmtree(backup_dir, ignore_errors=True)
        else:
            os.replace(str(staged_case), str(dest_dir))

    return {
        "status": "ok",
        "target_id": final_target_id,
        "imported_from": orig_target_id,
        "redacted": bool(manifest.get("redacted", False)),
        "path": str(dest_dir),
        "file_count": len(manifest_files),
        "manifest": manifest,
        "verification": report.model_dump(mode="json"),
    }


__all__ = [
    "BUNDLE_FORMAT",
    "BUNDLE_FORMAT_VERSION",
    "PROOFPACK_FORMAT_VERSION",
    "SUPPORTED_BUNDLE_VERSIONS",
    "BUNDLE_EXTENSION",
    "MAX_BUNDLE_BYTES",
    "MAX_UNCOMPRESSED_BYTES",
    "MAX_COMPRESSION_RATIO",
    "MAX_BUNDLE_MEMBERS",
    "VerificationReport",
    "redact_pii_text",
    "redact_pii_json",
    "export_case_bundle",
    "verify_case_bundle",
    "import_case_bundle",
]
