"""Comprehensive tests for Card 10 — review projections, exclusions, and atomic freeze."""

from __future__ import annotations

import hashlib
import json
import os
import sqlite3
import zipfile
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from hub import review
from hub.bundle import verify_case_bundle
from hub.demo import DEMO_TARGET_ID, seed_demo_case
from hub.erkg.store import ERKGStore, SCHEMA_VERSION
from hub.models import (
    EntityType,
    EpistemicStatus,
    EvidenceArtifact,
    InvestigationConfig,
    InvestigationState,
    RunStatus,
    ScopeConfig,
    utc_now,
)
from hub.reporting import build_dossier, redact_dossier_pii, render_html, render_markdown
from hub.security.signing import generate_keypair
from hub.service import InvestigationService
from hub.web import create_app


def _make_service(tmp_path: Path) -> tuple[InvestigationService, Path]:
    inv_root = tmp_path / "investigations"
    inv_root.mkdir(parents=True, exist_ok=True)
    return InvestigationService(state_root=inv_root), inv_root


def _seed_aurora(tmp_path: Path) -> tuple[InvestigationService, Path, Path]:
    svc, inv_root = _make_service(tmp_path)
    seed_demo_case(investigations_dir=inv_root, overwrite=True)
    return svc, inv_root, inv_root / DEMO_TARGET_ID


def _make_minimal_case(
    inv_root: Path,
    target_id: str,
    *,
    title: str = "",
    raw_input: str = "secret.person@private.example",
    run_status: RunStatus = RunStatus.COMPLETED,
    with_file: bool = True,
    with_conflict: bool = False,
    with_edge_conflict: bool = False,
) -> Path:
    case_dir = inv_root / target_id
    raw_dir = case_dir / "raw"
    raw_dir.mkdir(parents=True, exist_ok=True)
    store = ERKGStore(case_dir / "erkg.sqlite3", investigation_id=target_id)
    try:
        now = utc_now()
        store.create_investigation(InvestigationState(
            target_id=target_id,
            raw_input=raw_input,
            title=title,
            created_at=now,
            updated_at=now,
            status=run_status,
            config=InvestigationConfig(
                target_id=target_id,
                raw_input=raw_input,
                scope=ScopeConfig(allow_domains=["example.test"]),
            ),
        ))
        raw_bytes = b"synthetic evidence payload alpha\n"
        raw_path_str: str | None = None
        if with_file:
            p = raw_dir / "001_dns.txt"
            p.write_bytes(raw_bytes)
            raw_path_str = "raw/001_dns.txt"
        sha = hashlib.sha256(raw_bytes).hexdigest()
        store.add_artifact(EvidenceArtifact(
            artifact_id="art_001",
            investigation_id=target_id,
            source_tool="dns_lookup",
            invocation_params_hash="ph_001",
            timestamp_utc=now,
            raw_evidence_snippet="synthetic evidence",
            raw_output_sha256=sha,
            parser_version="2.0.0",
            epistemic_status=EpistemicStatus.SINGLE_SOURCE_LEAD,
            confidence=0.6,
            raw_output_path=raw_path_str,
            stdout_bytes=len(raw_bytes),
            truncated=False,
        ))
        from hub.erkg.resolution import EntityResolver

        res = EntityResolver(store)
        subj, _ = res.resolve(target_id, EntityType.DOMAIN, "example.test", artifact_id="art_001", timestamp=now)
        if with_conflict:
            raw_b = b"synthetic evidence payload beta\n"
            pb = raw_dir / "002_rdap.txt"
            pb.write_bytes(raw_b)
            shab = hashlib.sha256(raw_b).hexdigest()
            store.add_artifact(EvidenceArtifact(
                artifact_id="art_002",
                investigation_id=target_id,
                source_tool="rdap_lookup",
                invocation_params_hash="ph_002",
                timestamp_utc=now,
                raw_evidence_snippet="synthetic alt",
                raw_output_sha256=shab,
                parser_version="2.0.0",
                epistemic_status=EpistemicStatus.SINGLE_SOURCE_LEAD,
                confidence=0.6,
                raw_output_path="raw/002_rdap.txt",
                stdout_bytes=len(raw_b),
                truncated=False,
            ))
            store.upsert_claim(
                target_id, subj.entity_id, "HAS_ATTRIBUTE:timezone",
                object_literal="UTC+00:00", artifact_id="art_001", source_tool="dns_lookup", timestamp=now,
            )
            store.upsert_claim(
                target_id, subj.entity_id, "HAS_ATTRIBUTE:timezone",
                object_literal="UTC-05:00", artifact_id="art_002", source_tool="rdap_lookup", timestamp=now,
            )
        elif with_edge_conflict:
            org_a, _ = res.resolve(target_id, EntityType.ORGANIZATION, "Acme Alpha", artifact_id="art_001", timestamp=now)
            org_b, _ = res.resolve(target_id, EntityType.ORGANIZATION, "Acme Beta", artifact_id="art_001", timestamp=now)
            store.upsert_claim(
                target_id, subj.entity_id, "REGISTERED_BY",
                object_id=org_a.entity_id, artifact_id="art_001", source_tool="dns_lookup", timestamp=now,
            )
            store.upsert_claim(
                target_id, subj.entity_id, "REGISTERED_BY",
                object_id=org_b.entity_id, artifact_id="art_001", source_tool="rdap_lookup", timestamp=now,
            )
        else:
            store.upsert_claim(
                target_id, subj.entity_id, "HAS_ATTRIBUTE:role",
                object_literal="primary", artifact_id="art_001", source_tool="dns_lookup", timestamp=now,
            )
    finally:
        store.close()
    return case_dir


# ── Artifact identity & transformations ─────────────────────────────────

def test_aurora_review_artifact_identity_and_needs_review(tmp_path: Path) -> None:
    svc, _, _ = _seed_aurora(tmp_path)
    rev = svc.case_review(DEMO_TARGET_ID)
    assert rev["status"] == "ok"
    snap = rev["snapshot"]
    assert snap["review_state"] == "needs_review"
    assert snap["run_status"] == "completed"
    assert snap["approved"] is False

    arts = {a["artifact_id"]: a for a in snap["artifact_references"]}
    assert len(arts) == 12
    assert all(a["availability"] == "exact_match" and a["byte_match"] for a in arts.values())
    assert all(not Path(a["raw_output_path"]).is_absolute() for a in arts.values())
    media = [a for a in arts.values() if a["source_tool"] == "media_forensics"]
    assert len(media) == 1
    assert media[0]["transformation"] == "media_linked"
    assert media[0]["raw_output_path"].endswith("011_media_forensics.json")
    assert any("JSON metadata description" in lim for lim in snap["limitations"])


def test_artifact_availability_and_transformation_matrix(tmp_path: Path) -> None:
    svc, inv_root = _make_service(tmp_path)
    # 1. metadata_only does NOT trigger check_case
    _make_minimal_case(inv_root, "case_meta", with_file=False)
    rev_meta = svc.case_review("case_meta")
    assert rev_meta["snapshot"]["review_state"] == "review_report"
    assert rev_meta["snapshot"]["artifact_references"][0]["availability"] == "metadata_only"
    assert any("metadata-only" in lim for lim in rev_meta["snapshot"]["limitations"])

    # 2. missing_file triggers check_case
    case_missing = _make_minimal_case(inv_root, "case_missing")
    (case_missing / "raw" / "001_dns.txt").unlink()
    assert svc.case_review("case_missing")["snapshot"]["review_state"] == "check_case"

    # 3. 1-byte same-size tamper triggers check_case in BOTH review and summaries
    case_tamper = _make_minimal_case(inv_root, "case_tamper")
    p = case_tamper / "raw" / "001_dns.txt"
    p.write_bytes(b"Synthetic evidence payload alpha\n")  # same byte length, 1-byte diff
    assert svc.case_review("case_tamper")["snapshot"]["review_state"] == "check_case"
    assert svc.case_review("case_tamper")["snapshot"]["artifact_references"][0]["availability"] == "changed_bytes"
    summaries = {c["target_id"]: c for c in svc.list_case_summaries()["cases"]}
    assert summaries["case_tamper"]["review_state"] == "check_case"

    # 4. path_outside_case via traversal
    case_esc = _make_minimal_case(inv_root, "case_esc")
    outside = tmp_path / "outside.txt"
    outside.write_bytes(b"synthetic evidence payload alpha\n")
    conn = sqlite3.connect(str(case_esc / "erkg.sqlite3"))
    conn.execute("UPDATE artifacts SET raw_output_path=? WHERE artifact_id='art_001'", (str(outside),))
    conn.commit()
    conn.close()
    rev_esc = svc.case_review("case_esc")
    assert rev_esc["snapshot"]["review_state"] == "check_case"
    assert rev_esc["snapshot"]["artifact_references"][0]["availability"] == "path_outside_case"

    # 5. truncated & redacted transformations
    case_tr = _make_minimal_case(inv_root, "case_tr")
    conn = sqlite3.connect(str(case_tr / "erkg.sqlite3"))
    conn.execute("UPDATE artifacts SET truncated=1 WHERE artifact_id='art_001'")
    conn.commit()
    conn.close()
    assert svc.case_review("case_tr")["snapshot"]["artifact_references"][0]["transformation"] == "truncated"
    conn = sqlite3.connect(str(case_tr / "erkg.sqlite3"))
    conn.execute("UPDATE artifacts SET raw_evidence_snippet='email [REDACTED:EMAIL]' WHERE artifact_id='art_001'")
    conn.commit()
    conn.close()
    assert svc.case_review("case_tr")["snapshot"]["artifact_references"][0]["transformation"] == "redacted"


# ── Exclusions, reporting parity, and PII redaction ─────────────────────

def test_exclude_conflict_filters_claims_attributes_and_relationships_with_report_parity(tmp_path: Path) -> None:
    svc, inv_root, case_dir = _seed_aurora(tmp_path)
    rev0 = svc.case_review(DEMO_TARGET_ID)
    con_id = rev0["snapshot"]["conflict_dispositions"][0]["contradiction_id"]

    # Blank reason rejected
    assert svc.exclude_conflict(DEMO_TARGET_ID, con_id, reason="   ")["status"] == "error"

    # Exclude conflict with person PII inside reason to test redaction later
    excl_reason = "Disputed timezone for Elena Vance (e.vance@aurora-meridian.example) pending review."
    excl_res = svc.exclude_conflict(DEMO_TARGET_ID, con_id, reason=excl_reason)
    assert excl_res["status"] == "ok"
    assert excl_res["snapshot"]["review_state"] == "review_report"
    assert excl_res["snapshot"]["excluded_categories"]["excluded_conflict_claims"] == 2

    # Original ERKG stays untouched (both claims remain CONTRADICTED, contradiction still unresolved)
    store = ERKGStore(case_dir / "erkg.sqlite3", investigation_id=DEMO_TARGET_ID, auto_schema=False)
    try:
        cons = store.list_contradictions(DEMO_TARGET_ID)
        assert len(cons) == 1 and cons[0].resolved is False
        both = [store.get_claim(cid) for cid in excl_res["exclusion"]["excluded_claim_ids"]]
        assert all(c is not None and c.status == EpistemicStatus.CONTRADICTED for c in both)
        unredacted_dossier = build_dossier(store, DEMO_TARGET_ID)
        assert "timezone" in json.dumps(unredacted_dossier["entities"])
        excl_dossier = build_dossier(
            store, DEMO_TARGET_ID, excluded_conflicts=[excl_res["exclusion"]]
        )
    finally:
        store.close()

    # Excluded claims omitted from entity["claims"] AND entity["attributes"]
    excl_ids = set(excl_res["exclusion"]["excluded_claim_ids"])
    for ent in excl_dossier["entities"]:
        assert not (excl_ids & {c["claim_id"] for c in ent["claims"]})
        assert "timezone" not in (ent.get("attributes") or {})
    assert excl_dossier["summary"]["stored_claim_count"] == 38
    assert excl_dossier["summary"]["reportable_claim_count"] == 37
    assert excl_dossier["summary"]["included_claim_count"] == 35
    assert excl_dossier["summary"]["excluded_conflict_claim_count"] == 2
    assert len(excl_dossier["excluded_disagreements"]) == 1
    assert excl_dossier["contradictions"][0]["excluded_from_report"] is True

    md = render_markdown(excl_dossier)
    html = render_html(excl_dossier)
    assert "Excluded Disagreements & Limitations" in md
    assert "does not adjudicate truth" in md
    assert "Excluded Disagreements &amp; Limitations" in html
    findings_md = md.split("## 2. Findings (evidence-cited)")[1].split("## 3. Relationship Map")[0]
    assert "timezone" not in findings_md

    # svc.report() matches freeze_case_for_delivery() exclusions
    rep = svc.report(DEMO_TARGET_ID, fmt="md", redact_pii=True)
    assert rep["status"] == "complete"
    assert "Excluded Disagreements & Limitations" in rep["content"]
    assert "e.vance@aurora-meridian.example" not in rep["content"]
    assert "Elena Vance" not in rep["content"]

    # Redact dossier remaps IDs/fingerprints per export while scrubbing reason & disputed values
    excl_dossier["snapshot_fingerprint"] = excl_res["snapshot"]["snapshot_fingerprint"]
    redacted = redact_dossier_pii(excl_dossier)
    ed = redacted["excluded_disagreements"][0]
    assert ed["contradiction_id"] != con_id
    assert ed["contradiction_id"] == redacted["contradictions"][0]["contradiction_id"]
    assert len(ed["excluded_claim_ids"]) == len(excl_res["exclusion"]["excluded_claim_ids"])
    assert set(ed["excluded_claim_ids"]).isdisjoint(excl_res["exclusion"]["excluded_claim_ids"])
    assert redacted["snapshot_fingerprint"] != excl_res["snapshot"]["snapshot_fingerprint"]
    assert len(redacted["snapshot_fingerprint"]) == 64
    assert "Elena Vance" not in ed["reason"]
    assert "e.vance@aurora-meridian.example" not in ed["reason"]

    # Edge conflict excluded from relationships table too
    _make_minimal_case(inv_root, "case_edge", with_edge_conflict=True)
    rev_edge = svc.case_review("case_edge")
    edge_con = rev_edge["snapshot"]["conflict_dispositions"][0]["contradiction_id"]
    edge_excl = svc.exclude_conflict("case_edge", edge_con, reason="Hold org link")["exclusion"]
    edge_rep = svc.report("case_edge", fmt="json")
    assert edge_rep["dossier"]["relationships"] == []
    assert len(edge_rep["dossier"]["excluded_disagreements"]) == 1
    assert set(edge_excl["excluded_claim_ids"]) == {
        rev_edge["snapshot"]["conflict_dispositions"][0]["claim_a"],
        rev_edge["snapshot"]["conflict_dispositions"][0]["claim_b"],
    }

    # Private review_decisions.json excluded from .osintcase.zip
    zip_bytes, _ = svc.export_bundle(DEMO_TARGET_ID)
    import io
    with zipfile.ZipFile(io.BytesIO(zip_bytes)) as zf:
        assert "review_decisions.json" not in zf.namelist()


def test_corrupt_review_decisions_fails_closed(tmp_path: Path) -> None:
    svc, inv_root = _make_service(tmp_path)
    case_dir = _make_minimal_case(inv_root, "case_bad_dec")
    (case_dir / review.REVIEW_DECISIONS_FILENAME).write_text("{bad json", encoding="utf-8")
    assert svc.case_review("case_bad_dec")["snapshot"]["review_state"] == "check_case"
    assert svc.report("case_bad_dec", fmt="md")["status"] == "error"
    summaries = {c["target_id"]: c for c in svc.list_case_summaries()["cases"]}
    assert summaries["case_bad_dec"]["review_state"] == "check_case"


# ── Precedence & approval invalidation ──────────────────────────────────

def test_review_state_precedence_and_invalidation(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    svc, inv_root = _make_service(tmp_path)
    case_dir = _make_minimal_case(inv_root, "case_prec", run_status=RunStatus.ACTIVE, with_conflict=True)
    # in_progress beats needs_review
    assert svc.case_review("case_prec")["snapshot"]["review_state"] == "in_progress"
    # check_case beats in_progress
    (case_dir / "raw" / "001_dns.txt").write_bytes(b"corrupted")
    assert svc.case_review("case_prec")["snapshot"]["review_state"] == "check_case"

    # Fresh clean case: review_report -> approve -> ready_to_prepare
    clean_dir = _make_minimal_case(inv_root, "case_clean", title="Original Title")
    snap0 = svc.case_review("case_clean")["snapshot"]
    assert snap0["review_state"] == "review_report"
    fp0 = snap0["snapshot_fingerprint"]

    # Renaming title does NOT change snapshot_fingerprint
    assert svc.rename_investigation("case_clean", "Renamed Case")["status"] == "ok"
    assert svc.case_review("case_clean")["snapshot"]["snapshot_fingerprint"] == fp0

    # Approve exact fingerprint
    approved = svc.approve_review_snapshot("case_clean", expected_snapshot_fingerprint=fp0)
    assert approved["status"] == "ok"
    assert approved["snapshot"]["review_state"] == "ready_to_prepare"
    assert approved["snapshot"]["approved"] is True
    assert svc.list_case_summaries()["cases"][0]["review_state"] == "ready_to_prepare"

    # Changing audience invalidates approval
    rev_aud = svc.case_review("case_clean", audience="internal_review")["snapshot"]
    assert rev_aud["review_state"] == "review_changes"
    assert any("audience" in r for r in rev_aud["stale_reasons"])

    # Changing redaction profile flag invalidates approval
    rev_red = svc.case_review(
        "case_clean",
        redaction_profile={"report_redact_pii": False, "include_archive": False, "archive_redact_pii": True, "keep_stripped_media": False},
    )["snapshot"]
    assert rev_red["review_state"] == "review_changes"

    # Changing ASSESSMENT_POLICY_VERSION invalidates approval
    monkeypatch.setattr(review, "ASSESSMENT_POLICY_VERSION", "9.9.9")
    rev_pol = svc.case_review("case_clean")["snapshot"]
    assert rev_pol["review_state"] == "review_changes"
    assert any("policy" in r for r in rev_pol["stale_reasons"])
    monkeypatch.undo()

    # Same-count claim edit invalidates approval in BOTH summary and review
    conn = sqlite3.connect(str(clean_dir / "erkg.sqlite3"))
    conn.execute("UPDATE claims SET object_literal='\"updated\"'")
    conn.commit()
    conn.close()
    assert svc.case_review("case_clean")["snapshot"]["review_state"] == "review_changes"
    summaries = {c["target_id"]: c for c in svc.list_case_summaries()["cases"]}
    assert summaries["case_clean"]["review_state"] == "review_changes"

    # Resolving an excluded conflict invalidates approval -> review_changes
    svc2, _ = _make_service(tmp_path)
    _make_minimal_case(inv_root, "case_res", with_conflict=True)
    c_snap = svc2.case_review("case_res")["snapshot"]
    con_id = c_snap["conflict_dispositions"][0]["contradiction_id"]
    win_id = c_snap["conflict_dispositions"][0]["claim_a"]
    e_snap = svc2.exclude_conflict("case_res", con_id, reason="Temporary hold")["snapshot"]
    svc2.approve_review_snapshot("case_res", expected_snapshot_fingerprint=e_snap["snapshot_fingerprint"])
    assert svc2.resolve_contradiction("case_res", con_id, winning_claim_id=win_id, note="verified")["status"] == "ok"
    post = svc2.case_review("case_res")["snapshot"]
    assert post["review_state"] == "review_changes"
    assert svc2.exclude_conflict("case_res", con_id, reason="Already resolved")["status"] == "error"


# ── Single-revision atomic freeze & TOCTOU guard ────────────────────────

def test_freeze_case_for_delivery_atomic_and_toctou(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    svc, inv_root = _make_service(tmp_path)
    case_dir = _make_minimal_case(inv_root, "case_freeze")
    snap = svc.case_review("case_freeze")["snapshot"]

    # Strict blocks unapproved
    with pytest.raises(review.StaleSnapshotError):
        svc.freeze_case_for_delivery("case_freeze", strict=True)

    # Approve with archive enabled and signed with disposable Ed25519 key
    profile = {
        "report_redact_pii": True,
        "include_archive": True,
        "archive_redact_pii": True,
        "keep_stripped_media": False,
    }
    snap_arch = svc.case_review("case_freeze", redaction_profile=profile)["snapshot"]
    svc.approve_review_snapshot(
        "case_freeze",
        expected_snapshot_fingerprint=snap_arch["snapshot_fingerprint"],
        redaction_profile=profile,
    )
    priv_pem, pub_b64, _key_id = generate_keypair()
    frozen = svc.freeze_case_for_delivery(
        "case_freeze",
        fmt="md",
        expected_snapshot_fingerprint=snap_arch["snapshot_fingerprint"],
        strict=True,
        sign_key=priv_pem,
        trusted_pubkey=pub_b64,
    )
    assert frozen["status"] == "complete"
    assert frozen["delivery"]["trust_status"] == "verified_trusted"
    assert frozen["delivery"]["archive_digest"] == hashlib.sha256(frozen["archive_bytes"]).hexdigest()
    report_entry = next(f for f in frozen["delivery"]["files"] if f["role"] == "report")
    assert report_entry["sha256"] == hashlib.sha256(frozen["report"]["content_bytes"]).hexdigest()
    vrep = verify_case_bundle(frozen["archive_bytes"], trusted_pubkey=pub_b64)
    assert vrep.valid and vrep.trust_status == "verified_trusted"

    # Simulate concurrent mutation during staging -> StaleSnapshotError
    orig_stage = review._stage_case_revision

    def _mutate_during_stage(live_dir: Path, staged_dir: Path) -> None:
        orig_stage(live_dir, staged_dir)
        (staged_dir / "raw" / "001_dns.txt").write_bytes(b"TAMPERED DURING FREEZE!!!!!!!!!!")

    monkeypatch.setattr(review, "_stage_case_revision", _mutate_during_stage)
    with pytest.raises(review.StaleSnapshotError):
        svc.freeze_case_for_delivery(
            "case_freeze",
            fmt="md",
            expected_snapshot_fingerprint=snap_arch["snapshot_fingerprint"],
            strict=True,
        )
    assert (case_dir / "raw" / "001_dns.txt").exists()
    assert snap["review_state"] == "review_report"


# ── Read-only legacy DB & 0/1/100-case summaries ────────────────────────

def test_legacy_db_readonly_and_100_case_summaries(tmp_path: Path) -> None:
    svc, inv_root = _make_service(tmp_path)
    assert svc.list_case_summaries()["count"] == 0

    # Legacy DB missing optional columns (`title`, `winning_claim_id`, `resolution_note`, `resolved_at`, `upstream_origin`)
    leg_dir = inv_root / "case_legacy"
    leg_dir.mkdir(parents=True)
    db_path = leg_dir / "erkg.sqlite3"
    conn = sqlite3.connect(str(db_path))
    conn.executescript("""
        CREATE TABLE investigations (
            target_id TEXT PRIMARY KEY,
            raw_input TEXT NOT NULL,
            created_at TEXT NOT NULL,
            updated_at TEXT NOT NULL,
            status TEXT NOT NULL,
            config_json TEXT NOT NULL
        );
        CREATE TABLE entities (
            entity_id TEXT PRIMARY KEY, investigation_id TEXT NOT NULL, type TEXT NOT NULL,
            canonical_value TEXT NOT NULL, display_value TEXT NOT NULL, aliases_json TEXT NOT NULL,
            raw_values_json TEXT NOT NULL, first_seen TEXT NOT NULL, last_seen TEXT NOT NULL,
            created_by_artifact TEXT, metadata_json TEXT NOT NULL
        );
        CREATE TABLE artifacts (
            artifact_id TEXT PRIMARY KEY, investigation_id TEXT NOT NULL, source_tool TEXT NOT NULL,
            invocation_params_hash TEXT NOT NULL, timestamp_utc TEXT NOT NULL, raw_evidence_snippet TEXT NOT NULL,
            raw_output_sha256 TEXT NOT NULL, parser_version TEXT NOT NULL, epistemic_status TEXT NOT NULL,
            confidence REAL NOT NULL, raw_output_path TEXT, stdout_bytes INTEGER NOT NULL, truncated INTEGER NOT NULL
        );
        CREATE TABLE claims (
            claim_id TEXT PRIMARY KEY, investigation_id TEXT NOT NULL, subject_id TEXT NOT NULL,
            predicate TEXT NOT NULL, object_id TEXT, object_literal TEXT, status TEXT NOT NULL,
            confidence REAL NOT NULL, independent_sources_json TEXT NOT NULL,
            first_seen TEXT NOT NULL, updated_at TEXT NOT NULL, direct INTEGER NOT NULL
        );
        CREATE TABLE claim_artifacts (
            claim_id TEXT NOT NULL, artifact_id TEXT NOT NULL, source_tool TEXT NOT NULL,
            snippet TEXT NOT NULL, direct INTEGER NOT NULL
        );
        CREATE TABLE contradictions (
            contradiction_id TEXT PRIMARY KEY, investigation_id TEXT NOT NULL, subject_id TEXT NOT NULL,
            predicate TEXT NOT NULL, claim_a TEXT NOT NULL, claim_b TEXT NOT NULL,
            created_at TEXT NOT NULL, resolved INTEGER NOT NULL
        );
    """)
    conn.execute(
        "INSERT INTO investigations VALUES ('case_legacy','private-email@example.com','2026-01-01T00:00:00+00:00','2026-01-01T00:00:00+00:00','completed','{}')"
    )
    conn.commit()
    conn.close()
    before_bytes = db_path.read_bytes()
    before_mtime = db_path.stat().st_mtime_ns

    # Partial dir & corrupt DB handled gracefully
    partial = inv_root / "case_partial"
    (partial / "raw").mkdir(parents=True)
    corrupt = inv_root / "case_corrupt"
    corrupt.mkdir()
    (corrupt / "erkg.sqlite3").write_bytes(b"not a sqlite db")

    res = svc.list_case_summaries()
    by_id = {c["target_id"]: c for c in res["cases"]}
    assert by_id["case_legacy"]["display_title"] == "Case case_legacy"  # no raw_input leak
    assert "private-email" not in json.dumps(by_id["case_legacy"])
    assert by_id["case_legacy"]["review_state"] == "review_report"
    assert by_id["case_partial"]["review_state"] == "check_case"
    assert by_id["case_corrupt"]["review_state"] == "check_case"
    assert svc.case_review("case_legacy")["snapshot"]["review_state"] == "review_report"
    assert db_path.read_bytes() == before_bytes
    assert db_path.stat().st_mtime_ns == before_mtime
    assert SCHEMA_VERSION == "2.0.0"

    # 100 synthetic cases summary check
    svc100, inv100 = _make_service(tmp_path / "bulk")
    for idx in range(100):
        _make_minimal_case(inv100, f"case_{idx:03d}")
    bulk = svc100.list_case_summaries()
    assert bulk["count"] == 100
    assert all(c["review_state"] == "review_report" for c in bulk["cases"])
    assert os.environ.get("AI_OSINT_HUB_LIVE", "0") == "0"


# ── REST API & route ordering ───────────────────────────────────────────

def test_review_rest_routes_and_ordering(tmp_path: Path) -> None:
    svc, _ = _make_service(tmp_path)
    seed_demo_case(investigations_dir=svc.engine().state_root(), overwrite=True)
    app = create_app(service=svc)
    client = TestClient(app)

    # /summaries must not be captured by /{target_id}
    r_sum = client.get("/api/investigations/summaries")
    assert r_sum.status_code == 200
    assert r_sum.json()["count"] == 1

    r_rev = client.get(f"/api/investigations/{DEMO_TARGET_ID}/review")
    assert r_rev.status_code == 200
    snap = r_rev.json()["snapshot"]
    con_id = snap["conflict_dispositions"][0]["contradiction_id"]

    # Approving with open non-excluded conflict -> 409
    assert client.post(
        f"/api/investigations/{DEMO_TARGET_ID}/review/approve",
        json={"expected_snapshot_fingerprint": snap["snapshot_fingerprint"]},
    ).status_code == 409

    # Exclude conflict -> 200
    r_ex = client.post(
        f"/api/investigations/{DEMO_TARGET_ID}/review/exclusions",
        json={"contradiction_id": con_id, "reason": "Hold disputed timezone"},
    )
    assert r_ex.status_code == 200
    fp_excl = r_ex.json()["snapshot"]["snapshot_fingerprint"]
    assert r_ex.json()["snapshot"]["decisions_revision"] == 1
    base = f"/api/investigations/{DEMO_TARGET_ID}/review"
    assert client.delete(f"{base}/exclusions/{con_id}?expected_revision=0").status_code == 409
    assert client.post(f"{base}/exclusions", json={
        "contradiction_id": con_id, "reason": "stale", "expected_revision": 0,
    }).status_code == 409
    assert client.post(f"{base}/approve", json={
        "expected_snapshot_fingerprint": fp_excl, "expected_revision": 0,
    }).status_code == 409

    # Stale approve -> 409
    assert client.post(
        f"/api/investigations/{DEMO_TARGET_ID}/review/approve",
        json={"expected_snapshot_fingerprint": "0" * 64},
    ).status_code == 409

    # Valid approve -> 200
    r_app = client.post(
        f"/api/investigations/{DEMO_TARGET_ID}/review/approve",
        json={"expected_snapshot_fingerprint": fp_excl},
    )
    assert r_app.status_code == 200
    assert r_app.json()["snapshot"]["review_state"] == "ready_to_prepare"

    # Clear exclusion -> 200, moves back to needs_review
    r_del = client.delete(f"/api/investigations/{DEMO_TARGET_ID}/review/exclusions/{con_id}")
    assert r_del.status_code == 200
    assert r_del.json()["snapshot"]["review_state"] == "needs_review"

    # Unknown case / exclusion -> 404
    assert client.get("/api/investigations/missing_case/review").status_code == 404
    assert client.delete(f"/api/investigations/{DEMO_TARGET_ID}/review/exclusions/con_missing").status_code == 404


def _race_review(root, cid, fp, action, ready, results):
    ready.wait(timeout=20)
    try:
        if action == "approve":
            review.approve_review_snapshot(
                root, DEMO_TARGET_ID, expected_snapshot_fingerprint=fp, expected_revision=1
            )
        else:
            review.clear_conflict_exclusion(root, DEMO_TARGET_ID, cid, expected_revision=1)
        results.put(action)
    except review.StaleSnapshotError:
        results.put("stale")


def test_two_processes_cannot_resurrect_exclusions(tmp_path):
    import multiprocessing

    _, root, case = _seed_aurora(tmp_path)
    snap = review.case_review(root, DEMO_TARGET_ID)["snapshot"]
    cid = snap["conflict_dispositions"][0]["contradiction_id"]
    snap = review.exclude_conflict(root, DEMO_TARGET_ID, cid, reason="hold", expected_revision=0)["snapshot"]
    ctx = multiprocessing.get_context("spawn")
    barrier, results = ctx.Barrier(2), ctx.Queue()
    workers = [
        ctx.Process(target=_race_review, args=(root, cid, snap["snapshot_fingerprint"], action, barrier, results))
        for action in ("clear", "approve")
    ]
    for process in workers:
        process.start()
    for process in workers:
        process.join(timeout=30)
        assert process.exitcode == 0
    outcomes = {results.get(timeout=5), results.get(timeout=5)}
    assert "stale" in outcomes
    decisions, _ = review.load_review_decisions(case, strict=True)
    assert decisions["revision"] == 2
    assert bool(decisions["exclusions"]) == ("approve" in outcomes)
    if "approve" in outcomes:
        review.clear_conflict_exclusion(root, DEMO_TARGET_ID, cid, expected_revision=2)
    final = review.case_review(root, DEMO_TARGET_ID)["snapshot"]
    assert not final["approved"] and not final["excluded_conflicts"]


def test_sidecar_legacy_timeout_and_failed_replace(tmp_path, monkeypatch):
    from hub.security.file_lock import file_lock, LockTimeout

    _, root = _make_service(tmp_path)
    case = _make_minimal_case(root, "legacy")
    path = case / review.REVIEW_DECISIONS_FILENAME
    payload = review._default_decisions()
    payload.pop("revision")
    path.write_text(json.dumps(payload), encoding="utf-8")
    original = path.read_bytes()
    snap = review.case_review(root, "legacy")["snapshot"]
    assert snap["decisions_revision"] == 0 and path.read_bytes() == original
    assert not path.with_name(path.name + ".lock").exists()
    with file_lock(path), pytest.raises(LockTimeout), file_lock(path, timeout=0):
        pytest.fail("A second writer entered the lock")
    with monkeypatch.context() as patch:
        def fail(*args):
            raise OSError("replace failed")
        patch.setattr(os, "replace", fail)
        with pytest.raises(OSError, match="replace failed"):
            review.approve_review_snapshot(root, "legacy", expected_snapshot_fingerprint=snap["snapshot_fingerprint"])
    assert path.read_bytes() == original and not list(case.glob(".review_decisions.json.tmp.*"))
    result = review.approve_review_snapshot(
        root, "legacy", expected_snapshot_fingerprint=snap["snapshot_fingerprint"], expected_revision=0
    )
    assert result["snapshot"]["approved"]
    assert result["snapshot"]["decisions_revision"] == 1
    assert result["snapshot"]["snapshot_fingerprint"] == snap["snapshot_fingerprint"]
    assert review.load_review_decisions(case, strict=True)[0]["revision"] == 1


def test_prior_review_policy_requires_fresh_approval(tmp_path, monkeypatch):
    _, root = _make_service(tmp_path)
    _make_minimal_case(root, "upgrade")
    current_hash = review._sha256_canonical

    def previous_hash(data):
        if isinstance(data, dict) and data.get("v") == "review-snapshot/2":
            data = {**data, "v": "review-snapshot/1"}
        return current_hash(data)

    with monkeypatch.context() as patch:
        patch.setattr(review, "_sha256_canonical", previous_hash)
        old = review.case_review(root, "upgrade")["snapshot"]
        review.approve_review_snapshot(root, "upgrade", expected_snapshot_fingerprint=old["snapshot_fingerprint"])
    current = review.case_review(root, "upgrade")["snapshot"]
    assert current["review_state"] == "review_changes"
    with pytest.raises(review.StaleSnapshotError):
        review.freeze_case_for_delivery(root, "upgrade")
    approved = review.approve_review_snapshot(
        root, "upgrade", expected_revision=1, expected_snapshot_fingerprint=current["snapshot_fingerprint"]
    )
    assert approved["snapshot"]["approved"]
