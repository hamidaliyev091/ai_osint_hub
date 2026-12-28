"""Comprehensive tests for Card 11 signed delivery receipts & offline verifier."""

from __future__ import annotations

import ast
import base64
import hashlib
import io
import json
import shutil
import zipfile
from pathlib import Path
from typing import Any

import pytest
from fastapi.testclient import TestClient

from hub.bundle import (
    BUNDLE_FORMAT_VERSION,
    PROOFPACK_FORMAT_VERSION,
    export_case_bundle,
    verify_case_bundle,
)
from hub.cli import main as cli_main
from hub.erkg.store import ERKGStore
from hub.models import (
    BudgetConfig,
    Entity,
    EntityType,
    EvidenceArtifact,
    InvestigationConfig,
    InvestigationState,
    OperationalProfile,
    RoEEnvelope,
    RunStatus,
    SCHEMA_VERSION,
    ScopeConfig,
    TimeWindow,
)
from hub.receipt import (
    DELIVERY_RECEIPT_FORMAT,
    DELIVERY_RECEIPT_VERSION,
    LATEST_RECEIPT_REF_FILENAME,
    LIMITATION_STATEMENT,
    NOTICE_NO_AUDIT_EVENTS,
    NOTICE_NO_AUTH_DOCUMENT,
    SUPPORTED_RECEIPT_VERSIONS,
    parse_receipt_json_strict,
    prepare_delivery,
    verify_delivery_files,
    verify_delivery_package,
)
from hub.review import approve_review_snapshot, case_review, list_case_summaries
from hub.security.policy import check_capability
from hub.security.roe import sign_roe
from hub.security.signing import canonical_json_bytes, generate_keypair, sign_bytes
from hub.service import InvestigationService
from hub.tools.capabilities import get_tool
from hub.web import create_app

FIXTURES_ROOT = Path(__file__).parent / "fixtures" / "receipts"
ISSUED_AT = "2026-12-27T00:00:00Z"


def _sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _make_minimal_png_bytes() -> bytes:
    """Create a tiny valid PNG with Pillow (no external fixtures needed)."""
    from PIL import Image

    img = Image.new("RGB", (4, 4), color=(12, 34, 56))
    buf = io.BytesIO()
    img.save(buf, format="PNG")
    return buf.getvalue()


def _seed_case(
    inv_root: Path,
    target_id: str,
    *,
    sign_priv: bytes | None = None,
    sign_pub: str | None = None,
    with_audit: bool = False,
    with_roe: bool = False,
    with_media: bool = False,
    with_pii: bool = False,
    with_legacy_claim: bool = False,
) -> Path:
    case_dir = inv_root / target_id
    raw_dir = case_dir / "raw"
    raw_dir.mkdir(parents=True, exist_ok=True)
    if with_media:
        media_dir = case_dir / "media"
        media_dir.mkdir(parents=True, exist_ok=True)
        (media_dir / "avatar_01.png").write_bytes(_make_minimal_png_bytes())

    roe = None
    if with_roe and sign_priv is not None:
        roe = sign_roe(
            RoEEnvelope(
                roe_id=f"roe_{target_id}",
                client_name="Confidential Client Corp",
                engagement_id=target_id,
                sow_reference_sha256=_sha256(b"synthetic-sow"),
                approved_by="synthetic-approver",
                issued_at=ISSUED_AT,
                valid_from="2026-01-01T00:00:00Z",
                valid_until="2027-12-31T23:59:59Z",
                maintenance_windows_utc=[TimeWindow(start_hhmm="00:00", end_hhmm="24:00")],
                profile_cap=OperationalProfile.STANDARD,
                allow_domains=["example.invalid"],
            ),
            sign_priv,
        )

    scope = ScopeConfig(
        profile=OperationalProfile.STANDARD,
        allow_domains=["example.invalid"],
        roe=roe,
        require_signed_roe=bool(roe is not None),
        trusted_roe_pubkeys=[sign_pub] if (roe is not None and sign_pub) else [],
    )
    cfg = InvestigationConfig(
        target_id=target_id,
        raw_input="alice.secret@example.invalid" if with_pii else "example.invalid",
        scope=scope,
        budgets=BudgetConfig(max_iterations=2, max_tool_calls=5),
    )
    state = InvestigationState(
        target_id=target_id,
        raw_input=cfg.raw_input,
        title="Confidential Client Engagement" if with_pii else "Synthetic Test Case",
        status=RunStatus.COMPLETED,
        config=cfg,
        created_at=ISSUED_AT,
        updated_at=ISSUED_AT,
    )

    raw_bytes = (
        b"Contact alice.secret@example.invalid or +1-555-234-5678 for example.invalid\n"
        if with_pii
        else b"dns record for example.invalid -> 192.0.2.10\n"
    )
    (raw_dir / "art_01.txt").write_bytes(raw_bytes)

    store = ERKGStore(case_dir / "erkg.sqlite3", investigation_id=target_id)
    try:
        store.create_investigation(state)
        art = EvidenceArtifact(
            artifact_id="art_01",
            investigation_id=target_id,
            source_tool="dns_lookup",
            invocation_params_hash=_sha256(b"dns_lookup:example.invalid"),
            timestamp_utc=ISSUED_AT,
            raw_evidence_snippet=raw_bytes.decode("utf-8").strip(),
            raw_output_sha256=_sha256(raw_bytes),
            parser_version="1.0.0",
            raw_output_path="raw/art_01.txt",
            stdout_bytes=len(raw_bytes),
            truncated=False,
        )
        store.add_artifact(art)

        dom = Entity(
            entity_id="ent_dom_01",
            investigation_id=target_id,
            type=EntityType.DOMAIN,
            canonical_value="example.invalid",
            display_value="example.invalid",
            first_seen=ISSUED_AT,
            last_seen=ISSUED_AT,
            created_by_artifact="art_01",
        )
        store.insert_entity(target_id, dom)

        if with_pii:
            person = Entity(
                entity_id="ent_person_01",
                investigation_id=target_id,
                type=EntityType.PERSON,
                canonical_value="Alice Secretperson",
                display_value="Alice Secretperson",
                first_seen=ISSUED_AT,
                last_seen=ISSUED_AT,
                created_by_artifact="art_01",
            )
            store.insert_entity(target_id, person)
            email_ent = Entity(
                entity_id="ent_email_01",
                investigation_id=target_id,
                type=EntityType.EMAIL,
                canonical_value="alice.secret@example.invalid",
                display_value="alice.secret@example.invalid",
                first_seen=ISSUED_AT,
                last_seen=ISSUED_AT,
                created_by_artifact="art_01",
            )
            store.insert_entity(target_id, email_ent)

        if with_legacy_claim:
            created_claim = store.upsert_claim(
                target_id,
                dom.entity_id,
                "HAS_ATTRIBUTE:note",
                object_literal="legacy claim value",
                artifact_id="art_01",
                source_tool="dns_lookup",
                timestamp=ISSUED_AT,
                direct=True,
                snippet="dns record",
            )
            # Force legacy CONFIRMED status directly in SQLite (simulating pre-Card-04 row).
            with store._lock:
                with store.transaction():
                    store._conn.execute(
                        "UPDATE claims SET status='CONFIRMED', confidence=0.95 WHERE claim_id=?",
                        (created_claim.claim_id,),
                    )

        if with_audit:
            cap = get_tool("dns_lookup")
            assert cap is not None
            decision = check_capability(cap, {"domain": "example.invalid"}, scope)
            store.append_policy_event(
                target_id,
                capability=cap,
                params={"domain": "example.invalid"},
                scope=scope,
                decision=decision,
                entity_id=dom.entity_id,
                timestamp_utc=ISSUED_AT,
            )
    finally:
        store.close()
    return case_dir


def _approve_current(inv_root: Path, target_id: str, **profile: Any) -> str:
    audience = profile.pop("audience", "client_redacted")
    red_profile = profile if profile else None
    rev = case_review(
        inv_root,
        target_id,
        audience=audience,
        redaction_profile=red_profile,
    )
    snap_fp = rev["snapshot"]["snapshot_fingerprint"]
    res = approve_review_snapshot(
        inv_root,
        target_id,
        expected_snapshot_fingerprint=snap_fp,
        audience=audience,
        redaction_profile=red_profile,
    )
    return res["snapshot"]["snapshot_fingerprint"]


def test_receipt_constants_and_zero_ee_imports() -> None:
    assert DELIVERY_RECEIPT_FORMAT == "ai-osint-hub-delivery-receipt"
    assert DELIVERY_RECEIPT_VERSION == "1.0.0"
    assert SUPPORTED_RECEIPT_VERSIONS == frozenset({"1.0.0"})
    assert BUNDLE_FORMAT_VERSION == "2.0.0"
    assert PROOFPACK_FORMAT_VERSION == "3.0.0"
    assert SCHEMA_VERSION == "2.0.0"

    receipt_py = Path(__file__).parent.parent / "hub" / "receipt.py"
    tree = ast.parse(receipt_py.read_text(encoding="utf-8"))
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                assert not alias.name.startswith("ee"), f"Forbidden ee import: {alias.name}"
        elif isinstance(node, ast.ImportFrom) and node.module:
            assert not node.module.startswith("ee"), f"Forbidden ee import: {node.module}"


def test_all_13_compatibility_fixtures_match_expected_outcomes(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("AI_OSINT_HUB_ROE_TRUSTED_PUBKEY", raising=False)
    manifest = json.loads((FIXTURES_ROOT / "expected_outcomes.json").read_text(encoding="utf-8"))
    assert len(manifest["fixtures"]) == 13

    for entry in manifest["fixtures"]:
        fdir = FIXTURES_ROOT / entry["fixture"]
        t_file = entry.get("trusted_pubkey_file")
        r_file = entry.get("roe_trusted_pubkey_file")
        t_key = (FIXTURES_ROOT / t_file).read_text(encoding="utf-8").strip() if t_file else None
        r_key = (FIXTURES_ROOT / r_file).read_text(encoding="utf-8").strip() if r_file else None

        report = verify_delivery_package(fdir, trusted_pubkey=t_key, roe_trusted_pubkeys=r_key)
        exp = entry["expected"]

        assert report.valid is exp["valid"], f"{entry['fixture']}: {report.model_dump()}"
        assert report.overall_status == exp["overall_status"], f"{entry['fixture']}: {report.model_dump()}"
        if "signature_status" in exp:
            assert report.signature_status == exp["signature_status"], entry["fixture"]
        for cond in exp["conditions"]:
            assert cond in report.conditions, f"{entry['fixture']}: missing {cond} in {report.conditions}"
        assert report.report_result.status == exp["report_result_status"], f"{entry['fixture']}: {report.report_result}"
        assert report.archive_result.status == exp["archive_result_status"], f"{entry['fixture']}: {report.archive_result}"
        assert report.audit_events_supplied is exp["audit_events_supplied"], entry["fixture"]
        assert report.authorization_document_supplied is exp["authorization_document_supplied"], entry["fixture"]
        assert report.original_evidence_unavailable is exp["original_evidence_unavailable"], entry["fixture"]
        for notice in exp["required_notices"]:
            assert notice in report.notices, f"{entry['fixture']}: missing notice {notice!r} in {report.notices}"
        if "missing_files" in exp:
            assert report.missing_files == exp["missing_files"], entry["fixture"]
        if "changed_files" in exp:
            assert report.changed_files == exp["changed_files"], entry["fixture"]
        if "extra_files" in exp:
            assert report.extra_files == exp["extra_files"], entry["fixture"]
        if "trusted_key_verified" in exp:
            assert report.trusted_key_verified is exp["trusted_key_verified"], entry["fixture"]
        if "self_signed_consistent" in exp:
            assert report.self_signed_consistent is exp["self_signed_consistent"], entry["fixture"]
        assert report.limitation_statement == LIMITATION_STATEMENT

        # Fixture 06 must also remain signer_unconfirmed when a different trusted key is supplied.
        alt_key_file = entry.get("also_verify_with_trusted_pubkey_file")
        if alt_key_file:
            alt_key = (FIXTURES_ROOT / alt_key_file).read_text(encoding="utf-8").strip()
            alt_report = verify_delivery_package(fdir, trusted_pubkey=alt_key)
            assert alt_report.valid is False
            assert alt_report.overall_status == "signer_unconfirmed"
            assert alt_report.trusted_key_verified is False
            assert alt_report.self_signed_consistent is True


def test_strict_json_parser_and_future_version_guardrail(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("AI_OSINT_HUB_ROE_TRUSTED_PUBKEY", raising=False)
    for bad in (
        b'\xef\xbb\xbf{"a":1}',
        b'{"a":1,"a":2}',
        b'{"a":1.5}',
        b'{"a":NaN}',
        b'{"a":Infinity}',
        b'{"a":1} trailing',
        b'[1,2,3]',
        b'\xff\xfe',
    ):
        with pytest.raises(ValueError):
            parse_receipt_json_strict(bad)

    # Future v2.0.0 receipt containing unknown extra fields MUST yield unsupported_version (not schema error).
    priv, pub, kid = generate_keypair()
    pkg = tmp_path / "future_pkg"
    pkg.mkdir()
    did = "dlv_aaaaaaaaaaaaaaaa"
    rep_bytes = b"synthetic report\n"
    (pkg / f"{did}-report.md").write_bytes(rep_bytes)
    future_rec = {
        "format": DELIVERY_RECEIPT_FORMAT,
        "receipt_version": "2.0.0",
        "delivery_id": did,
        "future_unknown_field": {"nested": True},
        "files": [{"role": "report", "filename": f"{did}-report.md"}],
        "signer_key_id": kid,
    }
    (pkg / f"{did}.receipt.json").write_text(json.dumps(future_rec), encoding="utf-8")
    (pkg / f"{did}.receipt.sig").write_text(
        sign_bytes(canonical_json_bytes(future_rec), priv) + "\n", encoding="ascii"
    )
    res = verify_delivery_package(pkg, trusted_pubkey=pub)
    assert res.valid is False
    assert res.overall_status == "unsupported_version"
    assert "unsupported_version" in res.conditions
    assert res.report_result.status == "invalid"


def test_prepare_delivery_report_only_and_archive_isolated_offline_verify(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.delenv("AI_OSINT_HUB_ROE_TRUSTED_PUBKEY", raising=False)
    inv_root = tmp_path / "state" / "investigations"
    priv, pub, kid = generate_keypair()
    target_id = "sensitive_client_acme_slug"
    _seed_case(
        inv_root,
        target_id,
        sign_priv=priv,
        sign_pub=pub,
        with_audit=True,
        with_roe=True,
        with_media=True,
        with_pii=True,
        with_legacy_claim=True,
    )

    # 1) Unsigned draft when sign_key is None -> no .receipt.json/.receipt.sig, no latest_receipt_ref.json.
    draft_out = tmp_path / "draft_delivery"
    draft_res = prepare_delivery(
        inv_root,
        target_id,
        out_dir=draft_out,
        strict=False,
        sign_key=None,
    )
    assert draft_res["delivery_status"] == "draft"
    assert b"DRAFT" in draft_res["files"][0]["content_bytes"]
    assert draft_res["receipt_issued"] is False
    assert draft_res["receipt"] is None
    assert draft_res["trust_status"] == "unsigned"
    assert not list(draft_out.glob("*.receipt.*"))
    assert not (inv_root / target_id / LATEST_RECEIPT_REF_FILENAME).exists()

    # 2) Signed report-only default delivery (redacted, no archive, no media).
    _approve_current(inv_root, target_id)
    decisions_before = (inv_root / target_id / "review_decisions.json").read_bytes()
    snap_before = case_review(inv_root, target_id)["snapshot"]["snapshot_fingerprint"]

    rep_only_out = tmp_path / "isolated_report_only"
    rep_res = prepare_delivery(
        inv_root,
        target_id,
        out_dir=rep_only_out,
        sign_key=priv,
        trusted_pubkey=pub,
    )
    assert rep_res["receipt_issued"] is True
    assert rep_res["trust_status"] == "valid_trusted"
    assert rep_res["signer_key_id"] == kid
    assert rep_res["receipt"]["limitations"]["note"].startswith("The issuer recorded approval for this snapshot.")
    assert rep_res["delivery_status"] == "approved"
    assert b"APPROVED" in rep_res["files"][0]["content_bytes"]
    assert rep_res["receipt"]["privacy_policy"] == {
        "audience": "client_redacted",
        "report_redacted": True,
        "archive_included": False,
        "archive_redacted": False,
        "media_policy": "omitted",
    }
    assert rep_res["receipt"]["limitations"]["legacy_assessment_count"] >= 1
    assert rep_res["receipt"]["limitations"]["audit_event_count"] == 0
    assert rep_res["receipt"]["limitations"]["roe_attached"] is False
    assert rep_res["receipt"]["limitations"]["original_evidence_included"] is False

    # Zero identifying slugs/client names/paths/PII inside receipt JSON or latest_receipt_ref.json.
    receipt_text = (rep_only_out / rep_res["receipt_filename"]).read_text(encoding="utf-8")
    ref_text = (inv_root / target_id / LATEST_RECEIPT_REF_FILENAME).read_text(encoding="utf-8")
    for leak in (target_id, "Confidential Client", "Alice Secretperson", "alice.secret@example.invalid", str(tmp_path)):
        assert leak not in receipt_text, f"Leaked {leak!r} in receipt JSON"
        assert leak not in ref_text, f"Leaked {leak!r} in latest_receipt_ref.json"

    # review_decisions.json and snapshot_fingerprint remain untouched; inbox exposes latest_receipt_ref.
    assert (inv_root / target_id / "review_decisions.json").read_bytes() == decisions_before
    assert case_review(inv_root, target_id)["snapshot"]["snapshot_fingerprint"] == snap_before
    summaries = list_case_summaries(inv_root)["cases"]
    assert summaries[0]["latest_receipt_ref"]["delivery_id"] == rep_res["delivery_id"]

    ver_only = verify_delivery_package(rep_only_out, trusted_pubkey=pub)
    assert ver_only.valid is True
    assert ver_only.overall_status == "valid_trusted"
    assert ver_only.archive_result.status == "not_included"
    assert ver_only.report_result.status == "valid_trusted"
    assert ver_only.audit_events_supplied is False
    assert ver_only.authorization_document_supplied is False
    assert ver_only.original_evidence_unavailable is True
    assert NOTICE_NO_AUDIT_EVENTS in ver_only.notices
    assert NOTICE_NO_AUTH_DOCUMENT in ver_only.notices

    # 3) Independent redaction matrix: redacted report + unredacted archive with original media + audit + RoE.
    _approve_current(
        inv_root,
        target_id,
        report_redact_pii=True,
        include_archive=True,
        archive_redact_pii=False,
        keep_stripped_media=False,
    )
    full_out = tmp_path / "isolated_full_pkg"
    full_res = prepare_delivery(
        inv_root,
        target_id,
        out_dir=full_out,
        report_redact_pii=True,
        include_archive=True,
        archive_redact_pii=False,
        keep_stripped_media=False,
        sign_key=priv,
        trusted_pubkey=pub,
        roe_trusted_pubkeys=pub,
    )
    assert full_res["trust_status"] == "valid_trusted"
    assert full_res["receipt"]["privacy_policy"]["report_redacted"] is True
    assert full_res["receipt"]["privacy_policy"]["archive_included"] is True
    assert full_res["receipt"]["privacy_policy"]["archive_redacted"] is False
    assert full_res["receipt"]["privacy_policy"]["media_policy"] == "original"
    ver_full = verify_delivery_package(full_out, trusted_pubkey=pub, roe_trusted_pubkeys=pub)
    assert ver_full.valid is True
    assert ver_full.report_result.status == "valid_trusted"
    assert ver_full.archive_result.status == "valid_trusted"
    assert ver_full.audit_events_supplied is True
    assert ver_full.authorization_document_supplied is True
    assert ver_full.original_evidence_unavailable is False

    # 4) Redacted archive with keep_stripped_media=True -> media_policy="stripped", original_evidence_unavailable=True.
    _approve_current(
        inv_root,
        target_id,
        report_redact_pii=True,
        include_archive=True,
        archive_redact_pii=True,
        keep_stripped_media=True,
    )
    strip_out = tmp_path / "isolated_stripped_pkg"
    strip_res = prepare_delivery(
        inv_root,
        target_id,
        out_dir=strip_out,
        report_redact_pii=True,
        include_archive=True,
        archive_redact_pii=True,
        keep_stripped_media=True,
        sign_key=priv,
        trusted_pubkey=pub,
        roe_trusted_pubkeys=pub,
    )
    assert strip_res["receipt"]["privacy_policy"]["media_policy"] == "stripped"
    assert strip_res["receipt"]["privacy_policy"]["archive_redacted"] is True
    assert strip_res["receipt"]["limitations"]["original_evidence_included"] is False
    ver_strip = verify_delivery_package(strip_out, trusted_pubkey=pub, roe_trusted_pubkeys=pub)
    assert ver_strip.valid is True
    assert ver_strip.original_evidence_unavailable is True

    # 5) Legacy v2.0.0 unsigned archive compatibility remains unbroken.
    v2_zip, v2_manifest = export_case_bundle(
        None, target_id, investigations_dir=inv_root, redact_pii=True, sign_key=None
    )
    assert v2_manifest["version"] == "2.0.0"
    v2_rep = verify_case_bundle(v2_zip)
    assert v2_rep.valid is True and v2_rep.trust_status == "unsigned"


def test_cross_checks_symlinks_multiple_receipts_and_unsigned_archive_mapping(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.delenv("AI_OSINT_HUB_ROE_TRUSTED_PUBKEY", raising=False)
    inv_root = tmp_path / "state" / "investigations"
    priv, pub, _kid = generate_keypair()
    _seed_case(inv_root, "cross_case", sign_priv=priv, sign_pub=pub, with_audit=True, with_roe=True)
    _approve_current(
        inv_root, "cross_case", report_redact_pii=True, include_archive=True, archive_redact_pii=True
    )

    pkg_dir = tmp_path / "cross_pkg"
    res = prepare_delivery(
        inv_root,
        "cross_case",
        out_dir=pkg_dir,
        include_archive=True,
        archive_redact_pii=True,
        sign_key=priv,
        trusted_pubkey=pub,
    )
    # Tamper manifest["redacted"] claim inside a freshly re-signed receipt to verify cross-check catches it.
    rec = dict(res["receipt"])
    rec["privacy_policy"] = dict(rec["privacy_policy"], archive_redacted=False)
    rec["limitations"] = dict(rec["limitations"], audit_event_count=99, roe_attached=False)
    (pkg_dir / res["receipt_filename"]).write_text(json.dumps(rec, indent=2, sort_keys=True), encoding="utf-8")
    (pkg_dir / res["signature_filename"]).write_text(
        sign_bytes(canonical_json_bytes(rec), priv) + "\n", encoding="ascii"
    )
    bad = verify_delivery_package(pkg_dir, trusted_pubkey=pub)
    assert bad.valid is False
    assert any("audit_event_count" in e for e in bad.errors)
    assert any("roe_attached" in e for e in bad.errors)
    assert any("archive_redacted" in e for e in bad.errors)

    # Multiple receipts in one dir fail closed.
    dup_dir = tmp_path / "dup_pkg"
    dup_dir.mkdir()
    (dup_dir / "dlv_0000000000000001.receipt.json").write_text("{}", encoding="utf-8")
    (dup_dir / "dlv_0000000000000002.receipt.json").write_text("{}", encoding="utf-8")
    dup_res = verify_delivery_package(dup_dir, trusted_pubkey=pub)
    assert dup_res.valid is False
    assert dup_res.overall_status == "invalid"

    # Missing .receipt.sig -> invalid_signature.
    no_sig_dir = tmp_path / "no_sig_pkg"
    no_sig_dir.mkdir()
    (no_sig_dir / res["receipt_filename"]).write_bytes((pkg_dir / res["receipt_filename"]).read_bytes())
    no_sig_res = verify_delivery_package(no_sig_dir, trusted_pubkey=pub)
    assert no_sig_res.valid is False
    assert no_sig_res.overall_status == "invalid_signature"

    # Embedded public_key_b64 fingerprint mismatch -> invalid_signature.
    _, other_pub, _ = generate_keypair()
    bad_fp = dict(res["receipt"], public_key_b64=other_pub)
    bad_fp_dir = tmp_path / "bad_fp_pkg"
    bad_fp_dir.mkdir()
    (bad_fp_dir / res["receipt_filename"]).write_text(json.dumps(bad_fp), encoding="utf-8")
    (bad_fp_dir / res["signature_filename"]).write_bytes((pkg_dir / res["signature_filename"]).read_bytes())
    bad_fp_res = verify_delivery_package(bad_fp_dir, trusted_pubkey=pub)
    assert bad_fp_res.valid is False
    assert bad_fp_res.overall_status == "invalid_signature"

    # Subdirectory inside delivery_dir triggers unexpected_extra_file.
    sub_dir = tmp_path / "sub_pkg"
    sub_dir.mkdir()
    for name in (res["receipt_filename"], res["signature_filename"], *[f["filename"] for f in res["files"]]):
        if name.endswith(".osintcase.zip"):
            (sub_dir / name).write_bytes((pkg_dir / name).read_bytes())
        else:
            (sub_dir / name).write_bytes((pkg_dir / name).read_bytes())
    # Re-write original valid receipt/sig for sub_dir.
    (sub_dir / res["receipt_filename"]).write_text(res["receipt_json"], encoding="utf-8")
    (sub_dir / res["signature_filename"]).write_text(res["signature_b64"] + "\n", encoding="ascii")
    (sub_dir / "nested").mkdir()
    sub_res = verify_delivery_package(sub_dir, trusted_pubkey=pub)
    assert sub_res.valid is False
    assert "unexpected_extra_file" in sub_res.conditions
    assert "nested" in sub_res.extra_files

    # Unsigned archive inside missing-receipt folder maps cleanly to archive_result.status="unsigned".
    unsigned_zip, _ = export_case_bundle(None, "cross_case", investigations_dir=inv_root, sign_key=None)
    uns_dir = tmp_path / "unsigned_arch_only"
    uns_dir.mkdir()
    (uns_dir / "sample.osintcase.zip").write_bytes(unsigned_zip)
    (uns_dir / "loose.md").write_text("# Unreceipted\n", encoding="utf-8")
    uns_res = verify_delivery_package(uns_dir)
    assert uns_res.overall_status == "missing_receipt"
    assert uns_res.archive_result.status == "unsigned"
    assert uns_res.report_result.status == "unreceipted"


def test_cli_prepare_and_verify_delivery(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    hub_home = tmp_path / "hub_home"
    monkeypatch.setenv("AI_OSINT_HUB_HOME", str(hub_home))
    monkeypatch.delenv("AI_OSINT_HUB_ROE_TRUSTED_PUBKEY", raising=False)
    priv, pub, _kid = generate_keypair()
    key_path = tmp_path / "signer.pem"
    pub_path = tmp_path / "signer.pub"
    key_path.write_bytes(priv)
    pub_path.write_text(pub + "\n", encoding="ascii")

    inv_root = hub_home / "investigations"
    _seed_case(inv_root, "cli_case", sign_priv=priv, sign_pub=pub, with_audit=True, with_roe=True)
    _approve_current(inv_root, "cli_case", include_archive=True, archive_redact_pii=False)

    out_dir = tmp_path / "cli_out"
    rc = cli_main(["prepare-delivery", "cli_case", "--out", str(out_dir),
                   "--allow-draft", "--sign-key", "absent.pem", "--json"])
    assert rc != 0 and "cannot be signed" in json.loads(capsys.readouterr().out)["errors"][0]
    assert not out_dir.exists()
    rc_prep = cli_main([
        "prepare-delivery",
        "cli_case",
        "--out",
        str(out_dir),
        "--format",
        "md",
        "--include-archive",
        "--no-archive-redact-pii",
        "--sign-key",
        str(key_path),
        "--trusted-pubkey",
        str(pub_path),
        "--json",
    ])
    assert rc_prep == 0
    prep_out = json.loads(capsys.readouterr().out)
    assert prep_out["receipt_issued"] is True
    assert prep_out["trust_status"] == "valid_trusted"

    rc_ver = cli_main([
        "verify-delivery",
        str(out_dir),
        "--trusted-pubkey",
        str(pub_path),
        "--json",
    ])
    assert rc_ver == 0
    ver_out = json.loads(capsys.readouterr().out)
    assert ver_out["valid"] is True
    assert ver_out["overall_status"] == "valid_trusted"
    assert ver_out["limitations_note"].startswith("The issuer recorded approval for this snapshot.")

    # Non-JSON CLI output prints the signed limitations.note directly.
    rc_ver_txt = cli_main([
        "verify-delivery",
        str(out_dir),
        "--trusted-pubkey",
        str(pub_path),
    ])
    assert rc_ver_txt == 0
    txt_out = capsys.readouterr().out
    assert "signed_note: The issuer recorded approval for this snapshot." in txt_out

    # Tampered receipt signature must NOT display untrusted limitations.note.
    bad_sig_dir = tmp_path / "cli_bad_sig"
    shutil.copytree(out_dir, bad_sig_dir)
    sig_file = next(bad_sig_dir.glob("*.receipt.sig"))
    sig_file.write_text(base64.b64encode(b"\x00" * 64).decode("ascii") + "\n", encoding="ascii")
    rc_bad = cli_main(["verify-delivery", str(bad_sig_dir), "--trusted-pubkey", str(pub_path)])
    assert rc_bad == 1
    bad_out = capsys.readouterr().out
    assert "The issuer recorded approval" not in bad_out

    # Without trusted pubkey -> exit 1 (signer_unconfirmed).
    rc_unconf = cli_main(["verify-delivery", str(out_dir), "--json"])
    assert rc_unconf == 1
    unconf_out = json.loads(capsys.readouterr().out)
    assert unconf_out["valid"] is False
    assert unconf_out["overall_status"] == "signer_unconfirmed"


def test_rest_delivery_prepare_and_verify_endpoints(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    hub_home = tmp_path / "api_home"
    monkeypatch.setenv("AI_OSINT_HUB_HOME", str(hub_home))
    monkeypatch.delenv("AI_OSINT_HUB_ROE_TRUSTED_PUBKEY", raising=False)
    monkeypatch.delenv("AI_OSINT_HUB_SIGNING_KEY_PATH", raising=False)

    priv, pub, _kid = generate_keypair()
    key_path = tmp_path / "api_signer.pem"
    key_path.write_bytes(priv)

    inv_root = hub_home / "investigations"
    _seed_case(inv_root, "api_case", sign_priv=priv, sign_pub=pub)

    svc = InvestigationService()
    app = create_app(svc)
    client = TestClient(app)

    for archive in (False, True):
        conflict = client.post("/api/investigations/api_case/delivery/prepare", json={
            "sign": True, "allow_draft": True, "include_archive": archive,
        })
        assert conflict.status_code == 400 and "cannot be signed" in conflict.text
    assert client.post("/api/investigations/api_case/delivery/prepare", json={
        "expected_revision": 7, "allow_draft": True,
    }).status_code == 409
    # 404 unknown case.
    r404 = client.post("/api/investigations/missing_case/delivery/prepare", json={})
    assert r404.status_code == 404

    # 409 strict prepare before approval.
    r409 = client.post("/api/investigations/api_case/delivery/prepare", json={})
    assert r409.status_code == 409

    # 400 rejecting private key in HTTP body.
    r_priv = client.post(
        "/api/investigations/api_case/delivery/prepare",
        json={"private_key": "never-allowed"},
    )
    assert r_priv.status_code == 400

    # 400 sign=true when AI_OSINT_HUB_SIGNING_KEY_PATH unset.
    _approve_current(inv_root, "api_case")
    r_nokey = client.post("/api/investigations/api_case/delivery/prepare", json={"sign": True})
    assert r_nokey.status_code == 400

    # 200 signed prepare using server env key path.
    monkeypatch.setenv("AI_OSINT_HUB_SIGNING_KEY_PATH", str(key_path))
    r_ok = client.post(
        "/api/investigations/api_case/delivery/prepare",
        json={"sign": True, "trusted_pubkey": pub},
    )
    assert r_ok.status_code == 200, r_ok.text
    payload = r_ok.json()
    assert payload["receipt_issued"] is True
    assert payload["trust_status"] == "valid_trusted"

    # Verify uploaded bytes via POST /api/delivery/verify (zero filesystem path access!).
    upload_files = [
        {"filename": f["filename"], "data_base64": f["data_base64"]}
        for f in payload["files"]
    ]
    upload_files.append({
        "filename": payload["receipt_filename"],
        "data_base64": base64.b64encode(payload["receipt_json"].encode("utf-8")).decode("ascii"),
    })
    upload_files.append({
        "filename": payload["signature_filename"],
        "data_base64": base64.b64encode((payload["signature_b64"] + "\n").encode("ascii")).decode("ascii"),
    })
    rv = client.post(
        "/api/delivery/verify",
        json={"files": upload_files, "trusted_pubkey": pub},
    )
    assert rv.status_code == 200, rv.text
    ver = rv.json()
    assert ver["valid"] is True
    assert ver["overall_status"] == "valid_trusted"

    # Path traversal filename rejected with 400.
    r_trav = client.post(
        "/api/delivery/verify",
        json={
            "files": [{"filename": "../evil.md", "data_base64": base64.b64encode(b"x").decode("ascii")}],
        },
    )
    assert r_trav.status_code == 400

    # verify_delivery_files rejects empty dict.
    with pytest.raises(ValueError):
        verify_delivery_files({})


def test_edited_docx_and_html_require_fresh_attestation(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.delenv("AI_OSINT_HUB_ROE_TRUSTED_PUBKEY", raising=False)
    inv_root = tmp_path / "state" / "investigations"
    priv, pub, _kid = generate_keypair()
    _seed_case(inv_root, "edit_case")
    _approve_current(inv_root, "edit_case")

    html_dir = tmp_path / "html_pkg"
    res = prepare_delivery(
        inv_root, "edit_case", out_dir=html_dir, fmt="html", sign_key=priv, trusted_pubkey=pub
    )
    rep_meta = next(f for f in res["files"] if f["role"] == "report")
    rep_path = html_dir / rep_meta["filename"]
    rep_path.write_bytes(rep_path.read_bytes() + b"\n<!-- edited post-signing -->\n")
    ver_html = verify_delivery_package(html_dir, trusted_pubkey=pub)
    assert ver_html.valid is False
    assert ver_html.overall_status == "changed_file"
    assert ver_html.report_result.status == "changed_file"

    # Also confirm fixture 05 (edited DOCX) fails with changed_file & zero ee dependency.
    docx_dir = FIXTURES_ROOT / "05_edited_docx_report"
    trusted_pub = (FIXTURES_ROOT / "trusted_signer.pub").read_text(encoding="utf-8").strip()
    ver_docx = verify_delivery_package(docx_dir, trusted_pubkey=trusted_pub)
    assert ver_docx.valid is False
    assert ver_docx.overall_status == "changed_file"
    assert ver_docx.report_result.status == "changed_file"
    docx_file = next(docx_dir.glob("*.docx"))
    with zipfile.ZipFile(docx_file, "r") as zf:
        assert "word/document.xml" in zf.namelist()


def test_security_regressions_env_pin_file_oracle_schema_fail_and_strict_models(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Regression suite for verifier #30 defects #1–#5."""
    hub_home = tmp_path / "sec_home"
    monkeypatch.setenv("AI_OSINT_HUB_HOME", str(hub_home))
    monkeypatch.delenv("AI_OSINT_HUB_SIGNING_KEY_PATH", raising=False)

    # Defect #1: AI_OSINT_HUB_ROE_TRUSTED_PUBKEY must NOT widen receipt signer trust.
    f06_dir = FIXTURES_ROOT / "06_embedded_key_only_untrusted"
    trusted_pub = (FIXTURES_ROOT / "trusted_signer.pub").read_text(encoding="utf-8").strip()
    untrusted_pub = (FIXTURES_ROOT / "untrusted_signer.pub").read_text(encoding="utf-8").strip()
    monkeypatch.setenv("AI_OSINT_HUB_ROE_TRUSTED_PUBKEY", untrusted_pub)

    r_with_t = verify_delivery_package(f06_dir, trusted_pubkey=trusted_pub)
    assert r_with_t.valid is False
    assert r_with_t.overall_status == "signer_unconfirmed"
    assert r_with_t.trusted_key_verified is False

    r_with_none = verify_delivery_package(f06_dir, trusted_pubkey=None)
    assert r_with_none.valid is False
    assert r_with_none.overall_status == "signer_unconfirmed"
    assert r_with_none.trusted_key_verified is False

    # Hardening #4: self-signed receipt failing schema validation (extra="forbid")
    # must reset signature_status="invalid_signature" and self_signed_consistent=False.
    s_priv, s_pub, s_kid = generate_keypair()
    bad_schema_dir = tmp_path / "self_signed_bad_schema"
    bad_schema_dir.mkdir()
    did = "dlv_bbbbbbbbbbbbbbbb"
    rep_bytes = b"synthetic\n"
    (bad_schema_dir / f"{did}-report.md").write_bytes(rep_bytes)
    bad_schema_rec = {
        "format": DELIVERY_RECEIPT_FORMAT,
        "receipt_version": DELIVERY_RECEIPT_VERSION,
        "delivery_id": did,
        "snapshot_fingerprint": _sha256(b"snap"),
        "issued_at_utc": ISSUED_AT,
        "assessment_policy_version": "2.0.0",
        "privacy_policy": {
            "audience": "client_redacted",
            "report_redacted": True,
            "archive_included": False,
            "archive_redacted": False,
            "media_policy": "omitted",
        },
        "limitations": {
            "excluded_conflict_count": 0,
            "legacy_assessment_count": 0,
            "metadata_only_artifact_count": 0,
            "truncated_artifact_count": 0,
            "audit_event_count": 0,
            "roe_attached": False,
            "original_evidence_included": False,
            "note": "bad schema test",
        },
        "files": [
            {
                "role": "report",
                "filename": f"{did}-report.md",
                "format": "md",
                "bytes": len(rep_bytes),
                "sha256": _sha256(rep_bytes),
                "media_type": "text/markdown; charset=utf-8",
            }
        ],
        "signature_algorithm": "ed25519",
        "signer_key_id": s_kid,
        "public_key_b64": s_pub,
        "unexpected_extra_field": "disallowed",
    }
    (bad_schema_dir / f"{did}.receipt.json").write_text(json.dumps(bad_schema_rec), encoding="utf-8")
    (bad_schema_dir / f"{did}.receipt.sig").write_text(
        sign_bytes(canonical_json_bytes(bad_schema_rec), s_priv) + "\n", encoding="ascii"
    )
    bs_res = verify_delivery_package(bad_schema_dir, trusted_pubkey=None)
    assert bs_res.valid is False
    assert bs_res.signature_status == "invalid_signature"
    assert bs_res.self_signed_consistent is False

    # Setup REST client with a fake 32-byte base64 vault.key on disk + server-pinned RoE key.
    fake_vault = hub_home / "vault.key"
    fake_vault.parent.mkdir(parents=True, exist_ok=True)
    fake_vault.write_text(base64.b64encode(b"\x42" * 32).decode("ascii") + "\n", encoding="ascii")
    inv_root = hub_home / "investigations"
    _seed_case(inv_root, "sec_case", sign_priv=s_priv, sign_pub=s_pub)
    _approve_current(inv_root, "sec_case")

    _, server_roe_pub, _ = generate_keypair()
    monkeypatch.setenv("AI_OSINT_HUB_ROE_TRUSTED_PUBKEY", server_roe_pub)

    svc = InvestigationService()
    client = TestClient(create_app(svc))

    sample_files = [
        {"filename": "loose.md", "data_base64": base64.b64encode(b"hi").decode("ascii")},
    ]

    # Defect #2: HTTP endpoints must reject filesystem path strings with 400 (even pointing to vault.key).
    r_v_oracle = client.post(
        "/api/delivery/verify",
        json={"files": sample_files, "trusted_pubkey": str(fake_vault)},
    )
    assert r_v_oracle.status_code == 400
    r_p_oracle = client.post(
        "/api/investigations/sec_case/delivery/prepare",
        json={"trusted_pubkey": str(fake_vault)},
    )
    assert r_p_oracle.status_code == 400
    r_p_roe_oracle = client.post(
        "/api/investigations/sec_case/delivery/prepare",
        json={"roe_trusted_pubkeys": str(fake_vault)},
    )
    assert r_p_roe_oracle.status_code == 400

    # Defect #3: HTTP callers cannot widen server-pinned AI_OSINT_HUB_ROE_TRUSTED_PUBKEY (403).
    r_v_widen = client.post(
        "/api/delivery/verify",
        json={"files": sample_files, "roe_trusted_pubkeys": trusted_pub},
    )
    assert r_v_widen.status_code == 403
    r_p_widen = client.post(
        "/api/investigations/sec_case/delivery/prepare",
        json={"roe_trusted_pubkeys": trusted_pub},
    )
    assert r_p_widen.status_code == 403

    # Hardening #5: closed request models reject unknown fields and string "false" booleans with 400.
    r_p_unknown = client.post(
        "/api/investigations/sec_case/delivery/prepare",
        json={"unknown_option": True},
    )
    assert r_p_unknown.status_code == 400
    r_p_strbool = client.post(
        "/api/investigations/sec_case/delivery/prepare",
        json={"report_redact_pii": "false"},
    )
    assert r_p_strbool.status_code == 400
    r_v_unknown = client.post(
        "/api/delivery/verify",
        json={"files": sample_files, "unexpected": 1},
    )
    assert r_v_unknown.status_code == 400
    r_v_file_unknown = client.post(
        "/api/delivery/verify",
        json={"files": [{"filename": "loose.md", "data_base64": "aGk=", "extra": True}]},
    )
    assert r_v_file_unknown.status_code == 400


@pytest.mark.parametrize("archive", [False, True])
def test_draft_signing_and_publication_guards(tmp_path, monkeypatch, archive):
    from hub.review import ReviewError, freeze_case_for_delivery

    priv, pub, _ = generate_keypair()
    root = tmp_path / "investigations"
    _seed_case(root, "approval", sign_priv=priv, sign_pub=pub)
    dest = tmp_path / "out"
    svc = InvestigationService(state_root=root)
    with pytest.raises(ReviewError, match="cannot be signed"):
        freeze_case_for_delivery(root, "approval", strict=False, sign_key=b"invalid",
                                 redaction_profile={"include_archive": archive})
    with pytest.raises(ReviewError, match="cannot be signed"):
        svc.prepare_delivery("approval", strict=False, sign_key=b"invalid", out_dir=dest, include_archive=archive)
    ref = root / "approval" / LATEST_RECEIPT_REF_FILENAME
    assert not dest.exists() and not ref.exists()
    _approve_current(root, "approval", include_archive=archive)
    unsigned = prepare_delivery(root, "approval", fmt="json", include_archive=archive)
    assert not unsigned["receipt_issued"] and not unsigned["draft"]
    assert json.loads(unsigned["files"][0]["content_bytes"])["summary"]["delivery_status"] == "approved"
    assert not ref.exists()

    def fail(*args):
        raise OSError("failed output")

    monkeypatch.setattr("hub.receipt._atomic_write_bytes", fail)
    with pytest.raises(OSError, match="failed output"):
        prepare_delivery(root, "approval", sign_key=priv, out_dir=dest, include_archive=archive)
    assert not ref.exists()


def test_receipt_rejects_invalid_unicode_and_depth_without_echo(tmp_path, capsys):
    assert parse_receipt_json_strict(br'{"ok":"\ud83d\ude00"}') == {"ok": "\U0001f600"}
    name = "sample.receipt.json"
    for bad in (br'{"private\ud800":1}', br'{"private":"\udfff"}', b'{"private":',
                b'{"private":' + b'[' * 1200 + b']' * 1200 + b'}'):
        result = verify_delivery_files({name: bad})
        assert result.overall_status == "invalid_signature"
        assert "private" not in result.model_dump_json()
        (tmp_path / name).write_bytes(bad)
        assert cli_main(["verify-delivery", str(tmp_path), "--json"]) != 0
        output = capsys.readouterr()
        assert json.loads(output.out)["overall_status"] == "invalid_signature"
        assert "private" not in output.out and "Traceback" not in output.err
