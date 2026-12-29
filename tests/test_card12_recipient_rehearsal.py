"""Card 12 regression tests: recipient rehearsal packs, offline verify, EE refusal & DOCX tamper."""

from __future__ import annotations

import hashlib
import io
import json
import re
import shutil
import sqlite3
import zipfile
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

import pytest
from fastapi.testclient import TestClient

from ee import licensing
from hub.bundle import export_case_bundle
from hub.cli import main as cli_main
from hub.demo import DEMO_TARGET_ID, seed_demo_case
from hub.erkg.store import ERKGStore
from hub.models import (
    BudgetConfig,
    Entity,
    EntityType,
    EvidenceArtifact,
    InvestigationConfig,
    InvestigationState,
    OperationalProfile,
    RunStatus,
    ScopeConfig,
)
from hub.receipt import prepare_delivery, verify_delivery_package
from hub.reporting import EEUnavailableError, redact_dossier_pii
from hub.review import approve_review_snapshot, case_review, exclude_conflict
from hub.security.signing import generate_keypair
from hub.service import InvestigationService
from hub.web import create_app

ISSUED_AT = "2026-12-27T09:00:00Z"


def _sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _iter_json_strings(obj: Any):
    if isinstance(obj, str):
        yield obj
    elif isinstance(obj, list):
        for item in obj:
            yield from _iter_json_strings(item)
    elif isinstance(obj, dict):
        for key, val in obj.items():
            if isinstance(key, str):
                yield key
            yield from _iter_json_strings(val)


def _assert_no_leaks_in_json(raw_text: str, forbidden: tuple[str, ...]) -> None:
    parsed = json.loads(raw_text)
    decoded_strings = list(_iter_json_strings(parsed))
    for item in forbidden:
        assert item not in raw_text, f"Raw JSON leak {item!r}"
        for s in decoded_strings:
            assert item not in s, f"Decoded JSON value leak {item!r} in {s!r}"
            if "\\" in item or "/" in item:
                norm_item = item.replace("\\", "/").lower()
                assert norm_item not in s.replace("\\", "/").lower(), (
                    f"Normalized path leak {item!r} in {s!r}"
                )


def _seed_reviewed_case(inv_root: Path, target_id: str = "case_northstar_eval") -> Path:
    case_dir = inv_root / target_id
    raw_dir = case_dir / "raw"
    raw_dir.mkdir(parents=True, exist_ok=True)

    crtsh_bytes = json.dumps(
        {
            "synthetic": True,
            "source": "crtsh_lookup",
            "common_name": "northstar-eval.invalid",
            "observed_ip": "198.51.100.42",
        },
        indent=2,
    ).encode("utf-8")
    dns_bytes = json.dumps(
        {
            "synthetic": True,
            "source": "dns_lookup",
            "domain": "northstar-eval.invalid",
            "records": {"A": ["198.51.100.42"]},
        },
        indent=2,
    ).encode("utf-8")
    (raw_dir / "crtsh_01.json").write_bytes(crtsh_bytes)
    (raw_dir / "dns_01.json").write_bytes(dns_bytes)

    scope = ScopeConfig(
        profile=OperationalProfile.STANDARD,
        allow_domains=["northstar-eval.invalid"],
    )
    cfg = InvestigationConfig(
        target_id=target_id,
        raw_input="northstar-eval.invalid",
        scope=scope,
        budgets=BudgetConfig(max_iterations=2, max_tool_calls=4),
    )
    state = InvestigationState(
        target_id=target_id,
        raw_input="northstar-eval.invalid",
        title="Northstar Evaluation Synthetic Case",
        status=RunStatus.COMPLETED,
        config=cfg,
        created_at=ISSUED_AT,
        updated_at=ISSUED_AT,
    )

    store = ERKGStore(case_dir / "erkg.sqlite3", investigation_id=target_id)
    try:
        store.create_investigation(state)
        art_crtsh = EvidenceArtifact(
            artifact_id="art_crtsh_01",
            investigation_id=target_id,
            source_tool="crtsh_lookup",
            invocation_params_hash=_sha256(b"crtsh_lookup:northstar-eval.invalid"),
            timestamp_utc=ISSUED_AT,
            raw_evidence_snippet="SAN northstar-eval.invalid -> 198.51.100.42",
            raw_output_sha256=_sha256(crtsh_bytes),
            parser_version="2.0.0",
            raw_output_path="raw/crtsh_01.json",
            stdout_bytes=len(crtsh_bytes),
            truncated=False,
        )
        art_dns = EvidenceArtifact(
            artifact_id="art_dns_01",
            investigation_id=target_id,
            source_tool="dns_lookup",
            invocation_params_hash=_sha256(b"dns_lookup:northstar-eval.invalid"),
            timestamp_utc=ISSUED_AT,
            raw_evidence_snippet="A northstar-eval.invalid -> 198.51.100.42",
            raw_output_sha256=_sha256(dns_bytes),
            parser_version="2.0.0",
            raw_output_path="raw/dns_01.json",
            stdout_bytes=len(dns_bytes),
            truncated=False,
        )
        store.add_artifact(art_crtsh)
        store.add_artifact(art_dns)

        dom = Entity(
            entity_id="ent_ns_domain",
            investigation_id=target_id,
            type=EntityType.DOMAIN,
            canonical_value="northstar-eval.invalid",
            display_value="northstar-eval.invalid",
            first_seen=ISSUED_AT,
            last_seen=ISSUED_AT,
            created_by_artifact=art_crtsh.artifact_id,
        )
        ip_ent = Entity(
            entity_id="ent_ns_ip",
            investigation_id=target_id,
            type=EntityType.IP,
            canonical_value="198.51.100.42",
            display_value="198.51.100.42",
            first_seen=ISSUED_AT,
            last_seen=ISSUED_AT,
            created_by_artifact=art_dns.artifact_id,
        )
        store.insert_entity(target_id, dom)
        store.insert_entity(target_id, ip_ent)

        store.upsert_claim(
            target_id,
            dom.entity_id,
            "RESOLVES_TO",
            object_id=ip_ent.entity_id,
            artifact_id=art_crtsh.artifact_id,
            source_tool="crtsh_lookup",
            timestamp=ISSUED_AT,
            direct=True,
            snippet="crtsh_lookup: northstar-eval.invalid -> 198.51.100.42",
        )
        store.upsert_claim(
            target_id,
            dom.entity_id,
            "RESOLVES_TO",
            object_id=ip_ent.entity_id,
            artifact_id=art_dns.artifact_id,
            source_tool="dns_lookup",
            timestamp=ISSUED_AT,
            direct=True,
            snippet="dns_lookup: northstar-eval.invalid -> 198.51.100.42",
        )
    finally:
        store.close()
    return case_dir


def _approve_profile(
    inv_root: Path,
    target_id: str,
    profile: dict[str, Any],
) -> str:
    rev = case_review(
        inv_root,
        target_id,
        audience="client_redacted",
        redaction_profile=profile,
    )
    snap_fp = rev["snapshot"]["snapshot_fingerprint"]
    approved = approve_review_snapshot(
        inv_root,
        target_id,
        expected_snapshot_fingerprint=snap_fp,
        audience="client_redacted",
        redaction_profile=profile,
    )
    return approved["snapshot"]["snapshot_fingerprint"]


def _make_signed_ee_license(tmp_path: Path) -> tuple[Path, str]:
    priv_pem, pub_b64, _kid = generate_keypair()
    now = datetime.now(timezone.utc)
    signed = licensing.sign_license(
        {
            "license_id": "lic-card12-test-001",
            "licensee": "Synthetic Card 12 Test Org",
            "tier": "consultancy",
            "features": ["white_label_pdf", "white_label_docx"],
            "issued_at": (now - timedelta(days=1)).isoformat(),
            "expires_at": (now + timedelta(days=30)).isoformat(),
        },
        priv_pem,
    )
    lic_path = tmp_path / "synthetic_ee_license.json"
    lic_path.write_text(signed.model_dump_json(indent=2), encoding="utf-8")
    return lic_path, pub_b64


def test_aurora_disagreement_rehearsal_and_isolated_verification(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    monkeypatch.delenv("AI_OSINT_HUB_ROE_TRUSTED_PUBKEY", raising=False)
    gen_home = tmp_path / "gen_hub_home"
    inv_root = gen_home / "investigations"
    monkeypatch.setenv("AI_OSINT_HUB_HOME", str(gen_home))

    priv, pub, _kid = generate_keypair()
    priv_path = tmp_path / "aurora_signer.pem"
    pub_path = tmp_path / "aurora_trusted_signer.pub"
    priv_path.write_bytes(priv)
    pub_path.write_text(pub + "\n", encoding="ascii")

    seed_demo_case(gen_home, overwrite=True)
    initial_rev = case_review(inv_root, DEMO_TARGET_ID)
    open_cons = [c for c in initial_rev["snapshot"]["conflict_dispositions"] if not c.get("resolved")]
    assert len(open_cons) == 1
    exclude_conflict(
        inv_root,
        DEMO_TARGET_ID,
        open_cons[0]["contradiction_id"],
        reason="Excluded unresolved timezone disagreement from synthetic rehearsal delivery.",
    )

    profile = {
        "report_redact_pii": True,
        "include_archive": True,
        "archive_redact_pii": True,
        "keep_stripped_media": False,
    }
    _approve_profile(inv_root, DEMO_TARGET_ID, profile)
    pkg_dir = tmp_path / "aurora_package"
    res = prepare_delivery(
        inv_root,
        DEMO_TARGET_ID,
        out_dir=pkg_dir,
        fmt="html",
        audience="client_redacted",
        report_redact_pii=True,
        include_archive=True,
        archive_redact_pii=True,
        keep_stripped_media=False,
        sign_key=priv_path,
        trusted_pubkey=pub,
    )
    assert res["receipt_issued"] is True
    assert res["trust_status"] == "valid_trusted"
    assert res["receipt"]["limitations"]["excluded_conflict_count"] == 1
    assert res["receipt"]["privacy_policy"] == {
        "audience": "client_redacted",
        "report_redacted": True,
        "archive_included": True,
        "archive_redacted": True,
        "media_policy": "omitted",
    }

    receipt_text = (pkg_dir / res["receipt_filename"]).read_text(encoding="utf-8")
    _assert_no_leaks_in_json(
        receipt_text,
        (
            DEMO_TARGET_ID,
            "Elena Vance",
            "e.vance@aurora-meridian.example",
            "aurora-meridian.example",
            "Aurora Meridian",
            str(gen_home),
            str(tmp_path),
            "PRIVATE KEY",
        ),
    )

    # Report HTML must not leak internal media/, raw/, or workstation paths when redacted.
    delivered_html = next(pkg_dir.glob("*-report.html")).read_text(encoding="utf-8")
    assert not re.search(r"(?<![A-Za-z0-9_.:/-])(?:media|raw)/[A-Za-z0-9._-]+", delivered_html)
    assert not re.search(r"(?<![A-Za-z0-9_])[A-Za-z]:(?:\\|/)", delivered_html)
    assert "[REDACTED:LOCAL_PATH]" in delivered_html

    # Direct absolute vs URL regression for redact_dossier_pii (forward-slash, backslash, Unix, HTTPS).
    probe_dossier = {
        "notes": (
            "win_fwd=C:/Users/analyst/temp/raw/file.json "
            "win_back=C:\\Users\\analyst\\temp\\raw\\file.json "
            "unix=/home/analyst/work/media/shot.png "
            "rel=media/aurora_github.png "
            "url=https://example.com/raw/public.json"
        ),
        "raw_output_path": "C:/Users/analyst/cases/case1/raw/001.txt",
    }
    red_probe = redact_dossier_pii(probe_dossier)
    assert "C:/Users" not in red_probe["notes"]
    assert "C:\\Users" not in red_probe["notes"]
    assert "/home/analyst" not in red_probe["notes"]
    assert "media/aurora_github.png" not in red_probe["notes"]
    assert "https://example.com/raw/public.json" in red_probe["notes"]
    assert red_probe["raw_output_path"] == "[REDACTED:LOCAL_PATH]"

    # Redacted archive with media_policy="omitted" must exclude raw & media images, scrub raw_output_path,
    # and strip/scrub all PII across every text member and SQLite table.
    archive_file = next(pkg_dir.glob("*.osintcase.zip"))
    with zipfile.ZipFile(archive_file, "r") as zf:
        names = zf.namelist()
        image_members = [
            n
            for n in names
            if Path(n).suffix.lower() in {".png", ".jpg", ".jpeg", ".webp", ".gif", ".ico"}
        ]
        assert image_members == [], f"Unexpected media files in omitted-media archive: {image_members}"
        for member in names:
            if member.endswith((".txt", ".json", ".jsonl")):
                text_payload = zf.read(member).decode("utf-8", errors="replace")
                assert "Elena Vance" not in text_payload, f"PII leak in archive member {member}"
                assert "e.vance@aurora-meridian.example" not in text_payload

        archived_db = tmp_path / "inspected_aurora_archive.sqlite3"
        archived_db.write_bytes(zf.read("erkg.sqlite3"))
        conn = sqlite3.connect(str(archived_db))
        try:
            paths_rows = conn.execute("SELECT artifact_id, raw_output_path FROM artifacts").fetchall()
            for _aid, rpath in paths_rows:
                if rpath is not None:
                    assert ":" not in rpath and "\\" not in rpath and "~" not in rpath, (
                        f"Leaked absolute/Windows raw_output_path in archive DB: {rpath!r}"
                    )
                    assert not rpath.endswith((".png", ".jpg", ".jpeg", ".webp", ".gif", ".ico")), (
                        f"Omitted media raw_output_path lingered in DB: {rpath!r}"
                    )
            for table in (
                "investigations",
                "artifacts",
                "entities",
                "claims",
                "claim_artifacts",
                "contradictions",
                "hypotheses",
                "iterations",
            ):
                rows = conn.execute(f"SELECT * FROM {table}").fetchall()  # noqa: S608
                blob = json.dumps(rows, ensure_ascii=False)
                assert "Elena Vance" not in blob, f"PII leak in archived SQLite table {table}"
                assert "e.vance@aurora-meridian.example" not in blob
        finally:
            conn.close()

    # Keep stripped media option must strip EXIF Artist PII from raw/011_evance_avatar.png as well as media/.
    stripped_zip, stripped_manifest = export_case_bundle(
        inv_root,
        DEMO_TARGET_ID,
        redact_pii=True,
        keep_stripped_media=True,
    )
    assert stripped_manifest["stripped_media_count"] >= 4
    with zipfile.ZipFile(io.BytesIO(stripped_zip), "r") as zf:
        assert not any("evance" in name for name in zf.namelist())
        avatar_bytes = zf.read(next(n for n in zf.namelist() if n.startswith("raw/") and n.endswith(".png")))
        assert b"Elena Vance" not in avatar_bytes
        for mname in zf.namelist():
            if mname.startswith(("media/", "raw/")) and mname.endswith(".png"):
                assert b"Elena Vance" not in zf.read(mname)

    # Delete generating DB and private key before isolated outside-DB verification.
    shutil.rmtree(gen_home)
    priv_path.unlink()
    empty_home = tmp_path / "empty_verify_home"
    empty_home.mkdir()
    monkeypatch.setenv("AI_OSINT_HUB_HOME", str(empty_home))

    # 1) Trusted key -> exit 0, valid_trusted
    rc_ok = cli_main(["verify-delivery", str(pkg_dir), "--trusted-pubkey", str(pub_path), "--json"])
    assert rc_ok == 0
    ok_out = json.loads(capsys.readouterr().out)
    assert ok_out["valid"] is True
    assert ok_out["overall_status"] == "valid_trusted"
    assert ok_out["report_result"]["status"] == "valid_trusted"
    assert ok_out["archive_result"]["status"] == "valid_trusted"

    # 2) No trusted key -> exit 1, signer_unconfirmed
    rc_no_key = cli_main(["verify-delivery", str(pkg_dir), "--json"])
    assert rc_no_key == 1
    unconf_out = json.loads(capsys.readouterr().out)
    assert unconf_out["valid"] is False
    assert unconf_out["overall_status"] == "signer_unconfirmed"

    # 3) Edited HTML draft -> changed_file
    tamper_html = tmp_path / "tamper_html"
    shutil.copytree(pkg_dir, tamper_html)
    html_file = next(tamper_html.glob("*-report.html"))
    html_file.write_bytes(html_file.read_bytes() + b"\n<!-- post-signing edit -->\n")
    ver_html = verify_delivery_package(tamper_html, trusted_pubkey=pub_path)
    assert ver_html.valid is False
    assert ver_html.overall_status == "changed_file"
    assert ver_html.report_result.status == "changed_file"
    assert html_file.name in ver_html.changed_files

    # 4) Extra unlisted file -> unexpected_extra_file
    extra_dir = tmp_path / "extra_file_pkg"
    shutil.copytree(pkg_dir, extra_dir)
    (extra_dir / "unlisted_notes.txt").write_text("stray note\n", encoding="utf-8")
    ver_extra = verify_delivery_package(extra_dir, trusted_pubkey=pub_path)
    assert ver_extra.valid is False
    assert ver_extra.overall_status == "unexpected_extra_file"
    assert "unlisted_notes.txt" in ver_extra.extra_files


def test_reviewed_case_report_only_html_and_md_verification(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.delenv("AI_OSINT_HUB_ROE_TRUSTED_PUBKEY", raising=False)
    gen_home = tmp_path / "rev_gen_home"
    inv_root = gen_home / "investigations"
    monkeypatch.setenv("AI_OSINT_HUB_HOME", str(gen_home))

    priv, pub, _kid = generate_keypair()
    _seed_reviewed_case(inv_root, "case_northstar_eval")
    rev = case_review(inv_root, "case_northstar_eval")
    assert not rev["snapshot"]["conflict_dispositions"]
    assert any(
        c["canonical_origin_count"] >= 2 and c["status"] in {"CORROBORATED", "CONFIRMED"}
        for c in rev["claims"]
    )

    profile = {
        "report_redact_pii": True,
        "include_archive": False,
        "archive_redact_pii": True,
        "keep_stripped_media": False,
    }
    _approve_profile(inv_root, "case_northstar_eval", profile)

    html_dir = tmp_path / "reviewed_html"
    md_dir = tmp_path / "reviewed_md"
    res_html = prepare_delivery(
        inv_root,
        "case_northstar_eval",
        out_dir=html_dir,
        fmt="html",
        audience="client_redacted",
        report_redact_pii=True,
        include_archive=False,
        sign_key=priv,
        trusted_pubkey=pub,
    )
    res_md = prepare_delivery(
        inv_root,
        "case_northstar_eval",
        out_dir=md_dir,
        fmt="md",
        audience="client_redacted",
        report_redact_pii=True,
        include_archive=False,
        sign_key=priv,
        trusted_pubkey=pub,
    )

    for pkg_dir, res in ((html_dir, res_html), (md_dir, res_md)):
        rtxt = (pkg_dir / res["receipt_filename"]).read_text(encoding="utf-8")
        _assert_no_leaks_in_json(
            rtxt,
            ("case_northstar_eval", "northstar-eval.invalid", str(gen_home), str(tmp_path)),
        )

    # Isolate verification away from generating DB.
    shutil.rmtree(gen_home)
    empty_home = tmp_path / "rev_verify_home"
    empty_home.mkdir()
    monkeypatch.setenv("AI_OSINT_HUB_HOME", str(empty_home))

    for pkg_dir in (html_dir, md_dir):
        v = verify_delivery_package(pkg_dir, trusted_pubkey=pub)
        assert v.valid is True
        assert v.overall_status == "valid_trusted"
        assert v.report_result.status == "valid_trusted"
        assert v.archive_result.status == "not_included"

    # Edited Markdown report -> changed_file
    tamper_md = tmp_path / "tamper_md"
    shutil.copytree(md_dir, tamper_md)
    md_file = next(tamper_md.glob("*-report.md"))
    md_file.write_bytes(md_file.read_bytes() + b"\nPost-signing edit.\n")
    v_bad = verify_delivery_package(tamper_md, trusted_pubkey=pub)
    assert v_bad.valid is False
    assert v_bad.overall_status == "changed_file"
    assert v_bad.report_result.status == "changed_file"
    assert md_file.name in v_bad.changed_files


def test_unlicensed_ee_refusal_and_scoped_docx_tamper(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.delenv("AI_OSINT_HUB_ROE_TRUSTED_PUBKEY", raising=False)
    monkeypatch.delenv("AI_OSINT_HUB_EE_LICENSE", raising=False)
    monkeypatch.delenv("AI_OSINT_HUB_EE_LICENSE_FILE", raising=False)
    monkeypatch.delenv("AI_OSINT_HUB_EE_PUBLIC_KEY", raising=False)

    hub_home = tmp_path / "ee_home"
    inv_root = hub_home / "investigations"
    monkeypatch.setenv("AI_OSINT_HUB_HOME", str(hub_home))

    priv, pub, _kid = generate_keypair()
    key_path = tmp_path / "ee_signer.pem"
    key_path.write_bytes(priv)

    _seed_reviewed_case(inv_root, "case_ee_eval")
    _approve_profile(
        inv_root,
        "case_ee_eval",
        {
            "report_redact_pii": True,
            "include_archive": False,
            "archive_redact_pii": True,
            "keep_stripped_media": False,
        },
    )

    # 1) Unlicensed PDF/DOCX raises EEUnavailableError (402) in-process.
    for fmt in ("pdf", "docx"):
        with pytest.raises(EEUnavailableError) as exc_info:
            prepare_delivery(
                inv_root,
                "case_ee_eval",
                out_dir=tmp_path / f"unlic_{fmt}",
                fmt=fmt,
                sign_key=priv,
                trusted_pubkey=pub,
            )
        assert exc_info.value.http_status == 402

    # 2) Unlicensed PDF/DOCX returns HTTP 402 via REST without license bypass.
    monkeypatch.setenv("AI_OSINT_HUB_SIGNING_KEY_PATH", str(key_path))
    svc = InvestigationService()
    app = create_app(svc)
    with TestClient(app) as client:
        for fmt in ("pdf", "docx"):
            resp = client.post(
                "/api/investigations/case_ee_eval/delivery/prepare",
                json={"fmt": fmt, "sign": True, "trusted_pubkey": pub},
            )
            assert resp.status_code == 402, f"{fmt}: {resp.status_code} {resp.text}"

    # 3) Test-scoped synthetic EE license (no global key patch!) -> valid_trusted DOCX, then python-docx tamper -> changed_file.
    Document = pytest.importorskip("docx").Document
    lic_path, lic_pub = _make_signed_ee_license(tmp_path)
    docx_dir = tmp_path / "scoped_docx_pkg"
    docx_res = prepare_delivery(
        inv_root,
        "case_ee_eval",
        out_dir=docx_dir,
        fmt="docx",
        audience="client_redacted",
        report_redact_pii=True,
        include_archive=False,
        sign_key=priv,
        trusted_pubkey=pub,
        license_path=str(lic_path),
        license_pubkey=lic_pub,
    )
    assert docx_res["receipt_issued"] is True
    assert docx_res["trust_status"] == "valid_trusted"

    v_ok = verify_delivery_package(docx_dir, trusted_pubkey=pub)
    assert v_ok.valid is True
    assert v_ok.overall_status == "valid_trusted"
    assert v_ok.report_result.status == "valid_trusted"

    # Edit paragraph text with python-docx and verify receipt detects tampering.
    docx_file = next(docx_dir.glob("*-report.docx"))
    doc = Document(str(docx_file))
    assert any("Delivery status APPROVED" in p.text for p in doc.paragraphs)
    doc.add_paragraph("Unauthorized post-signing DOCX edit.")
    doc.save(str(docx_file))

    v_tampered = verify_delivery_package(docx_dir, trusted_pubkey=pub)
    assert v_tampered.valid is False
    assert v_tampered.overall_status == "changed_file"
    assert v_tampered.report_result.status == "changed_file"
    assert docx_file.name in v_tampered.changed_files


def test_opaque_entity_references_across_report_and_archive(tmp_path):
    root = tmp_path / "investigations"
    seed_demo_case(investigations_dir=root, overwrite=True)
    case = root / DEMO_TARGET_ID
    db = sqlite3.connect(case / "erkg.sqlite3")
    try:
        live_ids = {row[0] for row in db.execute("SELECT entity_id FROM entities")}
        artifact_ids = {row[0] for row in db.execute("SELECT artifact_id FROM artifacts")}
        claim_ids = {row[0] for row in db.execute("SELECT claim_id FROM claims")}
        contradiction_ids = {row[0] for row in db.execute("SELECT contradiction_id FROM contradictions")}
        hypothesis_ids = {row[0] for row in db.execute("SELECT hypothesis_id FROM hypotheses")}
        raw_shas = {row[0] for row in db.execute("SELECT raw_output_sha256 FROM artifacts")}
    finally:
        db.close()
    raw = case / "raw" / "evance-sec.json"
    raw.write_text(json.dumps({"owner": "Elena.Vance", "ids": sorted(live_ids),
                               "timezone": "America/Toronto", "handle": "evance-sec"}), encoding="utf-8")
    original = (case / "erkg.sqlite3").read_bytes()
    result = prepare_delivery(root, DEMO_TARGET_ID, fmt="json", strict=False, include_archive=True)
    report, archive = (f["content_bytes"] for f in result["files"])
    report_doc = json.loads(report)
    report_ids = {e["entity_id"] for e in report_doc["entities"]}
    report_art_ids = {a["artifact_id"] for a in report_doc["provenance_artifacts"]}
    report_claim_ids = {c["claim_id"] for e in report_doc["entities"] for c in e["claims"]}
    assert report_ids and report_ids.isdisjoint(live_ids)
    assert report_art_ids and report_art_ids.isdisjoint(artifact_ids)
    assert report_claim_ids and report_claim_ids.isdisjoint(claim_ids)
    with zipfile.ZipFile(io.BytesIO(archive)) as zf:
        exported = b"\n".join([report, *[n.encode() + zf.read(n) for n in zf.namelist()]]).lower()
        for term in (*live_ids, *artifact_ids, *claim_ids, *contradiction_ids, *hypothesis_ids, *raw_shas,
                     "evance", "aurora-ops", "aurora ops", "gravatar.com", "elena", "vance",
                     "toronto", "reykjavik", "utc-05", "utc+00"):
            assert term.lower().encode() not in exported, term
        db_path = tmp_path / "export.sqlite"
        db_path.write_bytes(zf.read("erkg.sqlite3"))
    db = sqlite3.connect(db_path)
    try:
        entities = {row[0] for row in db.execute("SELECT entity_id FROM entities")}
        archived_artifacts = {row[0] for row in db.execute("SELECT artifact_id FROM artifacts")}
        archived_claims = {row[0] for row in db.execute("SELECT claim_id FROM claims")}
        assert entities == report_ids
        assert archived_artifacts == report_art_ids
        assert archived_artifacts.isdisjoint(artifact_ids)
        assert report_claim_ids <= archived_claims
        assert archived_claims.isdisjoint(claim_ids)
        assert set(json.loads(db.execute("SELECT seed_entity_ids_json FROM investigations").fetchone()[0])) <= entities
        for sql in ("SELECT entity_id FROM entity_aliases", "SELECT subject_id FROM claims",
                    "SELECT object_id FROM claims WHERE object_id IS NOT NULL",
                    "SELECT subject_id FROM contradictions", "SELECT entity_id FROM execution_ledger"):
            assert all(row[0] in entities for row in db.execute(sql))
    finally:
        db.close()
    other = prepare_delivery(root, DEMO_TARGET_ID, fmt="json", strict=False)
    assert report_ids.isdisjoint(e["entity_id"] for e in json.loads(other["files"][0]["content_bytes"])["entities"])
    assert (case / "erkg.sqlite3").read_bytes() == original
    assert "evance-sec" in raw.read_text(encoding="utf-8")


@pytest.mark.parametrize("fmt, renderer", [("pdf", "reportlab"), ("docx", "docx")])
def test_offline_demo_rendered_draft_privacy(tmp_path, fmt, renderer):
    pytest.importorskip(renderer)
    root = tmp_path / "investigations"
    seed_demo_case(investigations_dir=root, overwrite=True)
    license_path, public_key = _make_signed_ee_license(tmp_path)
    package = prepare_delivery(root, DEMO_TARGET_ID, fmt=fmt, strict=False, report_redact_pii=True,
                               license_path=str(license_path), license_pubkey=public_key)
    data = io.BytesIO(package["files"][0]["content_bytes"])
    if fmt == "pdf":
        from pypdf import PdfReader
        text = "\n".join(page.extract_text() for page in PdfReader(data).pages)
    else:
        from docx import Document
        doc = Document(data)
        text = "\n".join([p.text for p in doc.paragraphs] + [
            cell.text for table in doc.tables for row in table.rows for cell in row.cells
        ])
    assert "DRAFT" in text
    for term in ("elena", "vance", "evance-sec", "aurora-ops", "gravatar.com", "toronto", "reykjavik"):
        assert term not in text.lower().replace("\n", "")


def _collect_delivery_corpus(pkg_dir: Path, tmp_scratch: Path) -> tuple[str, dict[str, set[str]], set[str]]:
    """Extract all text, SQLite record IDs, and SQLite/report hashes from a delivery folder."""
    texts: list[str] = []
    ids: dict[str, set[str]] = {
        "entity_id": set(),
        "claim_id": set(),
        "contradiction_id": set(),
        "hypothesis_id": set(),
        "artifact_id": set(),
        "insight_id": set(),
    }
    internal_hashes: set[str] = set()

    for path in sorted(pkg_dir.iterdir()):
        if path.suffix == ".zip":
            with zipfile.ZipFile(path, "r") as zf:
                for member in zf.namelist():
                    raw = zf.read(member)
                    if member == "erkg.sqlite3":
                        db_copy = tmp_scratch / f"{pkg_dir.name}_erkg.sqlite3"
                        db_copy.write_bytes(raw)
                        conn = sqlite3.connect(str(db_copy))
                        try:
                            for (tname,) in conn.execute("SELECT name FROM sqlite_master WHERE type='table'"):
                                rows = conn.execute(f"SELECT * FROM {tname}").fetchall()  # noqa: S608
                                texts.append(json.dumps(rows, ensure_ascii=False, default=str))
                            ids["entity_id"].update(r[0] for r in conn.execute("SELECT entity_id FROM entities"))
                            ids["claim_id"].update(r[0] for r in conn.execute("SELECT claim_id FROM claims"))
                            ids["contradiction_id"].update(
                                r[0] for r in conn.execute("SELECT contradiction_id FROM contradictions")
                            )
                            ids["hypothesis_id"].update(
                                r[0] for r in conn.execute("SELECT hypothesis_id FROM hypotheses")
                            )
                            ids["artifact_id"].update(r[0] for r in conn.execute("SELECT artifact_id FROM artifacts"))
                            ids["insight_id"].update(r[0] for r in conn.execute("SELECT insight_id FROM ai_insights"))
                            for sha, ph in conn.execute(
                                "SELECT raw_output_sha256, invocation_params_hash FROM artifacts"
                            ):
                                internal_hashes.update((sha.lower(), ph.lower()))
                        finally:
                            conn.close()
                    else:
                        texts.append(raw.decode("utf-8", errors="replace"))
        else:
            texts.append(path.read_text(encoding="utf-8", errors="replace"))
    return "\n".join(texts), ids, internal_hashes


def test_redacted_delivery_defeats_hash_oracle_and_cross_export_linkability(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from hub.models import canonical_json, short_id

    monkeypatch.delenv("AI_OSINT_HUB_ROE_TRUSTED_PUBKEY", raising=False)
    inv_root = tmp_path / "investigations"
    seed_demo_case(investigations_dir=inv_root, overwrite=True)

    # Compute exact attacker hash-oracle guesses from public/unredacted naming rules.
    guessed_person_id = "person:" + hashlib.sha256(b"person|elena vance").hexdigest()[:16]
    guessed_org_id = "organization:" + hashlib.sha256(b"organization|aurora meridian logistics").hexdigest()[:16]
    oracle_claim_ids = {
        short_id("claim", DEMO_TARGET_ID, guessed_person_id, "HAS_ATTRIBUTE:timezone", canonical_json("UTC-05:00 (Toronto, CA)")),
        short_id("claim", DEMO_TARGET_ID, guessed_person_id, "HAS_ATTRIBUTE:timezone", canonical_json("UTC+00:00 (Reykjavik, IS)")),
        short_id("claim", DEMO_TARGET_ID, guessed_person_id, "OWNS", guessed_org_id),
    }

    live_conn = sqlite3.connect(str(inv_root / DEMO_TARGET_ID / "erkg.sqlite3"))
    try:
        live_con_ids = {r[0] for r in live_conn.execute("SELECT contradiction_id FROM contradictions")}
        live_hyp_ids = {r[0] for r in live_conn.execute("SELECT hypothesis_id FROM hypotheses")}
        live_art_ids = {r[0] for r in live_conn.execute("SELECT artifact_id FROM artifacts")}
        live_art_shas = {r[0].lower() for r in live_conn.execute("SELECT raw_output_sha256 FROM artifacts")}
        live_img_shas = {
            r[0].lower() for r in live_conn.execute("SELECT canonical_value FROM entities WHERE type='hash'")
        }
    finally:
        live_conn.close()

    profile = {
        "report_redact_pii": True,
        "include_archive": True,
        "archive_redact_pii": True,
        "keep_stripped_media": False,
    }
    rev = case_review(inv_root, DEMO_TARGET_ID)
    con_id = rev["snapshot"]["conflict_dispositions"][0]["contradiction_id"]
    exclude_conflict(inv_root, DEMO_TARGET_ID, con_id, reason="Exclude disputed timezone for delivery")
    raw_snap_fp = _approve_profile(inv_root, DEMO_TARGET_ID, profile)
    priv, pub, _ = generate_keypair()

    d1, d2 = tmp_path / "export_1", tmp_path / "export_2"
    r1 = prepare_delivery(
        inv_root, DEMO_TARGET_ID, out_dir=d1, fmt="md",
        audience="client_redacted", report_redact_pii=True,
        include_archive=True, archive_redact_pii=True,
        sign_key=priv, trusted_pubkey=pub,
    )
    r2 = prepare_delivery(
        inv_root, DEMO_TARGET_ID, out_dir=d2, fmt="md",
        audience="client_redacted", report_redact_pii=True,
        include_archive=True, archive_redact_pii=True,
        sign_key=priv, trusted_pubkey=pub,
    )
    assert verify_delivery_package(d1, trusted_pubkey=pub).overall_status == "valid_trusted"
    assert verify_delivery_package(d2, trusted_pubkey=pub).overall_status == "valid_trusted"

    # Also test HTML report output against hash-oracle guesses.
    html_profile = {**profile, "include_archive": False}
    _approve_profile(inv_root, DEMO_TARGET_ID, html_profile)
    html_dir = tmp_path / "export_html"
    prepare_delivery(
        inv_root, DEMO_TARGET_ID, out_dir=html_dir, fmt="html",
        audience="client_redacted", report_redact_pii=True,
        include_archive=False, sign_key=priv, trusted_pubkey=pub,
    )
    html_text = next(html_dir.glob("*-report.html")).read_text(encoding="utf-8")

    corpus1, ids1, hashes1 = _collect_delivery_corpus(d1, tmp_path)
    corpus2, ids2, hashes2 = _collect_delivery_corpus(d2, tmp_path)

    # 1. Zero hash-oracle IDs, live IDs, raw snapshot_fingerprint, or pre-redaction hashes anywhere.
    for target_blob in (corpus1, corpus2, html_text):
        low_blob = target_blob.lower()
        for probe in (
            *oracle_claim_ids, guessed_person_id, *live_con_ids, *live_hyp_ids, *live_art_ids,
            raw_snap_fp, *live_art_shas, *live_img_shas,
        ):
            assert probe.lower() not in low_blob, f"Oracle/pre-redaction leak: {probe}"

    # 2. Zero shared IDs or internal hashes across two separate redacted deliveries.
    for key in ids1:
        assert ids1[key] and ids2[key]
        assert ids1[key].isdisjoint(ids2[key]), f"Shared {key} across redacted deliveries"
    assert hashes1 and hashes2 and hashes1.isdisjoint(hashes2)
    assert r1["receipt"]["snapshot_fingerprint"] != r2["receipt"]["snapshot_fingerprint"]
    assert r1["receipt"]["snapshot_fingerprint"] != raw_snap_fp
    assert r2["receipt"]["snapshot_fingerprint"] != raw_snap_fp


def test_redacted_delivery_scrubs_variants_freetext_and_exif_artist(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.delenv("AI_OSINT_HUB_ROE_TRUSTED_PUBKEY", raising=False)
    inv_root = tmp_path / "investigations"
    seed_demo_case(investigations_dir=inv_root, overwrite=True)

    case_dir = inv_root / DEMO_TARGET_ID
    (case_dir / "raw" / "leak_variants.txt").write_text(
        "Reviewer note: E. Vance and Ms Vance (also Mr. Vance / Dr. Vance) reachable at "
        "050 123 45 67 or 050-123-45-67; alt bob.stone%40other.org; "
        "https://linkedin.com/in/evancesec and https://evancesec.github.io/notes\n",
        encoding="utf-8",
    )

    rev = case_review(inv_root, DEMO_TARGET_ID)
    con_id = rev["snapshot"]["conflict_dispositions"][0]["contradiction_id"]
    exclude_conflict(
        inv_root,
        DEMO_TARGET_ID,
        con_id,
        reason=(
            "Hold per E. Vance and Ms Vance (phone 050 123 45 67, "
            "mailto bob.stone%40other.org, linkedin.com/in/evancesec, evancesec.github.io)"
        ),
    )

    store = ERKGStore(case_dir / "erkg.sqlite3", investigation_id=DEMO_TARGET_ID, auto_schema=False)
    try:
        store._write(
            "UPDATE hypotheses SET rationale=? WHERE hypothesis_id=?",
            ("Check Ms Vance contact 050-123-45-67 and linkedin.com/in/evancesec", "hyp_demo_corroborate_ops"),
        )
    finally:
        store.close()

    profile = {
        "report_redact_pii": True,
        "include_archive": True,
        "archive_redact_pii": True,
        "keep_stripped_media": False,
    }
    _approve_profile(inv_root, DEMO_TARGET_ID, profile)
    priv, pub, _ = generate_keypair()

    md_dir = tmp_path / "variants_md"
    res_md = prepare_delivery(
        inv_root, DEMO_TARGET_ID, out_dir=md_dir, fmt="md",
        audience="client_redacted", report_redact_pii=True,
        include_archive=True, archive_redact_pii=True,
        sign_key=priv, trusted_pubkey=pub,
    )
    _approve_profile(inv_root, DEMO_TARGET_ID, {**profile, "include_archive": False})
    html_dir = tmp_path / "variants_html"
    prepare_delivery(
        inv_root, DEMO_TARGET_ID, out_dir=html_dir, fmt="html",
        audience="client_redacted", report_redact_pii=True,
        include_archive=False, sign_key=priv, trusted_pubkey=pub,
    )

    md_text = next(md_dir.glob("*-report.md")).read_text(encoding="utf-8")
    html_text = next(html_dir.glob("*-report.html")).read_text(encoding="utf-8")
    corpus_md, _, _ = _collect_delivery_corpus(md_dir, tmp_path)

    assert "best-effort and requires human review" in md_text.lower()
    assert "best-effort and requires human review" in html_text.lower()

    for leak in (
        "E. Vance",
        "Ms Vance",
        "Mr. Vance",
        "Dr. Vance",
        "050 123 45 67",
        "050-123-45-67",
        "bob.stone%40other.org",
        "bob.stone",
        "other.org",
        "linkedin.com/in/evancesec",
        "evancesec.github.io",
        "Aurora Ops",
    ):
        assert leak.lower() not in md_text.lower(), f"Leak {leak!r} in redacted MD"
        assert leak.lower() not in html_text.lower(), f"Leak {leak!r} in redacted HTML"
        assert leak.lower() not in corpus_md.lower(), f"Leak {leak!r} in redacted delivery/archive"
    assert res_md["trust_status"] == "valid_trusted"


def test_v301_person_stopword_and_ipv4_unit_guards() -> None:
    from hub.privacy import ExportRedaction, redact_pii_text

    privacy = ExportRedaction()
    privacy.remember("Rashad Mammadov", "PERSON")
    privacy.remember("Admin User", "PERSON")
    privacy.remember("Li Wei", "PERSON")

    sample = (
        "Rashad Mammadov (Rashad, Mammadov, Mammadovun, Mammadova, Mammadov's, "
        "Mammadov\u2019s, Mammadov-un) used rashad(dot)dev, rashad[dot]dev, rashad[.]dev, "
        "and phones 050.123.45.67, 050.123.4567, 0501.123.45.67, +994.50.123.45.67, "
        "+994.50.123.4567. Hosts: 192.168.10.20, 10.0.0.1, 127.0.0.1, 172.16.254.1, "
        "8.8.8.8, 203.0.113.42. Normal prose: user admin case review report evidence "
        "public(dot)example list weight."
    )
    out = privacy.text(sample)
    for leak in (
        "rashad", "mammadov", "mammadovun", "mammadova", "mammadov's", "mammadov\u2019s",
        "mammadov-un", "(dot)dev", "[dot]dev", "[.]dev",
        "050.123.45.67", "050.123.4567", "0501.123.45.67",
        "+994.50.123.45.67", "+994.50.123.4567",
    ):
        assert leak not in out.lower(), f"Leaked {leak!r} in {out!r}"

    for keep in (
        "192.168.10.20", "10.0.0.1", "127.0.0.1", "172.16.254.1", "8.8.8.8", "203.0.113.42",
        "user admin case review report evidence", "public(dot)example", "list weight",
    ):
        assert keep in out, f"Over-redacted {keep!r} in {out!r}"

    standalone = redact_pii_text(
        "Mammadovun called 050.123.45.67 from 203.0.113.42 via rashad(dot)dev",
        person_names=("Rashad Mammadov",),
    )
    assert "mammadov" not in standalone.lower()
    assert "050.123.45.67" not in standalone
    assert "(dot)dev" not in standalone.lower()
    assert "203.0.113.42" in standalone


def test_v301_redacted_delivery_person_parts_phones_ipv4_and_digest_labels(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from hub.models import Hypothesis, HypothesisStatus, HypothesisType, canonical_json, short_id
    from hub.reporting import write_report

    monkeypatch.delenv("AI_OSINT_HUB_ROE_TRUSTED_PUBKEY", raising=False)
    inv_root = tmp_path / "investigations"
    tid = "case_v301_redaction"
    case_dir = inv_root / tid
    raw_dir = case_dir / "raw"
    raw_dir.mkdir(parents=True, exist_ok=True)

    raw_a_bytes = (
        "Notes for Rashad Mammadov: Rashad and Mammadovun / Mammadov's reachable at "
        "050.123.45.67 or +994.50.123.45.67 via rashad(dot)dev. "
        "Observed IPs: 192.168.10.20, 10.0.0.1, 127.0.0.1.\n"
    ).encode("utf-8")
    raw_b_bytes = (
        "Secondary note for Rashad Mammadov's account via rashad[dot]dev and rashad[.]dev; "
        "hosts 172.16.254.1, 8.8.8.8, 203.0.113.42.\n"
    ).encode("utf-8")
    (raw_dir / "note_rashad_a.txt").write_bytes(raw_a_bytes)
    (raw_dir / "note_rashad_b.txt").write_bytes(raw_b_bytes)
    raw_sha_a = _sha256(raw_a_bytes)
    raw_sha_b = _sha256(raw_b_bytes)
    img_sha = "a1b2c3d4e5f60718293a4b5c6d7e8f90123456789abcdef0123456789abcdef0"
    img_phash = "f0e1d2c3b4a59687"

    scope = ScopeConfig(profile=OperationalProfile.STANDARD, allow_domains=["target-eval.invalid"])
    cfg = InvestigationConfig(
        target_id=tid,
        raw_input="target-eval.invalid",
        scope=scope,
        budgets=BudgetConfig(max_iterations=2, max_tool_calls=4),
    )
    state = InvestigationState(
        target_id=tid,
        raw_input="target-eval.invalid",
        title="Target Evaluation Case",
        status=RunStatus.COMPLETED,
        config=cfg,
        created_at=ISSUED_AT,
        updated_at=ISSUED_AT,
    )

    person_id = "person:" + hashlib.sha256(b"person|rashad mammadov").hexdigest()[:16]
    url_id = "url:" + hashlib.sha256(b"url|https://target-eval.invalid/avatar.png").hexdigest()[:16]

    store = ERKGStore(case_dir / "erkg.sqlite3", investigation_id=tid)
    try:
        store.create_investigation(state)
        art_a = EvidenceArtifact(
            artifact_id="art_v301_a",
            investigation_id=tid,
            source_tool="dns_lookup",
            invocation_params_hash=_sha256(b"v301_params_a"),
            timestamp_utc=ISSUED_AT,
            raw_evidence_snippet=(
                "Mammadovun record 050.123.45.67 rashad(dot)dev "
                "hosts 192.168.10.20 10.0.0.1 127.0.0.1"
            ),
            raw_output_sha256=raw_sha_a,
            parser_version="2.0.0",
            raw_output_path="raw/note_rashad_a.txt",
            stdout_bytes=len(raw_a_bytes),
            truncated=False,
        )
        art_b = EvidenceArtifact(
            artifact_id="art_v301_b",
            investigation_id=tid,
            source_tool="media_forensics",
            invocation_params_hash=_sha256(b"v301_params_b"),
            timestamp_utc=ISSUED_AT,
            raw_evidence_snippet=(
                "Rashad Mammadov's alt +994.50.123.45.67 "
                "hosts 172.16.254.1 8.8.8.8 203.0.113.42"
            ),
            raw_output_sha256=raw_sha_b,
            parser_version="2.0.0",
            raw_output_path="raw/note_rashad_b.txt",
            stdout_bytes=len(raw_b_bytes),
            truncated=False,
        )
        store.add_artifact(art_a)
        store.add_artifact(art_b)

        person = Entity(
            entity_id=person_id,
            investigation_id=tid,
            type=EntityType.PERSON,
            canonical_value="rashad mammadov",
            display_value="Rashad Mammadov",
            first_seen=ISSUED_AT,
            last_seen=ISSUED_AT,
            created_by_artifact=art_a.artifact_id,
        )
        media_url = Entity(
            entity_id=url_id,
            investigation_id=tid,
            type=EntityType.URL,
            canonical_value="https://target-eval.invalid/avatar.png",
            display_value="https://target-eval.invalid/avatar.png",
            first_seen=ISSUED_AT,
            last_seen=ISSUED_AT,
            created_by_artifact=art_b.artifact_id,
            metadata={
                "media_asset": True,
                "filename": "avatar.png",
                "sha256": img_sha,
                "phash": img_phash,
            },
        )
        store.insert_entity(tid, person)
        store.insert_entity(tid, media_url)

        for ip_addr in ("192.168.10.20", "10.0.0.1", "127.0.0.1", "172.16.254.1", "8.8.8.8", "203.0.113.42"):
            ip_ent = Entity(
                entity_id="ip:" + hashlib.sha256(f"ip|{ip_addr}".encode()).hexdigest()[:16],
                investigation_id=tid,
                type=EntityType.IP,
                canonical_value=ip_addr,
                display_value=ip_addr,
                first_seen=ISSUED_AT,
                last_seen=ISSUED_AT,
                created_by_artifact=art_a.artifact_id,
            )
            store.insert_entity(tid, ip_ent)

        store.upsert_claim(
            tid,
            url_id,
            "HAS_ATTRIBUTE:sha256",
            object_literal=img_sha,
            artifact_id=art_b.artifact_id,
            source_tool="media_forensics",
            timestamp=ISSUED_AT,
            direct=True,
        )
        store.upsert_claim(
            tid,
            url_id,
            "HAS_ATTRIBUTE:phash",
            object_literal=img_phash,
            artifact_id=art_b.artifact_id,
            source_tool="media_forensics",
            timestamp=ISSUED_AT,
            direct=True,
        )
        # Create a functional contradiction on timezone to exercise reviewer exclusion_reason scrubbing.
        store.upsert_claim(
            tid,
            person_id,
            "HAS_ATTRIBUTE:timezone",
            object_literal="UTC+04:00 (Baku)",
            artifact_id=art_a.artifact_id,
            source_tool="dns_lookup",
            timestamp=ISSUED_AT,
            direct=True,
        )
        store.upsert_claim(
            tid,
            person_id,
            "HAS_ATTRIBUTE:timezone",
            object_literal="UTC+00:00 (London)",
            artifact_id=art_b.artifact_id,
            source_tool="media_forensics",
            timestamp=ISSUED_AT,
            direct=True,
        )
        store.add_hypothesis(
            Hypothesis(
                hypothesis_id="hyp_v301_review",
                investigation_id=tid,
                hypothesis_type=HypothesisType.IDENTITY_LINK,
                question="Verify Rashad and Mammadovun link on 203.0.113.42",
                target_entity_id=person_id,
                proposed_tool_ids=["dns_lookup"],
                rationale=(
                    "Check Mammadov's phone 050.123.45.67, +994.50.123.45.67, "
                    "rashad(dot)dev, and host 192.168.10.20"
                ),
                status=HypothesisStatus.OPEN,
                created_at=ISSUED_AT,
                updated_at=ISSUED_AT,
            )
        )

        # Unredacted reports must keep standard sha256/phash labels.
        unred_md = write_report(store, tid, fmt="md", redact_pii=False)["content"]
        unred_html = write_report(store, tid, fmt="html", redact_pii=False)["content"]
        assert "(redacted per-export reference)" not in unred_md
        assert "(redacted per-export reference)" not in unred_html
        assert "| Asset | SHA-256 | pHash |" in unred_md
        assert "<th>SHA-256</th><th>pHash</th>" in unred_html
        assert "`HAS_ATTRIBUTE:sha256`" in unred_md
        assert "`HAS_ATTRIBUTE:phash`" in unred_md

        # Redacted JSON keeps machine-readable keys unchanged.
        red_json = json.loads(write_report(store, tid, fmt="json", redact_pii=True)["content"])
        assert "sha256" in red_json["visual_assets"][0]
        assert "phash" in red_json["visual_assets"][0]
        assert "raw_output_sha256" in red_json["provenance_artifacts"][0]
    finally:
        store.close()

    oracle_claim_id = short_id(
        "claim", tid, person_id, "HAS_ATTRIBUTE:timezone", canonical_json("UTC+04:00 (Baku)")
    )

    rev = case_review(inv_root, tid)
    open_cons = [c for c in rev["snapshot"]["conflict_dispositions"] if not c.get("resolved")]
    assert len(open_cons) == 1
    exclude_conflict(
        inv_root,
        tid,
        open_cons[0]["contradiction_id"],
        reason=(
            "Reviewer hold: Rashad, Mammadov, Mammadovun, Mammadov's "
            "via 050.123.45.67, +994.50.123.45.67, rashad(dot)dev; "
            "keep IPs 192.168.10.20 10.0.0.1 127.0.0.1 172.16.254.1 8.8.8.8 203.0.113.42."
        ),
    )

    profile = {
        "report_redact_pii": True,
        "include_archive": True,
        "archive_redact_pii": True,
        "keep_stripped_media": False,
    }
    raw_snap_fp = _approve_profile(inv_root, tid, profile)
    priv, pub, _ = generate_keypair()

    d1, d2 = tmp_path / "v301_exp1", tmp_path / "v301_exp2"
    r1 = prepare_delivery(
        inv_root, tid, out_dir=d1, fmt="md",
        audience="client_redacted", report_redact_pii=True,
        include_archive=True, archive_redact_pii=True,
        sign_key=priv, trusted_pubkey=pub,
    )
    r2 = prepare_delivery(
        inv_root, tid, out_dir=d2, fmt="md",
        audience="client_redacted", report_redact_pii=True,
        include_archive=True, archive_redact_pii=True,
        sign_key=priv, trusted_pubkey=pub,
    )

    _approve_profile(inv_root, tid, {**profile, "include_archive": False})
    html_dir = tmp_path / "v301_html"
    prepare_delivery(
        inv_root, tid, out_dir=html_dir, fmt="html",
        audience="client_redacted", report_redact_pii=True,
        include_archive=False, sign_key=priv, trusted_pubkey=pub,
    )

    md_text = next(d1.glob("*-report.md")).read_text(encoding="utf-8")
    html_text = next(html_dir.glob("*-report.html")).read_text(encoding="utf-8")
    corpus1, ids1, hashes1 = _collect_delivery_corpus(d1, tmp_path)
    corpus2, ids2, hashes2 = _collect_delivery_corpus(d2, tmp_path)

    # 1. Zero leaks in redacted reports AND redacted SQLite archive.
    for blob in (md_text, html_text, corpus1, corpus2):
        low = blob.lower()
        for forbidden in (
            "rashad",
            "mammadov",
            "mammadovun",
            "mammadov's",
            "050.123.45.67",
            "+994.50.123.45.67",
            "rashad(dot)dev",
            "(dot)dev",
            oracle_claim_id,
            person_id,
            raw_snap_fp,
            raw_sha_a,
            raw_sha_b,
            img_sha,
            img_phash,
        ):
            assert forbidden.lower() not in low, f"Leaked {forbidden!r} in redacted export"

    # 2. Canonical IPv4 addresses survive intact in both redacted report and redacted archive.
    for ip_addr in ("192.168.10.20", "10.0.0.1", "127.0.0.1", "172.16.254.1", "8.8.8.8", "203.0.113.42"):
        assert ip_addr in md_text, f"IPv4 {ip_addr} redacted in MD report"
        assert ip_addr in html_text, f"IPv4 {ip_addr} redacted in HTML report"
        assert ip_addr in corpus1, f"IPv4 {ip_addr} redacted in archive"

    # 3. Redacted reports explicitly label blinded digests.
    for rendered in (md_text, html_text):
        assert "sha256 (redacted per-export reference)" in rendered
        assert "phash (redacted per-export reference)" in rendered

    # 4. Cross-export unlinkability and offline verify-delivery pass as valid_trusted.
    for key in ("entity_id", "claim_id", "contradiction_id", "hypothesis_id", "artifact_id"):
        assert ids1[key] and ids2[key]
        assert ids1[key].isdisjoint(ids2[key]), f"Shared {key} across redacted deliveries"
    assert hashes1 and hashes2 and hashes1.isdisjoint(hashes2)
    assert r1["receipt"]["snapshot_fingerprint"] != r2["receipt"]["snapshot_fingerprint"]
    assert r1["receipt"]["snapshot_fingerprint"] != raw_snap_fp
    assert r2["receipt"]["snapshot_fingerprint"] != raw_snap_fp

    shutil.rmtree(inv_root)
    assert verify_delivery_package(d1, trusted_pubkey=pub).overall_status == "valid_trusted"
    assert verify_delivery_package(d2, trusted_pubkey=pub).overall_status == "valid_trusted"
    assert verify_delivery_package(html_dir, trusted_pubkey=pub).overall_status == "valid_trusted"
