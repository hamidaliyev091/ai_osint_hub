"""Post-mission audit regressions for report completeness, corrupt sidecars, and demo title."""

from __future__ import annotations

import base64
import hashlib
import re
from pathlib import Path
from typing import Any

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from fastapi.testclient import TestClient

from hub.demo import DEMO_TARGET_ID, DEMO_TITLE, seed_demo_case
from hub.erkg.resolution import EntityResolver
from hub.erkg.store import ERKGStore
from hub.investigation.engine import InvestigationPaths
from hub.models import (
    BudgetConfig,
    EntityType,
    EpistemicStatus,
    EvidenceArtifact,
    InvestigationConfig,
    InvestigationState,
    RunStatus,
    ScopeConfig,
    param_hash,
    short_id,
)
from hub.receipt import (
    LATEST_RECEIPT_REF_FILENAME,
    inspect_latest_receipt_ref,
    prepare_delivery,
    verify_delivery_package,
)
from hub.reporting import render_html, render_markdown
from hub.review import (
    REVIEW_DECISIONS_FILENAME,
    ReviewDecisionsError,
    approve_review_snapshot,
    case_review,
    exclude_conflict,
    freeze_case_for_delivery,
    list_case_summaries,
)
from hub.service import InvestigationService
from hub.web import create_app


def _make_keypair(tmp_path: Path, name: str = "signer.key") -> tuple[Path, str]:
    priv = Ed25519PrivateKey.generate()
    pem = priv.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    )
    pub_b64 = base64.b64encode(
        priv.public_key().public_bytes(
            serialization.Encoding.Raw,
            serialization.PublicFormat.Raw,
        )
    ).decode("ascii")
    key_path = tmp_path / name
    key_path.write_bytes(pem)
    return key_path, pub_b64


def _add_raw_artifact(
    store: ERKGStore,
    paths: InvestigationPaths,
    tid: str,
    tool_id: str,
    fname: str,
    text: str,
    ts: str,
) -> EvidenceArtifact:
    raw_bytes = text.encode("utf-8")
    fpath = paths.raw / fname
    fpath.write_bytes(raw_bytes)
    digest = hashlib.sha256(raw_bytes).hexdigest()
    art = EvidenceArtifact(
        artifact_id=short_id("art", tid, tool_id, fname, digest),
        investigation_id=tid,
        source_tool=tool_id,
        invocation_params_hash=param_hash(tool_id, {"file": fname}),
        timestamp_utc=ts,
        raw_evidence_snippet=text[:1000],
        raw_output_sha256=digest,
        parser_version="2.0.0",
        epistemic_status=EpistemicStatus.CONFIRMED,
        confidence=0.95,
        raw_output_path=str(fpath),
        stdout_bytes=len(raw_bytes),
        truncated=False,
    )
    store.add_artifact(art)
    return art


def _build_multi_claim_case(inv_root: Path, tid: str, claim_count: int) -> None:
    case_dir = inv_root / tid
    paths = InvestigationPaths(case_dir).ensure()
    ts = "2026-12-27T12:00:00+00:00"
    store = ERKGStore(case_dir / "erkg.sqlite3", investigation_id=tid)
    try:
        with store.transaction():
            art_dns = _add_raw_artifact(
                store, paths, tid, "dns_lookup", "001_dns.txt", f"dns for {tid}\n", ts
            )
            art_tls = _add_raw_artifact(
                store, paths, tid, "tls_cert", "002_tls.txt", f"tls for {tid}\n", ts
            )
            resolver = EntityResolver(store)
            ent, _ = resolver.resolve(
                tid,
                EntityType.DOMAIN,
                f"trunc-{claim_count}.example",
                artifact_id=art_dns.artifact_id,
                timestamp=ts,
            )
            cfg = InvestigationConfig(
                target_id=tid,
                raw_input=f"trunc-{claim_count}.example",
                budgets=BudgetConfig(max_iterations=4, max_tool_calls=8, wall_clock_timeout_sec=120),
                scope=ScopeConfig(allow_domains=[f"trunc-{claim_count}.example"]),
            )
            store.create_investigation(
                InvestigationState(
                    target_id=tid,
                    title=f"Truncation Boundary Case {claim_count}",
                    raw_input=cfg.raw_input,
                    created_at=ts,
                    updated_at=ts,
                    status=RunStatus.COMPLETED,
                    config=cfg,
                    seed_entity_ids=[ent.entity_id],
                    iteration_count=1,
                    tool_calls=2,
                    stop_reason="completed",
                )
            )
            sources = (
                ("dns_lookup", "upstream:active_dns", art_dns.artifact_id),
                ("tls_cert", "upstream:active_tls", art_tls.artifact_id),
            )
            for idx in range(1, claim_count):
                pred = f"HAS_ATTRIBUTE:fact_{idx:03d}"
                val = f"CLAIM_VAL_{idx:03d}"
                for tool_id, origin, aid in sources:
                    store.upsert_claim(
                        tid,
                        ent.entity_id,
                        pred,
                        object_literal=val,
                        artifact_id=aid,
                        source_tool=tool_id,
                        upstream_origin=origin,
                        timestamp=ts,
                        direct=True,
                        snippet=f"{pred}={val}",
                    )
            for tool_id, origin, aid in sources:
                store.upsert_claim(
                    tid,
                    ent.entity_id,
                    "HAS_ATTRIBUTE:zzz_final_caveat",
                    object_literal="CAVEAT_FINAL_CLAIM",
                    artifact_id=aid,
                    source_tool=tool_id,
                    upstream_origin=origin,
                    timestamp=ts,
                    direct=True,
                    snippet="final_caveat=CAVEAT_FINAL_CLAIM",
                )
    finally:
        store.close()


def _strip_iso_timestamps(text: str) -> str:
    return re.sub(r"20\d\d-\d\d-\d\dT\d\d:\d\d:\d\d(?:\.\d+)?\+00:00", "<TS>", text)


@pytest.mark.parametrize("claim_count", [25, 26, 27, 40, 41])
def test_approved_claims_complete_in_md_html_delivery_and_preview(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    claim_count: int,
) -> None:
    home = tmp_path / "hub_home"
    inv_root = home / "investigations"
    inv_root.mkdir(parents=True, exist_ok=True)
    monkeypatch.setenv("AI_OSINT_HUB_HOME", str(home))

    key_path, pub_b64 = _make_keypair(tmp_path)
    monkeypatch.setenv("AI_OSINT_HUB_SIGNING_KEY_PATH", str(key_path))

    tid = f"case_trunc_{claim_count}"
    _build_multi_claim_case(inv_root, tid, claim_count)

    svc = InvestigationService(state_root=inv_root)
    profile = {
        "report_redact_pii": True,
        "include_archive": False,
        "archive_redact_pii": True,
        "keep_stripped_media": False,
    }
    snap = svc.case_review(tid, audience="client_redacted", redaction_profile=profile)["snapshot"]
    assert len(snap["included_claim_revisions"]) == claim_count
    approved = svc.approve_review_snapshot(
        tid,
        expected_snapshot_fingerprint=snap["snapshot_fingerprint"],
        audience="client_redacted",
        redaction_profile=profile,
    )
    approved_fp = approved["snapshot"]["snapshot_fingerprint"]

    app = create_app(svc)
    csrf_headers = {"Origin": "http://127.0.0.1:8000"}
    try:
        client = TestClient(app, base_url="http://127.0.0.1:8000")
        for fmt in ("md", "html"):
            out_dir = tmp_path / f"dlv_{claim_count}_{fmt}"
            dlv = prepare_delivery(
                inv_root,
                tid,
                out_dir=out_dir,
                fmt=fmt,
                audience="client_redacted",
                report_redact_pii=True,
                include_archive=False,
                archive_redact_pii=True,
                keep_stripped_media=False,
                expected_snapshot_fingerprint=approved_fp,
                strict=True,
                sign_key=key_path,
                trusted_pubkey=pub_b64,
            )
            disk_report = next(f for f in dlv["files"] if f["role"] == "report")["content_bytes"].decode("utf-8")
            vrep = verify_delivery_package(out_dir, trusted_pubkey=pub_b64)
            assert vrep.valid is True
            assert vrep.overall_status == "valid_trusted"

            http_prep = client.post(
                f"/api/investigations/{tid}/delivery/prepare",
                headers=csrf_headers,
                json={
                    "fmt": fmt,
                    "audience": "client_redacted",
                    "report_redact_pii": True,
                    "include_archive": False,
                    "archive_redact_pii": True,
                    "keep_stripped_media": False,
                    "expected_snapshot_fingerprint": approved_fp,
                    "allow_draft": False,
                    "sign": True,
                    "trusted_pubkey": pub_b64,
                },
            )
            assert http_prep.status_code == 200, http_prep.text
            http_rep_file = next(f for f in http_prep.json()["files"] if f["role"] == "report")
            http_prep_text = base64.b64decode(http_rep_file["data_base64"]).decode("utf-8")

            preview_resp = client.get(
                f"/api/investigations/{tid}/report",
                params={"format": fmt, "redact_pii": "true"},
            )
            assert preview_resp.status_code == 200, preview_resp.text
            preview_text = preview_resp.text

            if fmt == "md":
                pattern = r"^  - `HAS_ATTRIBUTE:"
            else:
                pattern = r'<div class="claim">↳ <code>HAS_ATTRIBUTE:'

            assert len(re.findall(pattern, disk_report, flags=re.M)) == claim_count
            assert len(re.findall(pattern, http_prep_text, flags=re.M)) == claim_count
            assert len(re.findall(pattern, preview_text, flags=re.M)) == claim_count
            assert "CAVEAT_FINAL_CLAIM" in disk_report
            assert "CAVEAT_FINAL_CLAIM" in http_prep_text
            assert "CAVEAT_FINAL_CLAIM" in preview_text
            # Only the frozen bytes attest the approval state. A normal preview stays neutral.
            status = (
                "| Delivery status | **APPROVED** |\n" if fmt == "md"
                else "<p>Delivery status <strong>APPROVED</strong></p>"
            )
            assert "Delivery status" not in preview_text
            assert disk_report.count(status) == http_prep_text.count(status) == 1
            if fmt == "md":
                # This fixture has one domain. Each independent export must use a fresh token.
                domain = re.compile(r"domain:[0-9a-f]{16}\b")
                ids = [set(domain.findall(text)) for text in (preview_text, disk_report, http_prep_text)]
                assert all(len(tokens) == 1 for tokens in ids)
                assert len(set.union(*ids)) == 3
            # Each independent redacted export also uses fresh per-export artifact IDs and blinded digests.
            art_re = re.compile(r"\bart_[0-9a-f]{16}\b")
            art_sets = [set(art_re.findall(text)) for text in (preview_text, disk_report, http_prep_text)]
            assert all(art_sets), "Expected artifact IDs in redacted report"
            assert (
                art_sets[0].isdisjoint(art_sets[1])
                and art_sets[0].isdisjoint(art_sets[2])
                and art_sets[1].isdisjoint(art_sets[2])
            ), f"Artifact IDs leaked linkability across exports: {art_sets}"
            hex16_re = re.compile(r"(`|<code>)([0-9a-f]{16,20})(…?)(?=`|</code>)")
            hex16_sets = [
                {m.group(2) for m in hex16_re.finditer(text)}
                for text in (preview_text, disk_report, http_prep_text)
            ]
            assert all(hex16_sets), "Expected provenance digest tokens in redacted report"
            assert (
                hex16_sets[0].isdisjoint(hex16_sets[1])
                and hex16_sets[0].isdisjoint(hex16_sets[2])
                and hex16_sets[1].isdisjoint(hex16_sets[2])
            ), f"Provenance digests leaked linkability across exports: {hex16_sets}"
            sha_re = re.compile(r"\b[0-9a-f]{64}\b")
            sha_sets = [set(sha_re.findall(text)) for text in (preview_text, disk_report, http_prep_text)]
            if any(sha_sets):
                assert (
                    sha_sets[0].isdisjoint(sha_sets[1])
                    and sha_sets[0].isdisjoint(sha_sets[2])
                    and sha_sets[1].isdisjoint(sha_sets[2])
                )
            domain_re = re.compile(r"domain:[0-9a-f]{16}\b")
            sha16_re = re.compile(r"\bsha256:[0-9a-f]{16}\b")
            norm_texts = []
            for text in (preview_text, disk_report, http_prep_text):
                t = domain_re.sub("domain:<opaque>", text)
                t = art_re.sub("art_<opaque>", t)
                t = hex16_re.sub(r"\1<opaque_hex>\3", t)
                t = sha_re.sub("<opaque_sha256>", t)
                t = sha16_re.sub("sha256:<opaque16>", t)
                norm_texts.append(t)
            preview_text, disk_report, http_prep_text = norm_texts
            assert _strip_iso_timestamps(preview_text) == _strip_iso_timestamps(disk_report.replace(status, ""))
            assert _strip_iso_timestamps(http_prep_text) == _strip_iso_timestamps(disk_report)
    finally:
        app.state.engagement_store.close()


def _synthetic_bounded_dossier(
    *,
    entity_count: int = 1,
    attr_count: int = 0,
    relationship_count: int = 0,
    artifact_count: int = 0,
    visual_asset_count: int = 0,
    visual_cluster_count: int = 0,
    vuln_target_count: int = 0,
    inline_cite_count: int = 0,
) -> dict[str, Any]:
    aids = [f"art_{i:04d}" for i in range(max(artifact_count, inline_cite_count, 1))]
    entities = []
    for idx in range(entity_count):
        attrs = {f"attr_{j:02d}": f"val_{j:02d}" for j in range(attr_count)} if idx == 0 else {}
        claims = []
        if idx == 0 and inline_cite_count:
            claims.append({
                "claim_id": "clm_inline",
                "predicate": "HAS_ATTRIBUTE:inline_test",
                "object": {"literal": "ok"},
                "status": "CONFIRMED",
                "confidence": 0.95,
                "independent_sources": ["dns_lookup"],
                "artifact_ids": aids[:inline_cite_count],
                "evidence": [
                    {"artifact_id": aid, "source_tool": "dns_lookup", "snippet": "ok", "injection_flags": []}
                    for aid in aids[:inline_cite_count]
                ],
            })
        entities.append({
            "entity_id": f"ent_{idx:04d}",
            "type": "domain",
            "value": f"host-{idx:04d}.example",
            "display_value": f"host-{idx:04d}.example",
            "attributes": attrs,
            "claims": claims,
        })

    relationships = [
        {
            "claim_id": f"rel_{i:04d}",
            "subject": {"entity_id": "ent_0000", "type": "domain", "value": "host-0000.example"},
            "predicate": "RESOLVES_TO",
            "object": {"entity_id": f"ip_{i:04d}", "type": "ip", "value": f"198.51.100.{i % 250}"},
            "status": "CONFIRMED",
            "confidence": 0.95,
            "artifact_ids": aids[:inline_cite_count] if i == 0 and inline_cite_count else ["art_0000"],
        }
        for i in range(relationship_count)
    ]

    artifacts = [
        {
            "artifact_id": f"art_{i:04d}",
            "source_tool": "dns_lookup",
            "invocation_params_hash": "a" * 64,
            "timestamp_utc": "2026-12-27T12:00:00+00:00",
            "raw_output_sha256": "b" * 64,
            "parser_version": "2.0.0",
            "epistemic_status": "CONFIRMED",
            "confidence": 0.95,
            "raw_evidence_snippet": f"snippet {i}",
        }
        for i in range(artifact_count)
    ]

    visual_assets = [
        {
            "entity_id": f"vis_{i:04d}",
            "filename": f"img_{i:04d}.png",
            "sha256": "c" * 64,
            "phash": "abcd1234",
            "has_gps": False,
            "gps_coords": "",
            "ocr_text": "",
            "injection_detected": False,
            "artifact_ids": aids[:inline_cite_count] if i == 0 and inline_cite_count else ["art_0000"],
        }
        for i in range(visual_asset_count)
    ]

    visual_correlations = [
        {
            "cluster_id": f"clu_{i:04d}",
            "match_types": ["phash"],
            "entity_ids": ["vis_0000", "vis_0001"],
            "max_score": 0.95,
        }
        for i in range(visual_cluster_count)
    ]

    vulnerabilities = []
    if vuln_target_count:
        vulnerabilities.append({
            "entity_id": "vuln_0001",
            "value": "CVE-2026-0001",
            "severity": "medium",
            "status": "CONFIRMED",
            "affected_targets": [f"target-{i}.example" for i in range(vuln_target_count)],
            "artifact_ids": aids[:inline_cite_count] if inline_cite_count else ["art_0000"],
        })

    ai_insights = []
    correlated_findings = []
    contradictions = []
    excluded_disagreements = []
    if inline_cite_count:
        ai_insights.append({
            "insight_id": "ins_1",
            "iteration": 1,
            "provider": "ollama",
            "model": "gemma4",
            "kind": "reflection",
            "summary": "Advisory note",
            "epistemic_provenance": "AI_INFERRED",
            "cited_artifact_ids": aids[:inline_cite_count],
        })
        correlated_findings.append({
            "rule_id": "rule_1",
            "title": "Test Finding",
            "severity": "low",
            "risk_score": 2.0,
            "epistemic_status": "CORROBORATED",
            "evidence_summary": "Summary",
            "cited_artifact_ids": aids[:inline_cite_count],
        })
        contradictions.append({
            "contradiction_id": "con_1",
            "subject": {"entity_id": "ent_0000", "type": "domain", "value": "host-0000.example"},
            "predicate": "HAS_ATTRIBUTE:x",
            "resolved": False,
            "claim_a": {
                "claim_id": "ca",
                "object": {"literal": "1"},
                "status": "CONTRADICTED",
                "confidence": 0.3,
                "independent_sources": ["dns_lookup"],
                "artifact_ids": aids[:inline_cite_count],
            },
            "claim_b": {
                "claim_id": "cb",
                "object": {"literal": "2"},
                "status": "CONTRADICTED",
                "confidence": 0.3,
                "independent_sources": ["tls_cert"],
                "artifact_ids": aids[:inline_cite_count],
            },
        })
        excluded_disagreements.append({
            "contradiction_id": "con_1",
            "basis": "reporting_exclusion",
            "reason": "Excluded for test",
            "excluded_claim_ids": ["ca", "cb"],
            "subject": {"entity_id": "ent_0000", "type": "domain", "value": "host-0000.example"},
            "predicate": "HAS_ATTRIBUTE:x",
            "claim_a": contradictions[0]["claim_a"],
            "claim_b": contradictions[0]["claim_b"],
        })

    return {
        "dossier_version": "2.0.0",
        "schema_version": "2.0.0",
        "generated_at": "2026-12-27T12:00:00+00:00",
        "investigation": {
            "target_id": "case_bounds",
            "status": "completed",
            "stop_reason": "done",
            "iterations": 1,
            "tool_calls": 1,
            "scope": {"allow_domains": ["example.com"]},
        },
        "summary": {
            "entity_count": entity_count,
            "relationship_count": relationship_count,
            "stored_claim_count": 0,
            "reportable_claim_count": 0,
            "artifact_count": artifact_count,
            "open_conflict_count": 0,
            "open_conflict_claim_count": 0,
            "claim_statuses": {},
            "entity_types": {"domain": entity_count},
            "objectives": [],
        },
        "entities": entities,
        "relationships": relationships,
        "contradictions": contradictions,
        "excluded_disagreements": excluded_disagreements,
        "collection_gaps": {
            "failed_runs": [],
            "empty_runs": [],
            "unresolved_hypotheses": [],
            "unresolved_contradictions": [],
            "tools_that_never_succeeded": [],
        },
        "provenance_artifacts": artifacts,
        "ai_insights": ai_insights,
        "vulnerabilities": vulnerabilities,
        "visual_assets": visual_assets,
        "visual_correlations": visual_correlations,
        "correlated_findings": correlated_findings,
    }


def test_bounded_slices_emit_explicit_omission_notices_at_cap_plus_one() -> None:
    md_doc = render_markdown(
        _synthetic_bounded_dossier(
            entity_count=51,
            attr_count=7,
            relationship_count=101,
            artifact_count=201,
            visual_asset_count=51,
            visual_cluster_count=31,
            vuln_target_count=6,
        )
    )
    assert "… 1 more domain entity in JSON dossier" in md_doc
    assert "(+1 more)" in md_doc
    assert "… 1 more edges in JSON dossier." in md_doc
    assert "… 1 more artifacts in JSON dossier." in md_doc
    assert "… 1 more visual asset(s) in JSON dossier." in md_doc
    assert "… 1 more visual similarity cluster(s) in JSON dossier" in md_doc

    html_doc = render_html(
        _synthetic_bounded_dossier(
            entity_count=101,
            attr_count=7,
            relationship_count=251,
            artifact_count=301,
            visual_asset_count=51,
            visual_cluster_count=31,
            vuln_target_count=6,
            inline_cite_count=13,
        )
    )
    assert "… 1 more domain entity in JSON dossier." in html_doc
    assert "(+1 more)" in html_doc
    assert "(+9 more)" in html_doc  # evidence[:4] out of 13
    assert "(+10 more)" in html_doc  # relationship/contradiction artifact_ids[:3] out of 13
    assert "(+7 more)" in html_doc  # visual asset artifact_ids[:6] out of 13
    assert "(+5 more)" in html_doc  # vuln/correlated artifact_ids[:8] out of 13
    assert "… 1 more edge(s) in JSON dossier." in html_doc
    assert "… 1 more artifact(s) in JSON dossier." in html_doc
    assert "… 1 more visual asset(s) in JSON dossier." in html_doc
    assert "… 1 more visual similarity cluster(s) in JSON dossier." in html_doc


def _build_conflict_case(inv_root: Path, tid: str) -> str:
    case_dir = inv_root / tid
    paths = InvestigationPaths(case_dir).ensure()
    ts = "2026-12-27T12:00:00+00:00"
    store = ERKGStore(case_dir / "erkg.sqlite3", investigation_id=tid)
    try:
        with store.transaction():
            art1 = _add_raw_artifact(store, paths, tid, "dns_lookup", "a1.txt", "12 min\n", ts)
            art2 = _add_raw_artifact(store, paths, tid, "tls_cert", "a2.txt", "21 min\n", ts)
            resolver = EntityResolver(store)
            ent, _ = resolver.resolve(
                tid, EntityType.DOMAIN, "conflict.example", artifact_id=art1.artifact_id, timestamp=ts
            )
            cfg = InvestigationConfig(
                target_id=tid,
                raw_input="conflict.example",
                budgets=BudgetConfig(),
                scope=ScopeConfig(allow_domains=["conflict.example"]),
            )
            store.create_investigation(
                InvestigationState(
                    target_id=tid,
                    title="Sidecar Resilience Case",
                    raw_input="conflict.example",
                    created_at=ts,
                    updated_at=ts,
                    status=RunStatus.COMPLETED,
                    config=cfg,
                    seed_entity_ids=[ent.entity_id],
                )
            )
            store.upsert_claim(
                tid,
                ent.entity_id,
                "HAS_ATTRIBUTE:duration_minutes",
                object_literal=12,
                artifact_id=art1.artifact_id,
                source_tool="dns_lookup",
                upstream_origin="upstream:active_dns",
                timestamp=ts,
                direct=True,
            )
            store.upsert_claim(
                tid,
                ent.entity_id,
                "HAS_ATTRIBUTE:duration_minutes",
                object_literal=21,
                artifact_id=art2.artifact_id,
                source_tool="tls_cert",
                upstream_origin="upstream:active_tls",
                timestamp=ts,
                direct=True,
            )
            cons = store.list_contradictions(tid)
            assert len(cons) == 1
            return cons[0].contradiction_id
    finally:
        store.close()


def test_corrupt_review_decisions_fails_closed_for_strict_and_draft_delivery(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    home = tmp_path / "hub_home"
    inv_root = home / "investigations"
    inv_root.mkdir(parents=True, exist_ok=True)
    monkeypatch.setenv("AI_OSINT_HUB_HOME", str(home))

    key_path, pub_b64 = _make_keypair(tmp_path)
    monkeypatch.setenv("AI_OSINT_HUB_SIGNING_KEY_PATH", str(key_path))

    tid = "case_corrupt_decisions"
    con_id = _build_conflict_case(inv_root, tid)
    svc = InvestigationService(state_root=inv_root)

    # Fresh case without review_decisions.json still allows unsigned draft delivery.
    draft_no_sidecar = prepare_delivery(inv_root, tid, fmt="md", strict=False, sign_key=None)
    assert draft_no_sidecar["draft"] is True

    # Exclude conflict and approve, then corrupt review_decisions.json.
    excl_snap = exclude_conflict(inv_root, tid, con_id, reason="Excluded pending controller check")["snapshot"]
    approve_review_snapshot(inv_root, tid, expected_snapshot_fingerprint=excl_snap["snapshot_fingerprint"])

    case_dir = inv_root / tid
    (case_dir / REVIEW_DECISIONS_FILENAME).write_text(
        '{"version": "1.0.0", "exclusions": {',
        encoding="utf-8",
    )

    with pytest.raises(ReviewDecisionsError):
        freeze_case_for_delivery(inv_root, tid, fmt="md", strict=False)
    with pytest.raises(ReviewDecisionsError):
        prepare_delivery(inv_root, tid, fmt="md", strict=False, sign_key=None)
    with pytest.raises(ReviewDecisionsError):
        prepare_delivery(
            inv_root, tid, fmt="md", strict=True, sign_key=key_path, trusted_pubkey=pub_b64
        )

    assert svc.report(tid, fmt="md").get("http_status") == 409

    app = create_app(svc)
    try:
        client = TestClient(app, base_url="http://127.0.0.1:8000")
        resp = client.post(
            f"/api/investigations/{tid}/delivery/prepare",
            headers={"Origin": "http://127.0.0.1:8000"},
            json={
                "fmt": "md",
                "audience": "client_redacted",
                "report_redact_pii": True,
                "include_archive": False,
                "archive_redact_pii": True,
                "keep_stripped_media": False,
                "allow_draft": True,
                "sign": False,
            },
        )
        assert resp.status_code == 409, resp.text
    finally:
        app.state.engagement_store.close()


def test_latest_receipt_ref_corrupt_and_stale_surfaces_status_without_crashing(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    home = tmp_path / "hub_home"
    inv_root = home / "investigations"
    inv_root.mkdir(parents=True, exist_ok=True)
    monkeypatch.setenv("AI_OSINT_HUB_HOME", str(home))

    key_path, pub_b64 = _make_keypair(tmp_path)
    tid = "case_receipt_sidecar"
    con_id = _build_conflict_case(inv_root, tid)
    case_dir = inv_root / tid

    excl_snap = exclude_conflict(inv_root, tid, con_id, reason="Excluded for receipt test")["snapshot"]
    fp_v1 = excl_snap["snapshot_fingerprint"]
    approve_review_snapshot(inv_root, tid, expected_snapshot_fingerprint=fp_v1)
    dlv_v1 = prepare_delivery(
        inv_root, tid, fmt="md", strict=True, sign_key=key_path, trusted_pubkey=pub_b64
    )
    old_ref_bytes = (case_dir / LATEST_RECEIPT_REF_FILENAME).read_bytes()

    # 1) Pristine current state -> status == "current" and matches_live_snapshot is True.
    rev_ok = case_review(inv_root, tid)["snapshot"]
    assert rev_ok["snapshot_fingerprint"] == fp_v1
    assert rev_ok["latest_receipt_ref_status"] == "current"
    assert rev_ok["latest_receipt_ref"]["matches_live_snapshot"] is True
    assert rev_ok["latest_receipt_ref"]["status"] == "current"
    assert rev_ok["latest_receipt_ref_warning"] is None

    # 2) Corrupt / truncated latest_receipt_ref.json -> surfaced cleanly without changing snapshot_fingerprint.
    (case_dir / LATEST_RECEIPT_REF_FILENAME).write_text('{"delivery_id": "dlv_trunc', encoding="utf-8")
    rev_corrupt = case_review(inv_root, tid)["snapshot"]
    sum_corrupt = list_case_summaries(inv_root)["cases"][0]
    assert rev_corrupt["snapshot_fingerprint"] == fp_v1
    assert rev_corrupt["review_state"] == "ready_to_prepare"
    assert rev_corrupt["latest_receipt_ref"] is None
    assert rev_corrupt["latest_receipt_ref_status"] == "corrupt"
    assert rev_corrupt["latest_receipt_ref_warning"]
    assert any("latest_receipt_ref.json" in lim for lim in rev_corrupt["limitations"])
    assert sum_corrupt["latest_receipt_ref"] is None
    assert sum_corrupt["latest_receipt_ref_status"] == "corrupt"
    assert sum_corrupt["latest_receipt_ref_warning"]

    # Non-object JSON also reports "corrupt".
    (case_dir / LATEST_RECEIPT_REF_FILENAME).write_text("[]", encoding="utf-8")
    ref_arr, st_arr, warn_arr = inspect_latest_receipt_ref(case_dir, current_snapshot_fingerprint=fp_v1)
    assert ref_arr is None and st_arr == "corrupt" and warn_arr

    # Symlink latest_receipt_ref.json also reports "corrupt" (when OS permits symlinks).
    sym_target = tmp_path / "sym_target.json"
    sym_target.write_text('{"delivery_id": "dlv_0123456789abcdef"}', encoding="utf-8")
    ref_path = case_dir / LATEST_RECEIPT_REF_FILENAME
    ref_path.unlink()
    try:
        ref_path.symlink_to(sym_target)
    except OSError:
        pass
    else:
        ref_sym, st_sym, warn_sym = inspect_latest_receipt_ref(case_dir, current_snapshot_fingerprint=fp_v1)
        assert ref_sym is None and st_sym == "corrupt" and warn_sym
        ref_path.unlink()

    # Re-issuing a signed delivery succeeds and restores "current".
    prepare_delivery(inv_root, tid, fmt="md", strict=True, sign_key=key_path, trusted_pubkey=pub_b64)
    assert case_review(inv_root, tid)["snapshot"]["latest_receipt_ref_status"] == "current"

    # 3) Advance case DB to v2 and restore v1 latest_receipt_ref.json -> surfaced as "stale".
    store = ERKGStore(case_dir / "erkg.sqlite3", investigation_id=tid)
    try:
        with store.transaction():
            art3 = _add_raw_artifact(
                store, InvestigationPaths(case_dir), tid, "rdap_lookup", "a3.txt", "extra\n", "2026-12-27T13:00:00+00:00"
            )
            ent = store.list_entities(tid)[0]
            store.upsert_claim(
                tid,
                ent.entity_id,
                "HAS_ATTRIBUTE:extra_note",
                object_literal="v2",
                artifact_id=art3.artifact_id,
                source_tool="rdap_lookup",
                upstream_origin="upstream:rdap",
                timestamp="2026-12-27T13:00:00+00:00",
                direct=True,
            )
    finally:
        store.close()

    fp_v2 = case_review(inv_root, tid)["snapshot"]["snapshot_fingerprint"]
    assert fp_v2 != fp_v1
    approve_review_snapshot(inv_root, tid, expected_snapshot_fingerprint=fp_v2)
    (case_dir / LATEST_RECEIPT_REF_FILENAME).write_bytes(old_ref_bytes)

    rev_stale = case_review(inv_root, tid)["snapshot"]
    sum_stale = list_case_summaries(inv_root)["cases"][0]
    assert rev_stale["latest_receipt_ref_status"] == "stale"
    assert rev_stale["latest_receipt_ref"]["delivery_id"] == dlv_v1["delivery_id"]
    assert rev_stale["latest_receipt_ref"]["matches_live_snapshot"] is False
    assert rev_stale["latest_receipt_ref"]["status"] == "stale"
    assert rev_stale["latest_receipt_ref_warning"]
    assert any("latest_receipt_ref.json" in lim for lim in rev_stale["limitations"])
    assert sum_stale["latest_receipt_ref_status"] == "stale"
    assert sum_stale["latest_receipt_ref"]["matches_live_snapshot"] is False
    assert sum_stale["latest_receipt_ref_warning"]

    # Issuing a new signed delivery on v2 updates latest_receipt_ref.json back to "current".
    dlv_v2 = prepare_delivery(
        inv_root, tid, fmt="md", strict=True, sign_key=key_path, trusted_pubkey=pub_b64
    )
    rev_v2 = case_review(inv_root, tid)["snapshot"]
    assert rev_v2["latest_receipt_ref_status"] == "current"
    assert rev_v2["latest_receipt_ref"]["delivery_id"] == dlv_v2["delivery_id"]
    assert rev_v2["latest_receipt_ref"]["matches_live_snapshot"] is True


def test_seed_demo_persists_demo_title_in_sqlite_and_summaries(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    home = tmp_path / "hub_home"
    inv_root = home / "investigations"
    inv_root.mkdir(parents=True, exist_ok=True)
    monkeypatch.setenv("AI_OSINT_HUB_HOME", str(home))

    seeded = seed_demo_case(state_root=home, overwrite=True)
    assert seeded["title"] == DEMO_TITLE

    store = ERKGStore(inv_root / DEMO_TARGET_ID / "erkg.sqlite3", investigation_id=DEMO_TARGET_ID)
    try:
        inv = store.get_investigation(DEMO_TARGET_ID)
        assert inv is not None
        assert inv.title == DEMO_TITLE
    finally:
        store.close()

    summaries = list_case_summaries(inv_root)["cases"]
    assert len(summaries) == 1
    assert summaries[0]["target_id"] == DEMO_TARGET_ID
    assert summaries[0]["display_title"] == DEMO_TITLE
    assert summaries[0]["display_title"] != f"Case {DEMO_TARGET_ID}"

    svc = InvestigationService(state_root=inv_root)
    app = create_app(svc)
    try:
        client = TestClient(app, base_url="http://127.0.0.1:8000")
        resp = client.get("/api/investigations/summaries")
        assert resp.status_code == 200
        rows = resp.json()["cases"]
        assert rows[0]["display_title"] == DEMO_TITLE
    finally:
        app.state.engagement_store.close()
