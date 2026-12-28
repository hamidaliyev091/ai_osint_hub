"""Stage 2 v3.0-alpha acceptance tests: Signed RoE envelopes, policy audit chain, and ProofPack v3."""

from __future__ import annotations

import asyncio
import base64
import inspect
import io
import json
import sqlite3
import zipfile
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import pytest
from fastapi.testclient import TestClient
from PIL import Image

from hub import cli, mcp_server
from hub.bundle import (
    BUNDLE_FORMAT_VERSION,
    PROOFPACK_FORMAT_VERSION,
    export_case_bundle,
    import_case_bundle,
    verify_case_bundle,
)
from hub.erkg.store import ERKGStore
from hub.investigation.engine import EngineError, InvestigationEngine
from hub.models import (
    EntityType,
    ExecutionMode,
    OperationalProfile,
    PolicyAuditEvent,
    RoEEnvelope,
    ScopeConfig,
    TimeWindow,
)
from hub.security import policy, roe as roe_mod, signing
from hub.security.redaction import clear_secrets, register_secret
from hub.service import InvestigationService
from hub.tools.base import EntityCandidate, ParseOutput
from hub.web import create_app
from tests.mock_tools import MockRunner, make_capability


def _png_bytes() -> bytes:
    img = Image.new("RGB", (32, 32), (80, 120, 180))
    buf = io.BytesIO()
    img.save(buf, format="PNG")
    return buf.getvalue()


def _sample_roe(**overrides: Any) -> RoEEnvelope:
    base: dict[str, Any] = {
        "roe_id": "roe-stage2-001",
        "client_name": "Acme Corp",
        "engagement_id": "eng-2026-01",
        "sow_reference_sha256": "a" * 64,
        "approved_by": "CISO Security Office",
        "issued_at": "2026-01-01T00:00:00Z",
        "valid_from": "2026-01-01T00:00:00Z",
        "valid_until": "2030-12-31T23:59:59Z",
        "maintenance_windows_utc": [
            TimeWindow(days_of_week=[0, 1, 2, 3, 4, 5, 6], start_hhmm="00:00", end_hhmm="23:59"),
        ],
        "profile_cap": OperationalProfile.DEEP,
        "allow_domains": ["example.com"],
        "deny_domains": ["blocked.example.com"],
        "allow_ips": ["198.51.100.10"],
        "allow_cidrs": ["198.51.100.0/24"],
        "deny_cidrs": ["198.51.100.99/32"],
        "allow_asns": ["AS64500"],
        "deny_urls": ["/checkout"],
        "allow_authorized_tools": True,
        "allow_intrusive": False,
    }
    base.update(overrides)
    return RoEEnvelope(**base)


def _tamper_zip(zip_bytes: bytes, mutator) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(io.BytesIO(zip_bytes), "r") as zin, zipfile.ZipFile(
        buf, "w", compression=zipfile.ZIP_DEFLATED
    ) as zout:
        mutator(zin, zout)
    return buf.getvalue()


def _make_engine(tmp_path: Path, isolated_mock_registry) -> tuple[InvestigationEngine, MockRunner]:
    passive_domain = make_capability(
        "mock_passive_domain",
        [EntityType.DOMAIN],
        [EntityType.SUBDOMAIN, EntityType.IP],
        prior_yield=0.95,
        mode=ExecutionMode.PASSIVE,
    )
    active_probe = make_capability(
        "mock_active_probe",
        [EntityType.SUBDOMAIN],
        [EntityType.URL],
        prior_yield=0.90,
        mode=ExecutionMode.ACTIVE_RECON,
    )
    isolated_mock_registry(passive_domain, active_probe)
    runner = MockRunner(
        script={
            "mock_passive_domain": [
                ParseOutput(
                    entities=[
                        EntityCandidate(type=EntityType.SUBDOMAIN, value="api.example.com"),
                        EntityCandidate(type=EntityType.SUBDOMAIN, value="blocked.example.com"),
                    ]
                )
            ],
            "mock_active_probe": [
                ParseOutput(entities=[EntityCandidate(type=EntityType.URL, value="https://api.example.com/v1")]),
            ],
        }
    )
    engine = InvestigationEngine(
        runner=runner,
        health_probe=lambda cap: True,
        state_root=tmp_path / "investigations",
    )
    return engine, runner


# ════════════════════════════════════════════════════════════════════════
# 1. Ed25519 signing & trusted signer key pinning
# ════════════════════════════════════════════════════════════════════════

class TestSignedRoEAndKeyPinning:
    def test_roe_verify_distinguishes_trusted_vs_unpinned_vs_invalid(self, tmp_path: Path, monkeypatch):
        priv_a, pub_a, kid_a = signing.generate_keypair()
        priv_b, pub_b, _kid_b = signing.generate_keypair()

        priv_a_path = signing.write_private_key_file(tmp_path / "keys" / "firm_a.pem", priv_a)
        assert priv_a_path.read_bytes() == priv_a

        signed_a = roe_mod.sign_roe(_sample_roe(), priv_a_path)
        assert signed_a.signer_key_id == kid_a
        assert signed_a.public_key_b64 == pub_a
        assert signed_a.signature_b64

        monkeypatch.delenv(roe_mod.ROE_TRUSTED_PUBKEY_ENV, raising=False)
        unpinned = roe_mod.verify_roe(signed_a)
        assert unpinned.trust_status == "self_signed_unpinned"
        assert unpinned.self_signed_consistent is True
        assert unpinned.trusted_key_verified is False
        assert unpinned.signature_valid is True

        # Wrong trusted key cannot verify A's envelope, even though self-embedded matches A.
        wrong_pin = roe_mod.verify_roe(signed_a, trusted_pubkeys=[pub_b])
        assert wrong_pin.trust_status == "self_signed_unpinned"
        assert wrong_pin.trusted_key_verified is False

        # Pinned via env var or explicit arg -> verified_trusted.
        monkeypatch.setenv(roe_mod.ROE_TRUSTED_PUBKEY_ENV, pub_a)
        trusted = roe_mod.verify_roe(signed_a)
        assert trusted.trust_status == "verified_trusted"
        assert trusted.trusted_key_verified is True
        assert trusted.signature_valid is True

        # Signing with B while A is trusted -> rejected as unpinned.
        signed_b = roe_mod.sign_roe(_sample_roe(), priv_b)
        b_res = roe_mod.verify_roe(signed_b)
        assert b_res.trust_status == "self_signed_unpinned"
        assert b_res.trusted_key_verified is False

        # Tampering with signed payload or stripping signature -> invalid.
        tampered = signed_a.model_copy(update={"allow_domains": ["example.com", "evil.org"]})
        tamper_res = roe_mod.verify_roe(tampered)
        assert tamper_res.trust_status == "invalid"
        assert tamper_res.signature_valid is False

        unsigned = _sample_roe()
        assert roe_mod.verify_roe(unsigned).trust_status == "invalid"


# ════════════════════════════════════════════════════════════════════════
# 2. Policy & RoE enforcement (windows, profile_cap, scope, image-only seed)
# ════════════════════════════════════════════════════════════════════════

class TestPolicyAndRoEEnforcement:
    def test_roe_time_windows_profile_cap_and_scope_gates(self, monkeypatch):
        monkeypatch.delenv(roe_mod.ROE_TRUSTED_PUBKEY_ENV, raising=False)
        priv_a, pub_a, _kid_a = signing.generate_keypair()

        roe = roe_mod.sign_roe(
            _sample_roe(
                valid_from="2026-06-01T00:00:00Z",
                valid_until="2026-06-30T23:59:59Z",
                maintenance_windows_utc=[
                    TimeWindow(days_of_week=[1], start_hhmm="22:00", end_hhmm="02:00"),
                ],
                profile_cap=OperationalProfile.STANDARD,
            ),
            priv_a,
        )

        active_cap = make_capability(
            "active_scan",
            [EntityType.DOMAIN],
            [EntityType.URL],
            mode=ExecutionMode.ACTIVE_RECON,
        )
        direct_cap = make_capability(
            "direct_probe",
            [EntityType.DOMAIN],
            [EntityType.URL],
            mode=ExecutionMode.PASSIVE,
        ).model_copy(update={"touches_target": True})

        deep_scope = ScopeConfig(
            profile=OperationalProfile.DEEP,
            allow_domains=["example.com"],
            allow_active_recon=True,
            roe=roe,
            trusted_roe_pubkeys=[pub_a],
        )
        std_scope = ScopeConfig(
            profile=OperationalProfile.STANDARD,
            allow_domains=["example.com"],
            roe=roe,
            trusted_roe_pubkeys=[pub_a],
        )

        # Exact overnight UTC maintenance window boundaries (Tue 22:00 -> Wed 02:00 UTC).
        tue_2159 = datetime(2026, 6, 9, 21, 59, tzinfo=timezone.utc)
        tue_2200 = datetime(2026, 6, 9, 22, 0, tzinfo=timezone.utc)
        tue_2359 = datetime(2026, 6, 9, 23, 59, tzinfo=timezone.utc)
        wed_0000 = datetime(2026, 6, 10, 0, 0, tzinfo=timezone.utc)
        wed_0159 = datetime(2026, 6, 10, 1, 59, tzinfo=timezone.utc)
        wed_0200 = datetime(2026, 6, 10, 2, 0, tzinfo=timezone.utc)
        assert roe_mod.is_within_roe_window(roe, now_utc=tue_2159)[0] is False
        assert roe_mod.is_within_roe_window(roe, now_utc=tue_2200)[0] is True
        assert roe_mod.is_within_roe_window(roe, now_utc=tue_2359)[0] is True
        assert roe_mod.is_within_roe_window(roe, now_utc=wed_0000)[0] is True
        assert roe_mod.is_within_roe_window(roe, now_utc=wed_0159)[0] is True
        assert roe_mod.is_within_roe_window(roe, now_utc=wed_0200)[0] is False
        assert policy.check_capability(
            direct_cap, {"domain": "example.com"}, std_scope, now_utc=tue_2159
        ).rule_reason_code == "ROE_OUTSIDE_WINDOW"
        assert policy.check_capability(
            direct_cap, {"domain": "example.com"}, std_scope, now_utc=wed_0200
        ).rule_reason_code == "ROE_OUTSIDE_WINDOW"

        # Tuesday (weekday=1) 23:30 UTC: inside overnight window 22:00->02:00 -> allowed on STANDARD for direct probe.
        tue_night = datetime(2026, 6, 9, 23, 30, tzinfo=timezone.utc)
        assert roe_mod.is_within_roe_window(roe, now_utc=tue_night)[0] is True
        dec_ok = policy.check_capability(
            direct_cap, {"domain": "example.com"}, std_scope, now_utc=tue_night
        )
        assert dec_ok.allowed is True
        assert dec_ok.rule_reason_code == "ALLOWED"

        # Wednesday (weekday=2) 01:30 UTC: continuation of Tuesday overnight window -> allowed!
        wed_early = datetime(2026, 6, 10, 1, 30, tzinfo=timezone.utc)
        assert roe_mod.is_within_roe_window(roe, now_utc=wed_early)[0] is True

        # Wednesday 10:00 UTC: outside maintenance window -> BLOCKED.
        wed_day = datetime(2026, 6, 10, 10, 0, tzinfo=timezone.utc)
        dec_outside = policy.check_capability(
            direct_cap, {"domain": "example.com"}, std_scope, now_utc=wed_day
        )
        assert dec_outside.allowed is False
        assert dec_outside.rule_reason_code == "ROE_OUTSIDE_WINDOW"

        # Expired past valid_until -> BLOCKED.
        past_end = datetime(2026, 7, 1, 0, 0, tzinfo=timezone.utc)
        dec_exp = policy.check_capability(
            direct_cap, {"domain": "example.com"}, std_scope, now_utc=past_end
        )
        assert dec_exp.allowed is False
        assert dec_exp.rule_reason_code == "ROE_OUTSIDE_WINDOW"

        # Requesting DEEP when roe.profile_cap=STANDARD -> BLOCKED.
        dec_cap_exc = policy.check_capability(
            active_cap, {"domain": "example.com"}, deep_scope, now_utc=tue_night
        )
        assert dec_cap_exc.allowed is False
        assert dec_cap_exc.rule_reason_code == "ROE_PROFILE_CAP_EXCEEDED"

        # Self-signed unpinned RoE (trusted key omitted) -> BLOCKED even inside window.
        unpinned_scope = ScopeConfig(
            profile=OperationalProfile.STANDARD,
            allow_domains=["example.com"],
            roe=roe,
        )
        dec_unpinned = policy.check_capability(
            direct_cap, {"domain": "example.com"}, unpinned_scope, now_utc=tue_night
        )
        assert dec_unpinned.allowed is False
        assert dec_unpinned.rule_reason_code == "ROE_UNTRUSTED_SIGNER"

        # Out-of-scope domain blocked by RoE inner scope even when outer scope allows it.
        loose_outer = ScopeConfig(
            profile=OperationalProfile.STANDARD,
            allow_domains=["example.com", "other.org"],
            roe=roe,
            trusted_roe_pubkeys=[pub_a],
        )
        dec_out_scope = policy.check_capability(
            direct_cap, {"domain": "other.org"}, loose_outer, now_utc=tue_night
        )
        assert dec_out_scope.allowed is False
        assert dec_out_scope.rule_reason_code == "ROE_SCOPE_BLOCKED"

    def test_engine_blocks_unpinned_and_tampered_roe_on_image_only_seed(
        self, tmp_path: Path, isolated_mock_registry, monkeypatch
    ):
        monkeypatch.delenv(roe_mod.ROE_TRUSTED_PUBKEY_ENV, raising=False)
        priv_a, pub_a, _kid = signing.generate_keypair()
        roe = roe_mod.sign_roe(_sample_roe(), priv_a)
        engine, _runner = _make_engine(tmp_path, isolated_mock_registry)

        # Unpinned self-signed RoE with image-only seed must fail BEFORE creating investigation dir.
        with pytest.raises(EngineError, match="untrusted RoE"):
            asyncio.run(
                engine.investigate(
                    "",
                    overrides={"roe": roe.model_dump(mode="json")},
                    seed_images=[{"filename": "evidence.png", "data": _png_bytes(), "source_label": "upload"}],
                )
            )
        inv_root = tmp_path / "investigations"
        assert not inv_root.exists() or not any(inv_root.iterdir())

        # Tampered RoE with pinned key must fail closed too.
        tampered = roe.model_copy(update={"client_name": "Evil Spoof"})
        with pytest.raises(EngineError, match="invalid RoE"):
            asyncio.run(
                engine.investigate(
                    "",
                    overrides={
                        "roe": tampered.model_dump(mode="json"),
                        "trusted_roe_pubkeys": [pub_a],
                    },
                    seed_images=[{"filename": "evidence.png", "data": _png_bytes(), "source_label": "upload"}],
                )
            )


# ════════════════════════════════════════════════════════════════════════
# 3. PII-free policy audit hash chain & ProofPack v3 tamper/redact suites
# ════════════════════════════════════════════════════════════════════════

class TestPolicyAuditChainAndProofPack:
    def test_engine_logs_allow_and_deny_pii_free_and_proofpack_roundtrip_tamper(
        self, tmp_path: Path, tmp_hub_home: Path, isolated_mock_registry, monkeypatch
    ):
        clear_secrets()
        register_secret("tok-live-secret-998877", "LIVE_API")
        try:
            priv_a, pub_a, _kid_a = signing.generate_keypair()
            _priv_b, pub_b, _kid_b = signing.generate_keypair()
            priv_a_path = signing.write_private_key_file(tmp_hub_home / "signer_a.pem", priv_a)

            roe = roe_mod.sign_roe(
                _sample_roe(
                    profile_cap=OperationalProfile.DEEP,
                    allow_domains=["example.com"],
                    deny_domains=["blocked.example.com"],
                ),
                priv_a_path,
            )
            monkeypatch.setenv(roe_mod.ROE_TRUSTED_PUBKEY_ENV, pub_a)

            engine, runner = _make_engine(tmp_hub_home, isolated_mock_registry)
            state = asyncio.run(
                engine.investigate(
                    "example.com",
                    overrides={
                        "profile": "deep",
                        "allow_active_recon": True,
                        "allow_domains": ["example.com"],
                        "deny_domains": ["blocked.example.com"],
                        "roe": roe.model_dump(mode="json"),
                        "max_iterations": 4,
                        "max_tool_calls": 6,
                    },
                    structured_seeds={
                        "name": "Alice Secret",
                        "emails": ["alice.secret@example.org"],
                        "phones": ["+1-202-555-0144"],
                    },
                )
            )
            tid = state.target_id
            assert any(c.tool_id == "mock_active_probe" for c in runner.calls)

            # Drop forbidden key file in raw/ to ensure bundle key-hygiene omits it.
            case_dir = tmp_hub_home / "investigations" / tid
            raw_dir = case_dir / "raw"
            raw_dir.mkdir(parents=True, exist_ok=True)
            (raw_dir / "sample_raw.txt").write_text(
                "Contact Alice Secret at alice.secret@example.org or +1-202-555-0144 token tok-live-secret-998877\n",
                encoding="utf-8",
            )
            (raw_dir / "vault.key").write_text("MUST_NOT_EXPORT", encoding="utf-8")

            store = ERKGStore(case_dir / "erkg.sqlite3")
            try:
                events = store.list_policy_events(tid)
                assert events and all(isinstance(ev, PolicyAuditEvent) for ev in events)
                chain_ok, chain_errs, _head = store.verify_policy_chain(tid)
                assert chain_ok is True, chain_errs
                assert any(ev.allowed is True for ev in events)
                assert any(ev.allowed is False and ev.rule_reason_code == "DENY_HOST_MATCHED" for ev in events)

                # Policy audit rows are PII-free (SHA-256 digests only).
                serialized_rows = json.dumps([ev.model_dump(mode="json") for ev in events])
                for pii in ("alice.secret@example.org", "Alice Secret", "+1-202-555-0144", "tok-live-secret-998877"):
                    assert pii not in serialized_rows
                assert all(len(ev.params_sha256) == 64 and len(ev.targets_sha256) == 64 for ev in events)
            finally:
                store.close()

            # Export ProofPack v3 signed with Key A.
            pack_path = tmp_path / "proofpack.osintcase.zip"
            zip_bytes, manifest = export_case_bundle(
                tmp_hub_home,
                tid,
                pack_path,
                sign_key=priv_a_path,
            )
            assert manifest["version"] == PROOFPACK_FORMAT_VERSION
            assert manifest["signed"] is True
            assert manifest["audit_chain_redacted"] is False

            with zipfile.ZipFile(io.BytesIO(zip_bytes), "r") as zf:
                names = set(zf.namelist())
                assert {"manifest.json", "manifest.sig", "roe.json", "policy_audit_log.jsonl", "erkg.sqlite3"} <= names
                assert not any(n.endswith(".key") or n.endswith(".pem") for n in names)

            # 1. Verify against pinned Key A -> verified_trusted.
            rep_ok = verify_case_bundle(pack_path, trusted_pubkey=pub_a)
            assert rep_ok.valid is True
            assert rep_ok.trust_status == "verified_trusted"
            assert rep_ok.trusted_key_verified is True
            assert rep_ok.self_signed_consistent is True
            assert rep_ok.chain_valid is True
            assert rep_ok.chain_event_count == len(events)
            assert rep_ok.roe_present is True
            assert rep_ok.roe_trust_status == "verified_trusted"

            # 2. Verify without pinned key -> self_signed_unpinned.
            monkeypatch.delenv(roe_mod.ROE_TRUSTED_PUBKEY_ENV, raising=False)
            rep_unpinned = verify_case_bundle(pack_path)
            assert rep_unpinned.trust_status == "self_signed_unpinned"
            assert rep_unpinned.trusted_key_verified is False
            assert rep_unpinned.self_signed_consistent is True

            # 3. Verify against wrong pinned key B -> rejected (valid=False).
            rep_wrong = verify_case_bundle(pack_path, trusted_pubkey=pub_b)
            assert rep_wrong.valid is False
            assert rep_wrong.trust_status == "self_signed_unpinned"
            assert rep_wrong.trusted_key_verified is False

            # 4a. 1-byte flip in erkg.sqlite3 -> fails verification & import.
            def _flip_db(zin, zout):
                for item in zin.infolist():
                    data = bytearray(zin.read(item.filename))
                    if item.filename == "erkg.sqlite3":
                        data[-1] ^= 0xFF
                    zout.writestr(item.filename, bytes(data))

            bad_db = _tamper_zip(zip_bytes, _flip_db)
            assert verify_case_bundle(bad_db, trusted_pubkey=pub_a).valid is False
            with pytest.raises(ValueError, match="SHA-256"):
                import_case_bundle(tmp_path / "imp1", bad_db, trusted_pubkey=pub_a)

            # 4b. 1-byte flip in raw/* -> fails verification.
            def _flip_raw(zin, zout):
                for item in zin.infolist():
                    data = bytearray(zin.read(item.filename))
                    if item.filename == "raw/sample_raw.txt":
                        data[0] ^= 0x01
                    zout.writestr(item.filename, bytes(data))

            bad_raw = _tamper_zip(zip_bytes, _flip_raw)
            assert verify_case_bundle(bad_raw, trusted_pubkey=pub_a).valid is False

            # 4c. Recomputed manifest.json without re-signing manifest.sig -> signature fails.
            def _tamper_manifest(zin, zout):
                for item in zin.infolist():
                    raw = zin.read(item.filename)
                    if item.filename == "manifest.json":
                        m = json.loads(raw.decode("utf-8"))
                        m["exported_at"] = "2099-01-01T00:00:00Z"
                        raw = json.dumps(m, indent=2, sort_keys=True).encode("utf-8")
                    zout.writestr(item.filename, raw)

            bad_sig = _tamper_zip(zip_bytes, _tamper_manifest)
            rep_bad_sig = verify_case_bundle(bad_sig, trusted_pubkey=pub_a)
            assert rep_bad_sig.valid is False
            assert rep_bad_sig.signature_valid is False
            assert rep_bad_sig.trust_status == "invalid"

            # 4d. Deleted line in policy_audit_log.jsonl (even with recomputed unsigned manifest) -> chain fails.
            def _drop_audit_line(zin, zout):
                raw_audit = zin.read("policy_audit_log.jsonl").decode("utf-8").splitlines()
                trimmed = ("\n".join(raw_audit[:-1]) + "\n").encode("utf-8")
                m = json.loads(zin.read("manifest.json").decode("utf-8"))
                m["signed"] = False
                m["version"] = BUNDLE_FORMAT_VERSION
                m.pop("signature_algorithm", None)
                m.pop("public_key_b64", None)
                import hashlib

                m["files"]["policy_audit_log.jsonl"]["sha256"] = hashlib.sha256(trimmed).hexdigest()
                m["files"]["policy_audit_log.jsonl"]["size"] = len(trimmed)
                m["policy_audit_event_count"] = max(0, len(raw_audit) - 1)
                for item in zin.infolist():
                    if item.filename == "manifest.sig":
                        continue
                    if item.filename == "policy_audit_log.jsonl":
                        zout.writestr(item.filename, trimmed)
                    elif item.filename == "manifest.json":
                        zout.writestr(item.filename, json.dumps(m, indent=2, sort_keys=True).encode("utf-8"))
                    else:
                        zout.writestr(item.filename, zin.read(item.filename))

            bad_chain = _tamper_zip(zip_bytes, _drop_audit_line)
            rep_bad_chain = verify_case_bundle(bad_chain)
            assert rep_bad_chain.valid is False
            assert rep_bad_chain.chain_valid is False

            # 4e. 1-byte flip in manifest.sig -> fails verification.
            def _flip_sig(zin, zout):
                for item in zin.infolist():
                    raw = bytearray(zin.read(item.filename))
                    if item.filename == "manifest.sig":
                        raw[0] = ord("B") if raw[0] == ord("A") else ord("A")
                    zout.writestr(item.filename, bytes(raw))

            rep_flip_sig = verify_case_bundle(_tamper_zip(zip_bytes, _flip_sig), trusted_pubkey=pub_a)
            assert rep_flip_sig.valid is False
            assert rep_flip_sig.signature_valid is False

            # 4f. 1-byte flip in manifest.json (invalidates signature / JSON) -> fails verification.
            def _flip_manifest_byte(zin, zout):
                for item in zin.infolist():
                    raw = bytearray(zin.read(item.filename))
                    if item.filename == "manifest.json":
                        raw[2] = ord("X") if raw[2] != ord("X") else ord("Y")
                    zout.writestr(item.filename, bytes(raw))

            assert verify_case_bundle(_tamper_zip(zip_bytes, _flip_manifest_byte), trusted_pubkey=pub_a).valid is False

            # 4g. Reordered lines in policy_audit_log.jsonl -> chain fails.
            if len(events) >= 2:
                def _reorder_audit(zin, zout):
                    lines = zin.read("policy_audit_log.jsonl").decode("utf-8").splitlines()
                    swapped = ("\n".join([lines[1], lines[0], *lines[2:]]) + "\n").encode("utf-8")
                    for item in zin.infolist():
                        if item.filename == "policy_audit_log.jsonl":
                            zout.writestr(item.filename, swapped)
                        else:
                            zout.writestr(item.filename, zin.read(item.filename))

                rep_reordered = verify_case_bundle(_tamper_zip(zip_bytes, _reorder_audit), trusted_pubkey=pub_a)
                assert rep_reordered.valid is False
                assert rep_reordered.chain_valid is False

            # 4h. Extra unhashed file injected into ZIP -> fails verification.
            def _inject_unhashed(zin, zout):
                for item in zin.infolist():
                    zout.writestr(item.filename, zin.read(item.filename))
                zout.writestr("raw/unlisted_extra.txt", b"unexpected payload")

            rep_extra = verify_case_bundle(_tamper_zip(zip_bytes, _inject_unhashed), trusted_pubkey=pub_a)
            assert rep_extra.valid is False
            assert any("unhashed" in err.lower() for err in rep_extra.errors)

            # 4i. Separate RoE signer key A vs bundle signer key B -> both reported accurately.
            priv_b, pub_b_split, _kid_b_split = signing.generate_keypair()
            split_zip, _split_manifest = export_case_bundle(tmp_hub_home, tid, sign_key=priv_b)
            rep_split = verify_case_bundle(
                split_zip,
                bundle_pubkey=pub_b_split,
                roe_trusted_pubkeys=[pub_a],
                require_signature=True,
            )
            assert rep_split.valid is True
            assert rep_split.trust_status == "verified_trusted"
            assert rep_split.trusted_key_verified is True
            assert rep_split.roe_trust_status == "verified_trusted"
            assert rep_split.roe_trusted_key_verified is True

            rep_split_wrong_roe = verify_case_bundle(
                split_zip,
                bundle_pubkey=pub_b_split,
                roe_trusted_pubkeys=[pub_b_split],
                require_signature=True,
            )
            assert rep_split_wrong_roe.valid is False
            assert rep_split_wrong_roe.roe_trusted_key_verified is False
            assert rep_split_wrong_roe.roe_trust_status == "self_signed_unpinned"

            # 4j. Tampered roe.json -> fails verification.
            def _tamper_roe(zin, zout):
                for item in zin.infolist():
                    raw = zin.read(item.filename)
                    if item.filename == "roe.json":
                        d = json.loads(raw.decode("utf-8"))
                        d["client_name"] = "Tampered Corp"
                        raw = json.dumps(d).encode("utf-8")
                    zout.writestr(item.filename, raw)

            bad_roe = _tamper_zip(zip_bytes, _tamper_roe)
            rep_bad_roe = verify_case_bundle(bad_roe, trusted_pubkey=pub_a)
            assert rep_bad_roe.valid is False
            assert rep_bad_roe.roe_trust_status == "invalid"

            # 5. Redacted signed export leaves live DB untouched & re-chains cleanly if audit text redacted.
            live_before = (case_dir / "erkg.sqlite3").read_bytes()
            red_zip, red_manifest = export_case_bundle(
                tmp_hub_home,
                tid,
                redact_pii=True,
                sign_key=priv_a_path,
            )
            assert (case_dir / "erkg.sqlite3").read_bytes() == live_before
            assert red_manifest["redacted"] is True
            # Opaque entity references change audit rows even when the notes contain no PII.
            assert red_manifest["audit_chain_redacted"] is True
            rep_red = verify_case_bundle(red_zip, trusted_pubkey=pub_a, require_signature=True)
            assert rep_red.valid is True
            assert rep_red.trust_status == "verified_trusted"
            assert rep_red.chain_valid is True

            # Verify live DB scrub-and-rechain path when an audit column contains PII.
            db_conn = sqlite3.connect(str(case_dir / "erkg.sqlite3"))
            try:
                db_conn.execute(
                    "UPDATE policy_audit_log SET entity_id='ent_alice.secret@example.org' "
                    "WHERE investigation_id=? AND seq=1",
                    (tid,),
                )
                db_conn.commit()
            finally:
                db_conn.close()
            rechained_zip, rechained_manifest = export_case_bundle(
                tmp_hub_home, tid, redact_pii=True, sign_key=priv_a_path
            )
            assert rechained_manifest["audit_chain_redacted"] is True
            rep_rechained = verify_case_bundle(rechained_zip, trusted_pubkey=pub_a)
            assert rep_rechained.valid is True
            assert rep_rechained.audit_chain_redacted is True
            assert rep_rechained.chain_valid is True
            with zipfile.ZipFile(io.BytesIO(rechained_zip), "r") as zf:
                assert "alice.secret@example.org" not in zf.read("policy_audit_log.jsonl").decode("utf-8")

            # 6. Import under new_target_id keeps SQLite policy_audit_log chain valid.
            imp = import_case_bundle(
                tmp_path / "import_home",
                zip_bytes,
                new_target_id="renamed_proofpack_case",
                require_signature=True,
                trusted_pubkey=pub_a,
            )
            assert imp["verification"]["valid"] is True
            assert not (tmp_path / "import_home" / "investigations" / "renamed_proofpack_case" / "manifest.sig").exists()
            imp_store = ERKGStore(
                tmp_path / "import_home" / "investigations" / "renamed_proofpack_case" / "erkg.sqlite3"
            )
            try:
                ok_ren, errs_ren, _head = imp_store.verify_policy_chain("renamed_proofpack_case")
                assert ok_ren is True, errs_ren
            finally:
                imp_store.close()
        finally:
            clear_secrets()


# ════════════════════════════════════════════════════════════════════════
# 4. Legacy v2.0.0 compatibility + CLI, REST, and MCP parity
# ════════════════════════════════════════════════════════════════════════

class TestCliRestMcpAndLegacyV2Parity:
    def test_legacy_v2_unsigned_compat_and_cli_roe_commands(self, tmp_path: Path, tmp_hub_home: Path, capsys):
        svc = InvestigationService(
            engine_factory=lambda: InvestigationEngine(
                health_probe=lambda cap: False,
                state_root=tmp_hub_home / "investigations",
            )
        )
        created = svc.create("example.com", overrides={"target_id": "legacy_v2_case"})
        assert created["target_id"] == "legacy_v2_case"

        # Unsigned v2.0.0 export -> accepted with require_signature=False, rejected when True.
        v2_path = tmp_path / "legacy.osintcase.zip"
        _z, v2_manifest = svc.export_bundle("legacy_v2_case", out_path=v2_path)
        assert v2_manifest["version"] == BUNDLE_FORMAT_VERSION
        assert v2_manifest["signed"] is False

        rep_v2 = verify_case_bundle(v2_path, require_signature=False)
        assert rep_v2.valid is True
        assert rep_v2.trust_status == "unsigned"
        rep_v2_strict = verify_case_bundle(v2_path, require_signature=True)
        assert rep_v2_strict.valid is False

        with pytest.raises(ValueError, match="require_signature"):
            import_case_bundle(tmp_path / "imp_strict", v2_path, require_signature=True)
        ok_v2 = import_case_bundle(tmp_path / "imp_v2", v2_path, require_signature=False)
        assert ok_v2["status"] == "ok"

        # CLI: roe keygen / sign / verify + investigate --roe + export --sign-key + verify-bundle
        priv_path = tmp_path / "firm.key"
        pub_path = tmp_path / "firm.pub"
        assert cli.main(["roe", "keygen", "--out", str(priv_path), "--pub-out", str(pub_path), "--json"]) == 0
        out_keygen = capsys.readouterr().out
        assert "BEGIN PRIVATE KEY" not in out_keygen
        keygen_json = json.loads(out_keygen)
        assert keygen_json["status"] == "ok"
        assert pub_path.is_file()

        roe_file = tmp_path / "engagement.roe.json"
        roe_file.write_text(_sample_roe().model_dump_json(indent=2), encoding="utf-8")
        assert cli.main(["roe", "sign", str(roe_file), "--key", str(priv_path), "--json"]) == 0
        sign_json = json.loads(capsys.readouterr().out)
        assert sign_json["roe_id"] == "roe-stage2-001"

        # Unpinned -> exit 1; trusted -> exit 0
        assert cli.main(["roe", "verify", str(roe_file), "--json"]) == 1
        unpinned_ver = json.loads(capsys.readouterr().out)
        assert unpinned_ver["trust_status"] == "self_signed_unpinned"

        assert cli.main(["roe", "verify", str(roe_file), "--trusted-pubkey", str(pub_path), "--json"]) == 0
        trusted_ver = json.loads(capsys.readouterr().out)
        assert trusted_ver["trust_status"] == "verified_trusted"

        # CLI export --sign-key + verify-bundle
        signed_zip = tmp_path / "cli_signed.osintcase.zip"
        assert cli.main([
            "export", "legacy_v2_case", "--out", str(signed_zip), "--sign-key", str(priv_path), "--json"
        ]) == 0
        exp_json = json.loads(capsys.readouterr().out)
        assert exp_json["signed"] is True
        assert exp_json["version"] == PROOFPACK_FORMAT_VERSION

        assert cli.main([
            "verify-bundle", str(signed_zip), "--trusted-pubkey", str(pub_path), "--require-signature", "--json"
        ]) == 0
        vb_json = json.loads(capsys.readouterr().out)
        assert vb_json["valid"] is True
        assert vb_json["trust_status"] == "verified_trusted"

        # CLI verify-bundle fails with exit 1 on 1-byte flip.
        flipped = tmp_path / "cli_flipped.osintcase.zip"
        flipped.write_bytes(
            _tamper_zip(
                signed_zip.read_bytes(),
                lambda zin, zout: [
                    zout.writestr(
                        i.filename,
                        (
                            bytes([zin.read(i.filename)[0] ^ 0xFF]) + zin.read(i.filename)[1:]
                            if i.filename == "erkg.sqlite3"
                            else zin.read(i.filename)
                        ),
                    )
                    for i in zin.infolist()
                ],
            )
        )
        assert cli.main(["verify-bundle", str(flipped), "--trusted-pubkey", str(pub_path), "--json"]) == 1
        assert json.loads(capsys.readouterr().out)["valid"] is False

    def test_rest_and_mcp_stage2_parity(self, tmp_path: Path, tmp_hub_home: Path, monkeypatch):
        from hub.api.deps import InvestigateRequest

        assert "trusted_roe_pubkeys" not in InvestigateRequest.model_fields
        priv_a, pub_a, _kid_a = signing.generate_keypair()
        priv_b, pub_b, _kid_b = signing.generate_keypair()
        priv_path = signing.write_private_key_file(tmp_path / "api_signer.pem", priv_a)
        signed_roe = roe_mod.sign_roe(_sample_roe(), priv_path)
        rogue_roe = roe_mod.sign_roe(_sample_roe(), priv_b)
        monkeypatch.setenv("AI_OSINT_HUB_SIGNING_KEY_PATH", str(priv_path))
        monkeypatch.setenv(roe_mod.ROE_TRUSTED_PUBKEY_ENV, pub_a)

        svc = InvestigationService(
            engine_factory=lambda: InvestigationEngine(
                health_probe=lambda cap: False,
                state_root=tmp_hub_home / "investigations",
            )
        )
        app = create_app(svc)
        with TestClient(app) as client:
            # Rogue caller attempting to inject trusted_roe_pubkeys via REST cannot override AI_OSINT_HUB_ROE_TRUSTED_PUBKEY.
            spoofed = client.post(
                "/api/investigations",
                json={
                    "raw_input": "example.com",
                    "allow_domains": ["example.com"],
                    "roe": rogue_roe.model_dump(mode="json"),
                    "require_signed_roe": True,
                    "trusted_roe_pubkeys": [pub_b],
                    "wait": True,
                },
            )
            assert spoofed.status_code == 400

            created = client.post(
                "/api/investigations",
                json={
                    "raw_input": "example.com",
                    "allow_domains": ["example.com"],
                    "roe": signed_roe.model_dump(mode="json"),
                    "require_signed_roe": True,
                    "wait": True,
                },
            )
            assert created.status_code == 200, created.text
            tid = created.json()["target_id"]

            bundle_res = client.get(f"/api/investigations/{tid}/bundle?sign=true")
            assert bundle_res.status_code == 200
            assert bundle_res.headers.get("X-Bundle-Signed") == "true"
            assert bundle_res.headers.get("X-Bundle-Version") == PROOFPACK_FORMAT_VERSION
            pack_bytes = bundle_res.content

            ver_ok = client.post(
                "/api/bundles/verify",
                json={
                    "data_base64": base64.b64encode(pack_bytes).decode("ascii"),
                    "trusted_pubkey": pub_a,
                    "require_signature": True,
                },
            )
            assert ver_ok.status_code == 200, ver_ok.text
            assert ver_ok.json()["valid"] is True
            assert ver_ok.json()["trust_status"] == "verified_trusted"

            # Raw body verify after 1-byte tamper in erkg.sqlite3 -> valid=False.
            tampered = _tamper_zip(
                pack_bytes,
                lambda zin, zout: [
                    zout.writestr(
                        i.filename,
                        (
                            zin.read(i.filename)[:-1] + bytes([zin.read(i.filename)[-1] ^ 0xAA])
                            if i.filename == "erkg.sqlite3"
                            else zin.read(i.filename)
                        ),
                    )
                    for i in zin.infolist()
                ],
            )
            ver_bad = client.post(
                "/api/bundles/verify",
                content=tampered,
                params={"trusted_pubkey": pub_a},
            )
            assert ver_bad.status_code == 200
            assert ver_bad.json()["valid"] is False

            # REST import rejects overriding server-pinned AI_OSINT_HUB_ROE_TRUSTED_PUBKEY.
            imp_override = client.post(
                "/api/bundles/import",
                content=pack_bytes,
                params={"target_id": "rest_spoofed", "require_signature": "true", "trusted_pubkey": pub_b},
            )
            assert imp_override.status_code == 403

            # REST import with require_signature=True + server-matching trusted_pubkey succeeds.
            imp_res = client.post(
                "/api/bundles/import",
                content=pack_bytes,
                params={"target_id": "rest_reimported", "require_signature": "true", "trusted_pubkey": pub_a},
            )
            assert imp_res.status_code == 200, imp_res.text
            assert imp_res.json()["verification"]["trust_status"] == "verified_trusted"

        # MCP parity: caller cannot widen server-pinned AI_OSINT_HUB_ROE_TRUSTED_PUBKEY via trusted_roe_pubkeys.
        inv_sig = inspect.signature(mcp_server.investigate)
        for param in ("roe", "require_signed_roe", "trusted_roe_pubkeys"):
            assert param in inv_sig.parameters
        mcp_spoof = mcp_server.investigate(
            raw_input="example.com",
            roe=rogue_roe.model_dump(mode="json"),
            trusted_roe_pubkeys=[pub_b],
        )
        assert mcp_spoof["status"] == "error"
        assert "server-pinned" in mcp_spoof["errors"][0]

        pack_file = tmp_path / "mcp_verify.osintcase.zip"
        pack_file.write_bytes(pack_bytes)
        mcp_ok = mcp_server.verify_bundle(str(pack_file), trusted_pubkey=pub_a, require_signature=True)
        assert mcp_ok["valid"] is True
        assert mcp_ok["trust_status"] == "verified_trusted"

        # Also check CLI _parse_scope passes roe parameters accurately.
        parser = cli.build_parser()
        roe_disk = tmp_path / "cli.roe.json"
        roe_disk.write_text(signed_roe.model_dump_json(indent=2), encoding="utf-8")
        parsed_args = parser.parse_args([
            "investigate", "example.com",
            "--roe", str(roe_disk),
            "--trusted-pubkey", pub_a,
            "--require-signed-roe",
        ])
        parsed_scope = cli._parse_scope(parsed_args)
        assert parsed_scope is not None
        assert parsed_scope["require_signed_roe"] is True
        assert parsed_scope["trusted_roe_pubkeys"] == [pub_a]
        assert parsed_scope["roe"]["roe_id"] == "roe-stage2-001"
