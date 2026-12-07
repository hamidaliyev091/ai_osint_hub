"""Stage 2 v2.2.0 tests: epistemic rigor, global neutrality, and ERKG hardening."""

from __future__ import annotations

import asyncio
import sqlite3
from datetime import datetime, timedelta, timezone

import pytest

from hub.cooking import parse_raw_input
from hub.erkg.ingestion import EvidenceIngestor
from hub.erkg.resolution import derive_entity_drafts, normalize_phone
from hub.erkg.store import ERKGStore
from hub.intake import USER_PROVIDED_SEED, MultiClueIntake
from hub.investigation import hypotheses as hypothesis_mod
from hub.investigation.engine import EngineError, InvestigationEngine
from hub.models import (
    EdgeType,
    EntityType,
    EpistemicStatus,
    ErrorCode,
    ExecutionMode,
    ExecutionRecord,
    ExecutionStatus,
    Hypothesis,
    HypothesisStatus,
    HypothesisType,
    OperationalProfile,
    RunStatus,
    utc_now,
)
from hub.tools.base import EntityCandidate, ParseOutput, RelationCandidate
from tests import support
from tests.mock_tools import (
    MockRunner,
    identity_output,
    make_capability,
    parse_mock,
)


def _engine(tmp_path, runner):
    return InvestigationEngine(
        runner=runner,
        parser_resolver=lambda _cap: parse_mock,
        health_probe=lambda _cap: True,
        state_root=tmp_path / "state",
    )


class TestEpistemicRigorAndStopping:
    def test_multi_seed_wave_breadth_and_deep_persistence(
        self, tmp_path, isolated_mock_registry
    ):
        isolated_mock_registry(
            make_capability(
                "mock_user_a",
                [EntityType.USERNAME],
                [EntityType.SOCIAL_PROFILE, EntityType.USERNAME],
                prior_yield=0.95,
                reliability=0.90,
            ),
            make_capability(
                "mock_user_b",
                [EntityType.USERNAME],
                [EntityType.SOCIAL_PROFILE, EntityType.USERNAME],
                prior_yield=0.92,
                reliability=0.90,
            ),
            make_capability(
                "mock_domain_a",
                [EntityType.DOMAIN],
                [EntityType.IP],
                prior_yield=0.80,
                reliability=0.90,
            ),
            make_capability(
                "mock_active_probe",
                [EntityType.DOMAIN],
                [EntityType.SERVICE],
                mode=ExecutionMode.ACTIVE_RECON,
                prior_yield=0.70,
                reliability=0.85,
            ),
        )
        runner = MockRunner(
            {
                "mock_user_a": [identity_output(EntityType.USERNAME, "alice99")],
                "mock_user_b": [identity_output(EntityType.USERNAME, "alice99")],
                "mock_domain_a": [identity_output(EntityType.DOMAIN, "example.com")],
                "mock_active_probe": [identity_output(EntityType.DOMAIN, "example.com")],
            }
        )
        engine = _engine(tmp_path, runner)
        # Standard profile: both username and domain seeds must receive ledger coverage
        # before objectives_met or no_candidates stops the run.
        outcome_std = asyncio.run(
            engine.investigate(
                "username: alice99, domain: example.com",
                {"max_iterations": 8, "profile": "standard"},
            )
        )
        assert outcome_std.status == RunStatus.COMPLETED
        tools_std = [call.tool_id for call in runner.calls]
        assert "mock_domain_a" in tools_std
        assert "mock_active_probe" not in tools_std

        # DEEP profile runs the authorized ACTIVE_RECON probe even after OSINT passes.
        runner.calls.clear()
        outcome_deep = asyncio.run(
            engine.investigate(
                "username: alice99, domain: example.com",
                {"max_iterations": 8, "profile": OperationalProfile.DEEP.value},
            )
        )
        assert outcome_deep.status == RunStatus.COMPLETED
        tools_deep = [call.tool_id for call in runner.calls]
        assert "mock_active_probe" in tools_deep


class TestGlobalNeutrality:
    @pytest.mark.parametrize(
        ("raw", "region", "expected"),
        [
            ("+994 50 123 45 67", None, "+994501234567"),
            ("0044 7700 900123", None, "+447700900123"),
            ("0501234567", None, "0501234567"),
            ("0501234567", "AZ", "+994501234567"),
            ("07700900123", "GB", "+447700900123"),
            ("0501234567", "AE", "+971501234567"),
            ("05551234567", "TR", "+905551234567"),
            ("05012345678", "JP", "+815012345678"),
            ("415-555-2671", "US", "+14155552671"),
        ],
    )
    def test_phone_matrix_global_neutral(self, raw, region, expected):
        assert normalize_phone(raw, default_region=region) == expected

    def test_intake_neutrality_and_false_positive_guards(self):
        # Raw phone string preserved alongside normalized digits; no +994 guessing without region.
        clues = MultiClueIntake().extract("", {"phones": ["050 123 45 67"]})
        phone_clues = [c for c in clues if c.entity_type is EntityType.PHONE]
        assert len(phone_clues) == 1
        assert phone_clues[0].value == "0501234567"
        assert phone_clues[0].metadata.get("raw_phone") == "050 123 45 67"

        # Substring 'ali' inside words never hallucinates PERSON: Ali.
        for text in (
            "Security researcher from california studying quality engineering",
            "Investigative journalist writing from memory in Python and GitHub",
        ):
            parsed = parse_raw_input(text)
            assert not any(p["name"].lower() == "ali" for p in parsed["persons"])
            extracted = MultiClueIntake().extract(text)
            assert not any(
                c.entity_type is EntityType.PERSON and c.value.lower() == "ali"
                for c in extracted
            )
            locations = {
                c.value.lower()
                for c in extracted
                if c.entity_type is EntityType.LOCATION
            }
            assert "python" not in locations
            assert "github" not in locations
            assert "memory" not in locations

    def test_dot_underscore_variants_and_empty_handle_rejected(self):
        drafts = MultiClueIntake().hypothesis_drafts(
            "Jane Doe, username: alice.smith", None
        )
        values = {d.value for d in drafts if d.entity_type is EntityType.USERNAME}
        assert "alice_smith" in values

        entity_drafts, _ = derive_entity_drafts(
            EntityType.SOCIAL_PROFILE, "https://github.com/"
        )
        assert not any(d.entity_type is EntityType.USERNAME for d in entity_drafts)


class TestStoreHardeningAndLifecycle:
    def test_legacy_db_migrates_and_preserves_seed_provenance(self, tmp_path):
        db_path = tmp_path / "legacy.sqlite3"
        # Seed a legacy-like SQLite DB without new v2.2 columns first.
        conn = sqlite3.connect(str(db_path))
        conn.executescript(
            """
            CREATE TABLE schema_meta (key TEXT PRIMARY KEY, value TEXT NOT NULL);
            CREATE TABLE investigations (
                target_id TEXT PRIMARY KEY, raw_input TEXT NOT NULL, created_at TEXT NOT NULL,
                updated_at TEXT NOT NULL, status TEXT NOT NULL DEFAULT 'active',
                config_json TEXT NOT NULL, seed_entity_ids_json TEXT NOT NULL DEFAULT '[]',
                iteration_count INTEGER NOT NULL DEFAULT 0, tool_calls INTEGER NOT NULL DEFAULT 0,
                stop_reason TEXT, objectives_json TEXT NOT NULL DEFAULT '[]'
            );
            CREATE TABLE contradictions (
                contradiction_id TEXT PRIMARY KEY, investigation_id TEXT NOT NULL,
                subject_id TEXT NOT NULL, predicate TEXT NOT NULL, claim_a TEXT NOT NULL,
                claim_b TEXT NOT NULL, created_at TEXT NOT NULL, resolved INTEGER NOT NULL DEFAULT 0
            );
            CREATE TABLE execution_ledger (
                investigation_id TEXT NOT NULL, entity_id TEXT NOT NULL, tool_id TEXT NOT NULL,
                param_hash TEXT NOT NULL, status TEXT NOT NULL, error_code TEXT,
                artifact_id TEXT, run_at TEXT NOT NULL, duration_ms INTEGER NOT NULL DEFAULT 0,
                error_message TEXT NOT NULL DEFAULT '',
                PRIMARY KEY (investigation_id, entity_id, tool_id, param_hash)
            );
            """
        )
        conn.close()

        store = ERKGStore(db_path, investigation_id=support.DEFAULT_INV)
        try:
            inv_cols = {
                r["name"] for r in store._conn.execute("PRAGMA table_info(investigations)")
            }
            con_cols = {
                r["name"] for r in store._conn.execute("PRAGMA table_info(contradictions)")
            }
            led_cols = {
                r["name"] for r in store._conn.execute("PRAGMA table_info(execution_ledger)")
            }
            assert "title" in inv_cols
            assert {"winning_claim_id", "resolution_note", "resolved_at"} <= con_cols
            assert "lease_expires_at" in led_cols

            support.bootstrap(store)
            ent = support.entity(
                store,
                EntityType.USERNAME,
                "alice99",
                metadata={"provenance": USER_PROVIDED_SEED},
            )
            store.touch_entity(
                ent.entity_id,
                raw_value="alice99",
                aliases=[],
                alias_keys=[],
                timestamp=utc_now(),
                metadata={"provenance": "USER_DERIVED_HYPOTHESIS"},
            )
            reloaded = store.get_entity(ent.entity_id)
            assert reloaded.metadata.get("provenance") == USER_PROVIDED_SEED
        finally:
            store.close()

    def test_batched_list_claims_and_relation_isolation(self, store_factory):
        store = store_factory()
        support.bootstrap(store)
        subj = support.entity(store, EntityType.USERNAME, "alice99")
        for idx in range(25):
            support.claim(
                store,
                subj.entity_id,
                f"HAS_ATTRIBUTE:attr_{idx}",
                object_literal=f"val_{idx}",
                tools=("sherlock",),
            )
        queries: list[str] = []
        store._conn.set_trace_callback(queries.append)
        try:
            claims = store.list_claims(support.DEFAULT_INV)
        finally:
            store._conn.set_trace_callback(None)
        assert len(claims) == 25
        # Batch loading keeps claim_artifacts lookup constant regardless of claim count.
        assert len(queries) <= 4

        # Relation metadata on shared SERVICE objects does not pollute object attributes.
        art_id = support.artifact(store, "holehe")
        EvidenceIngestor(store).ingest(
            support.DEFAULT_INV,
            ParseOutput(
                entities=[
                    EntityCandidate(type=EntityType.EMAIL, value="alice@example.com"),
                    EntityCandidate(type=EntityType.SERVICE, value="github"),
                ],
                relations=[
                    RelationCandidate(
                        subject_type=EntityType.EMAIL,
                        subject_value="alice@example.com",
                        predicate=EdgeType.REGISTERED_ON,
                        object_type=EntityType.SERVICE,
                        object_value="github",
                        metadata={"registered": "true", "internal_note": "noise"},
                    )
                ],
            ),
            artifact_id=art_id,
            tool_id="holehe",
            accepted_types=[EntityType.EMAIL],
            timestamp=utc_now(),
        )
        svc = store.get_entity_by_value(support.DEFAULT_INV, "service", "github")
        svc_claims = store.list_claims(support.DEFAULT_INV, subject_id=svc.entity_id)
        assert not any(c.predicate.startswith("HAS_ATTRIBUTE:") for c in svc_claims)

    def test_in_flight_lease_expiry_and_contradiction_resolution(self, tmp_path):
        engine = _engine(tmp_path, MockRunner())
        created = asyncio.run(engine.create("domain: example.com"))
        store = engine.open_store(created.target_id)
        try:
            past = (datetime.now(timezone.utc) - timedelta(minutes=10)).replace(
                microsecond=0
            ).isoformat()
            rec_stale = ExecutionRecord(
                investigation_id=created.target_id,
                entity_id="domain:abc",
                tool_id="dns_lookup",
                param_hash="deadbeef",
                status=ExecutionStatus.ERROR,
                error_code=ErrorCode.SPAWN_ERROR,
                run_at=past,
                error_message="in_flight: worker crashed",
            )
            # Claim with 1s lease in the past, then confirm fresh claim succeeds.
            assert store.try_claim_execution(rec_stale, lease_seconds=1) is True
            rec_fresh = ExecutionRecord(
                investigation_id=created.target_id,
                entity_id="domain:abc",
                tool_id="dns_lookup",
                param_hash="deadbeef",
                status=ExecutionStatus.ERROR,
                error_code=ErrorCode.SPAWN_ERROR,
                run_at=utc_now(),
                error_message="in_flight: worker 2",
            )
            assert store.try_claim_execution(rec_fresh, lease_seconds=300) is True
            # Active non-expired in_flight claim blocks concurrent steal.
            assert store.try_claim_execution(rec_fresh, lease_seconds=300) is False

            # Contradiction resolution restores winner, keeps loser contradicted, closes hyp.
            subj = support.entity(
                store, EntityType.PERSON, "Bob Example",
                investigation_id=created.target_id,
            )
            c_a = support.claim(
                store, subj.entity_id, "HAS_ATTRIBUTE:employer",
                object_literal="Acme Corp", tools=("rdap_lookup", "dns_lookup"),
                investigation_id=created.target_id,
            )
            c_b = support.claim(
                store, subj.entity_id, "HAS_ATTRIBUTE:employer",
                object_literal="Beta LLC", tools=("github_osint",),
                investigation_id=created.target_id,
            )
            cons = store.list_contradictions(created.target_id, resolved=False)
            assert len(cons) == 1
            store.add_hypothesis(
                Hypothesis(
                    hypothesis_id="hyp_res_test",
                    investigation_id=created.target_id,
                    hypothesis_type=HypothesisType.RESOLUTION,
                    question="Which employer?",
                    target_entity_id=subj.entity_id,
                    target_claim_id=c_a.claim_id,
                    proposed_tool_ids=["rdap_lookup"],
                    created_at=utc_now(),
                    updated_at=utc_now(),
                )
            )
            resolved = store.resolve_contradiction(
                created.target_id,
                cons[0].contradiction_id,
                winning_claim_id=c_a.claim_id,
                note="Confirmed via ASN ownership",
            )
            assert resolved.resolved is True
            assert resolved.winning_claim_id == c_a.claim_id
            assert store.get_claim(c_a.claim_id).status in (
                EpistemicStatus.CORROBORATED,
                EpistemicStatus.CONFIRMED,
            )
            assert store.get_claim(c_b.claim_id).status is EpistemicStatus.CONTRADICTED
            hyp = store.get_hypothesis("hyp_res_test")
            assert hyp.status is HypothesisStatus.SUPPORTED
            # Resolved contradiction does not reopen resolution hypotheses.
            from hub.erkg.graph import GraphView

            inv_now = store.get_investigation(created.target_id)
            hyps = hypothesis_mod.HypothesisGenerator(store).generate(
                inv_now,
                GraphView(store, created.target_id, inv_now.seed_entity_ids),
                {"rdap_lookup"},
            )
            assert not any(
                h.hypothesis_type is HypothesisType.RESOLUTION
                and h.target_claim_id == c_a.claim_id
                for h in hyps
            )
        finally:
            store.close()

        # Rename, cancel, and delete investigation lifecycle checks.
        renamed = engine.rename_investigation(created.target_id, "Q4 Security Audit")
        assert renamed["title"] == "Q4 Security Audit"
        cancelled = engine.cancel_investigation(created.target_id)
        assert cancelled["cancelled"] is True
        assert cancelled["status"] == RunStatus.TERMINATED.value
        deleted = engine.delete_investigation(created.target_id)
        assert deleted["deleted"] is True
        with pytest.raises(EngineError):
            engine.open_store(created.target_id)
