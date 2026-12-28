"""Card 04 — Evidence eligibility policy v2.0.0 and legacy non-mutation tests."""

from __future__ import annotations

import itertools
import sqlite3

import pytest

from hub import reporting
from hub.demo import DEMO_TARGET_ID, seed_demo_case
from hub.erkg.confidence import (
    ASSESSMENT_POLICY_VERSION,
    CONTRADICTED_CONFIDENCE,
    LEGACY_ASSESSMENT_POLICY_VERSION,
    MIN_DIRECT_QUALIFYING_RELIABILITY,
    MIN_INDIRECT_QUALIFYING_RELIABILITY,
    MIN_QUALIFYING_RELIABILITY,
    SEED_RELIABILITY,
    assess,
    assess_detailed,
    confidence_explanation,
    is_qualifying_source,
    reliability_for_tool_with_basis,
    unique_sources,
)
from hub.erkg.store import ERKGStore, SCHEMA_VERSION
from hub.models import (
    ClaimSource,
    EntityType,
    EpistemicStatus,
    PROVENANCE_AI_INFERRED,
    utc_now,
)
from hub.service import InvestigationService
from tests import support


def _src(
    tool: str,
    reliability: float | None = None,
    *,
    artifact: str = "art_1",
    direct: bool = True,
    upstream_origin: str = "",
    reliability_basis: str | None = None,
    directness_basis: str | None = None,
) -> ClaimSource:
    kwargs: dict = {
        "source_tool": tool,
        "artifact_id": artifact,
        "direct": direct,
        "upstream_origin": upstream_origin,
    }
    if reliability is not None:
        kwargs["reliability"] = reliability
    if reliability_basis is not None:
        kwargs["reliability_basis"] = reliability_basis
    if directness_basis is not None:
        kwargs["directness_basis"] = directness_basis
    return ClaimSource(**kwargs)


def _snapshot_db_rows(store: ERKGStore) -> dict[str, list[tuple]]:
    tables = (
        "investigations",
        "entities",
        "artifacts",
        "claims",
        "claim_artifacts",
        "contradictions",
    )
    return {
        table: [tuple(row) for row in store._query_all(f"SELECT * FROM {table} ORDER BY 1, 2")]
        for table in tables
    }


class TestClaimSourceBasisDefaults:
    def test_omitted_reliability_marks_unknown_basis(self):
        src = ClaimSource(source_tool="custom_tool", artifact_id="a1")
        assert src.reliability == 0.60
        assert src.reliability_basis == "unknown"
        assert src.directness_basis == "documented"
        assert is_qualifying_source(src) == (False, "reliability_basis_unknown")

    def test_explicit_reliability_marks_documented_basis(self):
        src = ClaimSource(source_tool="custom_tool", reliability=0.60, artifact_id="a1")
        assert src.reliability_basis == "documented"
        assert src.directness_basis == "documented"
        assert is_qualifying_source(src) == (True, "qualifying")

    def test_explicit_basis_preserved_through_roundtrip(self):
        for basis in ("documented", "registry_default", "confidence_hint", "unknown"):
            src = ClaimSource(
                source_tool="tool_a",
                reliability=0.90,
                reliability_basis=basis,
                directness_basis="unknown",
                artifact_id="a1",
            )
            reloaded = ClaimSource.model_validate(src.model_dump())
            assert reloaded.reliability_basis == basis
            assert reloaded.directness_basis == "unknown"

    def test_reliability_lookup_with_basis(self):
        assert reliability_for_tool_with_basis("") == (0.60, "unknown")
        assert reliability_for_tool_with_basis("   ") == (0.60, "unknown")
        assert reliability_for_tool_with_basis("seed") == (SEED_RELIABILITY, "registry_default")
        assert reliability_for_tool_with_basis("holehe") == (0.85, "registry_default")
        assert reliability_for_tool_with_basis("bbot") == (0.78, "registry_default")
        assert reliability_for_tool_with_basis("nuclei") == (0.90, "registry_default")
        assert reliability_for_tool_with_basis("never_registered_tool") == (0.60, "unknown")
        assert reliability_for_tool_with_basis(PROVENANCE_AI_INFERRED) == (0.60, "unknown")


class TestDecision1Matrix:
    def test_policy_constants(self):
        assert ASSESSMENT_POLICY_VERSION == "2.0.0"
        assert LEGACY_ASSESSMENT_POLICY_VERSION == "1.0.0"
        assert MIN_QUALIFYING_RELIABILITY == 0.40
        assert MIN_DIRECT_QUALIFYING_RELIABILITY == 0.60
        assert MIN_INDIRECT_QUALIFYING_RELIABILITY == 0.80

    def test_zero_sources_is_hypothesis(self):
        detail = assess_detailed([])
        assert detail["status"] == EpistemicStatus.HYPOTHESIS.value
        assert detail["confidence"] == 0.30
        assert detail["eligibility_met"] is False
        assert detail["rule"] == "no_evidence"
        assert detail["independent_sources"] == []

    def test_seed_only_and_seed_plus_one(self):
        seed_only = assess_detailed([_src("seed", 0.90, artifact="a0")])
        assert seed_only["status"] == EpistemicStatus.SINGLE_SOURCE_LEAD.value
        assert seed_only["confidence"] <= 0.65
        assert seed_only["eligibility_met"] is False
        assert seed_only["rule"] == "seed_only"
        assert seed_only["independent_sources"] == []
        assert seed_only["qualifying_sources"] == []
        assert seed_only["non_qualifying_sources"] == ["seed"]

        seed_plus_one = assess_detailed([
            _src("seed", 0.90, artifact="a0"),
            _src("holehe", 0.85, artifact="a1", reliability_basis="registry_default"),
        ])
        assert seed_plus_one["status"] == EpistemicStatus.SINGLE_SOURCE_LEAD.value
        assert seed_plus_one["confidence"] == 0.61
        assert seed_plus_one["eligibility_met"] is False
        assert seed_plus_one["rule"] == "single_source_cap_0.65"
        assert seed_plus_one["independent_sources"] == ["tool:holehe"]
        assert "seed" not in seed_plus_one["independent_sources"]

    def test_ai_inferred_excluded_even_with_upstream_origin(self):
        ai_only = assess_detailed([
            _src(PROVENANCE_AI_INFERRED, 0.95, artifact="a1", upstream_origin="custom"),
        ])
        assert ai_only["status"] == EpistemicStatus.HYPOTHESIS.value
        assert ai_only["confidence"] <= 0.40
        assert ai_only["eligibility_met"] is False
        assert ai_only["independent_sources"] == []
        assert ai_only["qualifying_sources"] == []
        assert ai_only["non_qualifying_sources"] == ["upstream:custom"]

    def test_otx_aliases_both_orders_and_missing_origin(self):
        group = [
            _src("otx_lookup", 0.70, artifact="a_default"),
            _src("mirror_a", 0.80, artifact="a_av", upstream_origin="AlienVault"),
            _src("mirror_b", 0.80, artifact="a_otx", upstream_origin="alienvault_otx"),
            _src("mirror_c", 0.80, artifact="a_short", upstream_origin="otx"),
        ]
        before = [s.model_dump() for s in group]
        fwd = assess_detailed(group)
        rev = assess_detailed(list(reversed(group)))
        assert fwd == rev
        assert fwd["status"] == EpistemicStatus.SINGLE_SOURCE_LEAD.value
        assert fwd["confidence"] == 0.58
        assert fwd["rule"] == "insufficient_independent_support"
        assert fwd["display_label"] == "Insufficient independent support"
        assert fwd["independent_sources"] == ["upstream:otx.alienvault.com"]
        assert fwd["contributing_record_count"] == 4
        assert [s.model_dump() for s in group] == before

    def test_duplicate_inputs_and_permutation_invariance(self):
        items = [
            _src("tool_a", 0.80, artifact="art_b", direct=True, reliability_basis="documented"),
            _src("tool_a", 0.80, artifact="art_a", direct=True, reliability_basis="documented"),
            _src("tool_a", 0.80, artifact="art_c", direct=True, reliability_basis="registry_default"),
            _src("tool_a", 0.95, artifact="art_hint", direct=True, reliability_basis="confidence_hint"),
        ]
        results = [unique_sources(list(perm)) for perm in itertools.permutations(items)]
        chosen_ids = {next(iter(res.values())).artifact_id for res in results}
        assert chosen_ids == {"art_a"}
        details = [assess_detailed(list(perm)) for perm in itertools.permutations(items)]
        assert all(d == details[0] for d in details)
        assert details[0]["status"] == EpistemicStatus.SINGLE_SOURCE_LEAD.value
        assert details[0]["rule"] == "insufficient_independent_support"
        assert details[0]["contributing_record_count"] == 4

    @pytest.mark.parametrize(
        "sources,expected_status,expected_conf,expected_eligible,expected_rule,expected_reason",
        [
            (
                [_src("a", 0.10, artifact="a1"), _src("b", 0.10, artifact="a2")],
                EpistemicStatus.SINGLE_SOURCE_LEAD,
                0.16,
                False,
                "insufficient_independent_support",
                "no_qualifying_sources",
            ),
            (
                [_src("a", 0.39, artifact="a1"), _src("b", 0.95, artifact="a2")],
                EpistemicStatus.SINGLE_SOURCE_LEAD,
                0.65,
                False,
                "insufficient_independent_support",
                "insufficient_qualifying_origins",
            ),
            (
                [_src("a", 0.40, artifact="a1"), _src("b", 0.40, artifact="a2")],
                EpistemicStatus.SINGLE_SOURCE_LEAD,
                0.34,
                False,
                "insufficient_independent_support",
                "insufficient_direct_or_strong_indirect_support",
            ),
            (
                [_src("a", 0.60, artifact="a1"), _src("b", 0.40, artifact="a2")],
                EpistemicStatus.CORROBORATED,
                0.85,
                True,
                "corroboration_bonus_0.85_base",
                "eligible_corroborated",
            ),
            (
                [
                    _src("a", None, artifact="a1"),  # omitted -> default 0.60, unknown basis
                    _src("b", 0.40, artifact="a2"),
                ],
                EpistemicStatus.SINGLE_SOURCE_LEAD,
                0.34,
                False,
                "insufficient_independent_support",
                "insufficient_qualifying_origins",
            ),
            (
                [
                    _src("a", 0.95, artifact="a1", reliability_basis="confidence_hint"),
                    _src("b", 0.40, artifact="a2"),
                ],
                EpistemicStatus.SINGLE_SOURCE_LEAD,
                0.34,
                False,
                "insufficient_independent_support",
                "insufficient_qualifying_origins",
            ),
            (
                [
                    _src("a", 0.95, artifact="a1", direct=True, directness_basis="unknown"),
                    _src("b", 0.90, artifact="a2", direct=True),
                ],
                EpistemicStatus.SINGLE_SOURCE_LEAD,
                0.64,
                False,
                "insufficient_independent_support",
                "insufficient_qualifying_origins",
            ),
            (
                [
                    _src("a", 0.79, artifact="a1", direct=False),
                    _src("b", 0.80, artifact="a2", direct=False),
                ],
                EpistemicStatus.SINGLE_SOURCE_LEAD,
                0.58,
                False,
                "insufficient_independent_support",
                "insufficient_direct_or_strong_indirect_support",
            ),
            (
                [
                    _src("a", 0.80, artifact="a1", direct=False),
                    _src("b", 0.80, artifact="a2", direct=False),
                ],
                EpistemicStatus.CORROBORATED,
                0.90,
                True,
                "corroboration_bonus_0.85_base",
                "eligible_corroborated",
            ),
            (
                [
                    _src("a", 0.95, artifact="a1", direct=False),
                    _src("b", 0.90, artifact="a2", direct=False),
                ],
                EpistemicStatus.CORROBORATED,
                0.91,
                True,
                "corroboration_bonus_0.85_base",
                "eligible_corroborated",
            ),
            (
                [
                    _src("a", 0.95, artifact="a1", direct=True),
                    _src("b", 0.90, artifact="a2", direct=True),
                ],
                EpistemicStatus.CONFIRMED,
                0.91,
                True,
                "corroboration_bonus_0.85_base",
                "eligible_all_direct_confirmed",
            ),
        ],
    )
    def test_threshold_and_eligibility_matrix(
        self,
        sources,
        expected_status,
        expected_conf,
        expected_eligible,
        expected_rule,
        expected_reason,
    ):
        detail = assess_detailed(sources)
        assert detail["status"] == expected_status.value
        assert detail["confidence"] == expected_conf
        assert detail["eligibility_met"] is expected_eligible
        assert detail["rule"] == expected_rule
        assert detail["eligibility_reason"] == expected_reason
        if not expected_eligible:
            assert detail["display_label"] == "Insufficient independent support"
        assert assess(sources) == (expected_status, expected_conf)
        assert confidence_explanation(sources) == detail

    def test_mixed_direct_and_indirect_never_discards_indirect_to_confirm(self):
        # Two strong direct sources plus one non-qualifying indirect source -> CORROBORATED.
        with_low_indirect = assess_detailed([
            _src("a", 0.95, artifact="a1", direct=True),
            _src("b", 0.90, artifact="a2", direct=True),
            _src("c", 0.20, artifact="a3", direct=False),
        ])
        assert with_low_indirect["eligibility_met"] is True
        assert with_low_indirect["status"] == EpistemicStatus.CORROBORATED.value
        assert with_low_indirect["confidence"] == 0.91
        assert with_low_indirect["qualifying_sources"] == ["tool:a", "tool:b"]
        assert with_low_indirect["non_qualifying_sources"] == ["tool:c"]
        assert with_low_indirect["directness_by_origin"]["tool:c"] == "indirect"

        # Two strong direct sources plus one unknown-directness collector -> CORROBORATED.
        with_unknown_directness = assess_detailed([
            _src("a", 0.95, artifact="a1", direct=True),
            _src("b", 0.90, artifact="a2", direct=True),
            _src("c", 0.85, artifact="a3", direct=True, directness_basis="unknown"),
        ])
        assert with_unknown_directness["eligibility_met"] is True
        assert with_unknown_directness["status"] == EpistemicStatus.CORROBORATED.value
        assert with_unknown_directness["directness_by_origin"]["tool:c"] == "unknown"

        # Strong direct + weak qualifying indirect -> eligible CORROBORATED.
        mixed_qualifying = assess_detailed([
            _src("a", 0.60, artifact="a1", direct=True),
            _src("b", 0.40, artifact="a2", direct=False),
        ])
        assert mixed_qualifying["eligibility_met"] is True
        assert mixed_qualifying["status"] == EpistemicStatus.CORROBORATED.value
        assert mixed_qualifying["confidence"] == 0.85

    def test_contradiction_and_collection_failure_precedence(self):
        strong = [_src("a", 0.95, artifact="a1"), _src("b", 0.90, artifact="a2")]

        con_expl = confidence_explanation(strong, contradicted=True)
        assert assess(strong, contradicted=True) == (
            EpistemicStatus.CONTRADICTED,
            CONTRADICTED_CONFIDENCE,
        )
        assert con_expl["status"] == EpistemicStatus.CONTRADICTED.value
        assert con_expl["confidence"] == 0.30
        assert con_expl["rule"] == "contradicted"
        assert con_expl["contradicted"] is True
        assert con_expl["collection_failure"] is False

        fail_expl = confidence_explanation(strong, collection_failure=True)
        assert assess(strong, collection_failure=True) == (
            EpistemicStatus.COLLECTION_FAILURE,
            0.0,
        )
        assert fail_expl["status"] == EpistemicStatus.COLLECTION_FAILURE.value
        assert fail_expl["confidence"] == 0.0
        assert fail_expl["rule"] == "collection_failure"
        assert fail_expl["collection_failure"] is True

        # Contradiction takes precedence over collection_failure.
        both = assess_detailed(strong, contradicted=True, collection_failure=True)
        assert both["status"] == EpistemicStatus.CONTRADICTED.value
        assert both["confidence"] == 0.30


class TestStoreLegacyAndReassessment:
    def test_schema_version_unchanged_and_no_new_columns(self, tmp_path):
        assert SCHEMA_VERSION == "2.0.0"
        store = ERKGStore(tmp_path / "schema_check.sqlite3")
        try:
            claim_cols = {
                row["name"]
                for row in store._conn.execute("PRAGMA table_info(claims)").fetchall()
            }
            ca_cols = {
                row["name"]
                for row in store._conn.execute("PRAGMA table_info(claim_artifacts)").fetchall()
            }
            assert "policy_version" not in claim_cols
            assert "reliability_basis" not in ca_cols
            assert "directness_basis" not in ca_cols
        finally:
            store.close()

    def test_duplicate_upsert_does_not_rescore_legacy_claim_and_reassess_is_read_only(
        self, tmp_path
    ):
        db_path = tmp_path / "legacy_hint.sqlite3"
        store = ERKGStore(db_path)
        try:
            support.bootstrap(store)
            ent = support.entity(store, EntityType.DOMAIN, "example.org")
            art = support.artifact(store, "unregistered_legacy_tool")

            # New claim created with explicit confidence_hint=0.95 (unregistered tool).
            created = store.upsert_claim(
                support.DEFAULT_INV,
                ent.entity_id,
                "HAS_ATTRIBUTE:note",
                object_literal="legacy-hint-value",
                artifact_id=art,
                source_tool="unregistered_legacy_tool",
                confidence_hint=0.95,
                timestamp="2026-10-01T00:00:00+00:00",
            )
            assert created.status == EpistemicStatus.SINGLE_SOURCE_LEAD
            assert created.confidence == 0.65

            # Duplicate upsert with identical (claim_id, artifact_id, source_tool) must NOT recompute.
            dup = store.upsert_claim(
                support.DEFAULT_INV,
                ent.entity_id,
                "HAS_ATTRIBUTE:note",
                object_literal="legacy-hint-value",
                artifact_id=art,
                source_tool="unregistered_legacy_tool",
                timestamp="2026-10-02T00:00:00+00:00",
            )
            assert dup.confidence == 0.65
            assert dup.updated_at == created.updated_at

            # Snapshot before read-only reassessment and dossier export.
            before = _snapshot_db_rows(store)

            # Explicit read-only reassessment surfaces the 0.65 -> 0.46 change.
            re_claim = store.reassess_claim(created.claim_id)
            assert re_claim["stored_status"] == EpistemicStatus.SINGLE_SOURCE_LEAD.value
            assert re_claim["stored_confidence"] == 0.65
            assert re_claim["stored_policy_version"] == "legacy/unknown"
            assert re_claim["legacy_assessment"] is True
            assert re_claim["assessment_has_unknown_provenance"] is True
            assert re_claim["assessment_differs_from_stored"] is True
            assert re_claim["reassessed_status"] == EpistemicStatus.SINGLE_SOURCE_LEAD.value
            assert re_claim["reassessed_confidence"] == 0.46
            assert re_claim["policy_version"] == "2.0.0"
            assert re_claim["changed"] is True
            assert re_claim["explanation"]["rule"] == "insufficient_independent_support"
            assert re_claim["explanation"]["reliability_basis_by_origin"] == {
                "tool:unregistered_legacy_tool": "unknown"
            }

            re_case = store.reassess_case(support.DEFAULT_INV)
            assert re_case["read_only"] is True
            assert re_case["changed_count"] == 1
            assert re_case["legacy_assessment"] is True
            assert re_case["legacy_assessment_count"] == 1

            # Dossier preserves stored 0.65 while attaching v2.0.0 explanation.
            dossier = reporting.build_dossier(store, support.DEFAULT_INV)
            ent_payload = next(e for e in dossier["entities"] if e["entity_id"] == ent.entity_id)
            clm_payload = next(c for c in ent_payload["claims"] if c["claim_id"] == created.claim_id)
            assert clm_payload["confidence"] == 0.65
            assert clm_payload["stored_policy_version"] == "legacy/unknown"
            assert clm_payload["assessment_policy_version"] == "2.0.0"
            assert clm_payload["legacy_assessment"] is True
            assert clm_payload["assessment_has_unknown_provenance"] is True
            assert clm_payload["assessment_differs_from_stored"] is True
            assert clm_payload["assessment_explanation"]["confidence"] == 0.46

            assert _snapshot_db_rows(store) == before
        finally:
            store.close()

        # Reopen with auto_schema=False and confirm stored values stay untouched.
        reopened = ERKGStore(db_path, auto_schema=False)
        try:
            stored = reopened.get_claim(created.claim_id)
            assert stored is not None
            assert stored.confidence == 0.65
            assert stored.updated_at == created.updated_at
        finally:
            reopened.close()

    def test_recompute_preserves_hypothesis_ai_inferred_and_collection_failure(self, tmp_path):
        store = ERKGStore(tmp_path / "precedence.sqlite3")
        try:
            support.bootstrap(store)
            ent = support.entity(store, EntityType.DOMAIN, "hyp.example")

            hyp = store.add_hypothesis_claim(
                support.DEFAULT_INV,
                ent.entity_id,
                "HAS_ATTRIBUTE:lead",
                object_literal="unverified",
                confidence=0.35,
            )
            store._recompute_claim(hyp.claim_id)
            reloaded_hyp = store.get_claim(hyp.claim_id)
            assert reloaded_hyp is not None
            assert reloaded_hyp.status == EpistemicStatus.HYPOTHESIS
            assert reloaded_hyp.confidence == 0.35

            # AI_INFERRED-only hypothesis claim stays HYPOTHESIS with its stored confidence.
            ai_art = support.artifact(store, PROVENANCE_AI_INFERRED)
            store._write(
                """INSERT INTO claims
                   (claim_id, investigation_id, subject_id, predicate, object_id, object_literal,
                    status, confidence, independent_sources_json, first_seen, updated_at, direct)
                   VALUES (?,?,?,?,NULL,?,?,?,?,?,?,0)""",
                (
                    "clm_ai_only",
                    support.DEFAULT_INV,
                    ent.entity_id,
                    "HAS_ATTRIBUTE:ai_note",
                    '"guess"',
                    EpistemicStatus.HYPOTHESIS.value,
                    0.35,
                    '["AI_INFERRED"]',
                    utc_now(),
                    utc_now(),
                ),
            )
            store._write(
                """INSERT INTO claim_artifacts
                   (claim_id, artifact_id, source_tool, upstream_origin, snippet, direct)
                   VALUES (?,?,?,?,?,0)""",
                ("clm_ai_only", ai_art, PROVENANCE_AI_INFERRED, "", "synthesis"),
            )
            store._recompute_claim("clm_ai_only")
            ai_claim = store.get_claim("clm_ai_only")
            assert ai_claim is not None
            assert ai_claim.status == EpistemicStatus.HYPOTHESIS
            assert ai_claim.confidence == 0.35

            # Empty-source COLLECTION_FAILURE stays COLLECTION_FAILURE 0.0.
            store._write(
                """INSERT INTO claims
                   (claim_id, investigation_id, subject_id, predicate, object_id, object_literal,
                    status, confidence, independent_sources_json, first_seen, updated_at, direct)
                   VALUES (?,?,?,?,NULL,?,?,?,?,?,?,0)""",
                (
                    "clm_fail_empty",
                    support.DEFAULT_INV,
                    ent.entity_id,
                    "HAS_ATTRIBUTE:probe_status",
                    '"timeout"',
                    EpistemicStatus.COLLECTION_FAILURE.value,
                    0.0,
                    "[]",
                    utc_now(),
                    utc_now(),
                ),
            )
            store._recompute_claim("clm_fail_empty")
            fail_row = store._query_one(
                "SELECT status, confidence FROM claims WHERE claim_id='clm_fail_empty'"
            )
            assert fail_row is not None
            assert fail_row["status"] == EpistemicStatus.COLLECTION_FAILURE.value
            assert fail_row["confidence"] == 0.0
        finally:
            store.close()

    def test_aurora_service_reassess_case_and_dossier_explanations_non_mutating(self, tmp_path):
        seeded = seed_demo_case(tmp_path, overwrite=True)
        svc = InvestigationService(state_root=tmp_path / "investigations")
        assert seeded["target_id"] == DEMO_TARGET_ID
        store = svc.engine().open_store(DEMO_TARGET_ID)
        try:
            before = _snapshot_db_rows(store)
            res = svc.reassess_case(DEMO_TARGET_ID)
            assert res["status"] == "ok"
            assert res["read_only"] is True
            assert res["legacy_assessment"] is False
            assert res["legacy_assessment_count"] == 0
            assert res["stored_policy_version"] == "legacy/unknown"
            assert res["policy_version"] == "2.0.0"
            assert res["total_claims"] == 38

            dossier = reporting.build_dossier(store, DEMO_TARGET_ID)
            claims = [c for e in dossier["entities"] for c in e["claims"]]
            assert len(claims) == 38
            for claim in claims:
                assert claim["stored_policy_version"] == "legacy/unknown"
                assert claim["assessment_policy_version"] == "2.0.0"
                assert claim["legacy_assessment"] is False
                assert claim["assessment_has_unknown_provenance"] is False
                assert claim["assessment_differs_from_stored"] is False
                expl = claim["assessment_explanation"]
                assert expl["policy_version"] == "2.0.0"
                if claim["status"] == EpistemicStatus.CONTRADICTED.value:
                    assert expl["status"] == EpistemicStatus.CONTRADICTED.value
                    assert expl["confidence"] == 0.30
                    assert expl["contradicted"] is True
                elif claim["status"] == EpistemicStatus.HYPOTHESIS.value:
                    assert expl["status"] == EpistemicStatus.HYPOTHESIS.value

            assert _snapshot_db_rows(store) == before
        finally:
            store.close()

    def test_legacy_db_missing_upstream_origin_still_reassesses_safely(self, tmp_path):
        db_path = tmp_path / "no_upstream_col.sqlite3"
        conn = sqlite3.connect(str(db_path))
        conn.executescript(
            """
            CREATE TABLE investigations (target_id TEXT PRIMARY KEY);
            INSERT INTO investigations VALUES ('inv_old');
            CREATE TABLE claims (
                claim_id TEXT PRIMARY KEY,
                investigation_id TEXT NOT NULL,
                subject_id TEXT NOT NULL,
                predicate TEXT NOT NULL,
                object_id TEXT,
                object_literal TEXT,
                status TEXT NOT NULL,
                confidence REAL NOT NULL,
                independent_sources_json TEXT NOT NULL DEFAULT '[]',
                first_seen TEXT NOT NULL,
                updated_at TEXT NOT NULL,
                direct INTEGER NOT NULL DEFAULT 0
            );
            CREATE TABLE claim_artifacts (
                claim_id TEXT NOT NULL,
                artifact_id TEXT NOT NULL,
                source_tool TEXT NOT NULL,
                snippet TEXT NOT NULL DEFAULT '',
                direct INTEGER NOT NULL DEFAULT 1,
                PRIMARY KEY (claim_id, artifact_id, source_tool)
            );
            CREATE TABLE contradictions (
                contradiction_id TEXT PRIMARY KEY,
                claim_a TEXT NOT NULL,
                claim_b TEXT NOT NULL,
                resolved INTEGER NOT NULL DEFAULT 0,
                winning_claim_id TEXT
            );
            INSERT INTO claims VALUES (
                'c1', 'inv_old', 'e1', 'HAS_ATTRIBUTE:x', NULL, '"v"',
                'SINGLE_SOURCE_LEAD', 0.65, '["old_tool"]', '2026-01-01', '2026-01-01', 1
            );
            INSERT INTO claim_artifacts VALUES ('c1', 'a1', 'old_tool', 'legacy', 1);
            """
        )
        conn.commit()
        conn.close()

        store = ERKGStore(db_path, auto_schema=False)
        try:
            report = store.reassess_case("inv_old")
            assert report["total_claims"] == 1
            item = report["claims"][0]
            assert item["stored_confidence"] == 0.65
            assert item["reassessed_confidence"] == 0.46
            assert item["changed"] is True
            assert item["explanation"]["reliability_basis_by_origin"] == {
                "tool:old_tool": "unknown"
            }
            # Stored row unchanged.
            row = store._query_one("SELECT confidence, updated_at FROM claims WHERE claim_id='c1'")
            assert row["confidence"] == 0.65
            assert row["updated_at"] == "2026-01-01"
        finally:
            store.close()
