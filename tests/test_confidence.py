"""Deterministic epistemic scoring tests."""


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
    corroborated_confidence,
    is_satisfied,
    is_unverified,
    reliability_for_tool,
    reliability_for_tool_with_basis,
    single_source_confidence,
    status_rank,
)
from hub.models import ClaimSource, EpistemicStatus


def source(tool, reliability=None, artifact="art_x", direct=True, upstream_origin=""):
    if reliability is None:
        reliability = reliability_for_tool(tool)
    return ClaimSource(source_tool=tool, reliability=reliability,
                       artifact_id=artifact, direct=direct, upstream_origin=upstream_origin)


class TestSingleSource:
    def test_cap_is_065(self):
        assert single_source_confidence(1.0) == 0.65
        assert single_source_confidence(0.95) == 0.65

    def test_formula(self):
        assert single_source_confidence(0.85) == 0.61
        assert single_source_confidence(0.5) == 0.40

    def test_status(self):
        status, confidence = assess([source("holehe")])
        assert status == EpistemicStatus.SINGLE_SOURCE_LEAD
        assert confidence == 0.61

    def test_same_tool_twice_is_not_corroboration(self):
        two_same_tool = [source("holehe", artifact="a1"), source("holehe", artifact="a2")]
        status, confidence = assess(two_same_tool)
        assert status == EpistemicStatus.SINGLE_SOURCE_LEAD
        assert confidence == 0.61


class TestCorroboration:
    def test_otx_origins_count_once_and_preserve_citations(self):
        sources = [
            source("otx_lookup", 0.7, artifact="art_fallback"),
            source("mirror", 0.9, artifact="art_otx", upstream_origin="otx"),
            source("mirror", 0.8, artifact="art_alienvault", upstream_origin="alienvault"),
            source("mirror", 0.8, artifact="art_hostname", upstream_origin="otx.alienvault.com"),
            source("mirror", 0.8, artifact="art_legacy", upstream_origin=" Upstream:AlienVault_OTX "),
        ]
        original_citations = [citation.model_dump() for citation in sources]
        expected = (EpistemicStatus.SINGLE_SOURCE_LEAD, 0.64)

        assert assess(sources) == expected
        assert assess(sources[::-1]) == expected
        assert confidence_explanation(sources)["independent_sources"] == [
            "upstream:otx.alienvault.com"
        ]

        independent = source("crtsh_lookup", 0.6, artifact="art_crtsh")
        assert assess([*sources, independent])[0] == EpistemicStatus.CORROBORATED
        assert confidence_explanation([*sources, independent])["independent_sources"] == [
            "upstream:crt.sh", "upstream:otx.alienvault.com"
        ]
        assert [citation.model_dump() for citation in sources] == original_citations

    def test_two_independent_sources_floor_085(self):
        status, confidence = assess([source("holehe", 0.6), source("maigret", 0.6)])
        assert status in (EpistemicStatus.CORROBORATED, EpistemicStatus.CONFIRMED)
        assert confidence >= 0.85

    def test_high_reliability_confirmed(self):
        status, confidence = assess([source("nmap", 0.95), source("amass", 0.90, upstream_origin="crtsh")])
        assert status == EpistemicStatus.CONFIRMED
        assert confidence >= 0.90

    def test_non_direct_becomes_corroborated_not_confirmed(self):
        status, _ = assess([source("nmap", 0.95, direct=False),
                            source("amass", 0.90, direct=False, upstream_origin="crtsh")])
        assert status == EpistemicStatus.CORROBORATED

    def test_three_sources_raise_confidence(self):
        two = corroborated_confidence([source("a", 0.8), source("b", 0.8)])
        three = corroborated_confidence([source("a", 0.8), source("b", 0.8),
                                         source("c", 0.8)])
        assert three > two

    def test_cap_at_099(self):
        sources = [source(f"t{i}", 1.0) for i in range(20)]
        status, confidence = assess(sources)
        assert confidence <= 0.99
        assert status in (EpistemicStatus.CORROBORATED, EpistemicStatus.CONFIRMED)

    def test_seed_excluded_from_collector_corroboration(self):
        status_seed_only, conf_seed = assess([source("seed", 0.90)])
        assert status_seed_only == EpistemicStatus.SINGLE_SOURCE_LEAD
        assert conf_seed <= 0.65

        status_one_tool, conf_one = assess([source("seed", 0.90), source("sherlock", 0.70)])
        assert status_one_tool == EpistemicStatus.SINGLE_SOURCE_LEAD
        assert conf_one <= 0.65

        status_two_tools, conf_two = assess([
            source("seed", 0.90), source("sherlock", 0.70), source("maigret", 0.75)
        ])
        assert status_two_tools in (EpistemicStatus.CORROBORATED, EpistemicStatus.CONFIRMED)
        assert conf_two >= 0.85


class TestHypothesisAndFailure:
    def test_no_sources_is_hypothesis(self):
        status, confidence = assess([])
        assert status == EpistemicStatus.HYPOTHESIS
        assert confidence <= 0.40

    def test_hypothesis_confidence_clamped(self):
        _, confidence = assess([], hypothesis_confidence=0.9)
        assert confidence <= 0.40

    def test_contradicted(self):
        status, confidence = assess([source("holehe"), source("maigret")],
                                    contradicted=True)
        assert status == EpistemicStatus.CONTRADICTED
        assert confidence == CONTRADICTED_CONFIDENCE == 0.30


class TestHelpers:
    def test_reliability_seed(self):
        assert reliability_for_tool("seed") == SEED_RELIABILITY

    def test_reliability_known_tool(self):
        assert reliability_for_tool("holehe") == 0.85

    def test_reliability_unknown_tool(self):
        assert reliability_for_tool("unknown_tool_xyz") == 0.60

    def test_satisfied_and_unverified(self):
        assert is_satisfied(EpistemicStatus.CORROBORATED)
        assert is_satisfied(EpistemicStatus.CONFIRMED)
        assert not is_satisfied(EpistemicStatus.SINGLE_SOURCE_LEAD)
        assert is_unverified(EpistemicStatus.HYPOTHESIS)
        assert is_unverified(EpistemicStatus.SINGLE_SOURCE_LEAD)
        assert not is_unverified(EpistemicStatus.CONFIRMED)

    def test_status_rank_order(self):
        assert status_rank(EpistemicStatus.CONFIRMED) > status_rank(EpistemicStatus.CORROBORATED)
        assert status_rank(EpistemicStatus.CORROBORATED) > status_rank(EpistemicStatus.CONTRADICTED)

    def test_explanation_is_deterministic(self):
        a = confidence_explanation([source("holehe")])
        b = confidence_explanation([source("holehe")])
        assert a == b
        assert a["policy_version"] == ASSESSMENT_POLICY_VERSION == "2.0.0"
        assert LEGACY_ASSESSMENT_POLICY_VERSION == "1.0.0"
        assert (
            MIN_QUALIFYING_RELIABILITY,
            MIN_DIRECT_QUALIFYING_RELIABILITY,
            MIN_INDIRECT_QUALIFYING_RELIABILITY,
        ) == (0.40, 0.60, 0.80)
        assert a["rule"] == "single_source_cap_0.65"
        assert a["status"] == "SINGLE_SOURCE_LEAD"

    def test_reliability_with_basis_and_explanation_context(self):
        assert reliability_for_tool_with_basis("seed") == (SEED_RELIABILITY, "registry_default")
        assert reliability_for_tool_with_basis("holehe") == (0.85, "registry_default")
        assert reliability_for_tool_with_basis("bbot") == (0.78, "registry_default")
        assert reliability_for_tool_with_basis("nuclei") == (0.90, "registry_default")
        assert reliability_for_tool_with_basis("unknown_tool_xyz") == (0.60, "unknown")
        assert reliability_for_tool_with_basis("AI_INFERRED") == (0.60, "unknown")

        sources = [source("nmap", 0.95), source("amass", 0.90, upstream_origin="crtsh")]
        expl = confidence_explanation(sources, contradicted=True)
        detail = assess_detailed(sources, contradicted=True)
        assert expl == detail
        assert expl["status"] == EpistemicStatus.CONTRADICTED.value
        assert expl["confidence"] == CONTRADICTED_CONFIDENCE == 0.30
        assert expl["contradicted"] is True


def test_provider_aliases_and_unattributed_aggregators():
    for tool, labels in {
        "crtsh_lookup": ("crtsh", "crt_sh", "https://crt.sh/"),
        "urlscan_lookup": ("urlscan.io/", "URLSCAN", "https://URLSCAN.io./"),
        "wayback_cdx": ("wayback", "web.archive.org"),
        "virustotal_lookup": ("virustotal", "virustotal.com"),
        "shodan_lookup": ("shodan", "shodan.io"),
        "censys_lookup": ("censys", "censys.io"),
    }.items():
        direct = source(tool, 0.95, upstream_origin="arbitrary")
        for label in labels:
            pair = [direct, source("subfinder", 0.95, upstream_origin=label)]
            assert len(assess_detailed(pair)["qualifying_sources"]) == 1
            assert assess(pair[::-1])[0] == EpistemicStatus.SINGLE_SOURCE_LEAD
    for tool in ("theharvester", "subfinder", "amass", "bbot"):
        for name in ("", "unattributed", "unrecognized", "tool:other"):
            candidates = [source("urlscan_lookup"), source(tool, upstream_origin=name)]
            assert assess_detailed(candidates)["qualifying_sources"] == ["upstream:urlscan.io"]
    bbot_crt_pair = [source("crtsh_lookup"), source("bbot", upstream_origin="crt")]
    assert assess(bbot_crt_pair)[0] == EpistemicStatus.SINGLE_SOURCE_LEAD
    assert assess_detailed(bbot_crt_pair)["independent_sources"] == ["upstream:crt.sh"]
    assert len(assess_detailed([source("crtsh_lookup"), source("urlscan_lookup")])["qualifying_sources"]) == 2
