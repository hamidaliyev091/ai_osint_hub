"""Deterministic offline regression tests for v3.0.0a2 live-fire polish pass 3 (LF-15..LF-19)."""

from __future__ import annotations

import asyncio
import hashlib
import io
import json
import re

import httpx
from PIL import Image, ImageDraw

from hub.erkg.analytics import correlate_perceptual_hashes, correlate_visual_assets
from hub.erkg.graph import GraphView
from hub.erkg.ingestion import EvidenceIngestor
from hub.erkg.store import ERKGStore
from hub.intake import MultiClueIntake
from hub.investigation.engine import InvestigationEngine
from hub.investigation.pivot import PivotScorer
from hub.models import (
    EdgeType,
    EntityType,
    ErrorCode,
    ExecutionStatus,
    OperationalProfile,
    ScopeConfig,
    utc_now,
)
from hub.reporting import build_dossier, render_html, render_markdown
from hub.security import policy
from hub.service import InvestigationService
from hub.tools import capabilities, locator, visual_harvester
from hub.tools.builtin import darkweb_ahmia, repo_secrets
from hub.tools.parsers import ffuf_fuzz as ffuf_parser
from hub.tools.parsers import github_osint as github_parser
from hub.tools.runtime import RunContext, ToolRuntime
from tests import support

_REAL_ASYNC_CLIENT = httpx.AsyncClient


def _install_mock_httpx_client(monkeypatch, handler) -> None:
    def _factory(*args, **kwargs):
        kwargs.pop("transport", None)
        kwargs["transport"] = httpx.MockTransport(handler)
        return _REAL_ASYNC_CLIENT(*args, **kwargs)

    monkeypatch.setattr(httpx, "AsyncClient", _factory)


def _solid_or_pattern_png(kind: str = "a") -> bytes:
    img = Image.new("RGB", (64, 64), (240, 235, 210) if kind == "a" else (25, 45, 75))
    draw = ImageDraw.Draw(img)
    if kind == "a":
        draw.rectangle((0, 0, 32, 64), fill=(35, 70, 130))
        draw.ellipse((16, 16, 48, 48), fill=(190, 65, 30))
        draw.line((0, 0, 64, 64), fill=(250, 250, 250), width=3)
    else:
        draw.rectangle((10, 10, 54, 24), fill=(230, 180, 40))
        draw.polygon([(32, 26), (56, 58), (8, 58)], fill=(60, 175, 90))
    buf = io.BytesIO()
    img.save(buf, format="PNG")
    return buf.getvalue()


# ════════════════════════════════════════════════════════════════════════
# LF-15: Active-tool scope guardrails, 3rd-party host denylist, ffuf hygiene
# ════════════════════════════════════════════════════════════════════════


class TestLF15ActiveGuardrailsAndFfuf:
    def test_active_tools_require_explicit_scope_and_block_third_party_hosts(self):
        unscoped_deep = ScopeConfig(profile=OperationalProfile.DEEP, allow_active_recon=True)
        cases = [
            ("ffuf_fuzz", {"url": "https://example.com"}),
            ("nuclei_scan", {"target": "example.com"}),
            ("nmap", {"target": "example.com"}),
            ("whatweb", {"target": "example.com"}),
            ("photon_crawler", {"target": "example.com"}),
        ]
        for tool_id, params in cases:
            cap = capabilities.require_tool(tool_id)
            dec = policy.check_capability(cap, params, unscoped_deep)
            assert not dec.allowed, f"{tool_id} should require an explicit scope boundary"
            assert dec.error_code == ErrorCode.SCOPE_BLOCKED
            assert dec.rule_reason_code == "ACTIVE_SCOPE_BOUNDARY_REQUIRED"

        # Even with allow_entities (say person/handle or unrelated domain), 3rd-party
        # platform/CDN/avatar hosts are denied unless explicitly allowlisted.
        handle_scope = ScopeConfig(
            profile=OperationalProfile.DEEP,
            allow_active_recon=True,
            allow_entities=["username:hamiddaliyev"],
        )
        for third_party_url in (
            "https://avatars.githubusercontent.com/u/1645233?v=4",
            "https://www.gravatar.com/avatar/00000000000000000000000000000000?d=404",
            "https://github.com/hamid",
            "https://medium.com/@hamid",
        ):
            for tool_id, key in (
                ("ffuf_fuzz", "url"),
                ("nuclei_scan", "target"),
                ("whatweb", "target"),
                ("photon_crawler", "target"),
            ):
                dec = policy.check_capability(
                    capabilities.require_tool(tool_id), {key: third_party_url}, handle_scope
                )
                assert not dec.allowed, f"{tool_id} should block third-party host {third_party_url}"
                assert dec.error_code == ErrorCode.SCOPE_BLOCKED
                assert dec.rule_reason_code == "THIRD_PARTY_PLATFORM_BLOCKED"

        for third_party_dom in ("gmail.com", "github.com", "avatars.githubusercontent.com"):
            dec = policy.check_capability(
                capabilities.require_tool("nmap"), {"target": third_party_dom}, handle_scope
            )
            assert not dec.allowed
            assert dec.rule_reason_code == "THIRD_PARTY_PLATFORM_BLOCKED"

        # Explicit operator/RoE allowlisting of a target domain permits scanning it.
        explicit_scope = ScopeConfig(
            profile=OperationalProfile.DEEP,
            allow_active_recon=True,
            allow_domains=["medium.com"],
        )
        assert policy.check_capability(
            capabilities.require_tool("whatweb"), {"target": "medium.com"}, explicit_scope
        ).allowed

    def test_pivot_scorer_skips_active_scanners_on_unscoped_person_and_avatars(self, store_factory):
        store = store_factory()
        support.bootstrap(store, raw_input="Hamid, handle hamiddaliyev")
        person = support.entity(
            store, EntityType.PERSON, "Hamid",
            metadata={"provenance": "USER_PROVIDED_SEED"},
        )
        handle = support.entity(
            store, EntityType.USERNAME, "hamiddaliyev",
            metadata={"provenance": "USER_PROVIDED_SEED"},
        )
        avatar_gh = support.entity(
            store, EntityType.URL, "https://avatars.githubusercontent.com/u/1645233?v=4",
            metadata={"media_asset": True, "source_label": "github_avatar"},
        )
        avatar_grav = support.entity(
            store, EntityType.URL, "https://gravatar.com/avatar/abcdef0123456789abcdef0123456789?d=404",
            metadata={"media_asset": True, "source_label": "gravatar_avatar"},
        )
        gh_domain = support.entity(store, EntityType.DOMAIN, "github.com")
        support.set_seeds(store, [person.entity_id, handle.entity_id])
        graph = GraphView(store, support.DEFAULT_INV, [person.entity_id, handle.entity_id])

        scope = ScopeConfig(profile=OperationalProfile.DEEP, allow_active_recon=True)
        ranking = PivotScorer(min_threshold=0.0, top_k=25).rank(
            graph,
            [],
            allowed_tool_ids=["ffuf_fuzz", "nuclei_scan", "nmap", "whatweb", "photon_crawler", "maigret"],
            profile=OperationalProfile.DEEP,
            scope=scope,
        )
        scheduled_tools = {c.tool_id for c in ranking.all_candidates}
        assert "ffuf_fuzz" not in scheduled_tools
        assert "nuclei_scan" not in scheduled_tools
        assert "nmap" not in scheduled_tools
        assert "whatweb" not in scheduled_tools
        assert "photon_crawler" not in scheduled_tools
        assert not any(
            c.entity_id in {avatar_gh.entity_id, avatar_grav.entity_id, gh_domain.entity_id}
            and c.tool_id in {"ffuf_fuzz", "nuclei_scan", "nmap", "whatweb", "photon_crawler"}
            for c in ranking.all_candidates
        )

    def test_ffuf_url_normalization_ac_flag_runtime_guard_and_wildcard_collapse(self, tmp_path, monkeypatch):
        # 1. URL sanitization & static media rejection
        clean_app, reason_app = capabilities.prepare_ffuf_url("https://example.com/app?v=4#frag")
        assert clean_app == "https://example.com/app/FUZZ" and reason_app == ""
        clean_file, _ = capabilities.prepare_ffuf_url("https://example.com/admin/index.html?token=1")
        assert clean_file == "https://example.com/admin/FUZZ"
        for bad_url in (
            "https://example.com/logo.png",
            "https://avatars.githubusercontent.com/u/1645233?v=4",
            "https://gravatar.com/avatar/abc123?d=404",
        ):
            prepared, why = capabilities.prepare_ffuf_url(bad_url)
            assert prepared is None and why

        # 2. -ac auto-calibration flag in argv + runtime rejects avatar/static URLs pre-spawn
        ffuf_cap = capabilities.require_tool("ffuf_fuzz")
        argv = capabilities.build_argv(ffuf_cap, {"url": "https://example.com/FUZZ"})
        assert "-ac" in argv

        spawn_calls: list[list[str]] = []

        async def _fake_spawn(argv, *, cwd, env, flags):
            spawn_calls.append(list(argv))
            raise AssertionError("ffuf must not spawn on static image/avatar endpoints")

        monkeypatch.setattr("hub.tools.runtime._spawn_process", _fake_spawn)
        monkeypatch.setattr(
            locator,
            "resolve_tool",
            lambda tool_id, binary: locator.ResolvedTool(
                tool_id=tool_id, available=True, source="path", argv_prefix=(binary,)
            ),
        )

        async def _run_rejected():
            rt = ToolRuntime(scratch_root=tmp_path / "scratch")
            try:
                ctx = RunContext(
                    investigation_id="inv-ffuf",
                    entity_id="url:avatar",
                    scope=ScopeConfig(
                        profile=OperationalProfile.DEEP,
                        allow_active_recon=True,
                        allow_domains=["example.com"],
                    ),
                )
                return await rt.run(ffuf_cap, {"url": "https://example.com/avatar/pic.jpg?v=4"}, ctx)
            finally:
                await rt.aclose()

        res = asyncio.run(_run_rejected())
        assert res.status == ExecutionStatus.ERROR
        assert res.error_code == ErrorCode.SCOPE_BLOCKED
        assert spawn_calls == []

        # 3. Parser wildcard/soft-200 collapse: >= 8 identical (status, length) hits suppressed,
        # while distinct genuine unique-length endpoints are retained in entities and relations.
        fake_paths = [".env", ".git/config", "wp-admin", "backup.zip", "phpinfo.php", "server-status", "admin.bak", "config.yml", "robots.txt"]
        results = [
            {
                "input": {"FUZZ": p},
                "status": 200,
                "length": 20581,
                "url": f"https://example.com/{p}",
            }
            for p in fake_paths
        ]
        results.extend([
            {
                "input": {"FUZZ": "real-portal"},
                "status": 200,
                "length": 4123,
                "url": "https://example.com/real-portal",
            },
            {
                "input": {"FUZZ": "internal-metrics"},
                "status": 403,
                "length": 512,
                "url": "https://example.com/internal-metrics",
            },
        ])
        parsed = ffuf_parser.parse(json.dumps({"results": results}), "https://example.com")
        assert [e.value for e in parsed.entities] == [
            "https://example.com/real-portal",
            "https://example.com/internal-metrics",
        ]
        assert [r.subject_value for r in parsed.relations] == [
            "https://example.com/real-portal",
            "https://example.com/internal-metrics",
        ]
        assert any("wildcard" in w.lower() and "20581" in w for w in parsed.warnings)


# ════════════════════════════════════════════════════════════════════════
# LF-16: Prevent Self-Duplicate Visual Registration & False 100% Alerts
# ════════════════════════════════════════════════════════════════════════


class TestLF16VisualDeduplication:
    def test_harvested_avatars_registered_once_and_no_self_match_alerts(self, tmp_path, tmp_hub_home, monkeypatch):
        png_gh = _solid_or_pattern_png("a")
        png_grav = _solid_or_pattern_png("b")
        gh_url = "https://avatars.githubusercontent.com/u/1645233?v=4"
        grav_md5 = "0123456789abcdef0123456789abcdef"

        def _handler(request: httpx.Request) -> httpx.Response:
            u = str(request.url)
            if "avatars.githubusercontent.com" in u:
                return httpx.Response(200, content=png_gh, headers={"content-type": "image/png"})
            if "gravatar.com" in u:
                return httpx.Response(200, content=png_grav, headers={"content-type": "image/png"})
            return httpx.Response(404)

        monkeypatch.setattr(visual_harvester, "assert_safe_host", lambda host: (True, "public"))
        monkeypatch.setattr(visual_harvester._http, "resolve_safe_ips", lambda host: (True, ["93.184.216.34"], "public"))
        _install_mock_httpx_client(monkeypatch, _handler)

        service = InvestigationService(
            engine_factory=lambda: InvestigationEngine(
                health_probe=lambda cap: False,
                state_root=tmp_hub_home / "investigations",
            )
        )
        created = service.create("hamiddaliyev", overrides={"target_id": "lf16_case"})
        tid = created["target_id"]
        media_dir = service.engine().paths(tid).media

        store = service._open_store(tid)
        try:
            saved_gh = asyncio.run(
                visual_harvester.harvest_from_tool_output(
                    store,
                    tid,
                    media_dir,
                    tool_id="github_osint",
                    stdout=json.dumps({"user": {"login": "hamiddaliyev", "avatar_url": gh_url}}),
                )
            )
            saved_grav = asyncio.run(
                visual_harvester.harvest_from_tool_output(
                    store,
                    tid,
                    media_dir,
                    tool_id="gravatar_lookup",
                    stdout=json.dumps({"md5": grav_md5, "exists": True, "email": "h@example.com"}),
                )
            )
            assert len(saved_gh) == 1 and len(saved_grav) == 1

            # Also simulate a legacy companion HASH entity referencing "media/<filename>"
            # on top of the clean URL asset to verify legacy DB deduplication too.
            gh_file = saved_gh[0]["filename"]
            gh_sha = saved_gh[0]["sha256"]
            gh_hash_ent = store.get_entity_by_value(tid, EntityType.HASH, gh_sha)
            assert gh_hash_ent is not None
            with store.transaction():
                store.merge_entity_metadata(gh_hash_ent.entity_id, {"media_file": f"media/{gh_file}"})
        finally:
            store.close()

        vis = service.visuals(tid)
        assert vis["count"] == 2
        filenames = [it["filename"] for it in vis["items"]]
        assert len(filenames) == len(set(filenames)) == 2
        assert all(not fn.startswith("media/") for fn in filenames)
        assert vis["clusters"] == []
        assert vis["erkg_hash_clusters"] == []
        assert vis["visual_correlations"] == []

        ov = service.overview(tid)
        assert ov["counts"]["visuals"] == 2
        assert not any(a["kind"] == "visual_match" for a in ov["alerts"])

        store = service._open_store(tid)
        try:
            dossier = build_dossier(store, tid)
            assert dossier["summary"]["visual_asset_count"] == 2
            assert len(dossier["visual_assets"]) == 2
            assert dossier["visual_correlations"] == []
            graph = GraphView(store, tid, store.get_investigation(tid).seed_entity_ids)
            assert correlate_visual_assets(graph) == []
            assert correlate_perceptual_hashes(graph) == []
        finally:
            store.close()

    def test_legitimate_cross_platform_match_still_alerts(self, tmp_hub_home, monkeypatch):
        png_bytes = _solid_or_pattern_png("a")
        gh_url = "https://avatars.githubusercontent.com/u/99999?v=4"
        grav_md5 = "fedcba9876543210fedcba9876543210"

        def _handler(request: httpx.Request) -> httpx.Response:
            return httpx.Response(200, content=png_bytes, headers={"content-type": "image/png"})

        monkeypatch.setattr(visual_harvester, "assert_safe_host", lambda host: (True, "public"))
        monkeypatch.setattr(visual_harvester._http, "resolve_safe_ips", lambda host: (True, ["93.184.216.34"], "public"))
        _install_mock_httpx_client(monkeypatch, _handler)

        service = InvestigationService(
            engine_factory=lambda: InvestigationEngine(
                health_probe=lambda cap: False,
                state_root=tmp_hub_home / "investigations",
            )
        )
        created = service.create("alice_cross", overrides={"target_id": "lf16_match"})
        tid = created["target_id"]
        media_dir = service.engine().paths(tid).media

        store = service._open_store(tid)
        try:
            asyncio.run(
                visual_harvester.harvest_from_tool_output(
                    store,
                    tid,
                    media_dir,
                    tool_id="github_osint",
                    stdout=json.dumps({"user": {"login": "alice_cross", "avatar_url": gh_url}}),
                )
            )
            asyncio.run(
                visual_harvester.harvest_from_tool_output(
                    store,
                    tid,
                    media_dir,
                    tool_id="gravatar_lookup",
                    stdout=json.dumps({"md5": grav_md5, "exists": True, "email": "alice@example.com"}),
                )
            )
        finally:
            store.close()

        vis = service.visuals(tid)
        assert vis["count"] == 2
        assert len(vis["clusters"]) == 1
        assert len(vis["visual_correlations"]) == 1
        ov = service.overview(tid)
        assert any(a["kind"] == "visual_match" for a in ov["alerts"])


# ════════════════════════════════════════════════════════════════════════
# LF-17: Stop Auto-Deriving Generic First Names & Guard GitHub Person Merge
# ════════════════════════════════════════════════════════════════════════


class TestLF17IntakeAndPersonDisambiguation:
    def test_first_name_not_synthesized_as_username(self):
        intake = MultiClueIntake()

        # Structured name + explicit username: never synthesize bare "hamid".
        clues = intake.extract("", {"name": "Hamid", "usernames": ["hamiddaliyev"]})
        assert {c.value.lower() for c in clues if c.entity_type == EntityType.USERNAME} == {"hamiddaliyev"}
        drafts = intake.hypothesis_drafts("", {"name": "Hamid", "usernames": ["hamiddaliyev"]})
        assert "hamid" not in {d.value.lower() for d in drafts if d.entity_type == EntityType.USERNAME}

        # Structured name + email: never synthesize bare "hamid".
        drafts_email = intake.hypothesis_drafts("", {"name": "Hamid", "emails": ["hamiddaliyev@gmail.com"]})
        assert "hamid" not in {d.value.lower() for d in drafts_email if d.entity_type == EntityType.USERNAME}

        # Single short first name alone: never synthesize bare "hamid".
        clues_solo = intake.extract("Hamid", {"name": "Hamid"})
        assert not any(c.entity_type == EntityType.USERNAME for c in clues_solo)
        drafts_solo = intake.hypothesis_drafts("", {"name": "Hamid"})
        assert "hamid" not in {d.value.lower() for d in drafts_solo if d.entity_type == EntityType.USERNAME}

    def test_uncorroborated_conflicting_github_profile_does_not_merge_onto_seed_person(self, tmp_path):
        store = ERKGStore(tmp_path / "lf17.sqlite3")
        try:
            support.bootstrap(store, "lf17_inv", raw_input="Hamid, handle hamiddaliyev, Baku")
            seed_art = support.artifact(store, "seed", suffix="0", investigation_id="lf17_inv")
            seed_person = support.entity(
                store,
                EntityType.PERSON,
                "Hamid",
                investigation_id="lf17_inv",
                artifact_id=seed_art,
                metadata={"provenance": "USER_PROVIDED_SEED"},
            )
            seed_user = support.entity(
                store,
                EntityType.USERNAME,
                "hamiddaliyev",
                investigation_id="lf17_inv",
                artifact_id=seed_art,
                metadata={"provenance": "USER_PROVIDED_SEED"},
            )
            seed_loc = support.entity(
                store,
                EntityType.LOCATION,
                "Baku",
                investigation_id="lf17_inv",
                artifact_id=seed_art,
                metadata={"provenance": "USER_PROVIDED_SEED"},
            )
            store.upsert_claim(
                "lf17_inv", seed_person.entity_id, EdgeType.HAS_USERNAME.value,
                object_id=seed_user.entity_id, artifact_id=seed_art, source_tool="seed",
                timestamp=utc_now(), direct=True,
            )
            store.upsert_claim(
                "lf17_inv", seed_person.entity_id, EdgeType.LOCATED_IN.value,
                object_id=seed_loc.entity_id, artifact_id=seed_art, source_tool="seed",
                timestamp=utc_now(), direct=True,
            )
            support.set_seeds(store, [seed_person.entity_id, seed_user.entity_id], investigation_id="lf17_inv")

            # Uncorroborated Munich "hamid" GitHub profile must NOT attach Munich/org/repos onto seed "Hamid".
            gh_wrong_stdout = json.dumps({
                "query": {"username": "hamid", "email": ""},
                "user": {
                    "login": "hamid",
                    "name": "Hamid",
                    "company": "Munich Tech GmbH",
                    "location": "Munich, Germany",
                    "html_url": "https://github.com/hamid",
                    "public_repos": 22,
                },
                "users": [{
                    "login": "hamid",
                    "name": "Hamid",
                    "company": "Munich Tech GmbH",
                    "location": "Munich, Germany",
                    "html_url": "https://github.com/hamid",
                    "public_repos": 22,
                }],
                "repos": [{"full_name": "hamid/laravel", "html_url": "https://github.com/hamid/laravel", "language": "PHP"}],
                "emails": [{"email": "munich.dev@example.de", "source": "github:events_commits"}],
            })
            art_wrong = support.artifact(store, "github_osint", suffix="wrong", investigation_id="lf17_inv")
            parsed_wrong = github_parser.parse(gh_wrong_stdout, "hamid")
            ingest_wrong = EvidenceIngestor(store).ingest(
                "lf17_inv",
                parsed_wrong,
                artifact_id=art_wrong,
                tool_id="github_osint",
                accepted_types=[EntityType.PERSON, EntityType.USERNAME, EntityType.REPOSITORY],
                timestamp=utc_now(),
            )
            assert any("Disambiguated" in w for w in ingest_wrong.warnings)

            persons = store.list_entities("lf17_inv", types=[EntityType.PERSON])
            assert len(persons) == 2
            assert any("github:hamid" in p.canonical_value for p in persons)
            seed_claims = store.list_claims("lf17_inv", subject_id=seed_person.entity_id)
            seed_obj_vals = {
                store.get_entity(c.object_id).canonical_value
                for c in seed_claims
                if c.object_id and store.get_entity(c.object_id) is not None
            }
            assert "munich, germany" not in seed_obj_vals
            assert "munich tech gmbh" not in seed_obj_vals
            assert "hamid/laravel" not in seed_obj_vals
            assert "munich.dev@example.de" not in seed_obj_vals

            # Corroborated profile matching seed username `hamiddaliyev` DOES merge onto seed_person.
            gh_right_stdout = json.dumps({
                "query": {"username": "hamiddaliyev", "email": ""},
                "user": {
                    "login": "hamiddaliyev",
                    "name": "Hamid",
                    "company": "Baku Security Lab",
                    "location": "Baku",
                    "html_url": "https://github.com/hamiddaliyev",
                    "public_repos": 1,
                },
                "users": [{
                    "login": "hamiddaliyev",
                    "name": "Hamid",
                    "company": "Baku Security Lab",
                    "location": "Baku",
                    "html_url": "https://github.com/hamiddaliyev",
                    "public_repos": 1,
                }],
                "repos": [{"full_name": "hamiddaliyev/ai_osint_hub", "html_url": "https://github.com/hamiddaliyev/ai_osint_hub"}],
                "emails": [],
            })
            art_right = support.artifact(store, "github_osint", suffix="right", investigation_id="lf17_inv")
            parsed_right = github_parser.parse(gh_right_stdout, "hamiddaliyev")
            EvidenceIngestor(store).ingest(
                "lf17_inv",
                parsed_right,
                artifact_id=art_right,
                tool_id="github_osint",
                accepted_types=[EntityType.PERSON, EntityType.USERNAME, EntityType.REPOSITORY],
                timestamp=utc_now(),
            )
            seed_claims_after = store.list_claims("lf17_inv", subject_id=seed_person.entity_id)
            seed_obj_after = {
                store.get_entity(c.object_id).canonical_value
                for c in seed_claims_after
                if c.object_id and store.get_entity(c.object_id) is not None
            }
            assert "hamiddaliyev/ai_osint_hub" in seed_obj_after
            assert "baku security lab" in seed_obj_after
        finally:
            store.close()


# ════════════════════════════════════════════════════════════════════════
# LF-18: Canonical Repository URLs & Restrict repo_secrets Targets
# ════════════════════════════════════════════════════════════════════════


class TestLF18RepoUrlsAndRepoSecrets:
    def test_github_parser_and_overview_build_canonical_repo_urls(self, tmp_hub_home):
        gh_json = json.dumps({
            "query": {"username": "hamid", "email": ""},
            "user": {"login": "hamid", "name": "Hamid", "html_url": "https://github.com/hamid"},
            "repos": [
                {"full_name": "hamid/laravel", "language": "PHP"},  # no html_url provided
            ],
        })
        parsed = github_parser.parse(gh_json, "hamid")
        repo_ent = next(e for e in parsed.entities if e.type is EntityType.REPOSITORY)
        assert repo_ent.metadata["url"] == "https://github.com/hamid/laravel"
        assert repo_ent.attributes["url"] == "https://github.com/hamid/laravel"

        service = InvestigationService(
            engine_factory=lambda: InvestigationEngine(
                health_probe=lambda cap: False,
                state_root=tmp_hub_home / "investigations",
            )
        )
        created = service.create("hamid", overrides={"target_id": "lf18_repos"})
        tid = created["target_id"]
        store = service._open_store(tid)
        try:
            # Simulate legacy REPOSITORY nodes without metadata["url"]: bare slug + prefixed gitlab.
            support.entity(store, EntityType.REPOSITORY, "hamid/laravel", investigation_id=tid)
            support.entity(store, EntityType.REPOSITORY, "gitlab.com/org/proj", investigation_id=tid)
        finally:
            store.close()

        ov = service.overview(tid)
        by_name = {r["canonical_value"]: r["url"] for r in ov["repos"]}
        assert by_name["hamid/laravel"] == "https://github.com/hamid/laravel"
        assert by_name["gitlab.com/org/proj"] == "https://gitlab.com/org/proj"

    def test_repo_secrets_restricted_to_repository_and_rejects_avatar_urls(self, store_factory):
        cap = capabilities.require_tool("repo_secrets")
        assert cap.accepted_entity_types == [EntityType.REPOSITORY]

        store = store_factory()
        support.bootstrap(store, raw_input="hamiddaliyev")
        avatar_url = support.entity(
            store, EntityType.URL, "https://avatars.githubusercontent.com/u/1645233?v=4",
        )
        repo_ent = support.entity(store, EntityType.REPOSITORY, "acme/webapp")
        graph = GraphView(store, support.DEFAULT_INV, [avatar_url.entity_id, repo_ent.entity_id])

        ranking = PivotScorer(min_threshold=0.0, top_k=10).rank(
            graph, [], allowed_tool_ids=["repo_secrets"]
        )
        assert all(c.entity_id == repo_ent.entity_id for c in ranking.all_candidates)
        assert not any(c.entity_id == avatar_url.entity_id for c in ranking.all_candidates)

        for bad_target in (
            "https://avatars.githubusercontent.com/u/1645233?v=4",
            "https://gravatar.com/avatar/0123456789abcdef?d=404",
            "https://example.com/static/logo.png",
            "https://example.com/about",
            "https://github.com/settings",
        ):
            out = asyncio.run(repo_secrets.collect({"target": bad_target}, scope=ScopeConfig()))
            assert out.exit_code != 0
            assert out.error_code == ErrorCode.SPAWN_ERROR

        assert len(repo_secrets._repo_candidate_urls("acme/webapp")) == 3
        assert len(repo_secrets._repo_candidate_urls("github.com/acme/webapp")) == 3
        assert len(repo_secrets._repo_candidate_urls("https://github.com/acme/webapp")) == 3
        assert repo_secrets._repo_candidate_urls("https://gitlab.com/acme/webapp") == [
            "https://gitlab.com/acme/webapp"
        ]


# ════════════════════════════════════════════════════════════════════════
# LF-19: darkweb_ahmia NETWORK_ERROR & Sequential Dossier Section Numbering
# ════════════════════════════════════════════════════════════════════════


class TestLF19AhmiaNetworkErrorAndSequentialDossier:
    def test_darkweb_ahmia_maps_upstream_http_and_connect_errors_to_network_error(self, monkeypatch):
        for status in (500, 502, 503, 504):
            async def _status_handler(request: httpx.Request, code: int = status) -> httpx.Response:
                return httpx.Response(code, text="Gateway Timeout")

            _install_mock_httpx_client(monkeypatch, _status_handler)
            res = asyncio.run(
                darkweb_ahmia.collect({"domain": "example.com"}, timeout_sec=5, scope=ScopeConfig())
            )
            assert res.error_code == ErrorCode.NETWORK_ERROR, f"HTTP {status} should map to NETWORK_ERROR"
            assert res.error_code != ErrorCode.SPAWN_ERROR

        # Retry endpoint 504 also maps to NETWORK_ERROR.
        async def _retry_504_handler(request: httpx.Request) -> httpx.Response:
            if request.url.path == "/search/" and not request.url.params.get("tok"):
                return httpx.Response(302, headers={"location": "/"})
            if request.url.path == "/":
                return httpx.Response(
                    200,
                    text='<form><input type="hidden" name="tok" value="abc"></form>',
                )
            return httpx.Response(504, text="Gateway Timeout")

        _install_mock_httpx_client(monkeypatch, _retry_504_handler)
        res_retry = asyncio.run(
            darkweb_ahmia.collect({"domain": "example.com"}, timeout_sec=5, scope=ScopeConfig())
        )
        assert res_retry.error_code == ErrorCode.NETWORK_ERROR

        # ConnectError maps to NETWORK_ERROR while timeout stays TIMEOUT.
        async def _connect_err_handler(request: httpx.Request) -> httpx.Response:
            raise httpx.ConnectError("connection reset", request=request)

        _install_mock_httpx_client(monkeypatch, _connect_err_handler)
        res_conn = asyncio.run(
            darkweb_ahmia.collect({"domain": "example.com"}, timeout_sec=5, scope=ScopeConfig())
        )
        assert res_conn.error_code == ErrorCode.NETWORK_ERROR

        async def _timeout_handler(request: httpx.Request) -> httpx.Response:
            raise httpx.ReadTimeout("timed out", request=request)

        _install_mock_httpx_client(monkeypatch, _timeout_handler)
        res_to = asyncio.run(
            darkweb_ahmia.collect({"domain": "example.com"}, timeout_sec=5, scope=ScopeConfig())
        )
        assert res_to.error_code == ErrorCode.TIMEOUT

    def test_dossier_sections_are_numbered_sequentially_without_gaps(self, tmp_path):
        store = ERKGStore(tmp_path / "lf19_dossier.sqlite3")
        try:
            support.bootstrap(store, "lf19_inv", raw_input="example.org")
            base_dossier = build_dossier(store, "lf19_inv", generated_at="2026-12-08T00:00:00Z")
        finally:
            store.close()

        def _check_seq(dossier: dict, expected_count: int) -> tuple[str, str]:
            md = render_markdown(dossier)
            html = render_html(dossier)
            md_nums = [int(n) for n in re.findall(r"^## (\d+)\. ", md, flags=re.MULTILINE)]
            html_nums = [int(n) for n in re.findall(r"<h2>(\d+)\. ", html)]
            expected = list(range(1, expected_count + 1))
            assert md_nums == expected, f"Markdown section numbers skipped: {md_nums}"
            assert html_nums == expected, f"HTML section numbers skipped: {html_nums}"
            return md, html

        # Case 1: only base sections 1..7
        _check_seq(base_dossier, 7)

        # Case 2: only visual_assets populated (no AI insights, no vulnerabilities, no correlated) -> 1..8
        vis_only = dict(base_dossier)
        vis_only["visual_assets"] = [
            {
                "entity_id": "url:vis1",
                "filename": "avatar.png",
                "sha256": hashlib.sha256(b"x").hexdigest(),
                "phash": "0000000000000000",
                "has_gps": False,
                "ocr_text": "",
                "injection_detected": False,
                "artifact_ids": ["art_1"],
            }
        ]
        md_vis, html_vis = _check_seq(vis_only, 8)
        assert "## 8. Visual Forensics & Image Correlation" in md_vis
        assert "<h2>8. Visual Forensics &amp; Image Correlation</h2>" in html_vis

        # Case 3: AI insights + visual_assets + correlated_findings (no vulnerabilities) -> 1..10
        mixed = dict(vis_only)
        mixed["ai_insights"] = [
            {
                "provider": "openai",
                "model": "gpt-4o-mini",
                "kind": "reflection",
                "iteration": 1,
                "summary": "Summary",
                "epistemic_provenance": "AI_INFERRED",
                "cited_artifact_ids": [],
                "created_at": "2026-12-08T00:00:00Z",
            }
        ]
        mixed["correlated_findings"] = [
            {
                "rule_id": "exposed_sensitive_endpoint",
                "title": "Exposed endpoint",
                "severity": "medium",
                "risk_score": 5.0,
                "epistemic_status": "SINGLE_SOURCE_LEAD",
                "evidence_summary": "test",
                "cited_artifact_ids": ["art_1"],
            }
        ]
        md_mix, html_mix = _check_seq(mixed, 10)
        assert "## 9. Visual Forensics & Image Correlation" in md_mix
        assert "## 10. Correlated Attack-Path Findings" in md_mix
        assert "<h2>10. Correlated Attack-Path Findings</h2>" in html_mix

        # Case 4: all 4 optional sections present -> 1..11
        full = dict(mixed)
        full["vulnerabilities"] = [
            {
                "value": "CVE-2025-0001",
                "severity": "high",
                "status": "SINGLE_SOURCE_LEAD",
                "affected_targets": ["example.org"],
                "artifact_ids": ["art_1"],
            }
        ]
        _check_seq(full, 11)
