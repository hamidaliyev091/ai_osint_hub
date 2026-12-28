"""Regression suite for all 9 v3.0-alpha.2 live-fire polish fixes."""

from __future__ import annotations

import asyncio
import io
import json
import zipfile
import xml.etree.ElementTree as ET
from pathlib import Path
from typing import Any

import pytest
from fastapi.testclient import TestClient
from pypdf import PdfReader

import hub
from ee.reporting.branding import BrandingConfig, extract_deliverable_sections
from hub import cli
from hub.bundle import export_case_bundle, verify_case_bundle
from hub.erkg.graph import GraphView
from hub.erkg.ingestion import EvidenceIngestor
from hub.investigation.engine import EngineError, InvestigationEngine
from hub.investigation.pivot import PivotScorer
from hub.models import (
    EntityType,
    ErrorCode,
    ExecutionMode,
    ExecutionStatus,
    OperationalProfile,
    ParameterSpec,
    RoEEnvelope,
    ScopeConfig,
    TimeWindow,
)
from hub.reporting import DOSSIER_VERSION, build_dossier, render_html, render_markdown
from hub.security import policy, roe as roe_mod, signing
from hub.tools import capabilities
from hub.tools.base import EntityCandidate, ParseOutput, RelationCandidate
from hub.web import WORKBENCH_HTML, create_app
from tests.mock_tools import MockRunner, empty_output, make_capability, parse_mock


def _scanme_roe(priv_pem: bytes, **overrides: Any) -> RoEEnvelope:
    base: dict[str, Any] = {
        "roe_id": "roe-scanme-livefire-001",
        "client_name": "Nmap Live-Fire Test",
        "engagement_id": "eng-scanme-01",
        "sow_reference_sha256": "b" * 64,
        "approved_by": "Principal Security Lead",
        "issued_at": "2026-01-01T00:00:00Z",
        "valid_from": "2026-01-01T00:00:00Z",
        "valid_until": "2030-12-31T23:59:59Z",
        "maintenance_windows_utc": [
            TimeWindow(days_of_week=[0, 1, 2, 3, 4, 5, 6], start_hhmm="00:00", end_hhmm="23:59"),
        ],
        "profile_cap": OperationalProfile.DEEP,
        "allow_domains": ["scanme.nmap.org"],
        "deny_domains": [],
        "allow_ips": [],
        "allow_cidrs": [],
        "deny_cidrs": [],
        "allow_asns": [],
        "deny_urls": [],
        "allow_authorized_tools": True,
        "allow_intrusive": False,
    }
    base.update(overrides)
    return roe_mod.sign_roe(RoEEnvelope(**base), priv_pem)


# ════════════════════════════════════════════════════════════════════════
# P0 #1 — Parent-Domain RoE Scope Drift
# ════════════════════════════════════════════════════════════════════════

class TestParentDomainRoEScopeDrift:
    def test_passive_subdomain_enumerators_respect_allow_domains_and_roe(self, monkeypatch):
        priv_pem, pub_b64, _kid = signing.generate_keypair()
        monkeypatch.setenv(roe_mod.ROE_TRUSTED_PUBKEY_ENV, pub_b64)
        roe = _scanme_roe(priv_pem)
        roe_scope = ScopeConfig(profile=OperationalProfile.STANDARD, roe=roe)
        plain_scope = ScopeConfig(profile=OperationalProfile.STANDARD, allow_domains=["scanme.nmap.org"])

        passive_host_tools = [
            ("subfinder", {"domain": "nmap.org"}, {"domain": "scanme.nmap.org"}),
            ("amass", {"domain": "nmap.org"}, {"domain": "scanme.nmap.org"}),
            ("crtsh_lookup", {"domain": "nmap.org"}, {"domain": "scanme.nmap.org"}),
            ("theharvester", {"domain": "nmap.org"}, {"domain": "scanme.nmap.org"}),
            ("dns_lookup", {"target": "nmap.org"}, {"target": "scanme.nmap.org"}),
            ("dns_lookup", {"target": "other.nmap.org"}, {"target": "api.scanme.nmap.org"}),
        ]
        for tool_id, blocked_params, allowed_params in passive_host_tools:
            cap = capabilities.require_tool(tool_id)
            for sc in (plain_scope, roe_scope):
                deny_dec = policy.check_capability(cap, blocked_params, sc)
                assert deny_dec.allowed is False, f"{tool_id} unexpectedly allowed {blocked_params}"
                assert deny_dec.error_code == ErrorCode.SCOPE_BLOCKED
                if sc is roe_scope:
                    assert deny_dec.rule_reason_code == "ROE_SCOPE_BLOCKED"

                allow_dec = policy.check_capability(cap, allowed_params, sc)
                assert allow_dec.allowed is True, f"{tool_id} blocked in-scope {allowed_params}: {allow_dec.reason}"

        # Resolved public IP of scanme.nmap.org works via internal resolved_domain_ips,
        # while unverified external IPs and private IPs remain denied.
        shodan_cap = capabilities.require_tool("shodan_lookup")
        assert policy.check_capability(shodan_cap, {"target": "45.33.32.156"}, roe_scope).allowed is False
        assert policy.check_capability(
            shodan_cap,
            {"target": "45.33.32.156"},
            roe_scope,
            resolved_domain_ips=("45.33.32.156",),
        ).allowed is True
        assert policy.check_capability(
            shodan_cap,
            {"target": "1.2.3.4"},
            roe_scope,
            resolved_domain_ips=("45.33.32.156",),
        ).allowed is False
        assert policy.check_capability(
            shodan_cap,
            {"target": "10.0.0.5"},
            roe_scope,
            resolved_domain_ips=("10.0.0.5", "45.33.32.156"),
        ).allowed is False

        # deny_cidrs and deny_domains strictly override resolved_domain_ips & allow_domains.
        deny_cidr_outer = ScopeConfig(
            profile=OperationalProfile.STANDARD,
            deny_cidrs=["45.33.32.156/32"],
            roe=roe,
        )
        deny_cidr_dec = policy.check_capability(
            shodan_cap,
            {"target": "45.33.32.156"},
            deny_cidr_outer,
            resolved_domain_ips=("45.33.32.156",),
        )
        assert deny_cidr_dec.allowed is False
        assert deny_cidr_dec.error_code == ErrorCode.SCOPE_BLOCKED

        roe_with_deny_cidr = _scanme_roe(priv_pem, deny_cidrs=["45.33.32.156/32"])
        roe_deny_dec = policy.check_capability(
            shodan_cap,
            {"target": "45.33.32.156"},
            ScopeConfig(profile=OperationalProfile.STANDARD, roe=roe_with_deny_cidr),
            resolved_domain_ips=("45.33.32.156",),
        )
        assert roe_deny_dec.allowed is False
        assert roe_deny_dec.error_code == ErrorCode.SCOPE_BLOCKED

        dns_cap = capabilities.require_tool("dns_lookup")
        roe_with_deny_dom = _scanme_roe(priv_pem, deny_domains=["blocked.scanme.nmap.org", "45.33.32.156"])
        assert policy.check_capability(
            dns_cap,
            {"target": "blocked.scanme.nmap.org"},
            ScopeConfig(profile=OperationalProfile.STANDARD, roe=roe_with_deny_dom),
        ).allowed is False
        assert policy.check_capability(
            shodan_cap,
            {"target": "45.33.32.156"},
            ScopeConfig(profile=OperationalProfile.STANDARD, roe=roe_with_deny_dom),
            resolved_domain_ips=("45.33.32.156",),
        ).allowed is False

    def test_engine_never_pivots_on_auto_derived_parent_domain_under_roe(
        self, tmp_path: Path, isolated_mock_registry, monkeypatch
    ):
        priv_pem, pub_b64, _kid = signing.generate_keypair()
        monkeypatch.setenv(roe_mod.ROE_TRUSTED_PUBKEY_ENV, pub_b64)
        roe = _scanme_roe(priv_pem, profile_cap=OperationalProfile.STANDARD)

        host_param = {"target": ParameterSpec(name="target", type="string", format="hostname", required=True)}
        domain_param = {"domain": ParameterSpec(name="domain", type="string", format="domain", required=True)}
        isolated_mock_registry(
            make_capability("dns_lookup", [EntityType.DOMAIN, EntityType.SUBDOMAIN], [EntityType.IP, EntityType.DOMAIN, EntityType.SUBDOMAIN], prior_yield=0.50).model_copy(update={"parameters": host_param}),
            make_capability("http_headers", [EntityType.DOMAIN, EntityType.SUBDOMAIN, EntityType.URL], [EntityType.URL, EntityType.SERVICE], prior_yield=0.45, mode=ExecutionMode.PASSIVE).model_copy(update={"parameters": host_param}),
            make_capability("tls_cert", [EntityType.DOMAIN, EntityType.SUBDOMAIN], [EntityType.SUBDOMAIN], prior_yield=0.50, mode=ExecutionMode.PASSIVE).model_copy(update={"parameters": host_param}),
            make_capability("subfinder", [EntityType.DOMAIN], [EntityType.SUBDOMAIN], prior_yield=0.80, mode=ExecutionMode.PASSIVE).model_copy(update={"parameters": domain_param}),
            make_capability("crtsh_lookup", [EntityType.DOMAIN, EntityType.SUBDOMAIN], [EntityType.SUBDOMAIN], prior_yield=0.70, mode=ExecutionMode.PASSIVE).model_copy(update={"parameters": domain_param}),
            make_capability("shodan_lookup", [EntityType.IP, EntityType.DOMAIN, EntityType.SUBDOMAIN], [EntityType.PORT, EntityType.SERVICE], prior_yield=0.70, mode=ExecutionMode.PASSIVE).model_copy(update={"parameters": host_param}),
            make_capability("rdap_lookup", [EntityType.DOMAIN, EntityType.IP], [EntityType.ORGANIZATION], prior_yield=0.50, mode=ExecutionMode.PASSIVE).model_copy(update={"parameters": host_param}),
        )
        runner = MockRunner(script={
            "dns_lookup": [
                ParseOutput(
                    entities=[
                        EntityCandidate(type=EntityType.IP, value="45.33.32.156", evidence="A 45.33.32.156"),
                    ],
                    relations=[
                        RelationCandidate(
                            subject_type=EntityType.SUBDOMAIN,
                            subject_value="scanme.nmap.org",
                            predicate="RESOLVES_TO",
                            object_type=EntityType.IP,
                            object_value="45.33.32.156",
                            evidence="A 45.33.32.156",
                        ),
                    ],
                ),
            ],
            "crtsh_lookup": [
                ParseOutput(
                    entities=[
                        EntityCandidate(type=EntityType.SUBDOMAIN, value="svn.nmap.org", evidence="out-of-scope sibling"),
                        EntityCandidate(type=EntityType.DOMAIN, value="nmap.org", evidence="parent domain"),
                    ]
                ),
            ],
            "shodan_lookup": [
                ParseOutput(entities=[EntityCandidate(type=EntityType.SERVICE, value="OpenSSH", evidence="banner")]),
            ],
            "rdap_lookup": [
                ParseOutput(entities=[EntityCandidate(type=EntityType.ORGANIZATION, value="Linode", evidence="org")]),
            ],
        })
        engine = InvestigationEngine(
            runner=runner,
            parser_resolver=lambda cap: parse_mock,
            health_probe=lambda cap: True,
            state_root=tmp_path / "state",
        )
        outcome = asyncio.run(
            engine.investigate(
                "scanme.nmap.org",
                overrides={
                    "max_iterations": 12,
                    "max_tool_calls": 12,
                    "scope": {
                        "profile": "standard",
                        "roe": roe.model_dump(mode="json"),
                    },
                },
            )
        )
        assert outcome.status.value == "completed"
        called_targets = [
            (
                call.tool_id,
                call.params.get("target")
                or call.params.get("domain")
                or call.params.get("ip"),
            )
            for call in runner.calls
        ]
        # subfinder NEVER runs on nmap.org or svn.nmap.org; dns/crtsh never touch nmap.org.
        assert all(target in {"scanme.nmap.org", "45.33.32.156"} for _tid, target in called_targets), called_targets
        assert not any(tid == "subfinder" for tid, _t in called_targets)
        assert ("dns_lookup", "scanme.nmap.org") == called_targets[0]
        # Resolved public IP 45.33.32.156 IS allowed and pivoted under domain-only RoE.
        assert ("shodan_lookup", "45.33.32.156") in called_targets
        assert ("rdap_lookup", "45.33.32.156") in called_targets

        store = engine.open_store(outcome.target_id)
        try:
            parent = store.get_entity_by_value(outcome.target_id, EntityType.DOMAIN, "nmap.org")
            assert parent is not None
            assert parent.metadata.get("out_of_scope") is True
            assert parent.metadata.get("pivotable") is False
            hyps = store.list_hypotheses(outcome.target_id, target_entity_id=parent.entity_id)
            assert hyps == []
        finally:
            store.close()


# ════════════════════════════════════════════════════════════════════════
# P0 #2 — Web UI Auth Deadlock + Version/Favicon
# ════════════════════════════════════════════════════════════════════════

class TestWebUIAuthFlow:
    def test_authenticated_workbench_ui_and_api_flow(self, tmp_path: Path, monkeypatch, isolated_mock_registry):
        isolated_mock_registry(
            make_capability("mock_username", [EntityType.USERNAME], [EntityType.SOCIAL_PROFILE], prior_yield=0.9),
        )
        token = "live-fire-bearer-secret-token-2026"
        monkeypatch.setenv("AI_OSINT_HUB_API_TOKEN", token)

        engine = InvestigationEngine(
            runner=MockRunner(default=empty_output()),
            parser_resolver=lambda cap: parse_mock,
            health_probe=lambda cap: True,
            state_root=tmp_path / "web_auth_state",
        )
        from hub.service import InvestigationService

        svc = InvestigationService(engine_factory=lambda: engine)
        app = create_app(svc)

        # Verify assembled Workbench HTML markers & Gruvbox security constraints.
        assert "v2.2" not in WORKBENCH_HTML
        assert "V2.2 WORKBENCH" not in WORKBENCH_HTML
        assert f"v{hub.__version__}" in WORKBENCH_HTML
        assert "data:image/svg+xml" in WORKBENCH_HTML
        assert "new EventSource(" in WORKBENCH_HTML
        assert "innerHTML" not in WORKBENCH_HTML
        assert "outerHTML" not in WORKBENCH_HTML
        assert "insertAdjacentHTML" not in WORKBENCH_HTML
        assert "backdrop-filter" not in WORKBENCH_HTML.lower()

        # Header-only Bearer token transport (never query params) & full UI clear on lock.
        js_src = (Path(__file__).resolve().parents[1] / "hub" / "static" / "workbench" / "app.js").read_text(encoding="utf-8")
        for forbidden_qs in ("?token=", "&token=", "access_token=", "?bearer=", "&bearer="):
            assert forbidden_qs not in js_src.lower()
        assert "connectAuthenticatedStream" in js_src
        assert "downloadAuthenticated" in js_src
        assert "setAuthImageSrc" in js_src
        assert "clearLockedWorkbenchViews" in js_src
        assert "state.cy.destroy()" in js_src
        assert "renderOverview(null)" in js_src
        assert 'byId("dossier-rendered")' in js_src
        assert 'byId("telemetry")' in js_src
        assert '"inspector-claims"' in js_src

        with TestClient(app) as client:
            home = client.get("/")
            assert home.status_code == 200
            for marker in (
                'id="auth-token-modal"',
                'id="auth-token-form"',
                'id="auth-lock-btn"',
                'id="auth-locked-banner"',
                "sessionStorage",
                "Bearer ",
                f"v{hub.__version__}",
            ):
                assert marker in home.text, f"missing auth UI marker: {marker}"

            fav = client.get("/favicon.ico")
            assert fav.status_code == 200
            assert "image/svg+xml" in fav.headers.get("content-type", "")

            # Unauthenticated API requests fail closed with 401 + Bearer challenge.
            for ep in ("/api/investigations", "/api/tools", "/api/ai/status"):
                unauth = client.get(ep)
                assert unauth.status_code == 401
                assert unauth.headers.get("www-authenticate") == "Bearer"
                wrong = client.get(ep, headers={"Authorization": "Bearer wrong-token"})
                assert wrong.status_code == 401

            # Unlock with valid Bearer token restores full access.
            auth_hdr = {"Authorization": f"Bearer {token}"}
            assert client.get("/api/tools", headers=auth_hdr).status_code == 200
            assert client.get("/api/ai/status", headers=auth_hdr).status_code == 200
            assert client.get("/api/investigations", headers=auth_hdr).status_code == 200

            # Cross-origin mutating request still blocked even with valid Bearer token.
            csrf_blocked = client.post(
                "/api/investigations",
                json={"raw_input": "alice", "wait": True, "max_iterations": 1},
                headers={**auth_hdr, "Origin": "https://attacker.example"},
            )
            assert csrf_blocked.status_code == 403

            created = client.post(
                "/api/investigations",
                json={"raw_input": "alice", "wait": True, "max_iterations": 1, "max_tool_calls": 1},
                headers={**auth_hdr, "Origin": "http://testserver"},
            )
            assert created.status_code == 200, created.text
            tid = created.json()["target_id"]
            assert client.get(f"/api/investigations/{tid}", headers=auth_hdr).status_code == 200


# ════════════════════════════════════════════════════════════════════════
# P1 #3, P2 #8, P2 #9 — Reporting Metadata Filter, Attestation & DOCX Table
# ════════════════════════════════════════════════════════════════════════

class TestReportingAndDocxPolish:
    def test_internal_intake_metadata_hidden_from_deliverables_and_preserved_in_sqlite(
        self, tmp_path: Path, isolated_mock_registry, monkeypatch
    ):
        priv_pem, pub_b64, _kid = signing.generate_keypair()
        monkeypatch.setenv(roe_mod.ROE_TRUSTED_PUBKEY_ENV, pub_b64)
        roe = _scanme_roe(priv_pem)

        isolated_mock_registry(
            make_capability("mock_dns", [EntityType.SUBDOMAIN, EntityType.DOMAIN], [EntityType.IP]),
        )
        engine = InvestigationEngine(
            runner=MockRunner(default=empty_output()),
            health_probe=lambda cap: True,
            state_root=tmp_path / "report_state",
        )
        created = asyncio.run(
            engine.create(
                "scanme.nmap.org",
                overrides={
                    "max_iterations": 1,
                    "scope": {"roe": roe.model_dump(mode="json")},
                },
            )
        )
        tid = created.target_id
        store = engine.open_store(tid)
        try:
            sub_ent = store.get_entity_by_value(tid, EntityType.SUBDOMAIN, "scanme.nmap.org")
            assert sub_ent is not None
            # Confirm SQLite retains all 3 internal intake claims for auditability.
            raw_predicates = {c.predicate for c in store.list_claims(tid, subject_id=sub_ent.entity_id)}
            assert {"HAS_ATTRIBUTE:clue_field", "HAS_ATTRIBUTE:clue_source", "HAS_ATTRIBUTE:provenance"} <= raw_predicates

            # Add one real evidence attribute + SHA-256 artifact to test table rendering.
            real_art_id = "art_real_http_001"
            from hub.models import EvidenceArtifact

            digest = "a1b2c3d4" * 8
            store.add_artifact(
                EvidenceArtifact(
                    artifact_id=real_art_id,
                    investigation_id=tid,
                    source_tool="http_headers",
                    invocation_params_hash="h" * 16,
                    timestamp_utc="2026-06-01T12:00:00Z",
                    raw_evidence_snippet="HTTP/1.1 200 OK Server: Apache",
                    raw_output_sha256=digest,
                    parser_version="1.0.0",
                )
            )
            EvidenceIngestor(store).ingest(
                tid,
                ParseOutput(
                    entities=[
                        EntityCandidate(
                            type=EntityType.SUBDOMAIN,
                            value="scanme.nmap.org",
                            attributes={"http_server": "Apache/2.4.7"},
                            evidence="Server header",
                        )
                    ]
                ),
                artifact_id=real_art_id,
                tool_id="http_headers",
                accepted_types=[EntityType.SUBDOMAIN],
                timestamp="2026-06-01T12:00:01Z",
            )
            dossier = build_dossier(store, tid, generated_at="2026-06-01T12:05:00Z")
        finally:
            store.close()

        assert dossier["dossier_version"] == DOSSIER_VERSION == "2.0.0"

        # Markdown checks (P1 #3 + P2 #8).
        md = render_markdown(dossier)
        for hidden in ("clue_field", "clue_source", "USER_PROVIDED_SEED", "HAS_ATTRIBUTE:provenance"):
            assert hidden not in md, f"Internal metadata leaked into Markdown: {hidden}"
        assert "Apache/2.4.7" in md
        assert roe.roe_id in md
        assert "SIGNED ROE ATTACHED" in md
        assert "scanme.nmap.org" in md

        # HTML checks (P1 #3 + P2 #8).
        html = render_html(dossier)
        for hidden in ("clue_field", "clue_source", "USER_PROVIDED_SEED", "HAS_ATTRIBUTE:provenance"):
            assert hidden not in html, f"Internal metadata leaked into HTML: {hidden}"
        assert "Apache/2.4.7" in html
        assert "AI OSINT Hub v2." not in html
        assert f"AI OSINT Hub v{hub.__version__}" in html
        assert "data:image/svg+xml" in html
        assert roe.roe_id in html
        assert roe.signer_key_id in html

        # EE branding + PDF + DOCX checks (P1 #3 + P2 #9).
        branding = BrandingConfig(agency_name="Audit Team", client_name="Test Org")
        sections = extract_deliverable_sections(dossier, branding)
        assert not any(
            k in claim["predicate"].lower()
            for claim in sections["evidence_claims"]
            for k in ("clue_field", "clue_source", "provenance")
        )
        assert any(claim["predicate"] == "HAS_ATTRIBUTE:http_server" for claim in sections["evidence_claims"])

        Document = pytest.importorskip("docx").Document
        pytest.importorskip("reportlab")
        from ee.reporting import render_docx, render_pdf

        pdf_bytes = render_pdf(dossier, branding=branding)
        pdf_txt = "\n".join(p.extract_text() or "" for p in PdfReader(io.BytesIO(pdf_bytes)).pages)
        for hidden in ("clue_field", "clue_source", "USER_PROVIDED_SEED"):
            assert hidden not in pdf_txt

        docx_bytes = render_docx(dossier, branding=branding)
        parsed_docx = Document(io.BytesIO(docx_bytes))
        docx_text = "\n".join(c.text for tbl in parsed_docx.tables for row in tbl.rows for c in row.cells)
        for hidden in ("clue_field", "clue_source", "USER_PROVIDED_SEED"):
            assert hidden not in docx_text

        with zipfile.ZipFile(io.BytesIO(docx_bytes)) as zf:
            xml_bytes = zf.read("word/document.xml")
        root = ET.fromstring(xml_bytes)
        w_ns = "http://schemas.openxmlformats.org/wordprocessingml/2006/main"
        tcs = root.findall(f".//{{{w_ns}}}tc")
        assert tcs
        for tc in tcs:
            mar = tc.find(f"./{{{w_ns}}}tcPr/{{{w_ns}}}tcMar")
            assert mar is not None, "DOCX cell missing <w:tcMar> padding"
            for side, expected in (("top", "80"), ("bottom", "80"), ("left", "120"), ("right", "120")):
                el = mar.find(f"./{{{w_ns}}}{side}")
                assert el is not None and el.get(f"{{{w_ns}}}w") == expected
        shds = [
            el.get(f"{{{w_ns}}}fill")
            for el in root.findall(f".//{{{w_ns}}}shd")
        ]
        assert "F8FAFC" in shds

        # Check 64-char SHA-256 Consolas formatting & clean 2x32-char <w:br/> wrap.
        sha_cells = [
            tc for tc in tcs
            if "".join(t.text or "" for t in tc.findall(f".//{{{w_ns}}}t")) == digest
        ]
        assert len(sha_cells) >= 1
        sha_cell = sha_cells[0]
        assert sha_cell.find(f".//{{{w_ns}}}br") is not None
        fonts = [
            el.get(f"{{{w_ns}}}ascii")
            for el in sha_cell.findall(f".//{{{w_ns}}}rFonts")
        ]
        assert "Consolas" in fonts


# ════════════════════════════════════════════════════════════════════════
# P1 #4 — Accurate Out-of-Scope Error Message
# ════════════════════════════════════════════════════════════════════════

class TestAccurateScopeError:
    def test_roe_seed_rejection_reports_roe_allow_domains_and_roe_id(self, tmp_path: Path, monkeypatch):
        priv_pem, pub_b64, _kid = signing.generate_keypair()
        monkeypatch.setenv(roe_mod.ROE_TRUSTED_PUBKEY_ENV, pub_b64)
        roe = _scanme_roe(priv_pem)
        engine = InvestigationEngine(
            runner=MockRunner(default=empty_output()),
            health_probe=lambda cap: True,
            state_root=tmp_path / "err_state",
        )
        with pytest.raises(EngineError) as exc_info:
            asyncio.run(
                engine.create(
                    "example.org",
                    overrides={"scope": {"roe": roe.model_dump(mode="json")}},
                )
            )
        msg = str(exc_info.value)
        assert "scanme.nmap.org" in msg
        assert roe.roe_id in msg
        assert "allow_domains=[]" not in msg


# ════════════════════════════════════════════════════════════════════════
# P1 #5 — Smarter Initial Pivot Ordering & Zero Wasted Iterations
# ════════════════════════════════════════════════════════════════════════

class TestSmartPivotOrdering:
    def test_subdomain_and_domain_seeds_prioritize_fast_foundational_resolvers(
        self, store_factory, isolated_mock_registry
    ):
        isolated_mock_registry(
            make_capability("dns_lookup", [EntityType.DOMAIN, EntityType.SUBDOMAIN], [EntityType.IP], prior_yield=0.50),
            make_capability("http_headers", [EntityType.DOMAIN, EntityType.SUBDOMAIN, EntityType.URL], [EntityType.SERVICE], prior_yield=0.45, mode=ExecutionMode.PASSIVE),
            make_capability("tls_cert", [EntityType.DOMAIN, EntityType.SUBDOMAIN], [EntityType.SUBDOMAIN], prior_yield=0.50, mode=ExecutionMode.PASSIVE),
            make_capability("rdap_lookup", [EntityType.DOMAIN, EntityType.IP], [EntityType.ORGANIZATION], prior_yield=0.50),
            make_capability("virustotal_lookup", [EntityType.DOMAIN, EntityType.SUBDOMAIN, EntityType.IP], [EntityType.SUBDOMAIN], prior_yield=0.70),
            make_capability("crtsh_lookup", [EntityType.DOMAIN, EntityType.SUBDOMAIN], [EntityType.SUBDOMAIN], prior_yield=0.70),
            make_capability("subdomain_takeover", [EntityType.SUBDOMAIN], [EntityType.VULNERABILITY], prior_yield=0.75, mode=ExecutionMode.PASSIVE),
        )

        # Single SUBDOMAIN seed: dns_lookup -> http_headers/tls_cert -> crtsh/subdomain_takeover.
        store = store_factory("sub.sqlite3")
        from tests import support

        inv = support.bootstrap(store, target_id="inv_sub")
        sub = support.entity(
            store, EntityType.SUBDOMAIN, "scanme.nmap.org",
            investigation_id="inv_sub",
            metadata={"provenance": "USER_PROVIDED_SEED"},
        )
        parent = support.entity(
            store, EntityType.DOMAIN, "nmap.org",
            investigation_id="inv_sub",
            metadata={"role": "registrable_parent", "out_of_scope": True, "pivotable": False},
        )
        support.claim(store, sub.entity_id, "SUBDOMAIN_OF", object_id=parent.entity_id, investigation_id="inv_sub")
        support.set_seeds(store, [sub.entity_id], investigation_id="inv_sub")
        gv = GraphView(store, inv.target_id, [sub.entity_id])
        ranking = PivotScorer(min_threshold=0.0).rank(
            gv,
            [],
            allowed_tool_ids={
                "dns_lookup", "http_headers", "tls_cert", "virustotal_lookup",
                "crtsh_lookup", "subdomain_takeover",
            },
            scope=ScopeConfig(allow_domains=["scanme.nmap.org"]),
        )
        tools_order = [c.tool_id for c in ranking.all_candidates]
        assert all(c.entity_id != parent.entity_id for c in ranking.all_candidates)
        assert tools_order[0] == "dns_lookup"
        assert tools_order.index("http_headers") < tools_order.index("crtsh_lookup")
        assert tools_order.index("http_headers") < tools_order.index("subdomain_takeover")
        assert tools_order.index("tls_cert") < tools_order.index("subdomain_takeover")

        # Single DOMAIN seed: dns_lookup + http_headers/tls_cert/rdap_lookup ahead of crtsh_lookup.
        store_dom = store_factory("dom.sqlite3")
        support.bootstrap(store_dom, target_id="inv_dom")
        dom = support.entity(
            store_dom, EntityType.DOMAIN, "example.com",
            investigation_id="inv_dom",
            metadata={"provenance": "USER_PROVIDED_SEED"},
        )
        support.set_seeds(store_dom, [dom.entity_id], investigation_id="inv_dom")
        gv_dom = GraphView(store_dom, "inv_dom", [dom.entity_id])
        dom_rank = PivotScorer(min_threshold=0.0).rank(
            gv_dom,
            [],
            allowed_tool_ids={"dns_lookup", "http_headers", "tls_cert", "rdap_lookup", "crtsh_lookup"},
            scope=ScopeConfig(allow_domains=["example.com"]),
        )
        dom_order = [c.tool_id for c in dom_rank.all_candidates]
        assert dom_order[0] == "dns_lookup"
        for foundational in ("http_headers", "tls_cert", "rdap_lookup"):
            assert dom_order.index(foundational) < dom_order.index("crtsh_lookup")

    def test_scope_blocked_candidate_skipped_without_burning_iteration_slot(
        self, tmp_path: Path, isolated_mock_registry
    ):
        isolated_mock_registry(
            make_capability("mock_dns", [EntityType.DOMAIN], [EntityType.IP, EntityType.SUBDOMAIN], prior_yield=0.95),
            make_capability("mock_ip_audit", [EntityType.IP], [EntityType.SERVICE], prior_yield=0.99),
            make_capability("mock_probe", [EntityType.SUBDOMAIN], [EntityType.URL], prior_yield=0.60),
        )
        runner = MockRunner(script={
            "mock_dns": [
                ParseOutput(
                    entities=[
                        EntityCandidate(type=EntityType.IP, value="198.51.100.77"),
                        EntityCandidate(type=EntityType.SUBDOMAIN, value="allowed.example.com"),
                    ],
                    relations=[
                        RelationCandidate(
                            subject_type=EntityType.DOMAIN,
                            subject_value="example.com",
                            predicate="RESOLVES_TO",
                            object_type=EntityType.IP,
                            object_value="198.51.100.77",
                        ),
                    ],
                )
            ],
            "mock_probe": [
                ParseOutput(entities=[EntityCandidate(type=EntityType.URL, value="https://allowed.example.com/ok")]),
            ],
        })
        engine = InvestigationEngine(
            runner=runner,
            parser_resolver=lambda cap: parse_mock,
            health_probe=lambda cap: True,
            state_root=tmp_path / "skip_state",
        )
        outcome = asyncio.run(
            engine.investigate(
                "example.com",
                overrides={
                    "max_iterations": 2,
                    "max_tool_calls": 2,
                    "scope": {
                        "allow_domains": ["example.com"],
                        "allow_cidrs": ["198.51.100.0/24"],
                        "deny_cidrs": ["198.51.100.77/32"],
                    },
                },
            )
        )
        # Blocked candidate did NOT waste iteration 2; allowed.example.com executed within max_iterations=2.
        assert outcome.iterations == 2
        executed_targets = [
            next(iter(c.params.values()), None)
            for c in runner.calls
        ]
        assert "198.51.100.77" not in executed_targets
        assert "allowed.example.com" in executed_targets

        store = engine.open_store(outcome.target_id)
        try:
            ledger = store.list_ledger(outcome.target_id)
            assert any(
                r.tool_id == "mock_ip_audit"
                and r.status == ExecutionStatus.ERROR
                and r.error_code == ErrorCode.SCOPE_BLOCKED
                for r in ledger
            )
            events = store.list_policy_events(outcome.target_id)
            assert any(not ev.allowed and ev.rule_reason_code == "DENY_HOST_MATCHED" for ev in events)
        finally:
            store.close()

    def test_step_and_wave_terminate_cleanly_when_all_candidates_policy_denied(
        self, tmp_path: Path, isolated_mock_registry
    ):
        isolated_mock_registry(
            make_capability("mock_dns", [EntityType.DOMAIN], [EntityType.IP, EntityType.SUBDOMAIN], prior_yield=0.95),
            make_capability("mock_ip_audit", [EntityType.IP], [EntityType.SERVICE], prior_yield=0.99),
            make_capability("mock_sub_audit", [EntityType.SUBDOMAIN], [EntityType.URL], prior_yield=0.90),
        )
        all_denied_dns = ParseOutput(
            entities=[
                EntityCandidate(type=EntityType.IP, value="10.0.0.5"),
                EntityCandidate(type=EntityType.IP, value="198.51.100.77"),
                EntityCandidate(type=EntityType.SUBDOMAIN, value="blocked.example.com"),
            ],
            relations=[
                RelationCandidate(
                    subject_type=EntityType.DOMAIN,
                    subject_value="example.com",
                    predicate="RESOLVES_TO",
                    object_type=EntityType.IP,
                    object_value="10.0.0.5",
                ),
                RelationCandidate(
                    subject_type=EntityType.DOMAIN,
                    subject_value="example.com",
                    predicate="RESOLVES_TO",
                    object_type=EntityType.IP,
                    object_value="198.51.100.77",
                ),
            ],
        )

        # 1. Verify _step_internal terminates cleanly without burning iterations.
        runner_step = MockRunner(script={"mock_dns": [all_denied_dns]})
        eng_step = InvestigationEngine(
            runner=runner_step,
            parser_resolver=lambda cap: parse_mock,
            health_probe=lambda cap: True,
            state_root=tmp_path / "all_denied_step",
        )
        created_step = asyncio.run(
            eng_step.create(
                "example.com",
                overrides={
                    "max_iterations": 5,
                    "max_tool_calls": 5,
                    "scope": {
                        "allow_domains": ["example.com"],
                        "allow_cidrs": ["198.51.100.0/24"],
                        "deny_cidrs": ["198.51.100.77/32"],
                        "deny_domains": ["blocked.example.com"],
                    },
                },
            )
        )
        first_step = asyncio.run(eng_step.step(created_step.target_id))
        assert first_step.stopped is False
        second_step = asyncio.run(eng_step.step(created_step.target_id))
        assert second_step.stopped is True
        assert second_step.stop_reason in {"no_candidates", "min_pivot_threshold", "objectives_met"}
        assert second_step.iteration == 1
        assert [c.tool_id for c in runner_step.calls] == ["mock_dns"]

        # 2. Verify _step_wave_internal terminates cleanly without burning iterations.
        runner_wave = MockRunner(script={"mock_dns": [all_denied_dns]})
        eng_wave = InvestigationEngine(
            runner=runner_wave,
            parser_resolver=lambda cap: parse_mock,
            health_probe=lambda cap: True,
            state_root=tmp_path / "all_denied_wave",
        )
        created_wave = asyncio.run(
            eng_wave.create(
                "example.com",
                overrides={
                    "max_iterations": 5,
                    "max_tool_calls": 5,
                    "scope": {
                        "allow_domains": ["example.com"],
                        "allow_cidrs": ["198.51.100.0/24"],
                        "deny_cidrs": ["198.51.100.77/32"],
                        "deny_domains": ["blocked.example.com"],
                    },
                },
            )
        )
        wave1 = asyncio.run(eng_wave.step_batch(created_wave.target_id, max_pivots=3))
        assert wave1["stopped"] is False
        wave2 = asyncio.run(eng_wave.step_batch(created_wave.target_id, max_pivots=3))
        assert wave2["stopped"] is True
        assert wave2["iteration"] == 1
        assert [c.tool_id for c in runner_wave.calls] == ["mock_dns"]

        store = eng_wave.open_store(created_wave.target_id)
        try:
            ledger = store.list_ledger(created_wave.target_id)
            denied_tools = {
                r.tool_id
                for r in ledger
                if r.status == ExecutionStatus.ERROR and r.error_code == ErrorCode.SCOPE_BLOCKED
            }
            assert {"mock_ip_audit", "mock_sub_audit"} <= denied_tools
            assert any(
                not ev.allowed and ev.rule_reason_code == "DENY_HOST_MATCHED"
                for ev in store.list_policy_events(created_wave.target_id)
            )
        finally:
            store.close()


# ════════════════════════════════════════════════════════════════════════
# P2 #6 & P2 #7 — Quiet CLI `report --out` & Bundle Early Verification Failure
# ════════════════════════════════════════════════════════════════════════

class TestCliAndBundlePolish:
    def test_quiet_report_out_for_md_html_json(self, tmp_hub_home: Path, tmp_path: Path, capsys):
        inv_res = cli.main(
            ["investigate", "hamid091", "--max-iterations", "1", "--min-pivot-threshold", "0.99", "--json"]
        )
        assert inv_res == 0
        tid = json.loads(capsys.readouterr().out)["target_id"]

        for fmt, marker in (("md", "# Intelligence Dossier"), ("html", "<!DOCTYPE html"), ("json", '"dossier_version"')):
            out_file = tmp_path / f"report.{fmt}"
            rc = cli.main(["report", tid, "--format", fmt, "--out", str(out_file)])
            assert rc == 0
            captured = capsys.readouterr()
            assert "Report written to" in captured.out
            assert marker not in captured.out
            assert len(captured.out.strip().splitlines()) == 1
            assert out_file.is_file()
            assert marker in out_file.read_text(encoding="utf-8")

        json_out_file = tmp_path / "report_meta.md"
        rc_json = cli.main(["report", tid, "--format", "md", "--out", str(json_out_file), "--json"])
        assert rc_json == 0
        meta = json.loads(capsys.readouterr().out)
        assert Path(meta["path"]).resolve() == json_out_file.resolve()

    def test_verify_bundle_early_abort_reports_chain_valid_false(self, tmp_hub_home: Path, tmp_path: Path, capsys):
        inv_res = cli.main(
            ["investigate", "hamid091", "--max-iterations", "1", "--min-pivot-threshold", "0.99", "--json"]
        )
        assert inv_res == 0
        tid = json.loads(capsys.readouterr().out)["target_id"]

        zip_path = tmp_path / "clean.osintcase.zip"
        export_case_bundle(tmp_hub_home, tid, zip_path)
        tampered_path = tmp_path / "tampered_injected.osintcase.zip"
        with zipfile.ZipFile(zip_path, "r") as zin, zipfile.ZipFile(tampered_path, "w", zipfile.ZIP_DEFLATED) as zout:
            for item in zin.infolist():
                zout.writestr(item, zin.read(item.filename))
            zout.writestr("injected.txt", b"surprise")

        report = verify_case_bundle(tampered_path)
        assert report.valid is False
        assert report.chain_valid is False
        assert any("Unexpected bundle member path" in err for err in report.errors)

        rc = cli.main(["verify-bundle", str(tampered_path)])
        assert rc == 1
        out = capsys.readouterr().out
        assert "audit_chain: valid=False" in out
        assert "audit_chain: valid=True" not in out
