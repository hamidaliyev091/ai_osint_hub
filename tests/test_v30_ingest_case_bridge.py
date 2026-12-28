"""Phase 5 acceptance & adversarial tests: Case <-> Engagement bridge, RoE ScopeGate,
secret-safe ProofPack v3 custody, ERKG epistemic promotion, 10 YAML attack paths,
HTML/MD/EE DOCX/EE PDF deliverables, REST/CLI security, and parked live-fire regressions."""

from __future__ import annotations

import asyncio
from datetime import datetime, timedelta, timezone
import io
import json
from pathlib import Path
import re
import sqlite3
import zipfile

from fastapi.testclient import TestClient
import httpx
from pypdf import PdfReader
import pytest

from ee import licensing
from hub.bundle import export_case_bundle, verify_case_bundle
from hub.cli import main as cli_main
from hub.ingest.case_bridge import RoEValidationError, StrictScopeViolationError
from hub.ingest.exporters import export_markdown, export_sarif
from hub.ingest.store import EngagementStore
from hub.investigation.engine import InvestigationEngine
from hub.models import (
    EdgeType,
    EntityType,
    EpistemicStatus,
    OperationalProfile,
    RoEEnvelope,
    RunStatus,
    ScopeConfig,
)
from hub.reporting import is_visible_finding_claim
from hub.security import roe as roe_mod, signing
from hub.service import InvestigationService
from hub.tools.parsers import gravatar_lookup, maigret
from hub.web import create_app


REPO_ROOT = Path(__file__).resolve().parent.parent


def _build_signed_roe(
    *,
    allow_domains: list[str] | None = None,
    deny_domains: list[str] | None = None,
    allow_cidrs: list[str] | None = None,
    deny_cidrs: list[str] | None = None,
    deny_urls: list[str] | None = None,
) -> tuple[RoEEnvelope, bytes, str]:
    priv_pem, pub_b64, _kid = signing.generate_keypair()
    now = datetime.now(timezone.utc)
    roe = roe_mod.sign_roe(
        RoEEnvelope(
            roe_id="roe-phase5-001",
            client_name="Acme Security Audit",
            engagement_id="eng-phase5-001",
            sow_reference_sha256="b" * 64,
            approved_by="CISO Office",
            issued_at=now.isoformat(),
            valid_from=(now - timedelta(hours=1)).isoformat(),
            valid_until=(now + timedelta(days=14)).isoformat(),
            profile_cap=OperationalProfile.DEEP,
            allow_domains=allow_domains if allow_domains is not None else ["acme.example"],
            deny_domains=deny_domains if deny_domains is not None else ["blocked.acme.example"],
            allow_cidrs=allow_cidrs if allow_cidrs is not None else ["203.0.113.0/24"],
            deny_cidrs=deny_cidrs if deny_cidrs is not None else ["203.0.113.99/32"],
            deny_urls=deny_urls or [],
            allow_authorized_tools=False,
            allow_intrusive=False,
        ),
        priv_pem,
    )
    return roe, priv_pem, pub_b64


def _make_service_and_case(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    *,
    case_id: str = "case_p5_acme",
    allow_domains: list[str] | None = None,
    allow_cidrs: list[str] | None = None,
    deny_domains: list[str] | None = None,
    deny_cidrs: list[str] | None = None,
) -> tuple[InvestigationService, str, bytes, str]:
    monkeypatch.setenv("AI_OSINT_HUB_HOME", str(tmp_path))
    roe, priv_pem, pub_b64 = _build_signed_roe(
        allow_domains=allow_domains,
        allow_cidrs=allow_cidrs,
        deny_domains=deny_domains,
        deny_cidrs=deny_cidrs,
    )
    monkeypatch.setenv(roe_mod.ROE_TRUSTED_PUBKEY_ENV, pub_b64)
    svc = InvestigationService(
        engine_factory=lambda: InvestigationEngine(
            health_probe=lambda cap: False,
            state_root=tmp_path / "investigations",
        )
    )
    created = svc.create(
        "acme.example",
        overrides={
            "target_id": case_id,
            "title": "Acme External Assessment",
            "scope": ScopeConfig(
                profile=OperationalProfile.DEEP,
                allow_domains=roe.allow_domains,
                deny_domains=roe.deny_domains,
                allow_cidrs=roe.allow_cidrs,
                deny_cidrs=roe.deny_cidrs,
                block_private_addresses=True,
                require_signed_roe=True,
                roe=roe,
            ).model_dump(mode="json"),
        },
    )
    assert created["status"] == "initialized"
    return svc, case_id, priv_pem, pub_b64


def _enable_test_ee_license(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> tuple[Path, str]:
    priv_pem, pub_b64, _kid = signing.generate_keypair()
    now = datetime.now(timezone.utc)
    signed = licensing.sign_license(
        {
            "license_id": "lic-phase5-test",
            "licensee": "Test Consultancy LLP",
            "tier": "consultancy",
            "features": ["white_label_pdf", "white_label_docx"],
            "issued_at": (now - timedelta(days=1)).isoformat(),
            "expires_at": (now + timedelta(days=30)).isoformat(),
        },
        priv_pem,
    )
    lic_path = tmp_path / "ee_license.json"
    lic_path.write_text(signed.model_dump_json(indent=2), encoding="utf-8")
    monkeypatch.setenv("AI_OSINT_HUB_EE_LICENSE_FILE", str(lic_path))
    monkeypatch.setattr("ee.licensing.DEFAULT_EE_PUBLIC_KEY_B64", pub_b64)
    return lic_path, pub_b64


def _nmap_in_scope_with_secrets() -> bytes:
    xml = (
        '<?xml version="1.0" encoding="UTF-8"?>\n'
        '<nmaprun scanner="nmap" version="7.98" start="1700000000" '
        'args="nmap -sV --script vulners,ssl-cert '
        '--script-args=&quot;vulners.apikey=SECRET_VULNERS_KEY_123,smbpassword=SECRET_SMB_PASS_456&quot; '
        '203.0.113.10">\n'
        '  <host>\n'
        '    <status state="up" reason="syn-ack"/>\n'
        '    <address addr="203.0.113.10" addrtype="ipv4"/>\n'
        '    <hostnames><hostname name="app.acme.example" type="user"/></hostnames>\n'
        '    <ports>\n'
        '      <port protocol="tcp" portid="443">\n'
        '        <state state="open" reason="syn-ack"/>\n'
        '        <service name="https" product="nginx" version="1.24.0" tunnel="ssl" method="probed" conf="10">\n'
        '          <cpe>cpe:/a:igor_sysoev:nginx:1.24.0</cpe>\n'
        '        </service>\n'
        '        <script id="http-title" output="Acme Portal"/>\n'
        '        <script id="ssl-cert" output="SHA-256: deadbeef">\n'
        '          <elem key="sha256">deadbeefcafebabe00112233445566778899aabbccddeeff0011223344556677</elem>\n'
        '        </script>\n'
        '        <script id="vulners" output="CVE-2023-38408">\n'
        '          <table key="cpe:/a:igor_sysoev:nginx:1.24.0">\n'
        '            <table>\n'
        '              <elem key="id">CVE-2023-38408</elem>\n'
        '              <elem key="cvss">9.8</elem>\n'
        '              <elem key="type">cve</elem>\n'
        '              <elem key="is_exploit">true</elem>\n'
        '            </table>\n'
        '          </table>\n'
        '        </script>\n'
        '      </port>\n'
        '      <port protocol="tcp" portid="80">\n'
        '        <state state="open" reason="syn-ack"/>\n'
        '        <service name="http" product="Apache httpd" version="2.4.57" method="probed" conf="10"/>\n'
        '      </port>\n'
        '    </ports>\n'
        '  </host>\n'
        '  <host>\n'
        '    <status state="up" reason="syn-ack"/>\n'
        '    <address addr="203.0.113.11" addrtype="ipv4"/>\n'
        '    <hostnames><hostname name="api.acme.example" type="user"/></hostnames>\n'
        '    <ports>\n'
        '      <port protocol="tcp" portid="443">\n'
        '        <state state="open" reason="syn-ack"/>\n'
        '        <service name="https" product="nginx" version="1.24.0" tunnel="ssl"/>\n'
        '        <script id="ssl-cert" output="SHA-256: deadbeef">\n'
        '          <elem key="sha256">deadbeefcafebabe00112233445566778899aabbccddeeff0011223344556677</elem>\n'
        '        </script>\n'
        '      </port>\n'
        '    </ports>\n'
        '  </host>\n'
        '  <runstats><finished time="1700000100" exit="success"/></runstats>\n'
        '</nmaprun>\n'
    )
    return xml.encode("utf-8")


def _nuclei_with_secrets_and_escape() -> bytes:
    jwt = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJzZWNyZXQifQ.SIG_SECRET_JWT_987"
    records = [
        {
            "template-id": "CVE-2023-38408",
            "info": {
                "name": "Critical RCE CVE-2023-38408",
                "severity": "critical",
                "classification": {
                    "cve-id": ["CVE-2023-38408"],
                    "cwe-id": ["CWE-94"],
                    "cvss-score": 9.8,
                    "epss-score": 0.94,
                },
            },
            "host": "https://app.acme.example",
            "ip": "203.0.113.10",
            "matched-at": "https://app.acme.example:443/api",
            "matcher-name": "status-200",
            "request": (
                f"GET /api HTTP/1.1\r\n"
                f"Authorization: Bearer SECRET_BEARER_TOK_789\r\n"
                f"Cookie: session=SECRET_COOKIE_VAL_321\r\n"
                f"X-Api-Key: SECRET_XAPI_654\r\n"
                f"X-Jwt: {jwt}\r\n\r\n"
            ),
            "response": "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\nok",
            "curl-command": "curl -H 'Authorization: Bearer SECRET_BEARER_TOK_789' https://app.acme.example:443/api",
        },
        {
            "template-id": "exposed-dotenv",
            "info": {
                "name": "Exposed .env Configuration File",
                "severity": "high",
                "classification": {"cwe-id": ["CWE-200"]},
            },
            "host": "https://app.acme.example",
            "ip": "203.0.113.10",
            "matched-at": "https://app.acme.example/.env",
            "response": "HTTP/1.1 200 OK\r\n\r\nAPP_ENV=prod",
        },
        {
            # Redirect escape: started on in-scope host, matched out-of-scope host -> NUCLEI_REDIRECT_ESCAPE
            "template-id": "open-redirect-escape",
            "info": {"name": "Redirect Escape Probe", "severity": "medium"},
            "host": "https://app.acme.example",
            "matched-at": "https://evil.outside.test/.env",
        },
        {
            # Third-party CDN/avatar host -> LF-15 quarantine
            "template-id": "avatar-probe",
            "info": {"name": "Gravatar Exposure", "severity": "info"},
            "host": "https://1.gravatar.com",
            "matched-at": "https://1.gravatar.com/avatar/123",
        },
    ]
    return ("\n".join(json.dumps(r) for r in records) + "\n").encode("utf-8")


# ════════════════════════════════════════════════════════════════════════
# 1. Legacy engagements.sqlite3 migration + Idempotency + Truncation-Safe Diffing
# ════════════════════════════════════════════════════════════════════════


class TestEngagementCaseLinkageAndRescanDiff:
    def test_legacy_engagements_migration_adds_case_id_cleanly(self, tmp_path: Path):
        db_path = tmp_path / "engagements.sqlite3"
        conn = sqlite3.connect(str(db_path))
        conn.executescript(
            """
            CREATE TABLE engagements (
                id TEXT PRIMARY KEY,
                client_name TEXT NOT NULL,
                roe_reference TEXT NOT NULL DEFAULT '',
                start_date TEXT NOT NULL DEFAULT '',
                end_date TEXT NOT NULL DEFAULT '',
                retention_days INTEGER NOT NULL DEFAULT 30,
                created_at TEXT NOT NULL
            );
            INSERT INTO engagements(id, client_name, created_at)
            VALUES ('eng_legacy1', 'Legacy Client', '2026-01-01T00:00:00Z');
            """
        )
        conn.commit()
        conn.close()

        store = EngagementStore(db_path)
        try:
            legacy = store.get_engagement("eng_legacy1")
            assert legacy is not None
            assert legacy.case_id is None

            eng1 = store.get_or_create_engagement_for_case("case_001", client_name="Case One", roe_reference="roe-1")
            eng2 = store.get_or_create_engagement_for_case("case_001", client_name="Ignored")
            assert eng1.id == eng2.id
            assert eng1.case_id == "case_001"
            assert store.get_engagement_by_case_id("case_001").id == eng1.id
        finally:
            store.close()

    def test_idempotent_replay_and_truncation_safe_rescan_diff(self, tmp_path: Path, monkeypatch):
        svc, cid, _priv, _pub = _make_service_and_case(tmp_path, monkeypatch)
        nmap_scan_1 = (
            b'<?xml version="1.0"?><nmaprun scanner="nmap" version="7.98" start="1700000000">'
            b'<host><status state="up"/><address addr="203.0.113.10" addrtype="ipv4"/>'
            b'<ports><port protocol="tcp" portid="80"><state state="open"/>'
            b'<service name="http" product="nginx"/></port></ports></host>'
            b'<runstats><finished time="1700000100" exit="success"/></runstats></nmaprun>'
        )
        r1 = svc.ingest_case_scan(cid, nmap_scan_1, filename="scan1.xml")
        assert r1["idempotent_replay"] is False
        assert r1["in_scope_assets"] == 1
        assert r1["in_scope_services"] == 1

        erkg = svc._open_store(cid)
        try:
            before_counts = (
                erkg.count_entities(cid),
                erkg.count_claims(cid),
                len(erkg.list_artifacts(cid)),
            )
        finally:
            erkg.close()

        # Re-submitting identical scan file into same Case is strictly idempotent
        r_replay = svc.ingest_case_scan(cid, nmap_scan_1, filename="scan1.xml")
        assert r_replay["idempotent_replay"] is True
        assert r_replay["engagement_id"] == r1["engagement_id"]
        assert r_replay["raw_upload_sha256"] == r1["raw_upload_sha256"]

        raw_file, = svc.engine().paths(cid).raw.glob("ingest_nmap_*.xml")
        saved = raw_file.read_bytes()
        raw_file.write_bytes(b"synthetic fixture mismatch")
        with pytest.raises(ValueError, match="differs from its recorded digest"):
            svc.ingest_case_scan(cid, nmap_scan_1, filename="scan1.xml")
        assert raw_file.read_bytes() == b"synthetic fixture mismatch"
        raw_file.write_bytes(saved)

        erkg = svc._open_store(cid)
        try:
            after_counts = (
                erkg.count_entities(cid),
                erkg.count_claims(cid),
                len(erkg.list_artifacts(cid)),
            )
            assert after_counts == before_counts
        finally:
            erkg.close()

        # Nuclei Scan A observes a finding
        nuclei_1 = json.dumps({
            "template-id": "temp-finding-1",
            "info": {"name": "Temp Finding One", "severity": "high"},
            "host": "https://app.acme.example",
            "ip": "203.0.113.10",
            "matched-at": "https://app.acme.example/old-debug",
        }).encode("utf-8") + b"\n"
        svc.ingest_case_scan(cid, nuclei_1, filename="n1.jsonl")

        # Truncated Nuclei Scan B missing /old-debug must NOT auto-mitigate
        nuclei_trunc = b"{corrupted truncated json\n"
        r_trunc = svc.ingest_case_scan(cid, nuclei_trunc, filename="n_trunc.jsonl", scanner_hint="nuclei")
        assert r_trunc["truncated"] is True or r_trunc["malformed_lines"] >= 1

        eng_store = EngagementStore(Path(svc.engine().state_root()).resolve() / "engagements.sqlite3")
        try:
            f_after_trunc = eng_store.list_findings(r1["engagement_id"], tool="nuclei")
            assert f_after_trunc and f_after_trunc[0].status.value == "OPEN"
        finally:
            eng_store.close()

        # Clean Nuclei Scan C on same asset omitting /old-debug transitions OPEN -> MITIGATED
        nuclei_clean = json.dumps({
            "template-id": "info-check",
            "info": {"name": "Healthy Check", "severity": "info"},
            "host": "https://app.acme.example",
            "ip": "203.0.113.10",
            "matched-at": "https://app.acme.example/healthz",
        }).encode("utf-8") + b"\n"
        r_clean = svc.ingest_case_scan(cid, nuclei_clean, filename="n_clean.jsonl")
        assert r_clean["truncated"] is False

        eng_store = EngagementStore(Path(svc.engine().state_root()).resolve() / "engagements.sqlite3")
        try:
            all_n = {f.title: f.status.value for f in eng_store.list_findings(r1["engagement_id"], tool="nuclei")}
            assert all_n["Temp Finding One"] == "MITIGATED"
            assert all_n["Healthy Check"] == "OPEN"
            sarif = export_sarif(eng_store, r1["engagement_id"])
            assert "runs" in sarif and sarif["version"] == "2.1.0"
            assert "Temp Finding One" in export_markdown(eng_store, r1["engagement_id"])
        finally:
            eng_store.close()


# ════════════════════════════════════════════════════════════════════════
# 2. Signed RoE Quarantine vs Strict-Scope Abort & Audit Chain Integrity
# ════════════════════════════════════════════════════════════════════════


class TestRoEScopeQuarantineStrictAbortAndAudit:
    def test_default_quarantine_and_strict_scope_zero_mutation_abort(self, tmp_path: Path, monkeypatch):
        svc, cid, _priv, _pub = _make_service_and_case(tmp_path, monkeypatch)

        # BBOT artifact containing distance-0 (in-scope), distance-1 (quarantined),
        # denied domain, denied CIDR, private loopback IP, and LF-15 gravatar host.
        bbot_events = [
            {"type": "DNS_NAME", "data": "portal.acme.example", "scope_distance": 0},
            {"type": "DNS_NAME", "data": "affiliate.partner.test", "scope_distance": 1},
            {"type": "DNS_NAME", "data": "blocked.acme.example", "scope_distance": 0},
            {"type": "IP_ADDRESS", "data": "203.0.113.99", "scope_distance": 0},
            {"type": "IP_ADDRESS", "data": "127.0.0.1", "scope_distance": 0},
            {"type": "DNS_NAME", "data": "1.gravatar.com", "scope_distance": 0},
        ]
        bbot_bytes = ("\n".join(json.dumps(e) for e in bbot_events) + "\n").encode("utf-8")

        # Baseline counts before strict reject
        erkg = svc._open_store(cid)
        try:
            pre_ents = erkg.count_entities(cid)
            pre_claims = erkg.count_claims(cid)
            pre_arts = len(erkg.list_artifacts(cid))
        finally:
            erkg.close()

        # Strict mode aborts with ZERO mutations to ERKG or engagements.sqlite3
        with pytest.raises(StrictScopeViolationError) as exc_info:
            svc.ingest_case_scan(cid, bbot_bytes, filename="bbot.ndjson", strict_scope=True)
        assert exc_info.value.summary["quarantined_out_of_scope"] >= 5

        eng_store = EngagementStore(Path(svc.engine().state_root()).resolve() / "engagements.sqlite3")
        try:
            assert eng_store.get_engagement_by_case_id(cid) is None
        finally:
            eng_store.close()

        erkg = svc._open_store(cid)
        try:
            assert erkg.count_entities(cid) == pre_ents
            assert erkg.count_claims(cid) == pre_claims
            assert len(erkg.list_artifacts(cid)) == pre_arts
            events = erkg.list_policy_events(cid)
            assert any(e.rule_reason_code == "ingest_rejected_strict_scope" and not e.allowed for e in events)
            chain_ok, errs, _ = erkg.verify_policy_chain(cid)
            assert chain_ok, errs
        finally:
            erkg.close()

        # Default mode quarantines out-of-scope targets and ingests ONLY in-scope targets
        ok_summary = svc.ingest_case_scan(cid, bbot_bytes, filename="bbot.ndjson", strict_scope=False)
        assert ok_summary["quarantined_out_of_scope"] >= 5
        assert ok_summary["in_scope_assets"] == 1

        erkg = svc._open_store(cid)
        try:
            ent_vals = {e.canonical_value for e in erkg.list_entities(cid)}
            assert "portal.acme.example" in ent_vals
            for forbidden in ("affiliate.partner.test", "blocked.acme.example", "203.0.113.99", "127.0.0.1", "1.gravatar.com"):
                assert forbidden not in ent_vals
            events = erkg.list_policy_events(cid)
            allow_ev = [e for e in events if e.rule_reason_code == "INGEST_ALLOWED"][-1]
            for key in (
                "roe_id", "raw_upload_sha256", "stored_artifact_sha256",
                "redactions_applied", "scanner", "parsed_records",
                "quarantined_out_of_scope", "truncated", "malformed_lines", "strict_scope",
            ):
                assert key in allow_ev.details
            chain_ok, errs, _ = erkg.verify_policy_chain(cid)
            assert chain_ok, errs
        finally:
            erkg.close()

    def test_oos_vhost_url_on_inscope_ip_and_untrusted_or_missing_roe_rejected(
        self, tmp_path: Path, monkeypatch
    ):
        # Defect 1: Non-redirecting OOS virtual host URL on an in-scope IP must NOT enter Case ERKG
        svc, cid, _priv, _pub = _make_service_and_case(tmp_path / "d1", monkeypatch, case_id="case_vhost_ip")
        vhost_nuclei = json.dumps({
            "template-id": "exposed-dotenv",
            "info": {"name": "Exposed .env on OOS vhost", "severity": "high"},
            "host": "https://evil.outside.test",
            "matched-at": "https://evil.outside.test/.env",
            "ip": "203.0.113.10",
            "response": "HTTP/1.1 200 OK\r\n\r\nOK",
        }).encode("utf-8") + b"\n"
        svc.ingest_case_scan(cid, vhost_nuclei, filename="vhost_nuclei.jsonl")
        erkg = svc._open_store(cid)
        try:
            ents = [(e.type, e.canonical_value) for e in erkg.list_entities(cid)]
            assert (EntityType.URL, "https://evil.outside.test/.env") not in ents
            assert not any("evil.outside.test" in v for _, v in ents)
        finally:
            erkg.close()

        # Defect 2a: require_signed_roe=True with roe=None raises RoEValidationError (zero mutation)
        monkeypatch.setenv("AI_OSINT_HUB_HOME", str(tmp_path / "d2a"))
        monkeypatch.delenv(roe_mod.ROE_TRUSTED_PUBKEY_ENV, raising=False)
        svc2 = InvestigationService(
            engine_factory=lambda: InvestigationEngine(
                health_probe=lambda cap: False,
                state_root=tmp_path / "d2a" / "investigations",
            )
        )
        svc2.create(
            "acme.example",
            overrides={
                "target_id": "case_missing_roe",
                "scope": ScopeConfig(
                    profile=OperationalProfile.DEEP,
                    allow_domains=["acme.example"],
                    require_signed_roe=False,
                    roe=None,
                ).model_dump(mode="json"),
            },
        )
        # Flip require_signed_roe=True in persisted config_json without an RoE attached
        erkg2_cfg = svc2._open_store("case_missing_roe")
        try:
            inv2 = erkg2_cfg.get_investigation("case_missing_roe")
            assert inv2 is not None
            inv2.config.scope.require_signed_roe = True
            erkg2_cfg.update_investigation(
                "case_missing_roe",
                config_json=inv2.config.model_dump_json(),
            )
        finally:
            erkg2_cfg.close()
        with pytest.raises(RoEValidationError):
            svc2.ingest_case_scan("case_missing_roe", vhost_nuclei, filename="n.jsonl")
        erkg2 = svc2._open_store("case_missing_roe")
        try:
            assert len(erkg2.list_artifacts("case_missing_roe")) == 1  # only seed
        finally:
            erkg2.close()

        # Defect 2b: attached self-signed / unpinned RoE rejected even when require_signed_roe=False
        roe_unpinned, _upriv, _upub = _build_signed_roe()
        monkeypatch.setenv("AI_OSINT_HUB_HOME", str(tmp_path / "d2b"))
        svc3 = InvestigationService(
            engine_factory=lambda: InvestigationEngine(
                health_probe=lambda cap: False,
                state_root=tmp_path / "d2b" / "investigations",
            )
        )
        svc3.create(
            "acme.example",
            overrides={
                "target_id": "case_unpinned_roe",
                "scope": ScopeConfig(
                    profile=OperationalProfile.DEEP,
                    allow_domains=["acme.example"],
                    require_signed_roe=False,
                    roe=None,
                ).model_dump(mode="json"),
            },
        )
        # Attach self-signed / unpinned RoE in persisted config_json
        erkg3_cfg = svc3._open_store("case_unpinned_roe")
        try:
            inv3 = erkg3_cfg.get_investigation("case_unpinned_roe")
            assert inv3 is not None
            inv3.config.scope.roe = roe_unpinned
            erkg3_cfg.update_investigation(
                "case_unpinned_roe",
                config_json=inv3.config.model_dump_json(),
            )
        finally:
            erkg3_cfg.close()
        with pytest.raises(RoEValidationError):
            svc3.ingest_case_scan("case_unpinned_roe", vhost_nuclei, filename="n.jsonl")
        erkg3 = svc3._open_store("case_unpinned_roe")
        try:
            assert len(erkg3.list_artifacts("case_unpinned_roe")) == 1  # only seed
        finally:
            erkg3.close()


# ════════════════════════════════════════════════════════════════════════
# 3-6. Secrets Scrubbing, ProofPack v3 Tamper Detection, Epistemic Promotion,
#      LF-11/LF-03/LF-12/LF-15/LF-19, 10 YAML Rules & HTML/MD/DOCX/PDF Deliverables
# ════════════════════════════════════════════════════════════════════════


class TestSecretsProofPackEpistemicAndDeliverables:
    def test_end_to_end_secrets_proofpack_epistemic_rules_and_deliverables(self, tmp_path: Path, monkeypatch):
        _enable_test_ee_license(tmp_path, monkeypatch)
        svc, cid, priv_pem, pub_b64 = _make_service_and_case(tmp_path, monkeypatch)

        # 1) Nmap XML with vulners CVE-2023-38408 + shared tls_sha256 + secret script-args
        r_nmap = svc.ingest_case_scan(cid, _nmap_in_scope_with_secrets(), filename="nmap.xml")
        assert r_nmap["scanner"] == "nmap"
        assert r_nmap["redactions_applied"] >= 2
        assert r_nmap["stored_artifact_sha256"] != r_nmap["raw_upload_sha256"]

        erkg = svc._open_store(cid)
        try:
            vuln = erkg.get_entity_by_value(cid, EntityType.VULNERABILITY, "CVE-2023-38408")
            assert vuln is not None
            ip_ent = erkg.get_entity_by_value(cid, EntityType.IP, "203.0.113.10")
            assert ip_ent is not None
            claim_after_nmap = next(
                c for c in erkg.list_claims(cid, subject_id=ip_ent.entity_id, predicate=EdgeType.HAS_VULNERABILITY.value)
                if c.object_id == vuln.entity_id
            )
            assert claim_after_nmap.status == EpistemicStatus.SINGLE_SOURCE_LEAD

            # LF-11 lean PORT check vs SERVICE richness
            ports = erkg.list_entities(cid, types=[EntityType.PORT])
            services = erkg.list_entities(cid, types=[EntityType.SERVICE])
            assert ports and services
            for p in ports:
                p_claims = {c.predicate for c in erkg.list_claims(cid, subject_id=p.entity_id)}
                assert "HAS_ATTRIBUTE:product" not in p_claims
                assert "HAS_ATTRIBUTE:version" not in p_claims
                assert "HAS_ATTRIBUTE:cpe_23" not in p_claims
                assert "HAS_ATTRIBUTE:http_title" not in p_claims
                assert "HAS_ATTRIBUTE:tls_sha256" not in p_claims
            assert any(
                "product" in s.metadata and "tls_sha256" in s.metadata
                for s in services
            )
            # SERVICE -> ASSOCIATED_WITH -> PORT link exists
            assert any(
                c.predicate == EdgeType.ASSOCIATED_WITH.value
                and c.subject_id in {s.entity_id for s in services}
                and c.object_id in {p.entity_id for p in ports}
                for c in erkg.list_claims(cid)
            )
        finally:
            erkg.close()

        # 2) BBOT passive overlap (module="crt" -> upstream:crt.sh) -> CORROBORATED alongside nmap (tool:nmap)
        bbot_overlap = (
            json.dumps({
                "type": "DNS_NAME",
                "data": "app.acme.example",
                "module": "crt",
                "resolved_hosts": ["203.0.113.10"],
                "scope_distance": 0,
            }).encode("utf-8")
            + b"\n"
        )
        svc.ingest_case_scan(cid, bbot_overlap, filename="bbot.ndjson")

        erkg = svc._open_store(cid)
        try:
            sub_ent = erkg.get_entity_by_value(cid, EntityType.SUBDOMAIN, "app.acme.example")
            assert sub_ent is not None
            id_claim = next(
                c for c in erkg.list_claims(cid, subject_id=sub_ent.entity_id, predicate=EdgeType.IDENTIFIED_AS.value)
            )
            assert id_claim.status == EpistemicStatus.CORROBORATED
        finally:
            erkg.close()

        # 3) Nuclei JSONL with active CVE-2023-38408 + /.env + secrets + redirect escape + LF-15 gravatar
        r_nuclei = svc.ingest_case_scan(cid, _nuclei_with_secrets_and_escape(), filename="nuclei.jsonl")
        assert r_nuclei["scanner"] == "nuclei"
        assert r_nuclei["redactions_applied"] >= 4
        assert r_nuclei["quarantined_out_of_scope"] >= 2  # redirect escape + 1.gravatar.com

        eng_store = EngagementStore(Path(svc.engine().state_root()).resolve() / "engagements.sqlite3")
        try:
            oos_rows = eng_store.list_out_of_scope(r_nuclei["engagement_id"])
            assert any(o.reason.value == "NUCLEI_REDIRECT_ESCAPE" for o in oos_rows)
            assert any("gravatar" in o.raw_target.lower() for o in oos_rows)
            assert not any(
                "evil.outside.test" in a.hostnames
                for a in eng_store.list_assets(r_nuclei["engagement_id"])
            )
        finally:
            eng_store.close()

        # Check CONFIRMED promotion + 10 YAML rules triggered
        erkg = svc._open_store(cid)
        try:
            vuln = erkg.get_entity_by_value(cid, EntityType.VULNERABILITY, "CVE-2023-38408")
            ip_ent = erkg.get_entity_by_value(cid, EntityType.IP, "203.0.113.10")
            claim_after_nuclei = next(
                c for c in erkg.list_claims(cid, subject_id=ip_ent.entity_id, predicate=EdgeType.HAS_VULNERABILITY.value)
                if c.object_id == vuln.entity_id
            )
            assert claim_after_nuclei.status == EpistemicStatus.CONFIRMED
            assert claim_after_nuclei.confidence >= 0.90

            # Escaped host and LF-15 host must never enter Case ERKG, assets, or Attack Paths
            ent_vals = {e.canonical_value for e in erkg.list_entities(cid)}
            assert "https://evil.outside.test/.env" not in ent_vals
            assert "evil.outside.test" not in ent_vals
            assert "outside.test" not in ent_vals
            assert not any("evil.outside.test" in v for v in ent_vals)
            assert "1.gravatar.com" not in ent_vals
            assert not any(
                "evil.outside.test" in str(f.get("evidence_summary") or "")
                for f in r_nuclei["attack_paths"]
            )

            # Check LF-03/LF-12 no internal bookkeeping attributes emitted by scanner ingest
            for cl in erkg.list_claims(cid):
                if cl.predicate.startswith("HAS_ATTRIBUTE:") and "seed" not in cl.independent_sources:
                    assert is_visible_finding_claim(cl.predicate)
        finally:
            erkg.close()

        triggered_ids = {f["rule_id"] for f in r_nuclei["attack_paths"]}
        assert "kev_high_epss_exposed" in triggered_ids
        assert "exposed_sensitive_endpoint" in triggered_ids
        assert "shared_infra_cluster" in triggered_ids

        # 4) Export signed ProofPack v3 .osintcase.zip and verify + 1-byte tamper test
        bundle_path = tmp_path / "case_p5.osintcase.zip"
        _zip_bytes, manifest = export_case_bundle(
            svc.engine().state_root(),
            cid,
            bundle_path,
            sign_key=priv_pem,
            signer_key_id="firm-p5",
        )
        assert manifest["signed"] is True
        assert any(k.startswith("raw/ingest_") for k in manifest["files"])
        ver_ok = verify_case_bundle(
            bundle_path,
            trusted_pubkey=pub_b64,
            roe_trusted_pubkeys=[pub_b64],
            require_signature=True,
        )
        assert ver_ok.valid is True
        assert ver_ok.chain_valid is True

        # Flip 1 byte in bundled raw/ingest_* artifact inside zip -> verify_case_bundle MUST FAIL
        tampered_zip = tmp_path / "case_p5_tampered.osintcase.zip"
        with zipfile.ZipFile(bundle_path, "r") as zin, zipfile.ZipFile(
            tampered_zip, "w", compression=zipfile.ZIP_DEFLATED
        ) as zout:
            flipped = False
            for info in zin.infolist():
                payload = zin.read(info.filename)
                if not flipped and info.filename.startswith("raw/ingest_") and payload:
                    payload = bytes([payload[0] ^ 0x01]) + payload[1:]
                    flipped = True
                zout.writestr(info, payload)
            assert flipped is True
        ver_tampered = verify_case_bundle(
            tampered_zip,
            trusted_pubkey=pub_b64,
            roe_trusted_pubkeys=[pub_b64],
            require_signature=True,
        )
        assert ver_tampered.valid is False

        # 5) Render HTML, Markdown, EE DOCX & EE PDF and inspect structure + secrets + LF-03/LF-19
        rep_md = svc.report(cid, fmt="md")
        rep_html = svc.report(cid, fmt="html")
        assert rep_md["status"] == "complete"
        assert rep_html["status"] == "complete"

        md_text = rep_md["content"]
        html_text = rep_html["content"]
        assert "CISA KEV" in md_text and "Exposed Sensitive" in md_text
        assert "CISA KEV" in html_text and "CVE-2023-38408" in html_text

        # Sequential section numbering check (LF-19) in Markdown headers `## N. ...`
        md_nums = [int(m.group(1)) for m in re.finditer(r"^##\s+(\d+)\.\s+", md_text, flags=re.MULTILINE)]
        assert md_nums == list(range(1, len(md_nums) + 1))

        # Verify LF-12 Executive Summary claim counts align with visible findings
        rep_json = svc.report(cid, fmt="json")
        assert rep_json["status"] == "complete"
        dossier = json.loads(rep_json["content"])
        erkg_store = svc._open_store(cid)
        try:
            erkg_vis_claims = [c for c in erkg_store.list_claims(cid) if is_visible_finding_claim(c.predicate)]
        finally:
            erkg_store.close()
        assert dossier["summary"]["claim_count"] == len(erkg_vis_claims)
        assert sum(dossier["summary"]["claim_statuses"].values()) == dossier["summary"]["claim_count"]
        assert dossier["summary"]["correlated_finding_count"] >= 3

        # Always check the core artifacts, even without the optional renderers.
        from importlib.util import find_spec

        docx_text = pdf_text = ""
        if find_spec("docx") is not None:
            from docx import Document

            rep_docx = svc.report(cid, fmt="docx")
            assert rep_docx["status"] == "complete"
            # Inspect DOCX paragraphs & tables
            doc = Document(io.BytesIO(rep_docx["content_bytes"]))
            docx_text = "\n".join(
                [p.text for p in doc.paragraphs]
                + [cell.text for tbl in doc.tables for row in tbl.rows for cell in row.cells]
            )
            assert "CVE-2023-38408" in docx_text
            assert "CISA KEV" in docx_text

        if find_spec("reportlab") is not None:
            rep_pdf = svc.report(cid, fmt="pdf")
            assert rep_pdf["status"] == "complete"
            # Inspect PDF text via pypdf
            pdf = PdfReader(io.BytesIO(rep_pdf["content_bytes"]))
            pdf_text = "\n".join((page.extract_text() or "") for page in pdf.pages)
            assert "CVE-2023-38408" in pdf_text
            assert "CISA KEV" in pdf_text

        # 6) Assert ZERO secrets leaked across EVERY disk file, SQLite byte dump, ProofPack zip, & deliverables
        secrets = (
            "SECRET_VULNERS_KEY_123",
            "SECRET_SMB_PASS_456",
            "SECRET_BEARER_TOK_789",
            "SECRET_COOKIE_VAL_321",
            "SECRET_XAPI_654",
            "SIG_SECRET_JWT_987",
        )
        case_dir = svc.engine().paths(cid).root
        raw_blobs: list[bytes] = [
            (case_dir / "erkg.sqlite3").read_bytes(),
            (Path(svc.engine().state_root()).resolve() / "engagements.sqlite3").read_bytes(),
            md_text.encode("utf-8"),
            html_text.encode("utf-8"),
            docx_text.encode("utf-8"),
            pdf_text.encode("utf-8"),
        ]
        for raw_file in (case_dir / "raw").glob("ingest_*"):
            raw_blobs.append(raw_file.read_bytes())
        with zipfile.ZipFile(bundle_path, "r") as zf:
            for member in zf.namelist():
                raw_blobs.append(zf.read(member))

        for secret in secrets:
            s_bytes = secret.encode("utf-8")
            for blob in raw_blobs:
                assert s_bytes not in blob, f"Secret {secret} leaked in artifact/db/deliverable!"


# ════════════════════════════════════════════════════════════════════════
# 7. CLI & REST API Security, Auth, CSRF, Cache-Control & Chunked 413 Abort
# ════════════════════════════════════════════════════════════════════════


class TestCliAndRestIngestSecurity:
    def test_cli_ingest_case_and_strict_scope_exit_code(self, tmp_path: Path, monkeypatch, capsys):
        _svc, cid, _priv, _pub = _make_service_and_case(tmp_path, monkeypatch)
        nmap_path = tmp_path / "scan.xml"
        nmap_path.write_bytes(_nmap_in_scope_with_secrets())

        rc_ok = cli_main(["ingest", "case", cid, str(nmap_path), "--json"])
        assert rc_ok == 0
        out_ok = json.loads(capsys.readouterr().out)
        assert out_ok["case_id"] == cid
        assert out_ok["attack_paths_triggered"] >= 1

        # Out-of-scope file with --strict-scope returns exit code 2 cleanly
        bad_bbot = tmp_path / "bad_bbot.ndjson"
        bad_bbot.write_text(
            json.dumps({"type": "DNS_NAME", "data": "outside.example.org", "scope_distance": 1}) + "\n",
            encoding="utf-8",
        )
        rc_rej = cli_main(["ingest", "case", cid, str(bad_bbot), "--strict-scope", "--json"])
        assert rc_rej == 2
        out_rej = json.loads(capsys.readouterr().out)
        assert out_rej["status"] == "rejected"
        assert out_rej["code"] == "ingest_rejected_strict_scope"

    def test_rest_ingest_auth_csrf_nocache_and_chunked_413(self, tmp_path: Path, monkeypatch):
        svc, cid, _priv, _pub = _make_service_and_case(tmp_path, monkeypatch)
        token = "phase5-test-bearer-token"
        monkeypatch.setenv("AI_OSINT_HUB_API_TOKEN", token)
        cap = 128 * 1024
        eng_store = EngagementStore(Path(svc.engine().state_root()).resolve() / "engagements.sqlite3")
        app = create_app(svc, engagement_store=eng_store, import_max_body_bytes=cap)

        try:
            with TestClient(app) as client:
                # 1. Missing Bearer header -> 401
                r_no_auth = client.post(
                    f"/api/investigations/{cid}/ingest",
                    files={"file": ("scan.xml", _nmap_in_scope_with_secrets(), "application/xml")},
                )
                assert r_no_auth.status_code == 401

                # 2. Query string ?token= alone must still return 401 (LF-02 header-only)
                r_qs_auth = client.post(
                    f"/api/investigations/{cid}/ingest?token={token}",
                    files={"file": ("scan.xml", _nmap_in_scope_with_secrets(), "application/xml")},
                )
                assert r_qs_auth.status_code == 401

                # 3. Cross-origin CSRF -> 403
                r_csrf = client.post(
                    f"/api/investigations/{cid}/ingest",
                    headers={"Authorization": f"Bearer {token}", "Origin": "https://evil.example"},
                    files={"file": ("scan.xml", _nmap_in_scope_with_secrets(), "application/xml")},
                )
                assert r_csrf.status_code == 403

                # 4. Valid authorized upload -> 200 + Cache-Control: no-cache (LF-13)
                r_ok = client.post(
                    f"/api/investigations/{cid}/ingest",
                    headers={"Authorization": f"Bearer {token}"},
                    files={"file": ("scan.xml", _nmap_in_scope_with_secrets(), "application/xml")},
                    data={"strict_scope": "false"},
                )
                assert r_ok.status_code == 200
                assert r_ok.headers.get("cache-control") == "no-cache"
                body = r_ok.json()
                assert body["attack_paths_triggered"] >= 1
                assert body["redactions_applied"] >= 2

            # 5. Chunked transfer-encoding (no Content-Length) exceeding 128 KiB aborts 413 early
            chunks_yielded = 0

            async def _run_chunked() -> httpx.Response:
                nonlocal chunks_yielded

                async def _stream():
                    nonlocal chunks_yielded
                    boundary = b"----p5boundary"
                    yield (
                        b"--" + boundary + b"\r\n"
                        b'Content-Disposition: form-data; name="file"; filename="big.xml"\r\n'
                        b"Content-Type: application/xml\r\n\r\n"
                    )
                    for _ in range(32):
                        chunks_yielded += 1
                        yield b"X" * 32768
                    yield b"\r\n--" + boundary + b"--\r\n"

                transport = httpx.ASGITransport(app=app)
                async with httpx.AsyncClient(transport=transport, base_url="http://testserver") as ac:
                    return await ac.post(
                        f"/api/investigations/{cid}/ingest",
                        headers={
                            "Authorization": f"Bearer {token}",
                            "Content-Type": "multipart/form-data; boundary=----p5boundary",
                        },
                        content=_stream(),
                    )

            r_chunk = asyncio.run(_run_chunked())
            assert r_chunk.status_code == 413
            assert chunks_yielded < 10
        finally:
            eng_store.close()


# ════════════════════════════════════════════════════════════════════════
# 8. Regressions for the 2 Parked Live-Fire Bugs
# ════════════════════════════════════════════════════════════════════════


class TestParkedLiveFireRegressions:
    def test_gravatar_and_maigret_emit_zero_detached_service_nodes(self):
        # Gravatar exists=True connects every node (including gravatar & twitter services)
        grav_hit = json.dumps({
            "email": "alice@example.org",
            "md5": "a" * 32,
            "sha256": "b" * 64,
            "exists": True,
            "profile": {
                "displayName": "Alice Example",
                "preferredUsername": "alice42",
                "profileUrl": "https://gravatar.com/alice42",
                "thumbnailUrl": "https://1.gravatar.com/avatar/aaa",
                "accounts": [{"shortname": "github", "username": "alicegh", "url": "https://github.com/alicegh", "verified": True}],
            },
        })
        out_hit = gravatar_lookup.parse(grav_hit, "alice@example.org")
        endpoints_hit = {
            (r.subject_type.value, r.subject_value.lower()) for r in out_hit.relations
        } | {
            (r.object_type.value, r.object_value.lower()) for r in out_hit.relations
        }
        for ent in out_hit.entities:
            assert (ent.type.value, ent.value.lower()) in endpoints_hit, f"Detached gravatar node: {ent}"

        # Gravatar exists=False does NOT leave a floating gravatar SERVICE node
        grav_miss = json.dumps({
            "email": "nobody@example.org",
            "md5": "c" * 32,
            "sha256": "d" * 64,
            "exists": False,
            "profile": {},
        })
        out_miss = gravatar_lookup.parse(grav_miss, "nobody@example.org")
        assert not any(e.type is EntityType.SERVICE for e in out_miss.entities)

        # Maigret JSON & text connect githubgist [github] SERVICE nodes via ASSOCIATED_WITH
        mg_json = json.dumps({
            "GitHubGist [GitHub]": {
                "status": {"is_claimed": True},
                "url_user": "https://gist.github.com/alice",
            }
        })
        mg_out = maigret.parse(mg_json, "alice")
        assert any(
            r.subject_type is EntityType.SOCIAL_PROFILE
            and r.subject_value == "https://gist.github.com/alice"
            and r.predicate is EdgeType.ASSOCIATED_WITH
            and r.object_type is EntityType.SERVICE
            and r.object_value == "githubgist [github]"
            for r in mg_out.relations
        )

    def test_max_iterations_terminated_status_consistency_and_workbench_assets(self, tmp_path: Path, monkeypatch):
        svc, cid, _priv, _pub = _make_service_and_case(tmp_path, monkeypatch, case_id="case_max_iter")
        store = svc._open_store(cid)
        try:
            store.finish_investigation(cid, RunStatus.TERMINATED, "max_iterations")
        finally:
            store.close()

        app = create_app(svc)
        with TestClient(app) as client:
            payload = client.get(f"/api/investigations/{cid}").json()
            assert payload["investigation"]["status"] == "terminated"
            assert payload["investigation"]["stop_reason"] == "max_iterations"
            listed = client.get("/api/investigations").json()["investigations"]
            row = next(item for item in listed if item["target_id"] == cid)
            assert row["status"] == "terminated"
            assert row["stop_reason"] == "max_iterations"

        app_js = (REPO_ROOT / "hub" / "static" / "workbench" / "app.js").read_text(encoding="utf-8")
        styles_css = (REPO_ROOT / "hub" / "static" / "workbench" / "styles.css").read_text(encoding="utf-8")
        assert "canonicalStatusMeta" in app_js
        assert "syncStatusFromInvestigation" in app_js
        assert "settleCompleted(inv.status, inv.stop_reason)" in app_js
        assert ".pill.terminated" in styles_css

    def test_bbot_crt_double_counting_and_unattributed_aggregator(
        self,
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        from hub.erkg.ingestion import EvidenceIngestor
        from hub.tools.parsers import crtsh_lookup

        svc, cid, _priv, _pub = _make_service_and_case(
            tmp_path,
            monkeypatch,
            case_id="case_bbot_lineage",
            allow_domains=["acme.example"],
            allow_cidrs=["203.0.113.0/24"],
        )

        # 1. Seed crtsh_lookup claim for sub1.acme.example and sub2.acme.example
        store = svc._open_store(cid)
        try:
            art_crt = store.add_artifact_dict(
                investigation_id=cid,
                source_tool="crtsh_lookup",
                invocation_params_hash="crtsh_seed_hash",
                raw_evidence_snippet="crt.sh SAN entry",
                raw_output_sha256="c" * 64,
                parser_version="2.0.0",
            ) if hasattr(store, "add_artifact_dict") else None
            if art_crt is None:
                from hub.models import EvidenceArtifact
                art_obj = EvidenceArtifact(
                    artifact_id="art_crtsh_lineage",
                    investigation_id=cid,
                    source_tool="crtsh_lookup",
                    invocation_params_hash="crtsh_seed_hash",
                    timestamp_utc=datetime.now(timezone.utc).isoformat(),
                    raw_evidence_snippet="crt.sh SAN entry",
                    raw_output_sha256="c" * 64,
                    parser_version="2.0.0",
                )
                store.add_artifact(art_obj)
                art_crt_id = art_obj.artifact_id
            else:
                art_crt_id = art_crt
            parsed_crt = crtsh_lookup.parse(
                json.dumps({
                    "domain": "acme.example",
                    "subdomains": ["crtdup.acme.example", "unattr.acme.example", "cross.acme.example"],
                    "issuer_orgs": [],
                    "entries": [],
                }),
                target="acme.example",
            )
            EvidenceIngestor(store).ingest(
                cid,
                parsed_crt,
                artifact_id=art_crt_id,
                tool_id="crtsh_lookup",
                accepted_types=[EntityType.SUBDOMAIN, EntityType.DOMAIN],
                timestamp=datetime.now(timezone.utc).isoformat(),
            )
        finally:
            store.close()

        # 2. BBOT with module="crt" -> same canonical upstream:crt.sh -> must stay SINGLE_SOURCE_LEAD (<= 0.65)
        bbot_crt = (
            json.dumps({
                "type": "DNS_NAME",
                "data": "crtdup.acme.example",
                "module": "crt",
                "scope_distance": 0,
            }).encode("utf-8")
            + b"\n"
        )
        svc.ingest_case_scan(cid, bbot_crt, filename="bbot_crt.ndjson")

        # 3. Unattributed BBOT (missing module) -> unattributed:bbot -> must NOT corroborate
        bbot_unattr = (
            json.dumps({
                "type": "DNS_NAME",
                "data": "unattr.acme.example",
                "scope_distance": 0,
            }).encode("utf-8")
            + b"\n"
        )
        svc.ingest_case_scan(cid, bbot_unattr, filename="bbot_unattr.ndjson")

        # 4. BBOT with distinct upstream module="urlscan" -> independent origin -> CORROBORATED
        bbot_urlscan = (
            json.dumps({
                "type": "DNS_NAME",
                "data": "cross.acme.example",
                "module": "urlscan",
                "scope_distance": 0,
            }).encode("utf-8")
            + b"\n"
        )
        svc.ingest_case_scan(cid, bbot_urlscan, filename="bbot_urlscan.ndjson")

        store = svc._open_store(cid)
        try:
            for host in ("crtdup.acme.example", "unattr.acme.example"):
                ent = store.get_entity_by_value(cid, EntityType.SUBDOMAIN, host)
                assert ent is not None
                id_claim = next(
                    c for c in store.list_claims(cid, subject_id=ent.entity_id)
                    if c.predicate == EdgeType.IDENTIFIED_AS.value
                )
                assert id_claim.status == EpistemicStatus.SINGLE_SOURCE_LEAD, host
                assert id_claim.confidence <= 0.65, host

            cross_ent = store.get_entity_by_value(cid, EntityType.SUBDOMAIN, "cross.acme.example")
            assert cross_ent is not None
            cross_claim = next(
                c for c in store.list_claims(cid, subject_id=cross_ent.entity_id)
                if c.predicate == EdgeType.IDENTIFIED_AS.value
            )
            assert cross_claim.status == EpistemicStatus.CORROBORATED
        finally:
            store.close()
