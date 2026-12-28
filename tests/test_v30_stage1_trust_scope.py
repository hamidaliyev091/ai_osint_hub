"""Stage 1 v3.0-alpha acceptance tests: trust, epistemic integrity, and scope hardening."""

from __future__ import annotations

import asyncio
import inspect
import io
import json
import sqlite3
import sys
import zipfile

import httpcore
import pytest
from pydantic import ValidationError

from hub import bundle, credentials, reporting
from hub.ai import config as ai_config
from hub.api.cases import _scope_dict
from hub.api.deps import InvestigateRequest
from hub.cli import _parse_scope, build_parser
from hub.erkg.confidence import assess, confidence_explanation, unique_sources
from hub.erkg.ingestion import EvidenceIngestor
from hub.erkg.resolution import split_hostname
from hub.erkg.store import ERKGStore
from hub.extractors import extract_phones
from hub.intake import MultiClueIntake
from hub.investigation.engine import EngineError, InvestigationEngine
from hub.models import (
    ClaimSource,
    EntityType,
    EpistemicStatus,
    ErrorCode,
    OperationalProfile,
    ScopeConfig,
    utc_now,
)
from hub.security import policy, vault
from hub.tools import capabilities
from hub.tools.builtin import _http
from hub.tools.parsers import crtsh_lookup, dns_lookup, subfinder
from hub.tools.runtime import MAX_SUBPROCESS_OUTPUT_BYTES, _communicate_bounded
from tests import support


# ════════════════════════════════════════════════════════════════════════
# 1. Upstream-lineage corroboration & SEED_SOURCE explanation consistency
# ════════════════════════════════════════════════════════════════════════

class TestUpstreamLineageAndSeedFix:
    def test_crtsh_and_subfinder_crtsh_collapse_to_single_upstream(self):
        sources = [
            ClaimSource(
                source_tool="crtsh_lookup",
                upstream_origin="crt.sh",
                reliability=0.80,
                artifact_id="art_1",
                direct=True,
            ),
            ClaimSource(
                source_tool="subfinder",
                upstream_origin="crtsh",
                reliability=0.85,
                artifact_id="art_2",
                direct=True,
            ),
        ]
        unique = unique_sources(sources)
        assert list(unique.keys()) == ["upstream:crt.sh"]
        status, confidence = assess(sources)
        assert status == EpistemicStatus.SINGLE_SOURCE_LEAD
        assert confidence <= 0.65

    def test_ingestion_pipeline_upstream_dedup_vs_active_dns_corroboration(self, tmp_path):
        db_path = tmp_path / "upstream_lineage.sqlite3"
        store = ERKGStore(db_path)
        try:
            support.bootstrap(store)
            ingestor = EvidenceIngestor(store)

            art_crt = support.artifact(store, "crtsh_lookup")
            crt_out = crtsh_lookup.parse(
                json.dumps({
                    "domain": "example.com",
                    "subdomains": ["api.example.com"],
                    "issuer_orgs": [],
                    "entries": [],
                }),
                target="example.com",
            )
            ingestor.ingest(
                support.DEFAULT_INV, crt_out, artifact_id=art_crt,
                tool_id="crtsh_lookup", accepted_types=[EntityType.SUBDOMAIN], timestamp=utc_now(),
            )

            art_sf = support.artifact(store, "subfinder")
            sf_out = subfinder.parse(
                json.dumps({"host": "api.example.com", "input": "example.com", "source": "https://crt.sh/"}),
                target="example.com",
            )
            ingestor.ingest(
                support.DEFAULT_INV, sf_out, artifact_id=art_sf,
                tool_id="subfinder", accepted_types=[EntityType.SUBDOMAIN], timestamp=utc_now(),
            )

            sub_ent = store.get_entity_by_value(support.DEFAULT_INV, EntityType.SUBDOMAIN, "api.example.com")
            assert sub_ent is not None
            claims = [
                c for c in store.list_claims(support.DEFAULT_INV, subject_id=sub_ent.entity_id)
                if c.predicate == "IDENTIFIED_AS"
            ]
            assert claims
            assert claims[0].status == EpistemicStatus.SINGLE_SOURCE_LEAD
            assert claims[0].confidence <= 0.65
            assert len(claims[0].independent_sources) == 1
            claim_id = claims[0].claim_id
        finally:
            store.close()

        # Reopen from disk and check reporting dossier keeps 1 independent origin/source.
        reopened = ERKGStore(db_path)
        try:
            reloaded_claim = reopened.get_claim(claim_id)
            assert reloaded_claim is not None
            assert len(reloaded_claim.independent_sources) == 1
            assert reloaded_claim.status == EpistemicStatus.SINGLE_SOURCE_LEAD
            assert reloaded_claim.confidence <= 0.65

            dossier = reporting.build_dossier(reopened, support.DEFAULT_INV)
            sub_payload = next(
                e for e in dossier["entities"]
                if e["type"] == "subdomain" and e["value"] == "api.example.com"
            )
            ident_claim = next(c for c in sub_payload["claims"] if c["predicate"] == "IDENTIFIED_AS")
            assert len(ident_claim["independent_sources"]) == 1
            assert ident_claim["independent_origins"] == ["upstream:crt.sh"]
            assert ident_claim["status"] == EpistemicStatus.SINGLE_SOURCE_LEAD.value

            # Active DNS brings a genuinely independent upstream ("upstream:active_dns").
            art_dns = support.artifact(reopened, "dns_lookup")
            dns_out = dns_lookup.parse(
                json.dumps({
                    "target": "api.example.com",
                    "addresses": [{"ip": "93.184.216.34", "family": "IPv4"}],
                    "records": {"TXT": ["v=spf1 -all"]},
                }),
                target="api.example.com",
            )
            EvidenceIngestor(reopened).ingest(
                support.DEFAULT_INV, dns_out, artifact_id=art_dns,
                tool_id="dns_lookup", accepted_types=[EntityType.SUBDOMAIN], timestamp=utc_now(),
            )

            updated = reopened.get_claim(claim_id)
            assert updated is not None
            assert updated.status in (EpistemicStatus.CORROBORATED, EpistemicStatus.CONFIRMED)
            assert updated.confidence >= 0.85
            assert len(updated.independent_sources) == 2
        finally:
            reopened.close()

    def test_theharvester_excludes_crtsh_flag(self):
        cap = capabilities.get_tool("theharvester")
        assert cap is not None
        flags_joined = " ".join(cap.invocation.extra_flags)
        assert "crtsh" not in flags_joined

    def test_legacy_claim_artifacts_schema_migrates_upstream_origin(self, tmp_path):
        db_path = tmp_path / "legacy_v200.sqlite3"
        conn = sqlite3.connect(str(db_path))
        conn.executescript(
            """
            CREATE TABLE investigations (
                investigation_id TEXT PRIMARY KEY,
                target_id TEXT NOT NULL,
                raw_input TEXT NOT NULL,
                created_at TEXT NOT NULL,
                updated_at TEXT NOT NULL,
                status TEXT NOT NULL,
                stop_reason TEXT,
                seed_entity_ids_json TEXT NOT NULL,
                config_json TEXT NOT NULL
            );
            CREATE TABLE contradictions (
                contradiction_id TEXT PRIMARY KEY,
                investigation_id TEXT NOT NULL,
                subject_id TEXT NOT NULL,
                predicate TEXT NOT NULL,
                claim_a TEXT NOT NULL,
                claim_b TEXT NOT NULL,
                detected_at TEXT NOT NULL,
                resolved INTEGER NOT NULL DEFAULT 0
            );
            CREATE TABLE execution_ledger (
                ledger_id TEXT PRIMARY KEY,
                investigation_id TEXT NOT NULL,
                entity_id TEXT NOT NULL,
                tool_id TEXT NOT NULL,
                param_hash TEXT NOT NULL,
                status TEXT NOT NULL,
                error_code TEXT,
                artifact_id TEXT,
                run_at TEXT NOT NULL,
                duration_ms INTEGER NOT NULL DEFAULT 0,
                error_message TEXT NOT NULL DEFAULT ''
            );
            CREATE TABLE claim_artifacts (
                claim_id TEXT NOT NULL,
                artifact_id TEXT NOT NULL,
                source_tool TEXT NOT NULL,
                snippet TEXT NOT NULL DEFAULT '',
                direct INTEGER NOT NULL DEFAULT 1,
                PRIMARY KEY (claim_id, artifact_id, source_tool)
            );
            INSERT INTO claim_artifacts (claim_id, artifact_id, source_tool, snippet, direct)
            VALUES ('clm_1', 'art_1', 'crtsh_lookup', 'legacy row', 1);
            """
        )
        conn.commit()
        conn.close()

        store = ERKGStore(db_path)
        try:
            cols = {
                row["name"]
                for row in store._conn.execute("PRAGMA table_info(claim_artifacts)").fetchall()
            }
            assert "upstream_origin" in cols
            sources = store.get_claim_sources("clm_1")
            assert len(sources) == 1
            assert sources[0].upstream_origin == ""
        finally:
            store.close()

    def test_confidence_explanation_excludes_seed_source(self):
        sources = [
            ClaimSource(source_tool="seed", reliability=0.90, artifact_id="a0", direct=True),
            ClaimSource(source_tool="holehe", reliability=0.85, artifact_id="a1", direct=True),
        ]
        status, confidence = assess(sources)
        expl = confidence_explanation(sources)
        assert status == EpistemicStatus.SINGLE_SOURCE_LEAD
        assert expl["status"] == EpistemicStatus.SINGLE_SOURCE_LEAD.value
        assert expl["confidence"] == confidence <= 0.65
        assert expl["rule"] == "single_source_cap_0.65"
        assert "seed" not in expl["independent_sources"]


# ════════════════════════════════════════════════════════════════════════
# 2. DNS-rebinding TOCTOU pinning (_PinnedIPBackend)
# ════════════════════════════════════════════════════════════════════════

class _FakeHttpStream(httpcore.AsyncNetworkStream):
    def __init__(self, payload: bytes, sni_log: list[str | None], *, fail_on_read: bool = False):
        self._buf = io.BytesIO(payload)
        self._sni_log = sni_log
        self._fail_on_read = fail_on_read

    async def read(self, max_bytes: int, timeout: float | None = None) -> bytes:
        if self._fail_on_read:
            raise OSError("unexpected read")
        return self._buf.read(max_bytes)

    async def write(self, buffer: bytes, timeout: float | None = None) -> None:
        return None

    async def aclose(self) -> None:
        return None

    async def start_tls(
        self,
        ssl_context,
        server_hostname: str | None = None,
        timeout: float | None = None,
    ) -> httpcore.AsyncNetworkStream:
        self._sni_log.append(server_hostname)
        return self

    def get_extra_info(self, info: str):
        if info == "ssl_object":
            return None
        return None


class _RecordingBackend(httpcore.AsyncNetworkBackend):
    def __init__(self, responders: dict[str, bytes]):
        self.responders = responders
        self.connect_calls: list[tuple[str, int]] = []
        self.sni_hosts: list[str | None] = []

    async def connect_tcp(
        self,
        host: str,
        port: int,
        timeout: float | None = None,
        local_address: str | None = None,
        socket_options=None,
    ) -> httpcore.AsyncNetworkStream:
        self.connect_calls.append((host, port))
        payload = self.responders.get(
            host,
            b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok",
        )
        return _FakeHttpStream(payload, self.sni_hosts)

    async def connect_unix_socket(
        self, path: str, timeout: float | None = None, socket_options=None
    ) -> httpcore.AsyncNetworkStream:
        raise NotImplementedError

    async def sleep(self, seconds: float) -> None:
        await asyncio.sleep(seconds)


class TestDnsRebindingPinning:
    def test_fetch_safe_pins_resolved_ip_preserves_sni_and_repins_redirects(self, monkeypatch):
        dns_calls = {"rebind.example": 0, "hop2.example": 0}

        def fake_getaddrinfo(host, port=None, *args, **kwargs):
            h = str(host).lower()
            if h == "rebind.example":
                dns_calls["rebind.example"] += 1
                # Call 1 (policy pre-validation): public IP 1.1.1.1; any later lookup would return loopback!
                ip = "1.1.1.1" if dns_calls["rebind.example"] == 1 else "127.0.0.1"
                return [(2, 1, 6, "", (ip, 0))]
            if h == "hop2.example":
                dns_calls["hop2.example"] += 1
                return [(2, 1, 6, "", ("93.184.216.34", 0))]
            if h == "evil-rebind.example":
                return [(2, 1, 6, "", ("127.0.0.1", 0))]
            raise OSError(f"unexpected DNS lookup for {h}")

        monkeypatch.setattr(policy.socket, "getaddrinfo", fake_getaddrinfo)

        # Case A: Single HTTPS request under rebinding DNS preserves SNI and connects to 1.1.1.1 only.
        backend_a = _RecordingBackend({
            "1.1.1.1": b"HTTP/1.1 200 OK\r\nContent-Length: 6\r\nConnection: close\r\n\r\npinned",
        })
        client_a = _http.make_client(timeout_sec=5)
        client_a._transport._pool._network_backend = _http._PinnedIPBackend(backend_a)
        res_a = asyncio.run(_http.fetch_safe(client_a, "https://rebind.example/secret"))
        asyncio.run(client_a.aclose())
        assert res_a.ok, res_a.error
        assert res_a.body == b"pinned"
        assert backend_a.connect_calls == [("1.1.1.1", 443)]
        assert backend_a.sni_hosts == ["rebind.example"]
        assert all(host != "127.0.0.1" for host, _ in backend_a.connect_calls)

        # Case B: Redirect hop to second public host re-pins cleanly, and hop to loopback fails closed.
        dns_calls["rebind.example"] = 0
        backend_b = _RecordingBackend({
            "1.1.1.1": (
                b"HTTP/1.1 302 Found\r\n"
                b"Location: https://hop2.example/step2\r\n"
                b"Content-Length: 0\r\nConnection: close\r\n\r\n"
            ),
            "93.184.216.34": (
                b"HTTP/1.1 302 Found\r\n"
                b"Location: https://evil-rebind.example/loopback\r\n"
                b"Content-Length: 0\r\nConnection: close\r\n\r\n"
            ),
        })
        client_b = _http.make_client(timeout_sec=5)
        client_b._transport._pool._network_backend = _http._PinnedIPBackend(backend_b)
        res_b = asyncio.run(_http.fetch_safe(client_b, "https://rebind.example/start"))
        asyncio.run(client_b.aclose())
        assert not res_b.ok
        assert res_b.error_code == ErrorCode.SCOPE_BLOCKED
        assert backend_b.connect_calls == [("1.1.1.1", 443), ("93.184.216.34", 443)]
        assert backend_b.sni_hosts == ["rebind.example", "hop2.example"]
        assert _http._PINNED_HOST_IPS.get() is None

    def test_pinned_backend_refuses_non_public_ip_directly(self):
        inner = _RecordingBackend({})
        pinned = _http._PinnedIPBackend(inner)
        token = _http._PINNED_HOST_IPS.set({"evil.example": ("127.0.0.1",)})
        try:
            with pytest.raises(httpcore.ConnectError):
                asyncio.run(pinned.connect_tcp("evil.example", 443))
        finally:
            _http._PINNED_HOST_IPS.reset(token)
        assert inner.connect_calls == []


# ════════════════════════════════════════════════════════════════════════
# 3. CIDR / ASN / deny_urls scope across Policy, Engine, CLI, REST, MCP
# ════════════════════════════════════════════════════════════════════════

class TestExpandedScopeEnforcement:
    def test_scope_config_validation_rejects_invalid_inputs(self):
        with pytest.raises(ValidationError):
            ScopeConfig(allow_cidrs=["not-a-cidr"])
        with pytest.raises(ValidationError):
            ScopeConfig(allow_asns=["BADASN"])
        with pytest.raises(ValidationError):
            ScopeConfig(deny_urls=["re:[unclosed"])

        cfg = ScopeConfig(
            allow_cidrs=["198.51.100.0/24"],
            deny_cidrs=["198.51.100.10/32"],
            allow_asns=["64500"],
            deny_urls=["/checkout"],
        )
        assert cfg.allow_asns == ["AS64500"]
        assert not cfg.is_empty()

    def test_cidr_asn_and_deny_urls_enforced_by_policy_and_engine(self, tmp_path):
        nmap = capabilities.get_tool("nmap")
        ffuf = capabilities.get_tool("ffuf_fuzz")
        asn_tool = capabilities.get_tool("asn_bgp_lookup")
        assert nmap is not None and ffuf is not None and asn_tool is not None

        cidr_scope = ScopeConfig(
            profile=OperationalProfile.DEEP,
            allow_cidrs=["45.33.32.0/24"],
            deny_cidrs=["45.33.32.10/32"],
        )
        assert policy.check_capability(nmap, {"target": "45.33.32.25"}, cidr_scope).allowed
        assert policy.check_capability(nmap, {"target": "45.33.32.10"}, cidr_scope).error_code == ErrorCode.SCOPE_BLOCKED
        assert policy.check_capability(nmap, {"target": "203.0.113.5"}, cidr_scope).error_code == ErrorCode.SCOPE_BLOCKED
        assert policy.host_in_scope("45.33.32.25", cidr_scope)
        assert not policy.host_in_scope("45.33.32.10", cidr_scope)
        assert not policy.host_in_scope("203.0.113.5", cidr_scope)

        lab_cidr_scope = ScopeConfig(
            profile=OperationalProfile.DEEP,
            allow_cidrs=["198.51.100.0/24"],
            deny_cidrs=["198.51.100.10/32"],
            block_private_addresses=False,
        )
        assert policy.check_capability(nmap, {"target": "198.51.100.25"}, lab_cidr_scope).allowed
        assert policy.check_capability(nmap, {"target": "198.51.100.10"}, lab_cidr_scope).error_code == ErrorCode.SCOPE_BLOCKED

        asn_scope = ScopeConfig(allow_asns=["AS64500"])
        assert policy.check_capability(asn_tool, {"asn": "AS64500"}, asn_scope).allowed
        assert policy.check_capability(asn_tool, {"asn": "AS64501"}, asn_scope).error_code == ErrorCode.SCOPE_BLOCKED

        url_scope = ScopeConfig(
            profile=OperationalProfile.DEEP,
            allow_domains=["example.com"],
            deny_urls=["/checkout", r"re:^/internal/\d+"],
        )
        assert policy.check_capability(ffuf, {"url": "https://example.com/public"}, url_scope).allowed
        assert policy.check_capability(ffuf, {"url": "https://example.com/checkout"}, url_scope).error_code == ErrorCode.SCOPE_BLOCKED
        assert policy.check_capability(ffuf, {"url": "https://example.com/checkout/pay"}, url_scope).error_code == ErrorCode.SCOPE_BLOCKED
        assert policy.check_capability(ffuf, {"url": "https://example.com/internal/42"}, url_scope).error_code == ErrorCode.SCOPE_BLOCKED
        in_ok, _ = policy.url_in_scope("https://example.com/checkout", url_scope, enforce_allowlist=True)
        assert not in_ok

        assert extract_phones("198.51.100.10") == []

        engine = InvestigationEngine(state_root=tmp_path / "state")
        with pytest.raises(EngineError):
            asyncio.run(engine.create(
                "45.33.32.10",
                {"scope": cidr_scope.model_dump(mode="json")},
                structured_seeds={"ips": ["45.33.32.10"]},
            ))
        with pytest.raises(EngineError):
            asyncio.run(engine.create(
                "198.51.100.10",
                {"scope": lab_cidr_scope.model_dump(mode="json")},
                structured_seeds={"ips": ["198.51.100.10"]},
            ))
        with pytest.raises(EngineError):
            asyncio.run(engine.create(
                "",
                {"scope": {"deny_urls": ["/checkout"]}},
                structured_seeds={"urls": ["https://example.com/checkout"]},
            ))

    def test_cli_rest_and_mcp_expose_all_scope_fields(self, monkeypatch):
        parser = build_parser()
        args = parser.parse_args([
            "investigate", "example.com",
            "--allow-domain", "example.com",
            "--deny-domain", "blocked.example.com",
            "--allow-ip", "198.51.100.5",
            "--allow-cidr", "198.51.100.0/24",
            "--deny-cidr", "198.51.100.10/32",
            "--allow-asn", "AS64500",
            "--deny-url", "/checkout",
            "--allow-entity", "domain:example.com",
            "--deny-entity", "email:bad@example.com",
        ])
        cli_scope = _parse_scope(args)
        assert cli_scope == {
            "allow_domains": ["example.com"],
            "deny_domains": ["blocked.example.com"],
            "allow_ips": ["198.51.100.5"],
            "allow_cidrs": ["198.51.100.0/24"],
            "deny_cidrs": ["198.51.100.10/32"],
            "allow_asns": ["AS64500"],
            "deny_urls": ["/checkout"],
            "allow_entities": ["domain:example.com"],
            "deny_entities": ["email:bad@example.com"],
        }

        req = InvestigateRequest(
            raw_input="example.com",
            allow_domains=["example.com"],
            deny_domains=["blocked.example.com"],
            allow_ips=["198.51.100.5"],
            allow_cidrs=["198.51.100.0/24"],
            deny_cidrs=["198.51.100.10/32"],
            allow_asns=["AS64500"],
            deny_urls=["/checkout"],
            allow_entities=["domain:example.com"],
            deny_entities=["email:bad@example.com"],
        )
        assert _scope_dict(req) == cli_scope

        import hub.mcp_server as server

        sig = inspect.signature(server.investigate)
        for field in (
            "allow_domains", "deny_domains", "allow_ips", "allow_cidrs",
            "deny_cidrs", "allow_asns", "deny_urls", "allow_entities", "deny_entities",
        ):
            assert field in sig.parameters

        captured: dict[str, object] = {}

        def fake_investigate(*args, **kwargs):
            captured["scope"] = kwargs.get("scope")
            return {"status": "ok"}

        monkeypatch.setattr(server._service, "investigate", fake_investigate)
        server.investigate(
            raw_input="example.com",
            allow_cidrs=["198.51.100.0/24"],
            deny_cidrs=["198.51.100.10/32"],
            allow_asns=["AS64500"],
            deny_urls=["/checkout"],
        )
        assert captured["scope"] == {
            "allow_cidrs": ["198.51.100.0/24"],
            "deny_cidrs": ["198.51.100.10/32"],
            "allow_asns": ["AS64500"],
            "deny_urls": ["/checkout"],
        }


# ════════════════════════════════════════════════════════════════════════
# 4. Encrypted secret vault & bundle key hygiene
# ════════════════════════════════════════════════════════════════════════

class TestVaultAndBundleHygiene:
    def test_credentials_and_ai_config_encrypted_at_rest_and_round_trip(self, tmp_path, monkeypatch):
        home = tmp_path / "hub_home"
        toolhome = tmp_path / "tool_home"
        monkeypatch.setenv("AI_OSINT_HUB_HOME", str(home))
        monkeypatch.setenv("AI_OSINT_HUB_TOOL_HOME", str(toolhome))
        monkeypatch.delenv("AI_OSINT_HUB_SYNC_HARVESTER_KEYS", raising=False)
        credentials.reload_credentials()

        vt_secret = "vt-super-secret-stage1-abcdef123456"
        ai_secret = "sk-ai-super-secret-stage1-xyz987"
        credentials.save_provider("virustotal", {"api_key": vt_secret})
        ai_config.save_ai_config(
            ai_config.AIConfig(
                provider=ai_config.AIProviderKind.OPENAI_COMPAT,
                openai_api_key=ai_secret,
            )
        )

        cred_bytes = credentials.vault_path().read_text(encoding="utf-8")
        ai_bytes = (home / "ai_config.json").read_text(encoding="utf-8")
        assert vt_secret not in cred_bytes
        assert ai_secret not in ai_bytes
        assert (home / "vault.key").is_file()
        assert vault.is_encrypted_envelope(json.loads(cred_bytes))
        assert vault.is_encrypted_envelope(json.loads(ai_bytes))
        assert not credentials.theharvester_config_path().is_file()

        credentials.reload_credentials()
        assert credentials.get_secret("virustotal", "api_key") == vt_secret
        loaded_ai = ai_config.load_ai_config()
        assert loaded_ai.openai_api_key == ai_secret

    def test_strict_vault_mode_rejects_legacy_plaintext(self, tmp_path, monkeypatch):
        home = tmp_path / "hub_home"
        home.mkdir(parents=True, exist_ok=True)
        legacy_path = home / "credentials.json"
        legacy_path.write_text(json.dumps({"virustotal": {"api_key": "raw-legacy"}}), encoding="utf-8")
        monkeypatch.setenv("AI_OSINT_HUB_HOME", str(home))
        monkeypatch.setenv(vault.REQUIRE_ENCRYPTED_ENV, "1")
        with pytest.raises(vault.VaultError):
            vault.read_encrypted_json(legacy_path, purpose="credentials", home_dir=home)

    def test_bundle_never_exports_and_rejects_vault_or_key_files(self, tmp_path):
        home = tmp_path / "hub_home"
        vault.load_or_create_key(home)
        assert (home / "vault.key").is_file()

        case_dir = home / "investigations" / support.DEFAULT_INV
        case_dir.mkdir(parents=True, exist_ok=True)
        store = ERKGStore(case_dir / "erkg.sqlite3")
        try:
            inv = support.bootstrap(store)
            raw_dir = case_dir / "raw"
            raw_dir.mkdir(parents=True, exist_ok=True)
            (raw_dir / "vault.key").write_text("SECRETKEY", encoding="utf-8")
            (raw_dir / "sample.txt").write_text("harmless artifact\n", encoding="utf-8")
        finally:
            store.close()

        out_zip = tmp_path / "case.osintcase.zip"
        bundle.export_case_bundle(home, inv.target_id, out_zip)
        with zipfile.ZipFile(out_zip, "r") as zf:
            names = set(zf.namelist())
            assert not any(n.endswith("vault.key") or n.endswith(".key") or n.endswith(".pem") for n in names)

        poison_zip = tmp_path / "poison.osintcase.zip"
        with zipfile.ZipFile(out_zip, "r") as src, zipfile.ZipFile(poison_zip, "w") as dst:
            for item in src.infolist():
                dst.writestr(item, src.read(item.filename))
            dst.writestr("vault.key", "malicious-key-overwrite")

        with pytest.raises(ValueError, match="key"):
            bundle.import_case_bundle(tmp_path / "import_home", poison_zip)


# ════════════════════════════════════════════════════════════════════════
# 5. Intake without cooking, cloud PSL suffixes, reporting, subprocess cap, 42 tools
# ════════════════════════════════════════════════════════════════════════

class TestStage1RemainingHardening:
    def test_cloud_public_suffixes_resolve_per_tenant(self):
        assert split_hostname("foo.s3.amazonaws.com") == (
            "foo.s3.amazonaws.com", "foo.s3.amazonaws.com", False,
        )
        assert split_hostname("alice.github.io") == ("alice.github.io", "alice.github.io", False)
        assert split_hostname("sub.alice.github.io") == (
            "sub.alice.github.io", "alice.github.io", True,
        )
        assert split_hostname("my.pages.dev") == ("my.pages.dev", "my.pages.dev", False)
        assert split_hostname("my.vercel.app") == ("my.vercel.app", "my.vercel.app", False)
        assert split_hostname("my.netlify.app") == ("my.netlify.app", "my.netlify.app", False)
        assert split_hostname("s3.amazonaws.com") == ("s3.amazonaws.com", "s3.amazonaws.com", False)

    def test_intake_uses_extractors_without_cooking(self):
        clues = MultiClueIntake().extract(
            "Investigate jane.doe@corp.example and +14155550199 at https://portal.corp.example/info"
        )
        vals = {(c.entity_type, c.value) for c in clues}
        assert (EntityType.EMAIL, "jane.doe@corp.example") in vals
        assert (EntityType.PHONE, "+14155550199") in vals
        assert (EntityType.URL, "https://portal.corp.example/info") in vals

    def test_reporting_order_includes_vulnerability(self):
        assert "vulnerability" in reporting._ENTITY_ORDER

    def test_subprocess_output_over_10_mib_truncates_without_oom(self):
        async def run():
            proc = await asyncio.create_subprocess_exec(
                sys.executable,
                "-c",
                "import sys; chunk = b'A' * 65536; [sys.stdout.buffer.write(chunk) for _ in range(180)]",
                stdin=asyncio.subprocess.DEVNULL,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
            )
            return await asyncio.wait_for(_communicate_bounded(proc), timeout=15)

        stdout_bytes, stderr_bytes, truncated = asyncio.run(run())
        assert truncated is True
        assert len(stdout_bytes) == MAX_SUBPROCESS_OUTPUT_BYTES == 10 * 1024 * 1024
        assert stderr_bytes == b""

    def test_42_base_capabilities_and_removed_tools_absent(self):
        ids = set(capabilities.list_tools())
        assert len(ids) == 42
        assert not (ids & {"sherlock", "gobuster", "snscrape"})


def test_origin_labels_apply_to_candidates_and_relations():
    from hub.tools.parsers import amass, asn_bgp_lookup, pgp_keyserver, theharvester

    for parser, key in ((amass, "name"), (subfinder, "host")):
        for labels in (["urlscan", "crtsh"], ["crtsh", "urlscan"]):
            parsed = parser.parse(json.dumps({
                key: "api.example.org", "domain": "example.org", "sources": labels,
            }), target="example.org")
            assert parsed.entities and parsed.relations
            assert parsed.entities[0].metadata["sources"] == ["crtsh", "urlscan"]
            assert all(not c.upstream_origin for c in parsed.entities + parsed.relations)
    harvested = theharvester.parse("api.example.org", target="example.org")
    assert harvested.entities and all(c.upstream_origin == "unattributed" for c in harvested.entities)
    for parser, provider, data in [
        (pgp_keyserver, "keyserver.ubuntu.com", {"uids": [{"name": "Alice Example", "email": "alice@example.org"}]}),
        (asn_bgp_lookup, "ripestat", {"target": "192.0.2.1", "kind": "ip", "found": True, "asns": [64501]}),
        (asn_bgp_lookup, "bgpview", {"target": "192.0.2.1", "kind": "ip", "found": True, "asns": [64501]}),
    ]:
        result = parser.parse(json.dumps(dict(data, source=provider)))
        assert result.entities and result.relations
        assert all(item.upstream_origin == provider for item in result.entities + result.relations)


def test_vault_concurrent_first_writers_and_strict_reads(tmp_path, monkeypatch):
    import threading
    from concurrent.futures import ThreadPoolExecutor

    monkeypatch.delenv(vault.VAULT_KEY_ENV, raising=False)
    home = tmp_path / "synthetic"
    gate = threading.Barrier(2)

    def save(purpose):
        gate.wait(timeout=10)
        vault.write_encrypted_json(home / purpose, {"name": purpose}, purpose=purpose)

    with ThreadPoolExecutor(max_workers=2) as pool:
        list(pool.map(save, ["one", "two"]))
    for purpose in ("one", "two"):
        assert vault.read_encrypted_json(
            home / purpose, purpose=purpose, require_encrypted=True
        ) == {"name": purpose}
    with pytest.raises(vault.VaultError):
        vault.read_encrypted_json(home / "one", purpose="other")
    assert not list(home.glob(".*.tmp.*"))
    assert vault.read_encrypted_json(home / "absent", purpose="one", require_encrypted=True) == {}

    sample = home / "private-marker"
    sample.write_text('{"version": 1, "name": "legacy"}', encoding="utf-8")
    assert vault.read_encrypted_json(sample, purpose="one", require_encrypted=False)["name"] == "legacy"
    for bad in (b"\xff", b"not-json", b"[]", b"[" * 2000 + b"]" * 2000,
                b'{"version":2}', b'{"version":3, "enc":"private-marker"}',
                b'{"version":2,"enc":"aes-256-gcm","nonce":"?","ciphertext":0}'):
        sample.write_bytes(bad)
        with pytest.raises(vault.VaultError) as caught:
            vault.read_encrypted_json(sample, purpose="one", require_encrypted=True)
        assert str(tmp_path) not in str(caught.value) and "private-marker" not in str(caught.value)
    monkeypatch.setenv(vault.REQUIRE_ENCRYPTED_ENV, "1")
    monkeypatch.setattr(credentials, "vault_path", lambda: home)
    monkeypatch.setattr(ai_config, "ai_config_path", lambda: home)
    for read in (credentials._read_vault, ai_config._read_config_file):
        with pytest.raises(vault.VaultError) as caught:
            read()
        assert str(tmp_path) not in str(caught.value)
