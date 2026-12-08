"""Deterministic offline regression tests for v3.0.0a2 live-fire polish pass 2 (LF-10..LF-14)."""

from __future__ import annotations

import asyncio
import json
import socket
from pathlib import Path

import httpcore
import httpx
from fastapi.testclient import TestClient

import hub
from hub.api.tools import _enrich_tool_rows
from hub.models import (
    EdgeType,
    EntityType,
    ErrorCode,
    EvidenceArtifact,
    ScopeConfig,
    utc_now,
)
from hub.reporting import build_dossier, render_html, render_markdown
from hub.security import policy
from hub.toolchain import doctor
from hub.tools.builtin import _http, favicon_hash, http_headers
from hub.tools.parsers import http_headers as http_headers_parser
from hub.tools.parsers import shodan_lookup as shodan_parser
from hub.web import WORKBENCH_HTML, create_app
from tests import support

_REAL_ASYNC_CLIENT = httpx.AsyncClient


def _install_mock_httpx_client(monkeypatch, handler) -> None:
    def _factory(*args, **kwargs):
        kwargs.pop("transport", None)
        kwargs["transport"] = httpx.MockTransport(handler)
        return _REAL_ASYNC_CLIENT(*args, **kwargs)

    monkeypatch.setattr(httpx, "AsyncClient", _factory)


# ════════════════════════════════════════════════════════════════════════
# LF-10: HTTP fallback, IPv4-first ordering & multi-IP resilience
# ════════════════════════════════════════════════════════════════════════

class TestHttpFallbackAndNetworkResilience:
    def test_http_headers_falls_back_to_http_on_https_connect_error(self, monkeypatch):
        seen_urls: list[str] = []

        def _handler(request: httpx.Request) -> httpx.Response:
            url = str(request.url)
            seen_urls.append(url)
            if url.startswith("https://"):
                raise httpx.ConnectError("All connection attempts failed", request=request)
            return httpx.Response(
                200,
                text="<html><head><title>Go ahead and ScanMe!</title></head></html>",
                headers={
                    "server": "Apache/2.4.7 (Ubuntu)",
                    "content-type": "text/html; charset=utf-8",
                },
            )

        monkeypatch.setattr(_http, "resolve_safe_ips", lambda host: (True, ["45.33.32.156"], "public"))
        monkeypatch.setattr(_http, "assert_safe_host", lambda host: (True, "public"))
        _install_mock_httpx_client(monkeypatch, _handler)

        res = asyncio.run(
            http_headers.collect({"target": "scanme.nmap.org"}, timeout_sec=5, scope=ScopeConfig())
        )
        assert res.exit_code == 0 and res.error_code is None
        assert seen_urls == ["https://scanme.nmap.org/", "http://scanme.nmap.org/"]
        payload = json.loads(res.stdout)
        assert payload["url"] == "http://scanme.nmap.org/"
        assert payload["status_code"] == 200
        assert payload["server"] == "Apache/2.4.7 (Ubuntu)"
        assert payload["title"] == "Go ahead and ScanMe!"

        parsed = http_headers_parser.parse(res.stdout, "scanme.nmap.org")
        assert any(e.type is EntityType.URL and e.value == "http://scanme.nmap.org/" for e in parsed.entities)
        assert any(e.type is EntityType.SERVICE and "Apache/2.4.7" in e.value for e in parsed.entities)

    def test_http_headers_explicit_scheme_no_downgrade_and_ssrf_preserved(self, monkeypatch):
        seen_urls: list[str] = []

        def _handler(request: httpx.Request) -> httpx.Response:
            url = str(request.url)
            seen_urls.append(url)
            if url.startswith("https://"):
                raise httpx.ConnectError("connection refused", request=request)
            return httpx.Response(200, headers={"server": "Apache/2.4.7"})

        monkeypatch.setattr(_http, "resolve_safe_ips", lambda host: (True, ["45.33.32.156"], "public"))
        monkeypatch.setattr(_http, "assert_safe_host", lambda host: (True, "public"))
        _install_mock_httpx_client(monkeypatch, _handler)

        explicit_https = asyncio.run(
            http_headers.collect(
                {"target": "https://scanme.nmap.org/"},
                timeout_sec=5,
                scope=ScopeConfig(),
            )
        )
        assert explicit_https.exit_code == 1
        assert explicit_https.error_code == ErrorCode.NETWORK_ERROR
        assert seen_urls == ["https://scanme.nmap.org/"]

        seen_urls.clear()
        explicit_http = asyncio.run(
            http_headers.collect(
                {"target": "http://scanme.nmap.org/foo"},
                timeout_sec=5,
                scope=ScopeConfig(),
            )
        )
        assert explicit_http.exit_code == 0
        assert seen_urls == ["http://scanme.nmap.org/"]

        bad_scheme = asyncio.run(
            http_headers.collect(
                {"target": "file:///etc/passwd"},
                timeout_sec=5,
                scope=ScopeConfig(),
            )
        )
        assert bad_scheme.error_code == ErrorCode.SCOPE_BLOCKED

        ssrf_blocked = asyncio.run(
            http_headers.collect({"target": "169.254.169.254"}, timeout_sec=5, scope=ScopeConfig())
        )
        assert ssrf_blocked.error_code == ErrorCode.SCOPE_BLOCKED
        assert ssrf_blocked.exit_code == -1

    def test_favicon_hash_http_fallback_and_network_error_code(self, monkeypatch):
        icon_bytes = b"ICON_BYTES_FOR_SCANME_FALLBACK"
        visited: list[str] = []

        def _fallback_handler(request: httpx.Request) -> httpx.Response:
            url = str(request.url)
            visited.append(url)
            if url.startswith("https://"):
                raise httpx.ConnectError("All connection attempts failed", request=request)
            if url == "http://scanme.nmap.org/favicon.ico":
                return httpx.Response(200, content=icon_bytes, headers={"content-type": "image/x-icon"})
            return httpx.Response(404)

        monkeypatch.setattr(_http, "resolve_safe_ips", lambda host: (True, ["45.33.32.156"], "public"))
        monkeypatch.setattr(favicon_hash, "assert_safe_host", lambda host: (True, "public"))
        _install_mock_httpx_client(monkeypatch, _fallback_handler)

        ok = asyncio.run(
            favicon_hash.collect({"target": "scanme.nmap.org"}, timeout_sec=5, scope=ScopeConfig())
        )
        assert ok.exit_code == 0 and ok.error_code is None
        data = json.loads(ok.stdout)
        assert data["found"] is True
        assert data["url"] == "http://scanme.nmap.org/favicon.ico"
        assert visited == ["https://scanme.nmap.org/favicon.ico", "http://scanme.nmap.org/favicon.ico"]

        def _always_refused(request: httpx.Request) -> httpx.Response:
            raise httpx.ConnectError("All connection attempts failed", request=request)

        _install_mock_httpx_client(monkeypatch, _always_refused)
        err = asyncio.run(
            favicon_hash.collect({"target": "scanme.nmap.org"}, timeout_sec=5, scope=ScopeConfig())
        )
        assert err.exit_code == 1
        assert err.error_code == ErrorCode.NETWORK_ERROR
        assert err.error_code != ErrorCode.SPAWN_ERROR

    def test_resolve_safe_ips_prefers_ipv4_first_and_fails_closed(self, monkeypatch):
        monkeypatch.setattr(
            policy.socket,
            "getaddrinfo",
            lambda host, port, type=0: [
                (socket.AF_INET6, socket.SOCK_STREAM, 6, "", ("2600:3c01::f03c:91ff:fe18:bb2f", 0, 0, 0)),
                (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("45.33.32.156", 0)),
            ],
        )
        safe, addrs, _ = policy.resolve_safe_ips("scanme.nmap.org")
        assert safe is True
        assert addrs == ["45.33.32.156", "2600:3c01::f03c:91ff:fe18:bb2f"]

        monkeypatch.setattr(
            policy.socket,
            "getaddrinfo",
            lambda host, port, type=0: [
                (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("45.33.32.156", 0)),
                (socket.AF_INET6, socket.SOCK_STREAM, 6, "", ("::1", 0, 0, 0)),
            ],
        )
        mixed_safe, mixed_addrs, _ = policy.resolve_safe_ips("mixed.example.org")
        assert mixed_safe is False
        assert mixed_addrs == []

    def test_pinned_ip_backend_failover_on_timeout_or_connect_error(self):
        attempts: list[tuple[str, float | None]] = []

        class _FakeInnerBackend(httpcore.AsyncNetworkBackend):
            async def connect_tcp(self, host, port, timeout=None, local_address=None, socket_options=None):
                attempts.append((host, timeout))
                if host == "45.33.32.156":
                    raise httpcore.ConnectTimeout("simulated v4 timeout")
                return "FAKE_STREAM"  # type: ignore[return-value]

        backend = _http._PinnedIPBackend(_FakeInnerBackend())
        token = _http._PINNED_HOST_IPS.set(
            {"scanme.nmap.org": ("2600:3c01::f03c:91ff:fe18:bb2f", "45.33.32.156")}
        )
        try:
            stream = asyncio.run(backend.connect_tcp("scanme.nmap.org", 80, timeout=10.0))
        finally:
            _http._PINNED_HOST_IPS.reset(token)

        assert stream == "FAKE_STREAM"
        # IPv4 is attempted before IPv6 and times out cleanly without aborting failover.
        assert [host for host, _ in attempts] == ["45.33.32.156", "2600:3c01::f03c:91ff:fe18:bb2f"]
        assert all(t == 5.0 for _, t in attempts)


# ════════════════════════════════════════════════════════════════════════
# LF-11: Shodan Service vs Port attribute deduplication
# ════════════════════════════════════════════════════════════════════════

class TestShodanPortServiceDeduplication:
    def test_shodan_parser_separates_port_and_service_attributes(self):
        payload = {
            "target": "45.33.32.156",
            "target_type": "ip",
            "auth_status": "CONFIGURED",
            "ip": "45.33.32.156",
            "ports": [80],
            "hostnames": ["scanme.nmap.org"],
            "subdomains": [],
            "org": "Linode",
            "isp": "Akamai Connected Cloud",
            "asn": "AS63949",
            "data": [
                {
                    "port": 80,
                    "transport": "tcp",
                    "state": "open",
                    "module": "http",
                    "product": "Apache httpd",
                    "version": "2.4.7",
                    "banner": "HTTP/1.1 200 OK\r\nServer: Apache/2.4.7 (Ubuntu)",
                }
            ],
        }
        parsed = shodan_parser.parse(json.dumps(payload), "45.33.32.156")
        port_entities = [e for e in parsed.entities if e.type is EntityType.PORT]
        service_entities = [e for e in parsed.entities if e.type is EntityType.SERVICE]
        assert len(port_entities) == 1
        assert len(service_entities) == 1

        port_ent = port_entities[0]
        assert port_ent.value == "80/tcp"
        assert port_ent.attributes == {"port": 80, "protocol": "tcp", "state": "open"}
        for service_only_key in ("banner", "product", "service_name", "version", "module"):
            assert service_only_key not in port_ent.attributes
            assert service_only_key not in port_ent.metadata

        svc_ent = service_entities[0]
        assert svc_ent.value == "apache httpd:80/tcp"
        assert svc_ent.attributes["product"] == "Apache httpd"
        assert svc_ent.attributes["version"] == "2.4.7"
        assert "Apache/2.4.7" in svc_ent.attributes["banner"]

        assert any(
            rel.subject_type is EntityType.SERVICE
            and rel.subject_value == "apache httpd:80/tcp"
            and rel.predicate is EdgeType.ASSOCIATED_WITH
            and rel.object_type is EntityType.PORT
            and rel.object_value == "80/tcp"
            for rel in parsed.relations
        )


# ════════════════════════════════════════════════════════════════════════
# LF-12: Executive Summary claim counts aligned with rendered Findings
# ════════════════════════════════════════════════════════════════════════

class TestSummaryClaimStatusAlignment:
    def test_summary_claim_counts_exclude_identified_as_and_internal_intake(self, store_factory):
        from ee.reporting.branding import BrandingConfig, extract_deliverable_sections

        store = store_factory("summary_align.sqlite3")
        support.bootstrap(store)
        inv = support.DEFAULT_INV
        sub = support.entity(store, EntityType.SUBDOMAIN, "scanme.nmap.org")

        # Multi-source IDENTIFIED_AS reaches CONFIRMED in ERKG, but is hidden in Section 2.
        support.claim(store, sub.entity_id, "IDENTIFIED_AS", object_literal="scanme.nmap.org", tools=("dns_lookup", "tls_cert"))

        # Internal intake metadata claims (hidden from Findings).
        seed_art = EvidenceArtifact(
            artifact_id="art_seed_intake",
            investigation_id=inv,
            source_tool="seed_intake",
            invocation_params_hash="seedhash",
            timestamp_utc=utc_now(),
            raw_evidence_snippet="user seed",
            raw_output_sha256="a" * 64,
            parser_version="2.0.0",
        )
        store.add_artifact(seed_art)
        for key, val in (("clue_field", "domains"), ("clue_source", "user"), ("provenance", "USER_PROVIDED_SEED")):
            store.upsert_claim(
                inv,
                sub.entity_id,
                f"HAS_ATTRIBUTE:{key}",
                object_literal=val,
                artifact_id=seed_art.artifact_id,
                source_tool="seed_intake",
            )

        # Single visible evidence finding.
        support.claim(store, sub.entity_id, "HAS_ATTRIBUTE:server", object_literal="Apache/2.4.7", tools=("http_headers",))

        dossier = build_dossier(store, inv, generated_at="2026-12-08T00:00:00+00:00")
        summary = dossier["summary"]
        assert summary["claim_statuses"].get("CONFIRMED", 0) == 0
        assert summary["claim_statuses"].get("SINGLE_SOURCE_LEAD", 0) == 1
        assert summary["claim_count"] == 1
        assert summary["total_claim_count"] == 5

        md = render_markdown(dossier)
        assert "| CONFIRMED | 0 |" in md
        assert "| SINGLE_SOURCE_LEAD | 1 |" in md
        assert "HAS_ATTRIBUTE:clue_field" not in md
        assert "IDENTIFIED_AS" not in md

        html_out = render_html(dossier)
        assert '<span class="badge CONFIRMED">CONFIRMED</span></td><td>0</td>' in html_out
        assert '<span class="badge SINGLE_SOURCE_LEAD">SINGLE_SOURCE_LEAD</span></td><td>1</td>' in html_out

        ee_sections = extract_deliverable_sections(dossier, BrandingConfig())
        assert ee_sections["scorecard"]["confirmed_count"] == 0
        assert ee_sections["scorecard"]["single_source_count"] == 1
        assert ee_sections["scorecard"]["claim_count"] == 1
        assert len(ee_sections["evidence_claims"]) == 1
        assert ee_sections["evidence_claims"][0]["predicate"] == "HAS_ATTRIBUTE:server"


# ════════════════════════════════════════════════════════════════════════
# LF-13: Residual v2.2 removal & Cache-Control: no-cache
# ════════════════════════════════════════════════════════════════════════

class TestWorkbenchVersionAndCacheHeaders:
    def test_workbench_serves_current_version_and_no_cache_header(
        self, tmp_hub_home: Path, monkeypatch
    ):
        monkeypatch.delenv("AI_OSINT_HUB_API_TOKEN", raising=False)
        client = TestClient(create_app())

        resp = client.get("/")
        assert resp.status_code == 200
        assert "no-cache" in resp.headers.get("cache-control", "").lower()
        assert f"v{hub.__version__}" in resp.text
        assert f"v{hub.__version__} WORKBENCH" in resp.text
        assert "v2.2" not in resp.text
        assert "V2.2" not in resp.text
        assert "v2.2" not in WORKBENCH_HTML
        assert "V2.2" not in WORKBENCH_HTML
        assert hub.__version__ in _http.USER_AGENT


# ════════════════════════════════════════════════════════════════════════
# LF-14: Mutually exclusive Tools & Policy bucket math
# ════════════════════════════════════════════════════════════════════════

class TestToolsPolicyBucketMath:
    def test_api_tools_buckets_sum_to_total_and_map_optional_unconfigured(
        self, tmp_hub_home: Path, monkeypatch
    ):
        monkeypatch.delenv("AI_OSINT_HUB_API_TOKEN", raising=False)
        client = TestClient(create_app())

        resp = client.get("/api/tools")
        assert resp.status_code == 200
        data = resp.json()
        tools = data["tools"]
        assert data["total"] == len(tools) == 42
        bucket_sum = data["ready"] + data["blocked"] + data["needs_key"] + data["missing"]
        assert bucket_sum == data["total"] == 42
        valid_buckets = {"ready", "blocked", "needs_key", "missing"}
        for row in tools:
            assert row["ui_status"] in valid_buckets

        # Verify legacy or OPTIONAL_UNCONFIGURED rows never fall outside the 4 buckets.
        enriched, counts = _enrich_tool_rows([
            {
                "tool_id": "ghunt",
                "mode": "PASSIVE",
                "available": True,
                "auth_status": "OPTIONAL_UNCONFIGURED",
                "ui_status": "config_missing",
                "availability_reason": "configuration_missing",
            },
            {
                "tool_id": "shodan_lookup",
                "mode": "PASSIVE",
                "available": True,
                "auth_status": "MISSING_KEY",
            },
            {
                "tool_id": "hydra",
                "mode": "INTRUSIVE_BLOCKED",
                "available": False,
                "policy_blocked": True,
            },
            {
                "tool_id": "dns_lookup",
                "mode": "PASSIVE",
                "available": True,
                "auth_status": "NOT_REQUIRED",
            },
        ])
        assert enriched[0]["ui_status"] == "needs_key"
        assert enriched[0]["availability_reason"] == "configuration_missing"
        assert sum(counts.values()) == len(enriched) == 4
        assert counts == {"ready": 1, "blocked": 1, "needs_key": 2, "missing": 0}

        # Verify doctor._ui_status and run_doctor agree strictly on the 4 buckets.
        assert doctor._ui_status(True, "OPTIONAL_UNCONFIGURED", False) == "needs_key"
        doc_res = doctor.run_doctor(provision=False, force=False, smoke=False)
        doc_rows = doc_res["tools"]
        doc_buckets = {"ready": 0, "blocked": 0, "needs_key": 0, "missing": 0}
        for row in doc_rows:
            assert row["ui_status"] in valid_buckets
            doc_buckets[row["ui_status"]] += 1
        assert doc_res["total"] == len(doc_rows) == 42
        assert sum(doc_buckets.values()) == doc_res["total"] == 42
