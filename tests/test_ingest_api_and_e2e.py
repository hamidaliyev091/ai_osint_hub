"""FastAPI streaming upload boundary tests, CVE-2026-54283 regression, 2k-host perf, and golden E2E."""

from __future__ import annotations

import asyncio
import json
from pathlib import Path
import time
import tracemalloc

import httpx
from fastapi.testclient import TestClient

from hub.cli import main as cli_main
from hub.ingest.models import ScopeRuleType, ScopeTargetKind
from hub.ingest.store import EngagementStore
from hub.investigation.engine import InvestigationEngine
from hub.service import InvestigationService
from hub.web import create_app

FIXTURES_DIR = Path(__file__).resolve().parent / "fixtures" / "ingest"


def _make_app(
    tmp_path: Path,
    *,
    import_max_body_bytes: int = 100 * 1024 * 1024,
    engagement_default_max_body_bytes: int = 1 * 1024 * 1024,
):
    store = EngagementStore(tmp_path / "engagements.sqlite3")
    svc = InvestigationService(
        engine_factory=lambda: InvestigationEngine(state_root=tmp_path / "state")
    )
    app = create_app(
        svc,
        engagement_store=store,
        import_max_body_bytes=import_max_body_bytes,
        engagement_default_max_body_bytes=engagement_default_max_body_bytes,
    )
    return app, store


# ════════════════════════════════════════════════════════════════════════
# 1. Streaming 413 Upload Limits & Starlette CVE-2026-54283 Regression
# ════════════════════════════════════════════════════════════════════════


class TestStreamingUploadBoundaries:
    def test_chunked_upload_exceeding_cap_aborts_413_before_exhausting_memory(self, tmp_path):
        cap = 128 * 1024
        app, store = _make_app(tmp_path, import_max_body_bytes=cap)
        try:
            client = TestClient(app)
            eng = client.post("/api/v1/engagements", json={"client_name": "ChunkedTest"}).json()
            eng_id = eng["id"]

            chunks_yielded = 0

            async def _run():
                nonlocal chunks_yielded

                async def _chunked_body():
                    nonlocal chunks_yielded
                    boundary = b"----boundary123"
                    yield (
                        b"--" + boundary + b"\r\n"
                        b'Content-Disposition: form-data; name="file"; filename="big.xml"\r\n'
                        b"Content-Type: application/xml\r\n\r\n"
                    )
                    # Try to stream 32 x 32 KiB = 1 MiB (8x the cap) with NO Content-Length
                    for _ in range(32):
                        chunks_yielded += 1
                        yield b"A" * 32768
                    yield b"\r\n--" + boundary + b"--\r\n"

                transport = httpx.ASGITransport(app=app)
                async with httpx.AsyncClient(transport=transport, base_url="http://testserver") as ac:
                    return await ac.post(
                        f"/api/v1/engagements/{eng_id}/imports",
                        headers={"Content-Type": "multipart/form-data; boundary=----boundary123"},
                        content=_chunked_body(),
                    )

            resp = asyncio.run(_run())
            assert resp.status_code == 413
            # Aborted early around 128 KiB rather than consuming all 32 chunks
            assert chunks_yielded < 10
        finally:
            store.close()

    def test_oversized_urlencoded_form_rejected_cve_2026_54283(self, tmp_path):
        app, store = _make_app(tmp_path)
        try:
            client = TestClient(app)
            eng = client.post("/api/v1/engagements", json={"client_name": "FormLimits"}).json()
            eng_id = eng["id"]

            # > max_fields (20) on application/x-www-form-urlencoded
            many_fields = "&".join(f"f{i}=v" for i in range(30))
            r_fields = client.post(
                f"/api/v1/engagements/{eng_id}/imports",
                headers={"Content-Type": "application/x-www-form-urlencoded"},
                content=many_fields.encode("utf-8"),
            )
            assert r_fields.status_code in (400, 413, 422)

            # > max_part_size (65536) on application/x-www-form-urlencoded
            huge_part = "scanner_hint=" + ("B" * 80_000)
            r_part = client.post(
                f"/api/v1/engagements/{eng_id}/imports",
                headers={"Content-Type": "application/x-www-form-urlencoded"},
                content=huge_part.encode("utf-8"),
            )
            assert r_part.status_code in (400, 413, 422)
        finally:
            store.close()


# ════════════════════════════════════════════════════════════════════════
# 2. 2,000-Host Performance, Full REST Lifecycle, Loopback Golden E2E
# ════════════════════════════════════════════════════════════════════════


class TestEngagementRestAndGoldenE2E:
    def test_2000_host_nmap_xml_ingests_fast_with_bounded_memory(self, tmp_path):
        app, store = _make_app(tmp_path)
        try:
            client = TestClient(app)
            eng = client.post("/api/v1/engagements", json={"client_name": "Perf2k"}).json()
            eng_id = eng["id"]
            client.post(
                f"/api/v1/engagements/{eng_id}/scope",
                json={
                    "rules": [
                        {
                            "rule_type": ScopeRuleType.ALLOW.value,
                            "target_kind": ScopeTargetKind.CIDR.value,
                            "value": "10.0.0.0/16",
                        }
                    ]
                },
            )

            host_tpl = (
                '<host><status state="up" reason="syn-ack"/>'
                '<address addr="10.0.{a}.{b}" addrtype="ipv4"/>'
                '<ports><port protocol="tcp" portid="443"><state state="open" reason="syn-ack"/>'
                '<service name="https" method="table" conf="3"/></port></ports></host>'
            )
            body = "".join(host_tpl.format(a=i // 250, b=(i % 250) + 1) for i in range(2000))
            payload = f'<?xml version="1.0"?><nmaprun scanner="nmap" version="7.98">{body}</nmaprun>'.encode()

            t0 = time.perf_counter()
            resp = client.post(
                f"/api/v1/engagements/{eng_id}/imports",
                files={"file": ("scan_2k.xml", payload, "application/xml")},
            )
            elapsed = time.perf_counter() - t0

            assert resp.status_code == 200
            doc = resp.json()
            assert doc["in_scope_assets"] == 2000
            assert doc["in_scope_services"] == 2000
            assert elapsed < 1.5

            # Measure worker memory delta separately so tracemalloc does not skew timing
            payload_v2 = payload.replace(b'version="7.98"', b'version="7.99"')
            tracemalloc.start()
            try:
                resp2 = client.post(
                    f"/api/v1/engagements/{eng_id}/imports",
                    files={"file": ("scan_2k_v2.xml", payload_v2, "application/xml")},
                )
                _, peak = tracemalloc.get_traced_memory()
            finally:
                tracemalloc.stop()

            assert resp2.status_code == 200
            assert peak < 24 * 1024 * 1024
        finally:
            store.close()

    def test_loopback_golden_fixtures_rest_lifecycle_exports_and_purge(self, tmp_path):
        app, store = _make_app(tmp_path)
        try:
            client = TestClient(app)
            r_eng = client.post(
                "/api/v1/engagements",
                json={"client_name": "Loopback Golden Lab", "roe_reference": "ROE-LAB-01"},
            )
            assert r_eng.status_code == 201
            eng_id = r_eng.json()["id"]

            r_scope = client.post(
                f"/api/v1/engagements/{eng_id}/scope",
                json={
                    "rules": [
                        {"rule_type": "ALLOW", "target_kind": "IP", "value": "127.0.0.1"},
                        {"rule_type": "ALLOW", "target_kind": "DOMAIN", "value": "example.com"},
                        {"rule_type": "ALLOW", "target_kind": "IP", "value": "2600:3c01::f03c:91ff:fe18:bb2f"},
                    ]
                },
            )
            assert r_scope.status_code == 200

            for fname in (
                "loopback_nmap.xml",
                "loopback_nuclei.jsonl",
                "loopback_nuclei.json",
                "bbot_v2_sample.ndjson",
                "bbot_v3_sample.ndjson",
            ):
                raw = (FIXTURES_DIR / fname).read_bytes()
                r_imp = client.post(
                    f"/api/v1/engagements/{eng_id}/imports",
                    files={"file": (fname, raw, "application/octet-stream")},
                )
                assert r_imp.status_code == 200, (fname, r_imp.text)

            scans = client.get(f"/api/v1/engagements/{eng_id}/scans").json()
            assert scans["total"] == 5

            assets_doc = client.get(f"/api/v1/engagements/{eng_id}/assets").json()
            assert assets_doc["total_assets"] >= 3
            assert assets_doc["total_services"] >= 3

            findings_doc = client.get(f"/api/v1/engagements/{eng_id}/findings").json()
            assert findings_doc["total"] >= 3
            # Secret strings from bbot_v3_sample.ndjson must never appear anywhere
            all_json_text = json.dumps(assets_doc) + json.dumps(findings_doc)
            assert "supersecret_bbot_token" not in all_json_text
            assert "secret_bbot_cookie" not in all_json_text

            quarantine_doc = client.get(f"/api/v1/engagements/{eng_id}/quarantine").json()
            assert quarantine_doc["total"] == 1
            assert quarantine_doc["quarantine"][0]["raw_target"] == "cdn.thirdparty.net"

            issues_doc = client.get(f"/api/v1/engagements/{eng_id}/issues").json()
            assert issues_doc["total"] >= 1
            issue_id = issues_doc["issues"][0]["id"]
            r_ovr = client.post(
                f"/api/v1/engagements/{eng_id}/issues/{issue_id}/override",
                json={"effective_severity": "HIGH", "effective_confidence": "CONFIRMED"},
            )
            assert r_ovr.status_code == 200
            assert r_ovr.json()["manual_override"] is True

            # Exporters: SARIF 2.1.0, Markdown, Ghostwriter GraphQL
            sarif = client.get(f"/api/v1/engagements/{eng_id}/export?format=sarif").json()
            assert sarif["version"] == "2.1.0"
            assert len(sarif["runs"][0]["results"]) == findings_doc["total"]

            md_resp = client.get(f"/api/v1/engagements/{eng_id}/export?format=md")
            assert md_resp.status_code == 200
            assert "Loopback Golden Lab" in md_resp.text

            gw = client.get(f"/api/v1/engagements/{eng_id}/export?format=ghostwriter").json()
            assert "insert_reportedFinding" in gw["graphql_mutation"]
            assert len(gw["variables"]["objects"]) == findings_doc["total"]

            # Purge deletes cascading rows and returns SHA-256 attestation
            purge = client.delete(f"/api/v1/engagements/{eng_id}/purge")
            assert purge.status_code == 200
            assert len(purge.json()["attestation_sha256"]) == 64
            assert client.get(f"/api/v1/engagements/{eng_id}").status_code == 404
        finally:
            store.close()

    def test_cli_ingest_end_to_end(self, tmp_path, monkeypatch, capsys):
        monkeypatch.setenv("AI_OSINT_HUB_HOME", str(tmp_path))
        assert cli_main([
            "ingest", "create", "--id", "eng-cli", "--client", "CLI Client",
            "--allow-ip", "127.0.0.1", "--json",
        ]) == 0
        capsys.readouterr()

        assert cli_main([
            "ingest", "scan", "eng-cli", str(FIXTURES_DIR / "loopback_nmap.xml"), "--json",
        ]) == 0
        scan_out = json.loads(capsys.readouterr().out)
        assert scan_out["in_scope_assets"] == 1

        out_sarif = tmp_path / "out.sarif.json"
        assert cli_main([
            "ingest", "export", "eng-cli", "--format", "sarif", "--out", str(out_sarif), "--json",
        ]) == 0
        assert out_sarif.is_file()
        assert cli_main(["ingest", "purge", "eng-cli", "--json"]) == 0


# ════════════════════════════════════════════════════════════════════════
# 3. Auth, Cache-Control Header & Workbench SSE Parity (LF-02, LF-13)
# ════════════════════════════════════════════════════════════════════════


class TestEngagementAuthHeadersAndSseParity:
    def test_all_engagement_routes_enforce_bearer_header_and_no_cache(self, tmp_path, monkeypatch):
        token = "test-secret-engagement-token"
        monkeypatch.setenv("AI_OSINT_HUB_API_TOKEN", token)
        app, store = _make_app(tmp_path)
        try:
            client = TestClient(app)
            auth_headers = {"Authorization": f"Bearer {token}"}

            # Seed an engagement, scope, scan, and issue while authenticated
            r_create = client.post(
                "/api/v1/engagements",
                json={"client_name": "AuthParityClient"},
                headers=auth_headers,
            )
            assert r_create.status_code == 201
            assert r_create.headers.get("cache-control") == "no-cache"
            eng_id = r_create.json()["id"]

            r_scope = client.post(
                f"/api/v1/engagements/{eng_id}/scope",
                json={"rules": [{"rule_type": "ALLOW", "target_kind": "IP", "value": "192.0.2.10"}]},
                headers=auth_headers,
            )
            assert r_scope.status_code == 200
            assert r_scope.headers.get("cache-control") == "no-cache"

            nmap_xml = (
                b'<?xml version="1.0"?><nmaprun scanner="nmap" version="7.98">'
                b'<host><status state="up" reason="syn-ack"/><address addr="192.0.2.10" addrtype="ipv4"/>'
                b'<ports><port protocol="tcp" portid="22"><state state="open" reason="syn-ack"/>'
                b'<service name="ssh" method="table" conf="3"/>'
                b'<script id="vulners" output="CVE-2023-38408"><table key="cpe:/a:openbsd:openssh:8.9p1">'
                b'<table><elem key="id">CVE-2023-38408</elem><elem key="cvss">9.8</elem><elem key="is_exploit">true</elem></table>'
                b'</table></script></port></ports></host></nmaprun>'
            )
            r_imp = client.post(
                f"/api/v1/engagements/{eng_id}/imports",
                files={"file": ("scan.xml", nmap_xml, "application/xml")},
                headers=auth_headers,
            )
            assert r_imp.status_code == 200
            assert r_imp.headers.get("cache-control") == "no-cache"

            issue_id = client.get(f"/api/v1/engagements/{eng_id}/issues", headers=auth_headers).json()["issues"][0]["id"]

            # Test every /api/v1/engagements/* route:
            # 1) Unauthenticated -> 401 + Cache-Control: no-cache
            # 2) Query-string ?token= -> 401 (header-only auth enforced)
            # 3) Wrong Bearer token -> 401
            # 4) Valid Bearer header -> 200/201 + Cache-Control: no-cache + security headers
            routes = [
                ("GET", "/api/v1/engagements", {}),
                ("POST", "/api/v1/engagements", {"json": {"client_name": "AuthTest2"}}),
                ("GET", f"/api/v1/engagements/{eng_id}", {}),
                ("POST", f"/api/v1/engagements/{eng_id}/scope", {"json": {"rules": [], "replace": False}}),
                ("POST", f"/api/v1/engagements/{eng_id}/imports", {"files": {"file": ("dup.xml", nmap_xml, "application/xml")}}),
                ("GET", f"/api/v1/engagements/{eng_id}/scans", {}),
                ("GET", f"/api/v1/engagements/{eng_id}/assets", {}),
                ("GET", f"/api/v1/engagements/{eng_id}/findings", {}),
                ("GET", f"/api/v1/engagements/{eng_id}/issues", {}),
                ("POST", f"/api/v1/engagements/{eng_id}/issues/{issue_id}/override", {"json": {"effective_severity": "HIGH"}}),
                ("GET", f"/api/v1/engagements/{eng_id}/quarantine", {}),
                ("GET", f"/api/v1/engagements/{eng_id}/export?format=sarif", {}),
            ]
            for method, path, kwargs in routes:
                r_noauth = client.request(method, path, **kwargs)
                assert r_noauth.status_code == 401, (method, path)
                assert r_noauth.headers.get("cache-control") == "no-cache"

                sep = "&" if "?" in path else "?"
                r_qs = client.request(method, f"{path}{sep}token={token}", **kwargs)
                assert r_qs.status_code == 401, (method, path)

                r_bad = client.request(method, path, headers={"Authorization": "Bearer wrong-token"}, **kwargs)
                assert r_bad.status_code == 401, (method, path)

                r_ok = client.request(method, path, headers=auth_headers, **kwargs)
                assert r_ok.status_code in (200, 201), (method, path, r_ok.text)
                assert r_ok.headers.get("cache-control") == "no-cache", (method, path)
                assert r_ok.headers.get("x-content-type-options") == "nosniff"
                assert r_ok.headers.get("x-frame-options") == "DENY"

            # Cross-origin mutating request blocked with 403 + Cache-Control: no-cache
            r_csrf = client.post(
                "/api/v1/engagements",
                json={"client_name": "EvilOrigin"},
                headers={**auth_headers, "Origin": "https://evil.example"},
            )
            assert r_csrf.status_code == 403
            assert r_csrf.headers.get("cache-control") == "no-cache"

            # Purge route enforces auth + no-cache last
            assert client.delete(f"/api/v1/engagements/{eng_id}/purge").status_code == 401
            assert client.delete(f"/api/v1/engagements/{eng_id}/purge?token={token}").status_code == 401
            r_purge = client.delete(f"/api/v1/engagements/{eng_id}/purge", headers=auth_headers)
            assert r_purge.status_code == 200
            assert r_purge.headers.get("cache-control") == "no-cache"
        finally:
            store.close()

    def test_streaming_middleware_preserves_workbench_sse_and_api_routes(self, tmp_path, monkeypatch):
        from hub.erkg.store import ERKGStore
        from hub.models import RunStatus
        from tests import support

        app, store = _make_app(tmp_path)
        try:
            svc: InvestigationService = app.state.service
            db_path = svc.engine().paths("sse-parity-case").db
            est = ERKGStore(db_path, investigation_id="sse-parity-case")
            try:
                support.bootstrap(est, target_id="sse-parity-case", raw_input="example.com")
                est.update_investigation(
                    "sse-parity-case",
                    status=RunStatus.COMPLETED.value,
                    stop_reason="test_done",
                )
            finally:
                est.close()

            client = TestClient(app)
            # Unauthenticated SSE stream and normal /api/* routes pass cleanly through StreamingBodyLimitMiddleware
            assert client.get("/api/tools").status_code == 200
            assert client.get("/api/investigations").status_code == 200
            sse = client.get("/api/investigations/sse-parity-case/stream")
            assert sse.status_code == 200
            assert "text/event-stream" in sse.headers["content-type"]
            assert "event: snapshot" in sse.text
            assert "event: done" in sse.text

            # Authenticated SSE stream with AI_OSINT_HUB_API_TOKEN set
            monkeypatch.setenv("AI_OSINT_HUB_API_TOKEN", "sse-secret-token")
            assert client.get("/api/investigations/sse-parity-case/stream").status_code == 401
            assert client.get("/api/investigations/sse-parity-case/stream?token=sse-secret-token").status_code == 401
            sse_auth = client.get(
                "/api/investigations/sse-parity-case/stream",
                headers={"Authorization": "Bearer sse-secret-token"},
            )
            assert sse_auth.status_code == 200
            assert "event: snapshot" in sse_auth.text
            assert "event: done" in sse_auth.text
        finally:
            store.close()
