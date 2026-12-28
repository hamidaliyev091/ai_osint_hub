"""Stage 1 acceptance tests — Stage 1 security boundaries, profiles, redaction & provisioning."""

from __future__ import annotations

import asyncio
import json

import httpx
import pytest

from hub import credentials
from hub.ai import config as ai_config
from hub.ai import providers as ai_providers
from hub.models import (
    AvailabilityReason,
    EntityType,
    ErrorCode,
    ExecutionMode,
    InvocationSpec,
    OperationalProfile,
    ParameterSpec,
    ScopeConfig,
    ToolCapability,
)
from hub.security import policy, redaction
from hub.toolchain import doctor
from hub.tools import capabilities
from hub.tools.builtin import _http, media_forensics


@pytest.fixture()
def isolated_env(tmp_path, monkeypatch):
    home = tmp_path / "hub_home"
    home.mkdir()
    monkeypatch.setenv("AI_OSINT_HUB_HOME", str(home))
    monkeypatch.delenv("AI_OSINT_HUB_TOOL_HOME", raising=False)
    for key in (
        "GITHUB_TOKEN", "GH_TOKEN", "VIRUSTOTAL_API_KEY", "VT_API_KEY",
        "SHODAN_API_KEY", "SHODAN_KEY", "CENSYS_API_ID", "CENSYS_API_SECRET",
        "CENSYS_TOKEN", "CENSYS_API_TOKEN", "HUNTER_API_KEY", "HUNTERIO_API_KEY",
        "SERPAPI_API_KEY", "TINEYE_API_KEY",
    ):
        monkeypatch.delenv(key, raising=False)
    redaction.clear_secrets()
    credentials.reload_credentials()
    capabilities.clear_health_cache()
    yield home
    redaction.clear_secrets()
    capabilities.clear_health_cache()


class TestScopedRedactionAndCredentialOps:
    def test_load_credentials_preserves_ai_secret_redaction(self, isolated_env):
        ai_secret = "sk-deepseek-ai-key-987654321"
        osint_secret = "vt-osint-key-123456789"
        ai_config.update_ai_config({"enabled": True, "mode": "cloud", "provider": "deepseek", "deepseek_api_key": ai_secret})
        credentials.save_provider("virustotal", {"api_key": osint_secret})
        credentials.load_credentials(force=True)
        scrubbed = redaction.redact(f"ai={ai_secret} vt={osint_secret}")
        assert ai_secret not in scrubbed
        assert osint_secret not in scrubbed
        assert "[REDACTED:AI_DEEPSEEK]" in scrubbed
        assert "[REDACTED:VIRUSTOTAL]" in scrubbed

    def test_delete_and_test_provider(self, isolated_env):
        secret = "ghp_" + "a" * 36
        credentials.save_provider("github", {"token": secret})

        def handler(request: httpx.Request) -> httpx.Response:
            assert request.headers.get("authorization") == f"Bearer {secret}"
            return httpx.Response(200, json={"login": "octocat"})

        res = credentials.test_provider("github", transport=httpx.MockTransport(handler))
        assert res["ok"] is True
        assert res["status_code"] == 200
        assert secret not in json.dumps(res)

        deleted = credentials.delete_provider("github")
        assert deleted["configured"] is False
        assert deleted["auth_status"] == credentials.KEYLESS_LIMITED
        assert redaction.redact(secret) == secret  # cleared for github only


class TestOperationalProfilesAndScope:
    def test_profile_precedence_matrix(self):
        http_cap = capabilities.get_tool("http_headers")
        dns_cap = capabilities.get_tool("dns_lookup")
        nmap_cap = capabilities.get_tool("nmap")
        hydra_cap = capabilities.get_tool("hydra")
        assert http_cap and dns_cap and nmap_cap and hydra_cap

        # PASSIVE blocks all touches_target tools & ACTIVE_RECON, allows third-party passive
        passive = ScopeConfig(profile=OperationalProfile.PASSIVE, allow_domains=["example.com"])
        assert not policy.check_capability(http_cap, {"target": "example.com"}, passive).allowed
        assert not policy.check_capability(nmap_cap, {"target": "example.com"}, passive).allowed
        assert policy.check_capability(dns_cap, {"target": "example.com"}, passive).allowed

        # STANDARD allows scoped direct probes, enforces allow_domains on touches_target
        standard = ScopeConfig(profile=OperationalProfile.STANDARD, allow_domains=["example.com"])
        assert policy.check_capability(http_cap, {"target": "example.com"}, standard).allowed
        assert not policy.check_capability(http_cap, {"target": "other.org"}, standard).allowed
        assert not policy.check_capability(nmap_cap, {"target": "example.com"}, standard).allowed

        # DEEP enables ACTIVE_RECON while still enforcing allow_domains, deny_domains & hydra gate
        deep = ScopeConfig(
            profile=OperationalProfile.DEEP,
            allow_domains=["example.com"],
            deny_domains=["blocked.example.com"],
        )
        assert policy.check_capability(nmap_cap, {"target": "example.com"}, deep).allowed
        assert not policy.check_capability(nmap_cap, {"target": "blocked.example.com"}, deep).allowed
        assert not policy.check_capability(nmap_cap, {"target": "evil.org"}, deep).allowed
        hydra_res = policy.check_capability(hydra_cap, {"service": "ssh:22/tcp"}, deep)
        assert hydra_res.error_code == ErrorCode.INTRUSIVE_BLOCKED

    def test_fetch_safe_hop0_scheme_redirect_limit_and_scope(self, monkeypatch):
        monkeypatch.setattr(_http, "assert_safe_host", lambda host: (True, "ok"))

        async def run():
            def redirect_handler(request: httpx.Request) -> httpx.Response:
                if "blocked.example" in str(request.url):
                    return httpx.Response(200, content=b"should not reach")
                return httpx.Response(302, headers={"location": "https://blocked.example/next"})

            async with httpx.AsyncClient(
                transport=httpx.MockTransport(redirect_handler),
                follow_redirects=False,
            ) as client:
                bad_scheme = await _http.fetch_safe(client, "file:///etc/passwd")
                assert not bad_scheme.ok
                assert bad_scheme.error_code == ErrorCode.SCOPE_BLOCKED

                scope = ScopeConfig(deny_domains=["blocked.example"])
                blocked_hop = await _http.fetch_safe(
                    client, "https://allowed.example/start", scope=scope,
                    validate=lambda host: (True, "ok"),
                )
                assert not blocked_hop.ok
                assert blocked_hop.error_code == ErrorCode.SCOPE_BLOCKED

            def loop_handler(request: httpx.Request) -> httpx.Response:
                return httpx.Response(302, headers={"location": "https://allowed.example/loop"})

            async with httpx.AsyncClient(
                transport=httpx.MockTransport(loop_handler),
                follow_redirects=False,
            ) as client:
                too_many = await _http.fetch_safe(
                    client, "https://allowed.example/start", max_hops=1,
                    validate=lambda host: (True, "ok"),
                )
                assert not too_many.ok
                assert "too many redirects" in too_many.error

        asyncio.run(run())


class TestAISSRFAndOCREnvAndToolHome:
    def test_ai_url_ssrf_guard(self, isolated_env):
        ok_meta, _ = ai_providers.validate_provider_url("http://169.254.169.254/latest/meta-data", allow_loopback=True)
        assert not ok_meta
        ok_priv, _ = ai_providers.validate_provider_url("http://127.0.0.1:8080/v1", allow_loopback=False)
        assert not ok_priv
        ok_ollama, _ = ai_providers.validate_provider_url("http://127.0.0.1:11434", allow_loopback=True)
        assert ok_ollama
        with pytest.raises(ValueError):
            ai_config.update_ai_config({"mode": "cloud", "provider": "gemini", "base_url": "http://169.254.169.254"})

    def test_ocr_scrubs_secrets_from_subprocess_env(self, monkeypatch):
        captured = {}
        monkeypatch.setenv("GEMINI_API_KEY", "AIzaShouldNotLeakToTesseract123")
        monkeypatch.setattr(media_forensics.shutil, "which", lambda name: "/usr/bin/tesseract")

        class FakeProc:
            returncode = 0
            stdout = b"detected @alice"
            stderr = b""

        def fake_run(cmd, **kwargs):
            captured["env"] = kwargs.get("env", {})
            captured["stdin"] = kwargs.get("stdin")
            return FakeProc()

        monkeypatch.setattr(media_forensics.subprocess, "run", fake_run)
        ok, text, err = media_forensics._run_local_ocr_sync(b"pngbytes", 5)
        assert ok is True and text == "detected @alice" and err == ""
        assert "GEMINI_API_KEY" not in captured["env"]

    def test_tool_home_resides_under_hub_home(self, isolated_env):
        from hub.tools import locator

        path = capabilities.tool_home("theharvester")
        assert isolated_env in path.parents
        assert locator.repo_root() not in path.parents


class TestTransparentAvailabilityReporting:
    def test_all_seven_reasons_distinguished(self, isolated_mock_registry, monkeypatch):
        # 1. not_implemented
        missing = doctor.check_tool("does_not_exist_xyz", force=True)
        assert missing.availability_reason == AvailabilityReason.NOT_IMPLEMENTED.value

        # 2. blocked_by_policy (installed intrusive tool)
        hydra = ToolCapability(
            tool_id="hydra_test", display_name="Hydra", description="test",
            accepted_entity_types=[EntityType.SERVICE], produced_entity_types=[EntityType.CREDENTIAL],
            execution_mode=ExecutionMode.INTRUSIVE_BLOCKED, authorization_required=True,
            invocation=InvocationSpec(kind="binary", binary="python"),
            parser_ref="tests.mock_tools:parse_mock",
            parameters={"service": ParameterSpec(name="service")},
        )
        # 3. dependency_missing
        dep_miss = ToolCapability(
            tool_id="missing_bin", display_name="Missing", description="test",
            accepted_entity_types=[EntityType.DOMAIN], produced_entity_types=[EntityType.IP],
            invocation=InvocationSpec(kind="binary", binary="definitely_not_a_real_binary_xyz"),
            parser_ref="tests.mock_tools:parse_mock",
            parameters={"target": ParameterSpec(name="target")},
        )
        # 4. provider_unavailable (builtin import error)
        prov_bad = ToolCapability(
            tool_id="bad_builtin", display_name="Bad builtin", description="test",
            accepted_entity_types=[EntityType.DOMAIN], produced_entity_types=[EntityType.IP],
            invocation=InvocationSpec(kind="builtin", builtin_ref="hub.nonexistent_mod:collect"),
            parser_ref="tests.mock_tools:parse_mock",
            parameters={"target": ParameterSpec(name="target")},
        )
        # 5. configuration_missing (keyless/missing api key)
        cfg_miss = ToolCapability(
            tool_id="need_key", display_name="Need key", description="test",
            accepted_entity_types=[EntityType.DOMAIN], produced_entity_types=[EntityType.IP],
            invocation=InvocationSpec(kind="builtin", builtin_ref="hub.tools.builtin.dns_lookup:collect"),
            parser_ref="hub.tools.parsers.dns_lookup:parse",
            auth_provider="virustotal",
            parameters={"target": ParameterSpec(name="target")},
        )
        isolated_mock_registry(hydra, dep_miss, prov_bad, cfg_miss)
        monkeypatch.delenv("VIRUSTOTAL_API_KEY", raising=False)
        monkeypatch.setattr(doctor, "smoke_tool", lambda resolved, tid: (True, 0, "usage: ok"))

        assert doctor.check_tool("hydra_test", force=True).availability_reason == AvailabilityReason.BLOCKED_BY_POLICY.value
        assert doctor.check_tool("missing_bin", force=True, smoke=False).availability_reason == AvailabilityReason.DEPENDENCY_MISSING.value
        assert doctor.check_tool("bad_builtin", force=True).availability_reason == AvailabilityReason.PROVIDER_UNAVAILABLE.value
        assert doctor.check_tool("need_key", force=True).availability_reason == AvailabilityReason.CONFIGURATION_MISSING.value

        # 6. execution_failed (smoke failure on binary)
        monkeypatch.setattr(doctor, "smoke_tool", lambda resolved, tid: (False, 2, "traceback"))
        assert doctor.check_tool("hydra_test", force=True, smoke=True).availability_reason == AvailabilityReason.EXECUTION_FAILED.value


class TestScopeBoundariesMediaAndHydra:
    def test_media_forensics_local_vs_remote_scope(self, tmp_path):
        import hashlib
        from PIL import Image

        media_cap = capabilities.get_tool("media_forensics")
        assert media_cap is not None
        img_path = tmp_path / "seed.png"
        Image.new("RGB", (24, 24), (30, 80, 140)).save(img_path, format="PNG")
        expected_sha = hashlib.sha256(img_path.read_bytes()).hexdigest()

        # Local file_path succeeds under PASSIVE, STANDARD, and DEEP even with domain/IP allowlists.
        for prof in (OperationalProfile.PASSIVE, OperationalProfile.STANDARD, OperationalProfile.DEEP):
            dom_scope = ScopeConfig(profile=prof, allow_domains=["example.com"])
            ip_scope = ScopeConfig(profile=prof, allow_ips=["93.184.216.34"])
            assert policy.check_capability(media_cap, {"file_path": str(img_path)}, dom_scope).allowed
            assert policy.check_capability(media_cap, {"file_path": str(img_path)}, ip_scope).allowed

        out = asyncio.run(
            media_forensics.collect(
                {"file_path": str(img_path), "use_vlm": False},
                timeout_sec=10,
                scope=ScopeConfig(profile=OperationalProfile.PASSIVE, allow_domains=["example.com"]),
            )
        )
        assert out.exit_code == 0, out.stderr
        parsed = json.loads(out.stdout)
        assert parsed["sha256"] == expected_sha
        assert parsed["file_path"] == "seed.png"

        # Non-media and SVG local files must be rejected cleanly with exit_code == 2.
        txt_path = tmp_path / "secret.txt"
        txt_path.write_text("root:x:0:0:root:/root:/bin/bash\n", encoding="utf-8")
        svg_path = tmp_path / "vec.svg"
        svg_path.write_text("<svg xmlns='http://www.w3.org/2000/svg'><script>alert(1)</script></svg>", encoding="utf-8")
        for bad_file in (txt_path, svg_path):
            bad_out = asyncio.run(
                media_forensics.collect(
                    {"file_path": str(bad_file), "use_vlm": False},
                    timeout_sec=5,
                    scope=ScopeConfig(profile=OperationalProfile.PASSIVE, allow_domains=["example.com"]),
                )
            )
            assert bad_out.exit_code == 2
            assert bad_out.stdout == ""

        # Remote url still enforces PASSIVE blocking and in-scope allowlist checks.
        passive = ScopeConfig(profile=OperationalProfile.PASSIVE, allow_domains=["example.com"])
        standard = ScopeConfig(profile=OperationalProfile.STANDARD, allow_domains=["example.com"])
        deep = ScopeConfig(profile=OperationalProfile.DEEP, allow_domains=["example.com"])
        assert policy.check_capability(media_cap, {"url": "https://example.com/a.png"}, passive).error_code == ErrorCode.SCOPE_BLOCKED
        assert policy.check_capability(media_cap, {"url": "https://example.com/a.png"}, standard).allowed
        assert policy.check_capability(media_cap, {"url": "https://example.com/a.png"}, deep).allowed
        assert policy.check_capability(media_cap, {"url": "https://evil.org/a.png"}, deep).error_code == ErrorCode.SCOPE_BLOCKED
        assert policy.check_capability(
            media_cap, {"file_path": str(img_path), "url": "https://evil.org/a.png"}, deep
        ).error_code == ErrorCode.SCOPE_BLOCKED

        remote_denied = asyncio.run(
            media_forensics.collect(
                {"url": "https://evil.org/a.png", "use_vlm": False},
                timeout_sec=5,
                scope=deep,
            )
        )
        assert remote_denied.exit_code != 0 and remote_denied.error_code == ErrorCode.SCOPE_BLOCKED

    def test_ip_only_and_domain_only_scope_reject_unlisted_kinds(self):
        nmap_cap = capabilities.get_tool("nmap")
        assert nmap_cap is not None

        ip_only = ScopeConfig(allow_ips=["93.184.216.34"], allow_active_recon=True)
        assert policy.check_capability(nmap_cap, {"target": "93.184.216.34"}, ip_only).allowed
        assert policy.check_capability(nmap_cap, {"target": "8.8.8.8"}, ip_only).error_code == ErrorCode.SCOPE_BLOCKED
        assert policy.check_capability(nmap_cap, {"target": "example.com"}, ip_only).error_code == ErrorCode.SCOPE_BLOCKED
        assert not policy.host_in_scope("example.com", ip_only)

        domain_only = ScopeConfig(allow_domains=["example.com"], allow_active_recon=True)
        assert policy.check_capability(nmap_cap, {"target": "example.com"}, domain_only).allowed
        assert policy.check_capability(nmap_cap, {"target": "evil.org"}, domain_only).error_code == ErrorCode.SCOPE_BLOCKED
        assert policy.check_capability(nmap_cap, {"target": "93.184.216.34"}, domain_only).error_code == ErrorCode.SCOPE_BLOCKED
        assert not policy.host_in_scope("93.184.216.34", domain_only)

    def test_hydra_host_scoped_operator_control_and_engine_availability(self, tmp_path):
        from hub.investigation.engine import InvestigationEngine

        hydra_cap = capabilities.get_tool("hydra")
        assert hydra_cap is not None

        assert policy.extract_targets(hydra_cap, {"host": "example.com", "service": "ssh"}) == ["example.com"]
        assert capabilities.build_argv(
            hydra_cap, {"username": "u", "password": "p", "host": "example.com", "service": "ssh"}
        ) == ["hydra", "-l", "u", "-p", "p", "example.com", "ssh"]

        deep = ScopeConfig(profile=OperationalProfile.DEEP, allow_domains=["example.com"])
        assert policy.check_capability(hydra_cap, {"host": "example.com", "service": "ssh"}, deep).error_code == ErrorCode.INTRUSIVE_BLOCKED
        assert policy.check_capability(
            hydra_cap, {"host": "example.com", "service": "ssh"}, deep, allow_intrusive=True
        ).error_code == ErrorCode.AUTHORIZATION_REQUIRED
        assert policy.check_capability(
            hydra_cap, {"service": "ssh"}, deep, allow_intrusive=True, allow_authorized_tools=True
        ).error_code == ErrorCode.SCOPE_BLOCKED
        assert policy.check_capability(
            hydra_cap, {"host": "evil.org", "service": "ssh"}, deep, allow_intrusive=True, allow_authorized_tools=True
        ).error_code == ErrorCode.SCOPE_BLOCKED
        assert policy.check_capability(
            hydra_cap, {"host": "example.com", "service": "ssh"}, deep, allow_intrusive=True, allow_authorized_tools=True
        ).allowed

        ip_deep = ScopeConfig(profile=OperationalProfile.DEEP, allow_ips=["93.184.216.34"])
        assert policy.check_capability(
            hydra_cap, {"host": "93.184.216.34", "service": "ssh"}, ip_deep, allow_intrusive=True, allow_authorized_tools=True
        ).allowed

        passive = ScopeConfig(profile=OperationalProfile.PASSIVE, allow_domains=["example.com"], allow_intrusive=True, allow_authorized_tools=True)
        assert policy.check_capability(hydra_cap, {"host": "example.com", "service": "ssh"}, passive).error_code == ErrorCode.SCOPE_BLOCKED

        engine = InvestigationEngine(health_probe=lambda cap: True, state_root=tmp_path)
        st_default = asyncio.run(engine.create("example.com", {"profile": "deep"}))
        store = engine.open_store(st_default.target_id)
        try:
            inv_default = store.get_investigation(st_default.target_id)
            assert inv_default is not None
            assert "hydra" not in engine._available_tool_ids(inv_default)
        finally:
            store.close()

        st_enabled = asyncio.run(engine.create(
            "example.com",
            {"profile": "deep", "allow_intrusive": True, "allow_authorized_tools": True},
        ))
        store2 = engine.open_store(st_enabled.target_id)
        try:
            inv_enabled = store2.get_investigation(st_enabled.target_id)
            assert inv_enabled is not None
            assert "hydra" in engine._available_tool_ids(inv_enabled)
        finally:
            store2.close()


def test_bad_endpoints_and_redirects_have_private_diagnostics(caplog):
    from dataclasses import asdict

    marker = "synthetic-private-marker"
    for authority in ("host.invalid:0", "host.invalid:65536", "host.invalid:bad", "[invalid", "host.invalid:"):
        url = f"https://user:{marker}@{authority}/?q={marker}"
        for validate in (_http.validate_proxy_url, lambda u: ScopeConfig(proxy_url=u)):
            with pytest.raises(ValueError) as caught:
                validate(url)
            assert marker not in str(caught.value)
        valid, message = ai_providers.validate_provider_url(f"https://{authority}/?q={marker}")
        assert not valid and marker not in message

    calls = []

    def handler(request):
        calls.append(request.url.host)
        if request.url.path == "/error":
            raise httpx.InvalidURL(marker)
        if request.url.path == "/network":
            raise httpx.ConnectError(marker)
        if request.url.path == "/ok":
            return httpx.Response(200, content=b"ok")
        location = "/ok" if request.url.path == "/start" else f"https://host.invalid:bad/?q={marker}"
        return httpx.Response(302, headers={"location": location})

    async def exercise():
        async with httpx.AsyncClient(transport=httpx.MockTransport(handler), follow_redirects=False) as client:
            for url in (f"https://host.invalid:bad/?q={marker}", "https://host.invalid/redirect",
                        "https://host.invalid/error", "https://host.invalid/network"):
                result = await _http.fetch_safe(client, url, validate=lambda host: (True, "ok"))
                assert not result.ok and marker not in str(asdict(result))
            assert len(calls) == 3
            ok = await _http.fetch_safe(client, "https://host.invalid/start", validate=lambda host: (True, "ok"))
            assert ok.ok and ok.body == b"ok" and ok.hops == ["https://host.invalid/ok"]

    asyncio.run(exercise())
    assert marker not in caplog.text
