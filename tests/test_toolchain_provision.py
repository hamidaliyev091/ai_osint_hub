"""Provisioning tests — venv creation, installers, downloads, wrapper fallbacks."""

from __future__ import annotations

import io
import json
import os
import sys
import tarfile
from pathlib import Path

import pytest

from hub.toolchain import provision
from hub.tools import locator


@pytest.fixture(autouse=True)
def isolated_layout(tmp_path, monkeypatch):
    bin_dir = tmp_path / "home" / "bin"
    bin_dir.mkdir(parents=True, exist_ok=True)
    monkeypatch.setenv(locator.MANAGED_BIN_ENV, str(bin_dir))
    monkeypatch.setenv(locator.MANAGED_VENV_ENV,
                       str(tmp_path / "repo" / ".venv" / ("Scripts" if os.name == "nt" else "bin")))
    monkeypatch.setattr(locator, "repo_root", lambda: tmp_path / "repo")
    locator.reset_cache()
    yield {"bin": bin_dir, "repo": tmp_path / "repo", "tmp": tmp_path}
    locator.reset_cache()


def _venv_python(repo: Path, venv_name: str = ".venv") -> Path:
    return repo / venv_name / ("Scripts" if os.name == "nt" else "bin") / (
        "python.exe" if os.name == "nt" else "python")


class TestVenv:
    def test_existing_venv_reused(self, isolated_layout):
        python = _venv_python(isolated_layout["repo"])
        python.parent.mkdir(parents=True, exist_ok=True)
        python.write_text("fake", encoding="utf-8")
        path, detail = provision.ensure_managed_venv("3.11")
        assert path == python
        assert "already present" in detail

    def test_extra_python_uses_suffixed_dir(self, isolated_layout, monkeypatch):
        calls = []

        def fake_run(command, **kwargs):
            calls.append(command)
            return 0, "created"

        monkeypatch.setattr(provision, "_run", fake_run)
        monkeypatch.setattr(provision, "UV", "uv")
        python = _venv_python(isolated_layout["repo"], ".venv314")
        python.parent.mkdir(parents=True, exist_ok=True)
        python.write_text("fake", encoding="utf-8")
        path, detail = provision.ensure_managed_venv("3.14")
        assert path == python
        assert ".venv314" in detail

    def test_install_python_spec_prefers_uv(self, monkeypatch, tmp_path):
        commands = []
        monkeypatch.setattr(provision, "UV", "uv")
        monkeypatch.setattr(provision, "_run",
                            lambda command, **kwargs: commands.append(command) or (0, "ok"))
        ok, output = provision.install_python_spec(tmp_path / "python.exe", "holehe")
        assert ok is True
        assert commands[0][:3] == ["uv", "pip", "install"]
        assert "holehe" in commands[0]

    def test_install_python_spec_falls_back_to_pip(self, monkeypatch, tmp_path):
        commands = []
        monkeypatch.setattr(provision, "UV", None)
        monkeypatch.setattr(provision, "_run",
                            lambda command, **kwargs: commands.append(command) or (0, "ok"))
        ok, _ = provision.install_python_spec(tmp_path / "python.exe", "maigret")
        assert ok is True
        assert any("ensurepip" in command for command in commands)
        assert any("pip" in command and "maigret" in command for command in commands)


class TestProvisionHelpers:
    def test_ensure_tool_home_creates_dirs(self, isolated_layout, monkeypatch, tmp_path):
        monkeypatch.setenv("AI_OSINT_HUB_HOME", str(tmp_path / "hubhome"))
        monkeypatch.delenv("AI_OSINT_HUB_TOOL_HOME", raising=False)
        home = provision.ensure_tool_home("theharvester")
        assert home.is_dir()
        assert str(tmp_path / "hubhome") in str(home)
        assert (home / ".theHarvester").is_dir()
        assert (home / ".local" / "share" / "theHarvester").is_dir()

    def test_provision_skips_all_builtins_without_errors(self, isolated_layout, monkeypatch):
        from hub.tools import capabilities

        fake = locator.ResolvedTool(tool_id="x", available=True, source="path",
                                    argv_prefix=("x",))
        monkeypatch.setattr(locator, "resolve_tool", lambda *a, **k: fake)
        monkeypatch.setattr(locator, "ensure_managed_dirs", lambda: [isolated_layout["bin"]])
        monkeypatch.setattr(locator, "clear_wsl_cache", lambda: None)
        report = provision.provision_toolchain()
        assert report["errors"] == []
        # All builtins are skipped in step 4; none produce errors.
        builtin_actions = [
            a for a in report["actions"]
            if (capabilities.get_tool(a["tool_id"]) is not None
                and capabilities.get_tool(a["tool_id"]).invocation.kind == "builtin")
        ]
        assert builtin_actions == []


class TestWslInstaller:
    def test_install_wsl_packages_command(self, monkeypatch):
        commands = []
        monkeypatch.setattr(locator, "wsl_available", lambda: True)
        monkeypatch.setattr(locator, "wsl_distro", lambda: "Ubuntu")
        monkeypatch.setattr(locator, "clear_wsl_cache", lambda: None)
        monkeypatch.setattr(provision, "_run",
                            lambda command, **kwargs: commands.append(command) or (0, "ok"))
        monkeypatch.setattr(provision.shutil, "which",
                            lambda name: "wsl.exe" if name in {"wsl.exe", "wsl"} else None)
        ok, _ = provision.install_wsl_packages(["hashcat", "hydra"])
        assert ok is True
        assert len(commands) == 2
        assert commands[0][:5] == ["wsl.exe", "-d", "Ubuntu", "--exec", "sudo"]
        assert "bash" not in commands[0] and "bash" not in commands[1]
        assert "apt-get" in commands[1] and "hashcat" in commands[1] and "hydra" in commands[1]

    def test_install_wsl_packages_without_bridge(self, monkeypatch):
        monkeypatch.setattr(locator, "wsl_available", lambda: False)
        ok, detail = provision.install_wsl_packages(["hashcat"])
        assert ok is False
        assert "WSL" in detail


class TestPhoneinfogaDownload:
    def test_downloads_and_extracts_release(self, isolated_layout, monkeypatch):
        arch = "arm64" if provision._is_arm() else "x86_64"
        if os.name == "nt":
            asset_name = f"phoneinfoga_Windows_{arch}.tar.gz"
        elif sys.platform == "darwin":
            asset_name = f"phoneinfoga_Darwin_{arch}.tar.gz"
        else:
            asset_name = f"phoneinfoga_Linux_{arch}.tar.gz"
        archive_bytes = io.BytesIO()
        binary_name = "phoneinfoga.exe" if os.name == "nt" else "phoneinfoga"
        with tarfile.open(fileobj=archive_bytes, mode="w:gz") as tar:
            payload = b"#!/bin/sh\nexit 0\n"
            info = tarfile.TarInfo(binary_name)
            info.size = len(payload)
            tar.addfile(info, io.BytesIO(payload))
        archive_data = archive_bytes.getvalue()
        release = {
            "tag_name": "v9.9.9",
            "assets": [{"name": asset_name,
                        "browser_download_url": "https://example.invalid/dl"}],
        }

        class FakeResponse:
            def __init__(self, payload: bytes):
                self._payload = payload

            def __enter__(self):
                return self

            def __exit__(self, *exc):
                return False

            def read(self):
                return self._payload

        calls = []

        def fake_urlopen(request, timeout=60):
            calls.append(request)
            if len(calls) == 1:
                return FakeResponse(json.dumps(release).encode("utf-8"))
            return FakeResponse(archive_data)

        monkeypatch.setattr(provision.urllib.request, "urlopen", fake_urlopen)
        ok, detail = provision.download_phoneinfoga(isolated_layout["bin"])
        assert ok is True, detail
        assert (isolated_layout["bin"] / binary_name).exists()


class TestProvisionOrchestrator:
    def test_idempotent_when_everything_resolves(self, isolated_layout, monkeypatch):
        fake = locator.ResolvedTool(tool_id="x", available=True, source="path",
                                    argv_prefix=("x",))
        monkeypatch.setattr(locator, "resolve_tool", lambda *a, **k: fake)
        monkeypatch.setattr(locator, "ensure_managed_dirs", lambda: [isolated_layout["bin"]])
        monkeypatch.setattr(locator, "clear_wsl_cache", lambda: None)
        monkeypatch.setattr(provision, "_run",
                            lambda *a, **k: pytest.fail("provisioning should not run"))
        report = provision.provision_toolchain()
        assert report["available"] == report["total"]
        assert all(action["action"] == "already-available"
                   for action in report["actions"])
        assert report["errors"] == []

    def test_phoneinfoga_tar_slip_rejected(self, isolated_layout, monkeypatch):
        archive_bytes = io.BytesIO()
        with tarfile.open(fileobj=archive_bytes, mode="w:gz") as tar:
            payload = b"evil"
            info = tarfile.TarInfo("../../evil.txt")
            info.size = len(payload)
            tar.addfile(info, io.BytesIO(payload))
        archive_data = archive_bytes.getvalue()
        arch = "arm64" if provision._is_arm() else "x86_64"
        asset_name = (
            f"phoneinfoga_Windows_{arch}.tar.gz"
            if os.name == "nt"
            else f"phoneinfoga_{'Darwin' if sys.platform == 'darwin' else 'Linux'}_{arch}.tar.gz"
        )
        release = {
            "tag_name": "v9.9.9",
            "assets": [{"name": asset_name, "browser_download_url": "https://example.invalid/dl"}],
        }

        class FakeResponse:
            def __init__(self, payload: bytes):
                self._payload = payload

            def __enter__(self):
                return self

            def __exit__(self, *exc):
                return False

            def read(self):
                return self._payload

        calls = []

        def fake_urlopen(request, timeout=60):
            calls.append(request)
            return FakeResponse(
                json.dumps(release).encode("utf-8") if len(calls) == 1 else archive_data
            )

        monkeypatch.setattr(provision.urllib.request, "urlopen", fake_urlopen)
        ok, detail = provision.download_phoneinfoga(isolated_layout["bin"])
        assert ok is False
        assert "rejected" in detail.lower()
