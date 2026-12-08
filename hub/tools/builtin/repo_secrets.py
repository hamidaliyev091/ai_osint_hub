"""Repository / JS endpoint secret scanner (never persists raw secrets)."""

from __future__ import annotations

import asyncio
import hashlib
import json
import math
import re
import shutil
import subprocess
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

from hub.models import ErrorCode, ScopeConfig
from hub.security.policy import url_in_scope
from hub.tools.builtin import BuiltinOutput
from hub.tools.builtin._http import fetch_safe, make_client

__all__ = ["collect", "scan_text_for_secrets", "mask_secret"]

_MAX_SCAN_BYTES = 512 * 1024
_ENTROPY_THRESHOLD = 4.5

_SECRET_PATTERNS: tuple[tuple[str, str, re.Pattern[str]], ...] = (
    ("aws_access_key", "critical", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    ("github_pat", "critical", re.compile(r"\b(?:ghp_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,})\b")),
    ("gcp_api_key", "high", re.compile(r"\bAIza[0-9A-Za-z_-]{35}\b")),
    ("slack_token", "critical", re.compile(r"\bxox[baprs]-[0-9A-Za-z-]{10,}\b")),
    ("stripe_live_key", "critical", re.compile(r"\b(?:sk|rk)_live_[0-9A-Za-z]{16,}\b")),
    (
        "private_key",
        "critical",
        re.compile(r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP )?PRIVATE KEY-----"),
    ),
    (
        "jwt_token",
        "medium",
        re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b"),
    ),
)

_HIGH_ENTROPY_ASSIGN_RE = re.compile(
    r"(?i)(?:secret|token|api[_-]?key|password|passwd|auth[_-]?key|client_secret)"
    r"\s*[:=]\s*[\"']([A-Za-z0-9+/=_-]{20,120})[\"']"
)


def mask_secret(raw: str) -> str:
    """Return a non-reversible masked preview (raw secret is never retained)."""
    val = str(raw or "").strip()
    if "BEGIN " in val and "PRIVATE KEY" in val:
        return "[REDACTED:PRIVATE_KEY]"
    if len(val) <= 8:
        return "***"
    return f"{val[:4]}...{val[-2:]}"


def _shannon_entropy(text: str) -> float:
    if not text:
        return 0.0
    freq: dict[str, int] = {}
    for ch in text:
        freq[ch] = freq.get(ch, 0) + 1
    length = len(text)
    return -sum((c / length) * math.log2(c / length) for c in freq.values())


def scan_text_for_secrets(text: str, *, location: str = "") -> list[dict[str, str]]:
    """Scan text for regex & high-entropy secrets, returning digests & masked previews only."""
    findings: list[dict[str, str]] = []
    seen_hashes: set[str] = set()

    for line_no, line in enumerate((text or "").splitlines(), start=1):
        for kind, severity, pat in _SECRET_PATTERNS:
            for match in pat.finditer(line):
                raw = match.group(0)
                digest = hashlib.sha256(raw.encode("utf-8")).hexdigest()
                if digest in seen_hashes:
                    continue
                seen_hashes.add(digest)
                findings.append({
                    "secret_type": kind,
                    "severity": severity,
                    "secret_sha256": digest,
                    "masked_preview": mask_secret(raw),
                    "location": location,
                    "line": str(line_no),
                })

        for match in _HIGH_ENTROPY_ASSIGN_RE.finditer(line):
            candidate = match.group(1)
            if _shannon_entropy(candidate) < _ENTROPY_THRESHOLD:
                continue
            digest = hashlib.sha256(candidate.encode("utf-8")).hexdigest()
            if digest in seen_hashes:
                continue
            seen_hashes.add(digest)
            findings.append({
                "secret_type": "high_entropy_secret",
                "severity": "high",
                "secret_sha256": digest,
                "masked_preview": mask_secret(candidate),
                "location": location,
                "line": str(line_no),
            })

    return findings


_GIT_REPO_HOSTS = frozenset({
    "github.com",
    "gitlab.com",
    "bitbucket.org",
    "codeberg.org",
    "gitea.com",
})
_NON_REPO_FIRST_SEGMENTS = frozenset({
    "settings", "login", "signup", "explore", "topics", "search", "users",
    "orgs", "marketplace", "sponsors", "features", "pricing", "about",
    "avatar", "avatars", "u",
})
_MEDIA_CDN_HOSTS = frozenset({
    "avatars.githubusercontent.com",
    "user-images.githubusercontent.com",
    "camo.githubusercontent.com",
    "gravatar.com",
    "www.gravatar.com",
    "cdn.jsdelivr.net",
    "unpkg.com",
})
_REJECTED_MEDIA_EXTENSIONS = frozenset({
    ".png", ".jpg", ".jpeg", ".gif", ".webp", ".svg", ".svgz", ".ico", ".bmp",
    ".avif", ".tif", ".tiff", ".mp4", ".mp3", ".webm", ".wav", ".avi", ".mov",
    ".woff", ".woff2", ".ttf", ".eot", ".otf", ".pdf",
})


def _repo_candidate_urls(target: str) -> list[str]:
    text = str(target or "").strip()
    if not text:
        return []
    if text.startswith(("http://", "https://")):
        try:
            parts = urlsplit(text)
        except ValueError:
            return []
        host = (parts.hostname or "").strip().lower().rstrip(".")
        if host.startswith("www."):
            host = host[4:]
        if not host or host in _MEDIA_CDN_HOSTS:
            return []
        path = parts.path or ""
        low_path = path.lower()
        if any(low_path.endswith(ext) for ext in _REJECTED_MEDIA_EXTENSIONS):
            return []
        segments = [seg for seg in path.split("/") if seg]
        if host == "raw.githubusercontent.com" and len(segments) >= 3:
            return [text]
        if host in _GIT_REPO_HOSTS and len(segments) >= 2:
            if segments[0].lower() in _NON_REPO_FIRST_SEGMENTS:
                return []
            owner = segments[0]
            repo = segments[1].removesuffix(".git")
            if not owner or not repo:
                return []
            if host == "github.com" and "/blob/" not in low_path and "/raw/" not in low_path:
                return [
                    f"https://raw.githubusercontent.com/{owner}/{repo}/main/.env",
                    f"https://raw.githubusercontent.com/{owner}/{repo}/main/config.json",
                    f"https://github.com/{owner}/{repo}",
                ]
            return [text]
        if low_path.endswith(".git"):
            return [text]
        return []
    if "/" in text and " " not in text:
        parts = [p for p in text.strip("/").split("/") if p]
        if len(parts) >= 3 and parts[0].lower().removeprefix("www.") in _GIT_REPO_HOSTS:
            host = parts[0].lower().removeprefix("www.")
            if parts[1].lower() in _NON_REPO_FIRST_SEGMENTS:
                return []
            owner, repo = parts[1], parts[2].removesuffix(".git")
            if owner and repo:
                if host == "github.com":
                    return [
                        f"https://raw.githubusercontent.com/{owner}/{repo}/main/.env",
                        f"https://raw.githubusercontent.com/{owner}/{repo}/main/config.json",
                        f"https://github.com/{owner}/{repo}",
                    ]
                return [f"https://{host}/{owner}/{repo}"]
        elif len(parts) == 2 and "." not in parts[0] and parts[0].lower() not in _NON_REPO_FIRST_SEGMENTS:
            owner, repo = parts[0], parts[1].removesuffix(".git")
            if owner and repo:
                return [
                    f"https://raw.githubusercontent.com/{owner}/{repo}/main/.env",
                    f"https://raw.githubusercontent.com/{owner}/{repo}/main/config.json",
                    f"https://github.com/{owner}/{repo}",
                ]
    return []


async def collect(
    params: dict[str, Any],
    *,
    timeout_sec: int = 30,
    scope: ScopeConfig | None = None,
) -> BuiltinOutput:
    raw_target = str(
        (params or {}).get("target")
        or (params or {}).get("repository")
        or (params or {}).get("url")
        or ""
    ).strip()
    local_path = str((params or {}).get("local_path") or "").strip()

    all_findings: list[dict[str, str]] = []
    scanned_locations: list[str] = []

    if local_path:
        src = Path(local_path).expanduser()
        if not src.exists():
            return BuiltinOutput(
                exit_code=1,
                error_code=ErrorCode.SPAWN_ERROR,
                error_message=f"repo_secrets: local_path not found: {src}",
            )
        gitleaks_bin = shutil.which("gitleaks")
        if gitleaks_bin and src.is_dir():
            proc = await asyncio.to_thread(
                subprocess.run,
                [gitleaks_bin, "detect", "--no-git", "--source", str(src), "--report-format", "json", "--report-path", "-"],
                capture_output=True,
                stdin=subprocess.DEVNULL,
                text=True,
                timeout=max(5, int(timeout_sec)),
                shell=False,
            )
            if proc.stdout.strip():
                try:
                    gl_rows = json.loads(proc.stdout)
                except ValueError:
                    gl_rows = []
                if isinstance(gl_rows, list):
                    for row in gl_rows[:50]:
                        if not isinstance(row, dict):
                            continue
                        raw_sec = str(row.get("Secret") or "")
                        if not raw_sec:
                            continue
                        all_findings.append({
                            "secret_type": str(row.get("RuleID") or "gitleaks_match"),
                            "severity": "high",
                            "secret_sha256": hashlib.sha256(raw_sec.encode("utf-8")).hexdigest(),
                            "masked_preview": mask_secret(raw_sec),
                            "location": str(row.get("File") or str(src)),
                            "line": str(row.get("StartLine") or ""),
                        })
        elif src.is_file():
            content = src.read_bytes()[:_MAX_SCAN_BYTES].decode("utf-8", errors="replace")
            all_findings.extend(scan_text_for_secrets(content, location=str(src)))
        scanned_locations.append(str(src))
    else:
        urls = _repo_candidate_urls(raw_target)
        if not urls:
            return BuiltinOutput(
                exit_code=1,
                error_code=ErrorCode.SPAWN_ERROR,
                error_message=f"repo_secrets: invalid repository or URL target {raw_target!r}",
            )
        for u in urls:
            ok, reason = url_in_scope(u, scope, enforce_allowlist=False)
            if not ok:
                return BuiltinOutput(
                    exit_code=-1,
                    stderr=reason,
                    error_code=ErrorCode.SCOPE_BLOCKED,
                    error_message=reason,
                )

        async with make_client(timeout_sec=timeout_sec, scope=scope) as client:
            for probe_url in urls[:5]:
                res = await fetch_safe(
                    client,
                    probe_url,
                    scope=scope,
                    enforce_allowlist=False,
                    max_bytes=_MAX_SCAN_BYTES,
                )
                if res.error_code == ErrorCode.SCOPE_BLOCKED:
                    return BuiltinOutput(
                        exit_code=-1,
                        stderr=res.error,
                        error_code=ErrorCode.SCOPE_BLOCKED,
                        error_message=res.error,
                    )
                if res.ok and res.status_code == 200 and res.body:
                    scanned_locations.append(probe_url)
                    text = res.body.decode("utf-8", errors="replace")
                    all_findings.extend(scan_text_for_secrets(text, location=probe_url))

    payload = {
        "target": raw_target or local_path,
        "upstream_origin": "repo_secrets",
        "scanned": scanned_locations,
        "findings": all_findings,
    }
    return BuiltinOutput(stdout=json.dumps(payload, sort_keys=True), exit_code=0)
