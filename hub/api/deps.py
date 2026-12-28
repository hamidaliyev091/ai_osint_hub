"""Shared FastAPI dependencies, security middleware, payload models, and helpers."""

from __future__ import annotations

import hmac
import html
import inspect
import os
import re
from pathlib import Path
from typing import Any, Optional
from urllib.parse import urlsplit

from fastapi import FastAPI, HTTPException, Request, UploadFile
from fastapi.responses import JSONResponse
from pydantic import BaseModel, ConfigDict, Field

from hub import __version__ as HUB_VERSION
from hub.investigation.engine import EngineError
from hub.models import EpistemicStatus
from hub.security.quarantine import sanitize_untrusted
from hub.service import InvestigationService

APP_TITLE = "AI OSINT Hub Intelligence Workbench"
APP_VERSION = HUB_VERSION

WORKBENCH_FAVICON_SVG = (
    '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 32 32">'
    '<rect width="32" height="32" rx="6" fill="#282828"/>'
    '<circle cx="16" cy="16" r="9" fill="none" stroke="#af3a03" stroke-width="2.5"/>'
    '<circle cx="16" cy="16" r="3.5" fill="#fbf1c7"/>'
    '<path d="M16 3v5M16 24v5M3 16h5M24 16h5" stroke="#d5c4a1" stroke-width="2" stroke-linecap="round"/>'
    '</svg>'
)
WORKBENCH_FAVICON_DATA_URI = (
    "data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 32 32'%3E"
    "%3Crect width='32' height='32' rx='6' fill='%23282828'/%3E"
    "%3Ccircle cx='16' cy='16' r='9' fill='none' stroke='%23af3a03' stroke-width='2.5'/%3E"
    "%3Ccircle cx='16' cy='16' r='3.5' fill='%23fbf1c7'/%3E"
    "%3Cpath d='M16 3v5M16 24v5M3 16h5M24 16h5' stroke='%23d5c4a1' stroke-width='2' stroke-linecap='round'/%3E"
    "%3C/svg%3E"
)

MAX_VISUAL_UPLOAD_BYTES = 5 * 1024 * 1024
MAX_BUNDLE_UPLOAD_BYTES = 50 * 1024 * 1024
MAX_BUNDLE_JSON_BYTES = 75 * 1024 * 1024

_SAFE_TARGET_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$")
_SAFE_MEDIA_FILENAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,199}$")
_ALLOWED_MEDIA_MIME: dict[str, str] = {
    ".png": "image/png",
    ".jpg": "image/jpeg",
    ".jpeg": "image/jpeg",
    ".webp": "image/webp",
    ".gif": "image/gif",
    ".ico": "image/x-icon",
}
_PIL_FORMAT_TO_EXT: dict[str, str] = {
    "PNG": ".png",
    "JPEG": ".jpg",
    "WEBP": ".webp",
    "GIF": ".gif",
    "ICO": ".ico",
}

STREAM_POLL_INTERVAL_SEC = 0.4
STREAM_KEEPALIVE_SEC = 2.0
STREAM_MAX_SECONDS = 120.0
STREAM_DEADLINE_BUFFER_SEC = 30.0
TERMINAL_STATUSES = {"completed", "terminated", "failed"}
REPORT_FORMATS = {"md", "json", "html"}
EXPORT_REPORT_FORMATS = {"md", "json", "html", "pdf", "docx"}

_STATUS_ORDER = {
    EpistemicStatus.CONFIRMED: 0,
    EpistemicStatus.CORROBORATED: 1,
    EpistemicStatus.SINGLE_SOURCE_LEAD: 2,
    EpistemicStatus.HYPOTHESIS: 3,
    EpistemicStatus.CONTRADICTED: 4,
    EpistemicStatus.COLLECTION_FAILURE: 5,
}


# ════════════════════════════════════════════════════════════════════════
# Request models
# ════════════════════════════════════════════════════════════════════════

class InvestigateRequest(BaseModel):
    """Intake payload for a new investigation (text + structured + photo seeds)."""

    raw_input: str = ""
    name: Optional[str] = None
    usernames: list[str] = Field(default_factory=list)
    emails: list[str] = Field(default_factory=list)
    domains: list[str] = Field(default_factory=list)
    phones: list[str] = Field(default_factory=list)
    org: Optional[str] = None
    location: Optional[str] = None
    urls: list[str] = Field(default_factory=list)
    ips: list[str] = Field(default_factory=list)
    allow_domains: list[str] = Field(default_factory=list)
    deny_domains: list[str] = Field(default_factory=list)
    allow_ips: list[str] = Field(default_factory=list)
    allow_cidrs: list[str] = Field(default_factory=list)
    deny_cidrs: list[str] = Field(default_factory=list)
    allow_asns: list[str] = Field(default_factory=list)
    deny_urls: list[str] = Field(default_factory=list)
    allow_entities: list[str] = Field(default_factory=list)
    deny_entities: list[str] = Field(default_factory=list)
    profile: Optional[str] = None
    default_region: Optional[str] = None
    allow_active_recon: bool = False
    allow_authorized_tools: bool = False
    roe: Optional[dict[str, Any]] = None
    require_signed_roe: bool = False
    proxy_url: Optional[str] = None
    ua_profile: Optional[str] = None
    target_max_rps: Optional[float] = Field(default=None, gt=0.0, le=100.0)
    seed_images: list[dict[str, Any]] = Field(default_factory=list)
    max_iterations: int = Field(default=16, ge=1, le=500)
    max_tool_calls: int = Field(default=20, ge=1, le=1000)
    wall_clock_timeout_sec: int = Field(default=600, ge=5, le=86400)
    min_pivot_threshold: float = Field(default=0.12, ge=0.0, le=1.0)
    wait: bool = False


class StepRequest(BaseModel):
    pivot_id: Optional[str] = None


class DoctorRequest(BaseModel):
    provision: bool = False


class CredentialsRequest(BaseModel):
    """API key submission (never returned raw)."""

    github_token: Optional[str] = None
    virustotal_api_key: Optional[str] = None
    shodan_api_key: Optional[str] = None
    censys_api_id: Optional[str] = None
    censys_api_secret: Optional[str] = None
    censys_token: Optional[str] = None
    hunter_api_key: Optional[str] = None
    serpapi_api_key: Optional[str] = None
    tineye_api_key: Optional[str] = None
    urlscan_api_key: Optional[str] = None
    greynoise_api_key: Optional[str] = None
    abuseipdb_api_key: Optional[str] = None
    otx_api_key: Optional[str] = None
    nvd_api_key: Optional[str] = None


class StepBatchRequest(BaseModel):
    max_pivots: int = Field(default=3, ge=1, le=8)


class AIConfigRequest(BaseModel):
    model_config = ConfigDict(extra="allow")

    enabled: Optional[bool] = None
    mode: Optional[str] = None
    preset: Optional[str] = None
    provider: Optional[str] = None
    model: Optional[str] = None
    vision_model: Optional[str] = None
    embedding_model: Optional[str] = None
    base_url: Optional[str] = None
    api_key: Optional[str] = None
    ollama_host: Optional[str] = None
    lmstudio_base_url: Optional[str] = None
    gemini_api_key: Optional[str] = None
    deepseek_api_key: Optional[str] = None
    openai_api_key: Optional[str] = None
    openai_base_url: Optional[str] = None
    num_ctx: Optional[int] = None
    temperature: Optional[float] = None
    keep_alive: Optional[str] = None
    vision_enabled: Optional[bool] = None
    reflection_enabled: Optional[bool] = None


class DemoRequest(BaseModel):
    overwrite: bool = True


class ReflectRequest(BaseModel):
    provider_override: Optional[str] = None


class MediaAnalyzeRequest(BaseModel):
    url: str = Field(..., min_length=1, max_length=2048)
    use_vlm: bool = False
    target_id: Optional[str] = None


class RenameInvestigationRequest(BaseModel):
    title: str = Field(..., min_length=1, max_length=200)


class ResolveContradictionRequest(BaseModel):
    winning_claim_id: Optional[str] = None
    note: str = ""


class ConflictExclusionRequest(BaseModel):
    """Reporting-only exclusion request for an unresolved contradiction."""

    model_config = ConfigDict(extra="forbid")

    expected_revision: Optional[int] = Field(None, ge=0, strict=True)
    contradiction_id: str = Field(..., min_length=1, max_length=200)
    reason: str = Field(..., min_length=1, max_length=1000)


class ApproveReviewRequest(BaseModel):
    """Approve an exact current snapshot fingerprint for delivery preparation."""

    model_config = ConfigDict(extra="forbid")

    expected_revision: Optional[int] = Field(None, ge=0, strict=True)
    expected_snapshot_fingerprint: str = Field(..., min_length=1, max_length=128)
    audience: Optional[str] = None
    redaction_profile: Optional[dict[str, Any]] = None


class ReportExportRequest(BaseModel):
    """Branded/redacted report export payload (OSS md/json/html or EE pdf/docx)."""

    model_config = ConfigDict(extra="forbid")

    format: str = "pdf"
    redact_pii: bool = False
    branding: Optional[dict[str, Any]] = None


class ReverseImageRequest(BaseModel):
    media_filename: str = Field(..., min_length=1, max_length=200)
    provider: Optional[str] = None
    allow_external_upload: bool = False


# ════════════════════════════════════════════════════════════════════════
# Security middleware & streaming caps
# ════════════════════════════════════════════════════════════════════════

_MUTATING_METHODS = frozenset({"POST", "PUT", "PATCH", "DELETE"})


def _default_port(scheme: str) -> int:
    return 443 if scheme == "https" else 80


def _normalize_origin_parts(raw_url: str) -> tuple[str, str, int] | None:
    try:
        parsed = urlsplit(raw_url)
        scheme = (parsed.scheme or "").lower()
        host = (parsed.hostname or "").strip("[]").lower()
        port = parsed.port
    except ValueError:
        return None
    if scheme not in {"http", "https"} or not host:
        return None
    if parsed.username is not None or parsed.password is not None:
        return None
    if parsed.path or parsed.query or parsed.fragment:
        return None
    return (scheme, host, port if port is not None else _default_port(scheme))


def _parse_origin_tuple(raw_origin: str) -> tuple[str, str, int] | None:
    text = str(raw_origin or "").strip()
    if not text or text.lower() == "null":
        return None
    return _normalize_origin_parts(text)


def _request_origin_tuple(request: Request) -> tuple[str, str, int] | None:
    scheme = (request.url.scheme or "").strip().lower()
    hosts = request.headers.getlist("host")
    raw_host = hosts[0] if len(hosts) == 1 else ""
    if scheme not in {"http", "https"} or not raw_host or "://" in raw_host:
        return None
    if any(ch.isspace() or ch in "/\\?#," for ch in raw_host):
        return None
    return _normalize_origin_parts(f"{scheme}://{raw_host}")


def install_security_middleware(app: FastAPI) -> None:
    """Attach Host/Origin CSRF checks, optional Bearer token auth, and security headers."""

    @app.middleware("http")
    async def security_guard(request: Request, call_next):
        path = request.url.path or "/"
        is_api = path.startswith("/api/")
        request_origin = _request_origin_tuple(request)
        allowed_hosts = {"localhost", "127.0.0.1", "::1"}
        allowed_hosts.update(
            host.strip().lower().removeprefix("[").removesuffix("]")
            for host in os.environ.get("AI_OSINT_HUB_ALLOWED_HOSTS", "").split(",")
            if host.strip()
        )
        if request_origin is None or request_origin[1] not in allowed_hosts:
            return JSONResponse(
                {"status": "error", "errors": ["request Host is not allowed"]},
                status_code=400,
                headers={"Cache-Control": "no-store"},
            )

        if is_api and request.method in _MUTATING_METHODS:
            origin = request.headers.get("origin")
            if origin is not None:
                origin_tuple = _parse_origin_tuple(origin)
                if origin_tuple != request_origin:
                    return JSONResponse(
                        {"status": "error", "errors": ["cross-origin request blocked by CSRF policy"]},
                        status_code=403,
                        headers={"Cache-Control": "no-cache"},
                    )

        expected_token = (os.environ.get("AI_OSINT_HUB_API_TOKEN") or "").strip()
        if is_api and expected_token:
            auth_header = request.headers.get("authorization") or ""
            scheme, _, supplied = auth_header.partition(" ")
            if scheme.lower() != "bearer" or not hmac.compare_digest(
                supplied.strip().encode("utf-8"),
                expected_token.encode("utf-8"),
            ):
                return JSONResponse(
                    {"status": "error", "errors": ["unauthorized: bearer token required"]},
                    status_code=401,
                    headers={"WWW-Authenticate": "Bearer", "Cache-Control": "no-cache"},
                )

        response = await call_next(request)
        response.headers.setdefault("X-Content-Type-Options", "nosniff")
        response.headers.setdefault("Referrer-Policy", "no-referrer")
        response.headers.setdefault("X-Frame-Options", "DENY")
        if (
            path == "/"
            or path.startswith("/static/workbench/")
            or path.startswith("/api/v1/engagements")
            or (path.startswith("/api/investigations/") and path.endswith("/ingest"))
        ):
            response.headers.setdefault("Cache-Control", "no-cache")
        if path == "/":
            response.headers.setdefault(
                "Content-Security-Policy",
                "default-src 'self'; script-src 'self' 'unsafe-inline'; "
                "style-src 'self' 'unsafe-inline'; img-src 'self' data: blob:; "
                "connect-src 'self'; object-src 'none'; base-uri 'self'; frame-ancestors 'none'",
            )
        else:
            response.headers.setdefault("Content-Security-Policy", "default-src 'none'")
        return response


async def read_limited_upload(upload: UploadFile, max_bytes: int, label: str = "upload") -> bytes:
    """Read UploadFile in bounded chunks so oversized payloads fail early with 413."""
    chunks: list[bytes] = []
    total = 0
    while True:
        chunk = await upload.read(65536)
        if not chunk:
            break
        total += len(chunk)
        if total > max_bytes:
            raise HTTPException(
                status_code=413,
                detail=f"{label} exceeds {max_bytes // (1024 * 1024)} MB limit",
            )
        chunks.append(chunk)
    return b"".join(chunks)


async def read_limited_body(request: Request, max_bytes: int, label: str = "payload") -> bytes:
    """Read request body in bounded chunks so oversized requests fail early with 413."""
    chunks: list[bytes] = []
    total = 0
    async for chunk in request.stream():
        if not chunk:
            continue
        total += len(chunk)
        if total > max_bytes:
            raise HTTPException(
                status_code=413,
                detail=f"{label} exceeds {max_bytes} byte limit",
            )
        chunks.append(chunk)
    return b"".join(chunks)


# ════════════════════════════════════════════════════════════════════════
# Small helpers
# ════════════════════════════════════════════════════════════════════════

def _text(value: Any, max_len: int = 2000) -> str:
    if value is None:
        return ""
    try:
        return sanitize_untrusted(value, max_len=max_len)
    except Exception:  # noqa: BLE001
        return str(value)[:max_len]


def _value(value: Any, max_len: int = 500) -> Any:
    if isinstance(value, str):
        return _text(value, max_len)
    if isinstance(value, list):
        return [_value(item, max_len) for item in value]
    if isinstance(value, dict):
        return {_text(key, max_len): _value(item, max_len) for key, item in value.items()}
    return value


def _call(func, *args: Any, **kwargs: Any) -> Any:
    try:
        parameters = inspect.signature(func).parameters
    except (TypeError, ValueError):
        return func(*args, **kwargs)
    if any(p.kind is inspect.Parameter.VAR_KEYWORD for p in parameters.values()):
        return func(*args, **kwargs)
    supported = {k: v for k, v in kwargs.items() if k in parameters}
    return func(*args, **supported)


async def _call_maybe_async(func, *args: Any, **kwargs: Any) -> Any:
    result = _call(func, *args, **kwargs)
    if inspect.isawaitable(result):
        return await result
    return result


def _import_ai_layer() -> Any:
    try:
        from hub import ai as ai_layer

        return ai_layer
    except ImportError:
        return None


def _error_payload(message: str) -> dict[str, Any]:
    return {"status": "error", "errors": [message]}


def _resolve_case_dir(service: InvestigationService, target_id: str) -> Path:
    tid = str(target_id or "").strip()
    if not tid or not _SAFE_TARGET_ID_RE.match(tid) or ".." in tid:
        raise HTTPException(status_code=400, detail="invalid target_id")
    state_root = Path(service.engine().state_root()).resolve()
    case_dir = (state_root / tid).resolve()
    if not case_dir.is_relative_to(state_root):
        raise HTTPException(status_code=400, detail="invalid target_id")
    return case_dir


def _validate_media_filename(filename: str) -> tuple[str, str]:
    name = str(filename or "").strip()
    if (
        not name
        or "/" in name
        or "\\" in name
        or ".." in name
        or "\x00" in name
        or not _SAFE_MEDIA_FILENAME_RE.match(name)
    ):
        raise HTTPException(status_code=400, detail="invalid media filename")
    ext = Path(name).suffix.lower()
    media_type = _ALLOWED_MEDIA_MIME.get(ext)
    if not media_type:
        raise HTTPException(status_code=400, detail="unsupported media file type")
    return name, media_type


def _resolve_media_file(service: InvestigationService, target_id: str, filename: str) -> tuple[Path, str]:
    name, media_type = _validate_media_filename(filename)
    case_dir = _resolve_case_dir(service, target_id)
    for folder_name in ("media", "raw"):
        folder = (case_dir / folder_name).resolve()
        candidate = (folder / name).resolve()
        if candidate.is_relative_to(folder) and candidate.is_file():
            return candidate, media_type
    raise HTTPException(status_code=404, detail=f"media file not found: {name}")


def _investigation_exists(service: InvestigationService, target_id: str) -> bool:
    try:
        store = service.engine().open_store(target_id)
    except EngineError:
        return False
    except Exception:  # noqa: BLE001
        return False
    try:
        return store.get_investigation(target_id) is not None
    finally:
        store.close()


def _ensure_html_document(content: str) -> str:
    text = content or ""
    if text.lstrip().lower().startswith("<!doctype") or "<html" in text.lower():
        return text
    return (
        "<!DOCTYPE html>\n<html lang=\"en\"><head><meta charset=\"utf-8\">"
        "<meta http-equiv=\"Content-Security-Policy\" content=\"default-src 'none'; style-src 'unsafe-inline'; img-src data:;\">"
        "<meta name=\"color-scheme\" content=\"light\">"
        f"<link rel=\"icon\" type=\"image/svg+xml\" href=\"{WORKBENCH_FAVICON_DATA_URI}\">"
        "<title>Intelligence Dossier</title>"
        "<style>body{background:#fbf1c7;color:#3c3836;font:14px/1.55 sans-serif;"
        "padding:32px}pre{white-space:pre-wrap;word-break:break-word;"
        "background:#f2e5bc;border:1px solid #d5c4a1;padding:16px;border-radius:6px}</style>"
        f"</head><body><pre>{html.escape(_text(text, 200_000))}</pre></body></html>"
    )


def assemble_workbench_html() -> str:
    """Load the static workbench HTML, CSS, and JS files into one HTML string."""
    static_dir = Path(__file__).resolve().parent.parent / "static" / "workbench"
    html_tpl = (static_dir / "index.html").read_text(encoding="utf-8")
    css_src = (static_dir / "styles.css").read_text(encoding="utf-8")
    js_src = (static_dir / "app.js").read_text(encoding="utf-8")
    out = html_tpl.replace("__HUB_VERSION__", html.escape(HUB_VERSION))
    out = out.replace("/* __WORKBENCH_CSS__ */", css_src.strip())
    out = out.replace("/* __WORKBENCH_JS__ */", js_src.strip())
    return out
