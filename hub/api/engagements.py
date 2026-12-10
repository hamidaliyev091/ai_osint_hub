"""FastAPI engagements API router and pure-ASGI streaming upload body-limit middleware."""

from __future__ import annotations

import asyncio
import json
from typing import Any, Optional

from fastapi import APIRouter, File, Form, HTTPException, Request, UploadFile
from fastapi.encoders import jsonable_encoder
from fastapi.responses import JSONResponse, PlainTextResponse
from pydantic import BaseModel, ConfigDict, Field
from starlette.types import ASGIApp, Message, Receive, Scope, Send

from hub.ingest.exporters import (
    export_ghostwriter_graphql,
    export_markdown,
    export_sarif,
)
from hub.ingest.json_stream import JSONDepthError, JSONStreamLimitError
from hub.ingest.models import (
    Confidence,
    Engagement,
    ScopeRule,
    ScopeRuleType,
    ScopeTargetKind,
    Severity,
)
from hub.ingest.nmap_parser import NmapParseError, XMLSecurityError
from hub.ingest.pipeline import (
    EngagementNotFoundError,
    IngestionPipeline,
    StreamSizeLimitError,
    UnsupportedFormatError,
)
from hub.ingest.store import EngagementStore

__all__ = [
    "DEFAULT_ENGAGEMENT_BODY_BYTES",
    "DEFAULT_IMPORT_MAX_BODY_BYTES",
    "StreamingBodyLimitMiddleware",
    "CreateEngagementRequest",
    "ScopeRuleItem",
    "SetScopeRequest",
    "IssueOverrideRequest",
    "build_engagements_router",
]

DEFAULT_ENGAGEMENT_BODY_BYTES = 1 * 1024 * 1024
DEFAULT_IMPORT_MAX_BODY_BYTES = 100 * 1024 * 1024
ENGAGEMENT_FORM_LIMITS = {
    "max_files": 5,
    "max_fields": 20,
    "max_part_size": 65536,
}


class _StreamBodyTooLarge(HTTPException):
    """Internal control-flow signal when chunked/streamed request bytes exceed ceiling."""

    def __init__(self, limit: int) -> None:
        super().__init__(
            status_code=413,
            detail=f"request body exceeds {limit} byte streaming limit",
        )


def _is_body_too_large_exc(exc: BaseException) -> bool:
    if isinstance(exc, _StreamBodyTooLarge):
        return True
    if isinstance(exc, BaseExceptionGroup):
        return any(_is_body_too_large_exc(sub) for sub in exc.exceptions)
    return False


class StreamingBodyLimitMiddleware:
    """Pure-ASGI streaming byte counter enforcing HTTP 413 without buffering request bodies."""

    def __init__(
        self,
        app: ASGIApp,
        *,
        default_max_body_bytes: int = DEFAULT_ENGAGEMENT_BODY_BYTES,
        import_max_body_bytes: int = DEFAULT_IMPORT_MAX_BODY_BYTES,
    ) -> None:
        self.app = app
        self.default_max_body_bytes = default_max_body_bytes
        self.import_max_body_bytes = import_max_body_bytes

    def _limit_for_path(self, path: str) -> Optional[int]:
        if path.startswith("/api/investigations/") and path.endswith("/ingest"):
            return self.import_max_body_bytes
        if not path.startswith("/api/v1/engagements"):
            return None
        if path.endswith("/imports"):
            return self.import_max_body_bytes
        return self.default_max_body_bytes

    @staticmethod
    async def _send_413(send: Send, limit: int) -> None:
        body = json.dumps(
            {
                "status": "error",
                "errors": [f"request body exceeds {limit} byte streaming limit"],
            }
        ).encode("utf-8")
        await send({
            "type": "http.response.start",
            "status": 413,
            "headers": [
                (b"content-type", b"application/json"),
                (b"content-length", str(len(body)).encode("ascii")),
                (b"cache-control", b"no-cache"),
            ],
        })
        await send({"type": "http.response.body", "body": body, "more_body": False})

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope.get("type") != "http":
            await self.app(scope, receive, send)
            return

        path = scope.get("path") or "/"
        limit = self._limit_for_path(path)
        if limit is None:
            await self.app(scope, receive, send)
            return

        # Fast-path reject declared Content-Length > limit
        for name, val in scope.get("headers") or ():
            if name.lower() == b"content-length":
                try:
                    if int(val.decode("ascii")) > limit:
                        await self._send_413(send, limit)
                        return
                except (ValueError, UnicodeDecodeError):
                    pass

        received = 0
        response_started = False

        async def wrapped_send(message: Message) -> None:
            nonlocal response_started
            if message.get("type") == "http.response.start":
                response_started = True
            await send(message)

        async def limited_receive() -> Message:
            nonlocal received
            message = await receive()
            if message.get("type") == "http.request":
                chunk = message.get("body") or b""
                received += len(chunk)
                if received > limit:
                    raise _StreamBodyTooLarge(limit)
            return message

        try:
            await self.app(scope, limited_receive, wrapped_send)
        except BaseException as exc:
            if _is_body_too_large_exc(exc):
                if not response_started:
                    await self._send_413(send, limit)
                return
            raise


class CreateEngagementRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    id: Optional[str] = None
    client_name: str = Field(..., min_length=1, max_length=200)
    roe_reference: str = ""
    start_date: str = ""
    end_date: str = ""
    retention_days: int = Field(default=30, ge=1, le=3650)


class ScopeRuleItem(BaseModel):
    model_config = ConfigDict(extra="forbid")

    rule_type: ScopeRuleType
    target_kind: ScopeTargetKind
    value: str = Field(..., min_length=1, max_length=1024)


class SetScopeRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    rules: list[ScopeRuleItem] = Field(default_factory=list)
    replace: bool = True


class IssueOverrideRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    link_finding_ids: list[str] = Field(default_factory=list)
    unlink_finding_ids: list[str] = Field(default_factory=list)
    effective_severity: Optional[Severity] = None
    effective_confidence: Optional[Confidence] = None


def build_engagements_router(
    store: EngagementStore,
    *,
    import_max_body_bytes: int = DEFAULT_IMPORT_MAX_BODY_BYTES,
) -> APIRouter:
    """Build ``/api/v1/engagements`` REST routes backed by ``EngagementStore``."""
    router = APIRouter()
    pipeline = IngestionPipeline(store)

    def _require_engagement(engagement_id: str) -> Engagement:
        eng = store.get_engagement(engagement_id)
        if eng is None:
            raise HTTPException(status_code=404, detail=f"engagement not found: {engagement_id}")
        return eng

    @router.post("/api/v1/engagements")
    async def create_engagement(payload: CreateEngagementRequest) -> Any:
        kwargs: dict[str, Any] = {
            "client_name": payload.client_name,
            "roe_reference": payload.roe_reference,
            "start_date": payload.start_date,
            "end_date": payload.end_date,
            "retention_days": payload.retention_days,
        }
        if payload.id:
            kwargs["id"] = payload.id
        eng = Engagement(**kwargs)
        try:
            created = await asyncio.to_thread(store.create_engagement, eng)
        except Exception as exc:  # noqa: BLE001
            raise HTTPException(status_code=409, detail=f"could not create engagement: {exc}") from exc
        return JSONResponse(jsonable_encoder(created), status_code=201)

    @router.get("/api/v1/engagements")
    async def list_engagements() -> Any:
        items = await asyncio.to_thread(store.list_engagements)
        return JSONResponse(jsonable_encoder({"engagements": items, "total": len(items)}))

    @router.get("/api/v1/engagements/{engagement_id}")
    async def get_engagement(engagement_id: str) -> Any:
        eng = await asyncio.to_thread(_require_engagement, engagement_id)
        rules = await asyncio.to_thread(store.list_scope_rules, engagement_id)
        runs = await asyncio.to_thread(store.list_scan_runs, engagement_id)
        return JSONResponse(
            jsonable_encoder({
                "engagement": eng,
                "scope_rules": rules,
                "scan_runs": runs,
            })
        )

    @router.post("/api/v1/engagements/{engagement_id}/scope")
    async def set_engagement_scope(engagement_id: str, payload: SetScopeRequest) -> Any:
        await asyncio.to_thread(_require_engagement, engagement_id)
        rules = [
            ScopeRule(
                engagement_id=engagement_id,
                rule_type=item.rule_type,
                target_kind=item.target_kind,
                value=item.value,
            )
            for item in payload.rules
        ]
        if payload.replace:
            saved = await asyncio.to_thread(store.replace_scope_rules, engagement_id, rules)
        else:
            saved = await asyncio.to_thread(store.add_scope_rules, engagement_id, rules)
        return JSONResponse(jsonable_encoder({"engagement_id": engagement_id, "rules": saved}))

    @router.post(
        "/api/v1/engagements/{engagement_id}/imports",
        max_body_size=import_max_body_bytes,
        form_limits=ENGAGEMENT_FORM_LIMITS,
    )
    async def import_scanner_artifact(
        engagement_id: str,
        request: Request,
        file: Optional[UploadFile] = File(default=None),
        scanner_hint: Optional[str] = Form(default=None),
    ) -> Any:
        _ = request
        if file is None:
            raise HTTPException(status_code=400, detail="multipart file upload is required")
        await asyncio.to_thread(_require_engagement, engagement_id)
        try:
            result = await asyncio.to_thread(
                pipeline.ingest_stream,
                engagement_id,
                file.file,
                scanner_hint=scanner_hint,
                max_bytes=import_max_body_bytes,
            )
        except EngagementNotFoundError as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc
        except StreamSizeLimitError as exc:
            raise HTTPException(status_code=413, detail=str(exc)) from exc
        except (
            XMLSecurityError,
            JSONDepthError,
            JSONStreamLimitError,
            UnsupportedFormatError,
            NmapParseError,
        ) as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        finally:
            await file.close()
        return JSONResponse(jsonable_encoder(result))

    @router.get("/api/v1/engagements/{engagement_id}/scans")
    async def list_scans(engagement_id: str) -> Any:
        await asyncio.to_thread(_require_engagement, engagement_id)
        runs = await asyncio.to_thread(store.list_scan_runs, engagement_id)
        return JSONResponse(jsonable_encoder({"scans": runs, "total": len(runs)}))

    @router.get("/api/v1/engagements/{engagement_id}/assets")
    async def list_assets(engagement_id: str) -> Any:
        await asyncio.to_thread(_require_engagement, engagement_id)
        assets = await asyncio.to_thread(store.list_assets, engagement_id)
        services = await asyncio.to_thread(store.list_services, engagement_id)
        return JSONResponse(
            jsonable_encoder({
                "assets": assets,
                "services": services,
                "total_assets": len(assets),
                "total_services": len(services),
            })
        )

    @router.get("/api/v1/engagements/{engagement_id}/findings")
    async def list_findings(
        engagement_id: str,
        status: Optional[str] = None,
        severity: Optional[str] = None,
        tool: Optional[str] = None,
        cve: Optional[str] = None,
    ) -> Any:
        await asyncio.to_thread(_require_engagement, engagement_id)
        items = await asyncio.to_thread(
            store.list_findings,
            engagement_id,
            status=status,
            severity=severity,
            tool=tool,
            cve=cve,
        )
        return JSONResponse(jsonable_encoder({"findings": items, "total": len(items)}))

    @router.get("/api/v1/engagements/{engagement_id}/issues")
    async def list_issues(engagement_id: str) -> Any:
        await asyncio.to_thread(_require_engagement, engagement_id)
        issues = await asyncio.to_thread(store.list_correlated_issues, engagement_id)
        return JSONResponse(jsonable_encoder({"issues": issues, "total": len(issues)}))

    @router.post("/api/v1/engagements/{engagement_id}/issues/{issue_id}/override")
    async def override_issue(
        engagement_id: str, issue_id: str, payload: IssueOverrideRequest
    ) -> Any:
        await asyncio.to_thread(_require_engagement, engagement_id)
        updated = await asyncio.to_thread(
            store.override_correlated_issue,
            engagement_id,
            issue_id,
            link_finding_ids=payload.link_finding_ids,
            unlink_finding_ids=payload.unlink_finding_ids,
            effective_severity=payload.effective_severity,
            effective_confidence=payload.effective_confidence,
        )
        if updated is None:
            raise HTTPException(status_code=404, detail=f"correlated issue not found: {issue_id}")
        return JSONResponse(jsonable_encoder(updated))

    @router.get("/api/v1/engagements/{engagement_id}/quarantine")
    async def list_quarantine(engagement_id: str) -> Any:
        await asyncio.to_thread(_require_engagement, engagement_id)
        items = await asyncio.to_thread(store.list_out_of_scope, engagement_id)
        return JSONResponse(jsonable_encoder({"quarantine": items, "total": len(items)}))

    @router.get("/api/v1/engagements/{engagement_id}/export")
    async def export_engagement(engagement_id: str, format: str = "sarif") -> Any:
        await asyncio.to_thread(_require_engagement, engagement_id)
        fmt = (format or "sarif").strip().lower()
        if fmt == "sarif":
            payload = await asyncio.to_thread(export_sarif, store, engagement_id)
            return JSONResponse(jsonable_encoder(payload))
        if fmt in ("md", "markdown"):
            md = await asyncio.to_thread(export_markdown, store, engagement_id)
            return PlainTextResponse(md, media_type="text/markdown")
        if fmt in ("ghostwriter", "graphql"):
            gw = await asyncio.to_thread(export_ghostwriter_graphql, store, engagement_id)
            return JSONResponse(jsonable_encoder(gw))
        raise HTTPException(status_code=400, detail=f"unsupported export format: {format}")

    @router.delete("/api/v1/engagements/{engagement_id}/purge")
    async def purge_engagement(engagement_id: str) -> Any:
        attestation = await asyncio.to_thread(store.purge_engagement, engagement_id)
        if attestation is None:
            raise HTTPException(status_code=404, detail=f"engagement not found: {engagement_id}")
        return JSONResponse(jsonable_encoder(attestation))

    return router
