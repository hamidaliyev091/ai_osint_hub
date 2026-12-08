"""FastAPI web workbench entrypoint for AI OSINT Hub."""

from __future__ import annotations

import asyncio
from pathlib import Path
from typing import Any, Optional

from fastapi import FastAPI
from fastapi.responses import HTMLResponse, Response
from fastapi.staticfiles import StaticFiles

from hub.api import (
    build_ai_router,
    build_bundles_router,
    build_cases_router,
    build_tools_router,
    build_visuals_router,
)
from hub.api import cases as _cases_api
from hub.api.cases import (
    _probe_stream_state,
    build_investigation_payload,
    build_workbench_graph,
    iter_investigation_events,
)
from hub.api.deps import (
    APP_TITLE,
    APP_VERSION,
    MAX_VISUAL_UPLOAD_BYTES,
    REPORT_FORMATS,
    STREAM_DEADLINE_BUFFER_SEC,
    STREAM_KEEPALIVE_SEC,
    STREAM_MAX_SECONDS,
    STREAM_POLL_INTERVAL_SEC,
    TERMINAL_STATUSES,
    WORKBENCH_FAVICON_SVG,
    AIConfigRequest,
    CredentialsRequest,
    DemoRequest,
    DoctorRequest,
    InvestigateRequest,
    MediaAnalyzeRequest,
    ReflectRequest,
    RenameInvestigationRequest,
    ResolveContradictionRequest,
    ReverseImageRequest,
    StepBatchRequest,
    StepRequest,
    assemble_workbench_html,
    install_security_middleware,
)
from hub.service import InvestigationService

WORKBENCH_HTML = assemble_workbench_html()


def _stream_deadline_seconds(service: InvestigationService, target_id: str) -> float:
    return _cases_api._stream_deadline_seconds(service, target_id, probe_fn=_probe_stream_state)


def create_app(service: Optional[InvestigationService] = None) -> FastAPI:
    """Build the FastAPI application around one service instance."""
    app = FastAPI(
        title=APP_TITLE,
        version=APP_VERSION,
        description="AI OSINT Hub REST + SSE workbench API",
    )
    app.state.service = service or InvestigationService()
    tasks: set[asyncio.Task[Any]] = set()
    app.state.tasks = tasks
    app.state.background_errors = {}

    install_security_middleware(app)

    try:
        from hub.credentials import load_credentials

        load_credentials(force=True, sync_config=True)
    except Exception:  # noqa: BLE001 - credential loading must not block the UI
        pass

    svc: InvestigationService = app.state.service

    static_dir = Path(__file__).resolve().parent / "static"
    if static_dir.is_dir():
        app.mount("/static", StaticFiles(directory=str(static_dir)), name="static")

    @app.get("/", response_class=HTMLResponse)
    def get_index() -> HTMLResponse:
        return HTMLResponse(
            content=WORKBENCH_HTML,
            headers={"Cache-Control": "no-cache"},
        )

    @app.get("/favicon.ico", include_in_schema=False)
    def get_favicon() -> Response:
        return Response(content=WORKBENCH_FAVICON_SVG, media_type="image/svg+xml")

    @app.get("/healthz")
    def healthz() -> dict[str, str]:
        return {"status": "ok", "version": APP_VERSION}

    app.include_router(build_tools_router(svc))
    app.include_router(build_cases_router(svc, tasks))
    app.include_router(build_ai_router(svc))
    app.include_router(build_visuals_router(svc))
    app.include_router(build_bundles_router(svc))

    return app


app = create_app()


def run(host: str = "127.0.0.1", port: int = 8000) -> None:
    """Run the workbench with uvicorn (imported lazily to keep imports fast)."""
    import uvicorn

    uvicorn.run(create_app(), host=host, port=port, log_level="info")


__all__ = [
    "APP_TITLE",
    "APP_VERSION",
    "AIConfigRequest",
    "CredentialsRequest",
    "DemoRequest",
    "DoctorRequest",
    "InvestigateRequest",
    "MAX_VISUAL_UPLOAD_BYTES",
    "MediaAnalyzeRequest",
    "REPORT_FORMATS",
    "ReflectRequest",
    "RenameInvestigationRequest",
    "ResolveContradictionRequest",
    "ReverseImageRequest",
    "STREAM_DEADLINE_BUFFER_SEC",
    "STREAM_KEEPALIVE_SEC",
    "STREAM_MAX_SECONDS",
    "STREAM_POLL_INTERVAL_SEC",
    "StepBatchRequest",
    "StepRequest",
    "TERMINAL_STATUSES",
    "WORKBENCH_HTML",
    "_probe_stream_state",
    "_stream_deadline_seconds",
    "app",
    "build_investigation_payload",
    "build_workbench_graph",
    "create_app",
    "iter_investigation_events",
    "run",
]
