"""Modular FastAPI API routers for the AI OSINT Hub workbench."""

from __future__ import annotations

from hub.api.ai import build_ai_router
from hub.api.bundles import build_bundles_router
from hub.api.cases import build_cases_router
from hub.api.engagements import StreamingBodyLimitMiddleware, build_engagements_router
from hub.api.tools import build_tools_router
from hub.api.visuals import build_visuals_router

__all__ = [
    "StreamingBodyLimitMiddleware",
    "build_ai_router",
    "build_bundles_router",
    "build_cases_router",
    "build_engagements_router",
    "build_tools_router",
    "build_visuals_router",
]
