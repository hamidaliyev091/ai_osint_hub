"""Python-native BYOK reverse-image search collector (explicit consent gated).

Delegates to :mod:`hub.tools.reverse_image` when present. Never uploads image
bytes or invokes external providers without explicit ``allow_external_upload=True``
AND configured provider credentials (SerpApi or TinEye).
"""

from __future__ import annotations

import json

from hub.models import ErrorCode, ScopeConfig
from hub.tools.builtin import BuiltinOutput

__all__ = ["collect"]


async def collect(params: dict, *, timeout_sec: int, scope: ScopeConfig) -> BuiltinOutput:
    """Execute opt-in reverse-image lookup under strict consent & SSRF policy."""
    _ = scope
    allow_upload = bool((params or {}).get("allow_external_upload", False))
    if not allow_upload:
        msg = (
            "reverse_image_search requires explicit per-image consent "
            "(allow_external_upload=True) before querying external providers"
        )
        return BuiltinOutput(
            exit_code=-1,
            stderr=msg,
            error_code=ErrorCode.AUTHORIZATION_REQUIRED,
            error_message=msg,
        )

    try:
        from hub.tools.reverse_image import search_image_params
    except ImportError as exc:
        msg = f"reverse_image backend unavailable: {exc}"
        return BuiltinOutput(
            exit_code=1,
            stderr=msg,
            error_code=ErrorCode.SPAWN_ERROR,
            error_message=msg,
        )

    try:
        payload = await search_image_params(params or {}, timeout_sec=timeout_sec, scope=scope)
    except PermissionError as exc:
        return BuiltinOutput(
            exit_code=-1,
            stderr=str(exc),
            error_code=ErrorCode.AUTHORIZATION_REQUIRED,
            error_message=str(exc),
        )
    except Exception as exc:  # noqa: BLE001
        return BuiltinOutput(
            exit_code=1,
            stderr=f"{type(exc).__name__}: {exc}",
            error_code=ErrorCode.SPAWN_ERROR,
            error_message=f"reverse_image_search failed: {type(exc).__name__}: {exc}",
        )

    return BuiltinOutput(stdout=json.dumps(payload, sort_keys=True), exit_code=0)
