"""Demo seeding, portable .osintcase.zip bundles, and MCP setup snippet routes."""

from __future__ import annotations

import asyncio
import base64
import binascii
import json
import os
import re
from pathlib import Path
from typing import Any, Optional

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from fastapi import APIRouter, Body, HTTPException, Request
from fastapi.encoders import jsonable_encoder
from fastapi.responses import JSONResponse, Response
from pydantic import BaseModel, ConfigDict, Field, StrictBool, ValidationError

from hub.api.deps import (
    MAX_BUNDLE_JSON_BYTES,
    MAX_BUNDLE_UPLOAD_BYTES,
    DemoRequest,
    _call,
    _error_payload,
    _investigation_exists,
    _value,
    read_limited_body,
)
from hub.service import InvestigationService


class _DeliveryPrepareRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    fmt: str = "md"
    audience: str = "client_redacted"
    report_redact_pii: StrictBool = True
    include_archive: StrictBool = False
    archive_redact_pii: StrictBool = True
    keep_stripped_media: StrictBool = False
    expected_snapshot_fingerprint: Optional[str] = None
    expected_revision: Optional[int] = Field(None, ge=0, strict=True)
    allow_draft: StrictBool = False
    sign: StrictBool = False
    trusted_pubkey: Optional[str | list[str]] = None
    roe_trusted_pubkeys: Optional[str | list[str]] = None


class _DeliveryFileUpload(BaseModel):
    model_config = ConfigDict(extra="forbid")

    filename: str
    data_base64: str


class _DeliveryVerifyRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    files: list[_DeliveryFileUpload]
    trusted_pubkey: Optional[str | list[str]] = None
    roe_trusted_pubkeys: Optional[str | list[str]] = None


def _parse_inline_http_pubkeys(
    raw: Optional[str | list[str]],
    *,
    field_name: str,
) -> list[str]:
    """Parse inline Ed25519 public keys purely in-memory (never touches filesystem paths)."""
    if raw is None:
        return []
    items: list[str] = []
    if isinstance(raw, str):
        text = raw.strip()
        if not text:
            return []
        if "-----BEGIN" in text:
            items.append(text)
        else:
            for part in text.replace("\n", ",").split(","):
                cleaned = part.strip()
                if cleaned:
                    items.append(cleaned)
    elif isinstance(raw, list):
        for entry in raw:
            if not isinstance(entry, str):
                raise HTTPException(
                    status_code=400,
                    detail=f"invalid inline Ed25519 public key in {field_name}: entries must be strings",
                )
            cleaned = entry.strip()
            if not cleaned:
                raise HTTPException(
                    status_code=400,
                    detail=f"invalid inline Ed25519 public key in {field_name}: empty entry",
                )
            items.append(cleaned)
    else:
        raise HTTPException(
            status_code=400,
            detail=f"invalid inline Ed25519 public key in {field_name}: expected string or list of strings",
        )

    normalized: list[str] = []
    for item in items:
        try:
            if "-----BEGIN" in item:
                if "-----BEGIN PUBLIC KEY-----" not in item:
                    raise ValueError("only public key PEM blocks are allowed")
                loaded = serialization.load_pem_public_key(item.encode("ascii", errors="strict"))
                if not isinstance(loaded, Ed25519PublicKey):
                    raise ValueError("public key must be Ed25519")
                raw_pub = loaded.public_bytes(
                    encoding=serialization.Encoding.Raw,
                    format=serialization.PublicFormat.Raw,
                )
            else:
                raw_pub = base64.b64decode(item, validate=True)
                if len(raw_pub) != 32:
                    raise ValueError("raw Ed25519 public key must be 32 bytes")
                Ed25519PublicKey.from_public_bytes(raw_pub)
        except (ValueError, binascii.Error, UnicodeEncodeError) as exc:
            raise HTTPException(
                status_code=400,
                detail=f"invalid inline Ed25519 public key in {field_name}: {exc}",
            )
        b64 = base64.b64encode(raw_pub).decode("ascii")
        if b64 not in normalized:
            normalized.append(b64)
    return normalized


def _resolve_http_roe_pubkeys(raw: Optional[str | list[str]]) -> Optional[list[str]]:
    """Enforce inline-only parsing and block widening of server-pinned RoE keys."""
    from hub.security.roe import env_trusted_pubkeys

    inline_roe = _parse_inline_http_pubkeys(raw, field_name="roe_trusted_pubkeys")
    env_pins = env_trusted_pubkeys()
    if env_pins and inline_roe:
        if any(pin not in env_pins for pin in inline_roe):
            raise HTTPException(
                status_code=403,
                detail=(
                    "caller-supplied roe_trusted_pubkeys cannot widen server-pinned "
                    "AI_OSINT_HUB_ROE_TRUSTED_PUBKEY"
                ),
            )
        return inline_roe
    return inline_roe or None


def build_bundles_router(svc: InvestigationService) -> APIRouter:
    router = APIRouter()

    @router.post("/api/demo")
    async def post_demo(payload: Optional[DemoRequest] = Body(default=None)) -> Any:
        overwrite = bool(payload.overwrite) if payload is not None else True
        try:
            result = await asyncio.to_thread(_call, svc.seed_demo, overwrite=overwrite)
        except Exception as exc:  # noqa: BLE001
            return JSONResponse(
                _error_payload(f"demo seed failed: {type(exc).__name__}: {exc}"),
                status_code=500,
            )
        return JSONResponse(jsonable_encoder(_value(result, 1000)))

    @router.get("/api/investigations/{target_id}/bundle")
    async def get_investigation_bundle(
        target_id: str,
        redact_pii: bool = False,
        keep_stripped_media: bool = False,
        sign: bool = False,
    ) -> Any:
        if not _investigation_exists(svc, target_id):
            raise HTTPException(status_code=404, detail=f"investigation not found: {target_id}")
        sign_key_path: Optional[Path] = None
        if sign:
            raw_key_path = os.environ.get("AI_OSINT_HUB_SIGNING_KEY_PATH", "").strip()
            if not raw_key_path:
                raise HTTPException(
                    status_code=400,
                    detail="AI_OSINT_HUB_SIGNING_KEY_PATH is not configured for signed bundle export",
                )
            candidate_key = Path(raw_key_path).expanduser()
            if not candidate_key.is_file():
                raise HTTPException(
                    status_code=400,
                    detail="AI_OSINT_HUB_SIGNING_KEY_PATH does not point to an existing key file",
                )
            sign_key_path = candidate_key
        try:
            exported = await asyncio.to_thread(
                _call,
                svc.export_bundle,
                target_id,
                redact_pii=redact_pii,
                keep_stripped_media=keep_stripped_media,
                sign_key=sign_key_path,
            )
        except LookupError:
            raise HTTPException(status_code=404, detail=f"investigation not found: {target_id}")
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc))
        except Exception as exc:  # noqa: BLE001
            return JSONResponse(
                _error_payload(f"bundle export failed: {type(exc).__name__}: {exc}"),
                status_code=500,
            )
        if not isinstance(exported, tuple) or len(exported) != 2:
            return JSONResponse(_error_payload("bundle export returned unexpected payload"), status_code=500)
        zip_bytes, manifest = exported
        safe_id = re.sub(r"[^A-Za-z0-9_.-]+", "_", target_id).strip("._") or "case"
        filename = f"{safe_id}.osintcase.zip"
        return Response(
            content=bytes(zip_bytes),
            media_type="application/zip",
            headers={
                "Content-Disposition": f'attachment; filename="{filename}"',
                "X-Bundle-Target-Id": safe_id,
                "X-Bundle-Redacted": "true" if (manifest or {}).get("redacted", redact_pii) else "false",
                "X-Bundle-Signed": "true" if (manifest or {}).get("signed", False) else "false",
                "X-Bundle-Version": str((manifest or {}).get("version") or "2.0.0"),
            },
        )

    def _parse_bundle_payload(
        content_type: str,
        body_bytes: bytes,
    ) -> tuple[bytes, dict[str, Any]]:
        if "application/json" in content_type:
            try:
                data = json.loads(body_bytes.decode("utf-8"))
            except (UnicodeDecodeError, json.JSONDecodeError) as exc:
                raise HTTPException(status_code=400, detail=f"invalid JSON body: {exc}")
            if not isinstance(data, dict):
                raise HTTPException(status_code=400, detail="JSON body must be an object")
            b64 = data.get("data_base64")
            if not isinstance(b64, str) or not b64.strip():
                raise HTTPException(status_code=400, detail="data_base64 is required")
            b64_clean = b64.strip()
            if "," in b64_clean and b64_clean.lower().startswith("data:"):
                b64_clean = b64_clean.split(",", 1)[1].strip()
            try:
                zip_bytes = base64.b64decode(b64_clean, validate=True)
            except (ValueError, binascii.Error) as exc:
                raise HTTPException(status_code=400, detail=f"invalid base64 bundle data: {exc}")
            return zip_bytes, data
        return body_bytes, {}

    @router.post("/api/bundles/import")
    async def post_import_bundle(
        request: Request,
        overwrite: bool = False,
        target_id: Optional[str] = None,
        require_signature: bool = False,
        trusted_pubkey: Optional[str] = None,
    ) -> Any:
        content_type = (request.headers.get("content-type") or "").lower()
        max_bytes = MAX_BUNDLE_JSON_BYTES if "application/json" in content_type else MAX_BUNDLE_UPLOAD_BYTES
        raw_body = await read_limited_body(request, max_bytes, label="bundle payload")
        zip_bytes, data = _parse_bundle_payload(content_type, raw_body)

        new_target_id: Optional[str] = target_id
        effective_overwrite = bool(overwrite)
        effective_require_sig = bool(require_signature)
        effective_trusted_pubkey: Optional[str] = trusted_pubkey

        if data:
            if "overwrite" in data and data["overwrite"] is not None:
                effective_overwrite = bool(data["overwrite"])
            if data.get("new_target_id"):
                new_target_id = str(data["new_target_id"])
            elif data.get("target_id"):
                new_target_id = str(data["target_id"])
            if "require_signature" in data and data["require_signature"] is not None:
                effective_require_sig = bool(data["require_signature"])
            if data.get("trusted_pubkey"):
                effective_trusted_pubkey = str(data["trusted_pubkey"])

        if not zip_bytes:
            raise HTTPException(status_code=400, detail="empty bundle payload")
        if len(zip_bytes) > MAX_BUNDLE_UPLOAD_BYTES:
            raise HTTPException(status_code=400, detail="bundle exceeds 50 MiB limit")

        if effective_trusted_pubkey:
            from hub.security.roe import env_trusted_pubkeys, resolve_trusted_pubkeys

            env_pins = env_trusted_pubkeys()
            if env_pins:
                try:
                    caller_pins = resolve_trusted_pubkeys(
                        [effective_trusted_pubkey], include_env=False
                    )
                except ValueError as exc:
                    raise HTTPException(status_code=400, detail=f"invalid trusted_pubkey: {exc}")
                if not caller_pins or any(pin not in env_pins for pin in caller_pins):
                    raise HTTPException(
                        status_code=403,
                        detail=(
                            "caller-supplied trusted_pubkey cannot override server-pinned "
                            "AI_OSINT_HUB_ROE_TRUSTED_PUBKEY"
                        ),
                    )

        try:
            result = await asyncio.to_thread(
                _call,
                svc.import_bundle,
                zip_bytes,
                overwrite=effective_overwrite,
                new_target_id=new_target_id,
                require_signature=effective_require_sig,
                trusted_pubkey=effective_trusted_pubkey,
            )
        except FileExistsError as exc:
            raise HTTPException(status_code=409, detail=str(exc))
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc))
        except Exception as exc:  # noqa: BLE001
            return JSONResponse(
                _error_payload(f"bundle import failed: {type(exc).__name__}: {exc}"),
                status_code=500,
            )
        return JSONResponse(jsonable_encoder(_value(result, 1000)))

    @router.post("/api/bundles/verify")
    async def post_verify_bundle(
        request: Request,
        trusted_pubkey: Optional[str] = None,
        public_key_pem: Optional[str] = None,
        bundle_pubkey: Optional[str] = None,
        require_signature: bool = False,
    ) -> Any:
        content_type = (request.headers.get("content-type") or "").lower()
        max_bytes = MAX_BUNDLE_JSON_BYTES if "application/json" in content_type else MAX_BUNDLE_UPLOAD_BYTES
        raw_body = await read_limited_body(request, max_bytes, label="bundle payload")
        zip_bytes, data = _parse_bundle_payload(content_type, raw_body)

        effective_trusted = trusted_pubkey
        effective_pub_pem = public_key_pem
        effective_bundle_pubkey = bundle_pubkey
        effective_roe_pubkeys: Any = None
        effective_require_sig = bool(require_signature)
        if data:
            if data.get("trusted_pubkey"):
                effective_trusted = str(data["trusted_pubkey"])
            if data.get("public_key_pem"):
                effective_pub_pem = str(data["public_key_pem"])
            if data.get("bundle_pubkey"):
                effective_bundle_pubkey = str(data["bundle_pubkey"])
            if data.get("roe_trusted_pubkeys"):
                effective_roe_pubkeys = data["roe_trusted_pubkeys"]
            if "require_signature" in data and data["require_signature"] is not None:
                effective_require_sig = bool(data["require_signature"])

        if not zip_bytes:
            raise HTTPException(status_code=400, detail="empty bundle payload")
        if len(zip_bytes) > MAX_BUNDLE_UPLOAD_BYTES:
            raise HTTPException(status_code=400, detail="bundle exceeds 50 MiB limit")

        try:
            report = await asyncio.to_thread(
                _call,
                svc.verify_bundle,
                zip_bytes,
                public_key_pem=effective_pub_pem,
                bundle_pubkey=effective_bundle_pubkey,
                trusted_pubkey=effective_trusted,
                roe_trusted_pubkeys=effective_roe_pubkeys,
                require_signature=effective_require_sig,
            )
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc))
        except Exception as exc:  # noqa: BLE001
            return JSONResponse(
                _error_payload(f"bundle verification failed: {type(exc).__name__}: {exc}"),
                status_code=500,
            )
        return JSONResponse(jsonable_encoder(report))

    @router.post("/api/investigations/{target_id}/delivery/prepare")
    async def post_prepare_delivery(
        target_id: str,
        payload: Optional[dict[str, Any]] = Body(default=None),
    ) -> Any:
        from hub.reporting import EEUnavailableError
        from hub.review import (
            FreezeBlockedError,
            ReviewDecisionsError,
            ReviewError,
            ReviewNotFoundError,
            StaleSnapshotError,
        )

        raw_body = payload if payload is not None else {}
        if not isinstance(raw_body, dict):
            raise HTTPException(status_code=400, detail="JSON body must be an object")
        if "sign_key" in raw_body or "private_key" in raw_body or "private_key_pem" in raw_body:
            raise HTTPException(
                status_code=400,
                detail="Private signing keys are never accepted in HTTP payloads; use server AI_OSINT_HUB_SIGNING_KEY_PATH with sign=true.",
            )
        try:
            req = _DeliveryPrepareRequest.model_validate(raw_body)
        except ValidationError as exc:
            raise HTTPException(status_code=400, detail=f"invalid delivery prepare request: {exc}")

        if req.sign and req.allow_draft:
            raise HTTPException(status_code=400, detail="Draft deliveries cannot be signed")
        inline_trusted = _parse_inline_http_pubkeys(req.trusted_pubkey, field_name="trusted_pubkey")
        effective_roe_pins = _resolve_http_roe_pubkeys(req.roe_trusted_pubkeys)

        sign_key_path: Optional[Path] = None
        if req.sign:
            raw_key_path = os.environ.get("AI_OSINT_HUB_SIGNING_KEY_PATH", "").strip()
            if not raw_key_path:
                raise HTTPException(
                    status_code=400,
                    detail="AI_OSINT_HUB_SIGNING_KEY_PATH is not configured for signed delivery preparation",
                )
            candidate_key = Path(raw_key_path).expanduser()
            if not candidate_key.is_file():
                raise HTTPException(
                    status_code=400,
                    detail="AI_OSINT_HUB_SIGNING_KEY_PATH does not point to an existing key file",
                )
            sign_key_path = candidate_key

        fmt = req.fmt.strip().lower()
        if fmt not in {"md", "json", "html", "pdf", "docx"}:
            raise HTTPException(status_code=400, detail=f"unsupported report format: {fmt!r}")
        audience = req.audience.strip()
        if audience not in {"client_redacted", "internal_review"}:
            raise HTTPException(status_code=400, detail=f"unsupported audience: {audience!r}")

        try:
            result = await asyncio.to_thread(
                _call,
                svc.prepare_delivery,
                target_id,
                fmt=fmt,
                audience=audience,
                report_redact_pii=bool(req.report_redact_pii),
                include_archive=bool(req.include_archive),
                archive_redact_pii=bool(req.archive_redact_pii),
                keep_stripped_media=bool(req.keep_stripped_media),
                expected_snapshot_fingerprint=req.expected_snapshot_fingerprint,
                expected_revision=req.expected_revision,
                strict=not bool(req.allow_draft),
                sign_key=sign_key_path,
                trusted_pubkey=inline_trusted or None,
                roe_trusted_pubkeys=effective_roe_pins,
            )
        except ReviewNotFoundError as exc:
            raise HTTPException(status_code=404, detail=str(exc))
        except (ReviewDecisionsError, StaleSnapshotError, FreezeBlockedError) as exc:
            raise HTTPException(status_code=409, detail=str(exc))
        except EEUnavailableError as exc:
            raise HTTPException(status_code=exc.http_status, detail=str(exc))
        except (ReviewError, ValueError) as exc:
            raise HTTPException(status_code=400, detail=str(exc))
        except Exception as exc:  # noqa: BLE001
            return JSONResponse(
                _error_payload(f"delivery prepare failed: {type(exc).__name__}: {exc}"),
                status_code=500,
            )

        out_files = [
            {
                "role": item["role"],
                "filename": item["filename"],
                "format": item["format"],
                "media_type": item["media_type"],
                "bytes": item["bytes"],
                "sha256": item["sha256"],
                "data_base64": base64.b64encode(bytes(item["content_bytes"])).decode("ascii"),
            }
            for item in result["files"]
        ]
        return JSONResponse(
            jsonable_encoder(
                {
                    "status": result["status"],
                    "delivery_id": result["delivery_id"],
                    "draft": result["draft"],
                    "delivery_status": result["delivery_status"],
                    "receipt_issued": result["receipt_issued"],
                    "trust_status": result["trust_status"],
                    "signer_key_id": result["signer_key_id"],
                    "snapshot": result["snapshot"],
                    "files": out_files,
                    "receipt": result["receipt"],
                    "receipt_filename": result["receipt_filename"],
                    "receipt_json": result["receipt_json"],
                    "signature_filename": result["signature_filename"],
                    "signature_b64": result["signature_b64"],
                    "verification": result["verification"],
                    "limitation_statement": result["limitation_statement"],
                }
            )
        )

    @router.post("/api/delivery/verify")
    async def post_verify_delivery(request: Request) -> Any:
        raw_body = await read_limited_body(
            request, MAX_BUNDLE_JSON_BYTES, label="delivery package payload"
        )
        try:
            data = json.loads(raw_body.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise HTTPException(status_code=400, detail=f"invalid JSON body: {exc}")
        if not isinstance(data, dict):
            raise HTTPException(status_code=400, detail="JSON body must be an object")
        try:
            req = _DeliveryVerifyRequest.model_validate(data)
        except ValidationError as exc:
            raise HTTPException(status_code=400, detail=f"invalid delivery verify request: {exc}")
        if not req.files:
            raise HTTPException(status_code=400, detail="non-empty files list is required")

        inline_trusted = _parse_inline_http_pubkeys(req.trusted_pubkey, field_name="trusted_pubkey")
        effective_roe_pins = _resolve_http_roe_pubkeys(req.roe_trusted_pubkeys)

        decoded_map: dict[str, bytes] = {}
        total_bytes = 0
        for idx, item in enumerate(req.files):
            if not item.filename:
                raise HTTPException(status_code=400, detail=f"files[{idx}].filename is required")
            if item.filename in decoded_map:
                raise HTTPException(status_code=400, detail=f"duplicate filename in upload: {item.filename!r}")
            try:
                raw_file_bytes = base64.b64decode(item.data_base64.strip(), validate=True)
            except (ValueError, binascii.Error) as exc:
                raise HTTPException(status_code=400, detail=f"invalid base64 for {item.filename!r}: {exc}")
            total_bytes += len(raw_file_bytes)
            if total_bytes > MAX_BUNDLE_UPLOAD_BYTES:
                raise HTTPException(status_code=400, detail="delivery package exceeds 50 MiB limit")
            decoded_map[item.filename] = raw_file_bytes

        try:
            report = await asyncio.to_thread(
                _call,
                svc.verify_delivery_files,
                decoded_map,
                trusted_pubkey=inline_trusted or None,
                roe_trusted_pubkeys=effective_roe_pins,
            )
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc))
        except Exception as exc:  # noqa: BLE001
            return JSONResponse(
                _error_payload(f"delivery verification failed: {type(exc).__name__}: {exc}"),
                status_code=500,
            )
        return JSONResponse(jsonable_encoder(report))

    @router.get("/api/mcp-config")
    def get_mcp_config(client: str = "antigravity") -> Any:
        try:
            result = _call(svc.mcp_config, client)
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc))
        except Exception as exc:  # noqa: BLE001
            return JSONResponse(
                _error_payload(f"mcp-config failed: {type(exc).__name__}: {exc}"),
                status_code=500,
            )
        if isinstance(result, dict) and result.get("status") == "error":
            return JSONResponse(jsonable_encoder(result), status_code=400)
        return JSONResponse(jsonable_encoder(result))

    return router
