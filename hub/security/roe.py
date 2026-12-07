"""Signed Rules of Engagement (RoE) envelope verification and time-window guards."""

from __future__ import annotations

import json
import os
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterable, Literal, Optional

import yaml
from pydantic import BaseModel, ConfigDict

from hub.models import RoEEnvelope
from hub.security.signing import (
    key_fingerprint,
    load_private_key,
    parse_public_key,
    public_key_b64_from_private,
    sign_bytes,
    verify_bytes,
)

ROE_TRUSTED_PUBKEY_ENV = "AI_OSINT_HUB_ROE_TRUSTED_PUBKEY"


class RoEVerificationResult(BaseModel):
    """Explicit separation between pinned trusted-signer and self-signed consistency."""

    model_config = ConfigDict(extra="forbid")

    trust_status: Literal["verified_trusted", "self_signed_unpinned", "invalid"]
    signature_valid: bool = False
    trusted_key_verified: bool = False
    self_signed_consistent: bool = False
    signer_key_id: str = ""
    public_key_b64: str = ""
    reason: str = ""


def _split_key_items(source: bytes | str | Path | Iterable[Any] | None) -> list[Any]:
    if source is None:
        return []
    if isinstance(source, (bytes, Path)):
        return [source]
    if isinstance(source, str):
        text = source.strip()
        if not text:
            return []
        if "-----BEGIN" in text:
            return [text]
        if "," in text or "\n" in text:
            items: list[str] = []
            for part in text.replace("\n", ",").split(","):
                cleaned = part.strip()
                if cleaned:
                    items.append(cleaned)
            return items
        return [text]
    return list(source)


def env_trusted_pubkeys() -> list[str]:
    """Return Ed25519 public keys pinned in ``AI_OSINT_HUB_ROE_TRUSTED_PUBKEY``."""
    env_val = os.environ.get(ROE_TRUSTED_PUBKEY_ENV, "")
    if not env_val.strip():
        return []
    normalized: list[str] = []
    for item in _split_key_items(env_val):
        _pub, b64, _kid = parse_public_key(item)
        if b64 not in normalized:
            normalized.append(b64)
    return normalized


def resolve_trusted_pubkeys(
    explicit: Optional[bytes | str | Path | Iterable[Any]] = None,
    *,
    allow_widen_env: bool = True,
    include_env: bool = True,
) -> list[str]:
    """Collect pinned Ed25519 public keys from explicit input and ``AI_OSINT_HUB_ROE_TRUSTED_PUBKEY``.

    When ``allow_widen_env=False`` and ``AI_OSINT_HUB_ROE_TRUSTED_PUBKEY`` is set,
    only server-pinned environment keys are returned so callers cannot widen trust.
    """
    env_keys = env_trusted_pubkeys() if include_env else []
    if include_env and not allow_widen_env and env_keys:
        return env_keys

    raw_items: list[Any] = []
    raw_items.extend(_split_key_items(explicit))
    raw_items.extend(env_keys)

    normalized: list[str] = []
    for item in raw_items:
        _pub, b64, _kid = parse_public_key(item)
        if b64 not in normalized:
            normalized.append(b64)
    return normalized


def sign_roe(roe: RoEEnvelope, private_key_source: bytes | str | Path | Any) -> RoEEnvelope:
    """Populate key metadata and Ed25519-sign an ``RoEEnvelope``."""
    priv = load_private_key(private_key_source)
    pub_b64 = public_key_b64_from_private(priv)
    kid = key_fingerprint(pub_b64)
    signable = roe.model_copy(
        update={
            "public_key_b64": pub_b64,
            "signer_key_id": kid,
            "signature_b64": "",
        }
    )
    signature = sign_bytes(signable.canonical_signable_bytes(), priv)
    return signable.model_copy(update={"signature_b64": signature})


def verify_roe(
    roe: RoEEnvelope,
    *,
    trusted_pubkeys: Optional[bytes | str | Path | Iterable[Any]] = None,
    allow_widen_env: bool = True,
    include_env: bool = True,
) -> RoEVerificationResult:
    """Verify an ``RoEEnvelope`` signature without ever trusting embedded keys alone."""
    sig = str(roe.signature_b64 or "").strip()
    if not sig:
        return RoEVerificationResult(
            trust_status="invalid",
            reason="RoE envelope is unsigned (missing signature_b64)",
        )

    payload_bytes = roe.canonical_signable_bytes()
    emb_b64 = ""
    emb_kid = str(roe.signer_key_id or "").strip()
    self_signed_ok = False

    if str(roe.public_key_b64 or "").strip():
        try:
            _emb_key, emb_b64, expected_kid = parse_public_key(roe.public_key_b64)
        except ValueError as exc:
            return RoEVerificationResult(
                trust_status="invalid",
                reason=f"invalid embedded RoE public_key_b64: {exc}",
            )
        if emb_kid and emb_kid != expected_kid:
            return RoEVerificationResult(
                trust_status="invalid",
                signer_key_id=emb_kid,
                public_key_b64=emb_b64,
                reason=f"RoE signer_key_id {emb_kid!r} mismatches public_key_b64 fingerprint {expected_kid!r}",
            )
        if not verify_bytes(payload_bytes, sig, emb_b64):
            return RoEVerificationResult(
                trust_status="invalid",
                signer_key_id=expected_kid,
                public_key_b64=emb_b64,
                reason="RoE signature failed verification against embedded public key (tampered envelope)",
            )
        self_signed_ok = True
        if not emb_kid:
            emb_kid = expected_kid

    try:
        pinned_keys = resolve_trusted_pubkeys(
            trusted_pubkeys,
            allow_widen_env=allow_widen_env,
            include_env=include_env,
        )
    except ValueError as exc:
        return RoEVerificationResult(
            trust_status="invalid",
            signature_valid=self_signed_ok,
            self_signed_consistent=self_signed_ok,
            signer_key_id=emb_kid,
            public_key_b64=emb_b64,
            reason=f"invalid pinned trusted public key configuration: {exc}",
        )

    for pinned_b64 in pinned_keys:
        if emb_b64 and pinned_b64 != emb_b64:
            continue
        pinned_kid = key_fingerprint(pinned_b64)
        if emb_kid and emb_kid != pinned_kid:
            continue
        if verify_bytes(payload_bytes, sig, pinned_b64):
            return RoEVerificationResult(
                trust_status="verified_trusted",
                signature_valid=True,
                trusted_key_verified=True,
                self_signed_consistent=self_signed_ok,
                signer_key_id=pinned_kid,
                public_key_b64=pinned_b64,
                reason=f"RoE verified by pinned trusted signer key {pinned_kid}",
            )

    if self_signed_ok:
        detail = (
            "self-signed RoE matches embedded key, which does not match any pinned trusted key"
            if pinned_keys
            else "self-signed RoE only; no pinned trusted signer key configured"
        )
        return RoEVerificationResult(
            trust_status="self_signed_unpinned",
            signature_valid=True,
            trusted_key_verified=False,
            self_signed_consistent=True,
            signer_key_id=emb_kid,
            public_key_b64=emb_b64,
            reason=detail,
        )

    return RoEVerificationResult(
        trust_status="invalid",
        signer_key_id=emb_kid,
        public_key_b64=emb_b64,
        reason="RoE signature could not be verified by any trusted or embedded public key",
    )


def _parse_utc_iso(raw: Any) -> datetime:
    text = str(raw or "").strip()
    if not text:
        raise ValueError("empty timestamp")
    if text.endswith("Z") or text.endswith("z"):
        text = text[:-1] + "+00:00"
    dt = datetime.fromisoformat(text)
    if dt.tzinfo is None:
        raise ValueError(f"timestamp must include explicit UTC offset: {raw!r}")
    return dt.astimezone(timezone.utc)


def _hhmm_to_minutes(hhmm: str) -> int:
    hours_s, mins_s = hhmm.split(":", 1)
    return int(hours_s) * 60 + int(mins_s)


def is_within_roe_window(
    roe: RoEEnvelope,
    now_utc: Optional[datetime] = None,
) -> tuple[bool, str]:
    """Check whether ``now_utc`` falls inside `[valid_from, valid_until]` and UTC windows."""
    if now_utc is None:
        now = datetime.now(timezone.utc)
    elif now_utc.tzinfo is None:
        now = now_utc.replace(tzinfo=timezone.utc)
    else:
        now = now_utc.astimezone(timezone.utc)

    try:
        start_dt = _parse_utc_iso(roe.valid_from)
        end_dt = _parse_utc_iso(roe.valid_until)
    except ValueError as exc:
        return False, f"invalid RoE validity timestamps: {exc}"

    if end_dt <= start_dt:
        return False, "RoE valid_until must be strictly after valid_from"
    if now < start_dt:
        return False, f"RoE not yet valid before {start_dt.isoformat()}"
    if now > end_dt:
        return False, f"RoE expired after {end_dt.isoformat()}"

    if not roe.maintenance_windows_utc:
        return True, "within RoE validity window"

    weekday = now.weekday()  # Monday=0 .. Sunday=6
    minute = now.hour * 60 + now.minute
    for window in roe.maintenance_windows_utc:
        start_m = _hhmm_to_minutes(window.start_hhmm)
        end_m = _hhmm_to_minutes(window.end_hhmm)
        if start_m <= end_m:
            if weekday in window.days_of_week and start_m <= minute < end_m:
                return True, f"within RoE maintenance window {window.start_hhmm}-{window.end_hhmm} UTC"
        else:
            prev_day = (weekday - 1) % 7
            if (weekday in window.days_of_week and minute >= start_m) or (
                prev_day in window.days_of_week and minute < end_m
            ):
                return True, f"within RoE overnight maintenance window {window.start_hhmm}-{window.end_hhmm} UTC"

    return False, (
        f"current time {now.strftime('%H:%M')} UTC (weekday={weekday}) is outside "
        f"RoE maintenance_windows_utc"
    )


def load_roe_file(path: str | Path) -> RoEEnvelope:
    """Load and validate an ``RoEEnvelope`` from JSON or YAML."""
    src = Path(path).expanduser()
    text = src.read_text(encoding="utf-8")
    if src.suffix.lower() in {".yaml", ".yml"}:
        data = yaml.safe_load(text)
    else:
        try:
            data = json.loads(text)
        except ValueError:
            data = yaml.safe_load(text)
    if not isinstance(data, dict):
        raise ValueError(f"RoE file {src} must deserialize to a mapping")
    return RoEEnvelope.model_validate(data)


def save_roe_file(roe: RoEEnvelope, path: str | Path) -> Path:
    """Serialize an ``RoEEnvelope`` atomically to JSON or YAML."""
    dst = Path(path).expanduser()
    dst.parent.mkdir(parents=True, exist_ok=True)
    payload = roe.model_dump(mode="json")
    if dst.suffix.lower() in {".yaml", ".yml"}:
        content = yaml.safe_dump(payload, sort_keys=False, allow_unicode=True)
    else:
        content = json.dumps(payload, indent=2, sort_keys=True, ensure_ascii=False) + "\n"
    tmp = dst.with_name(f".{dst.name}.tmp.{os.getpid()}")
    tmp.write_text(content, encoding="utf-8")
    os.replace(tmp, dst)
    return dst


__all__ = [
    "ROE_TRUSTED_PUBKEY_ENV",
    "RoEVerificationResult",
    "env_trusted_pubkeys",
    "resolve_trusted_pubkeys",
    "sign_roe",
    "verify_roe",
    "is_within_roe_window",
    "load_roe_file",
    "save_roe_file",
]
