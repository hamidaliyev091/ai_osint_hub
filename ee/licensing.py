"""Offline Ed25519 license validation for AI OSINT Hub Enterprise Edition.

Zero phone-home and zero network I/O. Fails closed to Community mode
whenever a license is absent, expired, malformed, or signed by an
untrusted key.
"""

from __future__ import annotations

import base64
import binascii
import json
import os
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Literal, Optional

from pydantic import BaseModel, ConfigDict, Field, ValidationError

from hub.erkg.store import default_home
from hub.security.signing import (
    canonical_json_bytes,
    key_fingerprint,
    parse_public_key,
    public_key_b64_from_private,
    sign_bytes,
    verify_bytes,
)

# Pinned default vendor public key (Ed25519 raw 32-byte base64; overridable via
# AI_OSINT_HUB_EE_PUBLIC_KEY for enterprise air-gapped signing relays).
DEFAULT_EE_PUBLIC_KEY_B64 = "oi1PwJ7KHqREMXAxf5vSYAEbeXN0CTQWxrN0pKyucGM="

EE_FEATURES: tuple[str, ...] = (
    "white_label_pdf",
    "white_label_docx",
)

__all__ = [
    "DEFAULT_EE_PUBLIC_KEY_B64",
    "EE_FEATURES",
    "LicenseError",
    "LicensePayload",
    "SignedLicense",
    "LicenseStatus",
    "resolve_ee_public_key",
    "sign_license",
    "verify_license",
    "current_license_status",
    "require_feature",
]


class LicenseError(PermissionError):
    """Raised when an EE-gated capability is invoked without a valid EE license."""


class LicensePayload(BaseModel):
    """Signed commercial entitlement claims."""

    model_config = ConfigDict(extra="forbid")

    schema_version: str = "1.0.0"
    license_id: str = Field(min_length=1)
    licensee: str = Field(min_length=1)
    tier: str = "consultancy"
    features: list[str] = Field(default_factory=lambda: list(EE_FEATURES))
    issued_at: str = Field(min_length=1)
    expires_at: str = Field(min_length=1)
    signer_key_id: str = ""


class SignedLicense(BaseModel):
    """Envelope holding canonical entitlement claims + detached Ed25519 signature."""

    model_config = ConfigDict(extra="forbid")

    payload: LicensePayload
    signature_b64: str = Field(min_length=1)


class LicenseStatus(BaseModel):
    """Normalized offline license evaluation outcome (never phones home)."""

    model_config = ConfigDict(extra="forbid")

    valid: bool
    mode: Literal["community", "ee"]
    tier: str = "community"
    licensee: str = ""
    license_id: str = ""
    expires_at: str = ""
    features: list[str] = Field(default_factory=list)
    reason: str = ""


def _parse_iso_utc(raw: str) -> datetime:
    text = str(raw or "").strip()
    if text.endswith("Z"):
        text = text[:-1] + "+00:00"
    dt = datetime.fromisoformat(text)
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def resolve_ee_public_key(public_key: Optional[bytes | str | Path] = None) -> str | bytes | Path:
    """Resolve the pinned Ed25519 public key (never read from the license itself)."""
    if public_key is not None and str(public_key).strip():
        return public_key
    env_key = os.environ.get("AI_OSINT_HUB_EE_PUBLIC_KEY", "").strip()
    if env_key:
        return env_key
    return DEFAULT_EE_PUBLIC_KEY_B64


def _decode_license_text(raw: str) -> dict[str, Any]:
    text = str(raw or "").strip()
    if not text:
        raise ValueError("empty license content")
    if text.startswith("{"):
        data = json.loads(text)
    else:
        try:
            decoded = base64.b64decode(text, validate=True).decode("utf-8", errors="strict")
        except (ValueError, binascii.Error, UnicodeDecodeError) as exc:
            raise ValueError(f"license is neither JSON nor valid base64 JSON: {exc}") from exc
        data = json.loads(decoded)
    if not isinstance(data, dict):
        raise ValueError("license JSON must be an object")
    return data


def _load_license_document(
    license_source: Optional[str | Path | dict[str, Any]] = None,
) -> tuple[Optional[dict[str, Any]], str]:
    """Load license dict from explicit arg, env vars, or ``$AI_OSINT_HUB_HOME/ee_license.json``."""
    if isinstance(license_source, dict):
        return license_source, "inline"

    if license_source is not None:
        if isinstance(license_source, Path):
            path = license_source.expanduser()
            if not path.is_file():
                raise FileNotFoundError(f"EE license file not found: {path}")
            return _decode_license_text(path.read_text(encoding="utf-8")), str(path)
        text = str(license_source).strip()
        if not text:
            return None, "EE license source is empty"
        if not text.startswith("{") and len(text) <= 512:
            candidate = Path(text).expanduser()
            if candidate.is_file():
                return _decode_license_text(candidate.read_text(encoding="utf-8")), str(candidate)
            if any(sep in text for sep in ("/", "\\", ".json")):
                raise FileNotFoundError(f"EE license file not found: {candidate}")
        return _decode_license_text(text), "inline"

    env_val = os.environ.get("AI_OSINT_HUB_EE_LICENSE", "").strip()
    if env_val:
        if not env_val.startswith("{") and len(env_val) <= 512:
            candidate = Path(env_val).expanduser()
            if candidate.is_file():
                return _decode_license_text(candidate.read_text(encoding="utf-8")), str(candidate)
        return _decode_license_text(env_val), "env:AI_OSINT_HUB_EE_LICENSE"

    env_file = os.environ.get("AI_OSINT_HUB_EE_LICENSE_FILE", "").strip()
    if env_file:
        candidate = Path(env_file).expanduser()
        if not candidate.is_file():
            raise FileNotFoundError(f"EE license file not found: {candidate}")
        return _decode_license_text(candidate.read_text(encoding="utf-8")), str(candidate)

    home_file = default_home() / "ee_license.json"
    if home_file.is_file():
        return _decode_license_text(home_file.read_text(encoding="utf-8")), str(home_file)

    return None, "no EE license configured"


def sign_license(
    payload: LicensePayload | dict[str, Any],
    private_key: bytes | str | Path,
) -> SignedLicense:
    """Sign canonical ``LicensePayload`` bytes offline with an Ed25519 private key."""
    model = payload if isinstance(payload, LicensePayload) else LicensePayload.model_validate(payload)
    if not model.signer_key_id:
        pub_b64 = public_key_b64_from_private(private_key)
        model = model.model_copy(update={"signer_key_id": key_fingerprint(pub_b64)})
    canonical = canonical_json_bytes(model.model_dump(mode="json"))
    sig_b64 = sign_bytes(canonical, private_key)
    return SignedLicense(payload=model, signature_b64=sig_b64)


def verify_license(
    license_path: Optional[str | Path | dict[str, Any]] = None,
    *,
    public_key: Optional[bytes | str | Path] = None,
    now_utc: Optional[datetime] = None,
) -> LicenseStatus:
    """Validate an offline Ed25519-signed EE license; fail closed to Community mode."""
    try:
        raw_doc, origin = _load_license_document(license_path)
    except (FileNotFoundError, ValueError, OSError) as exc:
        return LicenseStatus(
            valid=False,
            mode="community",
            reason=f"EE license load failed: {exc}",
        )
    if raw_doc is None:
        return LicenseStatus(valid=False, mode="community", reason=origin)

    try:
        signed = SignedLicense.model_validate(raw_doc)
    except ValidationError as exc:
        return LicenseStatus(
            valid=False,
            mode="community",
            reason=f"malformed EE license structure: {exc.errors()[0].get('msg', 'invalid')}",
        )

    try:
        pinned_source = resolve_ee_public_key(public_key)
        _pub, _b64, pinned_kid = parse_public_key(pinned_source)
    except (ValueError, OSError) as exc:
        return LicenseStatus(
            valid=False,
            mode="community",
            reason=f"invalid pinned EE verification public key: {exc}",
        )

    if signed.payload.signer_key_id and signed.payload.signer_key_id != pinned_kid:
        return LicenseStatus(
            valid=False,
            mode="community",
            license_id=signed.payload.license_id,
            licensee=signed.payload.licensee,
            expires_at=signed.payload.expires_at,
            reason=(
                f"EE license signer_key_id {signed.payload.signer_key_id!r} "
                f"does not match pinned key {pinned_kid!r}"
            ),
        )

    canonical = canonical_json_bytes(signed.payload.model_dump(mode="json"))
    if not verify_bytes(canonical, signed.signature_b64, pinned_source):
        return LicenseStatus(
            valid=False,
            mode="community",
            license_id=signed.payload.license_id,
            licensee=signed.payload.licensee,
            expires_at=signed.payload.expires_at,
            reason="invalid Ed25519 license signature",
        )

    try:
        issued_dt = _parse_iso_utc(signed.payload.issued_at)
        expires_dt = _parse_iso_utc(signed.payload.expires_at)
    except ValueError as exc:
        return LicenseStatus(
            valid=False,
            mode="community",
            license_id=signed.payload.license_id,
            licensee=signed.payload.licensee,
            reason=f"invalid license timestamp: {exc}",
        )

    now = now_utc.astimezone(timezone.utc) if now_utc is not None else datetime.now(timezone.utc)
    if issued_dt > now:
        return LicenseStatus(
            valid=False,
            mode="community",
            license_id=signed.payload.license_id,
            licensee=signed.payload.licensee,
            expires_at=signed.payload.expires_at,
            reason=f"EE license not yet valid (issued_at={signed.payload.issued_at})",
        )
    if expires_dt < now:
        return LicenseStatus(
            valid=False,
            mode="community",
            license_id=signed.payload.license_id,
            licensee=signed.payload.licensee,
            expires_at=signed.payload.expires_at,
            reason=f"EE license expired at {signed.payload.expires_at}",
        )

    return LicenseStatus(
        valid=True,
        mode="ee",
        tier=signed.payload.tier,
        licensee=signed.payload.licensee,
        license_id=signed.payload.license_id,
        expires_at=signed.payload.expires_at,
        features=list(signed.payload.features),
        reason=f"verified ({origin}, {pinned_kid})",
    )


def current_license_status(
    *,
    license_path: Optional[str | Path | dict[str, Any]] = None,
    public_key: Optional[bytes | str | Path] = None,
) -> LicenseStatus:
    """Return offline license status (Community fallback if missing/invalid)."""
    return verify_license(license_path=license_path, public_key=public_key)


def require_feature(
    feature: str,
    *,
    license_path: Optional[str | Path | dict[str, Any]] = None,
    public_key: Optional[bytes | str | Path] = None,
    now_utc: Optional[datetime] = None,
) -> LicenseStatus:
    """Enforce valid EE license entitling ``feature``; raise ``LicenseError`` otherwise."""
    status = verify_license(license_path=license_path, public_key=public_key, now_utc=now_utc)
    if not status.valid:
        raise LicenseError(
            f"Enterprise Edition license required for {feature!r}: {status.reason}. "
            "Configure AI_OSINT_HUB_EE_LICENSE or place a signed ee_license.json in $AI_OSINT_HUB_HOME."
        )
    if feature not in status.features and "*" not in status.features:
        raise LicenseError(
            f"Enterprise Edition license {status.license_id!r} (tier={status.tier!r}) "
            f"does not include feature {feature!r}."
        )
    return status
