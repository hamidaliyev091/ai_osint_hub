"""Core-only signed delivery receipts and offline package verification (Card 11).

Implements ``docs/DELIVERY_RECEIPT_SPEC.md`` v1.0.0:
  * Detached ``<prefix>.receipt.json`` + ``<prefix>.receipt.sig`` signed with
    Ed25519 over ``hub.security.signing.canonical_json_bytes(receipt_obj)``.
  * Zero ``ee/`` imports, zero network access, zero case-DB requirement for
    verification, and unchanged ``BUNDLE_FORMAT_VERSION`` / ``PROOFPACK_FORMAT_VERSION``.
  * ``public_key_b64`` embedded in a receipt is informational only and NEVER
    self-trusted.
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import json
import os
import re
import secrets
import tempfile
import zipfile
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterable, Literal, Mapping, Optional

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

from hub.bundle import BUNDLE_FORMAT, verify_case_bundle
from hub.erkg.confidence import ASSESSMENT_POLICY_VERSION
from hub.ingest.json_stream import check_json_depth
from hub.models import utc_now
from hub.review import (
    RedactionProfile, ReviewSnapshot, _check_release, _freeze_case_for_delivery,
    _locked_review, _safe_case_dir,
)
from hub.security.file_lock import atomic_write
from hub.security.roe import resolve_trusted_pubkeys
from hub.security.signing import (
    canonical_json_bytes,
    key_fingerprint,
    load_private_key,
    parse_public_key,
    public_key_b64_from_private,
    sign_bytes,
    verify_bytes,
)

DELIVERY_RECEIPT_FORMAT = "ai-osint-hub-delivery-receipt"
DELIVERY_RECEIPT_VERSION = "1.0.0"
SUPPORTED_RECEIPT_VERSIONS = frozenset({DELIVERY_RECEIPT_VERSION})
LATEST_RECEIPT_REF_FILENAME = "latest_receipt_ref.json"
MAX_DELIVERY_FILE_BYTES = 50 * 1024 * 1024
MAX_MANIFEST_INSPECT_BYTES = 1024 * 1024

LIMITATION_STATEMENT = (
    "A delivery receipt proves signer identity under the supplied trust reference "
    "and exact delivered file bytes only. It never proves factual truth, legal "
    "authorization, completeness, or human review. Any edited output requires "
    "fresh review approval and attestation."
)

NOTICE_NO_AUDIT_EVENTS = "No audit events supplied"
NOTICE_NO_AUTH_DOCUMENT = "Authorization document absent"
NOTICE_ORIGINAL_EVIDENCE_UNAVAILABLE = (
    "Original unredacted evidence is unavailable in this delivery package."
)

_DELIVERY_ID_RE = re.compile(r"^dlv_[0-9a-f]{16}$")
_SHA256_HEX_RE = re.compile(r"^[0-9a-f]{64}$")
_SIGNER_KEY_ID_RE = re.compile(r"^ed25519:[0-9a-f]{16}$")
_SAFE_FILENAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,199}$")
_REPORT_EXTENSIONS = frozenset({".md", ".json", ".html", ".htm", ".pdf", ".docx", ".txt"})

ReceiptAudience = Literal["client_redacted", "internal_review"]
MediaPolicy = Literal["omitted", "stripped", "original"]
FileRole = Literal["report", "archive"]
LatestReceiptRefStatus = Literal["absent", "current", "stale", "corrupt"]
OverallStatus = Literal[
    "missing_receipt",
    "unsupported_version",
    "invalid_signature",
    "missing_file",
    "changed_file",
    "unexpected_extra_file",
    "invalid",
    "signer_unconfirmed",
    "valid_trusted",
]
SignatureStatus = Literal["valid_trusted", "signer_unconfirmed", "invalid_signature", "missing_receipt"]
ArchiveResultStatus = Literal[
    "not_included",
    "valid_trusted",
    "signer_unconfirmed",
    "unsigned",
    "missing_file",
    "changed_file",
    "invalid",
]
ReportResultStatus = Literal[
    "not_included",
    "valid_trusted",
    "signer_unconfirmed",
    "missing_file",
    "changed_file",
    "unreceipted",
    "invalid",
]

_OVERALL_PRECEDENCE = (
    "missing_receipt",
    "unsupported_version",
    "invalid_signature",
    "missing_file",
    "changed_file",
    "unexpected_extra_file",
    "invalid",
    "signer_unconfirmed",
    "valid_trusted",
)


# ════════════════════════════════════════════════════════════════════════
# Helpers
# ════════════════════════════════════════════════════════════════════════

def generate_delivery_id() -> str:
    """Return an opaque non-identifying delivery ID (``dlv_<16hex>``)."""
    return f"dlv_{secrets.token_hex(8)}"


def _sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _atomic_write_bytes(path: Path, data: bytes) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    atomic_write(path, data)


def _format_receipt_pretty_json(obj: dict[str, Any]) -> bytes:
    """Deterministic UTF-8 LF pretty JSON output for ``<prefix>.receipt.json``."""
    return (json.dumps(obj, indent=2, sort_keys=True, ensure_ascii=False) + "\n").encode("utf-8")


def _validate_safe_basename(name: Any, *, forbid_receipt_pair: bool = False) -> str:
    text = str(name or "")
    if (
        not text
        or text in {".", ".."}
        or ".." in text
        or "/" in text
        or "\\" in text
        or ":" in text
        or "\x00" in text
        or not _SAFE_FILENAME_RE.fullmatch(text)
    ):
        raise ValueError(f"Unsafe filename: {name!r}")
    if forbid_receipt_pair and (text.endswith(".receipt.json") or text.endswith(".receipt.sig")):
        raise ValueError(f"Deliverable filename cannot collide with receipt files: {text!r}")
    return text


def _validate_utc_iso(value: Any) -> str:
    text = str(value or "").strip()
    if not text:
        raise ValueError("issued_at_utc is required")
    probe = text[:-1] + "+00:00" if text.endswith(("Z", "z")) else text
    try:
        dt = datetime.fromisoformat(probe)
    except ValueError as exc:
        raise ValueError(f"invalid ISO-8601 issued_at_utc: {value!r}") from exc
    if dt.tzinfo is None or dt.utcoffset() != timezone.utc.utcoffset(dt):
        raise ValueError(f"issued_at_utc must be explicit UTC: {value!r}")
    return text


def _require_strict_int(value: Any, field_name: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or value < 0:
        raise ValueError(f"{field_name} must be a non-negative integer (not bool)")
    return value


def parse_receipt_json_strict(raw_bytes: bytes) -> dict[str, Any]:
    """Parse UTF-8 no-BOM JSON rejecting duplicate keys, floats, and NaN/Infinity."""
    if raw_bytes.startswith(b"\xef\xbb\xbf"):
        raise ValueError("UTF-8 BOM is rejected in receipt JSON")
    try:
        text = raw_bytes.decode("utf-8", errors="strict")
    except UnicodeDecodeError as exc:
        raise ValueError("Receipt JSON must be valid UTF-8") from exc

    def _no_duplicate_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
        out: dict[str, Any] = {}
        for k, v in pairs:
            if k in out:
                raise ValueError("Duplicate JSON object key rejected")
            out[k] = v
        return out

    def _no_constants(tok: str) -> Any:
        raise ValueError(f"Non-standard JSON constant rejected: {tok!r}")

    def _no_floats(tok: str) -> Any:
        raise ValueError("Floating-point value rejected in receipt JSON")

    try:
        check_json_depth(text)
        parsed = json.loads(
            text,
            object_pairs_hook=_no_duplicate_keys,
            parse_constant=_no_constants,
            parse_float=_no_floats,
        )
        # JSON escape sequences may decode to unpaired surrogates, including in keys.
        json.dumps(parsed, ensure_ascii=False).encode("utf-8")
    except (json.JSONDecodeError, RecursionError, UnicodeError):
        raise ValueError("Malformed receipt JSON or invalid Unicode") from None
    if not isinstance(parsed, dict):
        raise ValueError("Receipt JSON root must be an object")
    return parsed


def _parse_sig_file_strict(sig_path: Path) -> str:
    raw = sig_path.read_bytes()
    try:
        text = raw.decode("ascii", errors="strict").strip()
    except UnicodeDecodeError as exc:
        raise ValueError(f"Signature file must be ASCII base64: {exc}") from exc
    if not text:
        raise ValueError("Signature file is empty")
    try:
        decoded = base64.b64decode(text, validate=True)
    except (ValueError, binascii.Error) as exc:
        raise ValueError(f"Signature file is not valid base64: {exc}") from exc
    if len(decoded) != 64:
        raise ValueError(f"Ed25519 signature must decode to 64 bytes, got {len(decoded)}")
    return text


def _map_bundle_trust_to_archive_status(trust_status: str) -> ArchiveResultStatus:
    mapping: dict[str, ArchiveResultStatus] = {
        "verified_trusted": "valid_trusted",
        "self_signed_unpinned": "signer_unconfirmed",
        "unsigned": "unsigned",
    }
    return mapping.get(trust_status, "invalid")


def _inspect_archive_manifest_redacted(archive_path: Path) -> Optional[bool]:
    """Read ``manifest.json['redacted']`` safely from a verified ZIP archive."""
    try:
        with zipfile.ZipFile(archive_path, mode="r") as zf:
            info = zf.getinfo("manifest.json")
            if info.file_size < 0 or info.file_size > MAX_MANIFEST_INSPECT_BYTES:
                return None
            with zf.open(info, mode="r") as fh:
                raw = fh.read(MAX_MANIFEST_INSPECT_BYTES + 1)
            if len(raw) > MAX_MANIFEST_INSPECT_BYTES:
                return None
            manifest = json.loads(raw.decode("utf-8", errors="strict"))
            if isinstance(manifest, dict) and manifest.get("format") == BUNDLE_FORMAT:
                if isinstance(manifest.get("redacted"), bool):
                    return manifest["redacted"]
    except (OSError, KeyError, zipfile.BadZipFile, UnicodeDecodeError, ValueError):
        return None
    return None


def _media_type_for_report(fmt: str, fallback: str = "application/octet-stream") -> str:
    return {
        "md": "text/markdown; charset=utf-8",
        "json": "application/json",
        "html": "text/html; charset=utf-8",
        "pdf": "application/pdf",
        "docx": "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
    }.get(str(fmt or "").lower(), fallback or "application/octet-stream")


def _is_loose_report_filename(name: str) -> bool:
    if name.endswith(".osintcase.zip") or name.endswith(".receipt.json") or name.endswith(".receipt.sig"):
        return False
    return Path(name).suffix.lower() in _REPORT_EXTENSIONS


# ════════════════════════════════════════════════════════════════════════
# Closed Pydantic v2 Receipt & Verification Models
# ════════════════════════════════════════════════════════════════════════

class PrivacyPolicy(BaseModel):
    """Non-identifying report, archive, and media privacy settings."""

    model_config = ConfigDict(extra="forbid")

    audience: ReceiptAudience
    report_redacted: bool
    archive_included: bool
    archive_redacted: bool
    media_policy: MediaPolicy

    @model_validator(mode="after")
    def _check_consistency(self) -> "PrivacyPolicy":
        if not self.archive_included and self.archive_redacted:
            raise ValueError("archive_redacted must be false when archive_included is false")
        return self


class ReceiptLimitations(BaseModel):
    """Non-identifying structured counts and caveats for a delivery."""

    model_config = ConfigDict(extra="forbid")

    excluded_conflict_count: int
    legacy_assessment_count: int
    metadata_only_artifact_count: int
    truncated_artifact_count: int
    audit_event_count: int
    roe_attached: bool
    original_evidence_included: bool
    note: str = Field(max_length=500)

    @field_validator(
        "excluded_conflict_count",
        "legacy_assessment_count",
        "metadata_only_artifact_count",
        "truncated_artifact_count",
        "audit_event_count",
        mode="before",
    )
    @classmethod
    def _strict_nonneg_int(cls, value: Any, info: Any) -> int:
        return _require_strict_int(value, info.field_name)


class ReceiptFileEntry(BaseModel):
    """Exact byte length and SHA-256 entry for one delivered file."""

    model_config = ConfigDict(extra="forbid")

    role: FileRole
    filename: str
    format: str = Field(min_length=1, max_length=64)
    bytes: int
    sha256: str
    media_type: str = Field(min_length=3, max_length=128)

    @field_validator("filename", mode="before")
    @classmethod
    def _clean_filename(cls, value: Any) -> str:
        return _validate_safe_basename(value, forbid_receipt_pair=True)

    @field_validator("bytes", mode="before")
    @classmethod
    def _strict_bytes(cls, value: Any) -> int:
        return _require_strict_int(value, "bytes")

    @field_validator("sha256", mode="before")
    @classmethod
    def _check_sha256(cls, value: Any) -> str:
        text = str(value or "")
        if not _SHA256_HEX_RE.fullmatch(text):
            raise ValueError(f"sha256 must be 64 lowercase hex chars, got {value!r}")
        return text


class DeliveryReceipt(BaseModel):
    """Closed v1.0.0 detached delivery receipt schema."""

    model_config = ConfigDict(extra="forbid")

    format: Literal["ai-osint-hub-delivery-receipt"] = DELIVERY_RECEIPT_FORMAT
    receipt_version: Literal["1.0.0"] = DELIVERY_RECEIPT_VERSION
    delivery_id: str
    snapshot_fingerprint: str
    issued_at_utc: str
    assessment_policy_version: str = ASSESSMENT_POLICY_VERSION
    privacy_policy: PrivacyPolicy
    limitations: ReceiptLimitations
    files: list[ReceiptFileEntry] = Field(min_length=1)
    signature_algorithm: Literal["ed25519"] = "ed25519"
    signer_key_id: str
    public_key_b64: Optional[str] = None

    @field_validator("delivery_id", mode="before")
    @classmethod
    def _check_delivery_id(cls, value: Any) -> str:
        text = str(value or "")
        if not _DELIVERY_ID_RE.fullmatch(text):
            raise ValueError(f"delivery_id must match ^dlv_[0-9a-f]{{16}}$, got {value!r}")
        return text

    @field_validator("snapshot_fingerprint", mode="before")
    @classmethod
    def _check_snap_fp(cls, value: Any) -> str:
        text = str(value or "")
        if not _SHA256_HEX_RE.fullmatch(text):
            raise ValueError(f"snapshot_fingerprint must be 64 lowercase hex chars, got {value!r}")
        return text

    @field_validator("issued_at_utc", mode="before")
    @classmethod
    def _check_issued_at(cls, value: Any) -> str:
        return _validate_utc_iso(value)

    @field_validator("signer_key_id", mode="before")
    @classmethod
    def _check_signer_key_id(cls, value: Any) -> str:
        text = str(value or "")
        if not _SIGNER_KEY_ID_RE.fullmatch(text):
            raise ValueError(f"signer_key_id must match ^ed25519:[0-9a-f]{{16}}$, got {value!r}")
        return text

    @model_validator(mode="after")
    def _check_invariants(self) -> "DeliveryReceipt":
        # Files sorted lexicographically by (role, filename) with unique filenames.
        keys = [(f.role, f.filename) for f in self.files]
        if keys != sorted(keys):
            raise ValueError("files must be sorted lexicographically by (role, filename)")
        names = [f.filename for f in self.files]
        if len(set(names)) != len(names):
            raise ValueError("files contains duplicate filenames")

        archive_entries = [f for f in self.files if f.role == "archive"]
        if len(archive_entries) > 1:
            raise ValueError("at most one archive entry is permitted in v1.0.0")
        has_archive = len(archive_entries) == 1
        if self.privacy_policy.archive_included != has_archive:
            raise ValueError("privacy_policy.archive_included must match presence of archive file entry")
        if not has_archive:
            if self.limitations.roe_attached:
                raise ValueError("limitations.roe_attached must be false when archive_included is false")
            if self.limitations.original_evidence_included:
                raise ValueError(
                    "limitations.original_evidence_included must be false when archive_included is false"
                )
        elif self.privacy_policy.archive_redacted or self.privacy_policy.media_policy != "original":
            if self.limitations.original_evidence_included:
                raise ValueError(
                    "limitations.original_evidence_included must be false when archive is redacted or media is not original"
                )

        if self.public_key_b64 is not None and self.public_key_b64 != "":
            _pk, _b64, kid = parse_public_key(self.public_key_b64)
            if kid != self.signer_key_id:
                raise ValueError(
                    f"public_key_b64 fingerprint {kid!r} does not match signer_key_id {self.signer_key_id!r}"
                )
        return self

    def to_payload_dict(self) -> dict[str, Any]:
        """Serialize to canonical dict omitting ``public_key_b64`` when absent."""
        data = self.model_dump(mode="json")
        if data.get("public_key_b64") is None:
            data.pop("public_key_b64", None)
        return data


class ArchiveVerificationResult(BaseModel):
    """Independent verification outcome for any archive file."""

    model_config = ConfigDict(extra="forbid")

    status: ArchiveResultStatus = "not_included"
    filename: Optional[str] = None
    bytes_match: Optional[bool] = None
    sha256_match: Optional[bool] = None
    bundle_verification: Optional[dict[str, Any]] = None
    errors: list[str] = Field(default_factory=list)
    warnings: list[str] = Field(default_factory=list)


class ReportVerificationResult(BaseModel):
    """Independent verification outcome for any report file."""

    model_config = ConfigDict(extra="forbid")

    status: ReportResultStatus = "not_included"
    filename: Optional[str] = None
    bytes_match: Optional[bool] = None
    sha256_match: Optional[bool] = None
    errors: list[str] = Field(default_factory=list)
    warnings: list[str] = Field(default_factory=list)


class DeliveryVerificationReport(BaseModel):
    """Complete offline verification result exposing all 13 spec conditions."""

    model_config = ConfigDict(extra="forbid")

    valid: bool
    overall_status: OverallStatus
    signature_status: SignatureStatus
    conditions: list[str] = Field(default_factory=list)
    receipt_format: str = ""
    receipt_version: str = ""
    delivery_id: str = ""
    snapshot_fingerprint: str = ""
    signer_key_id: str = ""
    trusted_key_verified: bool = False
    self_signed_consistent: bool = False
    report_result: ReportVerificationResult = Field(default_factory=ReportVerificationResult)
    archive_result: ArchiveVerificationResult = Field(default_factory=ArchiveVerificationResult)
    missing_files: list[str] = Field(default_factory=list)
    changed_files: list[str] = Field(default_factory=list)
    extra_files: list[str] = Field(default_factory=list)
    audit_events_supplied: bool = False
    authorization_document_supplied: bool = False
    original_evidence_unavailable: bool = True
    notices: list[str] = Field(default_factory=list)
    errors: list[str] = Field(default_factory=list)
    warnings: list[str] = Field(default_factory=list)
    limitations_note: str = ""
    limitation_statement: str = LIMITATION_STATEMENT


# ════════════════════════════════════════════════════════════════════════
# Core-only Offline Verifier
# ════════════════════════════════════════════════════════════════════════

def _select_overall_status(conditions: set[str], *, fallback: OverallStatus = "invalid") -> OverallStatus:
    for candidate in _OVERALL_PRECEDENCE:
        if candidate in conditions:
            return candidate  # type: ignore[return-value]
    return fallback


def _append_unique(items: list[str], value: str) -> None:
    if value and value not in items:
        items.append(value)


def _verify_signature_state(
    raw_obj: dict[str, Any],
    sig_path: Optional[Path],
    pinned_keys: list[str],
    pinned_key_error: bool,
) -> tuple[SignatureStatus, bool, bool, str, list[str], list[str]]:
    """Evaluate Ed25519 signature status strictly per Section 7.2 decision table."""
    errors: list[str] = []
    warnings: list[str] = []
    signer_key_id = str(raw_obj.get("signer_key_id") or "")
    emb_raw = raw_obj.get("public_key_b64")
    emb_b64 = ""
    if emb_raw is not None and emb_raw != "":
        if not isinstance(emb_raw, str):
            errors.append("public_key_b64 must be a string")
            return "invalid_signature", False, False, signer_key_id, errors, warnings
        try:
            _pk, emb_b64, emb_kid = parse_public_key(emb_raw)
        except ValueError as exc:
            errors.append(f"Invalid embedded public_key_b64: {exc}")
            return "invalid_signature", False, False, signer_key_id, errors, warnings
        if signer_key_id and emb_kid != signer_key_id:
            errors.append(
                f"Embedded public_key_b64 fingerprint {emb_kid!r} mismatches signer_key_id {signer_key_id!r}"
            )
            return "invalid_signature", False, False, signer_key_id, errors, warnings

    if sig_path is None or not sig_path.is_file() or sig_path.is_symlink():
        errors.append("Detached receipt signature file is missing")
        return "invalid_signature", False, False, signer_key_id, errors, warnings
    try:
        sig_b64 = _parse_sig_file_strict(sig_path)
    except (OSError, ValueError) as exc:
        errors.append(str(exc))
        return "invalid_signature", False, False, signer_key_id, errors, warnings

    if pinned_key_error:
        return "invalid_signature", False, False, signer_key_id, errors, warnings

    try:
        canon = canonical_json_bytes(raw_obj)
    except (ValueError, RecursionError):
        errors.append("Receipt cannot be canonicalized")
        return "invalid_signature", False, False, signer_key_id, errors, warnings
    self_signed_ok = verify_bytes(canon, sig_b64, emb_b64) if emb_b64 else False

    if pinned_keys:
        matching_pinned: list[str] = []
        for pk in pinned_keys:
            pk_kid = key_fingerprint(pk)
            if (not signer_key_id or pk_kid == signer_key_id) and (not emb_b64 or pk == emb_b64):
                matching_pinned.append(pk)
        if matching_pinned:
            for pk in matching_pinned:
                if verify_bytes(canon, sig_b64, pk):
                    return "valid_trusted", True, self_signed_ok, signer_key_id or key_fingerprint(pk), errors, warnings
            errors.append("Receipt Ed25519 signature failed verification against pinned trusted key")
            return "invalid_signature", False, False, signer_key_id, errors, warnings

        if emb_b64:
            if self_signed_ok:
                warnings.append(
                    "Receipt signature matches embedded public_key_b64 only; signer does not match pinned trusted_pubkey."
                )
                return "signer_unconfirmed", False, True, signer_key_id, errors, warnings
            errors.append("Receipt Ed25519 signature failed verification against embedded public_key_b64")
            return "invalid_signature", False, False, signer_key_id, errors, warnings

        warnings.append(
            "Receipt signer_key_id does not match any supplied trusted_pubkey and no embedded public_key_b64 was provided."
        )
        return "signer_unconfirmed", False, False, signer_key_id, errors, warnings

    if emb_b64:
        if self_signed_ok:
            warnings.append(
                "Receipt signature matches embedded public_key_b64 only; no independent trusted_pubkey verified this signer."
            )
            return "signer_unconfirmed", False, True, signer_key_id, errors, warnings
        errors.append("Receipt Ed25519 signature failed verification against embedded public_key_b64")
        return "invalid_signature", False, False, signer_key_id, errors, warnings

    warnings.append("No trusted_pubkey or embedded public_key_b64 supplied; signature cannot be confirmed.")
    return "signer_unconfirmed", False, False, signer_key_id, errors, warnings


def _finalize_notices(
    *,
    audit_events_supplied: bool,
    authorization_document_supplied: bool,
    original_evidence_unavailable: bool,
) -> list[str]:
    notices: list[str] = []
    if not audit_events_supplied:
        notices.append(NOTICE_NO_AUDIT_EVENTS)
    if not authorization_document_supplied:
        notices.append(NOTICE_NO_AUTH_DOCUMENT)
    if original_evidence_unavailable:
        notices.append(NOTICE_ORIGINAL_EVIDENCE_UNAVAILABLE)
    return notices


def verify_delivery_package(
    delivery_dir: Path | str,
    *,
    trusted_pubkey: bytes | str | Path | Iterable[Any] | None = None,
    roe_trusted_pubkeys: Any = None,
) -> DeliveryVerificationReport:
    """Independently verify a delivery folder offline (zero EE, DB, or network)."""
    errors: list[str] = []
    warnings: list[str] = []
    conditions: set[str] = set()

    root = Path(delivery_dir).expanduser()
    if not root.exists() or not root.is_dir():
        return DeliveryVerificationReport(
            valid=False,
            overall_status="invalid",
            signature_status="missing_receipt",
            conditions=["invalid"],
            notices=_finalize_notices(
                audit_events_supplied=False,
                authorization_document_supplied=False,
                original_evidence_unavailable=True,
            ),
            errors=[f"Delivery directory does not exist or is not a directory: {delivery_dir!r}"],
        )

    # Resolve trusted receipt signer keys strictly from explicit caller input
    # (AI_OSINT_HUB_ROE_TRUSTED_PUBKEY governs roe.json, never receipt signers).
    pinned_keys: list[str] = []
    pinned_key_error = False
    try:
        pinned_keys = resolve_trusted_pubkeys(trusted_pubkey, include_env=False)
    except ValueError as exc:
        pinned_key_error = True
        errors.append(f"Invalid trusted_pubkey configuration: {exc}")

    # Inventory immediate entries; reject symlinks and subdirectories.
    file_entries: dict[str, Path] = {}
    extra_special: list[str] = []
    for child in sorted(root.iterdir(), key=lambda p: p.name):
        if child.is_symlink():
            extra_special.append(child.name)
            errors.append(f"Symlink entry rejected in delivery directory: {child.name!r}")
        elif child.is_dir():
            extra_special.append(child.name)
            errors.append(f"Unexpected subdirectory in delivery directory: {child.name!r}")
        elif child.is_file():
            file_entries[child.name] = child

    receipt_files = sorted(name for name in file_entries if name.endswith(".receipt.json"))
    sig_files = sorted(name for name in file_entries if name.endswith(".receipt.sig"))

    # Case A: missing receipt (still verify any archive independently; NEVER transfer trust to report).
    if not receipt_files:
        conditions.add("missing_receipt")
        errors.append("No detached *.receipt.json file found in delivery directory.")
        archive_res = ArchiveVerificationResult()
        report_res = ReportVerificationResult()
        audit_supplied = False
        auth_supplied = False

        zip_names = sorted(n for n in file_entries if n.endswith(".osintcase.zip"))
        if zip_names:
            arch_path = file_entries[zip_names[0]]
            vrep = verify_case_bundle(
                arch_path,
                trusted_pubkey=trusted_pubkey,
                roe_trusted_pubkeys=roe_trusted_pubkeys,
            )
            archive_res = ArchiveVerificationResult(
                status=_map_bundle_trust_to_archive_status(vrep.trust_status),
                filename=arch_path.name,
                bytes_match=None,
                sha256_match=None,
                bundle_verification=vrep.model_dump(mode="json"),
                errors=list(vrep.errors),
                warnings=list(vrep.warnings),
            )
            audit_supplied = bool(vrep.chain_event_count > 0)
            auth_supplied = bool(vrep.roe_present)

        loose_reports = sorted(n for n in file_entries if _is_loose_report_filename(n))
        if loose_reports:
            report_res = ReportVerificationResult(
                status="unreceipted",
                filename=loose_reports[0],
                bytes_match=None,
                sha256_match=None,
                warnings=[
                    "Report is unreceipted; archive verification never transfers to a separate report."
                ],
            )
        if sig_files:
            warnings.append(f"Orphan receipt signature file(s) present without receipt JSON: {sig_files}")

        return DeliveryVerificationReport(
            valid=False,
            overall_status="missing_receipt",
            signature_status="missing_receipt",
            conditions=sorted(conditions),
            report_result=report_res,
            archive_result=archive_res,
            extra_files=extra_special,
            audit_events_supplied=audit_supplied,
            authorization_document_supplied=auth_supplied,
            original_evidence_unavailable=True,
            notices=_finalize_notices(
                audit_events_supplied=audit_supplied,
                authorization_document_supplied=auth_supplied,
                original_evidence_unavailable=True,
            ),
            errors=errors,
            warnings=warnings,
        )

    # Ambiguous multiple receipts fail closed.
    if len(receipt_files) > 1:
        conditions.add("invalid")
        errors.append(f"Multiple receipt JSON files found in delivery directory: {receipt_files}")
        return DeliveryVerificationReport(
            valid=False,
            overall_status="invalid",
            signature_status="invalid_signature",
            conditions=sorted(conditions),
            extra_files=extra_special,
            notices=_finalize_notices(
                audit_events_supplied=False,
                authorization_document_supplied=False,
                original_evidence_unavailable=True,
            ),
            errors=errors,
            warnings=warnings,
        )

    receipt_name = receipt_files[0]
    prefix = receipt_name[: -len(".receipt.json")]
    expected_sig_name = f"{prefix}.receipt.sig"
    sig_path = file_entries.get(expected_sig_name)

    # Strict JSON parse BEFORE Pydantic validation.
    try:
        raw_obj = parse_receipt_json_strict(file_entries[receipt_name].read_bytes())
    except (OSError, ValueError) as exc:
        conditions.add("invalid_signature")
        errors.append(f"Receipt JSON invalid: {exc}")
        return DeliveryVerificationReport(
            valid=False,
            overall_status="invalid_signature",
            signature_status="invalid_signature",
            conditions=sorted(conditions),
            extra_files=extra_special,
            notices=_finalize_notices(
                audit_events_supplied=False,
                authorization_document_supplied=False,
                original_evidence_unavailable=True,
            ),
            errors=errors,
            warnings=warnings,
        )

    raw_format = str(raw_obj.get("format") or "")
    raw_version = str(raw_obj.get("receipt_version") or "")
    raw_delivery_id = str(raw_obj.get("delivery_id") or "")
    raw_snap_fp = str(raw_obj.get("snapshot_fingerprint") or "")
    raw_signer_kid = str(raw_obj.get("signer_key_id") or "")

    # Verifier guardrail #1: check format and receipt_version on raw dict BEFORE extra="forbid".
    if raw_format != DELIVERY_RECEIPT_FORMAT or raw_version not in SUPPORTED_RECEIPT_VERSIONS:
        conditions.add("unsupported_version")
        if raw_format != DELIVERY_RECEIPT_FORMAT:
            errors.append(f"Unsupported receipt format: {raw_format!r}")
        if raw_version not in SUPPORTED_RECEIPT_VERSIONS:
            errors.append(f"Unsupported receipt version: {raw_version!r}")

        archive_res = ArchiveVerificationResult()
        report_res = ReportVerificationResult()
        raw_files = raw_obj.get("files") if isinstance(raw_obj.get("files"), list) else []
        for fe in raw_files:
            if not isinstance(fe, dict):
                continue
            fname = str(fe.get("filename") or "")
            role = str(fe.get("role") or "")
            if role == "report" and report_res.status == "not_included":
                if fname in file_entries:
                    report_res = ReportVerificationResult(
                        status="invalid",
                        filename=fname,
                        errors=["Receipt version/format is unsupported; report cannot be trusted."],
                    )
                else:
                    report_res = ReportVerificationResult(status="missing_file", filename=fname)
            elif role == "archive" and archive_res.status == "not_included":
                if fname in file_entries:
                    vrep = verify_case_bundle(
                        file_entries[fname],
                        trusted_pubkey=trusted_pubkey,
                        roe_trusted_pubkeys=roe_trusted_pubkeys,
                    )
                    archive_res = ArchiveVerificationResult(
                        status=_map_bundle_trust_to_archive_status(vrep.trust_status),
                        filename=fname,
                        bundle_verification=vrep.model_dump(mode="json"),
                        errors=list(vrep.errors),
                        warnings=list(vrep.warnings),
                    )
                else:
                    archive_res = ArchiveVerificationResult(status="missing_file", filename=fname)

        return DeliveryVerificationReport(
            valid=False,
            overall_status="unsupported_version",
            signature_status="invalid_signature",
            conditions=sorted(conditions),
            receipt_format=raw_format,
            receipt_version=raw_version,
            delivery_id=raw_delivery_id,
            snapshot_fingerprint=raw_snap_fp,
            signer_key_id=raw_signer_kid,
            report_result=report_res,
            archive_result=archive_res,
            extra_files=extra_special,
            audit_events_supplied=False,
            authorization_document_supplied=False,
            original_evidence_unavailable=True,
            notices=_finalize_notices(
                audit_events_supplied=False,
                authorization_document_supplied=False,
                original_evidence_unavailable=True,
            ),
            errors=errors,
            warnings=warnings,
        )

    # Check Ed25519 signature over canonical JSON bytes BEFORE treating receipt fields as authoritative.
    sig_status, trusted_verified, self_signed_ok, eff_kid, sig_errs, sig_warns = _verify_signature_state(
        raw_obj, sig_path, pinned_keys, pinned_key_error
    )
    errors.extend(sig_errs)
    warnings.extend(sig_warns)
    if sig_status == "invalid_signature":
        conditions.add("invalid_signature")
    elif sig_status == "signer_unconfirmed":
        conditions.add("signer_unconfirmed")

    # Closed schema validation for v1.0.0.
    receipt: Optional[DeliveryReceipt] = None
    try:
        receipt = DeliveryReceipt.model_validate(raw_obj)
    except ValueError as exc:
        sig_status = "invalid_signature"
        trusted_verified = False
        self_signed_ok = False
        conditions.add("invalid_signature")
        errors.append(f"Receipt schema validation failed: {exc}")

    if receipt is None:
        return DeliveryVerificationReport(
            valid=False,
            overall_status=_select_overall_status(conditions, fallback="invalid_signature"),
            signature_status=sig_status,
            conditions=sorted(conditions),
            receipt_format=raw_format,
            receipt_version=raw_version,
            delivery_id=raw_delivery_id,
            snapshot_fingerprint=raw_snap_fp,
            signer_key_id=eff_kid or raw_signer_kid,
            trusted_key_verified=False,
            self_signed_consistent=self_signed_ok,
            extra_files=extra_special,
            audit_events_supplied=False,
            authorization_document_supplied=False,
            original_evidence_unavailable=True,
            notices=_finalize_notices(
                audit_events_supplied=False,
                authorization_document_supplied=False,
                original_evidence_unavailable=True,
            ),
            errors=errors,
            warnings=warnings,
        )

    if prefix != receipt.delivery_id:
        conditions.add("invalid")
        errors.append(
            f"Receipt filename prefix {prefix!r} does not match delivery_id {receipt.delivery_id!r}"
        )

    # File coverage check (missing, changed, extra).
    listed_names = {fe.filename for fe in receipt.files}
    covered_control = {receipt_name}
    if sig_path is not None:
        covered_control.add(expected_sig_name)
    extra_files = sorted((set(file_entries.keys()) - listed_names - covered_control) | set(extra_special))
    missing_files = sorted(listed_names - set(file_entries.keys()))
    changed_files: list[str] = []

    if missing_files:
        conditions.add("missing_file")
        errors.append(f"Missing listed file(s): {missing_files}")
    if extra_files:
        conditions.add("unexpected_extra_file")
        errors.append(f"Unexpected extra file(s) outside receipt coverage: {extra_files}")

    report_res = ReportVerificationResult()
    archive_res = ArchiveVerificationResult()
    audit_supplied = False
    auth_supplied = False
    archive_present_and_readable = False
    archive_redacted_actual: Optional[bool] = None

    for fe in receipt.files:
        if fe.filename not in file_entries:
            if fe.role == "report":
                report_res = ReportVerificationResult(
                    status="missing_file",
                    filename=fe.filename,
                    bytes_match=False,
                    sha256_match=False,
                    errors=[f"Listed report file missing: {fe.filename}"],
                )
            elif fe.role == "archive":
                archive_res = ArchiveVerificationResult(
                    status="missing_file",
                    filename=fe.filename,
                    bytes_match=False,
                    sha256_match=False,
                    errors=[f"Listed archive file missing: {fe.filename}"],
                )
            continue

        fp = file_entries[fe.filename]
        with fp.open("rb") as fh:
            actual_bytes = os.fstat(fh.fileno()).st_size
            actual_sha = hashlib.file_digest(fh, "sha256").hexdigest()
        bytes_match = actual_bytes == fe.bytes
        sha_match = actual_sha == fe.sha256
        file_ok = bytes_match and sha_match
        if not file_ok:
            changed_files.append(fe.filename)
            conditions.add("changed_file")
            detail = f"File changed relative to receipt: {fe.filename} (bytes_match={bytes_match}, sha256_match={sha_match})"
            errors.append(detail)

        if fe.role == "report":
            if not file_ok:
                r_status: ReportResultStatus = "changed_file"
                r_errs = [f"Report bytes/SHA-256 mismatch (bytes_match={bytes_match}, sha256_match={sha_match})."]
            elif sig_status == "valid_trusted":
                r_status = "valid_trusted"
                r_errs = []
            elif sig_status == "signer_unconfirmed":
                r_status = "signer_unconfirmed"
                r_errs = []
            else:
                r_status = "invalid"
                r_errs = ["Receipt signature is invalid; report integrity cannot be trusted."]
            report_res = ReportVerificationResult(
                status=r_status,
                filename=fe.filename,
                bytes_match=bytes_match,
                sha256_match=sha_match,
                errors=r_errs,
            )
        elif fe.role == "archive":
            vrep = verify_case_bundle(
                fp,
                trusted_pubkey=trusted_pubkey,
                roe_trusted_pubkeys=roe_trusted_pubkeys,
            )
            archive_present_and_readable = True
            archive_redacted_actual = _inspect_archive_manifest_redacted(fp)
            if not file_ok:
                a_status: ArchiveResultStatus = "changed_file"
                a_errs = [
                    f"Archive bytes/SHA-256 mismatch (bytes_match={bytes_match}, sha256_match={sha_match}).",
                    *vrep.errors,
                ]
            else:
                a_status = _map_bundle_trust_to_archive_status(vrep.trust_status)
                a_errs = list(vrep.errors)
                if not vrep.valid and a_status == "valid_trusted":
                    a_status = "invalid"
                if not vrep.valid:
                    conditions.add("invalid")
                    errors.append(f"Archive bundle verification failed: {'; '.join(vrep.errors) or vrep.trust_status}")
                elif a_status == "signer_unconfirmed":
                    conditions.add("signer_unconfirmed")
                elif a_status in {"unsigned", "invalid"}:
                    conditions.add("invalid")
                    errors.append(f"Archive trust status is '{a_status}' (expected verified_trusted).")

            archive_res = ArchiveVerificationResult(
                status=a_status,
                filename=fe.filename,
                bytes_match=bytes_match,
                sha256_match=sha_match,
                bundle_verification=vrep.model_dump(mode="json"),
                errors=a_errs,
                warnings=list(vrep.warnings),
            )
            audit_supplied = bool(vrep.chain_event_count > 0)
            auth_supplied = bool(vrep.roe_present)

            # Archive vs receipt cross-checks (Section 7.6).
            if receipt.limitations.audit_event_count != vrep.chain_event_count:
                conditions.add("invalid")
                errors.append(
                    f"Receipt audit_event_count ({receipt.limitations.audit_event_count}) "
                    f"does not match archive chain_event_count ({vrep.chain_event_count})."
                )
            if receipt.limitations.roe_attached != vrep.roe_present:
                conditions.add("invalid")
                errors.append(
                    f"Receipt roe_attached ({receipt.limitations.roe_attached}) "
                    f"does not match archive roe_present ({vrep.roe_present})."
                )
            if archive_redacted_actual is not None and archive_redacted_actual != receipt.privacy_policy.archive_redacted:
                conditions.add("invalid")
                errors.append(
                    f"Receipt archive_redacted ({receipt.privacy_policy.archive_redacted}) "
                    f"does not match archive manifest redacted ({archive_redacted_actual})."
                )
            if receipt.limitations.roe_attached and vrep.roe_trust_status != "verified_trusted":
                _append_unique(
                    warnings,
                    f"Archive roe.json trust status is '{vrep.roe_trust_status}'; authorization is not verified by a pinned trusted key.",
                )

    original_evidence_unavailable = bool(
        (not archive_present_and_readable)
        or (not receipt.privacy_policy.archive_included)
        or receipt.privacy_policy.archive_redacted
        or (archive_redacted_actual is True)
        or (receipt.privacy_policy.media_policy in {"omitted", "stripped"})
        or (receipt.limitations.metadata_only_artifact_count > 0)
        or (receipt.limitations.truncated_artifact_count > 0)
        or (not receipt.limitations.original_evidence_included)
    )

    if not conditions and not errors:
        conditions.add("valid_trusted")
    overall = _select_overall_status(conditions, fallback="invalid")
    valid = (overall == "valid_trusted") and (not errors) and trusted_verified

    return DeliveryVerificationReport(
        valid=valid,
        overall_status=overall,
        signature_status=sig_status,
        conditions=sorted(conditions),
        receipt_format=receipt.format,
        receipt_version=receipt.receipt_version,
        delivery_id=receipt.delivery_id,
        snapshot_fingerprint=receipt.snapshot_fingerprint,
        signer_key_id=receipt.signer_key_id,
        trusted_key_verified=trusted_verified,
        self_signed_consistent=self_signed_ok,
        report_result=report_res,
        archive_result=archive_res,
        missing_files=missing_files,
        changed_files=changed_files,
        extra_files=extra_files,
        audit_events_supplied=audit_supplied,
        authorization_document_supplied=auth_supplied,
        original_evidence_unavailable=original_evidence_unavailable,
        notices=_finalize_notices(
            audit_events_supplied=audit_supplied,
            authorization_document_supplied=auth_supplied,
            original_evidence_unavailable=original_evidence_unavailable,
        ),
        errors=errors,
        warnings=warnings,
        limitations_note=(
            receipt.limitations.note
            if sig_status in {"valid_trusted", "signer_unconfirmed"}
            else ""
        ),
    )


def verify_delivery_files(
    files: Mapping[str, bytes],
    *,
    trusted_pubkey: bytes | str | Path | Iterable[Any] | None = None,
    roe_trusted_pubkeys: Any = None,
    max_total_bytes: int = MAX_DELIVERY_FILE_BYTES,
) -> DeliveryVerificationReport:
    """Verify an in-memory ``{basename: bytes}`` delivery package safely via a temp dir."""
    if not files:
        raise ValueError("At least one file is required for delivery verification")
    total_bytes = 0
    validated: list[tuple[str, bytes]] = []
    for raw_name, raw_data in files.items():
        clean_name = _validate_safe_basename(raw_name, forbid_receipt_pair=False)
        data = bytes(raw_data)
        total_bytes += len(data)
        if total_bytes > max_total_bytes:
            raise ValueError(
                f"Total delivery upload size ({total_bytes} bytes) exceeds limit ({max_total_bytes} bytes)"
            )
        validated.append((clean_name, data))

    with tempfile.TemporaryDirectory(prefix="osint_receipt_verify_") as tmp_dir:
        tmp_root = Path(tmp_dir)
        for clean_name, data in validated:
            (tmp_root / clean_name).write_bytes(data)
        return verify_delivery_package(
            tmp_root,
            trusted_pubkey=trusted_pubkey,
            roe_trusted_pubkeys=roe_trusted_pubkeys,
        )


# ════════════════════════════════════════════════════════════════════════
# Delivery Preparation & Signing
# ════════════════════════════════════════════════════════════════════════

def _write_latest_receipt_ref(case_dir: Path, ref: dict[str, Any]) -> None:
    """Atomically store non-identifying latest receipt metadata without touching review_decisions.json."""
    _atomic_write_bytes(
        case_dir / LATEST_RECEIPT_REF_FILENAME,
        _format_receipt_pretty_json(ref),
    )


def _limitation_note(
    *,
    archive_included: bool,
    archive_redacted: bool,
    media_policy: MediaPolicy,
    metadata_only_count: int,
    truncated_count: int,
    audit_event_count: int,
    roe_attached: bool,
    excluded_conflict_count: int,
    legacy_assessment_count: int,
) -> str:
    parts = ["The issuer recorded approval for this snapshot."]
    if not archive_included:
        parts.append("Report-only delivery; archive not included.")
    elif archive_redacted:
        parts.append(f"Redacted archive included (media_policy={media_policy}).")
    else:
        parts.append(f"Unredacted archive included (media_policy={media_policy}).")
    if audit_event_count == 0:
        parts.append("No audit events supplied.")
    if not roe_attached:
        parts.append("Authorization document absent.")
    if excluded_conflict_count:
        parts.append(f"{excluded_conflict_count} excluded disagreement(s).")
    if legacy_assessment_count:
        parts.append(f"{legacy_assessment_count} legacy-assessed claim(s).")
    if metadata_only_count:
        parts.append(f"{metadata_only_count} metadata-only artifact(s).")
    if truncated_count:
        parts.append(f"{truncated_count} truncated artifact(s).")
    return " ".join(parts)[:500]


@_locked_review
def prepare_delivery(
    inv_root: Path,
    target_id: str,
    *,
    out_dir: Path | str | None = None,
    fmt: str = "md",
    audience: ReceiptAudience = "client_redacted",
    report_redact_pii: bool = True,
    include_archive: bool = False,
    archive_redact_pii: bool = True,
    keep_stripped_media: bool = False,
    expected_snapshot_fingerprint: Optional[str] = None,
    expected_revision: Optional[int] = None,
    strict: bool = True,
    sign_key: bytes | str | Path | None = None,
    signer_key_id: Optional[str] = None,
    trusted_pubkey: bytes | str | Path | Iterable[Any] | None = None,
    roe_trusted_pubkeys: Any = None,
    branding: Any = None,
    license_path: Optional[str] = None,
    license_pubkey: Optional[str] = None,
) -> dict[str, Any]:
    """Freeze one revision and produce opaque-named deliverables + optional signed receipt."""
    case_dir = _safe_case_dir(inv_root, target_id)

    delivery_id = generate_delivery_id()
    profile = RedactionProfile(
        report_redact_pii=bool(report_redact_pii),
        include_archive=bool(include_archive),
        archive_redact_pii=bool(archive_redact_pii),
        keep_stripped_media=bool(keep_stripped_media),
    )

    frozen = _freeze_case_for_delivery(
        inv_root,
        target_id,
        fmt=fmt,
        expected_snapshot_fingerprint=expected_snapshot_fingerprint,
        audience=audience,
        redaction_profile=profile,
        strict=strict,
        sign_key=sign_key,
        signer_key_id=signer_key_id,
        branding=branding,
        license_path=license_path,
        license_pubkey=license_pubkey,
        trusted_pubkey=trusted_pubkey,
        roe_trusted_pubkeys=roe_trusted_pubkeys,
        delivery_id=delivery_id,
        opaque_filenames=True,
    )

    snap = frozen["snapshot"]
    report_info = frozen["report"]
    report_bytes = bytes(report_info["content_bytes"])
    report_meta = next(f for f in frozen["delivery"]["files"] if f["role"] == "report")
    report_filename = report_meta["filename"]
    report_media_type = _media_type_for_report(report_info["format"], report_info.get("media_type", ""))

    archive_bytes: Optional[bytes] = frozen.get("archive_bytes")
    archive_meta = next((f for f in frozen["delivery"]["files"] if f["role"] == "archive"), None)
    artifact_bytes_map: dict[str, bytes] = {report_filename: report_bytes}
    deliverables: list[dict[str, Any]] = [{
        "role": "report",
        "filename": report_filename,
        "format": report_info["format"],
        "media_type": report_media_type,
        "bytes": len(report_bytes),
        "sha256": _sha256_bytes(report_bytes),
        "content_bytes": report_bytes,
    }]

    if include_archive and archive_bytes is not None and archive_meta is not None:
        artifact_bytes_map[archive_meta["filename"]] = archive_bytes
        deliverables.append({
            "role": "archive",
            "filename": archive_meta["filename"],
            "format": "osintcase.zip",
            "media_type": "application/zip",
            "bytes": len(archive_bytes),
            "sha256": _sha256_bytes(archive_bytes),
            "content_bytes": archive_bytes,
        })

    if not include_archive:
        eff_archive_redacted = False
        media_policy: MediaPolicy = "omitted"
    elif not archive_redact_pii:
        eff_archive_redacted = False
        media_policy = "original"
    elif keep_stripped_media:
        eff_archive_redacted = True
        media_policy = "stripped"
    else:
        eff_archive_redacted = True
        media_policy = "omitted"

    receipt_issued = sign_key is not None
    receipt_dict: Optional[dict[str, Any]] = None
    receipt_json_bytes: Optional[bytes] = None
    signature_b64: Optional[str] = None
    verification_dict: Optional[dict[str, Any]] = None
    trust_status: str = "unsigned"
    out_signer_key_id = ""
    receipt_filename: Optional[str] = None
    sig_filename: Optional[str] = None

    staged = ReviewSnapshot.model_validate(snap)
    if receipt_issued:
        _check_release(case_dir, staged, strict=True)
        priv = load_private_key(sign_key)
        pub_b64 = public_key_b64_from_private(priv)
        emb_kid = key_fingerprint(pub_b64)
        if signer_key_id and str(signer_key_id).strip() != emb_kid:
            raise ValueError(
                f"signer_key_id {signer_key_id!r} does not match signing key fingerprint {emb_kid!r}"
            )
        out_signer_key_id = emb_kid

        bundle_ver = (frozen["delivery"].get("verification_result") or {}).get("bundle_verification") or {}
        audit_event_count = int(bundle_ver.get("chain_event_count") or 0) if include_archive else 0
        roe_attached = bool(bundle_ver.get("roe_present", False)) if include_archive else False
        meta_only_count = int(frozen.get("metadata_only_artifact_count") or 0)
        truncated_count = int(frozen.get("truncated_artifact_count") or 0)
        excluded_conflict_count = int(frozen.get("excluded_conflict_count") or 0)
        legacy_assessment_count = int(frozen.get("legacy_assessment_count") or 0)
        original_evidence_included = bool(
            include_archive
            and (not eff_archive_redacted)
            and media_policy == "original"
            and meta_only_count == 0
            and truncated_count == 0
        )

        file_entries = sorted(
            [
                ReceiptFileEntry(
                    role=item["role"],
                    filename=item["filename"],
                    format=item["format"],
                    bytes=item["bytes"],
                    sha256=item["sha256"],
                    media_type=item["media_type"],
                )
                for item in deliverables
            ],
            key=lambda fe: (fe.role, fe.filename),
        )
        receipt_snapshot_fingerprint = (
            hashlib.sha256(
                f"redacted-snapshot:{delivery_id}:{secrets.token_hex(16)}:{snap['snapshot_fingerprint']}".encode(
                    "utf-8"
                )
            ).hexdigest()
            if (bool(report_redact_pii) or eff_archive_redacted)
            else snap["snapshot_fingerprint"]
        )
        receipt = DeliveryReceipt(
            delivery_id=delivery_id,
            snapshot_fingerprint=receipt_snapshot_fingerprint,
            issued_at_utc=frozen["delivery"].get("issued_at") or utc_now(),
            assessment_policy_version=snap.get("assessment_policy_version") or ASSESSMENT_POLICY_VERSION,
            privacy_policy=PrivacyPolicy(
                audience=audience,
                report_redacted=bool(report_redact_pii),
                archive_included=bool(include_archive),
                archive_redacted=eff_archive_redacted,
                media_policy=media_policy,
            ),
            limitations=ReceiptLimitations(
                excluded_conflict_count=excluded_conflict_count,
                legacy_assessment_count=legacy_assessment_count,
                metadata_only_artifact_count=meta_only_count,
                truncated_artifact_count=truncated_count,
                audit_event_count=audit_event_count,
                roe_attached=roe_attached,
                original_evidence_included=original_evidence_included,
                note=_limitation_note(
                    archive_included=bool(include_archive),
                    archive_redacted=eff_archive_redacted,
                    media_policy=media_policy,
                    metadata_only_count=meta_only_count,
                    truncated_count=truncated_count,
                    audit_event_count=audit_event_count,
                    roe_attached=roe_attached,
                    excluded_conflict_count=excluded_conflict_count,
                    legacy_assessment_count=legacy_assessment_count,
                ),
            ),
            files=file_entries,
            signer_key_id=out_signer_key_id,
            public_key_b64=pub_b64,
        )
        receipt_dict = receipt.to_payload_dict()
        receipt_json_bytes = _format_receipt_pretty_json(receipt_dict)
        signature_b64 = sign_bytes(canonical_json_bytes(receipt_dict), priv)
        receipt_filename = f"{delivery_id}.receipt.json"
        sig_filename = f"{delivery_id}.receipt.sig"
        sig_bytes = (signature_b64 + "\n").encode("ascii")

        verify_map = dict(artifact_bytes_map)
        verify_map[receipt_filename] = receipt_json_bytes
        verify_map[sig_filename] = sig_bytes
        vrep = verify_delivery_files(
            verify_map,
            trusted_pubkey=trusted_pubkey,
            roe_trusted_pubkeys=roe_trusted_pubkeys,
        )
        verification_dict = vrep.model_dump(mode="json")
        trust_status = vrep.overall_status

    _check_release(case_dir, staged, strict=strict)
    written_paths: list[str] = []
    if out_dir is not None:
        dest = Path(out_dir).expanduser().resolve()
        dest.mkdir(parents=True, exist_ok=True)
        for fname, data in artifact_bytes_map.items():
            out_file = dest / fname
            _atomic_write_bytes(out_file, data)
            written_paths.append(str(out_file))
        if receipt_issued and receipt_filename and sig_filename and receipt_json_bytes is not None and signature_b64 is not None:
            r_out = dest / receipt_filename
            s_out = dest / sig_filename
            _atomic_write_bytes(r_out, receipt_json_bytes)
            _atomic_write_bytes(s_out, (signature_b64 + "\n").encode("ascii"))
            written_paths.append(str(r_out))
            written_paths.append(str(s_out))

    if receipt_issued:
        _write_latest_receipt_ref(
            case_dir,
            {
                "delivery_id": delivery_id,
                "snapshot_fingerprint": snap["snapshot_fingerprint"],
                "issued_at_utc": receipt.issued_at_utc,
                "receipt_version": receipt.receipt_version,
                "signer_key_id": out_signer_key_id,
                "overall_status": vrep.overall_status,
                "archive_included": bool(include_archive),
                "report_format": report_info["format"],
                "receipt_filename": receipt_filename,
                "signature_filename": sig_filename,
            },
        )

    return {
        "status": "complete",
        "delivery_id": delivery_id,
        "draft": not strict,
        "delivery_status": "approved" if strict else "draft",
        "receipt_issued": receipt_issued,
        "trust_status": trust_status,
        "signer_key_id": out_signer_key_id,
        "snapshot": snap,
        "files": deliverables,
        "receipt": receipt_dict,
        "receipt_filename": receipt_filename,
        "receipt_json": receipt_json_bytes.decode("utf-8") if receipt_json_bytes is not None else None,
        "signature_filename": sig_filename,
        "signature_b64": signature_b64,
        "verification": verification_dict,
        "written_paths": written_paths,
        "limitation_statement": LIMITATION_STATEMENT,
    }


def inspect_latest_receipt_ref(
    case_dir: Path,
    *,
    current_snapshot_fingerprint: Optional[str] = None,
) -> tuple[Optional[dict[str, Any]], LatestReceiptRefStatus, Optional[str]]:
    """Inspect non-identifying ``latest_receipt_ref.json`` with explicit status.

    Returns ``(ref, status, warning)`` where ``status`` is one of
    ``absent | current | stale | corrupt``. Never mutates the DB or files.
    """
    path = case_dir / LATEST_RECEIPT_REF_FILENAME
    if not path.exists() and not path.is_symlink():
        return None, "absent", None
    if path.is_symlink() or not path.is_file():
        return (
            None,
            "corrupt",
            "invalid_latest_receipt_ref: latest_receipt_ref.json is not a regular file",
        )
    try:
        raw = json.loads(path.read_text(encoding="utf-8"))
        if not isinstance(raw, dict):
            raise ValueError("root must be a JSON object")
        did = str(raw.get("delivery_id") or "")
        if not _DELIVERY_ID_RE.fullmatch(did):
            raise ValueError("invalid delivery_id")
        snap_fp = str(raw.get("snapshot_fingerprint") or "")
        if not _SHA256_HEX_RE.fullmatch(snap_fp):
            raise ValueError("invalid snapshot_fingerprint")
    except OSError as exc:
        return (
            None,
            "corrupt",
            f"invalid_latest_receipt_ref: unreadable file ({type(exc).__name__})",
        )
    except (UnicodeDecodeError, ValueError, TypeError) as exc:
        return None, "corrupt", f"invalid_latest_receipt_ref: {exc}"

    ref: dict[str, Any] = {
        "delivery_id": did,
        "snapshot_fingerprint": snap_fp,
        "issued_at_utc": str(raw.get("issued_at_utc") or ""),
        "receipt_version": str(raw.get("receipt_version") or ""),
        "signer_key_id": str(raw.get("signer_key_id") or ""),
        "overall_status": str(raw.get("overall_status") or ""),
        "archive_included": bool(raw.get("archive_included", False)),
        "report_format": str(raw.get("report_format") or ""),
    }
    if current_snapshot_fingerprint is not None:
        matches = snap_fp == current_snapshot_fingerprint
        ref["matches_live_snapshot"] = matches
        ref["status"] = "current" if matches else "stale"
        if matches:
            return ref, "current", None
        return (
            ref,
            "stale",
            "latest_receipt_ref_snapshot_mismatch: latest receipt refers to a different snapshot than the current case state",
        )
    ref["matches_live_snapshot"] = None
    ref["status"] = "stale"
    return (
        ref,
        "stale",
        "latest_receipt_ref_unverified: current case snapshot unavailable for comparison",
    )


def load_latest_receipt_ref(
    case_dir: Path,
    *,
    current_snapshot_fingerprint: Optional[str] = None,
) -> Optional[dict[str, Any]]:
    """Read non-identifying ``latest_receipt_ref.json`` safely (never mutates DB)."""
    ref, _, _ = inspect_latest_receipt_ref(
        case_dir,
        current_snapshot_fingerprint=current_snapshot_fingerprint,
    )
    return ref


__all__ = [
    "DELIVERY_RECEIPT_FORMAT",
    "DELIVERY_RECEIPT_VERSION",
    "SUPPORTED_RECEIPT_VERSIONS",
    "LATEST_RECEIPT_REF_FILENAME",
    "LatestReceiptRefStatus",
    "LIMITATION_STATEMENT",
    "NOTICE_NO_AUDIT_EVENTS",
    "NOTICE_NO_AUTH_DOCUMENT",
    "NOTICE_ORIGINAL_EVIDENCE_UNAVAILABLE",
    "PrivacyPolicy",
    "ReceiptLimitations",
    "ReceiptFileEntry",
    "DeliveryReceipt",
    "ArchiveVerificationResult",
    "ReportVerificationResult",
    "DeliveryVerificationReport",
    "generate_delivery_id",
    "parse_receipt_json_strict",
    "verify_delivery_package",
    "verify_delivery_files",
    "prepare_delivery",
    "inspect_latest_receipt_ref",
    "load_latest_receipt_ref",
]
