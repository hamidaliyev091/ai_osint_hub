"""Enterprise Edition white-label branding validation & structured deliverable extraction."""

from __future__ import annotations

import base64
import binascii
import copy
import io
import json
import re
from pathlib import Path
from typing import Any, Literal, Optional

import yaml
from PIL import Image, ImageOps, UnidentifiedImageError
from pydantic import BaseModel, ConfigDict, Field, field_validator

MAX_LOGO_BYTES = 2 * 1024 * 1024
_MAX_LOGO_PIXELS = 16_000_000
_ALLOWED_PIL_LOGO_FORMATS = frozenset({"PNG", "JPEG"})
_HEX_COLOR_RE = re.compile(r"^#[0-9A-Fa-f]{6}$")
_XML_PREFIX_RE = re.compile(rb"^\s*(?:<\?xml|<!doctype|<svg|<html)\b", re.IGNORECASE)

TLPLabel = Literal[
    "TLP:CLEAR",
    "TLP:GREEN",
    "TLP:AMBER",
    "TLP:AMBER+STRICT",
    "TLP:RED",
]

TLP_COLORS: dict[str, str] = {
    "TLP:CLEAR": "#475569",
    "TLP:GREEN": "#15803D",
    "TLP:AMBER": "#B45309",
    "TLP:AMBER+STRICT": "#C2410C",
    "TLP:RED": "#B91C1C",
}

__all__ = [
    "MAX_LOGO_BYTES",
    "TLPLabel",
    "TLP_COLORS",
    "BrandingConfig",
    "validate_logo_bytes",
    "resolve_logo_png",
    "load_branding",
    "extract_deliverable_sections",
]


class BrandingConfig(BaseModel):
    """Consultancy branding & engagement attribution metadata for PDF/DOCX exports."""

    model_config = ConfigDict(extra="forbid")

    agency_name: str = Field(default="Independent Security Advisory", min_length=1, max_length=120)
    client_name: str = Field(default="Confidential Client", min_length=1, max_length=120)
    assessor_name: str = Field(default="Authorized Assessment Team", min_length=1, max_length=120)
    engagement_id: str = Field(default="", max_length=100)
    sow_reference: str = Field(default="", max_length=120)
    report_title: str = Field(
        default="External Reconnaissance & Attack-Surface Dossier",
        min_length=1,
        max_length=180,
    )
    tlp: TLPLabel = "TLP:AMBER"
    confidentiality_footer: str = Field(
        default="CONFIDENTIAL — Prepared exclusively for the designated recipient under signed RoE",
        min_length=1,
        max_length=220,
    )
    primary_color: str = "#1E293B"
    accent_color: str = "#B45309"
    logo_path: Optional[str] = None
    logo_base64: Optional[str] = None

    @field_validator("primary_color", "accent_color", mode="before")
    @classmethod
    def _validate_hex_color(cls, value: Any) -> str:
        text = str(value or "").strip()
        if not _HEX_COLOR_RE.match(text):
            raise ValueError(f"Expected 6-digit hex color (#RRGGBB), got {value!r}")
        return text.upper()


def validate_logo_bytes(raw: bytes) -> tuple[bytes, str, tuple[int, int]]:
    """Validate and re-encode a logo image cleanly as stripped PNG bytes.

    Explicitly blocks SVG/XML payloads, oversized images, and malformed data.
    """
    if not isinstance(raw, (bytes, bytearray)) or not raw:
        raise ValueError("Logo image payload is empty")
    raw_bytes = bytes(raw)
    if len(raw_bytes) > MAX_LOGO_BYTES:
        raise ValueError(f"Logo image exceeds {MAX_LOGO_BYTES} byte cap ({len(raw_bytes)} bytes)")
    if _XML_PREFIX_RE.search(raw_bytes[:512]) or b"<svg" in raw_bytes[:2048].lower():
        raise ValueError("SVG/XML logos are forbidden; supply PNG or JPEG only")

    try:
        with Image.open(io.BytesIO(raw_bytes)) as img_verify:
            fmt = (img_verify.format or "").upper()
            width, height = img_verify.size
            if fmt not in _ALLOWED_PIL_LOGO_FORMATS:
                raise ValueError(f"Unsupported logo image format {fmt!r}; expected PNG or JPEG")
            if width <= 0 or height <= 0 or (width * height) > _MAX_LOGO_PIXELS:
                raise ValueError(f"Logo dimensions out of bounds: {width}x{height}")
            img_verify.verify()

        with Image.open(io.BytesIO(raw_bytes)) as img:
            normalized = ImageOps.exif_transpose(img)
            if normalized.mode not in {"RGB", "RGBA"}:
                normalized = normalized.convert("RGBA" if "A" in normalized.getbands() else "RGB")
            out = io.BytesIO()
            normalized.save(out, format="PNG", optimize=True)
            return out.getvalue(), "PNG", (int(normalized.width), int(normalized.height))
    except UnidentifiedImageError as exc:
        raise ValueError(f"Unrecognized or corrupt logo image: {exc}") from exc


def resolve_logo_png(
    branding: BrandingConfig,
    *,
    base_dir: Optional[Path] = None,
) -> Optional[tuple[bytes, tuple[int, int]]]:
    """Decode & Pillow-validate branding logo bytes if ``logo_base64`` or ``logo_path`` is set."""
    if branding.logo_base64:
        text = branding.logo_base64.strip()
        if text.lower().startswith("data:") and "," in text:
            text = text.split(",", 1)[1]
        try:
            raw = base64.b64decode(text, validate=True)
        except (ValueError, binascii.Error) as exc:
            raise ValueError(f"Invalid logo_base64 encoding: {exc}") from exc
        clean_png, _fmt, dims = validate_logo_bytes(raw)
        return clean_png, dims

    if branding.logo_path:
        path = Path(branding.logo_path).expanduser()
        if not path.is_absolute() and base_dir is not None:
            candidate = (base_dir / path).resolve()
            if candidate.is_file():
                path = candidate
        if not path.is_file():
            raise FileNotFoundError(f"Branding logo file not found: {path}")
        if path.stat().st_size > MAX_LOGO_BYTES:
            raise ValueError(f"Branding logo file exceeds {MAX_LOGO_BYTES} byte limit: {path}")
        clean_png, _fmt, dims = validate_logo_bytes(path.read_bytes())
        return clean_png, dims

    return None


def load_branding(
    source: Optional[BrandingConfig | dict[str, Any] | str | Path] = None,
) -> BrandingConfig:
    """Load and validate a ``BrandingConfig`` from object, dict, YAML/JSON text, or file path."""
    if source is None:
        return BrandingConfig()
    if isinstance(source, BrandingConfig):
        resolve_logo_png(source)
        return source
    if isinstance(source, dict):
        cfg = BrandingConfig.model_validate(source)
        resolve_logo_png(cfg)
        return cfg

    base_dir: Optional[Path] = None
    if isinstance(source, Path):
        path = source.expanduser().resolve()
        if not path.is_file():
            raise FileNotFoundError(f"Branding config file not found: {path}")
        raw_text = path.read_text(encoding="utf-8")
        base_dir = path.parent
    else:
        text = str(source or "").strip()
        if not text:
            return BrandingConfig()
        if "\n" not in text and not text.startswith("{") and len(text) <= 512:
            path = Path(text).expanduser()
            if path.is_file():
                resolved = path.resolve()
                raw_text = resolved.read_text(encoding="utf-8")
                base_dir = resolved.parent
            elif any(sep in text for sep in ("/", "\\", ".yaml", ".yml", ".json")):
                raise FileNotFoundError(f"Branding config file not found: {path}")
            else:
                raw_text = text
        else:
            raw_text = text

    try:
        parsed = yaml.safe_load(raw_text)
    except yaml.YAMLError:
        parsed = json.loads(raw_text)
    if not isinstance(parsed, dict):
        raise ValueError("Branding config must deserialize to a key/value mapping")
    cfg = BrandingConfig.model_validate(parsed)
    if cfg.logo_path and base_dir is not None:
        raw_logo = Path(cfg.logo_path).expanduser()
        if not raw_logo.is_absolute():
            joined = (base_dir / raw_logo).resolve()
            if joined.is_file():
                cfg = cfg.model_copy(update={"logo_path": str(joined)})
    resolve_logo_png(cfg, base_dir=base_dir)
    return cfg


def _format_claim_object(obj: Any) -> str:
    """Format a dossier claim ``object`` payload cleanly for EE table rendering."""
    if isinstance(obj, dict):
        ent = obj.get("entity")
        if isinstance(ent, dict):
            etype = str(ent.get("type") or "").strip()
            evalue = str(ent.get("value") or "").strip()
            return f"{etype}:{evalue}" if etype else evalue
        if "literal" in obj:
            literal = obj.get("literal")
            if isinstance(literal, (list, dict)):
                return json.dumps(literal, ensure_ascii=False)
            return str(literal if literal is not None else "")
        if obj.get("value") is not None:
            return str(obj.get("value"))
        return str(obj.get("entity_id") or "")
    return str(obj if obj is not None else "")


def extract_deliverable_sections(
    dossier: dict[str, Any],
    branding: BrandingConfig,
    *,
    redact_pii: bool = False,
) -> dict[str, Any]:
    """Build normalized consultancy report data shared across PDF & DOCX renderers."""
    from hub.reporting import (
        _RedactedDossier,
        _display_predicate,
        is_visible_finding_claim,
        redact_dossier_pii,
    )

    if redact_pii and not isinstance(dossier, _RedactedDossier):
        clean = redact_dossier_pii(dossier)
    else:
        clean = copy.deepcopy(dossier)
    inv = clean.get("investigation") or {}
    summary = clean.get("summary") or {}
    is_redacted = bool(redact_pii or summary.get("redacted"))
    scope = inv.get("scope") or {}
    roe = scope.get("roe") if isinstance(scope.get("roe"), dict) else None
    findings = list(clean.get("correlated_findings") or [])
    vulns = list(clean.get("vulnerabilities") or [])
    entities = list(clean.get("entities") or [])
    contradictions = list(clean.get("contradictions") or [])
    gaps = clean.get("collection_gaps") or {}
    artifacts = list(clean.get("provenance_artifacts") or [])

    roe_summary: dict[str, Any] = {
        "attached": bool(roe),
        "roe_id": str((roe or {}).get("roe_id") or "UNATTESTED"),
        "client_name": str((roe or {}).get("client_name") or branding.client_name),
        "engagement_id": str(
            (roe or {}).get("engagement_id") or branding.engagement_id or inv.get("target_id") or ""
        ),
        "sow_reference_sha256": str((roe or {}).get("sow_reference_sha256") or branding.sow_reference or "n/a"),
        "signer_key_id": str((roe or {}).get("signer_key_id") or "n/a"),
        "approved_by": str((roe or {}).get("approved_by") or "n/a"),
        "valid_from": str((roe or {}).get("valid_from") or "n/a"),
        "valid_until": str((roe or {}).get("valid_until") or "n/a"),
        "profile": str(scope.get("profile") or "standard"),
        "profile_cap": str((roe or {}).get("profile_cap") or scope.get("profile") or "standard"),
        "allow_domains": ", ".join((roe or {}).get("allow_domains") or scope.get("allow_domains") or []) or "none",
    }

    sev_rank = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
    top_sev = "info"
    for item in findings:
        s = str(item.get("severity") or "info").lower()
        if sev_rank.get(s, 9) < sev_rank.get(top_sev, 9):
            top_sev = s
    max_risk = max((float(item.get("risk_score") or 0.0) for item in findings), default=0.0)

    claim_statuses = summary.get("claim_statuses") or {}
    scorecard = {
        "entity_count": int(summary.get("entity_count") or len(entities)),
        "claim_count": int(summary.get("claim_count") or 0),
        "confirmed_count": int(claim_statuses.get("CONFIRMED") or 0),
        "corroborated_count": int(claim_statuses.get("CORROBORATED") or 0),
        "single_source_count": int(claim_statuses.get("SINGLE_SOURCE_LEAD") or 0),
        "contradiction_count": int(summary.get("contradiction_count") or len(contradictions)),
        "correlated_finding_count": len(findings),
        "vulnerability_count": int(summary.get("vulnerability_count") or len(vulns)),
        "artifact_count": int(summary.get("artifact_count") or len(artifacts)),
        "highest_severity": top_sev.upper(),
        "max_risk_score": round(max_risk, 1),
    }

    # Merge attributes from vulnerability entities so CVE/CVSS/EPSS/KEV fields always populate.
    vuln_attrs_by_id: dict[str, dict[str, Any]] = {
        str(ent.get("entity_id")): dict(ent.get("attributes") or {})
        for ent in entities
        if ent.get("type") == "vulnerability"
    }
    cve_rows: list[dict[str, Any]] = []
    for v in vulns:
        attrs = vuln_attrs_by_id.get(str(v.get("entity_id")), {})
        kev_raw = str(attrs.get("cisa_kev") or "").lower() == "true"
        epss_raw = attrs.get("epss_score")
        cvss_raw = attrs.get("cvss_v3")
        cve_rows.append({
            "cve": str(attrs.get("cve") or v.get("value") or v.get("display_value") or "")[:64],
            "title": str(v.get("value") or v.get("display_value") or "")[:90],
            "severity": str(v.get("severity") or "info").upper(),
            "cvss_v3": str(cvss_raw) if cvss_raw is not None else "-",
            "epss_score": str(epss_raw) if epss_raw is not None else "-",
            "cisa_kev": "YES" if kev_raw else "no",
            "due_date": str(attrs.get("due_date") or "-")[:24],
            "targets": ", ".join((v.get("affected_targets") or [])[:3]) or str(v.get("matched_at") or "-")[:50],
            "artifacts": ", ".join((v.get("artifact_ids") or [])[:4]) or "n/a",
            "_sort_kev": 0 if kev_raw else 1,
            "_sort_epss": -(float(epss_raw) if epss_raw is not None and _is_float(epss_raw) else -1.0),
            "_sort_cvss": -(float(cvss_raw) if cvss_raw is not None and _is_float(cvss_raw) else -1.0),
            "_sort_sev": sev_rank.get(str(v.get("severity") or "info").lower(), 9),
        })
    cve_rows.sort(key=lambda r: (r["_sort_kev"], r["_sort_epss"], r["_sort_cvss"], r["_sort_sev"], r["cve"]))

    evidence_claims: list[dict[str, Any]] = []
    for ent in entities:
        for cl in ent.get("claims") or []:
            pred = str(cl.get("predicate") or "")
            if not is_visible_finding_claim(pred):
                continue
            aids = list(cl.get("artifact_ids") or [])
            if not aids and cl.get("status") != "HYPOTHESIS":
                continue
            obj = cl.get("object") or {}
            obj_val = _format_claim_object(obj)
            evidence_claims.append({
                "entity": f"[{ent.get('type', '?')}] {ent.get('value', '')}",
                "predicate": _display_predicate(pred, redacted=is_redacted),
                "object": obj_val,
                "status": str(cl.get("status") or ""),
                "confidence": round(float(cl.get("confidence") or 0.0), 2),
                "artifacts": ", ".join(aids[:4]) or "hypothesis",
            })

    return {
        "dossier": clean,
        "target_id": str(inv.get("target_id") or ""),
        "generated_at": str(clean.get("generated_at") or ""),
        "redacted": is_redacted,
        "delivery_status": (clean.get("summary") or {}).get("delivery_status"),
        "roe": roe_summary,
        "scorecard": scorecard,
        "findings": findings,
        "cve_rows": cve_rows,
        "evidence_claims": evidence_claims[:60],
        "contradictions": contradictions,
        "collection_gaps": gaps,
        "artifacts": artifacts,
    }


def _is_float(value: Any) -> bool:
    try:
        float(value)
        return True
    except (TypeError, ValueError):
        return False
