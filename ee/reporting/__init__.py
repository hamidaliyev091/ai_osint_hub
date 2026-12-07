"""Enterprise Edition white-label PDF & DOCX reporting dispatcher."""

from __future__ import annotations

from typing import Any, Optional

from ee.licensing import require_feature
from ee.reporting.branding import (
    BrandingConfig,
    load_branding,
    resolve_logo_png,
    validate_logo_bytes,
)

__all__ = [
    "BrandingConfig",
    "load_branding",
    "resolve_logo_png",
    "validate_logo_bytes",
    "render_pdf",
    "render_docx",
    "export_ee_report",
]


def __getattr__(name: str) -> Any:
    if name == "render_pdf":
        from ee.reporting.pdf import render_pdf

        return render_pdf
    if name == "render_docx":
        from ee.reporting.docx import render_docx

        return render_docx
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")


def export_ee_report(
    dossier: dict[str, Any],
    *,
    fmt: str,
    branding: Optional[BrandingConfig | dict[str, Any] | str] = None,
    redact_pii: bool = False,
    license_path: Optional[str] = None,
    public_key: Optional[str] = None,
) -> bytes:
    """Validate EE entitlement and render a white-label PDF or DOCX deliverable."""
    kind = str(fmt or "").strip().lower()
    if kind == "pdf":
        require_feature("white_label_pdf", license_path=license_path, public_key=public_key)
        from ee.reporting.pdf import render_pdf

        return render_pdf(dossier, branding=branding, redact_pii=redact_pii)
    if kind == "docx":
        require_feature("white_label_docx", license_path=license_path, public_key=public_key)
        from ee.reporting.docx import render_docx

        return render_docx(dossier, branding=branding, redact_pii=redact_pii)
    raise ValueError(f"Unsupported EE report format {fmt!r}; expected 'pdf' or 'docx'")
