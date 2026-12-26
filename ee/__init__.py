"""AI OSINT Hub Enterprise Edition (ee/) commercial namespace.

Core `hub/` modules remain 100% Apache-2.0 and never require `ee/`.
When `ee/` is present and validly licensed, white-label PDF and DOCX
consultancy deliverables are unlocked via pluggable dispatch.
"""

from __future__ import annotations

from ee.licensing import (
    DEFAULT_EE_PUBLIC_KEY_B64,
    EE_FEATURES,
    LicenseError,
    LicensePayload,
    LicenseStatus,
    SignedLicense,
    current_license_status,
    require_feature,
    sign_license,
    verify_license,
)

EE_VERSION = "3.0.0a5.dev0"

__all__ = [
    "EE_VERSION",
    "DEFAULT_EE_PUBLIC_KEY_B64",
    "EE_FEATURES",
    "LicenseError",
    "LicensePayload",
    "LicenseStatus",
    "SignedLicense",
    "current_license_status",
    "require_feature",
    "sign_license",
    "verify_license",
]
