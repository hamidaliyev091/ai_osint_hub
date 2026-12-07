# AI OSINT Hub Enterprise Edition (`ee/`) Commercial License

Copyright 2026 hamidaliyev091. All Rights Reserved.

Files located under the `ee/` directory constitute proprietary Enterprise Edition
modules of AI OSINT Hub (including offline Ed25519 license validation and
white-label branded PDF/DOCX consultancy deliverable renderers).

1. **License Grant:** Production or commercial consultancy use of modules under
   `ee/` requires a valid, offline-signed Ed25519 EE license token issued by
   the Licensor (`AI_OSINT_HUB_EE_LICENSE` / `ee_license.json`).
2. **Core Open-Source Separation:** No module under `hub/` requires `ee/`. If `ee/`
   is absent or unlicensed, all core Apache-2.0 capabilities (`md`/`json`/`html`
   dossiers, ERKG, ProofPack signing & verification, scope & RoE enforcement, and
   YAML correlation) remain 100% functional.
3. **Restrictions:** You may not redistribute `ee/` source or container layers
   as part of a standalone competing product without prior written agreement,
   nor bypass signature checks in `ee/licensing.py`.
4. **No Phone-Home:** License validation in `ee/licensing.py` executes 100%
   offline with zero telemetry or external network calls.
