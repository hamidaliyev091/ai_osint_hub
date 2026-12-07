# Changelog

All notable changes to **AI OSINT Hub** are documented in this file.

## [2.2.0] — 2026-12-07

Major architecture, Red Team capability depth, epistemic rigor, visual intelligence, and production security release while preserving the zero-LLM deterministic core and `2.0.0` DB/bundle schema compatibility.

### Added

- **Operational Profiles & 7-State Capability Availability (`hub/models.py`, `hub/security/policy.py`, `hub/tools/capabilities.py`, `hub/investigation/`):**
  - Explicit `OperationalProfile` (`PASSIVE`, `STANDARD` default, `DEEP`), `ImpactLevel`, and 7-state `AvailabilityReason`.
  - Expanded verified toolchain to **36 tools**: added passive `subfinder`, active `nuclei_scan` (`EntityType.VULNERABILITY` / `EdgeType.HAS_VULNERABILITY`), active `ffuf_fuzz` (with bundled `hub/static/wordlists/common_web.txt`), and consent-gated BYOK `reverse_image_search`; reclassified `amass` passive (`-passive`) and added Linux/macOS/Windows `go/bin` resolution in `hub/tools/locator.py`.
  - Upgraded `dns_lookup` with pure-Python DoH JSON (`MX`/`TXT`/`NS`/`SOA`/`CAA`/`CNAME`/`PTR`) + socket fallback, `tls_cert` with self-signed DER fallback (`verified=False`), `theharvester` to verified passive engines, and `sherlock`/`maigret` identity query-param/sub-path handle matching.
- **First-Class Image Intake & BYOK Reverse-Image Search (`hub/tools/visual_harvester.py`, `hub/tools/reverse_image.py`, `hub/erkg/analytics.py`, `hub/reporting.py`):**
  - End-to-end photo seeding (`investigate --image`, Web modal, REST, MCP) with EXIF/GPS/Artist extraction, sandboxed OCR clue extraction, `pHash`/`dHash`, CLIP cosine visual correlation (`correlate_visual_assets` with lead disclaimers), and consent-gated metadata-stripped SerpApi/TinEye search + public-URL analyst links.
  - Added Section 9 (*Security & Vulnerability Findings*), Section 10 (*Visual Forensics & Image Correlation*), and standalone HTML Content-Security-Policy meta header in `hub/reporting.py`.
- **Modular FastAPI Architecture, Auth/CSRF & Full Parity (`hub/api/`, `hub/static/workbench/`, `hub/cli.py`, `hub/mcp_server.py`, `hub/bundle.py`):**
  - Extracted frontend into `hub/static/workbench/{index.html,styles.css,app.js}` and split REST/SSE routers into `hub/api/{deps,cases,tools,visuals,ai,bundles}.py` with `/healthz`, Host/Origin CSRF checks, optional `AI_OSINT_HUB_API_TOKEN` Bearer auth, streaming upload caps, and non-loopback `serve`/`web` bind refusal.
  - Added case lifecycle parity (`cancel`, `delete`, `rename`, `resolve`), credential `delete`/`test` across CLI/REST/MCP/UI, and `keep_stripped_media` + `PERSON`/GPS redaction + Pillow import media validation in `hub/bundle.py`.

### Fixed

- Removed `SEED_SOURCE` (`"seed"`) from collector corroboration count in `hub/erkg/confidence.py`; gated premature objective stopping cleanly (`_objectives_stop_allowed`) and added `in_flight:` lease expiry reclaim and contradiction resolution in `hub/erkg/store.py`.
- Replaced regional hardcoded phone defaults and substring person matches with worldwide E.164 normalization (`default_region: Optional[str] = None`) and shared extractors (`hub/extractors.py`).
- Scoped `credentials._register_redaction()` so provider reloads preserve `ai_*` secrets, moved default `tool_home()` under `$AI_OSINT_HUB_HOME/toolhome/`, added SSRF guards to cloud AI base URLs & multi-hop redirects, and moved dead `_fallback_*` helpers out of `hub/web.py`.
- Bounded `subfinder` (`-timeout 15 -max-time 1`, `timeout_sec=75`) and preserved instant DNS/TLS domain priority ahead of passive enumerators.
- Removed obsolete tracking/presentation artifacts and added `DeprecationWarning` to `hub/orchestrate.py`.

---

## [2.1.0] — 2026-11-27

Recruiter-grade accuracy, visual forensics, simplified AI, and responsive 4-theme Workbench release (32 tools, `Overview` & `Visuals & Photos` tabs, `[local-ai]` `fastembed` ONNX support).

## [2.0.0] — 2026-11-27

Complete v2 architecture release: SQLite/WAL ERKG, mathematical pivot engine, 32-tool hardened runtime, Cytoscape Workbench, `.osintcase.zip` bundles, optional hybrid AI & Vision forensics, and universal MCP App support.
