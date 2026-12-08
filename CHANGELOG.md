# Changelog

All notable changes to **AI OSINT Hub** are documented in this file.

## [3.0.0a3] — 2026-12-08

Live-fire hardening release incorporating all 19 friction fixes (`LF-01`–`LF-19`) validated against live target sweeps, Web Workbench, ProofPack v3 verification, and branded EE PDF/DOCX deliverables (`docs/live_fire_friction_log.md`).

### Fixed

- **Scope Enforcement & Pivot Budgeting (`LF-01`, `LF-04`, `LF-05`):** Enforced host allowlists across passive, direct, and active collectors with evidence-backed `resolved_domain_ips` plumbing, non-pivotable out-of-scope `registrable_parent` nodes, effective RoE allowlist/`roe_id` diagnostics, `SUBDOMAIN` host support with `dns_lookup`-first pivot ordering, and non-budget-consuming `SCOPE_BLOCKED` skips.
- **Web UI Bearer Auth & Workbench Polish (`LF-02`, `LF-08`, `LF-13`, `LF-14`):** Added Gruvbox Bearer token unlock modal (`sessionStorage`) with automatic `401` interception across REST, streaming SSE, authenticated images, and downloads; wired dynamic `hub.__version__`, `/favicon.ico`, and `Cache-Control: no-cache` headers; mapped `OPTIONAL_UNCONFIGURED` tools cleanly into `needs_key` so `ready + blocked + needs_key + missing == total`.
- **HTTP/IPv4 Resilience, Error Classification & Parser Dedup (`LF-10`, `LF-11`, `LF-19`):** Added `ErrorCode.NETWORK_ERROR` for transport/upstream HTTP failures (`fetch_safe`, `darkweb_ahmia` HTTP 504), IPv4-first multi-IP failover and automatic `https://` → `http://` fallback in `http_headers`/`favicon_hash`, and Shodan `Service` vs `Port` attribute deduplication.
- **Active-Tool Scope Guardrails, `ffuf_fuzz` Calibration & `repo_secrets` Scoping (`LF-15`, `LF-18`):** Required explicit scope boundaries (`ACTIVE_SCOPE_BOUNDARY_REQUIRED`) and added a `THIRD_PARTY_PLATFORM_HOSTS` denylist (`THIRD_PARTY_PLATFORM_BLOCKED`) for active web/network scanners; added `prepare_ffuf_url` normalization, `-ac` auto-calibration, and `WILDCARD_REPEAT_THRESHOLD = 8` soft-200 collapse; stored canonical `https://github.com/<owner>/<repo>` URLs and restricted `repo_secrets` to `EntityType.REPOSITORY` / verified Git repos.
- **Visual Deduplication & Person Disambiguation (`LF-16`, `LF-17`):** Deduplicated harvested visual assets across `visual_harvester.py`, `service.py`, `reporting.py`, and `analytics.py` to eliminate false self-match alerts while preserving genuine cross-platform matches; stopped auto-deriving generic first names as usernames when explicit handles/emails exist (`intake.py`) and prevented conflicting uncorroborated GitHub profiles from merging onto seed `PERSON` entities (`ingestion.py`).
- **Deliverables, CLI & ProofPack Polish (`LF-03`, `LF-06`, `LF-07`, `LF-08`, `LF-09`, `LF-12`, `LF-19`):** Filtered internal intake metadata and `IDENTIFIED_AS` consistently across Executive Summary counts and Markdown/HTML/EE PDF/DOCX findings; suppressed full body stdout dumps on `report --out`; defaulted early bundle verification failures to `chain_valid=False`; added OSS RoE attestation blocks and sequential dynamic section numbering (`1, 2, 3...`); refined EE DOCX table padding, zebra shading, and 32-char SHA-256 wrapping.

### Changed

- **Release Metadata:** Bumped package, CLI, API, MCP App, and EE version strings to `3.0.0a3` (`SCHEMA_VERSION = "2.0.0"`, `DOSSIER_VERSION = "2.0.0"`, and `BUNDLE_FORMAT_VERSION = "2.0.0"` unchanged).

---

## [3.0.0a2] — 2026-12-08

Supply-chain CI hardening and `master` alpha release promotion after full 8/8 cross-OS CI verification on `feat/v3.0-alpha`.

### Changed

- **CI Supply-Chain Pinning (`.github/workflows/ci.yml`):** Pinned all GitHub Actions (`checkout`, `setup-python`, `upload-artifact`, `setup-buildx-action`, `trivy-action` `v0.36.0`) to full 40-character immutable commit SHAs and enabled `cyclonedx-py environment --pyproject pyproject.toml`.
- **SAST & XML/Crypto Hygiene:** Resolved all Bandit `-ll` medium/high findings across `hub/` (`usedforsecurity=False` for Gravatar MD5 digests in `gravatar_lookup.py` and `visual_harvester.py`, explicit `https://` download validation in `provision.py`, `<!DOCTYPE`/`<!ENTITY` stripping before XML parsing in `nmap.py`, and documented allowlist SQL/SSRF annotations).
- **Release Metadata:** Bumped package, CLI, API, MCP App, and EE version strings to `3.0.0a2` (`SCHEMA_VERSION = "2.0.0"` and `BUNDLE_FORMAT_VERSION = "2.0.0"` unchanged).

---

## [3.0.0a1] — 2026-12-08

Consultancy pilot build transforming AI OSINT Hub into an Open-Core platform (`Apache-2.0` core + commercial `ee/` namespace) while keeping `SCHEMA_VERSION = "2.0.0"` and `BUNDLE_FORMAT_VERSION = "2.0.0"` backward-compatible.

### Added

- **Stage 1 — Trust, Lineage & Scope Hardening (`hub/erkg/confidence.py`, `hub/security/vault.py`, `hub/security/policy.py`, `hub/tools/builtin/_http.py`):**
  - Upstream-origin lineage deduplication (`canonical_upstream`) so mirrors of the same dataset never fabricate corroboration.
  - Pre-connect IP pinning (`_PinnedIPBackend`) closing DNS-rebinding TOCTOU in `fetch_safe`, `allow_cidrs`/`deny_cidrs`/`allow_asns`/`deny_urls` across REST/MCP/CLI, and encrypted secret vault at rest (`hub/security/vault.py`).
  - Pruned dead wrappers (`orchestrate.py`, `cooking.py`, `gobuster`, `sherlock`, `snscrape`) leaving a clean 33-tool base.
- **Stage 2 — Signed RoE Envelopes & ProofPack v3 (`hub/security/signing.py`, `hub/security/roe.py`, `hub/bundle.py`):**
  - Ed25519 signed `RoEEnvelope` with maintenance UTC windows, `profile_cap`, and server-pinned `AI_OSINT_HUB_ROE_TRUSTED_PUBKEY` enforcement (never overridden by REST/MCP callers).
  - PII-safe digest-only `policy_audit_log` hash chain and detached `manifest.sig` ProofPack verification (`verify-bundle` CLI, REST, MCP).
- **Stage 3 — 9 High-Signal Collectors, OPSEC Runtime & YAML Correlation (`hub/tools/builtin/`, `hub/correlation/`):**
  - Expanded registry to **42 tools**: added `subdomain_takeover`, `cloud_buckets`, `repo_secrets` (SHA-256 + masked preview only), `doc_metadata` (PDF/OOXML with 25 MiB decompression cap & XXE rejection), `cve_enrich` (NVD/EPSS/KEV), and 4 thin CTI feeds (`urlscan_lookup`, `greynoise_lookup`, `abuseipdb_lookup`, `otx_lookup`).
  - Added `proxy_url` (`http`/`https`/`socks5`/`socks5h` with zero local DNS leaks under `socks5h://`, `trust_env=False`, and `user:pass@` scrubbing), `ua_profile`, AIMD adaptive rate recovery in `hub/tools/cooldown.py`, unified per-host `target_max_rps`, and 10 deterministic YAML correlation rules (`hub/correlation/`).
- **Stage 4 — White-Label Deliverables, Open-Core Licensing & Split Packaging (`ee/`, `Dockerfile`, `Dockerfile.community-oss`):**
  - Switched core license to Apache-2.0 (`LICENSE`, `NOTICE`, `THIRD_PARTY_LICENSES.md`), added offline Ed25519 license validator (`ee/licensing.py`), white-label ReportLab PDF & native-styled editable `python-docx` DOCX renderers (`ee/reporting/`), `--redact-pii` dossier scrubbing (`redact_dossier_pii`), and pluggable CLI/REST dispatch (`POST /api/investigations/{target_id}/report/export`).
  - Split containers into zero-copyleft commercial targets (`core`, `recon`, `ee`) + opt-in standalone `Dockerfile.community-oss`, enforced `AI_OSINT_HUB_API_TOKEN` in `docker-compose.yml`, and added AST import-boundary, CycloneDX SBOM, Bandit, and container binary audits in `.github/workflows/ci.yml`.

---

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
