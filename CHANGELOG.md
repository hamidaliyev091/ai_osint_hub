# Changelog

All notable changes to **AI OSINT Hub** are documented in this file.

## [3.0.1] - 2026-12-29

Patch release hardening best-effort PII redaction and clarifying per-export blinded digest references in redacted reports. All serialized format invariants remain unchanged: `SCHEMA_VERSION = "2.0.0"`, `DOSSIER_VERSION = "2.0.0"`, `BUNDLE_FORMAT_VERSION = "2.0.0"`, `PROOFPACK_FORMAT_VERSION = "3.0.0"`, `ASSESSMENT_POLICY_VERSION = "2.0.0"`, and `DELIVERY_RECEIPT_VERSION = "1.0.0"`.

### Fixed

- **Redacted Digest Reference Labels (`hub/reporting.py`, `ee/reporting/`):** Relabeled per-export blinded digests in human-readable redacted reports as `sha256 (redacted per-export reference)` and `phash (redacted per-export reference)` while keeping unredacted labels, JSON dossier keys, hash-oracle unlinkability, and Delivery Receipt `v1.0.0` verification contracts unchanged.
- **Known `PERSON` Name Parts, Agglutinative/Possessive Suffixes & Defanged Domain Remnants (`hub/privacy.py`):** Expanded known `PERSON` redaction targets to scrub eligible standalone name parts (length `>= 4`, guarded by a conservative stopword/honorific set) with Unicode-aware possessive/agglutinative suffixes across reports, reviewer free-text (`exclusion_reason`, `rationale`, notes), and redacted SQLite archives, and scrubbed defanged personal domain tails (e.g., `(dot)dev`, `[dot]dev`, `[.]dev`) without over-redacting unrelated prose.
- **Dotted Local & International Phone Redaction with IPv4 Guard (`hub/privacy.py`):** Extended phone redaction to cover dotted local (`050.123.45.67`, `050.123.4567`, `0XXX.XXX.XX.XX`) and international (`+CC.XX.XXX.XX.XX`, `+CC.XX.XXX.XXXX`) formats while explicitly preserving canonical IPv4 addresses (`192.168.10.20`, `10.0.0.1`, `127.0.0.1`, `172.16.254.1`, `8.8.8.8`, `203.0.113.42`).

---

## [3.0.0] - 2026-12-28

First public `v3.0.0` Open-Core release (`Apache-2.0` `hub/` core + commercial `ee/` overlay). All serialized format invariants are preserved: `SCHEMA_VERSION = "2.0.0"`, `DOSSIER_VERSION = "2.0.0"`, `BUNDLE_FORMAT_VERSION = "2.0.0"`, `PROOFPACK_FORMAT_VERSION = "3.0.0"`, `ASSESSMENT_POLICY_VERSION = "2.0.0"`, and `DELIVERY_RECEIPT_VERSION = "1.0.0"`.

### Highlights

- **Source Independence & Policy v2.0.0:** Canonical upstream aliasing (`crt`/`crt.sh`, `otx`/`alienvault`, etc.) and aggregator guards (`bbot`, `theharvester`, `subfinder`, `amass`) prevent duplicated mirrors or unattributed aggregator hits from inflating claims to `CORROBORATED`. BBOT module lineage is preserved through ingest and case projection.
- **Human Disagreement Review & Frozen Approval Snapshots:** Contradictory functional claims remain `CONTRADICTED` until an operator explicitly resolves or excludes them in `review_decisions.json`. Deterministic `snapshot_fingerprint` approvals bind entities, claims, artifacts, dispositions, audience, and redaction flags behind cross-platform file-locked sidecars (`hub/security/file_lock.py`).
- **Offline Ed25519 Delivery Receipts (`v1.0.0`):** Approval-gated detached receipts sign exact byte sizes and SHA-256 digests under opaque `dlv_<16hex>` filenames with zero-DB, zero-`ee/` offline verification (`verify-delivery`), surfacing verified signed approval notes in CLI output.
- **Per-Export Salted Redaction & Scrubbed Archives:** Redacted exports remap all exported entity/record IDs (`claim`, `con`, `hyp`, `art`, `find`, `ins`, `obj`, `paudit`, `vis`, `vcorr`, `piv`, `entity_id`) and blind pre-redaction digests and `snapshot_fingerprint` across reports, SQLite archives, and audit re-chaining, while scrubbing initial/honorific names, spaced local phones, percent-encoded emails, profile URLs, EXIF identity keys, and reviewer free text. Automated PII redaction is **best-effort and requires human review before external release**.
- **Workbench UI Redesign, Security Hardening & OSS-Only Parity:** Refreshed Workbench inbox/review/delivery flows with strict CSP and offline Playwright checks, hardened SQLite import/SSRF validation (rejecting non-canonical shorthand/hex/decimal IPv4 literals), adopted IDNA 2008 (`idna>=3.0`, `uts46=True, transitional=False`) so `straße.de` and `strasse.de` remain distinct, and verified OSS-only contributor test parity with zero top-level `ee` imports in `hub/`.

---

## [3.0.0a4] — 2026-12-27 (Private Candidate)

Private candidate release consolidating external scanner ingestion (`hub/ingest/`), live-fire QA pass 4 (`LF-20`–`LF-28`), and Cards 01–08 epistemic, review, and security hardening while preserving all serialized schema/bundle/dossier constants (`SCHEMA_VERSION = "2.0.0"`, `DOSSIER_VERSION = "2.0.0"`, `BUNDLE_FORMAT_VERSION = "2.0.0"`, `PROOFPACK_FORMAT_VERSION = "3.0.0"`).

### Added

- **External Scanner Ingestion & Case Bridge (`hub/ingest/`, `hub/api/engagements.py`, `hub/api/cases.py`):** Added content-first sniffer (`sniff.py`), zero-dependency streaming `pyexpat` Nmap XML parser (`nmap_parser.py`), BOM-aware depth-guarded JSONL/array streamer (`json_stream.py`), Nuclei v3 & BBOT 2.x/3.0 parsers (`nuclei_parser.py`, `bbot_parser.py`), ingest-time secret redactor (`redact.py`), CPE 2.2→2.3 normalizer (`normalize.py`), default-deny `ScopeGate` (`scope.py`), 3-tier deduplication (`dedup.py`), case-linked SQLite WAL `EngagementStore` (`$AI_OSINT_HUB_HOME/investigations/engagements.sqlite3`), `case_bridge.py` projection with 10-rule correlation trigger & redacted raw artifact custody, SARIF/Markdown/Ghostwriter exporters (`exporters.py`), `POST /api/investigations/{target_id}/ingest`, `/api/v1/engagements/*`, `ingest` CLI subcommands, and Workbench `#scan-import-panel` (supporting 0-byte `.jsonl`/`.ndjson` runs with `#scan-import-scanner` hint).
- **Epistemic Eligibility Policy v2.0.0 (`Card 04`, `hub/erkg/confidence.py`, `hub/erkg/store.py`, `hub/reporting.py`, `hub/service.py`):** Separated support eligibility from numerical scoring (`ASSESSMENT_POLICY_VERSION = "2.0.0"`). Corroboration now requires `>= 2` qualifying independent non-seed collectors with documented or `registry_default` reliability `>= 0.40` (known directness) and `>= 1` direct origin `>= 0.60` or `>= 2` indirect origins `>= 0.80`; `all_direct` evaluates every collector origin (including non-qualifying) so indirect evidence cannot be dropped to manufacture `CONFIRMED`. Legacy stored claim rows remain unmutated on read and are surfaced with `legacy_assessment=True` / `stored_policy_version="legacy/unknown"`.
- **Cross-Surface Packaging & Isolated Wheel CI:** Added cross-surface version consistency checks across `pyproject.toml`, `hub.__version__`, `ee.EE_VERSION`, `hub/mcp_server.py`, `scripts/launch.ps1`, and `scripts/launch.sh`, plus an isolated clean-wheel installation step in `.github/workflows/ci.yml`.

### Fixed

- **Live-Fire Pass 4 (`LF-20`–`LF-28`):** Resolved EE DOCX/PDF Section 4 claim-object rendering and PDF wrapping (`LF-20`), added `dnspython` fallback and 1024-char TXT/SPF/DMARC parsing in `dns_lookup` (`LF-21`), extracted X.509 key bits/`sig_algorithm`/SHA-256 fingerprint and expiry vulnerability records in `tls_cert` (`LF-22`), surfaced `https_fallback` TLS warnings in `http_headers` (`LF-23`), accepted 0-byte `.jsonl`/`.ndjson` scan imports and reset import state on case switch (`LF-24`), aligned `default_ledger_path()` to `investigations/engagements.sqlite3` (`LF-25`), allowed explicit operator `step --action` overrides past `objectives_met` while isolating registrar/CA orgs (`LF-26`), fixed `normalize_organization` parenthetical stripping and compact sidebar spacing (`LF-27`), and isolated `AI_OSINT_HUB_HOME` in `locator.py` plus lazy `hub.web:app` initialization (`LF-28`).
- **Deterministic Demo Artifacts & Origin Lineage (`Cards 01–02`):** Preserved exact cross-platform demo artifact byte identity (`hub/demo.py`) and unified canonical OTX upstream origin aliases (`otx` / `alienvault` / `alienvault_otx` -> `upstream:otx.alienvault.com`).
- **Offline Synthetic Demo Review, Scoped Counts & Honest Downloads (`Card 06/07`, `hub/reporting.py`, `hub/service.py`, `hub/static/workbench/`):** Kept synthetic demo review offline, separated stored/reportable/open-conflict counts cleanly, and clarified unsigned archive downloads in the Workbench UI (`Export unsigned archive`).
- **Security Hardening (`Card 08`, `hub/api/deps.py`, `ee/licensing.py`, `hub/ingest/{scope,case_bridge}.py`):** Enforced exact HTTP Host allowlist (`localhost`, `127.0.0.1`, `[::1]`, plus explicit `AI_OSINT_HUB_ALLOWED_HOSTS`, rejecting duplicate/malformed `Host` headers), pinned the bundled EE vendor Ed25519 verification key at production entry points (removed `AI_OSINT_HUB_EE_PUBLIC_KEY` env override), required an explicit domain allow rule in `ScopeGate.is_hostname_permitted()` before projecting ancillary imported hostnames, and enforced byte-level validation before acknowledging case import replays.
- **Responsive Workbench Layout & Launcher/Doc Accuracy:** Collapsed viewport rails cleanly for half-screen auto-fit layouts, updated launcher Python version gates (`scripts/launch.ps1`, `scripts/launch.sh`) from 3.10 to **3.11+**, corrected vault docs from Fernet/PBKDF2 to **AES-256-GCM v2 envelope encryption** (`hub/security/vault.py`, legacy v1 compatible), and added the README Interface Capability Matrix and MCP tool reconciliation.

### Changed

- **Release Metadata:** Bumped active version strings (`pyproject.toml`, `hub/__init__.py`, `ee/__init__.py`, `hub/mcp_server.py`, `scripts/launch.{ps1,sh}`, and docs) to `3.0.0a4` (`SCHEMA_VERSION = "2.0.0"`, `DOSSIER_VERSION = "2.0.0"`, `BUNDLE_FORMAT_VERSION = "2.0.0"`, and `PROOFPACK_FORMAT_VERSION = "3.0.0"` unchanged).

---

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
