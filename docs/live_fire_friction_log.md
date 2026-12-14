# v3.0.0-alpha.2 Live-Fire Friction Log (`scanme.nmap.org`)

- **Engagement Target:** `scanme.nmap.org` (single-host authorized subdomain target)
- **Host / Environment:** Windows 11 PowerShell 5.1, `v3.0.0a2`, signed Ed25519 RoE envelope, ProofPack v3 export/verification, Web Workbench with `AI_OSINT_HUB_API_TOKEN`, live BYOK keys, and Commercial EE branded PDF/DOCX deliverables.
- **Branch:** `fix/v3.0-live-fire-polish` (cut from `master`)

All 9 friction points observed during the first live-fire run have been logged below with root causes, fixes, and automated regression test coverage (`tests/test_v30_live_fire_polish.py`).

---

## P0 — Critical Real-World Bugs

### LF-01 — Parent-Domain RoE Scope Drift (`scanme.nmap.org` → `nmap.org`)
- **Symptom:** Under a signed RoE restricting scope strictly to `allow_domains: ["scanme.nmap.org"]`, seed normalization auto-created parent `DOMAIN` node `nmap.org` (`role="registrable_parent"`). At iteration 5 the engine ran `subfinder` on `nmap.org`, importing 338 out-of-scope `*.nmap.org` subdomains into the ERKG and burning iterations 6–8 on scope-rejected or stalled candidates.
- **Root Cause:**
  1. `hub/security/policy.py` (`_check_scope_core`) only checked `allow_domains` / `allow_ips` / `allow_cidrs` when `requires_target_allowlist` was true (`touches_target=True` or `ACTIVE_RECON`), leaving passive host/subdomain collectors (`subfinder`, `amass`, `crtsh_lookup`, `theharvester`, `dns_lookup`, etc.) unguarded against parent or sibling domain pivots.
  2. `hub/investigation/pivot.py` and `hub/investigation/hypotheses.py` did not filter out-of-allowlist `DOMAIN` / `SUBDOMAIN` / `URL` entities, nor did `engine._create_investigation` mark out-of-scope auto-derived `registrable_parent` nodes non-pivotable.
  3. Domain-only RoE scopes (`allow_domains=["scanme.nmap.org"]`, `allow_ips=[]`) lacked a mechanism for `policy.check_capability` to recognize verified public IPs resolved via evidence-backed `RESOLVES_TO` edges from allowed hostnames (`45.33.32.156`).
- **Fix:**
  - Enforced `allow_domains` / `allow_ips` / `allow_cidrs` host allowlists on **all** host/IP-targeting capabilities (PASSIVE, DIRECT_PROBE, and ACTIVE_RECON alike) in `hub/security/policy.py`, while preserving non-host org/repo/local-file targets (`cloud_buckets`, `repo_secrets`, offline `doc_metadata`).
  - Added internal-only `resolved_domain_ips` plumbing (`policy.check_capability`, `RunContext`, `ToolRuntime.run`, `engine._resolved_in_scope_ips`) derived strictly from evidence-backed `RESOLVES_TO` edges on non-denied allow-listed domains -> public non-denied IPs.
  - Marked out-of-scope auto-derived `registrable_parent` entities non-pivotable at intake (`hub/investigation/engine.py`) and excluded out-of-allowlist host entities in `PivotScorer.rank` (`hub/investigation/pivot.py`) and `HypothesisGenerator.generate` (`hub/investigation/hypotheses.py`) while keeping explicitly deny-listed / private IP candidates flowing through policy audit logging.

### LF-02 — Web UI Auth Deadlock When `AI_OSINT_HUB_API_TOKEN` Is Set
- **Symptom:** Starting the Web Workbench with `AI_OSINT_HUB_API_TOKEN` set caused `/api/investigations`, `/api/tools`, and `/api/ai/status` to return `401 Unauthorized` with no prompt in the UI, leaving the dashboard stuck on `"No cases loaded yet."` and `"checking…"`.
- **Root Cause:** `hub/static/workbench/app.js` sent no `Authorization` header, ignored `401` status codes, had no token modal/banner, and used unauthenticated `new EventSource(...)`, plain `<img src="/api/...">`, and plain `<a href="/api/...">` downloads.
- **Fix:**
  - Added a Gruvbox-consistent Bearer Token unlock modal (`#auth-token-modal`), persistent locked banner (`#auth-locked-banner`), and header `Lock` button (`#auth-lock-btn`) in `hub/static/workbench/{index.html,styles.css}`.
  - Added `sessionStorage`-backed Bearer token management in `hub/static/workbench/app.js`, automatic `401` interception across `api()`, `fetchDossier()`, `uploadVisualFile()`, downloads (`downloadAuthenticated`), and authenticated images (`setAuthImageSrc`), plus streaming `fetch()` SSE parsing when authenticated while keeping `new EventSource(` on the unauthenticated path.
  - Immediate reload of cases, tools health, and AI status upon token verification.

---

## P1 — Operator & Client-Facing Polish

### LF-03 — Internal Intake Metadata Rendered Inside Client Findings
- **Symptom:** Internal seed intake claims (`HAS_ATTRIBUTE:clue_field`, `HAS_ATTRIBUTE:clue_source`, `HAS_ATTRIBUTE:provenance=USER_PROVIDED_SEED`) appeared inside Section 2 ("Findings") as `SINGLE_SOURCE_LEAD` claims.
- **Root Cause:** `MultiClueIntake` persists intake provenance attributes as ERKG claims for lineage/audit, and `hub/reporting.py` / `ee/reporting/branding.py` rendered every `HAS_ATTRIBUTE:*` claim verbatim.
- **Fix:** Retained the records in SQLite (and JSON machine dossier) for provenance/audit, added `is_internal_intake_attribute` / `is_internal_intake_claim` in `hub/reporting.py`, and filtered `clue_field`, `clue_source`, and `provenance` out of client Findings in Markdown, HTML, EE PDF, and EE DOCX deliverables (`hub/reporting.py`, `ee/reporting/branding.py`).

### LF-04 — Misleading Empty Allowlist in RoE Out-of-Scope Error Message
- **Symptom:** Blocking `example.org` when running under a signed RoE (`allow_domains: ['scanme.nmap.org']`) printed `allow_domains=[], allow_cidrs=[], allow_asns=[], allow_entities=[]` instead of the active RoE's allowlists.
- **Root Cause:** `InvestigationEngine._enforce_seed_scope` formatted fields from the CLI `scope` object instead of the effective merged/RoE `roe_rule_scope`.
- **Fix:** Added `_effective_scope_allowlists` in `hub/investigation/engine.py` and updated `EngineError` and `policy.py` out-of-allowlist messages to display the effective allowlists and `roe_id` when a signed RoE is active.

### LF-05 — Suboptimal Initial Pivot Ordering & Wasted Budget on Blocked Pivots
- **Symptom:** On single-host subdomain seed `scanme.nmap.org`, the planner spent ~55s sequentially on speculative tools (`subdomain_takeover`, `crtsh_lookup`) before running `dns_lookup`, omitted `EntityType.SUBDOMAIN` from `http_headers` / `virustotal_lookup` / `shodan_lookup` / `favicon_hash` and `infrastructure_domains`, and burned iteration slots on scope-blocked pivots.
- **Root Cause:** `PivotScorer.rank` omitted `EntityType.SUBDOMAIN` from host seed priorities and infrastructure promotion, ranked speculative sweeps by higher raw `prior_yield`, and `InvestigationEngine` consumed an iteration count even when `_policy_check` blocked a candidate pre-spawn.
- **Fix:**
  - Added `EntityType.SUBDOMAIN` support to `http_headers`, `virustotal_lookup`, `shodan_lookup`, and `favicon_hash` in `hub/tools/capabilities.py`.
  - Updated `hub/investigation/pivot.py` to treat `SUBDOMAIN` as a primary host seed + infrastructure domain, and ordered host-seed pivots with `dns_lookup` first, foundational resolvers (`http_headers`, `tls_cert`, `rdap_lookup`) next, intel lookups (`virustotal_lookup`, `shodan_lookup`, `favicon_hash`, `photon_crawler`) third, and slow/speculative sweeps (`crtsh_lookup`, `subdomain_takeover`, `wayback_cdx`, `subfinder`, `amass`, `theharvester`) last.
  - Updated `_step_internal` and `_step_wave_internal` in `hub/investigation/engine.py` to record policy audit + `SCOPE_BLOCKED` ledger entries for denied candidates and advance to the next runnable candidate without consuming an iteration slot.

---

## P2 — CLI, Verifier, UI & Deliverable Polish

### LF-06 — `report --out` Dumped Full Body to Stdout
- **Symptom:** Running `report <id> --format html --out report.html` printed the entire HTML/Markdown payload to stdout in addition to writing the file.
- **Root Cause:** `cmd_report` in `hub/cli.py` only suppressed stdout body printing for `pdf` and `docx`.
- **Fix:** Updated `cmd_report` (`hub/cli.py`) so whenever `result.get("path")` is set (and `--json` is not passed), it prints only the concise `✅ Report written to <path> (<bytes> bytes, format=<fmt>, redacted=<bool>)` confirmation line.

### LF-07 — Early Bundle Verification Failure Reported `audit_chain: valid=True`
- **Symptom:** Aborting early on structural checks (e.g., `Unexpected bundle member path: 'injected.txt'`) returned `VerificationReport(..., valid=False, chain_valid=True, chain_event_count=0)`.
- **Root Cause:** `VerificationReport.chain_valid` in `hub/bundle.py` defaulted to `True`, and early error returns omitted `chain_valid=False`.
- **Fix:** Changed `VerificationReport.chain_valid` default to `False` in `hub/bundle.py`, passed `chain_valid=False` explicitly on all early failure returns, and added `"chain_valid": False` in `cmd_verify_bundle` error payloads (`hub/cli.py`).

### LF-08 — Stale Product Version Strings, Missing Favicon & Missing OSS RoE Attestation
- **Symptom:** HTML dossiers showed `AI OSINT Hub v2.` and `2.0.0`, the Workbench displayed `v2.2` / `V2.2 WORKBENCH`, browsers logged `404 /favicon.ico`, and HTML/Markdown dossiers omitted signed RoE attestation metadata.
- **Root Cause:** Hardcoded legacy version labels in `hub/reporting.py`, `hub/static/workbench/index.html`, `hub/api/deps.py`, and `hub/cli.py`, no SVG favicon or `/favicon.ico` route, and no RoE block in OSS HTML/Markdown renderers.
- **Fix:**
  - Wired `hub.__version__` cleanly into HTML dossier (`hub/reporting.py`), Workbench (`hub/api/deps.py` + `hub/static/workbench/index.html`), and CLI (`hub/cli.py`) while preserving `DOSSIER_VERSION = "2.0.0"` and `SCHEMA_VERSION = "2.0.0"`.
  - Added an inline SVG favicon in Workbench and HTML dossiers plus `/favicon.ico` route (`200 image/svg+xml`) in `hub/web.py`.
  - Rendered an RoE Attestation summary block in both Markdown and HTML dossiers whenever an active signed RoE is present.

### LF-09 — DOCX Table Cell Padding, Zebra Shading & SHA-256 Wrapping
- **Symptom:** Generated Word tables hugged cell borders, lacked alternating row contrast, and broke 64-char SHA-256 digests awkwardly mid-word.
- **Root Cause:** `_add_native_table` in `ee/reporting/docx.py` omitted `<w:tcMar>` padding, body row shading, and SHA-256 formatting.
- **Fix:** Added `_set_cell_margins(..., top=80, bottom=80, left=120, right=120)` (in DXA), subtle `#F8FAFC` zebra shading on alternating data rows, and `Consolas` `8pt` two-line 32-char `<w:br/>` wrapping for 64-character SHA-256 digests in `ee/reporting/docx.py`.


---

## Pass 2 — Live Re-Test Findings (`live-scanme-03` & Live Web Workbench)

- **Branch:** `fix/v3.0-live-fire-polish-2` (cut from `master`)
- **Regression Suite:** `tests/test_v30_live_fire_polish2.py`

### LF-10 — HTTP Fallback, IPv4 Resilience & Network Error Code (`http_headers`, `favicon_hash`)
- **Symptom:** Against `scanme.nmap.org` (`45.33.32.156`, serving live `HTTP/1.1 200 OK` on port `80/tcp` while `443/tcp` refuses connections), both `http_headers` and `favicon_hash` failed with `ConnectError: All connection attempts failed`, and `favicon_hash` reported `Error code: SPAWN_ERROR`. Additionally, lexicographic sorting in `resolve_safe_ips` placed IPv6 addresses before IPv4, and `_PinnedIPBackend.connect_tcp` did not catch `httpcore.ConnectTimeout`/`TimeoutError` for multi-IP failover.
- **Root Cause:**
  1. `hub/tools/builtin/http_headers.py` hardcoded `https://{host}/` using a raw `httpx.AsyncClient` without fallback to `http://` or `_PinnedIPBackend` IP pinning.
  2. `hub/tools/builtin/favicon_hash.py` normalised bare hosts to `https://` with no `http://` fallback on connection refusal/TLS errors.
  3. `hub/tools/builtin/_http.py::fetch_safe` mapped `httpx.NetworkError`/`ProtocolError`/`OSError` to `ErrorCode.SPAWN_ERROR` instead of a dedicated network error code, and `_PinnedIPBackend.connect_tcp` only caught `(OSError, httpcore.ConnectError)` while `hub/security/policy.py::resolve_safe_ips` sorted IP strings lexicographically (`2600:...` before `45.33...`).
- **Fix:**
  - Added `ErrorCode.NETWORK_ERROR` (`hub/models.py`) and updated `fetch_safe` (`hub/tools/builtin/_http.py`) to classify `(httpx.NetworkError, httpx.ProtocolError, OSError)` as `ErrorCode.NETWORK_ERROR`, support `follow_redirects=False`, sort resolved public IPs IPv4-first (`policy.py` & `_PinnedIPBackend`), split per-IP connect timeouts, and fail over across `ConnectTimeout`/`TimeoutError`/`ConnectError`/`OSError`.
  - Updated `http_headers.py` and `favicon_hash.py` so bare hosts try `https://` and cleanly fall back to `http://` on `ErrorCode.NETWORK_ERROR` while keeping explicit URL schemes, SSRF guards, `socks5h://` offline validation, and IP pinning intact.

### LF-11 — Shodan `Service` vs `Port` Attribute Duplication (`shodan_lookup` parser)
- **Symptom:** In `live-scanme-03`, every banner, product, and version from Shodan was duplicated identically on both `Service` (`apache httpd:80/tcp`) and `Port` (`80/tcp`), inflating claim counts (87 claims) and repeating banners verbatim in Section 2.
- **Root Cause:** `hub/tools/parsers/shodan_lookup.py` assigned the exact same `port_attributes` dict (`service_name`, `module`, `product`, `version`, `banner`) to both `EntityType.PORT` and `EntityType.SERVICE`.
- **Fix:** Kept `EntityType.PORT` lean (`port`, `protocol`, and `state` when present), attached `banner`, `product`, `service_name`, `version`, and `module` exclusively to `EntityType.SERVICE`, and linked `SERVICE` to `PORT` via `EdgeType.ASSOCIATED_WITH`.

### LF-12 — Executive Summary `CONFIRMED` Claim Count Mismatch (`reporting.py`, `ee/reporting/branding.py`)
- **Symptom:** The Executive Summary table in `live-scanme-03` reported `CONFIRMED: 1`, while zero rendered claims in Section 2 carried `CONFIRMED`.
- **Root Cause:** `build_dossier()` (`hub/reporting.py`) counted internal `IDENTIFIED_AS` and seed-intake bookkeeping claims (`clue_field`, `clue_source`, `provenance`) in `summary["claim_statuses"]` and `summary["claim_count"]`, whereas Section 2 (Markdown, HTML, and EE PDF/DOCX) excluded `IDENTIFIED_AS` and internal intake claims.
- **Fix:** Added `is_visible_finding_claim()` in `hub/reporting.py` and applied the identical filter across `build_dossier()` summary counts (`claim_statuses` + `claim_count`, retaining raw DB total in `total_claim_count`), Markdown, HTML, and EE `extract_deliverable_sections()`.

### LF-13 — Residual `v2.2` / `2.2` Strings & Workbench Browser Caching
- **Symptom:** Live `GET /` still rendered `v2.2` / `V2.2 WORKBENCH` in the browser across upgrades, and internal HTTP User-Agent constants in `_http.py`, `credentials.py`, and `reverse_image.py` still carried `2.2`.
- **Root Cause:** `hub/web.py::get_index()` omitted `Cache-Control: no-cache`, allowing browsers to serve cached pre-upgrade HTML, and three backend HTTP headers hardcoded `AI-OSINT-Hub/2.2`.
- **Fix:** Added `Cache-Control: no-cache` on `/` (`hub/web.py`) and `/` + `/static/workbench/*` in `install_security_middleware` (`hub/api/deps.py`), and switched remaining HTTP User-Agent strings to `hub.__version__`.

### LF-14 — Tools & Policy Bucket Math Dropped 3 `OPTIONAL_UNCONFIGURED` Tools
- **Symptom:** The Workbench sidebar showed `42/42` total tools, while `Ready (34) + Blocked (1) + Needs Key (4) + Missing (0) = 39`, silently omitting 3 tools (`ghunt`, `h8mail`, `reverse_image_search`).
- **Root Cause:** `hub/tools/capabilities.py` mapped `OPTIONAL_UNCONFIGURED` to `ui_status = "config_missing"`, and `hub/api/tools.py::_enrich_tool_rows` counted `"config_missing"` into a separate dict key not returned in `{ready, blocked, needs_key, missing}`.
- **Fix:** Mapped `OPTIONAL_UNCONFIGURED` / `config_missing` cleanly into the `needs_key` UI bucket across `hub/tools/capabilities.py`, `hub/toolchain/doctor.py`, `hub/api/tools.py`, and `hub/static/workbench/app.js` while preserving `availability_reason = "configuration_missing"` and `auth_status = "OPTIONAL_UNCONFIGURED"`, guaranteeing `ready + blocked + needs_key + missing == total`.


---

## Pass 3 — Live DEEP Person/Handle + Seed-Photo Findings

- **Branch:** `fix/v3.0-live-fire-polish-3` (cut from `master` at `893a73a`)
- **Regression Suite:** `tests/test_v30_live_fire_polish3.py`

### LF-15 — Active Scanners Brute-Forcing Third-Party Avatars, Query-String `/FUZZ` & Wildcard `200 OK` Floods
- **Symptom:** Running `DEEP` + `allow_active_recon=True` on a Person/Handle + seed-photo case with no `allow_domains` caused `ffuf_fuzz` to brute-force `https://avatars.githubusercontent.com/u/1645233?v=4` and `https://gravatar.com/avatar/...?d=404`, appending `/FUZZ` after the query string (`?v=4/.env`, `?d=404/wp-admin`). Both CDNs returned identical `200 OK` lengths (`20581` / `3715`) for every wordlist path, injecting 294 fake findings (`/.env`, `/.git/config`, `/wp-admin`) into the ERKG.
- **Root Cause:**
  1. `hub/security/policy.py` permitted `ACTIVE_RECON` and active web tools when `allow_domains`/`allow_ips`/`allow_cidrs`/`allow_entities`/RoE were all empty, and had no third-party social/CDN/avatar host guardrail.
  2. `hub/tools/runtime.py` concatenated `raw_url.rstrip("/") + "/FUZZ"` directly onto URLs with query strings and avatar/image paths, `ffuf_fuzz` omitted `-ac` auto-calibration, and `hub/tools/parsers/ffuf_fuzz.py` ingested uniform wildcard `200 OK` lengths verbatim.
- **Fix:**
  - Enforced explicit scope boundaries (`ACTIVE_SCOPE_BOUNDARY_REQUIRED`) and a `THIRD_PARTY_PLATFORM_HOSTS` denylist (`THIRD_PARTY_PLATFORM_BLOCKED`, overrideable only by explicit allowlist/RoE) for active web/network scanners (`ffuf_fuzz`, `nuclei_scan`, `nmap`, `nmap_scan`, `whatweb`, `photon_crawler`) in `hub/security/policy.py`, `hub/investigation/pivot.py`, and `hub/investigation/hypotheses.py`.
  - Added `prepare_ffuf_url` (`hub/tools/capabilities.py`, wired in `hub/tools/runtime.py`) to strip queries/fragments and file suffixes, reject static media/avatar paths, and enable `-ac` auto-calibration on `ffuf_fuzz`.
  - Added `WILDCARD_REPEAT_THRESHOLD = 8` soft-200/wildcard collapse in `hub/tools/parsers/ffuf_fuzz.py`.

### LF-16 — Self-Duplicate Visual Registration & Fake "100% Cross-Platform Match" Alerts
- **Symptom:** Harvested avatars were registered twice (`media/github_avatar_<hash>.jpg` as `MEDIA` and `github_avatar_<hash>.jpg` as `GITHUB_AVATAR`, same for Gravatar), causing the visual correlator to match each file against its own duplicate copy and emit false `100% pHash Cross-platform visual match` alerts.
- **Root Cause:** `hub/tools/visual_harvester.py` stamped `media_file` on both the `URL` entity and its companion `HASH` entity; `hub/service.py::_collect_visuals`, `hub/reporting.py::build_dossier`, and `hub/erkg/analytics.py` (`correlate_visual_assets` / `correlate_perceptual_hashes`) did not deduplicate `media/<file>` vs `<file>` or companion `HASH` copies of the same underlying visual asset.
- **Fix:** Removed duplicate `media_file` metadata from companion `HASH` candidates in `hub/tools/visual_harvester.py`, deduplicated visual assets by canonical filename and non-`media_asset` `sha256` across `hub/service.py` and `hub/reporting.py`, and excluded self-duplicate companion entities/pairs in `hub/erkg/analytics.py` while keeping genuine cross-platform matches intact.

### LF-17 — Generic First-Name Auto-Derivation & Uncorroborated GitHub Person Merge
- **Symptom:** Supplying structured `FULL NAME = Hamid` alongside explicit `USERNAMES = hamiddaliyev` auto-created `username: hamid` via single-word hypothesis generation, causing `github_osint` to query `github.com/hamid` (a different person in Munich) and merge his org, location, emails, and 22 repos onto seed `person: hamid`.
- **Root Cause:** `hub/intake.py::MultiClueIntake.hypothesis_drafts` synthesized bare single-word first names as `USERNAME` hypotheses even when explicit handles/emails existed or the name was short/generic, and `hub/erkg/ingestion.py` merged colliding `PERSON` names from `github_osint` onto seed `PERSON` entities without checking handle/email corroboration or location/org conflicts.
- **Fix:** Stopped `MultiClueIntake` from synthesizing bare single-token first names when explicit handles/emails exist or when the token is a short pure-alpha name (`hub/intake.py`), propagated GitHub profile metadata in `hub/tools/parsers/github_osint.py`, and added `_disambiguate_github_persons` + disambiguated-person merge guards in `hub/erkg/ingestion.py`.

### LF-18 — Broken Repository Overview URLs & `repo_secrets` Probing Avatar URLs
- **Symptom:** Repository overview links rendered as `https://hamid/laravel` (missing `github.com/`), and `repo_secrets` ran 5 times against `avatars.githubusercontent.com` / generic `URL` entities instead of Git repositories.
- **Root Cause:** `hub/service.py::overview` prepended `https://` onto `owner/repo` slugs when `metadata["url"]` was missing, `hub/tools/parsers/github_osint.py` omitted canonical `url` metadata on `REPOSITORY` entities, and `repo_secrets` accepted `EntityType.URL` in `hub/tools/capabilities.py` without validating Git repository targets in `hub/tools/builtin/repo_secrets.py`.
- **Fix:** Stored and rendered full canonical `https://github.com/<owner>/<repo>` URLs in `hub/tools/parsers/github_osint.py` and `hub/service.py::_canonical_repo_url`, restricted `repo_secrets` `accepted_entity_types` to `[EntityType.REPOSITORY]` (`hub/tools/capabilities.py`), and rejected image/CDN/non-repo URLs in `hub/tools/builtin/repo_secrets.py`.

### LF-19 — `darkweb_ahmia` HTTP 504 Misclassified as `SPAWN_ERROR` & Skipped Dossier Section Numbers
- **Symptom:** `darkweb_ahmia` HTTP 504 logged `Error code: SPAWN_ERROR` instead of `NETWORK_ERROR`, and Markdown/HTML dossiers jumped from `7. Method & Epistemic Model` to `10. Visual Forensics & Image Correlation` when intermediate sections (8–9) were empty.
- **Root Cause:** `hub/tools/builtin/darkweb_ahmia.py` mapped non-2xx upstream HTTP statuses and transport errors to `ErrorCode.SPAWN_ERROR` via `_unavailable` / `failure_output`, and `hub/reporting.py` hardcoded section numbers `8`, `9`, `10`, `11` on optional sections.
- **Fix:** Mapped upstream HTTP non-2xx statuses and transport connection errors in `hub/tools/builtin/darkweb_ahmia.py` to `ErrorCode.NETWORK_ERROR` (preserving `TIMEOUT`, `RATE_LIMITED`, and missing-token `SPAWN_ERROR`), and dynamically numbered rendered sections sequentially (`1, 2, 3...`) in both `render_markdown` and `render_html` (`hub/reporting.py`).


---

## Pass 4 — Live-Fire Torture Test #2 (`v3.0.0a3` + External Scanner Ingestion Phase 0–5)

- **Branch:** `fix/live-fire-pass4` (cut from `master` at `381d317`)
- **Regression Suite:** `tests/test_v30_live_fire_polish4.py`

### LF-20 — EE DOCX/PDF Section 4 Empty `Object / Value` Column & Awkward PDF Wrapping
- **Symptom:** In both `EE DOCX` and `EE PDF` Section `4. Evidence-Cited Claims & Key Entities`, every single row rendered `—` / empty string under `Object / Value`, while `EE PDF` mid-token wraps split `HAS_ATTRIBUTE:changed`, UTC timestamps (`+00:/00`), and `[art_...]` artifact badges.
- **Root Cause:** `ee/reporting/branding.py::extract_deliverable_sections` read `obj.get("value")` from `build_dossier()` claim objects, whereas `hub/reporting.py` emits `{"entity": {"type": ..., "value": ...}}` or `{"literal": ...}`; `ee/reporting/pdf.py` lacked `_format_cell_paragraph` break hints on 64-char SHA-256 / `predicate:attribute` strings and gave tight column widths to timestamps and `[art_...]` IDs.
- **Fix:** Added `_format_claim_object()` in `ee/reporting/branding.py` to resolve both `entity` (`type:value`) and `literal` claim objects; added `_format_cell_paragraph()` (32+32 SHA-256 wrap, `\u200b` hints on `predicate:attr` / comma lists, unsplit UTC timestamps) and tuned Section 4/6 `col_widths` in `ee/reporting/pdf.py`.

### LF-21 — `dns_lookup` DoH Timeout Dropped MX/SPF/DMARC/NS/SOA & 300-Char TXT Truncation
- **Symptom:** Against `mozilla.org`, `dns_lookup` timed out talking to DoH endpoints (`cloudflare-dns.com` / `dns.google`) and logged `DNS resolved 0 record(s)` with empty MX/TXT/SPF/DMARC/NS/SOA even though system DNS (`nslookup` / `dnspython`) resolved all records immediately; long SPF/DMARC strings were also sliced at `[:300]`.
- **Root Cause:** `hub/tools/builtin/dns_lookup.py` used only DoH with long socket timeouts and had no `dnspython` resolver fallback when DoH returned empty records, while `hub/tools/parsers/dns_lookup.py` sliced `spf_record` and `dmarc_record` at `[:300]`.
- **Fix:** Tightened per-endpoint DoH timeouts and added `_query_dnspython_records` fallback in `hub/tools/builtin/dns_lookup.py` when DoH yields zero records; raised SPF/DMARC parser cap from `300` to `1024` chars in `hub/tools/parsers/dns_lookup.py`.

### LF-22 — `tls_cert` Omitted Key Bits / Signature Algorithm / Fingerprints / Expiry & Masked Wildcard Targets
- **Symptom:** Live `tls_cert` runs on `mozilla.org` and `expired.badssl.com` omitted `key_bits`, `key_type`, `sig_algorithm`, `fingerprints.sha256`, and `expired`; on `expired.badssl.com` (`*.badssl.com` SAN), `tls_verified=False` bound only to parent `domain:badssl.com` and emitted no `VULNERABILITY` entity.
- **Root Cause:** `hub/tools/builtin/tls_cert.py` relied on `ssl.getpeercert()` without extracting X.509 key/signature/SHA-256 fields via `cryptography.x509`; `hub/tools/parsers/tls_cert.py` attached TLS attributes only when an exact SAN string matched `target`, ignored expiry `VULNERABILITY` emission, and did not declare `EntityType.VULNERABILITY` in `hub/tools/capabilities.py`.
- **Fix:** Added `_extract_x509_metadata()` in `hub/tools/builtin/tls_cert.py`, declared `EntityType.VULNERABILITY` on `tls_cert` in `hub/tools/capabilities.py`, attached TLS telemetry + `tls_expired` directly onto the queried host entity (rejecting boolean `key_bits`), marked third-party CA `issuer` orgs `pivotable=False, org_role="tls_issuer"` while keeping self-signed `subject O == issuer O` orgs pivotable, emitted `Expired TLS certificate (<host>)` `VULNERABILITY` when `is_expired` is true, and gated weak-signature alerts strictly to `sig_algorithm` (`md5`/`sha1`, never fingerprint hex).

### LF-23 — `http_headers` Masked HTTPS TLS Failure via Silent HTTP Fallback
- **Symptom:** Running `http_headers` against `expired.badssl.com` caught TLS failure internally, fell back to `http://expired.badssl.com` (301 redirect), and returned `exit_code=0` with zero warnings or TLS error attribution.
- **Root Cause:** `hub/tools/builtin/http_headers.py` swallowed the initial `https://` exception when the plain `http://` fallback succeeded, and `hub/tools/parsers/http_headers.py` had no warning/attribute mapping for `https_error`.
- **Fix:** Preserved `https_fallback=True` and `https_error` in `hub/tools/builtin/http_headers.py` stdout JSON and persisted `tls_fallback_error` + `"HTTPS failed before HTTP fallback: ..."` parser warning in `hub/tools/parsers/http_headers.py`.

### LF-24 — 0-Byte Nuclei JSONL Rejected in `#scan-import-panel` & Stale File Selection Across Cases
- **Symptom:** Uploading an authentic 0-byte `live_scanme_nuclei.jsonl` (produced when no HTTP ports respond) via `#scan-import-panel` failed with HTTP 400 `"Import rejected: Unsupported or unrecognized scanner artifact content"`, and selected `#scan-import-file` / `#scan-import-strict` persisted across case switches; `warnings` arrays were not flagged as `is-warn`.
- **Root Cause:** `hub/ingest/case_bridge.py` discarded `filename` (`_ = filename`), rejected `SniffedFormat.UNKNOWN` even for empty `.jsonl`/`.ndjson` files when `scanner_hint` was omitted, and did not pass an inferred `effective_hint` to `IngestionPipeline.ingest_bytes`; the Workbench UI had no scanner hint selector and only cleared the banner on case change.
- **Fix:** Resolved empty and whitespace-only `.jsonl`/`.ndjson` BBOT/Nuclei files (or explicit `scanner` hints) cleanly in `hub/ingest/case_bridge.py`, `hub/ingest/pipeline.py`, and `hub/ingest/bbot_parser.py` and forwarded `effective_hint` to `pipeline.ingest_bytes`; added `#scan-import-scanner` selector, `warnings.length` `is-warn` handling, and file/hint/strict state reset across upload, case switch, and lock in `hub/static/workbench/{index.html,app.js,styles.css}`.

### LF-25 — `EngagementStore` Default Ledger Path Mismatch (`engagements.sqlite3` vs `investigations/engagements.sqlite3`)
- **Symptom:** `hub.ingest.store.default_ledger_path()` defaulted to `$AI_OSINT_HUB_HOME/engagements.sqlite3`, while `case_bridge.py`, `hub.cli ingest`, and `hub.api.engagements` read/wrote `$AI_OSINT_HUB_HOME/investigations/engagements.sqlite3`.
- **Root Cause:** `default_ledger_path()` predated Phase 5 consolidation of case-linked storage under `investigations/`.
- **Fix:** Aligned `default_ledger_path()` in `hub/ingest/store.py` to `default_home() / "investigations" / "engagements.sqlite3"`.

### LF-26 — Post-`objectives_met` `step --action`, Non-Target RDAP/CA Organizations & Orphan Abuse Contacts
- **Symptom:** On `mozilla.org`: (1) `step --action act_000` after `objectives_met` returned `action=null, stopped=True`; (2) `PivotScorer` proposed `cloud_buckets(target="markmonitor inc")` (the domain registrar); (3) RDAP `abusecomplaints@markmonitor.com` (`roles=["abuse"], org=""`) became a disconnected email node; (4) Overview hero listed TLS CA issuer `Google Trust Services` as a target organization.
- **Root Cause:** `InvestigationEngine._step_internal` halted unconditionally when `status != ACTIVE` (blocking explicit operator `--action` overrides after `objectives_met`) and `service.step` did not resolve `act_NNN` IDs via `legacy_action_to_pivot`; `hub/tools/parsers/rdap_lookup.py` left registrar/abuse orgs pivotable and dropped edges for role-only orgless emails; `hub/service.py::overview()` pulled all `ASSOCIATED_WITH` orgs unfiltered.
- **Fix:** Resolved `act_NNN` in `hub/service.py::step`, allowed explicit `forced_pivot_id` continuation past `objectives_met` (while preserving budget stops) in `hub/investigation/engine.py` where forced steps on a completed case report `stopped=True` and leave status/`stop_reason` untouched; marked third-party registrar/abuse orgs `pivotable=False` + `third_party_role` and linked orgless RDAP emails to registrar fallback or target in `hub/tools/parsers/rdap_lookup.py`; excluded `tls_issuer` and `third_party_role` orgs from target hero `organizations` in `hub/service.py::overview()`.

### LF-27 — `normalize_organization` Stripped Trailing Closing Paren & Compact `Needs Key11` Badge Spacing
- **Symptom:** `normalize_organization("Google LLC (Google Apps.)")` produced `"google llc (google apps"` (dangling unclosed parenthesis); in the `1280x800` Workbench sidebar, `.tool-stat-btn` rendered `Needs Key11` with zero visual separation between label and count.
- **Root Cause:** `hub/erkg/resolution.py::normalize_person` used `.strip(" .,;:'\"()[]-")`, stripping both `.` and `)` off interior parentheticals; `hub/static/workbench/styles.css::.tool-stat-btn` lacked `gap` / numeric shrinking guards.
- **Fix:** Updated `normalize_person()` in `hub/erkg/resolution.py` to strip outer punctuation cleanly and unwrap only whole-string balanced parentheses/brackets; added `gap: 8px`, `tabular-nums`, and ellipsis guards on `.tool-stat-btn` in `hub/static/workbench/styles.css`.

### LF-28 — `AI_OSINT_HUB_HOME` Isolation Leaks Into `~/.ai_osint_hub/` (FIXED)
- **Symptom:** During Live-Fire #2, `~/.ai_osint_hub/toolchain_cache.json` was rewritten even with an isolated `AI_OSINT_HUB_HOME` (`doctor` and full `pytest`), and `~/.ai_osint_hub/investigations/engagements.sqlite3` had its mtime bumped when tests imported `hub.web` prior to setting `AI_OSINT_HUB_HOME`.
- **Root Cause:** `hub/tools/locator.py::home_bin()` and `_disk_cache_path()` resolved unconditionally to `Path.home()/.ai_osint_hub` (ignoring `AI_OSINT_HUB_HOME`), and `hub/web.py:145` executed an eager module-level `app = create_app()` at import time.
- **Fix:** Updated `home_bin()` and `_disk_cache_path()` in `hub/tools/locator.py` to resolve under `default_home()` (`$AI_OSINT_HUB_HOME`, preserving explicit `MANAGED_BIN_ENV` overrides and keeping `~/.ai_osint_hub/bin` strictly as a read-only host binary lookup fallback that never creates or writes files); replaced eager `app = create_app()` in `hub/web.py` with a lazy PEP 562 `__getattr__("app")` builder keyed by `default_home()`, so importing `hub.web` creates zero files while `uvicorn hub.web:app` and `from hub.web import app` remain compatible.
