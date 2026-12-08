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
