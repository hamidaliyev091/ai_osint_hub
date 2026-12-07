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
