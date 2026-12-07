# AI OSINT Hub — `v3.0-alpha` 4-Week Sellable Pilot Plan

> **Status:** Draft Execution Spec (awaiting approval before Stage 1)  
> **Baseline Commit:** `9662f4c` (`feat/v2.2.0-hardening`)  
> **Target Audience:** Red Team / Pentest Consultancies & MSSPs (Primary Beachhead)  
> **Target Version:** `3.0.0a1` (pilot tag `v3.0.0-alpha.1`)  
> **Related Audit:** [competitive_commercial_audit.md](./competitive_commercial_audit.md)

---

## 0. Locked Strategic Decisions & Hard Scope Guardrails

1. **Primary Beachhead:** Red Team / Pentest Consultancies & MSSPs (*Fraud / Exec Protection deferred to Phase 2*).
2. **Open-Core Licensing:** **Apache-2.0** core (`hub/`, `tests/`, `docs/`) + separate commercial **`ee/`** namespace (`ee/LICENSE-COMMERCIAL.md`). Community collection, safety, and `ProofPack` **verification** remain 100% unnerfed. Commercial features gate white-label agency deliverables (`PDF`/`DOCX`), branding config, and future multi-client governance.
3. **Delivery Model:** Self-hosted Docker / Docker Compose first (*no SaaS control plane; Helm deferred to Release 3*).
4. **Upstream Tool Isolation:** Strict **BYO-host-binary contract** for commercial images (`core`, `recon`, `ee`) — because `hub/tools/runtime.py` executes local subprocesses (no cross-container RPC runner in `v3.0-alpha`), commercial containers never redistribute NPSL, GPL, or AGPL tools (`nmap` NPSL, `whatweb` GPL-2.0, `theHarvester` GPL-2.0, `holehe` GPL-3.0, `ghunt` GPL-3.0, `hydra` AGPL-3.0, `trufflehog` AGPL-3.0) and bundle **only** permissive binaries (MIT / Apache-2.0 / BSD-3). An opt-in standalone **`Dockerfile.community-oss`** serves OSS users who want copyleft binaries preinstalled.
5. **Frontend Timing:** Keep existing vanilla JS workbench (`hub/static/workbench/`) through `v3.0-alpha` and `v3.0-GA` (*TypeScript + WebGL deferred to Release 3*).

**Explicit Non-Goals for `v3.0-alpha` (Deferred to `v3.0-GA` / Release 3):**
PostgreSQL / `pgvector`, Redis / Celery / `arq` queues, OIDC / SAML / SCIM SSO, multi-tenant RBAC, RFC 3161 TSA timestamping, Playwright/Chromium screenshots, TAXII 2.1 / OpenCTI / MISP / SIEM streaming, Helm charts, frontend rewrite.

---

## 1. Clean Git Plan: Baseline `v2.2.0` Before Cutting `feat/v3.0-alpha`

### Verified State of `9662f4c` (`feat/v2.2.0-hardening`)
- **Topology:** `master` == `origin/master` (`0/0` divergence). `feat/v2.2.0-hardening` is **1 commit ahead, 0 behind** `master` (clean `--ff-only` merge; existing tags: `v2.0.0`, `v2.1.0`).
- **Checks Observed:**
  - `uvx ruff check hub tests` → **PASS** (exit `0`).
  - `node --check hub\static\workbench\app.js` → **PASS** (exit `0`).
  - `.\.venv\Scripts\python.exe -m pytest -q --tb=short` → **PASS** (`787 passed, 18 skipped, 1 warning in 321.46s (0:05:21)`, exit `0`; all 18 skips are `AI_OSINT_HUB_LIVE=1`-gated live tests).
- **Hard Gate Status:** Local offline pytest gate **PASSED** on `9662f4c`; confirm GitHub Actions CI (`ubuntu-latest`, `windows-latest`, `macos-latest`) passes after push.

### Recommendation: **YES — Merge `9662f4c` → `master` and Tag `v2.2.0` First**
Flagged caveats on `9662f4c` (**1 hard gate**, **3 non-blocking known items**):
- **Hard Gate (P0):** Full offline `pytest -q --tb=short` must exit `0` before pushing `v2.2.0`.
- **Caveat 1 — Missing root `LICENSE` file:** `pyproject.toml:11` declares `license = "MIT"`, but no root `LICENSE` file exists yet. *Optional:* commit MIT `LICENSE` only if publishing `v2.2.0` publicly before the Apache-2.0 `v3.0` transition (sole author `hamidaliyev091`).
- **Caveat 2 — Incomplete `Dockerfile` `full` + `--unsafe-no-auth` default:** `Dockerfile:47-69` lacks `subfinder`, `nuclei`, `ffuf`, `amass`, `phoneinfoga`; `docker-compose.yml:9,27` passes `--unsafe-no-auth`. Do **not** distribute `hub:full` commercially from `v2.2.0` (fixed in Stage 4).
- **Caveat 3 — Known v2.2.0 defects deferred to Stages 1 & 4:** Circular `crt.sh` corroboration (`hub/erkg/confidence.py:46-54`), `fetch_safe` DNS-rebinding TOCTOU (`hub/tools/builtin/_http.py:192-198`), `"vulnerability"` missing from `_ENTITY_ORDER` (`hub/reporting.py:45-49`), doc drift (`deny_urls` in `AGENTS.md`, `AvailabilityReason` names in `docs/ARCHITECTURE.md:39`), and local `.venv` editable metadata still showing `2.1.0` (refresh via `uv pip install --no-deps -e . --python .\.venv\Scripts\python.exe`).

### Exact Git Sequence (Execute Only After Approval + Green Pytest)
```powershell
git checkout master
git merge --ff-only feat/v2.2.0-hardening
git tag -a v2.2.0 -m "Release v2.2.0 baseline"
git checkout -b feat/v3.0-alpha
# Keep strategy docs out of the v2.2.0 tag; commit them as commit #1 on feat/v3.0-alpha:
git add docs/competitive_commercial_audit.md docs/v3_0_alpha_plan.md
git commit -m "docs(v3.0): add competitive audit and 4-week v3.0-alpha pilot spec"
# Push only when explicitly requested:
# $env:GITHUB_TOKEN = $null; git push origin master v2.2.0 feat/v3.0-alpha
```

---

## 2. Open-Core Architecture & Schema Compatibility

- **Import Boundary (CI-enforced in Stage 4):** `hub/` MUST NOT unconditionally import `ee/`. Integration happens solely via optional lazy dispatch (`hub/reporting.py` checking `ee.reporting` + `ee.licensing.require_feature(...)`). When `ee/` is absent or unlicensed, OSS mode works identically and returns HTTP `402`/`501` or CLI hint for EE-only formats.
- **SQLite & Bundle Compatibility:** All DB changes use **additive idempotent `_migrate_schema()` columns/tables** over existing `erkg.sqlite3` files (`2.0.0` DBs auto-upgrade cleanly on open). `hub/bundle.py` imports both `"2.0.0"` (unsigned legacy) and `"3.0.0"` (signed `ProofPack`) bundles.
- **New Permissive Dependencies:** `cryptography>=43.0` (Apache-2.0/BSD-3, *already in `.venv`*), `publicsuffix2>=2.2019` (MIT + MPL-2.0 PSL data), `pypdf>=5.0` (BSD-3), `socksio>=1.0` (BSD-3). Optional `[ee]` extra: `reportlab>=4.2` (BSD-3, *already in `.venv`*), `python-docx>=1.1` (MIT).

---

## 3. Four-Stage Pilot Execution Spec (Weeks 1–4)

### Stage 1 — Trust, Epistemic Integrity & Scope Hardening *(Week 1)*
**Goal:** Eliminate every factual, SSRF, scope, secret-storage, and dead-weight defect before adding new surface area.

| Action | Exact File Paths | Key Changes |
|---|---|---|
| **DELETE** | `hub/orchestrate.py`, `tests/test_legacy_shim.py`, `hub/cooking.py`, `tests/test_cooking.py`, `hub/tools/parsers/sherlock.py`, `tests/fixtures/parsers/sherlock_sample.txt`, `hub/tools/parsers/gobuster.py`, `tests/fixtures/parsers/gobuster_sample.txt`, `hub/tools/builtin/snscrape.py`, `hub/tools/parsers/snscrape.py`, `tests/fixtures/parsers/snscrape_sample.txt` | Remove deprecated v1 shim, hardcoded 26-name parser, unverified/redundant `sherlock` & `gobuster`, and misnamed hobby probe `snscrape` (`Lichess`/`Chess.com`). |
| **ADD** | `hub/security/vault.py`, `tests/test_v30_stage1_trust_scope.py` | AES-256-GCM envelope encryption (`AESGCM`) for local secret vaults (`AI_OSINT_HUB_VAULT_KEY` env or auto-generated `vault.key` `0600` + Windows user ACL); auto-migrates plaintext v1 JSON on save; strict fail-closed flag `AI_OSINT_HUB_REQUIRE_ENCRYPTED_VAULT=1`. |
| **MODIFY** | `hub/models.py`, `hub/tools/base.py` | Add `upstream_origin: str = ""` + `observed_at` to `ClaimSource`, `EntityCandidate`, `RelationCandidate`. Add `allow_cidrs`, `deny_cidrs`, `allow_asns`, `deny_urls` to `ScopeConfig`. Fix `EntityType` docstring (`+ 7`). |
| **MODIFY** | `hub/erkg/confidence.py`, `hub/erkg/store.py`, `hub/erkg/ingestion.py` | Deduplicate `unique_sources()` by canonical `upstream_origin` (`crtsh`/`crt.sh` → `upstream:crt.sh`, fallback `tool:<id>`). Fix `SEED_SOURCE` exclusion in `confidence_explanation()`. Additive `claim_artifacts.upstream_origin` column via `_migrate_schema()`. |
| **MODIFY** | `hub/tools/parsers/{subfinder,crtsh_lookup,theharvester,amass,dns_lookup,tls_cert}.py` | Emit canonical `upstream_origin` (`crt.sh`, `active_dns`, `active_tls`, etc.). Remove `crtsh` from `theharvester`'s default `-b` list in `hub/tools/capabilities.py` (`hackertarget,rapiddns,subdomaincenter,urlscan`) to eliminate untagged mixed-CT amplification. |
| **MODIFY** | `hub/security/policy.py`, `hub/tools/builtin/_http.py` | Add `resolve_safe_ips(host)` + custom `httpcore.AsyncNetworkBackend` (`_PinnedIPBackend`) in `fetch_safe()` pinning the pre-validated IP per redirect hop (preserving `Host` + TLS SNI/cert check) to close DNS-rebinding TOCTOU. Enforce `allow_cidrs`/`deny_cidrs` (`ipaddress.ip_network`), `allow_asns`, and `deny_urls` (prefix/path regex). |
| **MODIFY** | `hub/api/deps.py`, `hub/api/cases.py`, `hub/mcp_server.py`, `hub/cli.py`, `hub/service.py` | Expose `deny_domains`, `deny_entities`, `deny_urls`, `allow_ips`, `allow_cidrs`, `deny_cidrs`, `allow_asns`, `allow_entities` across REST `InvestigateRequest`, MCP `investigate()`, and CLI. |
| **MODIFY** | `hub/credentials.py`, `hub/ai/config.py` | Encrypt `credentials.json` and `ai_config.json` via `hub/security/vault.py`. Disable duplicate plaintext `theHarvester` `api-keys.yaml` write unless `AI_OSINT_HUB_SYNC_HARVESTER_KEYS=1`. |
| **MODIFY** | `hub/intake.py`, `hub/erkg/resolution.py`, `hub/reporting.py`, `hub/tools/runtime.py` | Replace `parse_raw_input()` (`intake.py:623`) with `hub/extractors.py`. Replace 28-entry `_MULTI_LABEL_SUFFIXES` with `publicsuffix2` (offline fallback). Add `"vulnerability"` to `_ENTITY_ORDER` (`reporting.py:45`). Cap subprocess stdout/stderr stream reads at `10 MiB` (`runtime.py`). |
| **MODIFY** | `hub/tools/capabilities.py`, `hub/tools/locator.py`, `hub/toolchain/{doctor,provision}.py`, `hub/investigation/pivot.py`, `pyproject.toml`, `requirements.txt`, `docs/ARCHITECTURE.md`, affected tests | Remove `sherlock`/`gobuster`/`snscrape` (33 clean base capabilities) and dead `hub.toolchain.wrappers` methods/docstrings. Drop `hub/cooking.py` ruff ignore (`pyproject.toml:54`). Add `cryptography>=43.0`, `publicsuffix2>=2.2019`. Fix `docs/ARCHITECTURE.md:39` enum names. |

**Stage 1 Gate / Acceptance Criteria:**
- `crtsh_lookup` + `subfinder(source="crtsh")` on same subdomain yields `SINGLE_SOURCE_LEAD` (`<= 0.65`), while `crtsh_lookup` + `dns_lookup` (`active_dns`) yields `CORROBORATED`/`CONFIRMED`.
- `confidence_explanation([seed, single_tool])` reports `single_source_cap_0.65` (consistent with `assess()`).
- Simulated DNS rebinding (`1.1.1.1` → `127.0.0.1` on second lookup) stays pinned to `1.1.1.1` and never connects to loopback.
- `allow_cidrs=["198.51.100.0/24"]`, `deny_cidrs=["198.51.100.10/32"]`, `allow_asns=["AS64500"]`, and `deny_urls=["/checkout"]` are enforced from CLI, REST, and MCP.
- Saved `credentials.json` & `ai_config.json` contain zero raw secret substrings on disk and round-trip via `load_credentials()` / `load_ai_config()`.
- `*.s3.amazonaws.com` and `*.github.io` resolve as distinct tenant domains, not subdomains of `amazonaws.com`.
- Subprocess emitting `> 10 MiB` truncates cleanly without OOM.
- Full `pytest -q`, `ruff check hub tests`, and `node --check hub\static\workbench\app.js` exit `0`.

---

### Stage 2 — Signed RoE Envelopes & `ProofPack` v1 *(Week 2)*
**Goal:** Deliver our #1 commercial differentiator: court/auditor-verifiable proof of both **what was found** and **what stayed inside signed SOW rules**.

| Action | Exact File Paths | Key Changes |
|---|---|---|
| **ADD** | `hub/security/signing.py` | Apache-2.0 Ed25519 helpers (`generate_keypair`, `sign_bytes`, `verify_bytes`, key fingerprint) + canonical SHA-256 hash-chain (`chain_hash(prev_hash, payload)`). Verification is always OSS so clients verify freely without a license. |
| **ADD** | `hub/security/roe.py` | `TimeWindow` + `RoEEnvelope` Pydantic v2 contract (`roe_id`, `client_name`, `engagement_id`, `sow_reference_sha256`, `approved_by`, `issued_at`, `valid_from`, `valid_until`, `maintenance_windows_utc`, `profile_cap`, scope allow/deny fields, `signer_key_id`, `public_key_b64`, `signature_b64`), YAML/JSON loader, sign/verify, `is_within_roe_window(roe, now_utc)`. **Trust rule:** self-embedded `public_key_b64` is NEVER trusted alone for authorization; require/support a pinned trusted signer key (`AI_OSINT_HUB_ROE_TRUSTED_PUBKEY` env / `--trusted-pubkey` CLI flag) and fail closed when untrusted. |
| **ADD** | `tests/test_v30_stage2_roe_proofpack.py` | End-to-end signing, trusted-key vs. self-signed verification, time-window, tamper-detection, and redaction round-trip tests. |
| **MODIFY** | `hub/models.py`, `hub/erkg/store.py` | Add `roe: Optional[RoEEnvelope]` + `require_signed_roe: bool = False` on `ScopeConfig`. Add `PolicyAuditEvent` model (storing SHA-256 digests `params_hash` + `targets_sha256` plus non-PII scope metadata `allowed`, `error_code`, `rule_reason_code`, `roe_id` instead of raw PII) and additive append-only `policy_audit_log` table with `append_policy_event()`, `list_policy_events()`, `verify_policy_chain()`. |
| **MODIFY** | `hub/security/policy.py`, `hub/tools/runtime.py`, `hub/investigation/engine.py` | Enforce pinned trusted RoE signer verification (or explicit self-signed rejection when `require_signed_roe=True`), `valid_from`/`valid_until`, UTC maintenance windows, and `profile_cap` (block escalation above signed RoE) in `check_capability(..., now_utc=...)`. Append **every** `PolicyDecision` (allow + deny) to `policy_audit_log` pre-spawn. |
| **MODIFY** | `hub/bundle.py` | Embed `roe.json` (if present), `policy_audit_log.jsonl`, and `chain_head_sha256` inside `manifest.json` (`version: "3.0.0"` when signed; `"2.0.0"` still accepted on import). Emit detached `manifest.sig` (Ed25519 over exact `manifest.json` bytes). Add `verify_case_bundle(..., public_key_pem=None, trusted_pubkey=None, require_signature=False) -> VerificationReport` distinguishing `trusted_key_verified` from `self_signed_consistent` (untrusted). Under `redact_pii=True`, hash-only audit records preserve the original unbroken hash chain; if any audit text field must be scrubbed, explicitly re-chain `policy_audit_log.jsonl` and set `"audit_chain_redacted": true` in `manifest.json`. |
| **MODIFY** | `hub/cli.py`, `hub/service.py`, `hub/api/bundles.py`, `hub/api/cases.py`, `hub/mcp_server.py` | CLI: `roe keygen`, `roe sign`, `roe verify [--trusted-pubkey <key>]`, `investigate --roe <file> [--trusted-pubkey <key>]`, `export --sign-key <pem>`, `verify-bundle <zip> [--pubkey <pem>] [--trusted-pubkey <key>] [--require-signature]`. REST: `roe` field on `POST /api/investigations`, `?sign=true` on bundle export, `POST /api/bundles/verify`. MCP: `verify_bundle` tool + `roe` param on `investigate`. |

**Stage 2 Gate / Acceptance Criteria:**
- Valid RoE signed by the pinned trusted key (`AI_OSINT_HUB_ROE_TRUSTED_PUBKEY` / `--trusted-pubkey`) permits in-scope active tools inside its UTC maintenance window and **blocks** (`SCOPE_BLOCKED`) outside the window, past `valid_until`, when requesting `DEEP` over a `STANDARD` `profile_cap`, or when signed only by an unpinned self-embedded `public_key_b64`.
- `VerificationReport` explicitly reports `trusted_key_verified` separately from `self_signed_consistent` (and rejects tampered `roe.json` before spawning any tool).
- Both allowed and denied tool attempts appear in `policy_audit_log` with unbroken `prev_hash` → `entry_hash` continuity and digest-only sensitive parameters.
- `verify-bundle` fails on: (a) 1-byte flip in `erkg.sqlite3` or `raw/*`, (b) recomputed `manifest.json` without valid `manifest.sig`, (c) deleted/altered line in `policy_audit_log.jsonl`.
- `export --redact-pii --sign-key` scrubs PII, preserves hash-chain integrity (setting `audit_chain_redacted: true` if any audit record text was scrubbed), produces a valid verifiable signature, and leaves the live SQLite DB untouched.
- Legacy v2.0.0 unsigned `.osintcase.zip` bundles still import cleanly when `require_signature=False`.

---

### Stage 3 — High-Signal Discovery, OPSEC Runtime & YAML Correlation *(Week 3)*
**Goal:** Unlock dead-end `EntityType`s (`ORGANIZATION`, `REPOSITORY`, `VULNERABILITY`), ship the highest-ROI pentest collectors, add OPSEC egress + AIMD rate control, and convert entity graphs into 10 prioritized attack-path findings.

| Action | Exact File Paths | Key Changes |
|---|---|---|
| **ADD (P0 Collectors)** | `hub/tools/builtin/subdomain_takeover.py` + `parsers/subdomain_takeover.py` | Dangling CNAME/NS/MX + HTTP fingerprint check (S3, GitHub Pages, Azure, Heroku, Fastly, Shopify, Netlify, Vercel, Zendesk, ReadTheDocs, Bitbucket). Accepts `SUBDOMAIN` → produces `VULNERABILITY`, `SERVICE`. |
| **ADD (P0)** | `hub/tools/builtin/cloud_buckets.py` + `parsers/cloud_buckets.py` | Bounded deterministic S3 / Azure Blob / GCS bucket permutations + SSRF-safe public `HEAD`/`GET` ACL exposure check. **Unlocks `ORGANIZATION`** (`DOMAIN`, `ORGANIZATION` → `URL`, `SERVICE`, `VULNERABILITY`). |
| **ADD (P0)** | `hub/tools/builtin/repo_secrets.py` + `parsers/repo_secrets.py` | High-entropy + regex secret scan (AWS `AKIA`, GitHub PAT, GCP `AIza`, Slack, private keys, JWT) on public repo files / JS URLs, with optional MIT `gitleaks` binary hook (never stores raw live secret — SHA-256 hash + masked preview only). **Unlocks `REPOSITORY`** (`REPOSITORY`, `URL` → `CREDENTIAL`, `VULNERABILITY`). |
| **ADD (P0)** | `hub/tools/builtin/doc_metadata.py` + `parsers/doc_metadata.py` | Offline + SSRF-safe PDF (`pypdf`) and OOXML DOCX/XLSX/PPTX (`zipfile` + XXE-safe XML on `docProps/core.xml` & `app.xml`) extractor for authors, software, internal paths, timestamps, embedded URLs/emails (`URL` → `PERSON`, `EMAIL`, `USERNAME`, `ORGANIZATION`, `URL`, `HASH`). **Enforces explicit `MAX_DOC_UNCOMPRESSED_BYTES = 25 * 1024 * 1024` (25 MiB) decompression cap** (plus compression-ratio & entry-count guards) across OOXML ZIP extraction and PDF parsing. |
| **ADD (P0)** | `hub/tools/builtin/cve_enrich.py` + `parsers/cve_enrich.py` | NVD API v2 + FIRST EPSS + CISA KEV catalog enrichment (`cvss_v3`, `epss_score`, `cisa_kev`, `ransomware_use`, `due_date`). **Unlocks `VULNERABILITY`**. |
| **ADD (P1 — Keep Thin)** | `hub/tools/builtin/cti_reputation.py` + `parsers/cti_reputation.py` | Four thin, independent-origin BYOK wrappers (`urlscan_lookup`, `greynoise_lookup`, `abuseipdb_lookup`, `otx_lookup`) scoped minimally so Week 3 P0 deliverables never slip. |
| **ADD (P0 Correlation)** | `hub/correlation/__init__.py`, `hub/correlation/engine.py`, `hub/correlation/rules/01_*.yaml` … `10_*.yaml` | Pure deterministic YAML rule engine (`yaml.safe_load` + Pydantic schema, zero `eval`) producing `CorrelatedFinding` (`rule_id`, `title`, `severity`, `risk_score`, `epistemic_status`, `matched_entity_ids`, `cited_artifact_ids`, `attack_path`, `remediation`). Supports `--rules-dir`. **10 built-in rules:** (1) KEV/high-EPSS exposed service, (2) subdomain takeover, (3) public cloud bucket, (4) exposed repo secret, (5) exposed admin/`.env`/`.git`/swagger path, (6) doc metadata internal leak, (7) multi-feed malicious IP (`>= 2` distinct upstreams), (8) shared favicon/TLS infra cluster, (9) weak SPF/DMARC posture + exposed emails, (10) unresolved high-confidence contradiction. |
| **ADD** | `tests/test_v30_stage3_discovery_correlation.py` | Mocked-transport unit + integration tests for all P0/P1 capabilities, 25 MiB OOXML/PDF decompression cap, proxy/AIMD, and all 10 YAML correlation rules. |
| **MODIFY (P0)** | `hub/tools/builtin/_http.py`, `hub/tools/runtime.py`, `hub/tools/cooldown.py` | Add OPSEC proxy support (`AI_OSINT_HUB_PROXY` / per-case `proxy_url`: `http`/`https`/`socks5`/`socks5h` via `socksio`) + `ua_profile` (`default` \| `browser` \| `minimal`). Replace flat 24h `cooldown.py` lockout with **AIMD adaptive limiter** (halves RPS on 429/503, honors `Retry-After` capped at `3600s`, restores +10% on streak) + **unified per-target-host RPS cap** (`target_max_rps`, default `5.0`). |
| **MODIFY** | `hub/tools/capabilities.py`, `hub/credentials.py` | Register 9 new capabilities (`42` total; `upstream_origin` declared on each) + BYOK specs for `urlscan`, `greynoise`, `abuseipdb`, `otx`, `nvd`. Parameterize `nmap` (`ports`, `timing`), `nuclei_scan` (`tags`, `severity`, `rate_limit`), `ffuf_fuzz` (`wordlist`, `rate_limit`), and `maigret` (`top_sites`; fix `"2500+"` copy). *(Note: `CRYPTO_ADDRESS`, `SOCIAL_PROFILE`, `BREACH_RECORD`, `LOCATION`, `PORT`, `CREDENTIAL` remain explicitly documented Phase-2 / terminal types.)* |
| **MODIFY** | `hub/reporting.py`, `hub/service.py`, `hub/api/cases.py`, `hub/cli.py`, `hub/mcp_server.py`, `pyproject.toml`, `requirements.txt` | Embed `correlated_findings` in `build_dossier()`, expose `GET /api/investigations/{target_id}/findings`, CLI `findings`, MCP `findings`. Add `pypdf>=5.0`, `socksio>=1.0`, and `correlation/rules/*.yaml` package-data. |

**Stage 3 Gate / Acceptance Criteria:**
- All 9 new capabilities pass offline mocked-HTTP tests, respect `ScopeConfig` & `PASSIVE` profile, and record distinct `upstream_origin` values.
- `repo_secrets` masks matched secrets everywhere (raw token never persisted in SQLite, `raw/`, or dossier).
- `doc_metadata` extracts author/path/emails from test PDF + DOCX fixtures, strips XXE `<!DOCTYPE`/`<!ENTITY>`, and rejects OOXML/PDF payloads exceeding `25 MiB` uncompressed (`MAX_DOC_UNCOMPRESSED_BYTES`).
- `cve_enrich` attaches CVSS/EPSS/KEV attributes onto `nuclei_scan` `VULNERABILITY` entities; `cloud_buckets` pivots off `ORGANIZATION`; `repo_secrets` pivots off `REPOSITORY`.
- HTTP 429 with `Retry-After: 2` triggers AIMD decay + bounded wait (never a 24h global lockout); two concurrent tools targeting the same host obey `target_max_rps`.
- Every one of the 10 YAML correlation rules fires on its positive fixture and produces 0 findings on negative fixture, each citing `>= 1` immutable `artifact_id`.

---

### Stage 4 — White-Label Deliverables, Open-Core Licensing & Split Packaging *(Week 4)*
**Goal:** Ship boardroom-ready client PDF/DOCX exports, legally clean Apache-2.0 vs. `ee/` separation, and zero-GPL/NPSL commercial Docker images.

| Action | Exact File Paths | Key Changes |
|---|---|---|
| **ADD (Licensing)** | `LICENSE`, `NOTICE`, `THIRD_PARTY_LICENSES.md`, `ee/__init__.py`, `ee/LICENSE-COMMERCIAL.md`, `ee/licensing.py` | Apache-2.0 root license + attribution `NOTICE`. `THIRD_PARTY_LICENSES.md` separating permissive deps from excluded NPSL/GPL/AGPL tools. Offline Ed25519-signed license validator in `ee/licensing.py` (zero phone-home; fail-closed to community mode). |
| **ADD (EE Reports)** | `ee/reporting/__init__.py`, `ee/reporting/branding.py`, `ee/reporting/pdf.py`, `ee/reporting/docx.py` | `BrandingConfig` (agency name, Pillow-validated PNG/JPEG logo — no SVG, brand colors, client/assessor/engagement/SOW metadata, TLP banner, confidentiality footer). Pure-Python **ReportLab** PDF + **`python-docx`** DOCX renderers: cover page, RoE attestation box, executive risk scorecard, Top Correlated Attack-Path Findings, prioritized CVE/EPSS/KEV table, evidence-cited claims (`[artifact_id]`), contradictions/gaps, SHA-256 evidence appendix. **`ee/reporting/docx.py` uses native Word heading (`Heading 1`–`Heading 3`), `Normal` body, and named table styles** (no frozen layout frames or inline XML layout hacks) so pentest agencies can edit and paste sections into house Word templates cleanly. Full `redact_pii=True` support reusing `hub/bundle.py::redact_pii_text`. |
| **ADD (Packaging)** | `Dockerfile.community-oss`, `tests/test_v30_stage4_deliverables_packaging.py` | Opt-in standalone OSS community image bundling copyleft binaries (`nmap` NPSL, `whatweb` GPL-2.0, `theHarvester` GPL-2.0, `holehe` GPL-3.0, `ghunt` GPL-3.0, `hydra` AGPL-3.0). Commercial images (`core`, `recon`, `ee`) use a **BYO-host-binary contract** instead (because `runtime.py` executes local subprocesses, not cross-container RPC). |
| **MODIFY** | `hub/reporting.py`, `hub/service.py`, `hub/api/deps.py`, `hub/api/cases.py`, `hub/cli.py` | Lazy pluggable dispatch for `pdf`/`docx` to `ee.reporting` (returns clean HTTP `402`/`501` hint in OSS-only builds). Add `--branding <yaml>` & `--redact-pii` to CLI `report` and `POST /api/investigations/{target_id}/report/export`. |
| **MODIFY** | `Dockerfile`, `docker-compose.yml` | Split `Dockerfile` into: `core` (pure Apache-2.0 `hub/`), `recon` (permissive-only SHA-256-verified binaries: `subfinder`, `nuclei`, `ffuf`, `amass`, `gitleaks`, `maigret`, `h8mail`, `tesseract-ocr`), and `ee` (overlays `ee/` + `reportlab` + `python-docx`). All commercial targets enforce the **BYO-host-binary contract** for external NPSL/GPL/AGPL tools. Remove `--unsafe-no-auth` default from `docker-compose.yml` (require `AI_OSINT_HUB_API_TOKEN`); define profiles `core`, `recon`, `ee`, `community-oss`, `ai`. |
| **MODIFY** | `pyproject.toml`, `requirements.txt`, `hub/__init__.py`, `.github/workflows/ci.yml`, `AGENTS.md`, `README.md`, `CHANGELOG.md` | Switch `license = "Apache-2.0"`, add `license-files = ["LICENSE", "NOTICE"]`, bump version to `3.0.0a1`, add `[ee]` extra, keep OSS wheel `include = ["hub*"]` strictly free of `ee/`. Add CI jobs: import-boundary check (`hub/` never hard-imports `ee/`), container binary-license audit (assert `nmap`/`whatweb`/`hydra`/`theHarvester`/`holehe`/`ghunt` absent from `core`/`recon`/`ee`), CycloneDX SBOM, Bandit `-ll`, and Trivy scan. |

**Stage 4 Gate / Acceptance Criteria:**
- OSS wheel built with `python -m build --wheel` contains **zero** `ee/*` files and passes 100% of core tests with `ee/` removed from `sys.path`.
- Static AST test proves zero top-level `import ee` / `from ee` statements in `hub/`.
- Valid test EE license produces non-empty valid PDF (`%PDF-`) and DOCX (`PK` + `word/document.xml` using native `Heading 1`–`Heading 3` and table styles) containing custom logo, agency/client/assessor metadata, TLP banner, RoE ID, correlated findings, and `[artifact_id]` citations.
- `--redact-pii` PDF/DOCX export scrubs test email, phone, person name, GPS, and token strings with zero leakage.
- Missing/invalid EE license fails closed cleanly (never crashes OSS MD/JSON/HTML exports).
- `docker build --target core` & `--target recon` succeed non-root (`uid=10001`) and `which nmap whatweb hydra theHarvester holehe ghunt` exits non-zero in both.
- `docker-compose.yml` refuses startup when `AI_OSINT_HUB_API_TOKEN` is unset on non-loopback bind.

---

## 4. Verification Matrix & Milestone Timeline

| Week | Stage | Primary Deliverable | Gate Command |
|---|---|---|---|
| **W1** | Stage 1 | Trust, lineage, IP pinning, CIDRs/`deny_urls`, encrypted vault, dead-weight prune | `pytest -q tests/test_v30_stage1_trust_scope.py` + full suite |
| **W2** | Stage 2 | Signed `RoEEnvelope` + `policy_audit_log` hash chain + `ProofPack` v1 + `verify-bundle` | `pytest -q tests/test_v30_stage2_roe_proofpack.py` + full suite |
| **W3** | Stage 3 | 9 high-signal collectors, OPSEC proxy, AIMD + per-host RPS, 10 YAML correlation rules | `pytest -q tests/test_v30_stage3_discovery_correlation.py` + full suite |
| **W4** | Stage 4 | Apache-2.0/`ee/` split, ReportLab PDF + native-styled DOCX branding, clean Docker + `Dockerfile.community-oss` + SBOM | `pytest -q tests/test_v30_stage4_deliverables_packaging.py` + wheel + Docker audit |

*After Stage 4 gate passes: tag `v3.0.0-alpha.1` and onboard first 3–5 consultancy design partners.*
