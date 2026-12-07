# AI OSINT Hub (v2.2.0) — Competitive & Commercial Readiness Audit

> **Audit Classification:** Internal Product & Architecture Strategy (Read-Only Analysis)  
> **Target Repository:** `ai_osint_hub` @ commit `9662f4c` (branch `feat/v2.2.0-hardening`)  
> **Audit Date:** 2026-12-07  
> **Perspective:** Principal Security Architect & B2B Cybersecurity Product Strategist  
> **Codebase Snapshot:** 210 tracked files | 114 files / 41,801 LOC in `hub/` | 51 files / 16,329 LOC in `tests/` (805 pytest tests collected) | 3 files / 4,748 LOC in `hub/static/workbench/` (`app.js`: 3,114 LOC) | 36 registered capabilities (20 Python-native builtins, 16 subprocess binaries) | 33 `/api/*` REST routes | 20 stdio MCP tools | 25 top-level CLI subcommands | License: `MIT` (`pyproject.toml:11`)

---

## Executive Verdict

**`ai_osint_hub` v2.2.0 is NOT a toy wrapper — its epistemic state machine, prompt-injection quarantine, and pre-spawn policy gate are better engineered than 90% of open-source OSINT projects. It is ALSO completely unsellable to a B2B enterprise today.**

If you put v2.2.0 in front of a CISO, Head of Pentesting, or Procurement Security team tomorrow, the demo will impress them for five minutes on discipline and UX — and then the deal will stall permanently on three realities:

1. **Discovery depth loses to free OSS:** BBOT (v3.x), IntelOwl (v6.x), and Osmedeus/reconFTW find dramatically more high-value attack surface, secrets, dangling cloud/DNS assets, and document/file artifacts at higher throughput. Only **9 of 20** ERKG entity types can trigger a live follow-on pivot (`hub/models.py:35-59`, `hub/tools/capabilities.py:685-1371`).
2. **A subtle epistemic flaw undermines our core promise:** `hub/erkg/confidence.py:46-54` equates *different tool names* with *independent evidence sources*. Because `crtsh_lookup`, `theharvester` (`-b crtsh,...`), `subfinder`, and `amass` share upstream Certificate Transparency logs (`crt.sh`), a single upstream record is falsely promoted to `CORROBORATED` / `CONFIRMED` (`0.85–0.99`).
3. **Zero enterprise B2B table stakes (`2.0 / 10`):** Single static bearer token (`AI_OSINT_HUB_API_TOKEN`), zero SSO/RBAC/multi-tenancy, plaintext API keys on disk, per-case isolated SQLite DBs with no cross-case graph and zero declared `FOREIGN KEY` constraints, volatile in-process `asyncio.create_task` scans lost on restart, zero scheduled monitoring, zero STIX 2.1 / TAXII / MISP / OpenCTI / Slack / Jira / SIEM connectors, unsigned case bundles, incomplete `Dockerfile` `full` image (missing `subfinder`, `nuclei`, `ffuf`, `amass`), and hardcoded Gruvbox cream HTML reports with no PDF/DOCX white-labeling.

**Overall Score:** **4.25 / 10** (unweighted) | **3.75 / 10** (B2B revenue-weighted).  
**Strategic Recommendation:** Do **not** chase 200 redundant API wrappers to imitate SpiderFoot or IntelOwl. Double down on our three defensible architectural strengths — **epistemic rigor, signed scope/policy auditability, and privacy-safe cross-modal forensics** — and execute a focused 3-release v3.0 roadmap aimed first at **Red Team / Pentest Consultancies & MSSPs** and second at **Corporate Fraud, Due Diligence & Executive/Brand Protection Teams**.

---

## 1. Honest Scorecard (1–10 per Dimension)

### Benchmark Cohort (Verified 2026 Baseline)

| Benchmark | Primary Category | 2026 Maturity & Key Anchor Facts |
|---|---|---|
| **SpiderFoot v4.0** (`smicallef/spiderfoot`) | Legacy OSINT Automation | 200+ modules, ~37 declarative YAML correlation rules (`correlations/`), SQLite backend. Last major OSS release v4.0 (April 2022); SpiderFoot HX acquired by Intel 471 (Nov 2022). Sporadic OSS maintenance; noisy aging scrapers. |
| **BBOT v3.x** (`blacklanternsecurity/bbot`) | Recursive ASM / Hacker OSINT | 80+ maintained modules, async event-chaining engine, strict Pydantic module config, separated `-t` target/scope vs. `-s` seeds, `blastdns 2.0` (replacing `massdns`), core CDN/WAF port filtering, `baddns` takeover checks, `cloudcheck`, `excavate` + custom YARA (`-cy`), YAML presets, Neo4j/Elastic/Splunk/Slack outputs. |
| **IntelOwl v6.x** (`intelowlproject/IntelOwl`) | Observable & File Enrichment | Certego-backed; 200+ analyzers (IP/domain/URL/hash + PE/ELF/Mach-O/PDF/OLE/sandbox), standardized `CTIConnector`s (MISP, OpenCTI, Slack), playbooks, Django + PostgreSQL + Celery workers + React GUI, 2026 self-hosted LLM/Ollama chatbot integration. |
| **OpenCTI v6.x + EE** (Filigran) | Enterprise CTI Knowledge Graph | Native STIX 2.1 graph, TAXII 2.1 client/server/push, 400+ connectors, stateless Node.js/GraphQL + Elasticsearch/OpenSearch + RabbitMQ + Redis + MinIO + Python workers, configurable 0–100 confidence (Admiralty/Objective scales), RBAC, SSO, TLP/PAP markings, audit logs, EE playbooks & PIRs. |
| **Osmedeus & reconFTW** | Declarative Recon Pipelines | Osmedeus: declarative YAML (`kind: module` / `kind: flow`), local/Docker/SSH/Redis master-worker cloud fleets, incremental diff scanning. reconFTW: 80+ chained recon/vuln tools, Axiom distributed scaling, diff mode. |
| **Commercial Bar** (Maltego, ShadowDragon, Recorded Future, Doppel) | Enterprise Link Analysis, SOCMINT, TIP, DRP/SED | **Maltego** (~EUR 3K–7.5K/seat/yr): *Graph/Search/Monitor/Evidence* + Hub. **ShadowDragon** (~USD 8K–12K+/yr entry): *SocialNet* (200+ networks) + *Horizon* (225+ sources, 1,500+ pivots). **Recorded Future** (acquired by Mastercard for USD 2.65B, Dec 2024; USD 40K–500K+ ACV): *Intelligence Graph*. **Doppel** (mid-5- to 6-figure SaaS ACV): AI-native Social Engineering Defense (DRP + takedowns + deepfake/impersonation + HRM + agentic inbox). |

### Dimension-by-Dimension Scorecard (1 = Absent / Broken, 5 = Viable OSS, 8 = Production Grade, 10 = Category Leader)

| Dimension | B2B Weight | `ai_osint_hub` v2.2.0 | SpiderFoot v4.0 | BBOT v3.x | IntelOwl v6.x | OpenCTI v6.x (+EE) | Osmedeus / reconFTW | Commercial Bar |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| **1. Collection Breadth & Signal-to-Noise** | 20% | **3.5** | 6.5 | 8.5 | 8.5 | 8.0 | 8.0 | 9.5 |
| **2. Recursive Pivoting & Scan Performance / Scale** | 15% | **4.0** | 4.5 | 9.0 | 7.0 | 8.5 | 8.5 | 9.0 |
| **3. Epistemic Rigor, Graph & Correlation Engine** | 15% | **6.0** | 5.5 | 5.5 | 5.0 | 9.0 | 3.0 | 8.5 |
| **4. Authorized Red Team Validation & Scope Auditability** | 15% | **5.5** | 2.5 | 7.5 | 3.0 | 2.0 | 7.0 | 7.5 |
| **5. Visual / Identity / Document Forensics** | 10% | **4.5** | 3.0 | 4.5 | 8.5 | 4.0 | 3.5 | 9.0 |
| **6. Enterprise B2B Readiness** | 25% | **2.0** | 3.5 | 5.5 | 7.5 | 9.5 | 5.0 | 9.5 |
| **Unweighted Average** | — | **4.25** | 4.25 | 6.75 | 6.58 | 6.83 | 5.83 | 8.83 |
| **B2B Revenue-Weighted Score** | 100% | **3.75** | 4.23 | 6.85 | 6.78 | 7.38 | 5.88 | 8.95 |

### Why Each `ai_osint_hub` Score Is Capped Where It Is

- **Collection Breadth & Signal-to-Noise (`3.5 / 10`):** 36 total tools (`hub/tools/capabilities.py`), heavily overlapping on passive subdomains (`amass`, `subfinder`, `theharvester`, `crtsh_lookup`), username lookups (`maigret`, `sherlock`), and directory fuzzing (`gobuster`, `ffuf_fuzz`). Three binaries are `invocation_verified=False` (`hydra`, `phoneinfoga`, `sherlock`). Hardcoded toy caps gut real recall (`maigret --top-sites 50` despite describing "2500+ social platforms", `wayback_cdx` 100 URLs, `common_web.txt` 147 lines). Missing nearly every high-signal 2026 ASM/CTI/secret/corporate/SOCMINT feed.
- **Recursive Pivoting & Scan Performance / Scale (`4.0 / 10`):** Deterministic `PivotScorer` (`hub/investigation/pivot.py`) and deduplicated execution ledger are well designed, but default execution is single-threaded sequential (`parallel_pivots=1`, `hub/models.py:628`), capped at tiny defaults (`max_iterations=20`, `max_tool_calls=30`, `max_entities=500`, `hub/models.py:582-624`), buffered unboundedly in RAM (`process.communicate()` at `hub/tools/runtime.py:510-511`), non-distributed, lacks adaptive rate limiting or per-target host throttling, and hits dead-end sinks on 50% of entity types.
- **Epistemic Rigor, Graph & Correlation Engine (`6.0 / 10`):** Our strongest differentiator structurally (closed 6-state enum, mandatory SHA-256 artifacts, contradictions, hypotheses, prompt-injection quarantine, pure-Python graph analytics). Prevented from scoring `8+` by: (a) circular corroboration via shared upstream `crt.sh`, (b) zero declarative YAML correlation rules, (c) zero cross-case graph, (d) no temporal decay or Admiralty/source-lineage weighting, and (e) brittle entity resolution (28-entry suffix table, no Public Suffix List).
- **Authorized Red Team Validation & Scope Auditability (`5.5 / 10`):** Excellent deterministic pre-spawn gate (`hub/security/policy.py`) and 3 operational profiles. Held back by exact-string-only `allow_ips` (no CIDRs/ASNs/URL paths), missing API/MCP deny-list inputs, DNS-rebinding TOCTOU in `fetch_safe`, zero maintenance windows or signed RoE contracts, unsigned `.osintcase.zip` manifests, unconfigurable scanner flags, zero proxy/Tor egress control, and an incomplete `Dockerfile` `full` image.
- **Visual / Identity / Document Forensics (`4.5 / 10`):** Strong privacy-first *image* slice (EXIF/XMP/IPTC/GPS, pure-Python dHash/pHash, local ONNX CLIP, scrubbed OCR, EXIF stripping, biometric refusal). Dragged down by zero PDF/Office document forensics, zero binary/archive/YARA inspection, zero headless browser screenshots/visual diffing, zero video/audio/C2PA checks, and zero mainstream SOCMINT coverage (no LinkedIn, X, Telegram, Discord, Instagram, TikTok).
- **Enterprise B2B Readiness (`2.0 / 10`):** Fails standard SOC 2 / ISO 27001 vendor security reviews immediately: no user auth/SSO/RBAC/multi-tenancy, plaintext secret files, single-case SQLite without foreign keys, volatile `asyncio.create_task` jobs, 0.4s polling SSE with 120s timeout, zero continuous monitoring, zero STIX/TAXII/MISP/OpenCTI/SARIF/SIEM/webhook outputs, no white-label PDF/DOCX reports, stdio-only MCP, no OpenTelemetry/Prometheus, and `MIT` license with zero open-core protection.

```mermaid
flowchart LR
    subgraph Today["v2.2.0 Actual Position"]
        A["Strong Epistemic & Sandbox Core<br/>(6.0 / 5.5)"]
        B["Thin Collectors & No Scale<br/>(3.5 / 4.0)"]
        C["No Enterprise Platform Layer<br/>(2.0)"]
    end
    subgraph Gap["Why Buyers Churn Today"]
        D["Fewer Findings than BBOT / IntelOwl"]
        E["Fails Security & SSO Questionnaire"]
        F["No Client-Ready PDF or SIEM Sync"]
    end
    A --> D
    B --> D
    C --> E
    C --> F
```

---

## 2. What We Actually Do Better or Uniquely Today

Every item below is a verified, real engineering advantage backed by current code in commit `9662f4c` — zero roadmap promises, zero marketing fluff.

1. **DB-Enforced Closed Epistemic State Machine & First-Class Contradiction Ledger**
   - `hub/models.py:91-99, 146-175, 392-480`, `hub/erkg/confidence.py:72-102`, `hub/erkg/store.py:130-174`
   - SQLite `CHECK` constraints enforce exactly 6 closed `EpistemicStatus` values (`CONFIRMED`, `CORROBORATED`, `SINGLE_SOURCE_LEAD`, `HYPOTHESIS`, `CONTRADICTED`, `COLLECTION_FAILURE`). Every non-hypothesis `Claim` requires `>= 1` immutable `EvidenceArtifact` (SHA-256 hashed). `SEED_SOURCE` (`"seed"`) is explicitly stripped from independent collector counts (`hub/erkg/confidence.py:85-87`). Functional predicates trigger persisted `Contradiction` rows with analyst resolution metadata (`winning_claim_id`, `resolution_note`, `resolved_at`).
   - *vs. Benchmarks:* Neither SpiderFoot, BBOT, IntelOwl, Osmedeus, nor reconFTW tracks formal epistemic closure, mandatory artifact citations per assertion, or explicit claim-vs-claim contradictions.

2. **Indirect Prompt-Injection Quarantine for Both Text *and* Multimodal Visual AI (`AI_INFERRED` Isolation)**
   - `hub/security/quarantine.py:1-230`, `hub/ai/reflection_runner.py:1-120`, `hub/tools/builtin/media_forensics.py:102-120`, `hub/reporting.py:74`, `hub/models.py:25-29`
   - All untrusted OSINT strings and EXIF/XMP/IPTC/OCR/VLM captions are stripped of ANSI/control bytes, neutralized against tag escape, wrapped in `<untrusted_osint_data>` or `<untrusted_visual_data>`, and audited by deterministic injection heuristics (`detect_injection` / `detect_visual_injection`) surfaced directly in dossiers. Stage-2 AI reflection outputs are strictly tagged `AI_INFERRED` and restricted to capped hypotheses (`<= 0.35`); the LLM cannot run tools directly or promote claims to `CONFIRMED`.
   - *vs. Benchmarks:* Far safer than naive agentic LLM scanners and provides stronger provenance isolation than IntelOwl's 2026 LangChain chatbot layer.

3. **Deterministic Pre-Spawn Policy Gate & Subprocess Sandbox**
   - `hub/security/policy.py:399-535`, `hub/tools/runtime.py:53-80, 159-174, 255-332, 542-568`, `hub/models.py:203-231`
   - Every capability runs through one Python gate before spawn: dual-gate `INTRUSIVE_BLOCKED` + `authorization_required`, 3 operator profiles (`PASSIVE` blocks all `touches_target=True`, `STANDARD` permits scoped direct probes, `DEEP` unlocks active recon), `shell=False` via `create_subprocess_exec`, `stdin=DEVNULL`, allowlisted minimal child environment (`_ENV_ALLOWLIST`), ephemeral per-run scratch directories, isolated per-tool `tool_home`, and full process-tree kill on timeout (`taskkill /F /T` on Windows, `os.killpg(SIGKILL)` on POSIX).
   - *vs. Benchmarks:* Cleaner policy isolation than SpiderFoot, Osmedeus (which runs arbitrary YAML `bash` steps), and reconFTW (shell script orchestration).

4. **Honest 7-State Tool Availability & Crash-Recoverable Transactional Execution Ledger**
   - `hub/models.py:178-200, 234-243, 487-501`, `hub/tools/capabilities.py:432-451`, `hub/investigation/engine.py:1482-1582`, `hub/erkg/store.py:176-190, 295-311`
   - Capabilities never fabricate mock output when broken or missing keys; `AvailabilityReason` separates `ready`, `not_implemented`, `dependency_missing`, `provider_unavailable`, `configuration_missing`, `blocked_by_policy`, and `execution_failed`. Every pivot iteration executes inside an atomic `BEGIN IMMEDIATE` transaction (`_claim_pivot_execution` / `_prepare_execution_outcome` / `_commit_pivot_iteration`) with `lease_expires_at` crash recovery and `(investigation_id, entity_id, tool_id, param_hash)` deduplication.

5. **Privacy-by-Design Visual Forensics with Explicit Biometric Refusal**
   - `hub/tools/reverse_image.py:37-39, 218-241`, `hub/tools/visual_harvester.py:1-120`, `hub/tools/builtin/media_forensics.py:122-186`, `hub/ai/embeddings.py:66-97`, `hub/erkg/analytics.py:755-865`
   - Zero auto-upload of private photos; outbound reverse-image search (`serpapi`/`tineye`) requires explicit per-image `allow_external_upload=True` + BYOK key and re-encodes via Pillow to strip EXIF/XMP/IPTC/GPS first. Explicitly blocks `pimeyes`, `clearview`, `facecheck`, `facial_recognition`, and `face_search` (a genuine EU AI Act / GDPR Article 9 / Illinois BIPA compliance advantage). Combines pure-Python 64-bit dHash/pHash with optional offline ONNX `fastembed` CLIP vectors (`Qdrant/clip-ViT-B-32-vision`) and forces `lead_disclaimer` + `confidence <= 0.45`.

6. **Hardened, Snapshot-Redacted Portable Case Bundles (`.osintcase.zip`)**
   - `hub/bundle.py:1-250`
   - Exports a WAL-safe SQLite snapshot and scrubs `PERSON`, `EMAIL`, `PHONE`, GPS `LOCATION`, API tokens, and case titles inside a *temporary* DB copy (never mutating live data), omitting `media/` unless explicitly requested with stripped re-encoding. Imports enforce strict Zip-Slip, symlink, decompression-bomb (`50 MB` compressed, `150 MB` uncompressed, `50x` ratio, `500` members), SVG XSS, and Pillow re-validation checks.

7. **Single-Registry 4-Surface Parity + Native MCP App View + Cross-Platform Offline Test Rigor**
   - `hub/tools/capabilities.py:541-658`, `hub/service.py`, `hub/cli.py`, `hub/api/`, `hub/mcp_server.py:69-772`, `.github/workflows/ci.yml:16-49`
   - One Pydantic capability registry auto-generates LLM schemas, CLI tables, REST status rows, and MCP definitions. Shared `InvestigationService` backs CLI (25 commands), REST (33 routes), stdio MCP (20 tools including interactive `open_workbench_view`), and the zero-`innerHTML` web workbench. Validated by **805 deterministic offline pytest tests** across Ubuntu, Windows, and macOS (Python 3.11 & 3.13).

> **Reality Check:** Every advantage above is a **trust and safety foundation**, not a standalone purchase trigger. CISOs do not sign USD 50K purchase orders for clean `CHECK` constraints if the tool finds 10x fewer exposures than BBOT and cannot push alerts to Jira, authenticate via Okta, or export a branded PDF.

---

## 3. Critical Capability & Architecture Gaps ("Why a CISO or Pentest Firm Wouldn't Buy v2.2.0 Yet")

### 3A. Technical, OSINT & Red Team Gaps

| Severity | Gap | Exact Evidence in `ai_osint_hub` | Competitor Bar | Churn / Deal-Loss Impact |
|---|---|---|---|---|
| **P0** | **Circular Corroboration (Shared-Upstream Inflation Bug)** | `hub/erkg/confidence.py:46-54` collapses sources strictly by `source_tool` string. `theharvester` uses `-b crtsh,...` (`hub/tools/capabilities.py:763`), `crtsh_lookup` (`:1203`), `subfinder` (`:1284`), and `amass` (`:852`) all query `crt.sh`. Also `confidence_explanation()` (`hub/erkg/confidence.py:138`) checks `len(unique) == 1` without excluding `SEED_SOURCE`. | OpenCTI tracks source objects + Admiralty reliability independently. | Destroys the flagship "epistemic rigor" claim the moment a senior analyst audits why a stale CT log entry got `CONFIRMED (0.92)`. |
| **P0** | **50% Dead-End ERKG Schema (10 of 20 `EntityType`s Unpivotable)** | Out of 20 types in `hub/models.py:35-59`, **10** (`person`, `organization`, `repository`, `social_profile`, `breach_record`, `crypto_address`, `credential`, `port`, `location`, `vulnerability`) are accepted by **zero** tools in `hub/tools/capabilities.py:685-1371`. `service` only feeds `INTRUSIVE_BLOCKED` `hydra`, leaving only **9** live pivotable types. `crypto_address` has zero producers *and* zero consumers. | BBOT chains 30+ event types across cloud, web, code, tech, DNS, and vulns; OpenCTI enriches full STIX 2.1 objects. | Autonomous recursion stalls immediately after discovering an org, GitHub repo, vulnerability, or social profile. |
| **P0** | **Missing High-Signal Collectors (ASM, CTI, Secrets, Docs, Corporate, Dark Web)** | See detailed missing-collector matrix below. `photon_crawler` (`hub/tools/builtin/photon_crawler.py:68,182`) only passively regexes bucket *links* from root HTML/`robots.txt`/`sitemap.xml` — no permutation or ACL testing. `snscrape` (`hub/tools/capabilities.py:819-835`) probes GitLab, Reddit, Keybase, HackerNews, **Lichess, Chess.com**, Dev.to, Mastodon, Medium. `darkweb_ahmia` (`:1182`) is clearnet-only. | BBOT (`baddns`, `cloudcheck`, `excavate`+YARA, `gowitness`), IntelOwl (200+ analyzers incl. file/doc forensics), ShadowDragon (200+ SOCMINT networks), reconFTW (80+ tools). | Paying buyers compare scan output side-by-side against BBOT or reconFTW; missing a dangling S3 bucket, leaked AWS key, or CISA KEV vulnerability loses the PoC instantly. |
| **P0** | **Zero Declarative Correlation & Playbook Engine** | No YAML correlation rules, no attack-path chaining (`SUBDOMAIN -> IP -> PORT -> SERVICE -> VULNERABILITY` + EPSS/KEV), no custom methodology workflows. Only fixed Python hypotheses (`hub/investigation/hypotheses.py`). | SpiderFoot v4.0 ships 37 YAML correlation rules; Osmedeus ships declarative `kind: module` / `kind: flow` YAML; IntelOwl ships playbooks; OpenCTI EE ships no-code automation playbooks. | Buyers get raw entity tables instead of prioritized, actionable security findings ("public exposed admin panel + expired cert + high EPSS CVE"). |
| **P1** | **Hardcoded Toy Scanner Caps & Redundant/Unverified Tools** | `maigret` hardcoded to `--top-sites 50` (`hub/tools/capabilities.py:710`) while description claims `"2500+ social platforms"` (`:702`); `common_web.txt` is **147 lines** (`hub/static/wordlists/common_web.txt`); `nmap` hardcoded to `-sV --top-ports 100 -T4` (`:848`); `nuclei_scan` lacks `-rl`, `-c`, `-tags`, and DoS/intrusive template exclusion (`:1318`); `amass` hardcoded to `-timeout 2` (`:864`); `wayback_cdx` capped at 100 URLs (`:1179`); `hashcat` hardcoded to `--show` potfile lookup only (`:921`); `hydra` accepts only single `-l`/`-p` (`:938-941`, unverified); `sherlock` (`:784`) & `phoneinfoga` (`:816`) unverified. | BBOT presets & Pydantic per-module config; Osmedeus parameterized CLI flags; reconFTW tuned multi-tier wordlists & nuclei controls. | Pentesters immediately reject scanners whose port ranges, wordlists, templates, and rate limits cannot be tuned per engagement. |
| **P1** | **Zero OPSEC Egress, Proxy, or Tor Support** | `hub/tools/builtin/_http.py:48, 64-74` hardcodes `USER_AGENT = "AI-OSINT-Hub/2.2 (+https://github.com/hamidaliyev091/ai_osint_hub)"` with zero HTTP/SOCKS5/Tor proxy config, zero UA/header policy, and zero egress IP binding for subprocesses. | SpiderFoot Tor/SOCKS support; BBOT HTTP proxy & custom headers; enterprise red team cloud redirectors. | Target WAFs/SOCs trivially fingerprint, block, or attribute the consultancy's corporate IP address; red teams fail stealth engagements; `.onion` sources are unreachable. |
| **P1** | **No Adaptive Rate Limiting, No Per-Target Cap, Blunt 24h Lockout** | `hub/tools/runtime.py:310` uses a static per-tool `TokenBucket` — zero AIMD / 429 decay and **zero unified per-target-host RPS cap** (6 tools can hammer the same host simultaneously). `hub/tools/cooldown.py:36` locks out only 4 API tools for a flat **24 hours** (`rate_limit_cache.json`) on a single 429, ignoring `Retry-After` or per-minute quotas (e.g., VirusTotal 4 req/min). | BBOT & reconFTW adaptive throttling & WAF evasion; Osmedeus per-module concurrency controls. | Triggers unintended target DoS/WAF bans *and* disables paid API integrations for 24h after one transient burst. |
| **P1** | **Memory, Concurrency & Graph-Algorithm Scaling Limits** | `process.communicate()` (`hub/tools/runtime.py:510-511`) buffers unbounded subprocess stdout/stderr in Python RAM. Default `parallel_pivots=1` (`hub/models.py:628`), `max_entities=500` (`:624`). Pure-Python Brandes betweenness (`hub/erkg/analytics.py:49-89`) is $O(V \cdot E)$ and `correlate_visual_assets` (`:802-838`) is $O(N^2)$ inline on request. | BBOT async streaming + `blastdns 2.0`; OpenCTI indexed Elasticsearch graph. | A single noisy `nuclei`, `ffuf`, or `subfinder` scan on an enterprise domain OOMs the API process or stalls the UI. |
| **P1** | **Policy, SSRF & Scope Hardening Gaps** | (1) `fetch_safe` (`hub/tools/builtin/_http.py:192-198`) resolves DNS in `assert_safe_host()` then lets `httpx` re-resolve without IP pinning (**DNS-rebinding TOCTOU**). (2) `allow_ips` (`hub/security/policy.py:287`) is exact string match only — **no CIDR (`198.51.100.0/24`) or ASN support**. (3) `deny_urls` is documented in `AGENTS.md` but **missing** from `ScopeConfig` (`hub/models.py:546-574`). (4) Web `InvestigateRequest` (`hub/api/deps.py:69-92`) and MCP `investigate()` (`hub/mcp_server.py:70-88`) do **not** expose `deny_domains`, `deny_entities`, `allow_ips`, `allow_entities`, or `allow_intrusive`. (5) `hub/toolchain/provision.py:48-49` downloads `phoneinfoga` latest release without SHA-256/GPG verification. | BBOT strict CIDR/domain allow/blacklist + target/seed separation; commercial PTaaS RoE engines. | A client hands over a `/22` CIDR and an excluded `/checkout` URL path — v2.2.0 literally cannot represent or enforce either via the Web UI/API. |
| **P2** | **Fragile Entity Resolution, Legacy NLP & Code/Doc Drift** | Hardcoded 28-entry `_MULTI_LABEL_SUFFIXES` (`hub/erkg/resolution.py:27-32`) instead of Mozilla Public Suffix List (misclassifies e.g. `*.s3.amazonaws.com`, `*.github.io`, `*.azurewebsites.net`, `*.co.il`). `hub/intake.py:20` calls legacy `hub/cooking.py:30-35` with a hardcoded 26-name `_COMMON_NAMES` list and ruff lint ignores (`pyproject.toml:54`). Doc drift: `hub.toolchain.wrappers` referenced in `hub/tools/locator.py:6-19` & `hub/toolchain/provision.py:12-14` does not exist; `docs/ARCHITECTURE.md:39` lists wrong `AvailabilityReason` strings (`available`/`config_missing`/`policy_blocked` vs. `ready`/`configuration_missing`/`blocked_by_policy` in `hub/models.py:237-242`); `hub/models.py:36` says `+ 6` extensions (there are 7); `hub/reporting.py:45-49` omits `"vulnerability"` from `_ENTITY_ORDER` (dropping CVEs to the bottom of reports!). | PSL-backed normalization everywhere (`tldextract`); NER/structured intake. | Multi-tenant cloud subdomains collapse onto `amazonaws.com` instead of distinct tenant hosts; CVEs bury below generic URLs in dossiers. |

#### High-Signal Missing Collector Matrix (vs. 2026 Bar)

- **Cloud & DNS Security:** Active S3 / Azure Blob / GCS / Cloudflare R2 bucket permutation & public ACL check; dangling DNS / subdomain takeover (`baddns`-equivalent: CNAME, NS, MX, TXT, delegation); DNS AXFR check; SPF/DKIM/DMARC exploitability grading; passive DNS history (SecurityTrails / Validin); `dnstwist` typosquat / IDN homograph monitoring.
- **CTI Reputation & Vulnerability Prioritization:** Dedicated URLScan.io API (DOM + verdicts + screenshots), AlienVault OTX, GreyNoise, AbuseIPDB, ThreatFox / URLhaus / MalwareBazaar, **NVD + FIRST EPSS + CISA KEV** (to prioritize `VULNERABILITY` nodes), JARM / JA4 TLS fingerprinting.
- **Secrets & Code Exposure:** TruffleHog / Gitleaks secret scanning on discovered `REPOSITORY` entities + JS bundles; YARA signature engine on HTTP responses and downloaded files (BBOT `excavate` parity).
- **Document & Web Visual Forensics:** PDF / DOCX / XLSX / PPTX / ODT / RTF metadata, author usernames, internal file paths, printer names, embedded hyperlinks (ExifTool / `pypdf` / `oletools`); headless browser screenshot capture & perceptual visual diffing (Playwright / `gowitness`); C2PA provenance metadata; basic archive/binary static inspection.
- **Breach, Stealer Logs & Dark Web:** Have I Been Pwned Enterprise, Hudson Rock Cavalier / SpyCloud / Intelligence X (BYOK stealer-log exposure), Tor SOCKS5 `.onion` fetch, ransomware leak-site / paste monitors.
- **Corporate, Fraud & Blockchain:** OpenCorporates, GLEIF (LEI), SEC EDGAR, UK Companies House, OpenSanctions (OFAC/EU/UN), blockchain address enrichment (backing `EntityType.CRYPTO_ADDRESS`).
- **Real SOCMINT:** Licensed/BYOK connectors for LinkedIn, X/Twitter, Telegram channels, Discord invites, Instagram, TikTok, and domain-linked SaaS footprints.

---

### 3B. Enterprise & Commercial Gaps

| Severity | Enterprise Gap | Exact Evidence in `ai_osint_hub` | What Buyers Require (SOC 2 / DORA / MSSP Bar) |
|---|---|---|---|
| **P0** | **No AuthN, SSO, RBAC, or Multi-Tenancy** | Single static shared env-var bearer token (`AI_OSINT_HUB_API_TOKEN`, `hub/api/deps.py:239-251`). CSRF middleware (`:228-237`) skips validation when `Origin` header is absent. | OIDC / SAML 2.0 / SCIM SSO (Okta, Entra ID), per-user accounts, RBAC (`Admin`, `Lead`, `Analyst`, `Auditor`, `Client Viewer`), scoped rotatable API tokens, isolated MSSP workspaces / tenant RLS. |
| **P0** | **Isolated Per-Case SQLite — No Cross-Case Graph or Postgres** | Every case gets its own `erkg.sqlite3` (`hub/investigation/engine.py:202-206`). `PRAGMA foreign_keys=ON` is set (`hub/erkg/store.py:67`), yet **zero tables** (`:69-231`) define a `FOREIGN KEY` constraint. | PostgreSQL 16+ (with `pgvector` for CLIP/text embeddings), Alembic migrations, real relational integrity, concurrent multi-writer scale, and **tenant-scoped cross-case entity resolution** ("which other cases share this IP, favicon `mmh3`, registrar email, or pHash?"). |
| **P0** | **Volatile In-Process Execution & Polling SSE** | `POST /api/investigations` spawns an unpersisted `asyncio.create_task` (`hub/api/cases.py:564`). Server restart/OOM/deploy silently kills running scans. SSE (`hub/api/cases.py:386-450`) re-opens and polls SQLite every `0.4s` and hard-terminates at `120s` (`hub/api/deps.py:48-50`). | Durable distributed queue (Redis + `arq`/Celery/Temporal), worker autoscaling, graceful cancellation/retries, Redis Pub/Sub push SSE/WebSockets with resumable `Last-Event-ID`. |
| **P0** | **Zero Ecosystem / SIEM / TIP / Ticketing Integrations** | Confirmed zero occurrences across `hub/` for STIX, TAXII, MISP, OpenCTI, SARIF, Splunk, Elastic, Sentinel, Jira, Linear, ServiceNow, Slack, Teams, PagerDuty, or webhooks. No TLP/PAP markings. | STIX 2.1 import/export, TAXII 2.1 client & server, MISP & OpenCTI connectors, SARIF output, SIEM HEC/CEF/JSONL push, Slack/Teams/PagerDuty/Webhook alerts, Jira/Linear ticket sync. |
| **P0** | **No Continuous Monitoring or Incremental Diff Scanning** | `diff_investigations()` (`hub/erkg/analytics.py:650-730`) manually diffs two separate case IDs post-hoc. No scheduler, no baseline-aware incremental rescanning, no alerting rules or suppression. | Scheduled recurring monitors (hourly/daily/weekly), delta-only probing (Osmedeus/reconFTW style), alert routing with deduplication/snooze/SLA tracking — **required for recurring ARR instead of one-off project churn**. |
| **P0** | **No White-Label PDF / DOCX Client Reporting** | `REPORT_FORMATS = {"md", "json", "html"}` (`hub/api/deps.py:53`). `render_html()` (`hub/reporting.py:743-772`) hardcodes Gruvbox Material Light (`#fbf1c7` cream background, `#af3a03` accent) and `"AI OSINT Hub"` branding. | White-label PDF & DOCX exports (custom agency logo, color palette, cover page, SOW scope table, TLP banner, executive risk narrative, CVSS/EPSS/KEV table, remediation tracker, read-only client portal links). |
| **P1** | **Plaintext Secrets at Rest & Missing Enterprise LLM Providers** | `credentials.json` (`hub/credentials.py:345-353`) and `ai_config.json` (`hub/ai/config.py:67-79`) persist raw API keys in plaintext JSON (`chmod 0600` is a no-op on Windows), plus duplicate plaintext `theHarvester` YAML (`hub/credentials.py:381`). `AIProviderKind` (`hub/ai/models.py:15-25`) omits first-class Anthropic Claude, Azure OpenAI, AWS Bedrock, and GCP Vertex AI. | Envelope encryption (AES-256-GCM) backed by KMS / HashiCorp Vault / Azure Key Vault / OS keyring, per-tenant BYOK credential isolation, enterprise cloud LLM endpoints with DPA/zero-data-retention posture. |
| **P1** | **No Immutable Audit Log or Cryptographic Bundle Signatures** | Per-case `iterations` / `execution_ledger` track tool runs, not human actions (views, exports, deletions, credential updates, overrides). `.osintcase.zip` `manifest.json` (`hub/bundle.py:488-503`) contains SHA-256 hashes with **no signature** — tampering + rehashing `manifest.json` passes import undetected. | Append-only hash-chained compliance audit log (actor, IP, tenant, action, RoE ID, timestamp) + Ed25519 / RFC 3161 TSA signed `manifest.json` for legal/regulatory admissibility. |
| **P1** | **Broken Production Docker Image, Insecure Defaults & CI Supply-Chain Gaps** | `Dockerfile` `full` target (`Dockerfile:47-69`) is **missing `subfinder`, `nuclei`, `ffuf`, `amass`, and `phoneinfoga`**, and installs unpinned PyPI CLIs (`:61-67`). `docker-compose.yml:9,27` defaults to `--unsafe-no-auth`. `.github/workflows/ci.yml` has no lockfile (`uv.lock`), SBOM, Trivy, or Bandit scan. | Complete, version-pinned, multi-arch immutable container images (API + core + redteam worker), secure-by-default auth, CycloneDX SBOM, Trivy/Grype gate, cosign image signing, Helm chart. |
| **P1** | **Stdio-Only MCP, Unpaginated API & Weak CSP on `/`** | `hub/mcp_server.py:812` runs `stdio` only. `build_investigation_payload()` (`hub/api/cases.py:298-350`) dumps the entire unpaginated graph + all claims + all 4KB artifact snippets in one JSON payload. `/` CSP (`hub/api/deps.py:260-261`) allows `'unsafe-inline'` for `script-src` and `style-src`. No `/api/v1/` versioning or API rate limiting. | Streamable HTTP MCP + OAuth 2.1 for enterprise remote agent gateways; cursor-paginated `/api/v1/` REST + server-side graph filtering; strict nonce-based CSP (zero `'unsafe-inline'`). |
| **P2** | **God-Files, Vanilla JS Monolith & Zero Observability** | `engine.py` (2,236 LOC), `store.py` (1,627 LOC), `service.py` (1,515 LOC), `capabilities.py` (1,381 LOC), `reporting.py` (1,272 LOC), `demo.py` (1,144 LOC), `app.js` (3,114 LOC vanilla JS without TypeScript or E2E UI tests). Zero OpenTelemetry traces, Prometheus `/metrics`, or structured JSON logging. | Modular domain services, typed frontend with WebGL graph rendering (10K+ nodes), OTel + Prometheus metrics, structured JSON logs with correlation IDs. |
| **P2** | **Unprotected Commercial License (`MIT`)** | `pyproject.toml:11` ships 100% under `MIT`. | Pure MIT lets any consultancy or cloud vendor fork, rebrand, and sell v3.0 with USD 0 paid back. Needs open-core split (e.g., Apache-2.0 core + commercial enterprise license for RBAC/SSO, Postgres multi-tenancy, continuous monitoring, TAXII, white-label PDF, signed RoE `ProofPack`s). |

---

## 4. Originality & Commercial Wedge Analysis

### Why Head-On Cloning Is Commercial Suicide
- **Do not fight BBOT on hacker CLI subdomain speed:** BBOT is free, mature, Rust/Python-accelerated (`blastdns 2.0`), and beloved by offensive engineers.
- **Do not fight OpenCTI on generic SOC Threat Intel Platform (TIP) feeds:** Filigran has 400+ connectors, VC backing, and massive STIX/TAXII community lock-in.
- **Do not fight Recorded Future on proprietary global dark-web crawling:** Mastercard paid USD 2.65B for a decade of proprietary collection infrastructure.

Instead, win the **unoccupied intersection** where *every* incumbent is weak: **legally defensible, evidence-proved, scope-enforced, privacy-safe autonomous investigation combining infrastructure, documents, and visual footprints.**

### The 2 Strongest B2B Buyer Personas

| Attribute | **Persona 1 (Primary Wedge): Red Team / Pentest Consultancies & MSSPs** | **Persona 2 (Secondary Wedge): Corporate Fraud, Due Diligence & Executive/Brand Protection Teams** |
|---|---|---|
| **Target Org Size** | 5–150 consultants (boutique offensive firms, regional Big-4/SI practices, vCISO & MSSP shops) | Mid-market to enterprise fintechs, banks, insurers (cyber underwriting), M&A advisory, corporate security & SIU teams |
| **Economic Buyer** | Managing Partner, Head of Offensive Security, VP Consulting Delivery | CISO, VP Trust & Safety / Special Investigations, Director of Threat Intel, Head of Corporate Security |
| **Trigger Event** | Margin squeeze on fixed-fee pentests + DORA TLPT / TIBER-EU / PCI-DSS 4.0 / NIS2 clients demanding *proof* that automated/AI recon stayed inside signed SOW scope and didn't hallucinate findings | Executive impersonation/deepfake scam, M&A cyber due diligence deadline, GDPR/EU AI Act legal ban on Clearview/PimEyes-style tools, or sticker shock renewing Recorded Future / Maltego seats |
| **Current Painful Stack** | Ad-hoc bash scripts gluing `subfinder` + `bbot` + `nuclei` + `ffuf` + `gowitness` + manual ExifTool + pasting screenshots into Word docs (20–35% billable hours lost) | Maltego (EUR 6.6K–7.5K/seat/yr + paid Hub feeds, manual clicking, zero contradiction tracking) or Recorded Future (USD 75K–500K ACV) / ShadowDragon (legal risk & high noise) |
| **Target ACV & Model** | **USD 18K–75K / yr** (agency platform + per-workspace / concurrent-runner tiers + unlimited client read-only reports) | **USD 35K–120K / yr** (monitored asset/executive packs + continuous drift alerts + BYOK enterprise connectors) |
| **Why We Win Fast** | Fastest time to first dollar: turns 2 days of messy recon + evidence packaging into a 15-minute, RoE-signed, client-ready PDF + verifiable `.osintcase.zip` handover | Highest retention & expansion ARR: continuous monitoring + EU AI Act/GDPR-safe non-biometric visual correlation + court-admissible chain of custody |

*(General enterprise SOC/TIP teams are intentionally **deprioritized** as a primary wedge: they default to OpenCTI or Recorded Future, require 400+ IOC connectors on day one, and suffer 9–18 month procurement cycles.)*

### 3 Original, High-Value Capabilities NO Competitor Executes Well Together

1. **Cryptographically Signed Rules-of-Engagement (RoE) Envelopes + Tamper-Evident `ProofPack`s**
   - *What it is:* Every engagement begins with a signed RoE contract (`RoEConfig` YAML/JSON: authorized domains, CIDRs, ASNs, excluded URL paths, profile cap, active/intrusive switches, UTC maintenance windows, egress proxy constraint, approver identity, SOW hash, expiration timestamp). Every pre-spawn `PolicyDecision` (both **allowed** and **blocked**), executed argv, and raw SHA-256 artifact is appended to a hash-chained ledger and exported inside `.osintcase.zip` signed with **Ed25519 + optional RFC 3161 trusted timestamp**.
   - *Why nobody else has it:* BBOT, Osmedeus, and reconFTW enforce runtime CLI flags with zero cryptographic accountability; OpenCTI and IntelOwl are passive platforms with no offensive RoE gating.
   - *Commercial value:* Eliminates an entire class of legal/insurance liability for pentest firms ("prove you didn't touch our prod billing `/checkout` or scan outside the 02:00–06:00 UTC window") and lets consultancies hand regulated clients a verifiable `verify-proofpack` CLI artifact alongside the PDF report.

2. **Upstream-Lineage Epistemic Engine with Adversarial Prompt-Injection Defense ("Anti-Hallucination Graph")**
   - *What it is:* Upgrades `hub/erkg/confidence.py` from tool-name counting to a formal **Upstream Source Lineage DAG** (separating e.g. `upstream:crt.sh` from `upstream:active_dns`, `upstream:active_tls`, `upstream:rdap`, `upstream:shodan`), adds temporal freshness decay and configurable Admiralty/NATO scoring, surfaces cross-source **contradictions** (`CONTRADICTED`) with signed analyst adjudication, and quarantines all attacker-controlled text/EXIF/OCR/DOM from LLM reflection (detecting & logging adversarial honeypot/DNS-TXT/HTTP-header prompt injections planted to hijack AI recon agents).
   - *Why nobody else has it:* SpiderFoot/BBOT/Osmedeus produce unverified flat sightings; OpenCTI accepts manual 0–100 confidence scores without automatic circular-upstream deduplication or AI prompt-injection quarantine; commercial TIPs use opaque black-box risk scores.
   - *Commercial value:* Directly solves the #1 executive objection to AI-assisted security investigations in 2026: *"How do I know your AI didn't hallucinate this finding, double-count one stale feed, or get hijacked by attacker data?"*

3. **Zero-Biometric Cross-Modal "Infra ↔ Document ↔ Visual" Continuous Drift Graph**
   - *What it is:* Continuously connects **three domains competitors silo separately** (BBOT/Osmedeus = infra; IntelOwl = single files; ShadowDragon = SOCMINT) across cases and over time — without ever using illegal/high-risk biometric facial recognition. Links live headless webpage screenshots, favicons (`mmh3`), logos/avatars (`pHash`/`dHash` + local ONNX CLIP embeddings), leaked PDF/Office document metadata (internal usernames, file paths, software versions, embedded URLs), TLS SANs/JARM, DNS/ASN history, and dangling cloud records. Fires high-precision composite drift alerts:
     - *Example A (Brand/Exec Protection):* *"Lookalike domain registered 14 minutes ago matches your corporate favicon `mmh3`, shows pHash distance 2 to your SSO login screenshot, and embeds your CFO's conference photo (CLIP 0.91) — auto-packaged takedown `ProofPack` ready."*
     - *Example B (Red Team / Exposure):* *"Newly published investor PDF on `ir.client.com` exposes author AD username `j.smith` + internal path `\\srv-fin02\`, matching a stealer-log hit and newly opened VPN portal on `203.0.113.44`."*
   - *Commercial value:* Delivers Doppel/ShadowDragon-grade cross-modal detection at mid-market economics with a **built-in EU AI Act / GDPR / BIPA compliance shield** (per-image consent gate, EXIF stripping before external upload, hard refusal of Clearview/PimEyes/FaceCheck, PII-redacted export bundles).

---

## 5. Kill / Keep / Build Matrix

| Action | Component / File Path | Current Size / State | Ruthless Rationale |
|---|---|---|---|
| **KILL** | `hub/orchestrate.py` | 172 LOC; zero internal callers | Deprecated v1 shim with legacy `act_NNN` mapping. Dead maintenance burden; delete in v3.0. |
| **KILL** | `hub/cooking.py` | 464 LOC; lint ignored (`pyproject.toml:54`) | Legacy regex parser with hardcoded 26-name `_COMMON_NAMES` list (`:30-35`). Replace the lone `parse_raw_input` call in `hub/intake.py:20` with `hub/extractors.py` + optional structured/NER intake. |
| **KILL** | `snscrape` (`hub/tools/builtin/snscrape.py` + parser) | 320 LOC combined | Misnamed after a dead Twitter CLI; probes **Lichess & Chess.com** (`capabilities.py:820-822`). Hurts B2B credibility. Replace with an honestly named optional `dev_profile_probe` (GitLab/Keybase/HN/Reddit). |
| **KILL** | `sherlock` & `gobuster` entries + parsers | `sherlock` unverified (`capabilities.py:784`); `gobuster` redundant | Strictly dominated by `maigret` (username) and `ffuf_fuzz` (fast JSON web fuzzing). Keep registry lean & crisp. |
| **KILL** | Dead `hub.toolchain.wrappers` references | `locator.py:6-19`, `provision.py:12-14` | References a package that does not exist in `hub/toolchain/`. Delete stale code/docs. |
| **KILL** | `docker-compose.yml` `--unsafe-no-auth` default & runtime `POST /api/doctor` `provision=true` (prod) | `docker-compose.yml:9,27`; `provision.py:48-49` | Insecure default + unverified GitHub release binary downloads violate enterprise supply-chain controls. Replace with pinned, immutable, SBOM-verified container images. |
| **DEFER** | `hydra` (`INTRUSIVE_BLOCKED`) & `hashcat` (`--show` potfile) | `capabilities.py:909-957`; `hydra` unverified | Online brute-force creates massive legal liability and enterprise procurement friction; `hashcat --show` is potfile-only. Demote to optional external plugins, out of core platform. |
| **DEFER** | `phoneinfoga`, `ghunt`, `darkweb_ahmia` | `phoneinfoga` unverified; `ghunt` Google cookie ToS risk; `ahmia` clearnet-only | Low signal or ToS fragility in B2B contexts. Mark strictly opt-in BYO-session/plugin until replaced by paid carrier APIs (Twilio/Numverify) and Tor/commercial stealer-log connectors. |
| **DEFER** | `hub/tools/locator.py` Windows/WSL2 trampoline expansion | 960 LOC | Freeze for local Windows dev compatibility only. Stop building enterprise execution around host WSL2 hacks; target Linux container workers. |
| **SHRINK** | `hub/demo.py` | 1,144 LOC | Way too much hand-coded fixture Python. Replace with 2 compact declarative `.osintcase.zip` demo bundles (1 pentest ASM case, 1 brand/exec impersonation case). |
| **KEEP** | `hub/models.py` + `hub/erkg/confidence.py` | 965 + 161 LOC | **Core IP.** Closed epistemic enum, mandatory artifact links, contradictions, hypotheses. Upgrade with upstream lineage DAG, temporal decay, and RoE/tenant models. |
| **KEEP** | `hub/security/policy.py` + `hub/tools/runtime.py` | 535 + 568 LOC | **Core IP.** Pre-spawn gate, `shell=False`, scrubbed env, process-tree kill. Upgrade with CIDRs/ASNs/`deny_urls`, maintenance windows, IP-pinned SSRF, stdout caps, proxy egress. |
| **KEEP** | `hub/security/quarantine.py` + `hub/ai/reflection_runner.py` | 230 + 463 LOC | **Core IP.** Text + multimodal prompt-injection quarantine and `AI_INFERRED` isolation. Major differentiation vs. naive AI wrappers. |
| **KEEP** | `hub/tools/capabilities.py` + `hub/service.py` + `hub/mcp_server.py` | 1,381 + 1,515 + 816 LOC | **Core IP.** Single-registry 4-surface parity + native MCP App view. Split god-files and upgrade MCP to Streamable HTTP + OAuth 2.1. |
| **KEEP** | `hub/tools/{reverse_image,visual_harvester}.py` + `media_forensics.py` + `hub/ai/embeddings.py` | 321 + 970 + 781 + 292 LOC | **Core IP.** Privacy-safe, EXIF-stripped, zero-biometric image forensics + dHash/pHash + local ONNX CLIP. Extend into document/screenshot cross-modal graph. |
| **KEEP** | `hub/bundle.py` + `tests/` | 839 LOC + 805 tests (16,329 LOC) | **Core IP.** Hardened PII-redacted case bundles + cross-platform deterministic test suite. Add Ed25519 + RFC 3161 signing. |
| **BUILD** | PostgreSQL (+ `pgvector`) + Cross-Case Graph + Redis/Worker Queue | Absent | Unlocks multi-user concurrency, cross-case correlation, crash-proof distributed execution, and MSSP tenant isolation. |
| **BUILD** | Signed RoE Envelopes + Append-Only Audit Log + `ProofPack` Verifier | Absent | Signature v3.0 differentiation for consultancies, regulated banks (DORA/TIBER-EU), and legal/fraud investigators. |
| **BUILD** | Declarative YAML Correlation Engine (`hub/correlation/`) | Absent | Converts raw entity graphs into 30–40 prioritized, risk-scored, attack-path findings + customer-defined rules. |
| **BUILD** | Top-10 High-Signal Collectors (unlocking dead-end `EntityType`s) | Absent | `baddns`/takeover, cloud bucket ACLs, YARA + TruffleHog/Gitleaks, PDF/Office metadata, Playwright screenshots, NVD+EPSS+KEV, URLScan/GreyNoise/AbuseIPDB/OTX, `dnstwist`, GLEIF/OpenCorporates/OpenSanctions, HIBP/Hudson Rock. |
| **BUILD** | AuthN/SSO (OIDC/SAML), RBAC, Encrypted KMS/Vault Secrets | Absent | Mandatory procurement gate for every B2B buyer. |
| **BUILD** | Continuous Monitoring, Incremental Diff Scanning & Alerting | Absent | Converts one-off scans into sticky recurring ARR (Webhooks, Slack, Teams, Jira, Linear, PagerDuty). |
| **BUILD** | White-Label PDF/DOCX Reports + STIX 2.1 / TAXII 2.1 / SARIF / SIEM | Absent | Required for client deliverable sign-off and SOC/TIP ecosystem adoption. |
| **BUILD** | Typed Modular Frontend (replacing `app.js` 3,114 LOC) + Nonce CSP | Absent | Server-side paginated graph (WebGL 10K+ nodes), collaborative adjudication, client viewer portal, zero `'unsafe-inline'`. |

---

## 6. Phased v3.0 Commercial Roadmap (3 Concrete Releases)

Ordered strictly by **time-to-first-dollar, retention economics, and competitive moat** — explicitly *not* by bolting on 100 low-signal API wrappers.

```mermaid
flowchart LR
    R1["Release 1: v3.0-alpha (Weeks 1–8)<br/>Defensible Consultancy Core<br/>Target: Paid Design Partners<br/>USD 1.5K–3K/mo"]
    R2["Release 2: v3.0-GA (Weeks 9–18)<br/>Multi-Tenant & Continuous Drift<br/>Target: MSSP & Mid-Market ARR<br/>USD 18K–75K/yr"]
    R3["Release 3: v3.1 / v3.5 Enterprise (Weeks 19–30)<br/>Ecosystem, Remote MCP & Protection<br/>Target: Enterprise Contracts<br/>USD 50K–150K+/yr"]
    R1 --> R2 --> R3
```

### Release 1: `v3.0-alpha` — "Defensible Consultancy Core" (Weeks 1–8)
- **Target Buyer:** 3–5 paid design-partner pentest firms / boutique investigators (**USD 1.5K–3K / mo**).
- **Commercial Thesis:** A single engagement must find *real* exposures, prove it stayed inside the signed SOW, eliminate false corroboration, and output a client-ready white-label PDF + signed `ProofPack` in under 15 minutes.
- **Exact Architectural & Code Changes:**
  1. **Fix Epistemic Integrity & Clean Dead Weight**
     - Add `upstream_origin` (e.g., `crt.sh`, `active_dns`, `active_tls`, `rdap`, `shodan`) and `observed_at` to `ClaimSource` (`hub/models.py`). Update `hub/erkg/confidence.py::unique_sources` and `assess` to deduplicate by **upstream origin lineage** (not `source_tool` name), add configurable freshness decay, and fix `SEED_SOURCE` exclusion in `confidence_explanation()`.
     - Replace `_MULTI_LABEL_SUFFIXES` (`hub/erkg/resolution.py:27-32`) with Mozilla Public Suffix List (`publicsuffix2`/`tldextract` bundled offline snapshot).
     - Remove `hub/orchestrate.py`, `hub/cooking.py` (migrate `hub/intake.py:20`), `sherlock`, `gobuster`, stale `hub.toolchain.wrappers` docs, and replace hobby `snscrape` (`Lichess`/`Chess.com`) with an explicit `dev_profile_probe`. Shrink `hub/demo.py` into `.osintcase.zip` fixtures.
  2. **Signed RoE Envelopes, Policy Hardening & `ProofPack` v1**
     - Upgrade `ScopeConfig` (`hub/models.py:546-574`) with `RoEEnvelope`: `allow_cidrs`, `deny_cidrs`, `allow_asns`, `deny_urls` (path/regex), `valid_from`, `valid_until`, `maintenance_windows_utc`, `sow_reference`, `approved_by`, and Ed25519 signature field.
     - Enforce CIDR (`ipaddress.ip_network`), URL-path, and time-window checks in `hub/security/policy.py::check_capability`; expose full scope & deny fields on REST `InvestigateRequest` (`hub/api/deps.py:69-92`) and MCP `investigate()` (`hub/mcp_server.py:70-88`).
     - Pin resolved IP addresses at the `httpx` transport layer in `hub/tools/builtin/_http.py::fetch_safe` to close the DNS-rebinding TOCTOU window.
     - Add Ed25519 signing + hash-chained `policy_decisions` log inside `hub/bundle.py` + `ai-osint-hub verify-bundle <file.osintcase.zip>` CLI command.
  3. **High-Signal Collector Wave (10 Focused Capabilities — Zero Fluff)**
     - *ASM/Cloud:* Dangling DNS / subdomain takeover checker (`baddns`-style CNAME/NS/MX/TXT), active cloud-bucket permutation & public ACL verifier (S3/Azure/GCS/R2), `dnstwist` typosquat generator.
     - *Secrets & Code (unlocks `REPOSITORY`):* TruffleHog / Gitleaks scanner + YARA rules engine over HTTP bodies, JS bundles, and downloaded files.
     - *CTI & Prioritization (unlocks `VULNERABILITY`):* NVD + FIRST EPSS + CISA KEV enricher; URLScan.io, GreyNoise, AbuseIPDB, AlienVault OTX collectors.
     - *Document & Web Forensics:* PDF / DOCX / XLSX / PPTX metadata extractor (`pypdf`/`oletools`/ExifTool); headless Playwright/`gowitness` screenshot + perceptual hash collector.
     - *De-cap Existing Scanners:* Expose safe configurable `ports`/`profile` (`nmap`), `tags`/`severity`/`rate_limit`/exclude-intrusive (`nuclei_scan`), `wordlist_tier` (`ffuf_fuzz` with real SecLists-derived list), and `top_sites` (`maigret`).
  4. **Runtime, Proxy/OPSEC & Container Hardening**
     - Replace flat 24h `hub/tools/cooldown.py` with adaptive AIMD + `Retry-After` backoff per provider + unified **per-target-host RPS cap** in `hub/tools/runtime.py`.
     - Stream subprocess stdout/stderr with hard byte caps (replacing unbounded `process.communicate()` at `hub/tools/runtime.py:510-511`).
     - Add HTTP/SOCKS5/Tor proxy profiles & configurable `User-Agent` policy to `hub/tools/builtin/_http.py` and child tool envs.
     - Fix `Dockerfile` `full` target to include pinned `subfinder`, `nuclei`, `ffuf`, `amass`, `trufflehog`, `playwright` + `uv.lock`; strip `--unsafe-no-auth` default from `docker-compose.yml`; add CycloneDX SBOM + Trivy + Bandit to `.github/workflows/ci.yml`.
  5. **Declarative YAML Correlation Engine & White-Label PDF/DOCX Dossiers**
     - Add `hub/correlation/` loading versioned YAML rules (30+ built-in rules covering dangling CNAMEs, exposed buckets, KEV+high-EPSS vulns, secret leaks, admin portals, cert/favicon reuse, SPF/DMARC gaps, unresolved contradictions) with custom rule directories.
     - Decompose `hub/reporting.py` into `hub/reporting/{builder,markdown,html,pdf,docx,branding}.py`; fix `"vulnerability"` missing from `_ENTITY_ORDER` (`hub/reporting.py:45-49`); add agency logo/color/cover-page/TLP banner templates and WeasyPrint/Playwright PDF + `python-docx` export.
     - Decompose `hub/investigation/engine.py` (2,236 LOC) into focused `planner.py`, `executor.py`, `committer.py`, `lifecycle.py`.
- **Exit Criteria / Verification Gate:** Zero circular corroboration on `crt.sh`-sourced subdomains; `verify-bundle` rejects any tampered 1-byte mutation including re-hashed `manifest.json`; full 200-subdomain engagement completes with branded PDF deliverable in `< 15 min` with `< 512 MB` API RSS; 100% of `Dockerfile` `full` capabilities pass `doctor --json`.

### Release 2: `v3.0-GA` — "Multi-Tenant Platform & Continuous Drift" (Weeks 9–18)
- **Target Buyer:** Boutique-to-midsize MSSPs, pentest firms (team tier), and mid-market security teams (**USD 18K–75K ACV**).
- **Commercial Thesis:** Turn a single-analyst tool into a shared, crash-proof, recurring-revenue platform that monitors client attack surfaces and triggers actionable drift alerts inside existing team tools.
- **Exact Architectural & Code Changes:**
  1. **Dual-Backend Storage & Tenant-Scoped Cross-Case Graph**
     - Extract `StoreProtocol` from `hub/erkg/store.py` (1,627 LOC). Keep SQLite backend for local CLI / air-gapped field kits.
     - Ship **PostgreSQL 16+ backend (`psycopg3` + `pgvector` + Alembic)** with real `FOREIGN KEY` constraints, PostgreSQL Row-Level Security (`tenant_id`, `workspace_id`), indexed JSONB, and `pgvector` HNSW search for CLIP + text embeddings (replacing $O(N^2)$ Python scan in `hub/erkg/analytics.py:802-838`).
     - Enable **cross-case entity graph** strictly within a tenant/client boundary (instant queries: *"show every engagement touching IP X, favicon `mmh3` Y, or author username Z"*).
  2. **Durable Distributed Worker Queue & Push Streaming**
     - Replace `asyncio.create_task` (`hub/api/cases.py:564`) with **Redis + `arq` (or Celery/Temporal)** job queue + stateless worker pods (separate `passive-worker`, `active-worker`, `browser-worker` pools so untrusted target traffic & Playwright stay network-isolated from the DB/vault).
     - Replace 0.4s SQLite polling SSE (`hub/api/cases.py:386-450`, 120s cap) with Redis Pub/Sub push SSE supporting `Last-Event-ID` reconnects and arbitrary scan durations.
     - Raise default `parallel_pivots` to wave-parallel worker dispatch (`4–16` per engagement, bounded by per-target RPS limiter in Redis).
  3. **Enterprise AuthN/AuthZ, Encrypted Vault & Immutable Audit Log**
     - Add OIDC / SAML 2.0 SSO (Okta, Entra ID, Keycloak), local fallback auth for air-gapped installs, JWT/session handling, and RBAC (`superadmin`, `tenant_admin`, `lead_analyst`, `analyst`, `auditor`, `client_viewer`), plus scoped rotatable API keys.
     - Replace plaintext `credentials.json` (`hub/credentials.py:345-353`) and `ai_config.json` (`hub/ai/config.py:67-79`) with per-tenant **envelope-encrypted secrets (AES-256-GCM)** backed by pluggable KMS providers (AWS KMS, HashiCorp Vault, Azure Key Vault, local OS keyring).
     - Add append-only `audit_events` table capturing every read/export/delete/override/credential/login action with actor, role, IP, tenant, RoE ID, and hash chain.
  4. **Continuous Monitoring & Baseline-Aware Incremental Diff Engine**
     - Add `hub/scheduler/` for recurring monitors (cron/interval per workspace/target) comparing against the last baseline snapshot and **only probing changed/new assets** (eliminating redundant API spend and target load).
     - Emit typed drift alerts: new subdomain/IP/port, dangling DNS takeover, new high-EPSS/KEV vulnerability, certificate expiry/SAN change, screenshot perceptual drift, favicon/logo `mmh3`/pHash/CLIP impersonation, new exposed secret/PDF, or new `CONTRADICTED` claim — with deduplication, snooze, and false-positive suppression lists.
  5. **Ecosystem Outputs, Versioned API & Enterprise AI Connectors**
     - Add **STIX 2.1** JSON bundle import/export (with TLP/PAP markings), **SARIF 2.1.0** export, signed outbound **Webhooks** (HMAC-SHA256), **Slack**, **Microsoft Teams**, **PagerDuty**, **Jira**, and **Linear** ticket creation/bi-directional status sync.
     - Version REST API under `/api/v1/` with cursor pagination, per-tenant API rate limiting, and server-side graph subgraph queries (retiring monolithic `build_investigation_payload()`). Require `Origin` or explicit CSRF token on cookie-authenticated browser mutations.
     - Add first-class `hub/ai/` adapters for **Anthropic Claude**, **Azure OpenAI**, **AWS Bedrock**, and **GCP Vertex AI**.
- **Exit Criteria / Verification Gate:** Killing any API or worker pod mid-scan recovers 100% of jobs with zero duplicate tool runs; benchmark passes 50,000 entities/tenant & 20 concurrent scans with p95 API latency `< 250 ms`; tenant A cannot access tenant B via API, graph query, bundle export, or `pgvector` similarity; passes independent external web pentest & SOC 2 Type I readiness check.

### Release 3: `v3.1 / v3.5 Enterprise` — "Ecosystem, Remote Agent Gateway & Protection" (Weeks 19–30)
- **Target Buyer:** Enterprise corporate security, financial crime/due diligence, cyber insurers, large MSSPs (**USD 50K–150K+ ACV**).
- **Commercial Thesis:** Lock in enterprise platforms via native CTI federation, autonomous AI-agent gateway governance, zero-biometric brand/executive protection workflows, and full operational polish.
- **Exact Architectural & Code Changes:**
  1. **Remote Enterprise MCP Gateway**
     - Upgrade `hub/mcp_server.py` (currently stdio-only at line 812) to support **Streamable HTTP transport + OAuth 2.1** per-user scoped tokens, inheriting tenant RBAC, RoE envelopes, and audit logging so enterprise SOC/red-team AI agent fleets share one governed backend.
  2. **Deep CTI Federation, Corporate Registries & Fraud/Dark-Web BYOK**
     - Native **TAXII 2.1 Server & Client** (collection filtering by TLP/confidence/PIR).
     - Bidirectional **OpenCTI** & **MISP** connectors; streaming SIEM exporters (**Splunk HEC, Elasticsearch, Microsoft Sentinel, Google SecOps**).
     - Corporate/sanctions/blockchain collectors unlocking `ORGANIZATION`, `PERSON`, and `CRYPTO_ADDRESS`: GLEIF (LEI), OpenCorporates, SEC EDGAR, UK Companies House, OpenSanctions, plus BYOK commercial breach/stealer-log (HIBP Enterprise, Hudson Rock, SpyCloud) and crypto-tracing adapters.
  3. **Zero-Biometric Brand & Executive Protection Workflows**
     - Automated end-to-end impersonation pipeline (`dnstwist` + CT log stream + Playwright screenshot + favicon `mmh3` + CLIP/pHash logo & approved-headshot matching — strictly zero facial-recognition identity search).
     - One-click registrar/host/CDN **takedown evidence packets** embedding RFC 3161 TSA timestamped `ProofPack`s + **C2PA** content-credentials authenticity checks.
  4. **Frontend Rewrite & Large-Graph UX**
     - Replace the 3,114-line `hub/static/workbench/app.js` vanilla JS monolith with a modular TypeScript SPA (preserving zero-`innerHTML` safety, **strict nonce-based CSP with zero `'unsafe-inline'`**), **WebGL graph rendering** (Sigma.js / Graphology for smooth 10K+ node exploration), collaborative analyst notes, multi-reviewer contradiction voting, and a **read-only white-label client portal**.
  5. **Enterprise Packaging, Observability & Open-Core Licensing**
     - Official **Helm chart + Terraform modules** (AWS/GCP/Azure), OpenTelemetry distributed tracing, Prometheus `/metrics`, structured JSON audit logs, HA failover runbooks, and SOC 2 Type II evidence automation.
     - Execute **open-core license split** (e.g., `Apache-2.0` for deterministic core engine, ERKG, built-in passive collectors, CLI, and stdio MCP; commercial Enterprise license for SSO/SAML/RBAC, multi-tenant Postgres + cross-case graph, continuous drift scheduler, TAXII/SIEM connectors, white-label PDF/DOCX + client portal, remote OAuth MCP gateway, and signed RoE `ProofPack`s).
- **Exit Criteria / Verification Gate:** Smooth `< 100 ms` filtering on a 10,000-node WebGL graph; live bidirectional STIX/TAXII 2.1 sync validated against OpenCTI v6; RFC 3161 timestamp verified offline on exported `ProofPack`; clean multi-node Kubernetes Helm deployment passing automated DR failover.

---

## Appendix: 5 Strategic Decisions to Lock Before Writing v3.0 Code

1. **Primary Beachhead Persona:** Confirm whether **Pentest Consultancies / MSSPs** (faster sales cycle, RoE `ProofPack` + white-label PDF focus) leads `v3.0-alpha` ahead of **Corporate Fraud / Due Diligence / Exec Protection** (or vice versa).
2. **Licensing Strategy:** Staying pure `MIT` maximizes GitHub stars/adoption but leaves zero protection against forks white-labeling enterprise features. Decide between **Open-Core (`Apache-2.0` + Enterprise `ee/` commercial license)** vs. **Source-Available (`BSL` / `ELv2` / `AGPLv3` + dual commercial)**.
3. **Storage & Delivery Model:** Self-hosted enterprise container/Helm only (strong appeal to regulated banks, defense, and pentest firms handling sensitive target data) vs. offering a hosted multi-tenant SaaS control plane with customer-deployed egress runners.
4. **Upstream Tool Bundling vs. External Plugin Licensing:** Audit third-party CLI licenses before bundling into commercial containers (e.g., `nmap` NPSL restricts commercial redistribution without an Nmap OEM license; GPL tools like `whatweb`/`hydra` impose distribution obligations if combined tightly vs. isolated sidecar/bring-your-own-binary execution!).
5. **Frontend Investment Timing:** Keep the existing Gruvbox vanilla JS workbench during `v3.0-alpha` (Weeks 1–8) while investing 100% of engineering into core discovery, epistemic lineage, RoE `ProofPack`s, and PDF reporting — then execute the TypeScript + WebGL rewrite after design-partner validation.
