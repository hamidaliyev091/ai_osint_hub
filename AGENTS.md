# AGENTS.md — AI OSINT Hub (v3.0.0a4)

Operating contract for coding agents. Read before editing. Keep this file `< 12 KB`.

## Project & Architecture

Open-Core autonomous OSINT + authorized Red Team workbench (`3.0.0a4`, Apache-2.0 `hub/` core + commercial `ee/` namespace). Python 3.11+, Pydantic v2, SQLite WAL, `asyncio`, FastAPI `>=0.165.0`, Starlette `>=1.3.1` (zero third-party XML parser deps; stdlib `xml.parsers.expat` only).
- Domain models & enums: `hub/models.py`; tool registry (**42 capabilities**): `hub/tools/capabilities.py`; service parity: `hub/service.py`.
- Multi-scanner ingestion, case bridge & correlation (`hub/ingest/`): content-first sniffer (`sniff.py`), zero-dependency streaming pyexpat Nmap XML parser (`nmap_parser.py`), BOM-aware depth-guarded JSONL/array streamer (`json_stream.py`), Nuclei v3 & BBOT 2.x/3.0 parsers (`nuclei_parser.py`, `bbot_parser.py`, redirect-escape host isolation; 0-byte `.jsonl`/`.ndjson` supported in case bridge/UI with `#scan-import-scanner` hint), ingest-time secret redactor (`redact.py`), CPE 2.2→2.3 normalizer (`normalize.py`), NIST SP 800-115 default-deny `ScopeGate` (`scope.py`, incl. `from_roe_envelope`/`from_scope_config`), 3-tier dedup/correlation (`dedup.py`), case-linked SQLite WAL `EngagementStore` (`store.py`, canonical `$AI_OSINT_HUB_HOME/investigations/engagements.sqlite3`), case ERKG/ProofPack/RoE bridge (`case_bridge.py`: pre-mutation scope/RoE check, redacted raw artifact custody, canonical LF-11 projection, 10-rule trigger, PII-free `PolicyAuditEvent` details), SARIF/MD/Ghostwriter exporters (`exporters.py`), pure-ASGI `StreamingBodyLimitMiddleware` + `/api/v1/engagements/*` (`hub/api/engagements.py`), `POST /api/investigations/{case_id}/ingest` (`hub/api/cases.py`), and `ingest` (`case`, `scan`, `export`, etc.) CLI commands (`hub/cli.py`).
- Collectors & Engine conventions: `dns_lookup` falls back to `dnspython` when DoH returns empty/timeouts; `tls_cert` extracts X.509 key bits, `sig_algorithm`, `sha256`, and `Expired TLS certificate` vulnerabilities on the queried host (CA issuers & RDAP registrars stay `pivotable=False`); explicit `step --action <act_NNN|piv_...>` overrides `objectives_met` (never budget stops).
- Correlation engine: `hub/correlation/engine.py` + `hub/correlation/rules/*.yaml` (10 deterministic YAML rules).
- Security, RoE & Vault: `hub/security/{policy,signing,roe,vault,quarantine,redaction}.py`.
- Shared extractors: `hub/extractors.py`; web modular API: `hub/api/{deps,cases,tools,visuals,ai,bundles,engagements}.py` + `hub/static/workbench/{index.html,styles.css,app.js}` assembled by `hub/web.py`.
- Commercial EE overlay (`ee/`): `ee/licensing.py` (offline Ed25519) + `ee/reporting/{branding,pdf,docx}.py`. **Never hard-import `ee` from `hub/`.**
- Keep `SCHEMA_VERSION = "2.0.0"`, `DOSSIER_VERSION = "2.0.0"`, and `BUNDLE_FORMAT_VERSION = "2.0.0"` (`PROOFPACK_FORMAT_VERSION = "3.0.0"`) in DB/bundles (`__version__` / CLI / API / MCP = `"3.0.0a4"`).

## Commands

```bash
.\.venv\Scripts\python.exe -m pytest -q --tb=short   # full deterministic test suite
.\.venv\Scripts\python.exe -m hub.cli doctor --json    # 42/42 smoke inventory check
.\.venv\Scripts\python.exe -m hub.cli web --open       # Web Workbench (127.0.0.1 loopback default)
uvx ruff check hub ee tests                            # Python lint
node --check hub\static\workbench\app.js               # frontend JS syntax check
```

State lives under `$AI_OSINT_HUB_HOME` (default `~/.ai_osint_hub`), never in git. Tests use `tmp_path` / `tmp_hub_home`.

## Non-Negotiable Invariants

1. **Closed epistemic status & upstream lineage** (`EpistemicStatus`): `CONFIRMED`, `CORROBORATED`, `SINGLE_SOURCE_LEAD`, `HYPOTHESIS`, `CONTRADICTED`, `COLLECTION_FAILURE`. Never inflate confidence manually (`hub/erkg/confidence.py::assess`, `ASSESSMENT_POLICY_VERSION = "2.0.0"`). `SEED_SOURCE` (`"seed"`) and `AI_INFERRED` never count toward `>= 2` corroboration; mirrors sharing a `canonical_upstream` (e.g., `crt.sh`, `otx.alienvault.com`) collapse to one origin. Legacy stored claim rows are never silently mutated on read (flagged with `legacy_assessment=True` / `stored_policy_version="legacy/unknown"`).
2. **Evidence & transaction discipline:** Every non-hypothesis claim (and every `CorrelatedFinding`) cites `>= 1` immutable `EvidenceArtifact` (SHA-256). One iteration = one SQLite transaction (`_claim_pivot_execution` / `_prepare_execution_outcome` / `_commit_pivot_iteration`); never nest `store.transaction()` inside `seed_images` ingestion.
3. **Zero fake tool runs & honest availability:** Execute capabilities only via `InvestigationEngine` + `hub/tools/runtime.py` + `hub/tools/locator.py`. Expose missing/blocked tools honestly via 7-state `AvailabilityReason`; never stub tool results in `hub/`.
4. **Signed RoE, audit chain & policy (`hub/security/{policy,roe}.py`):**
   - `PASSIVE`: excludes `touches_target=True` probes (local offline `doc_metadata` file inspection permitted). `STANDARD` (default): safe direct probes; `ACTIVE_RECON` requires `allow_active_recon=True`. `DEEP`: authorizes active recon & vuln scanning within scope (`allow_domains`, `allow_cidrs`, `allow_asns`, `deny_*`). `CREDENTIAL_AUDIT` (`hashcat`): offline auth-gated. `INTRUSIVE_BLOCKED` (`hydra`): blocked unless `allow_intrusive=True` + `allow_authorized_tools=True`.
   - Never trust self-embedded `public_key_b64` in `roe.json` alone; server-pinned `AI_OSINT_HUB_ROE_TRUSTED_PUBKEY` cannot be widened by REST/MCP callers. Every `PolicyDecision` logs digest-only PII-safe hash-chain entries pre-spawn.
5. **SSRF, proxy, subprocess & web hardening:**
   - Every native collector & cloud AI key-bearing endpoint uses `assert_safe_host` / `fetch_safe` with per-hop IP pinning (`_PinnedIPBackend`), `trust_env=False`, and zero local DNS leaks under `socks5h://` (`_assert_safe_host_offline`). Always scrub proxy `user:pass@` credentials via `scrub_proxy_credentials`.
   - Subprocesses run `shell=False` with `stdin=DEVNULL` and isolated `$AI_OSINT_HUB_HOME/toolhome/<tool_id>`; `repo_secrets` masks raw tokens in collector stdout before persistence; `doc_metadata` enforces `MAX_DOC_UNCOMPRESSED_BYTES = 25 MiB` + XXE guards.
   - Non-loopback `serve`/`web` refuses startup without `AI_OSINT_HUB_API_TOKEN` (unless `--unsafe-no-auth`). Mutating `/api/*` enforces Host/Origin CSRF (`403`) + optional Bearer auth; HTML dossiers use strict CSP and zero `innerHTML`/`eval`/`backdrop-filter`.
   - API secrets at rest use AES-256-GCM v2 envelope encryption (`hub/security/vault.py`, `vault.key` gitignored; legacy v1 compatibility).
6. **Open-Core & container boundary:**
   - Apache-2.0 (`hub/`) never imports `ee/` at top level (`importlib.import_module("ee.reporting")` lazy dispatch only; `pyproject.toml` `include = ["hub*"]`, `license = "Apache-2.0"`).
   - Commercial Docker targets (`core`, `recon`, `ee`) exclude all NPSL/GPL/AGPL binaries (`nmap`, `whatweb`, `hydra`, `theHarvester`, `holehe`, `ghunt`); copyleft tools belong on BYO hosts or `Dockerfile.community-oss`. No `--unsafe-no-auth` default in `docker-compose.yml`.

Release checks preserve an exact HTTP Host allowlist (loopback defaults and explicit additional hosts), the bundled EE vendor verification key at production entry points, and byte-level validation before acknowledging a case import replay. Ancillary imported hostnames require an explicit domain allow rule before projection.

## Quick Map

```
hub/models.py                  models, enums, OperationalProfile, ScopeConfig, RoEEnvelope
hub/erkg/{resolution,confidence,store,graph,analytics,ingestion}.py
hub/correlation/{__init__.py,engine.py,rules/*.yaml}
hub/tools/{base,capabilities,cooldown,locator,runtime,visual_harvester,reverse_image}.py + builtin/ + parsers/
hub/security/{policy,signing,roe,vault,quarantine,redaction}.py + hub/credentials.py
hub/ingest/{models,redact,sniff,json_stream,nmap_parser,nuclei_parser,bbot_parser,normalize,scope,dedup,store,pipeline,case_bridge,exporters}.py
hub/api/{deps,cases,tools,visuals,ai,bundles,engagements}.py + hub/web.py + hub/static/workbench/
hub/{service,cli,mcp_server,reporting,bundle,demo,extractors,intake}.py
ee/{__init__.py,licensing.py,LICENSE-COMMERCIAL.md,reporting/{branding,pdf,docx}.py}
```
