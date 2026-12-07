# AGENTS.md — AI OSINT Hub (v2.2.0)

Operating contract for coding agents. Read before editing. Keep this file `< 12 KB`.

## Project & Architecture

Autonomous OSINT + authorized Red Team workbench (v2.2.0). Python 3.10+, Pydantic v2, SQLite WAL, `asyncio`, FastAPI.
- Domain models & enums: `hub/models.py`; tool registry (36 capabilities): `hub/tools/capabilities.py`; service parity: `hub/service.py`.
- Shared extractors: `hub/extractors.py`; web modular API: `hub/api/{deps,cases,tools,visuals,ai,bundles}.py` + `hub/static/workbench/{index.html,styles.css,app.js}` assembled by `hub/web.py`.
- Keep `SCHEMA_VERSION = "2.0.0"` and `BUNDLE_FORMAT_VERSION = "2.0.0"` in DB/bundles (`__version__` / CLI / API / MCP = `"2.2.0"`).

## Commands

```bash
.\.venv\Scripts\python.exe -m pytest -q --tb=short   # full deterministic test suite
.\.venv\Scripts\python.exe -m hub.cli doctor --json    # 36/36 smoke inventory check
.\.venv\Scripts\python.exe -m hub.cli web --open       # Web Workbench (127.0.0.1 loopback default)
uvx ruff check hub tests                               # Python lint
node --check hub\static\workbench\app.js               # frontend JS syntax check
```

State lives under `$AI_OSINT_HUB_HOME` (default `~/.ai_osint_hub`), never in git. Tests use `tmp_path` / `tmp_hub_home`.

## Non-Negotiable Invariants

1. **Closed epistemic status** (`EpistemicStatus`): `CONFIRMED`, `CORROBORATED`, `SINGLE_SOURCE_LEAD`, `HYPOTHESIS`, `CONTRADICTED`, `COLLECTION_FAILURE`. Never inflate confidence manually (`hub/erkg/confidence.py::assess`). `SEED_SOURCE` (`"seed"`) never counts toward `>= 2` independent collector corroboration.
2. **Evidence & transaction discipline:** Every non-hypothesis claim cites `>= 1` immutable `EvidenceArtifact` (SHA-256). One iteration = one SQLite transaction (`_claim_pivot_execution` / `_prepare_execution_outcome` / `_commit_pivot_iteration`); never nest `store.transaction()` inside `seed_images` ingestion.
3. **Zero fake tool runs & honest availability:** Execute capabilities only via `InvestigationEngine` + `hub/tools/runtime.py` + `hub/tools/locator.py`. Expose missing/blocked tools honestly via 7-state `AvailabilityReason`; never stub tool results in `hub/`.
4. **Operational profiles & code-enforced policy (`hub/security/policy.py`):**
   - `PASSIVE`: excludes all `touches_target=True` probes.
   - `STANDARD` (default): allows safe direct probes; `ACTIVE_RECON` requires `allow_active_recon=True`.
   - `DEEP`: enables authorized active recon & vuln scanning (`subfinder`, `nmap`, `gobuster`, `whatweb`, `ffuf_fuzz`, `nuclei_scan`) inside explicit scope while honoring deny rules (`deny_domains`/`deny_entities`/`deny_urls`).
   - `CREDENTIAL_AUDIT` (`hashcat`): offline auth-gated, exempt from domain allowlist. `INTRUSIVE_BLOCKED` (`hydra`): blocked by default; requires explicit `allow_intrusive=True` + `allow_authorized_tools=True` with an in-scope `host`.
5. **SSRF, subprocess & web hardening:**
   - Every native collector & cloud AI key-bearing endpoint uses `assert_safe_host` / `fetch_safe` manual per-hop redirect validation.
   - Subprocesses run `shell=False` with `stdin=DEVNULL` and isolated `$AI_OSINT_HUB_HOME/toolhome/<tool_id>`; OCR subprocess env is scrubbed.
   - Non-loopback `serve`/`web --host` refuses startup without `AI_OSINT_HUB_API_TOKEN` (unless `--unsafe-no-auth`). Mutating `/api/*` enforces Host/Origin CSRF (`403`) + optional Bearer auth (`hmac.compare_digest`); `POST /api/doctor` blocks `provision=true` unless `AI_OSINT_HUB_ENABLE_WEB_PROVISION=1`.
   - UIs and HTML dossiers use zero `innerHTML`, `outerHTML`, `insertAdjacentHTML`, `document.write`, `eval`, or `backdrop-filter`, allow only `http:`/`https:`/`mailto:` links, and emit strict CSP headers.
6. **Global neutrality & visual privacy:**
   - `normalize_phone(value, default_region=None)` has no regional default unless passed; whole-word person matching only; entity types are lowercase enums (`EntityType.VULNERABILITY.value == "vulnerability"`).
   - Seed/uploaded photos require per-image `allow_external_upload=True` + BYOK key (`serpapi`/`tineye`) before reverse search, strip EXIF/XMP/GPS via Pillow (`strip_image_metadata`), block biometric providers, and yield `direct=False` leads only (`<= 0.45`).
   - `export_case_bundle(..., redact_pii=True)` scrubs a temporary SQLite snapshot (never mutating live DB) and omits `media/` unless `keep_stripped_media=True`. `import_case_bundle` validates `media/*` via Pillow (`<= 5 MB`, no SVG).
7. **Host / Windows / Tooling gotchas:**
   - Run PowerShell 5.1 commands with `;` (no `&&`); use `.\.venv\Scripts\python.exe`; clear `$env:GITHUB_TOKEN = $null` before `gh`; never read `~/.dsh/.credentials.yaml`, `~/.claude/`, or `~/.codex/`.
   - Never add top-level POSIX-only imports (`fcntl`). Keep `credentials._register_redaction()` scoped to `PROVIDERS` so `ai_*` secrets survive reloads.
   - Subfinder keeps `-timeout 15 -max-time 1` (`timeout_sec=75`) and stays outside `_PRIORITY_DOMAIN_TOOLS` so instant DNS/TLS establish `RESOLVES_TO` IP pivots first.
   - Packaging: keep `python-multipart>=0.0.9`, `mcp>=1.0,<2` (`FastMCP` v1), and `static/**/*` (`cytoscape.min.js`, `workbench/*`, `wordlists/common_web.txt`) in `pyproject.toml`.

## Quick Map

```
hub/models.py                  models, enums, OperationalProfile, AvailabilityReason
hub/erkg/{resolution,confidence,store,graph,analytics,ingestion}.py
hub/extractors.py + intake.py + cooking.py
hub/tools/{base,capabilities,locator,runtime,visual_harvester,reverse_image}.py + builtin/ + parsers/
hub/toolchain/{doctor,provision}.py
hub/security/{policy,quarantine,redaction}.py + hub/credentials.py
hub/investigation/{hypotheses,pivot,stopping,reflection,engine}.py
hub/api/{deps,cases,tools,visuals,ai,bundles}.py + hub/web.py + hub/static/workbench/
hub/{service,cli,mcp_server,reporting,bundle,demo}.py + hub/orchestrate.py (deprecated shim)
tests/                         pytest suite & mock_tools harness
```
