# Phase 0 Environment Audit & Upstream Schema Pinning Report

## 1. Local Runtime & Dependency Verification (`.venv`)

| Component | Observed Version / Value | Specification Requirement | Status |
|---|---|---|---|
| Python | `3.11.18` (MSC v.1944 64-bit) | `>=3.11` (`SetReparseDeferralEnabled`) | Verified |
| Expat | `expat_2.9.0` (`SetReparseDeferralEnabled=True`) | Stdlib `xml.parsers.expat` only | Verified |
| FastAPI | `0.165.0` (supports native `max_body_size` & `form_limits`) | `>=0.165.0` | Verified |
| Starlette | `1.10.0` | `>=1.3.1` | Verified |
| Pydantic | `2.14.4` | `>=2.5` | Verified |
| `python-multipart` | `0.0.34` | `>=0.0.9` | Verified |
| `defusedxml` | `NOT_INSTALLED` | Zero third-party XML parser deps | Verified |
| `ruff` (`uvx`) | `0.17.6` | Lint gate | Verified |
| `bandit` (`uvx`) | `1.9.4` | Static SAST (`-ll`) gate | Verified |
| Baseline `pytest -q` | `815 passed, 17 skipped` (17 live-only skips) | Green baseline | Verified |

## 2. Security Advisory Verification

- **Starlette CVE-2026-54283 (`GHSA-82w8-qh3p-5jfq`):** Confirmed against NVD/Red Hat/SentinelOne advisories. Starlette `< 1.3.1` (0.4.1–1.3.0) enforced `max_fields` and `max_part_size` for `multipart/form-data` while ignoring them on `application/x-www-form-urlencoded` (CWE-400/CWE-770). Fixed in `starlette 1.3.1`. `.venv` runs `1.10.0`, and `pyproject.toml` / `requirements.txt` pin `starlette>=1.3.1`.
- **Nuclei CVE-2026-76805 (`GHSA-jpvm-9frm-hjcq`):** Confirmed against NVD/Red Hat advisories. Nuclei `3.0.0–3.9.x` suffered multi-pass expression evaluation in `pkg/fuzz/parts.go` when `-env-vars` was passed (disclosing scanner host environment variables). Fixed in `Nuclei v3.10.0`. Local Windows `nuclei.exe` is `v3.11.1` (patched); additionally `-env-vars` is never invoked.

## 3. Local Scanner Binary Inventory

- **Nmap:** `nmap 7.98` in WSL2 `Ubuntu` (`wsl -d Ubuntu -- nmap`). Windows `nmap.exe` (7.92) hangs on this host and is never used.
- **Nuclei:** `v3.11.1` (`nuclei.exe` on `PATH`).
- **BBOT:** Not installed on Windows host or WSL2 `Ubuntu`. BBOT 2.x/3.0 golden fixtures are validated directly against upstream `bbot/core/event/base.py` and `docs/scanning/events.md` (`blacklanternsecurity/bbot@stable`).

## 4. Storage & Architecture Integration Decision

- **Persistence:** Native SQLite WAL (`hub/ingest/store.py`, default `$AI_OSINT_HUB_HOME/engagements.sqlite3`) using additive idempotent schema migrations (`ledger_schema_meta`), matching `ai_osint_hub`'s zero-ORM SQLite architecture (`hub/erkg/store.py` stays untouched at `SCHEMA_VERSION = "2.0.0"`).
- **CI / Contract Invariants Preserved:**
  - `hub/tools/capabilities.py` remains at **42 capabilities** (asserted across 9 test modules).
  - `hub/correlation/rules/*.yaml` remains at **10 rules** (asserted in CI and `test_v30_stage3_discovery_correlation.py`).
  - `hub/` remains pure **Apache-2.0** with zero `ee/` imports.

## 5. Upstream Schema Snapshots & Verified Deltas

- [`docs/schemas/nmap.dtd`](./nmap.dtd) (`nmap/nmap@master`): `<extraports state count>` wraps `<extrareasons reason count proto? ports?/>`; `<service>` is optional inside `<port>` and wraps `<cpe>`; `<http-title>` emits `<elem key="title">`, `<elem key="redirect_url">`, `<elem key="status">` (verified against `scripts/http-title.nse`).
- [`docs/schemas/nuclei_result_event.go`](./nuclei_result_event.go) (`projectdiscovery/nuclei@main` `pkg/output/output.go`): confirmed `ResultEvent` JSON tags (`template-id`, `matcher-name`, `extractor-name`, `matched-at`, `extracted-results`, `matched-line`, `matcher-status`, `curl-command`, `request`, `response`, `interaction`, `info` inline -> `classification`: `cve-id`, `cwe-id`, `cvss-metrics`, `cvss-score`, `epss-score`, `epss-percentile`, `cpe`). Note `pkg/model/model.go` declares `cpe` as CPE 2.2 URI example (`cpe:/a:vendor:product:version`) or 2.3 string — our normalizer handles both.
- [`docs/schemas/bbot_event_types.md`](./bbot_event_types.md) (`blacklanternsecurity/bbot@stable` `bbot/core/event/base.py`): confirmed all 37 event classes, `data` vs `data_json`, `FINDING` (`name`, `severity`, `confidence`, `cves`, `url`, `full_url`, `path`, `host`, `port`), `TECHNOLOGY` (`host`, `technology`, `url`, `cpe`), and `VIRTUAL_HOST` (`host`, `virtual_host`, `url`, `description`, `ip`).
