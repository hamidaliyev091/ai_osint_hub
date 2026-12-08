# BBOT 3.x / 2.x Event Schema Reference

Upstream reference snapshot from `blacklanternsecurity/bbot@stable`:
- `docs/scanning/events.md`
- `bbot/core/event/base.py`

## Key 2.x -> 3.0 Serialization & Schema Deltas

1. **`data` vs `data_json` payload split:**
   - String events (`DNS_NAME`, `IP_ADDRESS`, `OPEN_TCP_PORT`, `OPEN_UDP_PORT`, `EMAIL_ADDRESS`, `PASSWORD`, `HASHED_PASSWORD`, `USERNAME`, `GEOLOCATION`) serialize string data under `"data"`.
   - Dict events (`URL`, `URL_UNVERIFIED`, `HTTP_RESPONSE`, `FINDING`, `STORAGE_BUCKET`, `TECHNOLOGY`, `VIRTUAL_HOST`, `PROTOCOL`, `WAF`, `ASN`, `CODE_REPOSITORY`, `WEB_PARAMETER`, `SOCIAL`, `WEBSCREENSHOT`, `AZURE_TENANT`, `FILESYSTEM`, `RAW_DNS_RECORD`, `MOBILE_APP`) serialize dictionary data under `"data_json"` (whereas BBOT 2.x stored `URL` / `URL_UNVERIFIED` strings and `VULNERABILITY` dicts under `"data"`).
   - **Rule:** Always read `event.get("data_json")` first (if not `None`), falling back to `event.get("data")`, and handle `str` vs `dict` cleanly.
2. **`VULNERABILITY` (2.x) -> `FINDING` (3.0):**
   - `FINDING._data_validator`:
     - `host: Optional[str] = None`
     - `port: Optional[int] = None`
     - `severity: str` (`INFO | LOW | MEDIUM | HIGH | CRITICAL`)
     - `name: str`
     - `description: str`
     - `confidence: str` (`UNKNOWN | LOW | MEDIUM | HIGH | CONFIRMED`)
     - `url: Optional[str] = None`
     - `full_url: Optional[str] = None`
     - `path: Optional[str] = None`
     - `cves: Optional[list[str]] = None`
     - `archive_url: Optional[str] = None`
   - Legacy BBOT 2.x `VULNERABILITY` emitted `data: {host, severity, description, url}` with `INFORMATIONAL` / `MODERATE` severities and missing `confidence`. Map `INFORMATIONAL -> INFO`, `MODERATE -> MEDIUM`, default missing `confidence` to `UNKNOWN`.
3. **`TECHNOLOGY` (3.0):**
   - `TECHNOLOGY._data_validator`: `host: str`, `technology: str`, `url: Optional[str] = None`, `cpe: Optional[str] = None`.
   - Notice `cpe` may be carried separately in `data_json["cpe"]` or embedded in `data_json["technology"]`; normalize valid CPE 2.2 URIs (`cpe:/...`) and 2.3 strings via `cpe22_to_23()`.
4. **`VHOST` (2.x) -> `VIRTUAL_HOST` (3.0) & `OPEN_UDP_PORT` (3.0):**
   - `VIRTUAL_HOST._data_validator`: `host: str`, `virtual_host: str`, `url: Optional[str] = None`, `description: Optional[str] = None`, `ip: Optional[str] = None`. Normalize `VHOST` and `VIRTUAL_HOST` identically.
   - `OPEN_TCP_PORT` / `OPEN_UDP_PORT`: support bracketed IPv6 endpoints such as `[2600:3c01::f03c:91ff:fe18:bb2f]:443`.
5. **Scope Distance & Provenance:**
   - `scope_distance == 0` is strictly in-scope; `scope_distance >= 1` (`affiliate`, `distance-1`, `distance-2`) must be quarantined unless explicitly overridden/allowlisted, and `scope.report_distance` defaults to `1` in BBOT 3.0.
   - Preserve `uuid` (fallback `id + timestamp`), `discovery_context`, `discovery_path`, `parent_chain`, and `host_metadata`.
   - BBOT `omit_event_types` omits intermediate internal events from `output.json` while keeping modules in `module_sequence`; missing intermediate parent events are normal, not corruption.

## Complete BBOT 3.x Event Classes (`bbot/core/event/base.py`, 37 classes)

- Base/Lifecycle: `SCAN`, `FINISHED`, `DefaultEvent`, `DictEvent`, `DictHostEvent`, `ClosestHostEvent`, `DictPathEvent`, `DnsEvent`
- Network & DNS: `ASN`, `IP_ADDRESS`, `IP_RANGE`, `DNS_NAME`, `RAW_DNS_RECORD`, `OPEN_TCP_PORT`, `OPEN_UDP_PORT`, `PROTOCOL`
- Web & App: `URL_UNVERIFIED`, `URL`, `URL_HINT`, `HTTP_RESPONSE`, `WEB_PARAMETER`, `VIRTUAL_HOST`, `TECHNOLOGY`, `WAF`, `WEBSCREENSHOT`, `STORAGE_BUCKET`, `FILESYSTEM`
- Security & Recon: `FINDING`, `CODE_REPOSITORY`, `EMAIL_ADDRESS`, `USERNAME`, `PASSWORD`, `HASHED_PASSWORD`, `SOCIAL`, `GEOLOCATION`, `AZURE_TENANT`, `MOBILE_APP`
