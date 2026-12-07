"""CVE enrichment collector: NVD API v2 + FIRST EPSS + CISA KEV."""

from __future__ import annotations

import json
import re
import time
from typing import Any
from urllib.parse import quote

from hub.models import ErrorCode, ScopeConfig
from hub.tools.builtin import BuiltinOutput
from hub.tools.builtin._http import MAX_JSON_BYTES, decode_json, fetch, make_client, parse_retry_after

__all__ = ["collect", "extract_cve_id", "reset_kev_cache"]

NVD_API = "https://services.nvd.nist.gov/rest/json/cves/2.0"
EPSS_API = "https://api.first.org/data/v1/epss"
CISA_KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
_CVE_RE = re.compile(r"\bCVE-\d{4}-\d{4,7}\b", re.IGNORECASE)
_KEV_TTL_SEC = 6 * 3600
_KEV_CACHE: tuple[float, dict[str, dict[str, Any]]] | None = None


def extract_cve_id(value: str) -> str:
    match = _CVE_RE.search(str(value or ""))
    return match.group(0).upper() if match else ""


def reset_kev_cache() -> None:
    global _KEV_CACHE
    _KEV_CACHE = None


def _nvd_api_key() -> str:
    from hub.credentials import get_secret

    return get_secret("nvd", "api_key")


async def _fetch_kev_index(client) -> dict[str, dict[str, Any]]:
    global _KEV_CACHE
    now = time.monotonic()
    if _KEV_CACHE is not None and (now - _KEV_CACHE[0]) < _KEV_TTL_SEC:
        return _KEV_CACHE[1]
    res = await fetch(client, CISA_KEV_URL, max_bytes=8 * 1024 * 1024)
    if not res.ok or res.status_code >= 400:
        return {}
    try:
        doc = decode_json(res.body)
    except ValueError:
        return {}
    index: dict[str, dict[str, Any]] = {}
    for row in (doc.get("vulnerabilities") or []) if isinstance(doc, dict) else []:
        if isinstance(row, dict) and row.get("cveID"):
            index[str(row["cveID"]).strip().upper()] = row
    _KEV_CACHE = (now, index)
    return index


async def collect(
    params: dict[str, Any],
    *,
    timeout_sec: int = 30,
    scope: ScopeConfig | None = None,
) -> BuiltinOutput:
    raw_label = str(
        (params or {}).get("vulnerability")
        or (params or {}).get("cve")
        or (params or {}).get("target")
        or ""
    ).strip()
    cve_id = extract_cve_id(raw_label)
    if not cve_id:
        return BuiltinOutput(
            stdout=json.dumps({"target": raw_label, "cve_id": "", "upstream_origin": "nvd_epss_kev"}),
            exit_code=0,
        )

    nvd_key = _nvd_api_key()
    nvd_headers = {"apiKey": nvd_key} if nvd_key else None
    cvss_v3: float | None = None
    severity = ""
    description = ""
    cwes: list[str] = []
    epss_score: float | None = None
    epss_percentile: float | None = None
    cisa_kev = False
    due_date = ""
    ransomware_use = ""

    async with make_client(timeout_sec=timeout_sec, scope=scope) as client:
        # 1. NVD v2
        nvd_url = f"{NVD_API}?cveId={quote(cve_id)}"
        if nvd_headers:
            async with make_client(timeout_sec=timeout_sec, headers=nvd_headers, scope=scope) as nvd_client:
                nvd_res = await fetch(nvd_client, nvd_url, max_bytes=MAX_JSON_BYTES)
        else:
            nvd_res = await fetch(client, nvd_url, max_bytes=MAX_JSON_BYTES)

        if nvd_res.status_code in (429, 503):
            return BuiltinOutput(
                exit_code=1,
                stderr=f"NVD HTTP {nvd_res.status_code}",
                error_code=ErrorCode.RATE_LIMITED,
                error_message=f"NVD HTTP {nvd_res.status_code}",
                retry_after_sec=parse_retry_after(nvd_res.headers.get("retry-after")),
            )
        if nvd_res.ok and nvd_res.status_code == 200:
            try:
                nvd_doc = decode_json(nvd_res.body)
                vulns = nvd_doc.get("vulnerabilities") or []
                cve_obj = (vulns[0].get("cve") or {}) if vulns and isinstance(vulns[0], dict) else {}
                for desc in cve_obj.get("descriptions") or []:
                    if isinstance(desc, dict) and desc.get("lang") == "en":
                        description = str(desc.get("value") or "")[:400]
                        break
                metrics = cve_obj.get("metrics") or {}
                for mkey in ("cvssMetricV31", "cvssMetricV30"):
                    mlist = metrics.get(mkey) or []
                    if mlist and isinstance(mlist[0], dict):
                        cdata = mlist[0].get("cvssData") or {}
                        if cdata.get("baseScore") is not None:
                            cvss_v3 = float(cdata["baseScore"])
                        severity = str(cdata.get("baseSeverity") or "").lower()
                        break
                for w in cve_obj.get("weaknesses") or []:
                    for wd in (w.get("description") or []) if isinstance(w, dict) else []:
                        if isinstance(wd, dict) and wd.get("value"):
                            cwes.append(str(wd["value"]))
            except (ValueError, KeyError, IndexError, TypeError):
                pass

        # 2. FIRST EPSS
        epss_res = await fetch(client, f"{EPSS_API}?cve={quote(cve_id)}", max_bytes=MAX_JSON_BYTES)
        if epss_res.ok and epss_res.status_code == 200:
            try:
                ed = decode_json(epss_res.body)
                rows = ed.get("data") or []
                if rows and isinstance(rows[0], dict):
                    epss_score = float(rows[0]["epss"]) if rows[0].get("epss") is not None else None
                    epss_percentile = (
                        float(rows[0]["percentile"]) if rows[0].get("percentile") is not None else None
                    )
            except (ValueError, KeyError, IndexError, TypeError):
                pass

        # 3. CISA KEV
        kev_index = await _fetch_kev_index(client)
        kev_entry = kev_index.get(cve_id)
        if kev_entry:
            cisa_kev = True
            due_date = str(kev_entry.get("dueDate") or "").strip()
            ransomware_use = str(kev_entry.get("knownRansomwareCampaignUse") or "").strip()

    payload = {
        "target": raw_label or cve_id,
        "cve_id": cve_id,
        "upstream_origin": "nvd_epss_kev",
        "cvss_v3": cvss_v3,
        "severity": severity,
        "epss_score": epss_score,
        "epss_percentile": epss_percentile,
        "cisa_kev": cisa_kev,
        "due_date": due_date,
        "ransomware_use": ransomware_use,
        "cwes": cwes[:5],
        "description": description,
    }
    return BuiltinOutput(stdout=json.dumps(payload, sort_keys=True), exit_code=0)
