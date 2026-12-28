"""Canonical 9-entity engagement ledger models and parser output contracts."""

from __future__ import annotations

from datetime import datetime, timezone
from enum import Enum
from typing import Any, Literal, Optional
import uuid

from pydantic import BaseModel, ConfigDict, Field


def new_id(prefix: str) -> str:
    """Generate a compact deterministic-format unique record ID."""
    return f"{prefix}_{uuid.uuid4().hex[:16]}"


def utc_now_iso() -> str:
    """ISO-8601 UTC timestamp string."""
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


class ScannerKind(str, Enum):
    NMAP = "nmap"
    NUCLEI = "nuclei"
    BBOT = "bbot"


class SniffedFormat(str, Enum):
    NMAP_XML = "nmap_xml"
    NUCLEI_JSON_ARRAY = "nuclei_json_array"
    NUCLEI_JSONL = "nuclei_jsonl"
    BBOT_JSONL = "bbot_jsonl"
    UNKNOWN_XML = "unknown_xml"
    UNKNOWN = "unknown"


_SEVERITY_RANK = {
    "INFO": 0,
    "LOW": 1,
    "MEDIUM": 2,
    "HIGH": 3,
    "CRITICAL": 4,
}


class Severity(str, Enum):
    INFO = "INFO"
    LOW = "LOW"
    MEDIUM = "MEDIUM"
    HIGH = "HIGH"
    CRITICAL = "CRITICAL"

    @property
    def rank(self) -> int:
        return _SEVERITY_RANK[self.value]


_CONFIDENCE_RANK = {
    "UNKNOWN": 0,
    "LOW": 1,
    "MEDIUM": 2,
    "HIGH": 3,
    "CONFIRMED": 4,
}


class Confidence(str, Enum):
    UNKNOWN = "UNKNOWN"
    LOW = "LOW"
    MEDIUM = "MEDIUM"
    HIGH = "HIGH"
    CONFIRMED = "CONFIRMED"

    @property
    def rank(self) -> int:
        return _CONFIDENCE_RANK[self.value]


class FindingStatus(str, Enum):
    OPEN = "OPEN"
    MITIGATED = "MITIGATED"
    REOPENED = "REOPENED"
    FALSE_POSITIVE = "FALSE_POSITIVE"
    RISK_ACCEPTED = "RISK_ACCEPTED"


class ScopeRuleType(str, Enum):
    ALLOW = "ALLOW"
    EXCLUDE = "EXCLUDE"


class ScopeTargetKind(str, Enum):
    CIDR = "CIDR"
    IP = "IP"
    DOMAIN = "DOMAIN"
    URL_PREFIX = "URL_PREFIX"


class QuarantineReason(str, Enum):
    EXPLICIT_EXCLUDE = "EXPLICIT_EXCLUDE"
    NOT_IN_ALLOWLIST = "NOT_IN_ALLOWLIST"
    BBOT_SCOPE_DISTANCE_GT_0 = "BBOT_SCOPE_DISTANCE_GT_0"
    NUCLEI_REDIRECT_ESCAPE = "NUCLEI_REDIRECT_ESCAPE"


# ════════════════════════════════════════════════════════════════════════
# Canonical Nine-Entity Relational Schema
# ════════════════════════════════════════════════════════════════════════


class Engagement(BaseModel):
    model_config = ConfigDict(extra="forbid")

    id: str = Field(default_factory=lambda: new_id("eng"))
    client_name: str = Field(..., min_length=1, max_length=200)
    case_id: Optional[str] = None
    roe_reference: str = ""
    start_date: str = ""
    end_date: str = ""
    retention_days: int = Field(default=30, ge=1, le=3650)
    created_at: str = Field(default_factory=utc_now_iso)


class ScopeRule(BaseModel):
    model_config = ConfigDict(extra="forbid")

    id: str = Field(default_factory=lambda: new_id("scp"))
    engagement_id: str = ""
    rule_type: ScopeRuleType
    target_kind: ScopeTargetKind
    value: str = Field(..., min_length=1, max_length=1024)


class ScanRun(BaseModel):
    model_config = ConfigDict(extra="forbid")

    id: str = Field(default_factory=lambda: new_id("run"))
    engagement_id: str
    scanner: ScannerKind
    scanner_version: str = ""
    artifact_sha256: str
    started_at: str = Field(default_factory=utc_now_iso)
    truncated: bool = False
    total_records: int = 0
    parsed_records: int = 0
    malformed_lines: int = 0
    banner_lines_skipped: int = 0
    quarantined_out_of_scope: int = 0
    zero_findings_warning: bool = False
    redacted_args: str = ""
    warnings: list[str] = Field(default_factory=list)


class Asset(BaseModel):
    model_config = ConfigDict(extra="forbid")

    id: str = Field(default_factory=lambda: new_id("ast"))
    engagement_id: str
    canonical_key: str
    canonical_ip: Optional[str] = None
    hostnames: list[str] = Field(default_factory=list)
    os_cpe_23: Optional[str] = None
    host_metadata: dict[str, Any] = Field(default_factory=dict)


class Service(BaseModel):
    model_config = ConfigDict(extra="forbid")

    id: str = Field(default_factory=lambda: new_id("svc"))
    engagement_id: str
    asset_id: str
    protocol: Literal["tcp", "udp", "sctp", "ip"] = "tcp"
    port: int = Field(..., ge=1, le=65535)
    state: str = "open"
    service_name: str = "unknown"
    tunnel: str = ""
    product: str = ""
    version: str = ""
    cpe_23: list[str] = Field(default_factory=list)
    tls_cert: dict[str, Any] = Field(default_factory=dict)
    http_title: str = ""
    status: FindingStatus = FindingStatus.OPEN
    first_seen_run_id: str = ""
    last_seen_run_id: str = ""


class CorrelatedIssue(BaseModel):
    model_config = ConfigDict(extra="forbid")

    id: str = Field(default_factory=lambda: new_id("iss"))
    engagement_id: str
    asset_id: str
    service_id: Optional[str] = None
    correlation_key: str
    title: str
    effective_severity: Severity = Severity.INFO
    effective_confidence: Confidence = Confidence.UNKNOWN
    manual_override: bool = False
    finding_ids: list[str] = Field(default_factory=list)


class Finding(BaseModel):
    model_config = ConfigDict(extra="forbid")

    id: str = Field(default_factory=lambda: new_id("fnd"))
    engagement_id: str
    asset_id: str
    service_id: Optional[str] = None
    correlated_issue_id: Optional[str] = None
    tool: ScannerKind
    fingerprint_sha256: str
    title: str
    severity: Severity = Severity.INFO
    confidence: Confidence = Confidence.UNKNOWN
    status: FindingStatus = FindingStatus.OPEN
    cve_ids: list[str] = Field(default_factory=list)
    cwe_ids: list[str] = Field(default_factory=list)
    cvss_score: Optional[float] = None
    cvss_vector: str = ""
    epss_score: Optional[float] = None
    epss_percentile: Optional[float] = None
    cpe_23: list[str] = Field(default_factory=list)
    matched_url: str = ""
    matcher_name: str = ""
    first_seen_run_id: str = ""
    last_seen_run_id: str = ""


class FindingEvidence(BaseModel):
    model_config = ConfigDict(extra="forbid")

    id: str = Field(default_factory=lambda: new_id("evd"))
    finding_id: str
    scan_run_id: str
    redacted_request: str = ""
    redacted_response: str = ""
    redacted_curl: str = ""
    extracted_results: list[str] = Field(default_factory=list)
    oob_interaction: dict[str, Any] = Field(default_factory=dict)
    bbot_discovery_path: list[str] = Field(default_factory=list)
    bbot_parent_chain: list[str] = Field(default_factory=list)
    raw_summary: str = ""


class OutOfScopeObservation(BaseModel):
    model_config = ConfigDict(extra="forbid")

    id: str = Field(default_factory=lambda: new_id("oos"))
    engagement_id: str
    scan_run_id: str
    scanner: ScannerKind
    raw_target: str
    reason: QuarantineReason
    scope_distance: Optional[int] = None
    summary: str = ""
    observed_at: str = Field(default_factory=utc_now_iso)


# ════════════════════════════════════════════════════════════════════════
# Intermediate Parser Records & API Response Summaries
# ════════════════════════════════════════════════════════════════════════


class ParsedAssetRecord(BaseModel):
    model_config = ConfigDict(extra="forbid")

    raw_target: str
    input_host: str = ""
    matched_url: str = ""
    ip: Optional[str] = None
    hostnames: list[str] = Field(default_factory=list)
    resolved_hosts: list[str] = Field(default_factory=list)
    os_cpe_raw: Optional[str] = None
    host_metadata: dict[str, Any] = Field(default_factory=dict)
    scope_distance: Optional[int] = None
    scope_description: str = ""
    event_uuid: str = ""
    discovery_context: str = ""
    discovery_path: list[str] = Field(default_factory=list)
    parent_chain: list[str] = Field(default_factory=list)
    source_module: str = ""


class ParsedServiceRecord(BaseModel):
    model_config = ConfigDict(extra="forbid")

    raw_target: str
    input_host: str = ""
    host: str = ""
    ip: Optional[str] = None
    hostnames: list[str] = Field(default_factory=list)
    protocol: Literal["tcp", "udp", "sctp", "ip"] = "tcp"
    port: int = Field(..., ge=1, le=65535)
    state: str = "open"
    service_name: str = "unknown"
    tunnel: str = ""
    product: str = ""
    version: str = ""
    extrainfo: str = ""
    conf: Optional[int] = None
    method: str = ""
    cpe_raw: list[str] = Field(default_factory=list)
    tls_cert: dict[str, Any] = Field(default_factory=dict)
    http_title: str = ""
    http_redirect_url: str = ""
    http_status: Optional[int] = None
    scripts: dict[str, Any] = Field(default_factory=dict)
    url: str = ""
    scope_distance: Optional[int] = None
    event_uuid: str = ""
    host_metadata: dict[str, Any] = Field(default_factory=dict)
    source_module: str = ""


class ParsedFindingRecord(BaseModel):
    model_config = ConfigDict(extra="forbid")

    scanner: ScannerKind
    raw_target: str
    input_host: str = ""
    ip: Optional[str] = None
    hostnames: list[str] = Field(default_factory=list)
    protocol: Literal["tcp", "udp", "sctp", "ip"] = "tcp"
    port: Optional[int] = None
    title: str
    severity: str = "INFO"
    confidence: str = "UNKNOWN"
    template_id: str = ""
    matcher_name: str = ""
    extractor_name: str = ""
    script_id: str = ""
    cve_or_table_key: str = ""
    cve_ids: list[str] = Field(default_factory=list)
    cwe_ids: list[str] = Field(default_factory=list)
    cvss_score: Optional[float] = None
    cvss_vector: str = ""
    epss_score: Optional[float] = None
    epss_percentile: Optional[float] = None
    cpe_raw: list[str] = Field(default_factory=list)
    matched_url: str = ""
    redacted_request: str = ""
    redacted_response: str = ""
    redacted_curl: str = ""
    extracted_results: list[str] = Field(default_factory=list)
    oob_interaction: dict[str, Any] = Field(default_factory=dict)
    bbot_discovery_path: list[str] = Field(default_factory=list)
    bbot_parent_chain: list[str] = Field(default_factory=list)
    raw_summary: str = ""
    scope_distance: Optional[int] = None
    passive_only: bool = False
    is_exploit: bool = False
    event_uuid: str = ""
    source_module: str = ""


class ParsedScanMetadata(BaseModel):
    model_config = ConfigDict(extra="forbid")

    scanner: ScannerKind
    scanner_version: str = ""
    started_at: str = ""
    redacted_args: str = ""
    truncated: bool = False
    total_records: int = 0
    parsed_records: int = 0
    malformed_lines: int = 0
    banner_lines_skipped: int = 0
    oversized_lines_skipped: int = 0
    zero_findings_warning: bool = False
    warnings: list[str] = Field(default_factory=list)


class DiffSummary(BaseModel):
    model_config = ConfigDict(extra="forbid")

    new_findings: int = 0
    refreshed_findings: int = 0
    mitigated_findings: int = 0
    reopened_findings: int = 0
    new_services: int = 0
    mitigated_services: int = 0
    reopened_services: int = 0
    correlated_issues_created: int = 0
    correlated_issues_updated: int = 0


class ImportResult(BaseModel):
    model_config = ConfigDict(extra="forbid")

    engagement_id: str
    scan_run: ScanRun
    idempotent_duplicate: bool = False
    in_scope_assets: int = 0
    in_scope_services: int = 0
    in_scope_findings: int = 0
    quarantined_out_of_scope: int = 0
    diff: DiffSummary = Field(default_factory=DiffSummary)
    warnings: list[str] = Field(default_factory=list)
