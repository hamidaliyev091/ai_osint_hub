"""Native SQLite WAL persistence store for the 9-entity engagement ledger."""

from __future__ import annotations

import hashlib
import json
import os
import sqlite3
import threading
from contextlib import contextmanager
from pathlib import Path
from typing import Any, Iterable, Iterator, Optional

from hub.erkg.store import default_home
from hub.ingest.models import (
    Asset,
    Confidence,
    CorrelatedIssue,
    Engagement,
    Finding,
    FindingEvidence,
    FindingStatus,
    OutOfScopeObservation,
    QuarantineReason,
    ScanRun,
    ScannerKind,
    ScopeRule,
    ScopeRuleType,
    ScopeTargetKind,
    Service,
    Severity,
    utc_now_iso,
)

__all__ = [
    "LEDGER_SCHEMA_VERSION",
    "EngagementStore",
    "default_ledger_path",
]

LEDGER_SCHEMA_VERSION = "1.0.0"


def default_ledger_path() -> Path:
    """Default SQLite ledger path under ``$AI_OSINT_HUB_HOME/investigations/engagements.sqlite3``."""
    return default_home() / "investigations" / "engagements.sqlite3"


_SCHEMA = """
PRAGMA journal_mode=WAL;
PRAGMA synchronous=NORMAL;
PRAGMA busy_timeout=5000;
PRAGMA foreign_keys=ON;

CREATE TABLE IF NOT EXISTS ledger_schema_meta (
    key TEXT PRIMARY KEY,
    value TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS engagements (
    id TEXT PRIMARY KEY,
    client_name TEXT NOT NULL,
    case_id TEXT,
    roe_reference TEXT NOT NULL DEFAULT '',
    start_date TEXT NOT NULL DEFAULT '',
    end_date TEXT NOT NULL DEFAULT '',
    retention_days INTEGER NOT NULL DEFAULT 30,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS scope_rules (
    id TEXT PRIMARY KEY,
    engagement_id TEXT NOT NULL REFERENCES engagements(id) ON DELETE CASCADE,
    rule_type TEXT NOT NULL CHECK (rule_type IN ('ALLOW', 'EXCLUDE')),
    target_kind TEXT NOT NULL CHECK (target_kind IN ('CIDR', 'IP', 'DOMAIN', 'URL_PREFIX')),
    value TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_scope_rules_eng ON scope_rules(engagement_id);

CREATE TABLE IF NOT EXISTS scan_runs (
    id TEXT PRIMARY KEY,
    engagement_id TEXT NOT NULL REFERENCES engagements(id) ON DELETE CASCADE,
    scanner TEXT NOT NULL CHECK (scanner IN ('nmap', 'nuclei', 'bbot')),
    scanner_version TEXT NOT NULL DEFAULT '',
    artifact_sha256 TEXT NOT NULL,
    started_at TEXT NOT NULL,
    truncated INTEGER NOT NULL DEFAULT 0,
    total_records INTEGER NOT NULL DEFAULT 0,
    parsed_records INTEGER NOT NULL DEFAULT 0,
    malformed_lines INTEGER NOT NULL DEFAULT 0,
    banner_lines_skipped INTEGER NOT NULL DEFAULT 0,
    quarantined_out_of_scope INTEGER NOT NULL DEFAULT 0,
    zero_findings_warning INTEGER NOT NULL DEFAULT 0,
    redacted_args TEXT NOT NULL DEFAULT '',
    warnings_json TEXT NOT NULL DEFAULT '[]',
    UNIQUE (engagement_id, artifact_sha256)
);
CREATE INDEX IF NOT EXISTS idx_scan_runs_eng ON scan_runs(engagement_id, started_at);

CREATE TABLE IF NOT EXISTS assets (
    id TEXT PRIMARY KEY,
    engagement_id TEXT NOT NULL REFERENCES engagements(id) ON DELETE CASCADE,
    canonical_key TEXT NOT NULL,
    canonical_ip TEXT,
    hostnames_json TEXT NOT NULL DEFAULT '[]',
    os_cpe_23 TEXT,
    host_metadata_json TEXT NOT NULL DEFAULT '{}',
    UNIQUE (engagement_id, canonical_key)
);
CREATE INDEX IF NOT EXISTS idx_assets_eng ON assets(engagement_id);
CREATE INDEX IF NOT EXISTS idx_assets_ip ON assets(engagement_id, canonical_ip);

CREATE TABLE IF NOT EXISTS services (
    id TEXT PRIMARY KEY,
    engagement_id TEXT NOT NULL REFERENCES engagements(id) ON DELETE CASCADE,
    asset_id TEXT NOT NULL REFERENCES assets(id) ON DELETE CASCADE,
    protocol TEXT NOT NULL CHECK (protocol IN ('tcp', 'udp', 'sctp', 'ip')),
    port INTEGER NOT NULL CHECK (port >= 1 AND port <= 65535),
    state TEXT NOT NULL DEFAULT 'open',
    service_name TEXT NOT NULL DEFAULT 'unknown',
    tunnel TEXT NOT NULL DEFAULT '',
    product TEXT NOT NULL DEFAULT '',
    version TEXT NOT NULL DEFAULT '',
    cpe_23_json TEXT NOT NULL DEFAULT '[]',
    tls_cert_json TEXT NOT NULL DEFAULT '{}',
    http_title TEXT NOT NULL DEFAULT '',
    status TEXT NOT NULL DEFAULT 'OPEN' CHECK (status IN ('OPEN', 'MITIGATED', 'REOPENED', 'FALSE_POSITIVE', 'RISK_ACCEPTED')),
    first_seen_run_id TEXT NOT NULL DEFAULT '',
    last_seen_run_id TEXT NOT NULL DEFAULT '',
    UNIQUE (asset_id, protocol, port)
);
CREATE INDEX IF NOT EXISTS idx_services_eng ON services(engagement_id);
CREATE INDEX IF NOT EXISTS idx_services_asset ON services(asset_id);

CREATE TABLE IF NOT EXISTS correlated_issues (
    id TEXT PRIMARY KEY,
    engagement_id TEXT NOT NULL REFERENCES engagements(id) ON DELETE CASCADE,
    asset_id TEXT NOT NULL REFERENCES assets(id) ON DELETE CASCADE,
    service_id TEXT REFERENCES services(id) ON DELETE SET NULL,
    correlation_key TEXT NOT NULL,
    title TEXT NOT NULL,
    effective_severity TEXT NOT NULL CHECK (effective_severity IN ('INFO', 'LOW', 'MEDIUM', 'HIGH', 'CRITICAL')),
    effective_confidence TEXT NOT NULL CHECK (effective_confidence IN ('UNKNOWN', 'LOW', 'MEDIUM', 'HIGH', 'CONFIRMED')),
    manual_override INTEGER NOT NULL DEFAULT 0,
    UNIQUE (engagement_id, asset_id, correlation_key)
);
CREATE INDEX IF NOT EXISTS idx_issues_eng ON correlated_issues(engagement_id);

CREATE TABLE IF NOT EXISTS findings (
    id TEXT PRIMARY KEY,
    engagement_id TEXT NOT NULL REFERENCES engagements(id) ON DELETE CASCADE,
    asset_id TEXT NOT NULL REFERENCES assets(id) ON DELETE CASCADE,
    service_id TEXT REFERENCES services(id) ON DELETE SET NULL,
    correlated_issue_id TEXT REFERENCES correlated_issues(id) ON DELETE SET NULL,
    tool TEXT NOT NULL CHECK (tool IN ('nmap', 'nuclei', 'bbot')),
    fingerprint_sha256 TEXT NOT NULL,
    title TEXT NOT NULL,
    severity TEXT NOT NULL CHECK (severity IN ('INFO', 'LOW', 'MEDIUM', 'HIGH', 'CRITICAL')),
    confidence TEXT NOT NULL CHECK (confidence IN ('UNKNOWN', 'LOW', 'MEDIUM', 'HIGH', 'CONFIRMED')),
    status TEXT NOT NULL DEFAULT 'OPEN' CHECK (status IN ('OPEN', 'MITIGATED', 'REOPENED', 'FALSE_POSITIVE', 'RISK_ACCEPTED')),
    cve_ids_json TEXT NOT NULL DEFAULT '[]',
    cwe_ids_json TEXT NOT NULL DEFAULT '[]',
    cvss_score REAL,
    cvss_vector TEXT NOT NULL DEFAULT '',
    epss_score REAL,
    epss_percentile REAL,
    cpe_23_json TEXT NOT NULL DEFAULT '[]',
    matched_url TEXT NOT NULL DEFAULT '',
    matcher_name TEXT NOT NULL DEFAULT '',
    first_seen_run_id TEXT NOT NULL DEFAULT '',
    last_seen_run_id TEXT NOT NULL DEFAULT '',
    UNIQUE (engagement_id, fingerprint_sha256)
);
CREATE INDEX IF NOT EXISTS idx_findings_eng ON findings(engagement_id, status, severity);
CREATE INDEX IF NOT EXISTS idx_findings_issue ON findings(correlated_issue_id);

CREATE TABLE IF NOT EXISTS finding_evidence (
    id TEXT PRIMARY KEY,
    finding_id TEXT NOT NULL REFERENCES findings(id) ON DELETE CASCADE,
    scan_run_id TEXT NOT NULL REFERENCES scan_runs(id) ON DELETE CASCADE,
    redacted_request TEXT NOT NULL DEFAULT '',
    redacted_response TEXT NOT NULL DEFAULT '',
    redacted_curl TEXT NOT NULL DEFAULT '',
    extracted_results_json TEXT NOT NULL DEFAULT '[]',
    oob_interaction_json TEXT NOT NULL DEFAULT '{}',
    bbot_discovery_path_json TEXT NOT NULL DEFAULT '[]',
    bbot_parent_chain_json TEXT NOT NULL DEFAULT '[]',
    raw_summary TEXT NOT NULL DEFAULT '',
    UNIQUE (finding_id, scan_run_id)
);
CREATE INDEX IF NOT EXISTS idx_evidence_finding ON finding_evidence(finding_id);

CREATE TABLE IF NOT EXISTS out_of_scope_observations (
    id TEXT PRIMARY KEY,
    engagement_id TEXT NOT NULL REFERENCES engagements(id) ON DELETE CASCADE,
    scan_run_id TEXT NOT NULL REFERENCES scan_runs(id) ON DELETE CASCADE,
    scanner TEXT NOT NULL CHECK (scanner IN ('nmap', 'nuclei', 'bbot')),
    raw_target TEXT NOT NULL,
    reason TEXT NOT NULL CHECK (reason IN (
        'EXPLICIT_EXCLUDE',
        'NOT_IN_ALLOWLIST',
        'BBOT_SCOPE_DISTANCE_GT_0',
        'NUCLEI_REDIRECT_ESCAPE'
    )),
    scope_distance INTEGER,
    summary TEXT NOT NULL DEFAULT '',
    observed_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_oos_eng ON out_of_scope_observations(engagement_id);
"""


def _jdump(obj: Any) -> str:
    return json.dumps(obj, separators=(",", ":"), ensure_ascii=False)


class EngagementStore:
    """Thread-safe SQLite WAL persistence for multi-scanner engagements."""

    def __init__(self, path: str | os.PathLike[str] | None = None) -> None:
        self.path = Path(path) if path is not None else default_ledger_path()
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.RLock()
        self._conn = sqlite3.connect(
            str(self.path),
            check_same_thread=False,
            isolation_level=None,
        )
        self._conn.row_factory = sqlite3.Row
        self._in_transaction = False
        with self._lock:
            self._conn.executescript(_SCHEMA)
            self._migrate_schema()
            self._conn.execute(
                "INSERT OR REPLACE INTO ledger_schema_meta(key, value) VALUES ('schema_version', ?)",
                (LEDGER_SCHEMA_VERSION,),
            )

    def _migrate_schema(self) -> None:
        """Apply idempotent additive migrations for existing engagement ledgers."""
        cols = {
            row["name"]
            for row in self._conn.execute("PRAGMA table_info(engagements)").fetchall()
        }
        if "case_id" not in cols:
            self._conn.execute("ALTER TABLE engagements ADD COLUMN case_id TEXT")
        self._conn.execute(
            "CREATE INDEX IF NOT EXISTS idx_engagements_case_id ON engagements(case_id)"
        )

    def close(self) -> None:
        with self._lock:
            try:
                self._conn.close()
            except sqlite3.Error:
                pass

    def __enter__(self) -> "EngagementStore":
        return self

    def __exit__(self, *exc_info: Any) -> None:
        self.close()

    @contextmanager
    def transaction(self) -> Iterator["EngagementStore"]:
        """Nested-aware ``BEGIN IMMEDIATE`` write transaction."""
        with self._lock:
            if self._in_transaction:
                yield self
                return
            self._conn.execute("BEGIN IMMEDIATE")
            self._in_transaction = True
            try:
                yield self
                self._conn.execute("COMMIT")
            except BaseException:
                self._conn.execute("ROLLBACK")
                raise
            finally:
                self._in_transaction = False

    def _query_all(self, sql: str, params: Iterable[Any] = ()) -> list[sqlite3.Row]:
        with self._lock:
            return self._conn.execute(sql, tuple(params)).fetchall()

    def _query_one(self, sql: str, params: Iterable[Any] = ()) -> Optional[sqlite3.Row]:
        with self._lock:
            return self._conn.execute(sql, tuple(params)).fetchone()

    def _write(self, sql: str, params: Iterable[Any] = ()) -> sqlite3.Cursor:
        with self._lock:
            if self._in_transaction:
                return self._conn.execute(sql, tuple(params))
            with self.transaction():
                return self._conn.execute(sql, tuple(params))

    def _write_many(self, sql: str, rows: Iterable[tuple[Any, ...]]) -> None:
        batch = list(rows)
        if not batch:
            return
        with self._lock:
            if self._in_transaction:
                self._conn.executemany(sql, batch)
                return
            with self.transaction():
                self._conn.executemany(sql, batch)

    # ── Engagement & ScopeRule ─────────────────────────────────────

    @staticmethod
    def _row_to_engagement(row: sqlite3.Row) -> Engagement:
        case_val = row["case_id"] if "case_id" in row.keys() else None
        return Engagement(
            id=row["id"],
            client_name=row["client_name"],
            case_id=case_val,
            roe_reference=row["roe_reference"],
            start_date=row["start_date"],
            end_date=row["end_date"],
            retention_days=row["retention_days"],
            created_at=row["created_at"],
        )

    def create_engagement(self, engagement: Engagement) -> Engagement:
        self._write(
            """
            INSERT INTO engagements(id, client_name, case_id, roe_reference, start_date, end_date, retention_days, created_at)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                engagement.id,
                engagement.client_name,
                engagement.case_id,
                engagement.roe_reference,
                engagement.start_date,
                engagement.end_date,
                engagement.retention_days,
                engagement.created_at,
            ),
        )
        return engagement

    def get_engagement(self, engagement_id: str) -> Optional[Engagement]:
        row = self._query_one("SELECT * FROM engagements WHERE id = ?", (engagement_id,))
        if row is None:
            return None
        return self._row_to_engagement(row)

    def get_engagement_by_case_id(self, case_id: str) -> Optional[Engagement]:
        """Return the engagement linked to ``case_id``, if any."""
        cleaned = str(case_id or "").strip()
        if not cleaned:
            return None
        row = self._query_one(
            "SELECT * FROM engagements WHERE case_id = ? ORDER BY created_at ASC LIMIT 1",
            (cleaned,),
        )
        if row is None:
            return None
        return self._row_to_engagement(row)

    def get_or_create_engagement_for_case(
        self,
        case_id: str,
        *,
        client_name: str = "",
        roe_reference: str = "",
    ) -> Engagement:
        """Return the single engagement linked to ``case_id``, creating it once if needed."""
        cleaned = str(case_id or "").strip()
        if not cleaned:
            raise ValueError("case_id must be a non-empty string")
        with self._lock:
            with self.transaction():
                existing = self.get_engagement_by_case_id(cleaned)
                if existing is not None:
                    roe_clean = str(roe_reference or "").strip()
                    if roe_clean and roe_clean != existing.roe_reference:
                        self._write(
                            "UPDATE engagements SET roe_reference = ? WHERE id = ?",
                            (roe_clean, existing.id),
                        )
                        return existing.model_copy(update={"roe_reference": roe_clean})
                    return existing
                display = (client_name or cleaned).strip()[:200]
                eng = Engagement(
                    client_name=display or cleaned,
                    case_id=cleaned,
                    roe_reference=str(roe_reference or "").strip(),
                )
                return self.create_engagement(eng)

    def list_engagements(self) -> list[Engagement]:
        rows = self._query_all("SELECT * FROM engagements ORDER BY created_at DESC")
        return [self._row_to_engagement(row) for row in rows]

    def replace_scope_rules(self, engagement_id: str, rules: Iterable[ScopeRule]) -> list[ScopeRule]:
        stored: list[ScopeRule] = []
        with self.transaction():
            self._write("DELETE FROM scope_rules WHERE engagement_id = ?", (engagement_id,))
            rows: list[tuple[Any, ...]] = []
            for rule in rules:
                bound = rule.model_copy(update={"engagement_id": engagement_id})
                stored.append(bound)
                rows.append(
                    (
                        bound.id,
                        engagement_id,
                        bound.rule_type.value,
                        bound.target_kind.value,
                        bound.value,
                    )
                )
            self._write_many(
                "INSERT INTO scope_rules(id, engagement_id, rule_type, target_kind, value) VALUES (?, ?, ?, ?, ?)",
                rows,
            )
        return stored

    def add_scope_rules(self, engagement_id: str, rules: Iterable[ScopeRule]) -> list[ScopeRule]:
        stored: list[ScopeRule] = []
        rows: list[tuple[Any, ...]] = []
        for rule in rules:
            bound = rule.model_copy(update={"engagement_id": engagement_id})
            stored.append(bound)
            rows.append(
                (
                    bound.id,
                    engagement_id,
                    bound.rule_type.value,
                    bound.target_kind.value,
                    bound.value,
                )
            )
        self._write_many(
            "INSERT INTO scope_rules(id, engagement_id, rule_type, target_kind, value) VALUES (?, ?, ?, ?, ?)",
            rows,
        )
        return stored

    def list_scope_rules(self, engagement_id: str) -> list[ScopeRule]:
        rows = self._query_all("SELECT * FROM scope_rules WHERE engagement_id = ?", (engagement_id,))
        return [
            ScopeRule(
                id=row["id"],
                engagement_id=row["engagement_id"],
                rule_type=ScopeRuleType(row["rule_type"]),
                target_kind=ScopeTargetKind(row["target_kind"]),
                value=row["value"],
            )
            for row in rows
        ]

    # ── ScanRun ────────────────────────────────────────────────────

    def _row_to_scan_run(self, row: sqlite3.Row) -> ScanRun:
        return ScanRun(
            id=row["id"],
            engagement_id=row["engagement_id"],
            scanner=ScannerKind(row["scanner"]),
            scanner_version=row["scanner_version"],
            artifact_sha256=row["artifact_sha256"],
            started_at=row["started_at"],
            truncated=bool(row["truncated"]),
            total_records=row["total_records"],
            parsed_records=row["parsed_records"],
            malformed_lines=row["malformed_lines"],
            banner_lines_skipped=row["banner_lines_skipped"],
            quarantined_out_of_scope=row["quarantined_out_of_scope"],
            zero_findings_warning=bool(row["zero_findings_warning"]),
            redacted_args=row["redacted_args"],
            warnings=json.loads(row["warnings_json"] or "[]"),
        )

    def get_scan_run_by_sha256(self, engagement_id: str, artifact_sha256: str) -> Optional[ScanRun]:
        row = self._query_one(
            "SELECT * FROM scan_runs WHERE engagement_id = ? AND artifact_sha256 = ?",
            (engagement_id, artifact_sha256),
        )
        return self._row_to_scan_run(row) if row is not None else None

    def insert_scan_run(self, run: ScanRun) -> None:
        self._write(
            """
            INSERT INTO scan_runs(
                id, engagement_id, scanner, scanner_version, artifact_sha256, started_at,
                truncated, total_records, parsed_records, malformed_lines, banner_lines_skipped,
                quarantined_out_of_scope, zero_findings_warning, redacted_args, warnings_json
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                run.id,
                run.engagement_id,
                run.scanner.value,
                run.scanner_version,
                run.artifact_sha256,
                run.started_at,
                1 if run.truncated else 0,
                run.total_records,
                run.parsed_records,
                run.malformed_lines,
                run.banner_lines_skipped,
                run.quarantined_out_of_scope,
                1 if run.zero_findings_warning else 0,
                run.redacted_args,
                _jdump(run.warnings),
            ),
        )

    def list_scan_runs(self, engagement_id: str) -> list[ScanRun]:
        rows = self._query_all(
            "SELECT * FROM scan_runs WHERE engagement_id = ? ORDER BY started_at ASC",
            (engagement_id,),
        )
        return [self._row_to_scan_run(r) for r in rows]

    # ── Assets & Services ──────────────────────────────────────────

    def _row_to_asset(self, row: sqlite3.Row) -> Asset:
        return Asset(
            id=row["id"],
            engagement_id=row["engagement_id"],
            canonical_key=row["canonical_key"],
            canonical_ip=row["canonical_ip"],
            hostnames=json.loads(row["hostnames_json"] or "[]"),
            os_cpe_23=row["os_cpe_23"],
            host_metadata=json.loads(row["host_metadata_json"] or "{}"),
        )

    def list_assets(self, engagement_id: str) -> list[Asset]:
        rows = self._query_all(
            "SELECT * FROM assets WHERE engagement_id = ? ORDER BY canonical_key ASC",
            (engagement_id,),
        )
        return [self._row_to_asset(r) for r in rows]

    def upsert_assets(self, assets: Iterable[Asset]) -> None:
        self._write_many(
            """
            INSERT INTO assets(
                id, engagement_id, canonical_key, canonical_ip, hostnames_json, os_cpe_23, host_metadata_json
            ) VALUES (?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT(id) DO UPDATE SET
                canonical_ip = COALESCE(excluded.canonical_ip, assets.canonical_ip),
                hostnames_json = excluded.hostnames_json,
                os_cpe_23 = COALESCE(excluded.os_cpe_23, assets.os_cpe_23),
                host_metadata_json = excluded.host_metadata_json
            """,
            [
                (
                    a.id,
                    a.engagement_id,
                    a.canonical_key,
                    a.canonical_ip,
                    _jdump(a.hostnames),
                    a.os_cpe_23,
                    _jdump(a.host_metadata),
                )
                for a in assets
            ],
        )

    def _row_to_service(self, row: sqlite3.Row) -> Service:
        return Service(
            id=row["id"],
            engagement_id=row["engagement_id"],
            asset_id=row["asset_id"],
            protocol=row["protocol"],
            port=row["port"],
            state=row["state"],
            service_name=row["service_name"],
            tunnel=row["tunnel"],
            product=row["product"],
            version=row["version"],
            cpe_23=json.loads(row["cpe_23_json"] or "[]"),
            tls_cert=json.loads(row["tls_cert_json"] or "{}"),
            http_title=row["http_title"],
            status=FindingStatus(row["status"]),
            first_seen_run_id=row["first_seen_run_id"],
            last_seen_run_id=row["last_seen_run_id"],
        )

    def list_services(self, engagement_id: str, *, asset_id: Optional[str] = None) -> list[Service]:
        if asset_id:
            rows = self._query_all(
                "SELECT * FROM services WHERE engagement_id = ? AND asset_id = ? ORDER BY port ASC",
                (engagement_id, asset_id),
            )
        else:
            rows = self._query_all(
                "SELECT * FROM services WHERE engagement_id = ? ORDER BY asset_id ASC, port ASC",
                (engagement_id,),
            )
        return [self._row_to_service(r) for r in rows]

    def upsert_services(self, services: Iterable[Service]) -> None:
        self._write_many(
            """
            INSERT INTO services(
                id, engagement_id, asset_id, protocol, port, state, service_name, tunnel,
                product, version, cpe_23_json, tls_cert_json, http_title, status,
                first_seen_run_id, last_seen_run_id
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT(id) DO UPDATE SET
                state = excluded.state,
                service_name = CASE WHEN excluded.service_name != 'unknown' THEN excluded.service_name ELSE services.service_name END,
                tunnel = CASE WHEN excluded.tunnel != '' THEN excluded.tunnel ELSE services.tunnel END,
                product = CASE WHEN excluded.product != '' THEN excluded.product ELSE services.product END,
                version = CASE WHEN excluded.version != '' THEN excluded.version ELSE services.version END,
                cpe_23_json = excluded.cpe_23_json,
                tls_cert_json = excluded.tls_cert_json,
                http_title = CASE WHEN excluded.http_title != '' THEN excluded.http_title ELSE services.http_title END,
                status = excluded.status,
                last_seen_run_id = excluded.last_seen_run_id
            """,
            [
                (
                    s.id,
                    s.engagement_id,
                    s.asset_id,
                    s.protocol,
                    s.port,
                    s.state,
                    s.service_name,
                    s.tunnel,
                    s.product,
                    s.version,
                    _jdump(s.cpe_23),
                    _jdump(s.tls_cert),
                    s.http_title,
                    s.status.value,
                    s.first_seen_run_id,
                    s.last_seen_run_id,
                )
                for s in services
            ],
        )

    # ── CorrelatedIssues, Findings, FindingEvidence ────────────────

    def _row_to_issue(self, row: sqlite3.Row, finding_ids: list[str] | None = None) -> CorrelatedIssue:
        return CorrelatedIssue(
            id=row["id"],
            engagement_id=row["engagement_id"],
            asset_id=row["asset_id"],
            service_id=row["service_id"],
            correlation_key=row["correlation_key"],
            title=row["title"],
            effective_severity=Severity(row["effective_severity"]),
            effective_confidence=Confidence(row["effective_confidence"]),
            manual_override=bool(row["manual_override"]),
            finding_ids=finding_ids or [],
        )

    def list_correlated_issues(self, engagement_id: str) -> list[CorrelatedIssue]:
        issue_rows = self._query_all(
            "SELECT * FROM correlated_issues WHERE engagement_id = ? ORDER BY correlation_key ASC",
            (engagement_id,),
        )
        f_rows = self._query_all(
            "SELECT id, correlated_issue_id FROM findings WHERE engagement_id = ? AND correlated_issue_id IS NOT NULL",
            (engagement_id,),
        )
        grouped: dict[str, list[str]] = {}
        for fr in f_rows:
            grouped.setdefault(fr["correlated_issue_id"], []).append(fr["id"])
        return [self._row_to_issue(r, grouped.get(r["id"], [])) for r in issue_rows]

    def upsert_correlated_issues(self, issues: Iterable[CorrelatedIssue]) -> None:
        self._write_many(
            """
            INSERT INTO correlated_issues(
                id, engagement_id, asset_id, service_id, correlation_key, title,
                effective_severity, effective_confidence, manual_override
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT(id) DO UPDATE SET
                service_id = COALESCE(excluded.service_id, correlated_issues.service_id),
                title = excluded.title,
                effective_severity = excluded.effective_severity,
                effective_confidence = excluded.effective_confidence,
                manual_override = excluded.manual_override
            """,
            [
                (
                    iss.id,
                    iss.engagement_id,
                    iss.asset_id,
                    iss.service_id,
                    iss.correlation_key,
                    iss.title,
                    iss.effective_severity.value,
                    iss.effective_confidence.value,
                    1 if iss.manual_override else 0,
                )
                for iss in issues
            ],
        )

    def _row_to_finding(self, row: sqlite3.Row) -> Finding:
        return Finding(
            id=row["id"],
            engagement_id=row["engagement_id"],
            asset_id=row["asset_id"],
            service_id=row["service_id"],
            correlated_issue_id=row["correlated_issue_id"],
            tool=ScannerKind(row["tool"]),
            fingerprint_sha256=row["fingerprint_sha256"],
            title=row["title"],
            severity=Severity(row["severity"]),
            confidence=Confidence(row["confidence"]),
            status=FindingStatus(row["status"]),
            cve_ids=json.loads(row["cve_ids_json"] or "[]"),
            cwe_ids=json.loads(row["cwe_ids_json"] or "[]"),
            cvss_score=row["cvss_score"],
            cvss_vector=row["cvss_vector"],
            epss_score=row["epss_score"],
            epss_percentile=row["epss_percentile"],
            cpe_23=json.loads(row["cpe_23_json"] or "[]"),
            matched_url=row["matched_url"],
            matcher_name=row["matcher_name"],
            first_seen_run_id=row["first_seen_run_id"],
            last_seen_run_id=row["last_seen_run_id"],
        )

    def list_findings(
        self,
        engagement_id: str,
        *,
        status: Optional[str] = None,
        severity: Optional[str] = None,
        tool: Optional[str] = None,
        cve: Optional[str] = None,
    ) -> list[Finding]:
        sql = "SELECT * FROM findings WHERE engagement_id = ?"
        params: list[Any] = [engagement_id]
        if status:
            sql += " AND status = ?"
            params.append(status.strip().upper())
        if severity:
            sql += " AND severity = ?"
            params.append(severity.strip().upper())
        if tool:
            sql += " AND tool = ?"
            params.append(tool.strip().lower())
        sql += " ORDER BY id ASC"
        rows = self._query_all(sql, params)
        results = [self._row_to_finding(r) for r in rows]
        if cve:
            target_cve = cve.strip().upper()
            results = [f for f in results if target_cve in f.cve_ids]
        return results

    def upsert_findings(self, findings: Iterable[Finding]) -> None:
        self._write_many(
            """
            INSERT INTO findings(
                id, engagement_id, asset_id, service_id, correlated_issue_id, tool, fingerprint_sha256,
                title, severity, confidence, status, cve_ids_json, cwe_ids_json, cvss_score, cvss_vector,
                epss_score, epss_percentile, cpe_23_json, matched_url, matcher_name,
                first_seen_run_id, last_seen_run_id
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT(id) DO UPDATE SET
                service_id = COALESCE(excluded.service_id, findings.service_id),
                correlated_issue_id = COALESCE(excluded.correlated_issue_id, findings.correlated_issue_id),
                severity = excluded.severity,
                confidence = excluded.confidence,
                status = excluded.status,
                cve_ids_json = excluded.cve_ids_json,
                cwe_ids_json = excluded.cwe_ids_json,
                cvss_score = COALESCE(excluded.cvss_score, findings.cvss_score),
                cvss_vector = CASE WHEN excluded.cvss_vector != '' THEN excluded.cvss_vector ELSE findings.cvss_vector END,
                epss_score = COALESCE(excluded.epss_score, findings.epss_score),
                epss_percentile = COALESCE(excluded.epss_percentile, findings.epss_percentile),
                cpe_23_json = excluded.cpe_23_json,
                last_seen_run_id = excluded.last_seen_run_id
            """,
            [
                (
                    f.id,
                    f.engagement_id,
                    f.asset_id,
                    f.service_id,
                    f.correlated_issue_id,
                    f.tool.value,
                    f.fingerprint_sha256,
                    f.title,
                    f.severity.value,
                    f.confidence.value,
                    f.status.value,
                    _jdump(f.cve_ids),
                    _jdump(f.cwe_ids),
                    f.cvss_score,
                    f.cvss_vector,
                    f.epss_score,
                    f.epss_percentile,
                    _jdump(f.cpe_23),
                    f.matched_url,
                    f.matcher_name,
                    f.first_seen_run_id,
                    f.last_seen_run_id,
                )
                for f in findings
            ],
        )

    def insert_finding_evidences(self, evidences: Iterable[FindingEvidence]) -> None:
        self._write_many(
            """
            INSERT OR IGNORE INTO finding_evidence(
                id, finding_id, scan_run_id, redacted_request, redacted_response, redacted_curl,
                extracted_results_json, oob_interaction_json, bbot_discovery_path_json,
                bbot_parent_chain_json, raw_summary
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            [
                (
                    ev.id,
                    ev.finding_id,
                    ev.scan_run_id,
                    ev.redacted_request,
                    ev.redacted_response,
                    ev.redacted_curl,
                    _jdump(ev.extracted_results),
                    _jdump(ev.oob_interaction),
                    _jdump(ev.bbot_discovery_path),
                    _jdump(ev.bbot_parent_chain),
                    ev.raw_summary,
                )
                for ev in evidences
            ],
        )

    def list_finding_evidence(self, finding_id: str) -> list[FindingEvidence]:
        rows = self._query_all(
            "SELECT * FROM finding_evidence WHERE finding_id = ?",
            (finding_id,),
        )
        return [
            FindingEvidence(
                id=r["id"],
                finding_id=r["finding_id"],
                scan_run_id=r["scan_run_id"],
                redacted_request=r["redacted_request"],
                redacted_response=r["redacted_response"],
                redacted_curl=r["redacted_curl"],
                extracted_results=json.loads(r["extracted_results_json"] or "[]"),
                oob_interaction=json.loads(r["oob_interaction_json"] or "{}"),
                bbot_discovery_path=json.loads(r["bbot_discovery_path_json"] or "[]"),
                bbot_parent_chain=json.loads(r["bbot_parent_chain_json"] or "[]"),
                raw_summary=r["raw_summary"],
            )
            for r in rows
        ]

    # ── Out-of-Scope Quarantine ────────────────────────────────────

    def insert_out_of_scope(self, observations: Iterable[OutOfScopeObservation]) -> None:
        self._write_many(
            """
            INSERT INTO out_of_scope_observations(
                id, engagement_id, scan_run_id, scanner, raw_target, reason, scope_distance, summary, observed_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            [
                (
                    obs.id,
                    obs.engagement_id,
                    obs.scan_run_id,
                    obs.scanner.value,
                    obs.raw_target,
                    obs.reason.value,
                    obs.scope_distance,
                    obs.summary,
                    obs.observed_at,
                )
                for obs in observations
            ],
        )

    def list_out_of_scope(self, engagement_id: str) -> list[OutOfScopeObservation]:
        rows = self._query_all(
            "SELECT * FROM out_of_scope_observations WHERE engagement_id = ? ORDER BY observed_at ASC",
            (engagement_id,),
        )
        return [
            OutOfScopeObservation(
                id=r["id"],
                engagement_id=r["engagement_id"],
                scan_run_id=r["scan_run_id"],
                scanner=ScannerKind(r["scanner"]),
                raw_target=r["raw_target"],
                reason=QuarantineReason(r["reason"]),
                scope_distance=r["scope_distance"],
                summary=r["summary"],
                observed_at=r["observed_at"],
            )
            for r in rows
        ]

    # ── Manual Override & RoE Retention Purge ──────────────────────

    def override_correlated_issue(
        self,
        engagement_id: str,
        issue_id: str,
        *,
        link_finding_ids: Optional[list[str]] = None,
        unlink_finding_ids: Optional[list[str]] = None,
        effective_severity: Optional[Severity] = None,
        effective_confidence: Optional[Confidence] = None,
    ) -> Optional[CorrelatedIssue]:
        """Set ``manual_override = True`` and adjust linked findings / severity / confidence."""
        with self.transaction():
            row = self._query_one(
                "SELECT * FROM correlated_issues WHERE engagement_id = ? AND id = ?",
                (engagement_id, issue_id),
            )
            if row is None:
                return None

            new_sev = effective_severity.value if effective_severity else row["effective_severity"]
            new_conf = effective_confidence.value if effective_confidence else row["effective_confidence"]
            self._write(
                """
                UPDATE correlated_issues
                SET manual_override = 1, effective_severity = ?, effective_confidence = ?
                WHERE engagement_id = ? AND id = ?
                """,
                (new_sev, new_conf, engagement_id, issue_id),
            )
            for fid in link_finding_ids or []:
                self._write(
                    "UPDATE findings SET correlated_issue_id = ? WHERE engagement_id = ? AND id = ?",
                    (issue_id, engagement_id, fid),
                )
            for fid in unlink_finding_ids or []:
                self._write(
                    "UPDATE findings SET correlated_issue_id = NULL WHERE engagement_id = ? AND id = ? AND correlated_issue_id = ?",
                    (engagement_id, fid, issue_id),
                )
            updated = self._query_one(
                "SELECT * FROM correlated_issues WHERE engagement_id = ? AND id = ?",
                (engagement_id, issue_id),
            )
            f_rows = self._query_all(
                "SELECT id FROM findings WHERE engagement_id = ? AND correlated_issue_id = ?",
                (engagement_id, issue_id),
            )
            return self._row_to_issue(updated, [r["id"] for r in f_rows]) if updated else None

    def purge_engagement(self, engagement_id: str) -> Optional[dict[str, Any]]:
        """Delete an engagement and all cascading artifacts, returning a deletion attestation."""
        with self.transaction():
            eng = self.get_engagement(engagement_id)
            if eng is None:
                return None
            counts = {
                "scope_rules": self._count("scope_rules", engagement_id),
                "scan_runs": self._count("scan_runs", engagement_id),
                "assets": self._count("assets", engagement_id),
                "services": self._count("services", engagement_id),
                "correlated_issues": self._count("correlated_issues", engagement_id),
                "findings": self._count("findings", engagement_id),
                "out_of_scope_observations": self._count("out_of_scope_observations", engagement_id),
            }
            self._write("DELETE FROM engagements WHERE id = ?", (engagement_id,))
        purged_at = utc_now_iso()
        attestation_payload = _jdump({
            "engagement_id": engagement_id,
            "client_name": eng.client_name,
            "roe_reference": eng.roe_reference,
            "purged_at": purged_at,
            "deleted_counts": counts,
        }).encode("utf-8")
        return {
            "status": "purged",
            "engagement_id": engagement_id,
            "purged_at": purged_at,
            "deleted_counts": counts,
            "attestation_sha256": hashlib.sha256(attestation_payload).hexdigest(),
        }

    def _count(self, table: str, engagement_id: str) -> int:
        allowed = {
            "scope_rules",
            "scan_runs",
            "assets",
            "services",
            "correlated_issues",
            "findings",
            "out_of_scope_observations",
        }
        if table not in allowed:
            raise ValueError(f"Unsupported count table: {table}")
        row = self._query_one(
            f"SELECT COUNT(*) AS cnt FROM {table} WHERE engagement_id = ?",  # nosec B608 - validated against allowlist
            (engagement_id,),
        )
        return int(row["cnt"]) if row else 0
