"""
SENTINEL – Multi-DBMS Persistence Layer
Provides durable relational storage across:
- PostgreSQL (postgresql:// / postgres:// via psycopg2)
- MySQL / MariaDB (mysql:// / mysql+pymysql:// via PyMySQL)
- Built-in SQLite fallback (data/sentinel.db WAL mode or :memory:)
"""

from datetime import datetime
from enum import Enum
import json
import os
from pathlib import Path
import re
import sqlite3
import tempfile
import threading
from typing import Any, Dict, List, Optional, Sequence, Tuple, Union
from urllib.parse import parse_qs, unquote, urlparse

from simulation.event_model import (
    ActionType,
    AgentHandoffRecord,
    AgentType,
    ContainmentStatus,
    Decision,
    Incident,
    RiskLevel,
    SimulationEvent,
)
from simulation.security_defenses import AgentCommValidationResult

DEFAULT_DB_PATH = Path(__file__).resolve().parent.parent / "data" / "sentinel.db"

ALLOWED_TABLES: Tuple[str, ...] = (
    "simulation_runs",
    "events",
    "incidents",
    "handoffs",
    "actor_state",
    "cef_logs",
    "agent_comms",
    "security_audit_logs",
    "scenario_reports",
    "bulk_assessments",
)

_FORBIDDEN_SQL_RE = re.compile(
    r"\b(INSERT|UPDATE|DELETE|DROP|ALTER|TRUNCATE|CREATE|REPLACE|GRANT|REVOKE|ATTACH|DETACH|PRAGMA|CALL|EXEC|LOAD|INTO\s+OUTFILE)\b",
    re.IGNORECASE,
)


def _parse_enum(enum_cls, raw_val: Optional[str], default):
    if not raw_val:
        return default
    if raw_val in enum_cls.__members__:
        return enum_cls[raw_val]
    for member in enum_cls:
        if member.value == raw_val:
            return member
    return default


def _parse_containment(raw_val: Optional[str]):
    if not raw_val:
        return ContainmentStatus.CONTAINED_SIMULATED
    if raw_val in ContainmentStatus.__members__:
        return raw_val
    for member in ContainmentStatus:
        if member.value == raw_val:
            return member
    return raw_val


def _parse_dt(raw_val: Optional[str]) -> datetime:
    if not raw_val:
        return datetime.now()
    try:
        return datetime.fromisoformat(raw_val)
    except ValueError:
        return datetime.now()


def _json_loads(raw_val: Optional[str], default):
    if not raw_val:
        return default
    try:
        return json.loads(raw_val)
    except (TypeError, json.JSONDecodeError):
        return default


def _readonly_authorizer(action_code, arg1, arg2, db_name, trigger_name) -> int:
    """SQLite authorizer permitting read-only SELECT queries only."""
    allowed = {
        sqlite3.SQLITE_SELECT,
        sqlite3.SQLITE_READ,
        sqlite3.SQLITE_FUNCTION,
    }
    if hasattr(sqlite3, "SQLITE_RECURSIVE"):
        allowed.add(sqlite3.SQLITE_RECURSIVE)
    return sqlite3.SQLITE_OK if action_code in allowed else sqlite3.SQLITE_DENY


def resolve_configured_db_url() -> Optional[str]:
    """Read an external DBMS connection URL from env vars or Streamlit secrets."""
    for env_key in ("SENTINEL_DB_URL", "DATABASE_URL"):
        val = os.environ.get(env_key, "").strip()
        if val:
            return val
    try:
        import streamlit as st

        for sec_key in ("SENTINEL_DB_URL", "DATABASE_URL"):
            if sec_key in st.secrets and str(st.secrets[sec_key]).strip():
                return str(st.secrets[sec_key]).strip()
        if "connections" in st.secrets and "sql" in st.secrets["connections"]:
            url_val = st.secrets["connections"]["sql"].get("url", "")
            if str(url_val).strip():
                return str(url_val).strip()
    except Exception:
        pass
    return None


def detect_db_backend(db_url: Optional[str]) -> str:
    """Identify DBMS dialect ('postgresql', 'mysql', or 'sqlite') from connection URL."""
    if not db_url:
        return "sqlite"
    low = db_url.strip().lower()
    if low.startswith(("postgresql://", "postgres://", "postgresql+psycopg2://")):
        return "postgresql"
    if low.startswith(("mysql://", "mysql+pymysql://", "mariadb://")):
        return "mysql"
    return "sqlite"


def mask_db_url(db_url: str) -> str:
    """Redact credentials before displaying a DBMS connection URL in UI/logs."""
    try:
        parsed = urlparse(db_url)
        if parsed.password:
            netloc = parsed.netloc.replace(f":{parsed.password}@", ":****@", 1)
            return parsed._replace(netloc=netloc).geturl()
    except Exception:
        pass
    return db_url


def build_schema_ddl(backend: str) -> List[str]:
    """Return ordered CREATE TABLE / CREATE INDEX DDL statements for the target DBMS."""
    if backend == "postgresql":
        pk_auto = "seq_id SERIAL PRIMARY KEY"
        cef_pk = "id SERIAL PRIMARY KEY"
        id_str = "TEXT"
        long_str = "TEXT"
        real_t = "DOUBLE PRECISION"
    elif backend == "mysql":
        pk_auto = "seq_id BIGINT AUTO_INCREMENT PRIMARY KEY"
        cef_pk = "id BIGINT AUTO_INCREMENT PRIMARY KEY"
        id_str = "VARCHAR(191)"
        long_str = "LONGTEXT"
        real_t = "DOUBLE"
    else:
        pk_auto = "seq_id INTEGER PRIMARY KEY AUTOINCREMENT"
        cef_pk = "id INTEGER PRIMARY KEY AUTOINCREMENT"
        id_str = "TEXT"
        long_str = "TEXT"
        real_t = "REAL"

    stmts: List[str] = [
        f"""
        CREATE TABLE IF NOT EXISTS simulation_runs (
            run_id {id_str} PRIMARY KEY,
            correlation_id {id_str} NOT NULL,
            scenario_name {id_str} NOT NULL,
            started_at {id_str} NOT NULL,
            updated_at {id_str} NOT NULL,
            event_count INTEGER NOT NULL DEFAULT 0,
            incident_count INTEGER NOT NULL DEFAULT 0
        )
        """,
        f"""
        CREATE TABLE IF NOT EXISTS events (
            {pk_auto},
            event_id {id_str} UNIQUE NOT NULL,
            run_id {id_str} NOT NULL,
            correlation_id {id_str} NOT NULL,
            timestamp {id_str} NOT NULL,
            actor_id {id_str} NOT NULL,
            actor_name {id_str} NOT NULL,
            actor_role {id_str} NOT NULL,
            actor_dept {id_str} NOT NULL,
            actor_profile_id {id_str} NOT NULL,
            is_contractor INTEGER NOT NULL DEFAULT 0,
            action {id_str} NOT NULL,
            asset_id {id_str} NOT NULL,
            asset_name {id_str} NOT NULL,
            asset_classification {id_str} NOT NULL,
            asset_dept {id_str} NOT NULL,
            agent_source {id_str} NOT NULL,
            scenario_tag {id_str} NOT NULL,
            scenario_id {id_str} NOT NULL,
            risk_score INTEGER NOT NULL DEFAULT 0,
            risk_level {id_str} NOT NULL,
            decision {id_str} NOT NULL,
            reasons_json {long_str} NOT NULL,
            matched_rule_ids_json {long_str} NOT NULL,
            is_permitted INTEGER NOT NULL DEFAULT 1,
            hour_of_day INTEGER NOT NULL DEFAULT 0,
            is_after_hours INTEGER NOT NULL DEFAULT 0,
            failed_attempt_count INTEGER NOT NULL DEFAULT 0,
            evidence_json {long_str} NOT NULL,
            mitre_tactics_json {long_str} NOT NULL,
            mitre_techniques_json {long_str} NOT NULL,
            source_ip {id_str} NOT NULL,
            host_id {id_str} NOT NULL,
            protocol {id_str} NOT NULL,
            session_id {id_str} NOT NULL,
            geo_zone {id_str} NOT NULL,
            bytes_transferred_kb {real_t} NOT NULL DEFAULT 0.0,
            auth_status {id_str} NOT NULL,
            z_score {real_t} NOT NULL DEFAULT 0.0,
            ewma_risk {real_t} NOT NULL DEFAULT 0.0,
            shannon_entropy {real_t} NOT NULL DEFAULT 0.0,
            kl_divergence {real_t} NOT NULL DEFAULT 0.0,
            bayesian_posterior {real_t} NOT NULL DEFAULT 0.0,
            kill_chain_stage {id_str} NOT NULL,
            blast_radius_score {real_t} NOT NULL DEFAULT 0.0,
            composite_anomaly_index {real_t} NOT NULL DEFAULT 0.0
        )
        """,
        f"""
        CREATE TABLE IF NOT EXISTS incidents (
            {pk_auto},
            incident_id {id_str} UNIQUE NOT NULL,
            run_id {id_str} NOT NULL,
            correlation_id {id_str} NOT NULL,
            created_at {id_str} NOT NULL,
            triggering_event_id {id_str} NOT NULL,
            actor_id {id_str} NOT NULL,
            actor_name {id_str} NOT NULL,
            actor_profile_id {id_str} NOT NULL,
            severity {id_str} NOT NULL,
            reasons_json {long_str} NOT NULL,
            matched_rule_ids_json {long_str} NOT NULL,
            evidence_summary_json {long_str} NOT NULL,
            response_actions_json {long_str} NOT NULL,
            containment_status {id_str} NOT NULL,
            status {id_str} NOT NULL,
            summary {long_str} NOT NULL,
            before_state_json {long_str} NOT NULL,
            after_state_json {long_str} NOT NULL,
            audit_verdict {id_str} NOT NULL,
            reviewer_notes {long_str} NOT NULL
        )
        """,
        f"""
        CREATE TABLE IF NOT EXISTS handoffs (
            {pk_auto},
            handoff_id {id_str} UNIQUE NOT NULL,
            run_id {id_str} NOT NULL,
            correlation_id {id_str} NOT NULL,
            timestamp {id_str} NOT NULL,
            from_agent {id_str} NOT NULL,
            to_agent {id_str} NOT NULL,
            task_type {id_str} NOT NULL,
            payload_count INTEGER NOT NULL DEFAULT 1,
            summary {long_str} NOT NULL,
            status {id_str} NOT NULL,
            evidence_keys_json {long_str} NOT NULL
        )
        """,
        f"""
        CREATE TABLE IF NOT EXISTS actor_state (
            actor_id {id_str} PRIMARY KEY,
            failed_attempts INTEGER NOT NULL DEFAULT 0,
            event_count INTEGER NOT NULL DEFAULT 0,
            is_restricted INTEGER NOT NULL DEFAULT 0,
            updated_at {id_str} NOT NULL
        )
        """,
        f"""
        CREATE TABLE IF NOT EXISTS cef_logs (
            {cef_pk},
            run_id {id_str} NOT NULL,
            created_at {id_str} NOT NULL,
            log_line {long_str} NOT NULL
        )
        """,
        f"""
        CREATE TABLE IF NOT EXISTS agent_comms (
            {pk_auto},
            comm_id {id_str} UNIQUE NOT NULL,
            run_id {id_str} NOT NULL,
            correlation_id {id_str} NOT NULL,
            timestamp {id_str} NOT NULL,
            from_agent {id_str} NOT NULL,
            to_agent {id_str} NOT NULL,
            attack_type {id_str} NOT NULL,
            tool_requested {id_str} NOT NULL,
            raw_payload {long_str} NOT NULL,
            sanitized_payload {long_str} NOT NULL,
            signature {id_str} NOT NULL,
            signature_valid INTEGER NOT NULL DEFAULT 1,
            defenses_json {long_str} NOT NULL,
            violations_json {long_str} NOT NULL,
            redactions_json {long_str} NOT NULL,
            data_classification {id_str} NOT NULL,
            status {id_str} NOT NULL,
            blocked INTEGER NOT NULL DEFAULT 0,
            detected INTEGER NOT NULL DEFAULT 0,
            propagation_json {long_str} NOT NULL
        )
        """,
        f"""
        CREATE TABLE IF NOT EXISTS security_audit_logs (
            {pk_auto},
            audit_id {id_str} UNIQUE NOT NULL,
            timestamp {id_str} NOT NULL,
            run_id {id_str} NOT NULL,
            category {id_str} NOT NULL,
            actor_or_agent {id_str} NOT NULL,
            action {id_str} NOT NULL,
            outcome {id_str} NOT NULL,
            details {long_str} NOT NULL
        )
        """,
        f"""
        CREATE TABLE IF NOT EXISTS scenario_reports (
            {pk_auto},
            report_id {id_str} UNIQUE NOT NULL,
            timestamp {id_str} NOT NULL,
            sub_id {id_str} NOT NULL,
            main_scenario {id_str} NOT NULL,
            sub_scenario {id_str} NOT NULL,
            domain {id_str} NOT NULL,
            mode {id_str} NOT NULL,
            severity {id_str} NOT NULL,
            risk_score INTEGER NOT NULL DEFAULT 0,
            detected INTEGER NOT NULL DEFAULT 0,
            blocked INTEGER NOT NULL DEFAULT 0,
            attack_succeeded INTEGER NOT NULL DEFAULT 0,
            detection_time_ms {real_t} NOT NULL DEFAULT 0.0,
            report_json {long_str} NOT NULL
        )
        """,
        f"""
        CREATE TABLE IF NOT EXISTS bulk_assessments (
            {pk_auto},
            assessment_id {id_str} UNIQUE NOT NULL,
            timestamp {id_str} NOT NULL,
            mode {id_str} NOT NULL,
            total_executed INTEGER NOT NULL DEFAULT 0,
            total_detected INTEGER NOT NULL DEFAULT 0,
            total_blocked INTEGER NOT NULL DEFAULT 0,
            total_succeeded INTEGER NOT NULL DEFAULT 0,
            failed_count INTEGER NOT NULL DEFAULT 0,
            detection_rate_pct {real_t} NOT NULL DEFAULT 0.0,
            report_json {long_str} NOT NULL
        )
        """,
    ]

    if backend != "mysql":
        stmts.extend([
            "CREATE INDEX IF NOT EXISTS idx_events_run_id ON events(run_id)",
            "CREATE INDEX IF NOT EXISTS idx_events_actor_id ON events(actor_id)",
            "CREATE INDEX IF NOT EXISTS idx_events_risk_level ON events(risk_level)",
            "CREATE INDEX IF NOT EXISTS idx_incidents_run_id ON incidents(run_id)",
            "CREATE INDEX IF NOT EXISTS idx_incidents_status ON incidents(status)",
            "CREATE INDEX IF NOT EXISTS idx_handoffs_run_id ON handoffs(run_id)",
        ])
    else:
        stmts.extend([
            "CREATE INDEX idx_events_run_id ON events(run_id)",
            "CREATE INDEX idx_events_actor_id ON events(actor_id)",
            "CREATE INDEX idx_incidents_status ON incidents(status)",
        ])
    return stmts


class SentinelDatabase:
    """
    Thread-safe multi-DBMS engine for SENTINEL telemetry, incidents, and scenario reports.
    Supports PostgreSQL, MySQL / MariaDB, and SQLite transparently.
    """

    def __init__(
        self,
        db_path: Optional[Union[str, Path]] = None,
        db_url: Optional[str] = None,
    ) -> None:
        self._lock = threading.RLock()
        effective_url = db_url.strip() if (db_url and db_url.strip()) else None
        if effective_url is None and db_path is None:
            effective_url = resolve_configured_db_url()

        self.db_url: Optional[str] = effective_url
        self.backend: str = detect_db_backend(effective_url) if effective_url else "sqlite"

        if self.backend == "sqlite":
            if effective_url and effective_url.lower().startswith("sqlite:///"):
                raw_path = effective_url[len("sqlite:///"):]
                self.db_path: Union[str, Path] = ":memory:" if raw_path == ":memory:" else Path(raw_path)
            elif db_path is None:
                self.db_path = DEFAULT_DB_PATH
            elif str(db_path) == ":memory:":
                self.db_path = ":memory:"
            else:
                self.db_path = Path(db_path)
            self.is_memory = self.db_path == ":memory:"
        else:
            self.db_path = mask_db_url(effective_url or "")
            self.is_memory = False

        self._conn = self._open_connection()
        self.init_schema()

    def _open_connection(self):
        if self.backend == "postgresql":
            import psycopg2
            from psycopg2.extras import RealDictCursor

            clean_url = self.db_url or ""
            if clean_url.startswith("postgresql+psycopg2://"):
                clean_url = "postgresql://" + clean_url[len("postgresql+psycopg2://"):]
            conn = psycopg2.connect(clean_url, cursor_factory=RealDictCursor, connect_timeout=10)
            conn.autocommit = False
            return conn

        if self.backend == "mysql":
            import pymysql
            from pymysql.cursors import DictCursor

            parsed = urlparse(self.db_url or "")
            qs = parse_qs(parsed.query)
            ssl_cfg = {"ssl": {}} if any(k in qs for k in ("ssl", "ssl-mode", "sslmode")) else {}
            conn = pymysql.connect(
                host=parsed.hostname or "localhost",
                port=int(parsed.port or 3306),
                user=unquote(parsed.username or "root"),
                password=unquote(parsed.password or ""),
                database=parsed.path.lstrip("/"),
                charset="utf8mb4",
                cursorclass=DictCursor,
                connect_timeout=10,
                **ssl_cfg,
            )
            return conn

        # Default: SQLite
        if not self.is_memory:
            Path(self.db_path).parent.mkdir(parents=True, exist_ok=True)
            conn = sqlite3.connect(
                str(self.db_path),
                check_same_thread=False,
                timeout=15.0,
            )
            conn.execute("PRAGMA journal_mode=WAL;")
            conn.execute("PRAGMA synchronous=NORMAL;")
        else:
            conn = sqlite3.connect(":memory:", check_same_thread=False)

        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA foreign_keys=ON;")
        return conn

    def _ensure_alive(self) -> None:
        """Reconnect remote PostgreSQL/MySQL sockets cleanly if dropped while idle."""
        if self.backend == "postgresql":
            if getattr(self._conn, "closed", 0) != 0:
                self._conn = self._open_connection()
        elif self.backend == "mysql":
            try:
                self._conn.ping(reconnect=True)
            except Exception:
                self._conn = self._open_connection()

    def _sql(self, query: str) -> str:
        """Translate parameter placeholder '?' to '%s' for PostgreSQL and MySQL."""
        if self.backend in ("postgresql", "mysql"):
            return query.replace("?", "%s")
        return query

    def _exec(self, sql: str, params: Sequence[Any] = (), commit: bool = True) -> None:
        q = self._sql(sql)
        with self._lock:
            self._ensure_alive()
            cur = self._conn.cursor()
            try:
                cur.execute(q, params)
                if commit:
                    self._conn.commit()
            except Exception:
                if self.backend != "sqlite":
                    self._conn.rollback()
                raise
            finally:
                cur.close()

    def _exec_many(self, sql: str, rows: List[tuple]) -> None:
        if not rows:
            return
        q = self._sql(sql)
        with self._lock:
            self._ensure_alive()
            cur = self._conn.cursor()
            try:
                cur.executemany(q, rows)
                self._conn.commit()
            except Exception:
                if self.backend != "sqlite":
                    self._conn.rollback()
                raise
            finally:
                cur.close()

    def _fetchall(self, sql: str, params: Sequence[Any] = ()) -> List[Dict[str, Any]]:
        q = self._sql(sql)
        with self._lock:
            self._ensure_alive()
            cur = self._conn.cursor()
            try:
                cur.execute(q, params)
                rows = cur.fetchall()
                return [dict(r) for r in rows]
            finally:
                cur.close()

    def _fetchone(self, sql: str, params: Sequence[Any] = ()) -> Optional[Dict[str, Any]]:
        q = self._sql(sql)
        with self._lock:
            self._ensure_alive()
            cur = self._conn.cursor()
            try:
                cur.execute(q, params)
                row = cur.fetchone()
                return dict(row) if row is not None else None
            finally:
                cur.close()

    def backend_info(self) -> Dict[str, Any]:
        """Return safe connection metadata for UI display and diagnostics."""
        labels = {"sqlite": "SQLite", "postgresql": "PostgreSQL", "mysql": "MySQL"}
        return {
            "backend": self.backend,
            "label": labels.get(self.backend, self.backend.upper()),
            "target": ":memory:" if self.is_memory else str(self.db_path),
            "is_external": self.backend in ("postgresql", "mysql"),
        }

    def init_schema(self) -> None:
        """Create tables and indexes idempotently across SQLite, PostgreSQL, or MySQL."""
        stmts = build_schema_ddl(self.backend)
        with self._lock:
            self._ensure_alive()
            cur = self._conn.cursor()
            try:
                for stmt in stmts:
                    try:
                        cur.execute(stmt)
                    except Exception as exc:
                        # MySQL 5.7/8 without IF NOT EXISTS on CREATE INDEX raises 1061 (Duplicate key)
                        if self.backend == "mysql" and "1061" in str(exc):
                            self._conn.rollback()
                            continue
                        raise
                self._conn.commit()
            finally:
                cur.close()

    # ── Write / Upsert Operations ────────────────────────────────────────────

    def upsert_run(
        self,
        run_id: str,
        correlation_id: str,
        scenario_name: str,
        started_at: Optional[datetime] = None,
        event_count: Optional[int] = None,
        incident_count: Optional[int] = None,
    ) -> None:
        now_iso = datetime.now().isoformat(timespec="seconds")
        started_iso = (started_at or datetime.now()).isoformat(timespec="seconds")
        if self.backend == "mysql":
            sql = """
                INSERT INTO simulation_runs (
                    run_id, correlation_id, scenario_name, started_at, updated_at,
                    event_count, incident_count
                ) VALUES (?, ?, ?, ?, ?, COALESCE(?, 0), COALESCE(?, 0))
                ON DUPLICATE KEY UPDATE
                    correlation_id = VALUES(correlation_id),
                    scenario_name = CASE
                        WHEN VALUES(scenario_name) != 'None' THEN VALUES(scenario_name)
                        ELSE scenario_name
                    END,
                    updated_at = VALUES(updated_at),
                    event_count = COALESCE(?, event_count),
                    incident_count = COALESCE(?, incident_count)
            """
        else:
            sql = """
                INSERT INTO simulation_runs (
                    run_id, correlation_id, scenario_name, started_at, updated_at,
                    event_count, incident_count
                ) VALUES (?, ?, ?, ?, ?, COALESCE(?, 0), COALESCE(?, 0))
                ON CONFLICT(run_id) DO UPDATE SET
                    correlation_id = excluded.correlation_id,
                    scenario_name = CASE
                        WHEN excluded.scenario_name != 'None' THEN excluded.scenario_name
                        ELSE simulation_runs.scenario_name
                    END,
                    updated_at = excluded.updated_at,
                    event_count = COALESCE(?, simulation_runs.event_count),
                    incident_count = COALESCE(?, simulation_runs.incident_count)
            """
        self._exec(
            sql,
            (
                run_id, correlation_id, scenario_name, started_iso, now_iso,
                event_count, incident_count, event_count, incident_count,
            ),
        )

    def _event_params(self, event: SimulationEvent) -> tuple:
        return (
            event.event_id,
            event.run_id,
            event.correlation_id,
            event.timestamp.isoformat(timespec="seconds"),
            event.actor_id,
            event.actor_name,
            event.actor_role,
            event.actor_dept,
            event.actor_profile_id,
            1 if event.is_contractor else 0,
            event.action.name if isinstance(event.action, Enum) else str(event.action),
            event.asset_id,
            event.asset_name,
            event.asset_classification,
            event.asset_dept,
            event.agent_source.name if isinstance(event.agent_source, Enum) else str(event.agent_source),
            event.scenario_tag,
            event.scenario_id,
            int(event.risk_score),
            event.risk_level.name if isinstance(event.risk_level, Enum) else str(event.risk_level),
            event.decision.name if isinstance(event.decision, Enum) else str(event.decision),
            json.dumps(event.reasons),
            json.dumps(event.matched_rule_ids),
            1 if event.is_permitted else 0,
            int(event.hour_of_day),
            1 if event.is_after_hours else 0,
            int(event.failed_attempt_count),
            json.dumps(event.evidence),
            json.dumps(event.mitre_tactics),
            json.dumps(event.mitre_techniques),
            event.source_ip,
            event.host_id,
            event.protocol,
            event.session_id,
            event.geo_zone,
            float(event.bytes_transferred_kb),
            event.auth_status,
            float(event.z_score),
            float(event.ewma_risk),
            float(event.shannon_entropy),
            float(event.kl_divergence),
            float(event.bayesian_posterior),
            event.kill_chain_stage,
            float(event.blast_radius_score),
            float(event.composite_anomaly_index),
        )

    def _event_upsert_sql(self) -> str:
        cols = """
            event_id, run_id, correlation_id, timestamp,
            actor_id, actor_name, actor_role, actor_dept, actor_profile_id, is_contractor,
            action, asset_id, asset_name, asset_classification, asset_dept,
            agent_source, scenario_tag, scenario_id,
            risk_score, risk_level, decision, reasons_json, matched_rule_ids_json,
            is_permitted, hour_of_day, is_after_hours, failed_attempt_count,
            evidence_json, mitre_tactics_json, mitre_techniques_json,
            source_ip, host_id, protocol, session_id, geo_zone,
            bytes_transferred_kb, auth_status,
            z_score, ewma_risk, shannon_entropy, kl_divergence,
            bayesian_posterior, kill_chain_stage, blast_radius_score, composite_anomaly_index
        """
        ph = ", ".join(["?"] * 45)
        update_cols = [
            "run_id", "correlation_id", "risk_score", "risk_level", "decision",
            "reasons_json", "matched_rule_ids_json", "evidence_json",
            "mitre_tactics_json", "mitre_techniques_json", "z_score", "ewma_risk",
            "shannon_entropy", "kl_divergence", "bayesian_posterior",
            "kill_chain_stage", "blast_radius_score", "composite_anomaly_index",
        ]
        if self.backend == "mysql":
            assign = ", ".join(f"{c} = VALUES({c})" for c in update_cols)
            return f"INSERT INTO events ({cols}) VALUES ({ph}) ON DUPLICATE KEY UPDATE {assign}"
        assign = ", ".join(f"{c} = excluded.{c}" for c in update_cols)
        return f"INSERT INTO events ({cols}) VALUES ({ph}) ON CONFLICT(event_id) DO UPDATE SET {assign}"

    def upsert_event(self, event: SimulationEvent) -> None:
        self._exec(self._event_upsert_sql(), self._event_params(event))

    def upsert_events(self, events: List[SimulationEvent]) -> None:
        if events:
            self._exec_many(self._event_upsert_sql(), [self._event_params(ev) for ev in events])

    def _incident_params(self, inc: Incident) -> tuple:
        containment = (
            inc.containment_status.value
            if hasattr(inc.containment_status, "value")
            else str(inc.containment_status)
        )
        severity = (
            inc.severity.name
            if isinstance(inc.severity, Enum)
            else str(inc.severity)
        )
        return (
            inc.incident_id,
            inc.run_id,
            inc.correlation_id,
            inc.created_at.isoformat(timespec="seconds"),
            inc.triggering_event_id,
            inc.actor_id,
            inc.actor_name,
            inc.actor_profile_id,
            severity,
            json.dumps(inc.reasons),
            json.dumps(inc.matched_rule_ids),
            json.dumps(inc.evidence_summary),
            json.dumps(inc.response_actions),
            containment,
            inc.status,
            inc.summary,
            json.dumps(inc.before_state),
            json.dumps(inc.after_state),
            inc.audit_verdict,
            inc.reviewer_notes,
        )

    def _incident_upsert_sql(self) -> str:
        cols = """
            incident_id, run_id, correlation_id, created_at,
            triggering_event_id, actor_id, actor_name, actor_profile_id,
            severity, reasons_json, matched_rule_ids_json, evidence_summary_json,
            response_actions_json, containment_status, status, summary,
            before_state_json, after_state_json, audit_verdict, reviewer_notes
        """
        ph = ", ".join(["?"] * 20)
        update_cols = [
            "severity", "reasons_json", "matched_rule_ids_json", "evidence_summary_json",
            "response_actions_json", "containment_status", "status", "summary",
            "before_state_json", "after_state_json", "audit_verdict", "reviewer_notes",
        ]
        if self.backend == "mysql":
            assign = ", ".join(f"{c} = VALUES({c})" for c in update_cols)
            return f"INSERT INTO incidents ({cols}) VALUES ({ph}) ON DUPLICATE KEY UPDATE {assign}"
        assign = ", ".join(f"{c} = excluded.{c}" for c in update_cols)
        return f"INSERT INTO incidents ({cols}) VALUES ({ph}) ON CONFLICT(incident_id) DO UPDATE SET {assign}"

    def upsert_incident(self, incident: Incident) -> None:
        self._exec(self._incident_upsert_sql(), self._incident_params(incident))

    def upsert_incidents(self, incidents: List[Incident]) -> None:
        if incidents:
            self._exec_many(self._incident_upsert_sql(), [self._incident_params(inc) for inc in incidents])

    def insert_handoff(self, handoff: AgentHandoffRecord) -> None:
        cols = (
            "handoff_id, run_id, correlation_id, timestamp, "
            "from_agent, to_agent, task_type, payload_count, "
            "summary, status, evidence_keys_json"
        )
        ph = ", ".join(["?"] * 11)
        if self.backend == "mysql":
            sql = f"""
                INSERT INTO handoffs ({cols}) VALUES ({ph})
                ON DUPLICATE KEY UPDATE status = VALUES(status), summary = VALUES(summary)
            """
        else:
            sql = f"""
                INSERT INTO handoffs ({cols}) VALUES ({ph})
                ON CONFLICT(handoff_id) DO UPDATE SET status = excluded.status, summary = excluded.summary
            """
        self._exec(
            sql,
            (
                handoff.handoff_id,
                handoff.run_id,
                handoff.correlation_id,
                handoff.timestamp.isoformat(timespec="seconds"),
                handoff.from_agent,
                handoff.to_agent,
                handoff.task_type,
                int(handoff.payload_count),
                handoff.summary,
                handoff.status,
                json.dumps(handoff.evidence_keys),
            ),
        )

    def insert_cef_log(self, log_line: str, run_id: str = "", max_logs: int = 300) -> None:
        now_iso = datetime.now().isoformat(timespec="seconds")
        with self._lock:
            self._exec(
                "INSERT INTO cef_logs (run_id, created_at, log_line) VALUES (?, ?, ?)",
                (run_id, now_iso, log_line),
            )
            if self.backend == "mysql":
                # MySQL prohibits referencing the target table directly in a DELETE subquery
                self._exec(
                    """
                    DELETE FROM cef_logs
                    WHERE id NOT IN (
                        SELECT id FROM (SELECT id FROM cef_logs ORDER BY id DESC LIMIT ?) AS keep_ids
                    )
                    """,
                    (int(max_logs),),
                )
            else:
                self._exec(
                    """
                    DELETE FROM cef_logs
                    WHERE id NOT IN (SELECT id FROM cef_logs ORDER BY id DESC LIMIT ?)
                    """,
                    (int(max_logs),),
                )

    def upsert_actor_state(
        self,
        actor_id: str,
        failed_attempts: int,
        event_count: int,
        is_restricted: bool,
    ) -> None:
        if not actor_id:
            return
        now_iso = datetime.now().isoformat(timespec="seconds")
        if self.backend == "mysql":
            sql = """
                INSERT INTO actor_state (
                    actor_id, failed_attempts, event_count, is_restricted, updated_at
                ) VALUES (?, ?, ?, ?, ?)
                ON DUPLICATE KEY UPDATE
                    failed_attempts = VALUES(failed_attempts),
                    event_count = VALUES(event_count),
                    is_restricted = VALUES(is_restricted),
                    updated_at = VALUES(updated_at)
            """
        else:
            sql = """
                INSERT INTO actor_state (
                    actor_id, failed_attempts, event_count, is_restricted, updated_at
                ) VALUES (?, ?, ?, ?, ?)
                ON CONFLICT(actor_id) DO UPDATE SET
                    failed_attempts = excluded.failed_attempts,
                    event_count = excluded.event_count,
                    is_restricted = excluded.is_restricted,
                    updated_at = excluded.updated_at
            """
        self._exec(
            sql,
            (actor_id, int(failed_attempts), int(event_count), 1 if is_restricted else 0, now_iso),
        )

    def insert_agent_comm(self, comm: AgentCommValidationResult) -> None:
        cols = (
            "comm_id, run_id, correlation_id, timestamp, from_agent, to_agent, "
            "attack_type, tool_requested, raw_payload, sanitized_payload, "
            "signature, signature_valid, defenses_json, violations_json, "
            "redactions_json, data_classification, status, blocked, detected, propagation_json"
        )
        ph = ", ".join(["?"] * 20)
        if self.backend == "mysql":
            sql = f"INSERT IGNORE INTO agent_comms ({cols}) VALUES ({ph})"
        else:
            sql = f"INSERT INTO agent_comms ({cols}) VALUES ({ph}) ON CONFLICT(comm_id) DO NOTHING"
        self._exec(
            sql,
            (
                comm.comm_id,
                comm.run_id,
                comm.correlation_id,
                comm.timestamp.isoformat(timespec="seconds"),
                comm.from_agent,
                comm.to_agent,
                comm.attack_type,
                comm.tool_requested,
                comm.raw_payload,
                comm.sanitized_payload,
                comm.signature,
                1 if comm.signature_valid else 0,
                json.dumps(comm.defenses_triggered),
                json.dumps(comm.violations_found),
                json.dumps(comm.redactions_applied),
                comm.data_classification,
                comm.status,
                1 if comm.blocked else 0,
                1 if comm.detected else 0,
                json.dumps(comm.propagation_path),
            ),
        )

    def insert_security_audit(self, entry: Dict[str, Any]) -> None:
        cols = "audit_id, timestamp, run_id, category, actor_or_agent, action, outcome, details"
        ph = ", ".join(["?"] * 8)
        if self.backend == "mysql":
            sql = f"INSERT IGNORE INTO security_audit_logs ({cols}) VALUES ({ph})"
        else:
            sql = f"INSERT INTO security_audit_logs ({cols}) VALUES ({ph}) ON CONFLICT(audit_id) DO NOTHING"
        self._exec(
            sql,
            (
                entry["audit_id"],
                entry["timestamp"],
                entry["run_id"],
                entry["category"],
                entry["actor_or_agent"],
                entry["action"],
                entry["outcome"],
                entry.get("details", ""),
            ),
        )

    def insert_scenario_report(self, report: Dict[str, Any]) -> None:
        cols = (
            "report_id, timestamp, sub_id, main_scenario, sub_scenario, domain, "
            "mode, severity, risk_score, detected, blocked, attack_succeeded, "
            "detection_time_ms, report_json"
        )
        ph = ", ".join(["?"] * 14)
        if self.backend == "mysql":
            sql = f"INSERT INTO scenario_reports ({cols}) VALUES ({ph}) ON DUPLICATE KEY UPDATE report_json = VALUES(report_json)"
        else:
            sql = f"INSERT INTO scenario_reports ({cols}) VALUES ({ph}) ON CONFLICT(report_id) DO UPDATE SET report_json = excluded.report_json"
        self._exec(
            sql,
            (
                report["report_id"],
                report["timestamp"],
                report["sub_id"],
                report["main_scenario"],
                report["sub_scenario"],
                report["domain"],
                report["mode"],
                report["severity"],
                int(report.get("risk_score", 0)),
                1 if report.get("detected") else 0,
                1 if report.get("blocked") else 0,
                1 if report.get("attack_succeeded") else 0,
                float(report.get("detection_time_ms", 0.0)),
                json.dumps(report),
            ),
        )

    def insert_bulk_assessment(self, report: Dict[str, Any]) -> None:
        cols = (
            "assessment_id, timestamp, mode, total_executed, total_detected, "
            "total_blocked, total_succeeded, failed_count, detection_rate_pct, report_json"
        )
        ph = ", ".join(["?"] * 10)
        if self.backend == "mysql":
            sql = f"INSERT INTO bulk_assessments ({cols}) VALUES ({ph}) ON DUPLICATE KEY UPDATE report_json = VALUES(report_json)"
        else:
            sql = f"INSERT INTO bulk_assessments ({cols}) VALUES ({ph}) ON CONFLICT(assessment_id) DO UPDATE SET report_json = excluded.report_json"
        self._exec(
            sql,
            (
                report["assessment_id"],
                report["timestamp"],
                report["mode"],
                int(report.get("total_executed", 0)),
                int(report.get("total_detected", 0)),
                int(report.get("total_blocked", 0)),
                int(report.get("total_successful_attacks", 0)),
                int(report.get("failed_count", 0)),
                float(report.get("detection_rate_pct", 0.0)),
                json.dumps(report),
            ),
        )

    # ── Read / Hydrate Operations ────────────────────────────────────────────

    def load_agent_comms(self, limit: int = 300) -> List[AgentCommValidationResult]:
        rows = self._fetchall("SELECT * FROM agent_comms ORDER BY seq_id DESC LIMIT ?", (int(limit),))
        out: List[AgentCommValidationResult] = []
        for r in reversed(rows):
            out.append(
                AgentCommValidationResult(
                    comm_id=r["comm_id"],
                    timestamp=_parse_dt(r["timestamp"]),
                    run_id=r["run_id"],
                    correlation_id=r["correlation_id"],
                    from_agent=r["from_agent"],
                    to_agent=r["to_agent"],
                    attack_type=r["attack_type"],
                    tool_requested=r["tool_requested"],
                    raw_payload=r["raw_payload"],
                    sanitized_payload=r["sanitized_payload"],
                    signature=r["signature"],
                    signature_valid=bool(r["signature_valid"]),
                    defenses_triggered=_json_loads(r["defenses_json"], []),
                    violations_found=_json_loads(r["violations_json"], []),
                    redactions_applied=_json_loads(r["redactions_json"], []),
                    data_classification=r["data_classification"],
                    status=r["status"],
                    blocked=bool(r["blocked"]),
                    detected=bool(r["detected"]),
                    propagation_path=_json_loads(r["propagation_json"], []),
                )
            )
        return out

    def load_security_audits(self, limit: int = 400) -> List[Dict[str, Any]]:
        rows = self._fetchall("SELECT * FROM security_audit_logs ORDER BY seq_id DESC LIMIT ?", (int(limit),))
        return list(reversed(rows))

    def load_scenario_reports(self, limit: int = 300) -> List[Dict[str, Any]]:
        rows = self._fetchall("SELECT report_json FROM scenario_reports ORDER BY seq_id DESC LIMIT ?", (int(limit),))
        return [_json_loads(r["report_json"], {}) for r in rows]

    def load_bulk_assessments(self, limit: int = 50) -> List[Dict[str, Any]]:
        rows = self._fetchall("SELECT report_json FROM bulk_assessments ORDER BY seq_id DESC LIMIT ?", (int(limit),))
        return [_json_loads(r["report_json"], {}) for r in rows]

    def load_events(self) -> List[SimulationEvent]:
        rows = self._fetchall("SELECT * FROM events ORDER BY seq_id ASC")
        events: List[SimulationEvent] = []
        for r in rows:
            events.append(
                SimulationEvent(
                    event_id=r["event_id"],
                    run_id=r["run_id"],
                    correlation_id=r["correlation_id"],
                    timestamp=_parse_dt(r["timestamp"]),
                    actor_id=r["actor_id"],
                    actor_name=r["actor_name"],
                    actor_role=r["actor_role"],
                    actor_dept=r["actor_dept"],
                    actor_profile_id=r["actor_profile_id"],
                    is_contractor=bool(r["is_contractor"]),
                    action=_parse_enum(ActionType, r["action"], ActionType.READ),
                    asset_id=r["asset_id"],
                    asset_name=r["asset_name"],
                    asset_classification=r["asset_classification"],
                    asset_dept=r["asset_dept"],
                    agent_source=_parse_enum(AgentType, r["agent_source"], AgentType.EMPLOYEE),
                    scenario_tag=r["scenario_tag"],
                    scenario_id=r["scenario_id"],
                    risk_score=int(r["risk_score"]),
                    risk_level=_parse_enum(RiskLevel, r["risk_level"], RiskLevel.LOW),
                    decision=_parse_enum(Decision, r["decision"], Decision.ALLOWED),
                    reasons=_json_loads(r["reasons_json"], []),
                    matched_rule_ids=_json_loads(r["matched_rule_ids_json"], []),
                    is_permitted=bool(r["is_permitted"]),
                    hour_of_day=int(r["hour_of_day"]),
                    is_after_hours=bool(r["is_after_hours"]),
                    failed_attempt_count=int(r["failed_attempt_count"]),
                    evidence=_json_loads(r["evidence_json"], {}),
                    mitre_tactics=_json_loads(r["mitre_tactics_json"], []),
                    mitre_techniques=_json_loads(r["mitre_techniques_json"], []),
                    source_ip=r["source_ip"],
                    host_id=r["host_id"],
                    protocol=r["protocol"],
                    session_id=r["session_id"],
                    geo_zone=r["geo_zone"],
                    bytes_transferred_kb=float(r["bytes_transferred_kb"]),
                    auth_status=r["auth_status"],
                    z_score=float(r["z_score"]),
                    ewma_risk=float(r["ewma_risk"]),
                    shannon_entropy=float(r["shannon_entropy"]),
                    kl_divergence=float(r["kl_divergence"]),
                    bayesian_posterior=float(r["bayesian_posterior"]),
                    kill_chain_stage=r["kill_chain_stage"],
                    blast_radius_score=float(r["blast_radius_score"]),
                    composite_anomaly_index=float(r["composite_anomaly_index"]),
                )
            )
        return events

    def load_incidents(self) -> List[Incident]:
        rows = self._fetchall("SELECT * FROM incidents ORDER BY seq_id ASC")
        incidents: List[Incident] = []
        for r in rows:
            incidents.append(
                Incident(
                    incident_id=r["incident_id"],
                    run_id=r["run_id"],
                    correlation_id=r["correlation_id"],
                    created_at=_parse_dt(r["created_at"]),
                    triggering_event_id=r["triggering_event_id"],
                    actor_id=r["actor_id"],
                    actor_name=r["actor_name"],
                    actor_profile_id=r["actor_profile_id"],
                    severity=_parse_enum(RiskLevel, r["severity"], RiskLevel.HIGH),
                    reasons=_json_loads(r["reasons_json"], []),
                    matched_rule_ids=_json_loads(r["matched_rule_ids_json"], []),
                    evidence_summary=_json_loads(r["evidence_summary_json"], []),
                    response_actions=_json_loads(r["response_actions_json"], []),
                    containment_status=_parse_containment(r["containment_status"]),
                    status=r["status"],
                    summary=r["summary"],
                    before_state=_json_loads(r["before_state_json"], {}),
                    after_state=_json_loads(r["after_state_json"], {}),
                    audit_verdict=r["audit_verdict"],
                    reviewer_notes=r["reviewer_notes"],
                )
            )
        return incidents

    def load_handoffs(self) -> List[AgentHandoffRecord]:
        rows = self._fetchall("SELECT * FROM handoffs ORDER BY seq_id ASC")
        return [
            AgentHandoffRecord(
                handoff_id=r["handoff_id"],
                run_id=r["run_id"],
                correlation_id=r["correlation_id"],
                timestamp=_parse_dt(r["timestamp"]),
                from_agent=r["from_agent"],
                to_agent=r["to_agent"],
                task_type=r["task_type"],
                payload_count=int(r["payload_count"]),
                summary=r["summary"],
                status=r["status"],
                evidence_keys=_json_loads(r["evidence_keys_json"], []),
            )
            for r in rows
        ]

    def load_cef_logs(self, limit: int = 300) -> List[str]:
        rows = self._fetchall("SELECT log_line FROM cef_logs ORDER BY id DESC LIMIT ?", (int(limit),))
        return [r["log_line"] for r in reversed(rows)]

    def load_actor_states(self) -> Dict[str, Dict[str, Any]]:
        rows = self._fetchall("SELECT * FROM actor_state")
        return {
            r["actor_id"]: {
                "failed_attempts": int(r["failed_attempts"]),
                "event_count": int(r["event_count"]),
                "is_restricted": bool(r["is_restricted"]),
                "updated_at": r["updated_at"],
            }
            for r in rows
        }

    def load_latest_run(self) -> Optional[Dict[str, Any]]:
        order_col = "rowid" if self.backend == "sqlite" else "updated_at"
        return self._fetchone(f"SELECT * FROM simulation_runs ORDER BY {order_col} DESC LIMIT 1")

    def list_runs(self, limit: int = 50) -> List[Dict[str, Any]]:
        order_col = "rowid" if self.backend == "sqlite" else "updated_at"
        return self._fetchall(f"SELECT * FROM simulation_runs ORDER BY {order_col} DESC LIMIT ?", (int(limit),))

    def get_table_counts(self) -> Dict[str, int]:
        counts: Dict[str, int] = {}
        for tbl in ALLOWED_TABLES:
            row = self._fetchone(f"SELECT COUNT(*) AS cnt FROM {tbl}")
            counts[tbl] = int(row["cnt"]) if row else 0
        return counts

    def query_table(self, table_name: str, limit: int = 100) -> List[Dict[str, Any]]:
        if table_name not in ALLOWED_TABLES:
            raise ValueError(f"Invalid table name: {table_name!r}")
        if table_name == "cef_logs":
            order_col = "id"
        elif table_name in ("simulation_runs", "actor_state"):
            order_col = "rowid" if self.backend == "sqlite" else "updated_at"
        else:
            order_col = "seq_id"
        return self._fetchall(f"SELECT * FROM {table_name} ORDER BY {order_col} DESC LIMIT ?", (int(limit),))

    def execute_readonly_sql(self, sql: str, max_rows: int = 200) -> Tuple[List[str], List[Tuple[Any, ...]]]:
        """Execute a user-supplied read-only SELECT query safely across any supported DBMS."""
        cleaned = (sql or "").strip().rstrip(";").strip()
        if not cleaned:
            raise ValueError("SQL query cannot be empty.")
        upper_start = cleaned.lstrip("(").upper()
        if not (upper_start.startswith("SELECT") or upper_start.startswith("WITH")):
            raise ValueError("Only read-only SELECT queries are allowed.")
        if ";" in cleaned or _FORBIDDEN_SQL_RE.search(cleaned):
            raise ValueError("Mutating or multi-statement SQL keywords are not allowed in read-only mode.")

        with self._lock:
            self._ensure_alive()
            if self.backend == "sqlite":
                try:
                    self._conn.set_authorizer(_readonly_authorizer)
                    cur = self._conn.execute(cleaned)
                    columns = [desc[0] for desc in (cur.description or [])]
                    rows = [tuple(r) for r in cur.fetchmany(max_rows)]
                    return columns, rows
                finally:
                    self._conn.set_authorizer(None)

            cur = self._conn.cursor()
            try:
                if self.backend == "postgresql":
                    cur.execute("BEGIN")
                    cur.execute("SET LOCAL TRANSACTION READ ONLY")
                else:
                    cur.execute("START TRANSACTION READ ONLY")
                cur.execute(cleaned)
                columns = [desc[0] for desc in (cur.description or [])]
                fetched = cur.fetchmany(max_rows)
                rows = [tuple(r[c] for c in columns) for r in fetched]
                self._conn.commit()
                return columns, rows
            except Exception:
                self._conn.rollback()
                raise
            finally:
                cur.close()

    def get_file_size_kb(self) -> float:
        if self.backend != "sqlite" or self.is_memory:
            return 0.0
        p = Path(self.db_path)
        if not p.exists():
            return 0.0
        return round(p.stat().st_size / 1024.0, 1)

    def export_bytes(self) -> bytes:
        """Return a binary snapshot of the database (SQLite binary or JSON dump for client-server DBMS)."""
        if self.backend != "sqlite":
            return self.export_json_bytes()
        with self._lock:
            if not self.is_memory:
                self._conn.execute("PRAGMA wal_checkpoint(TRUNCATE);")
                return Path(self.db_path).read_bytes()
            with tempfile.NamedTemporaryFile(suffix=".db") as tmp:
                dest = sqlite3.connect(tmp.name)
                try:
                    self._conn.backup(dest)
                finally:
                    dest.close()
                return Path(tmp.name).read_bytes()

    def export_json_bytes(self) -> bytes:
        """Export all 10 tables as a portable UTF-8 JSON archive across any DBMS."""
        snapshot: Dict[str, Any] = {
            "exported_at": datetime.now().isoformat(timespec="seconds"),
            "backend": self.backend,
            "tables": {},
        }
        for tbl in ALLOWED_TABLES:
            snapshot["tables"][tbl] = self.query_table(tbl, limit=1000)
        return json.dumps(snapshot, indent=2, default=str).encode("utf-8")

    def clear_all(self) -> None:
        """Delete all simulation data while preserving schema."""
        with self._lock:
            self._ensure_alive()
            cur = self._conn.cursor()
            try:
                for tbl in ALLOWED_TABLES:
                    cur.execute(f"DELETE FROM {tbl}")
                self._conn.commit()
            except Exception:
                if self.backend != "sqlite":
                    self._conn.rollback()
                raise
            finally:
                cur.close()

    def close(self) -> None:
        with self._lock:
            self._conn.close()
