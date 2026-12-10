"""
SENTINEL – SQLite Persistence Layer
Provides durable, offline-first relational storage for simulation runs,
telemetry events, incident dossiers, inter-agent handoffs, actor states, and CEF logs.
"""

from datetime import datetime
from enum import Enum
import json
from pathlib import Path
import sqlite3
import tempfile
import threading
from typing import Any, Dict, List, Optional, Tuple, Union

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


class SentinelDatabase:
    """Thread-safe SQLite database engine for SENTINEL telemetry and incident persistence."""

    def __init__(self, db_path: Optional[Union[str, Path]] = None) -> None:
        self._lock = threading.RLock()
        if db_path is None:
            self.db_path: Union[str, Path] = DEFAULT_DB_PATH
            self.is_memory = False
        elif str(db_path) == ":memory:":
            self.db_path = ":memory:"
            self.is_memory = True
        else:
            self.db_path = Path(db_path)
            self.is_memory = False

        if not self.is_memory:
            Path(self.db_path).parent.mkdir(parents=True, exist_ok=True)
            self._conn = sqlite3.connect(
                str(self.db_path),
                check_same_thread=False,
                timeout=15.0,
            )
            self._conn.execute("PRAGMA journal_mode=WAL;")
            self._conn.execute("PRAGMA synchronous=NORMAL;")
        else:
            self._conn = sqlite3.connect(
                ":memory:",
                check_same_thread=False,
            )

        self._conn.row_factory = sqlite3.Row
        self._conn.execute("PRAGMA foreign_keys=ON;")
        self.init_schema()

    def init_schema(self) -> None:
        """Create database tables and indexes if they do not already exist."""
        with self._lock:
            self._conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS simulation_runs (
                    run_id TEXT PRIMARY KEY,
                    correlation_id TEXT NOT NULL DEFAULT '',
                    scenario_name TEXT NOT NULL DEFAULT 'None',
                    started_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL,
                    event_count INTEGER NOT NULL DEFAULT 0,
                    incident_count INTEGER NOT NULL DEFAULT 0
                );

                CREATE TABLE IF NOT EXISTS events (
                    seq_id INTEGER PRIMARY KEY AUTOINCREMENT,
                    event_id TEXT UNIQUE NOT NULL,
                    run_id TEXT NOT NULL,
                    correlation_id TEXT NOT NULL,
                    timestamp TEXT NOT NULL,
                    actor_id TEXT NOT NULL,
                    actor_name TEXT NOT NULL,
                    actor_role TEXT NOT NULL,
                    actor_dept TEXT NOT NULL,
                    actor_profile_id TEXT NOT NULL,
                    is_contractor INTEGER NOT NULL DEFAULT 0,
                    action TEXT NOT NULL,
                    asset_id TEXT NOT NULL,
                    asset_name TEXT NOT NULL,
                    asset_classification TEXT NOT NULL,
                    asset_dept TEXT NOT NULL,
                    agent_source TEXT NOT NULL,
                    scenario_tag TEXT NOT NULL,
                    scenario_id TEXT NOT NULL,
                    risk_score INTEGER NOT NULL DEFAULT 0,
                    risk_level TEXT NOT NULL,
                    decision TEXT NOT NULL,
                    reasons_json TEXT NOT NULL DEFAULT '[]',
                    matched_rule_ids_json TEXT NOT NULL DEFAULT '[]',
                    is_permitted INTEGER NOT NULL DEFAULT 1,
                    hour_of_day INTEGER NOT NULL DEFAULT 0,
                    is_after_hours INTEGER NOT NULL DEFAULT 0,
                    failed_attempt_count INTEGER NOT NULL DEFAULT 0,
                    evidence_json TEXT NOT NULL DEFAULT '{}',
                    mitre_tactics_json TEXT NOT NULL DEFAULT '[]',
                    mitre_techniques_json TEXT NOT NULL DEFAULT '[]',
                    source_ip TEXT NOT NULL DEFAULT '',
                    host_id TEXT NOT NULL DEFAULT '',
                    protocol TEXT NOT NULL DEFAULT '',
                    session_id TEXT NOT NULL DEFAULT '',
                    geo_zone TEXT NOT NULL DEFAULT '',
                    bytes_transferred_kb REAL NOT NULL DEFAULT 0.0,
                    auth_status TEXT NOT NULL DEFAULT '',
                    z_score REAL NOT NULL DEFAULT 0.0,
                    ewma_risk REAL NOT NULL DEFAULT 0.0,
                    shannon_entropy REAL NOT NULL DEFAULT 0.0,
                    kl_divergence REAL NOT NULL DEFAULT 0.0,
                    bayesian_posterior REAL NOT NULL DEFAULT 0.0,
                    kill_chain_stage TEXT NOT NULL DEFAULT 'S0:Baseline',
                    blast_radius_score REAL NOT NULL DEFAULT 0.0,
                    composite_anomaly_index REAL NOT NULL DEFAULT 0.0
                );

                CREATE INDEX IF NOT EXISTS idx_events_run_id ON events(run_id);
                CREATE INDEX IF NOT EXISTS idx_events_actor_id ON events(actor_id);
                CREATE INDEX IF NOT EXISTS idx_events_risk_level ON events(risk_level);

                CREATE TABLE IF NOT EXISTS incidents (
                    seq_id INTEGER PRIMARY KEY AUTOINCREMENT,
                    incident_id TEXT UNIQUE NOT NULL,
                    run_id TEXT NOT NULL,
                    correlation_id TEXT NOT NULL,
                    created_at TEXT NOT NULL,
                    triggering_event_id TEXT NOT NULL,
                    actor_id TEXT NOT NULL,
                    actor_name TEXT NOT NULL,
                    actor_profile_id TEXT NOT NULL DEFAULT '',
                    severity TEXT NOT NULL,
                    reasons_json TEXT NOT NULL DEFAULT '[]',
                    matched_rule_ids_json TEXT NOT NULL DEFAULT '[]',
                    evidence_summary_json TEXT NOT NULL DEFAULT '[]',
                    response_actions_json TEXT NOT NULL DEFAULT '[]',
                    containment_status TEXT NOT NULL,
                    status TEXT NOT NULL,
                    summary TEXT NOT NULL DEFAULT '',
                    before_state_json TEXT NOT NULL DEFAULT '{}',
                    after_state_json TEXT NOT NULL DEFAULT '{}',
                    audit_verdict TEXT NOT NULL DEFAULT '',
                    reviewer_notes TEXT NOT NULL DEFAULT ''
                );

                CREATE INDEX IF NOT EXISTS idx_incidents_run_id ON incidents(run_id);
                CREATE INDEX IF NOT EXISTS idx_incidents_status ON incidents(status);

                CREATE TABLE IF NOT EXISTS handoffs (
                    seq_id INTEGER PRIMARY KEY AUTOINCREMENT,
                    handoff_id TEXT UNIQUE NOT NULL,
                    run_id TEXT NOT NULL,
                    correlation_id TEXT NOT NULL,
                    timestamp TEXT NOT NULL,
                    from_agent TEXT NOT NULL,
                    to_agent TEXT NOT NULL,
                    task_type TEXT NOT NULL,
                    payload_count INTEGER NOT NULL DEFAULT 1,
                    summary TEXT NOT NULL DEFAULT '',
                    status TEXT NOT NULL DEFAULT 'COMPLETED',
                    evidence_keys_json TEXT NOT NULL DEFAULT '[]'
                );

                CREATE INDEX IF NOT EXISTS idx_handoffs_run_id ON handoffs(run_id);

                CREATE TABLE IF NOT EXISTS actor_state (
                    actor_id TEXT PRIMARY KEY,
                    failed_attempts INTEGER NOT NULL DEFAULT 0,
                    event_count INTEGER NOT NULL DEFAULT 0,
                    is_restricted INTEGER NOT NULL DEFAULT 0,
                    updated_at TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS cef_logs (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    run_id TEXT NOT NULL DEFAULT '',
                    created_at TEXT NOT NULL,
                    log_line TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS agent_comms (
                    seq_id INTEGER PRIMARY KEY AUTOINCREMENT,
                    comm_id TEXT UNIQUE NOT NULL,
                    run_id TEXT NOT NULL,
                    correlation_id TEXT NOT NULL,
                    timestamp TEXT NOT NULL,
                    from_agent TEXT NOT NULL,
                    to_agent TEXT NOT NULL,
                    attack_type TEXT NOT NULL,
                    tool_requested TEXT NOT NULL DEFAULT '',
                    raw_payload TEXT NOT NULL DEFAULT '',
                    sanitized_payload TEXT NOT NULL DEFAULT '',
                    signature TEXT NOT NULL DEFAULT '',
                    signature_valid INTEGER NOT NULL DEFAULT 1,
                    defenses_json TEXT NOT NULL DEFAULT '[]',
                    violations_json TEXT NOT NULL DEFAULT '[]',
                    redactions_json TEXT NOT NULL DEFAULT '[]',
                    data_classification TEXT NOT NULL DEFAULT 'Internal',
                    status TEXT NOT NULL DEFAULT 'VERIFIED_ALLOWED',
                    blocked INTEGER NOT NULL DEFAULT 0,
                    detected INTEGER NOT NULL DEFAULT 0,
                    propagation_json TEXT NOT NULL DEFAULT '[]'
                );

                CREATE TABLE IF NOT EXISTS security_audit_logs (
                    seq_id INTEGER PRIMARY KEY AUTOINCREMENT,
                    audit_id TEXT UNIQUE NOT NULL,
                    timestamp TEXT NOT NULL,
                    run_id TEXT NOT NULL,
                    category TEXT NOT NULL,
                    actor_or_agent TEXT NOT NULL,
                    action TEXT NOT NULL,
                    outcome TEXT NOT NULL,
                    details TEXT NOT NULL DEFAULT ''
                );

                CREATE TABLE IF NOT EXISTS scenario_reports (
                    seq_id INTEGER PRIMARY KEY AUTOINCREMENT,
                    report_id TEXT UNIQUE NOT NULL,
                    timestamp TEXT NOT NULL,
                    sub_id TEXT NOT NULL,
                    main_scenario TEXT NOT NULL,
                    sub_scenario TEXT NOT NULL,
                    domain TEXT NOT NULL,
                    mode TEXT NOT NULL,
                    severity TEXT NOT NULL,
                    risk_score INTEGER NOT NULL DEFAULT 0,
                    detected INTEGER NOT NULL DEFAULT 0,
                    blocked INTEGER NOT NULL DEFAULT 0,
                    attack_succeeded INTEGER NOT NULL DEFAULT 0,
                    detection_time_ms REAL NOT NULL DEFAULT 0.0,
                    report_json TEXT NOT NULL DEFAULT '{}'
                );

                CREATE TABLE IF NOT EXISTS bulk_assessments (
                    seq_id INTEGER PRIMARY KEY AUTOINCREMENT,
                    assessment_id TEXT UNIQUE NOT NULL,
                    timestamp TEXT NOT NULL,
                    mode TEXT NOT NULL,
                    total_executed INTEGER NOT NULL DEFAULT 0,
                    total_detected INTEGER NOT NULL DEFAULT 0,
                    total_blocked INTEGER NOT NULL DEFAULT 0,
                    total_succeeded INTEGER NOT NULL DEFAULT 0,
                    failed_count INTEGER NOT NULL DEFAULT 0,
                    detection_rate_pct REAL NOT NULL DEFAULT 0.0,
                    report_json TEXT NOT NULL DEFAULT '{}'
                );
                """
            )
            self._conn.commit()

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
        with self._lock:
            self._conn.execute(
                """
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
                """,
                (
                    run_id,
                    correlation_id,
                    scenario_name,
                    started_iso,
                    now_iso,
                    event_count,
                    incident_count,
                    event_count,
                    incident_count,
                ),
            )
            self._conn.commit()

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

    _EVENT_UPSERT_SQL = """
        INSERT INTO events (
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
        ) VALUES (
            ?, ?, ?, ?, ?, ?, ?, ?, ?, ?,
            ?, ?, ?, ?, ?, ?, ?, ?, ?, ?,
            ?, ?, ?, ?, ?, ?, ?, ?, ?, ?,
            ?, ?, ?, ?, ?, ?, ?, ?, ?, ?,
            ?, ?, ?, ?, ?
        )
        ON CONFLICT(event_id) DO UPDATE SET
            run_id = excluded.run_id,
            correlation_id = excluded.correlation_id,
            risk_score = excluded.risk_score,
            risk_level = excluded.risk_level,
            decision = excluded.decision,
            reasons_json = excluded.reasons_json,
            matched_rule_ids_json = excluded.matched_rule_ids_json,
            evidence_json = excluded.evidence_json,
            mitre_tactics_json = excluded.mitre_tactics_json,
            mitre_techniques_json = excluded.mitre_techniques_json,
            z_score = excluded.z_score,
            ewma_risk = excluded.ewma_risk,
            shannon_entropy = excluded.shannon_entropy,
            kl_divergence = excluded.kl_divergence,
            bayesian_posterior = excluded.bayesian_posterior,
            kill_chain_stage = excluded.kill_chain_stage,
            blast_radius_score = excluded.blast_radius_score,
            composite_anomaly_index = excluded.composite_anomaly_index
    """

    def upsert_event(self, event: SimulationEvent) -> None:
        with self._lock:
            self._conn.execute(self._EVENT_UPSERT_SQL, self._event_params(event))
            self._conn.commit()

    def upsert_events(self, events: List[SimulationEvent]) -> None:
        if not events:
            return
        with self._lock:
            self._conn.executemany(
                self._EVENT_UPSERT_SQL,
                [self._event_params(ev) for ev in events],
            )
            self._conn.commit()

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

    _INCIDENT_UPSERT_SQL = """
        INSERT INTO incidents (
            incident_id, run_id, correlation_id, created_at,
            triggering_event_id, actor_id, actor_name, actor_profile_id,
            severity, reasons_json, matched_rule_ids_json, evidence_summary_json,
            response_actions_json, containment_status, status, summary,
            before_state_json, after_state_json, audit_verdict, reviewer_notes
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        ON CONFLICT(incident_id) DO UPDATE SET
            severity = excluded.severity,
            reasons_json = excluded.reasons_json,
            matched_rule_ids_json = excluded.matched_rule_ids_json,
            evidence_summary_json = excluded.evidence_summary_json,
            response_actions_json = excluded.response_actions_json,
            containment_status = excluded.containment_status,
            status = excluded.status,
            summary = excluded.summary,
            before_state_json = excluded.before_state_json,
            after_state_json = excluded.after_state_json,
            audit_verdict = excluded.audit_verdict,
            reviewer_notes = excluded.reviewer_notes
    """

    def upsert_incident(self, incident: Incident) -> None:
        with self._lock:
            self._conn.execute(self._INCIDENT_UPSERT_SQL, self._incident_params(incident))
            self._conn.commit()

    def upsert_incidents(self, incidents: List[Incident]) -> None:
        if not incidents:
            return
        with self._lock:
            self._conn.executemany(
                self._INCIDENT_UPSERT_SQL,
                [self._incident_params(inc) for inc in incidents],
            )
            self._conn.commit()

    def insert_handoff(self, handoff: AgentHandoffRecord) -> None:
        with self._lock:
            self._conn.execute(
                """
                INSERT OR REPLACE INTO handoffs (
                    handoff_id, run_id, correlation_id, timestamp,
                    from_agent, to_agent, task_type, payload_count,
                    summary, status, evidence_keys_json
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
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
            self._conn.commit()

    def insert_cef_log(self, log_line: str, run_id: str = "", max_logs: int = 300) -> None:
        now_iso = datetime.now().isoformat(timespec="seconds")
        with self._lock:
            self._conn.execute(
                "INSERT INTO cef_logs (run_id, created_at, log_line) VALUES (?, ?, ?)",
                (run_id, now_iso, log_line),
            )
            self._conn.execute(
                """
                DELETE FROM cef_logs
                WHERE id NOT IN (
                    SELECT id FROM cef_logs ORDER BY id DESC LIMIT ?
                )
                """,
                (max_logs,),
            )
            self._conn.commit()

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
        with self._lock:
            self._conn.execute(
                """
                INSERT INTO actor_state (
                    actor_id, failed_attempts, event_count, is_restricted, updated_at
                ) VALUES (?, ?, ?, ?, ?)
                ON CONFLICT(actor_id) DO UPDATE SET
                    failed_attempts = excluded.failed_attempts,
                    event_count = excluded.event_count,
                    is_restricted = excluded.is_restricted,
                    updated_at = excluded.updated_at
                """,
                (
                    actor_id,
                    int(failed_attempts),
                    int(event_count),
                    1 if is_restricted else 0,
                    now_iso,
                ),
            )
            self._conn.commit()

    def insert_agent_comm(self, comm: AgentCommValidationResult) -> None:
        with self._lock:
            self._conn.execute(
                """
                INSERT OR IGNORE INTO agent_comms (
                    comm_id, run_id, correlation_id, timestamp, from_agent, to_agent,
                    attack_type, tool_requested, raw_payload, sanitized_payload,
                    signature, signature_valid, defenses_json, violations_json,
                    redactions_json, data_classification, status, blocked, detected,
                    propagation_json
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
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
            self._conn.commit()

    def insert_security_audit(self, entry: Dict[str, Any]) -> None:
        with self._lock:
            self._conn.execute(
                """
                INSERT OR IGNORE INTO security_audit_logs (
                    audit_id, timestamp, run_id, category, actor_or_agent,
                    action, outcome, details
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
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
            self._conn.commit()

    def load_agent_comms(self, limit: int = 300) -> List[AgentCommValidationResult]:
        with self._lock:
            rows = self._conn.execute(
                "SELECT * FROM agent_comms ORDER BY seq_id DESC LIMIT ?", (limit,)
            ).fetchall()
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
        with self._lock:
            rows = self._conn.execute(
                "SELECT * FROM security_audit_logs ORDER BY seq_id DESC LIMIT ?", (limit,)
            ).fetchall()
        return [dict(r) for r in reversed(rows)]

    def insert_scenario_report(self, report: Dict[str, Any]) -> None:
        with self._lock:
            self._conn.execute(
                """
                INSERT OR REPLACE INTO scenario_reports (
                    report_id, timestamp, sub_id, main_scenario, sub_scenario, domain,
                    mode, severity, risk_score, detected, blocked, attack_succeeded,
                    detection_time_ms, report_json
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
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
            self._conn.commit()

    def load_scenario_reports(self, limit: int = 300) -> List[Dict[str, Any]]:
        with self._lock:
            rows = self._conn.execute(
                "SELECT report_json FROM scenario_reports ORDER BY seq_id DESC LIMIT ?", (limit,)
            ).fetchall()
        return [_json_loads(r["report_json"], {}) for r in rows]

    def insert_bulk_assessment(self, report: Dict[str, Any]) -> None:
        with self._lock:
            self._conn.execute(
                """
                INSERT OR REPLACE INTO bulk_assessments (
                    assessment_id, timestamp, mode, total_executed, total_detected,
                    total_blocked, total_succeeded, failed_count, detection_rate_pct, report_json
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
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
            self._conn.commit()

    def load_bulk_assessments(self, limit: int = 50) -> List[Dict[str, Any]]:
        with self._lock:
            rows = self._conn.execute(
                "SELECT report_json FROM bulk_assessments ORDER BY seq_id DESC LIMIT ?", (limit,)
            ).fetchall()
        return [_json_loads(r["report_json"], {}) for r in rows]

    # ── Read / Hydrate Operations ────────────────────────────────────────────

    def load_events(self) -> List[SimulationEvent]:
        with self._lock:
            rows = self._conn.execute("SELECT * FROM events ORDER BY seq_id ASC").fetchall()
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
        with self._lock:
            rows = self._conn.execute("SELECT * FROM incidents ORDER BY seq_id ASC").fetchall()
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
        with self._lock:
            rows = self._conn.execute("SELECT * FROM handoffs ORDER BY seq_id ASC").fetchall()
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
        with self._lock:
            rows = self._conn.execute(
                "SELECT log_line FROM cef_logs ORDER BY id DESC LIMIT ?",
                (limit,),
            ).fetchall()
        return [r["log_line"] for r in reversed(rows)]

    def load_actor_states(self) -> Dict[str, Dict[str, Any]]:
        with self._lock:
            rows = self._conn.execute("SELECT * FROM actor_state").fetchall()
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
        with self._lock:
            row = self._conn.execute(
                "SELECT * FROM simulation_runs ORDER BY rowid DESC LIMIT 1"
            ).fetchone()
        return dict(row) if row else None

    def list_runs(self, limit: int = 50) -> List[Dict[str, Any]]:
        with self._lock:
            rows = self._conn.execute(
                "SELECT * FROM simulation_runs ORDER BY rowid DESC LIMIT ?",
                (limit,),
            ).fetchall()
        return [dict(r) for r in rows]

    def get_table_counts(self) -> Dict[str, int]:
        counts: Dict[str, int] = {}
        with self._lock:
            for tbl in ALLOWED_TABLES:
                row = self._conn.execute(f"SELECT COUNT(*) AS cnt FROM {tbl}").fetchone()
                counts[tbl] = int(row["cnt"]) if row else 0
        return counts

    def query_table(self, table_name: str, limit: int = 100) -> List[Dict[str, Any]]:
        if table_name not in ALLOWED_TABLES:
            raise ValueError(f"Invalid table name: {table_name!r}")
        order_col = "id" if table_name == "cef_logs" else ("rowid" if table_name in ("simulation_runs", "actor_state") else "seq_id")
        with self._lock:
            rows = self._conn.execute(
                f"SELECT * FROM {table_name} ORDER BY {order_col} DESC LIMIT ?",
                (int(limit),),
            ).fetchall()
        return [dict(r) for r in rows]

    def execute_readonly_sql(self, sql: str, max_rows: int = 200) -> Tuple[List[str], List[Tuple[Any, ...]]]:
        """Execute a user-supplied read-only SELECT query safely."""
        cleaned = (sql or "").strip().rstrip(";").strip()
        if not cleaned:
            raise ValueError("SQL query cannot be empty.")
        upper_start = cleaned.lstrip("(").upper()
        if not (upper_start.startswith("SELECT") or upper_start.startswith("WITH")):
            raise ValueError("Only read-only SELECT queries are allowed.")

        with self._lock:
            try:
                self._conn.set_authorizer(_readonly_authorizer)
                cur = self._conn.execute(cleaned)
                columns = [desc[0] for desc in (cur.description or [])]
                rows = [tuple(r) for r in cur.fetchmany(max_rows)]
                return columns, rows
            finally:
                self._conn.set_authorizer(None)

    def get_file_size_kb(self) -> float:
        if self.is_memory:
            return 0.0
        p = Path(self.db_path)
        if not p.exists():
            return 0.0
        return round(p.stat().st_size / 1024.0, 1)

    def export_bytes(self) -> bytes:
        """Return a consistent binary snapshot of the SQLite database."""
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

    def clear_all(self) -> None:
        """Delete all simulation data while preserving schema."""
        with self._lock:
            for tbl in ALLOWED_TABLES:
                self._conn.execute(f"DELETE FROM {tbl};")
            self._conn.commit()

    def close(self) -> None:
        with self._lock:
            self._conn.close()
