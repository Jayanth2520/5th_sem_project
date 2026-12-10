"""
SENTINEL – Simulation State Manager
Central shared state for the simulation: event telemetry, incident tickets,
attempt counters, agent handoff audit log, and benchmark metrics.
"""

from dataclasses import dataclass, field
from datetime import datetime
from typing import Any, Dict, List, Optional
import uuid

from simulation.algorithms import SentinelAnalyticsEngine
from simulation.audit_engine import SimulationMetrics, compute_simulation_metrics
from simulation.event_model import (
    AgentHandoffRecord,
    Decision,
    Incident,
    RiskLevel,
    SimulationEvent,
)
from simulation.security_defenses import (
    AgentCommValidationResult,
    SecurityPolicyConfig,
    evaluate_agent_communication,
)


@dataclass
class SimulationState:
    """Single source of truth for the running simulation."""
    events: List[SimulationEvent] = field(default_factory=list)
    incidents: List[Incident] = field(default_factory=list)
    handoffs: List[AgentHandoffRecord] = field(default_factory=list)
    cef_logs: List[str] = field(default_factory=list)
    agent_comms: List[AgentCommValidationResult] = field(default_factory=list)
    security_audit_logs: List[Dict[str, Any]] = field(default_factory=list)
    scenario_reports: List[Dict[str, Any]] = field(default_factory=list)
    bulk_assessments: List[Dict[str, Any]] = field(default_factory=list)
    security_config: SecurityPolicyConfig = field(default_factory=SecurityPolicyConfig)
    analytics_engine: SentinelAnalyticsEngine = field(default_factory=SentinelAnalyticsEngine)
    
    # State counters
    failed_attempts: Dict[str, int] = field(default_factory=dict)
    actor_event_counts: Dict[str, int] = field(default_factory=dict)
    
    # Run lifecycle tracking
    active_run_id: str = field(default_factory=lambda: "RUN-" + str(uuid.uuid4())[:6].upper())
    current_correlation_id: str = field(default_factory=lambda: "CORR-" + str(uuid.uuid4())[:6].upper())
    started_at: datetime = field(default_factory=datetime.now)
    last_scenario_name: str = "None"

    # Optional durable SQLite persistence backend
    db: Optional[Any] = field(default=None, repr=False)
    auto_load: bool = field(default=False, repr=False)

    def __post_init__(self) -> None:
        if self.db is not None and self.auto_load:
            self.load_from_db()

    def _sync_actor_to_db(self, actor_id: str) -> None:
        if self.db is None or not actor_id:
            return
        from simulation.company_data import EMPLOYEES
        emp = EMPLOYEES.get(actor_id)
        is_restricted = bool(emp.is_restricted) if emp else False
        self.db.upsert_actor_state(
            actor_id=actor_id,
            failed_attempts=self.failed_attempts.get(actor_id, 0),
            event_count=self.actor_event_counts.get(actor_id, 0),
            is_restricted=is_restricted,
        )

    # ── State modifiers ──────────────────────────────────────────────────────

    def start_new_run(self, run_id: Optional[str] = None) -> str:
        """Start a new distinct execution run."""
        self.active_run_id = run_id or ("RUN-" + str(uuid.uuid4())[:6].upper())
        if self.db is not None:
            self.db.upsert_run(
                run_id=self.active_run_id,
                correlation_id=self.current_correlation_id,
                scenario_name=self.last_scenario_name,
                started_at=datetime.now(),
            )
        return self.active_run_id

    def new_run(self) -> str:
        """Start a new distinct execution run."""
        return self.start_new_run()

    def new_correlation(self) -> str:
        """Create a new correlation ID for grouping related events."""
        self.current_correlation_id = "CORR-" + str(uuid.uuid4())[:6].upper()
        return self.current_correlation_id

    def add_event(self, event: SimulationEvent) -> None:
        if not event.run_id:
            event.run_id = self.active_run_id
        if not event.correlation_id:
            event.correlation_id = self.current_correlation_id
        self.events.append(event)
        self.actor_event_counts[event.actor_id] = (
            self.actor_event_counts.get(event.actor_id, 0) + 1
        )
        if self.db is not None:
            self.db.upsert_event(event)
            self._sync_actor_to_db(event.actor_id)

    def add_incident(self, incident: Incident) -> None:
        if not incident.run_id:
            incident.run_id = self.active_run_id
        if not incident.correlation_id:
            incident.correlation_id = self.current_correlation_id
        self.incidents.append(incident)
        if self.db is not None:
            self.db.upsert_incident(incident)
            self._sync_actor_to_db(incident.actor_id)

    def update_incident(self, incident: Incident) -> None:
        """Persist mutations to an existing incident and actor state."""
        if self.db is not None:
            self.db.upsert_incident(incident)
            self._sync_actor_to_db(incident.actor_id)

    def add_handoff(self, handoff: AgentHandoffRecord) -> None:
        if not handoff.run_id:
            handoff.run_id = self.active_run_id
        if not handoff.correlation_id:
            handoff.correlation_id = self.current_correlation_id
        self.handoffs.append(handoff)
        if self.db is not None:
            self.db.insert_handoff(handoff)
        # Also validate and record normal inter-agent communication hop
        comm = evaluate_agent_communication(
            run_id=handoff.run_id,
            correlation_id=handoff.correlation_id,
            from_agent=handoff.from_agent,
            to_agent=handoff.to_agent,
            payload=handoff.summary,
            config=self.security_config,
            attack_type=handoff.task_type,
        )
        self.add_agent_comm(comm)

    def add_agent_comm(self, comm: AgentCommValidationResult) -> None:
        self.agent_comms.append(comm)
        if len(self.agent_comms) > 400:
            del self.agent_comms[:-400]
        if self.db is not None:
            self.db.insert_agent_comm(comm)
        self.add_security_audit(
            category="AGENT_COMM",
            actor_or_agent=f"{comm.from_agent} -> {comm.to_agent}",
            action=comm.attack_type,
            outcome=comm.status,
            details=(
                f"Auth={'OK' if comm.signature_valid else 'FAIL'} | "
                f"Defenses={', '.join(comm.defenses_triggered) or 'None'}"
            ),
        )

    def add_security_audit(
        self,
        category: str,
        actor_or_agent: str,
        action: str,
        outcome: str,
        details: str = "",
    ) -> None:
        entry = {
            "audit_id": f"AUD-{str(uuid.uuid4())[:8].upper()}",
            "timestamp": datetime.now().isoformat(timespec="seconds"),
            "run_id": self.active_run_id,
            "category": category,
            "actor_or_agent": actor_or_agent,
            "action": action,
            "outcome": outcome,
            "details": details,
        }
        self.security_audit_logs.append(entry)
        if len(self.security_audit_logs) > 500:
            del self.security_audit_logs[:-500]
        if self.db is not None:
            self.db.insert_security_audit(entry)

    def add_scenario_report(self, report: Dict[str, Any]) -> None:
        self.scenario_reports.insert(0, report)
        if len(self.scenario_reports) > 400:
            del self.scenario_reports[400:]
        if self.db is not None:
            self.db.insert_scenario_report(report)

    def add_bulk_assessment(self, report: Dict[str, Any]) -> None:
        self.bulk_assessments.insert(0, report)
        if len(self.bulk_assessments) > 100:
            del self.bulk_assessments[100:]
        if self.db is not None:
            self.db.insert_bulk_assessment(report)

    def add_cef_log(self, log_line: str, max_logs: int = 300) -> None:
        self.cef_logs.append(log_line)
        if len(self.cef_logs) > max_logs:
            del self.cef_logs[:-max_logs]
        if self.db is not None:
            self.db.insert_cef_log(log_line, run_id=self.active_run_id, max_logs=max_logs)

    def increment_failed_attempts(self, actor_id: str) -> int:
        self.failed_attempts[actor_id] = self.failed_attempts.get(actor_id, 0) + 1
        self._sync_actor_to_db(actor_id)
        return self.failed_attempts[actor_id]

    def reset_failed_attempts(self, actor_id: str) -> None:
        self.failed_attempts[actor_id] = 0
        self._sync_actor_to_db(actor_id)

    def get_failed_attempts(self, actor_id: str) -> int:
        return self.failed_attempts.get(actor_id, 0)

    def sync_batch_to_db(
        self,
        events: List[SimulationEvent],
        incidents: List[Incident],
    ) -> None:
        """Synchronize post-pipeline mutations (IR decisions, audit verdicts, run summary) to SQLite."""
        if self.db is None:
            return
        self.db.upsert_events(events)
        self.db.upsert_incidents(incidents)
        actor_ids = {ev.actor_id for ev in events if ev.actor_id} | {
            inc.actor_id for inc in incidents if inc.actor_id
        }
        for aid in actor_ids:
            self._sync_actor_to_db(aid)
        self.db.upsert_run(
            run_id=self.active_run_id,
            correlation_id=self.current_correlation_id,
            scenario_name=self.last_scenario_name,
            started_at=self.started_at,
            event_count=len(events),
            incident_count=len(incidents),
        )

    def load_from_db(self) -> int:
        """Hydrate in-memory simulation state from the configured SQLite database."""
        if self.db is None:
            return 0
        from simulation.company_data import EMPLOYEES, reset_restrictions

        self.events.clear()
        self.incidents.clear()
        self.handoffs.clear()
        self.cef_logs.clear()
        self.agent_comms.clear()
        self.security_audit_logs.clear()
        self.scenario_reports.clear()
        self.bulk_assessments.clear()
        self.analytics_engine.reset()
        self.failed_attempts.clear()
        self.actor_event_counts.clear()
        reset_restrictions()

        loaded_events = self.db.load_events()
        for ev in loaded_events:
            self.analytics_engine.evaluate_event(ev)
            self.events.append(ev)
            self.actor_event_counts[ev.actor_id] = (
                self.actor_event_counts.get(ev.actor_id, 0) + 1
            )

        self.incidents.extend(self.db.load_incidents())
        self.handoffs.extend(self.db.load_handoffs())
        self.cef_logs.extend(self.db.load_cef_logs())
        self.agent_comms.extend(self.db.load_agent_comms())
        self.security_audit_logs.extend(self.db.load_security_audits())
        self.scenario_reports.extend(self.db.load_scenario_reports())
        self.bulk_assessments.extend(self.db.load_bulk_assessments())

        actor_states = self.db.load_actor_states()
        for aid, st_row in actor_states.items():
            self.failed_attempts[aid] = st_row.get("failed_attempts", 0)
            if st_row.get("event_count", 0) > self.actor_event_counts.get(aid, 0):
                self.actor_event_counts[aid] = st_row["event_count"]
            emp = EMPLOYEES.get(aid)
            if emp is not None:
                emp.is_restricted = bool(st_row.get("is_restricted", False))

        latest_run = self.db.load_latest_run()
        if latest_run:
            self.active_run_id = latest_run.get("run_id") or self.active_run_id
            self.current_correlation_id = latest_run.get("correlation_id") or self.current_correlation_id
            self.last_scenario_name = latest_run.get("scenario_name") or self.last_scenario_name
            started_str = latest_run.get("started_at")
            if started_str:
                try:
                    self.started_at = datetime.fromisoformat(started_str)
                except ValueError:
                    pass

        return len(self.events)

    # ── Metrics helpers ──────────────────────────────────────────────────────

    @property
    def total_events(self) -> int:
        return len(self.events)

    @property
    def high_risk_events(self) -> int:
        return sum(
            1
            for e in self.events
            if e.risk_level in (RiskLevel.HIGH, RiskLevel.CRITICAL)
        )

    @property
    def blocked_attempts(self) -> int:
        return sum(1 for e in self.events if e.decision == Decision.BLOCKED)

    @property
    def open_incidents(self) -> int:
        return sum(1 for i in self.incidents if i.status == "Open")

    @property
    def average_risk_score(self) -> float:
        if not self.events:
            return 0.0
        return round(sum(e.risk_score for e in self.events) / len(self.events), 1)

    @property
    def metrics(self) -> SimulationMetrics:
        """Compute real simulation evaluation metrics."""
        return compute_simulation_metrics(self.events, self.incidents)

    # ── Reset ────────────────────────────────────────────────────────────────

    def reset(self) -> None:
        """Clear all simulation data (called on Reset button)."""
        from simulation.company_data import reset_restrictions
        self.events.clear()
        self.incidents.clear()
        self.handoffs.clear()
        self.cef_logs.clear()
        self.agent_comms.clear()
        self.security_audit_logs.clear()
        self.scenario_reports.clear()
        self.bulk_assessments.clear()
        self.analytics_engine.reset()
        self.failed_attempts.clear()
        self.actor_event_counts.clear()
        self.started_at = datetime.now()
        self.last_scenario_name = "None"
        self.active_run_id = "RUN-" + str(uuid.uuid4())[:6].upper()
        self.current_correlation_id = "CORR-" + str(uuid.uuid4())[:6].upper()
        reset_restrictions()
        if self.db is not None:
            self.db.clear_all()

    def clear(self) -> None:
        """Alias for reset()."""
        self.reset()

    # ── Serialisation helpers ────────────────────────────────────────────────

    def events_as_records(self) -> List[dict]:
        return [e.to_dict() for e in reversed(self.events)]

    def incidents_as_records(self) -> List[dict]:
        return [i.to_dict() for i in reversed(self.incidents)]

    def handoffs_as_records(self) -> List[dict]:
        return [h.to_dict() for h in reversed(self.handoffs)]
