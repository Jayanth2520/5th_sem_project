"""
SENTINEL – Simulation State Manager
Central shared state for the simulation: event telemetry, incident tickets,
attempt counters, agent handoff audit log, and benchmark metrics.
"""

from dataclasses import dataclass, field
from datetime import datetime
from typing import Dict, List, Optional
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


@dataclass
class SimulationState:
    """Single source of truth for the running simulation."""
    events: List[SimulationEvent] = field(default_factory=list)
    incidents: List[Incident] = field(default_factory=list)
    handoffs: List[AgentHandoffRecord] = field(default_factory=list)
    cef_logs: List[str] = field(default_factory=list)
    analytics_engine: SentinelAnalyticsEngine = field(default_factory=SentinelAnalyticsEngine)
    
    # State counters
    failed_attempts: Dict[str, int] = field(default_factory=dict)
    actor_event_counts: Dict[str, int] = field(default_factory=dict)
    
    # Run lifecycle tracking
    active_run_id: str = field(default_factory=lambda: "RUN-" + str(uuid.uuid4())[:6].upper())
    current_correlation_id: str = field(default_factory=lambda: "CORR-" + str(uuid.uuid4())[:6].upper())
    started_at: datetime = field(default_factory=datetime.now)
    last_scenario_name: str = "None"

    # ── State modifiers ──────────────────────────────────────────────────────

    def start_new_run(self, run_id: Optional[str] = None) -> str:
        """Start a new distinct execution run."""
        self.active_run_id = run_id or ("RUN-" + str(uuid.uuid4())[:6].upper())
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

    def add_incident(self, incident: Incident) -> None:
        if not incident.run_id:
            incident.run_id = self.active_run_id
        if not incident.correlation_id:
            incident.correlation_id = self.current_correlation_id
        self.incidents.append(incident)

    def add_handoff(self, handoff: AgentHandoffRecord) -> None:
        if not handoff.run_id:
            handoff.run_id = self.active_run_id
        if not handoff.correlation_id:
            handoff.correlation_id = self.current_correlation_id
        self.handoffs.append(handoff)

    def add_cef_log(self, log_line: str, max_logs: int = 300) -> None:
        self.cef_logs.append(log_line)
        if len(self.cef_logs) > max_logs:
            del self.cef_logs[:-max_logs]

    def increment_failed_attempts(self, actor_id: str) -> int:
        self.failed_attempts[actor_id] = self.failed_attempts.get(actor_id, 0) + 1
        return self.failed_attempts[actor_id]

    def reset_failed_attempts(self, actor_id: str) -> None:
        self.failed_attempts[actor_id] = 0

    def get_failed_attempts(self, actor_id: str) -> int:
        return self.failed_attempts.get(actor_id, 0)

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
        self.analytics_engine.reset()
        self.failed_attempts.clear()
        self.actor_event_counts.clear()
        self.started_at = datetime.now()
        self.new_run()
        self.new_correlation()
        reset_restrictions()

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
