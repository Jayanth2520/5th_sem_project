"""
SENTINEL – Multi-Agent Simulation Orchestrator
Coordinates all six agents and provides high-level scenario dispatch and execution.
Enforces run IDs, correlation IDs, agent lifecycle status, and observable handoffs.
"""

from typing import Any, Dict, List, Optional, Tuple
import uuid

from agents.audit_reviewer_agent import AuditReviewerAgent
from agents.base_agent import AgentStatus, BaseSentinelAgent
from agents.employee_agent import EmployeeAgent
from agents.incident_response_agent import IncidentResponseAgent
from agents.insider_threat_agent import InsiderThreatAgent
from agents.security_analyst_agent import SecurityAnalystAgent
from simulation.company_data import reset_company_state
from simulation.event_model import Incident, SimulationEvent
from simulation.scenarios_library import SCENARIO_CATALOG, get_scenario
from simulation.state_manager import SimulationState


class OrchestratorAgent(BaseSentinelAgent):
    """
    Agent representation of the Simulation Orchestrator.
    Controls simulation execution lifecycle, dispatches scenario tasks to generator agents,
    and manages the state progression across agents.
    """

    agent_id = "AGT-ORCH-01"
    name = "Simulation Orchestrator"
    role_description = "Coordinates simulation lifecycle, assigns scenario tasks, and routes inter-agent handoffs."
    purpose_and_boundaries = (
        "Initializes run IDs and correlation contexts. "
        "Dispatches execution to generator agents (Employee or Threat Actor). "
        "Pipes output telemetry to Analyst, Responder, and Reviewer. "
        "Does NOT inspect network traffic or touch real infrastructure."
    )
    input_schema_desc = "Scenario selection parameters, run configuration, and random seeds."
    output_schema_desc = "Structured execution pipeline results: events, incident tickets, and evaluation metrics."
    icon = "🎛️"

    def __init__(self) -> None:
        super().__init__(
            agent_id=self.agent_id,
            name=self.name,
            role_description=self.role_description,
        )


class SentinelOrchestrator:
    """
    Coordinates the 6 SENTINEL agents:
    1. OrchestratorAgent     – controls scenario lifecycle and run management
    2. EmployeeAgent         – generates baseline benign employee telemetry
    3. InsiderThreatAgent    – generates threat actor scenarios across ISC CPA categories
    4. SecurityAnalystAgent  – applies deterministic rules & sequence correlation
    5. IncidentResponseAgent – applies simulated playbooks and state isolation
    6. AuditReviewerAgent    – independent review of alerts, proportionality & FP auditing

    Usage:
        orch = SentinelOrchestrator()
        events, incidents = orch.run_scenario("unauthorized_access", state)
    """

    def __init__(self) -> None:
        self.orch_agent = OrchestratorAgent()
        self.employee_agent = EmployeeAgent()
        self.threat_agent = InsiderThreatAgent()
        self.analyst_agent = SecurityAnalystAgent()
        self.ir_agent = IncidentResponseAgent()
        self.audit_agent = AuditReviewerAgent()

    def get_all_agents(self) -> List[BaseSentinelAgent]:
        """Return list of all 6 agents for UI status display and traceability."""
        return [
            self.orch_agent,
            self.employee_agent,
            self.threat_agent,
            self.analyst_agent,
            self.ir_agent,
            self.audit_agent,
        ]

    # ── Internal Pipeline Execution ──────────────────────────────────────────

    def _process(
        self,
        raw_events: List[SimulationEvent],
        state: SimulationState,
    ) -> Tuple[List[SimulationEvent], List[Incident]]:
        """
        Complete Multi-Agent Pipeline:
        Raw Generator Events → Analyst Triaging → Incident Containment → Independent Audit Review
        """
        # Step 1: Analyst Agent triage & scoring
        analysed = self.analyst_agent.analyse_batch(raw_events, state)

        # Step 2: Incident Response Agent containment
        incidents = self.ir_agent.respond_batch(analysed, state)

        # Step 3: Audit / Reviewer Agent quality & false-positive review
        audited_incidents = self.audit_agent.review_batch(incidents, analysed, state)

        # Update Orchestrator lifecycle
        self.orch_agent.record_handed_off(len(raw_events))
        self.orch_agent.set_completed(
            decision="PIPELINE_COMPLETE",
            rationale=f"Processed {len(raw_events)} events, produced {len(incidents)} incidents and audits.",
        )

        return analysed, audited_incidents

    # ── Named Scenario Dispatcher ────────────────────────────────────────────

    def run_scenario(
        self,
        scenario: str,
        state: SimulationState,
        **kwargs,
    ) -> Tuple[List[SimulationEvent], List[Incident]]:
        """
        Execute a named scenario through the multi-agent pipeline.

        Available Scenarios:
            "normal"                  – Baseline Workday (Legitimate Employee)
            "unauthorized_access"     – Malicious Restricted Access Breach
            "negligent_policy_spill"  – Negligent Data Spill / Careless Sharing
            "repeated_failed"         – Persistent Credential Failures / Brute Force
            "after_hours"             – Off-Hours Anomaly Inspection
            "bulk_copy"               – Bulk Document Export / Staging
            "contractor_escalation"   – Third-Party Contractor Boundary Breach
            "exfiltration"            – Unauthorized Network Data Transmission
            "multi_stage_chain"       – Coordinated Attack Chain (Recon -> Stage -> Exfil)
            "benign_exception"        – Approved Overtime Maintenance (FP Benchmark)
            "full_demo"               – Comprehensive Multi-Agent Demonstration Flow
        """
        # Initialize run context
        run_id = f"RUN-{uuid.uuid4().hex[:8].upper()}"
        state.start_new_run(run_id)

        self.orch_agent.set_running(run_id)
        self.orch_agent.record_received(1)

        dispatch = {
            "normal": self._run_normal,
            "unauthorized_access": self._run_unauthorized,
            "negligent_policy_spill": self._run_negligent_policy_spill,
            "repeated_failed": self._run_repeated_failed,
            "after_hours": self._run_after_hours,
            "bulk_copy": self._run_bulk_copy,
            "contractor_escalation": self._run_contractor_escalation,
            "exfiltration": self._run_exfiltration,
            "multi_stage_chain": self._run_multi_stage_chain,
            "benign_exception": self._run_benign_exception,
            "full_demo": self._run_full_demo,
        }

        fn = dispatch.get(scenario)
        if fn:
            return fn(state, **kwargs)

        spec = get_scenario(scenario)
        if spec:
            step_index = kwargs.get("step_index")
            corr_id = kwargs.get("correlation_id")
            events = self.threat_agent.execute_scenario_spec(
                spec,
                state,
                step_index=step_index,
                correlation_id=corr_id,
            )
            state.last_scenario_name = f"{spec.scenario_id}: {spec.title}"
            return self._process(events, state)

        self.orch_agent.set_failed(f"Unknown scenario identifier: {scenario!r}")
        raise ValueError(f"Unknown scenario identifier: {scenario!r}")

    def run_scenario_step(
        self,
        scenario_id: str,
        step_index: int,
        state: SimulationState,
        correlation_id: Optional[str] = None,
    ) -> Tuple[List[SimulationEvent], List[Incident]]:
        """Execute a single step of any catalog scenario for real-time tick streaming."""
        return self.run_scenario(
            scenario_id,
            state,
            step_index=step_index,
            correlation_id=correlation_id,
        )

    def run_campaign(
        self,
        scenario_ids: List[str],
        state: SimulationState,
    ) -> Tuple[List[SimulationEvent], List[Incident]]:
        """Execute a sequence of catalog scenario IDs end-to-end."""
        all_events: List[SimulationEvent] = []
        all_incidents: List[Incident] = []
        for sid in scenario_ids:
            evs, incs = self.run_scenario(sid, state)
            all_events.extend(evs)
            all_incidents.extend(incs)
        return all_events, all_incidents

    # ── Individual Scenario Implementations ──────────────────────────────────

    def _run_normal(self, state: SimulationState, **kwargs):
        num = kwargs.get("num_events", 6)
        events = self.employee_agent.run_normal_workday(state, num_events=num)
        return self._process(events, state)

    def _run_unauthorized(self, state: SimulationState, **kwargs):
        events = self.threat_agent.scenario_unauthorized_access(state)
        return self._process(events, state)

    def _run_negligent_policy_spill(self, state: SimulationState, **kwargs):
        events = self.threat_agent.scenario_negligent_policy_spill(state)
        return self._process(events, state)

    def _run_repeated_failed(self, state: SimulationState, **kwargs):
        num_attempts = kwargs.get("num_attempts", 5)
        events = self.threat_agent.scenario_repeated_failed_access(
            state, num_attempts=num_attempts
        )
        return self._process(events, state)

    def _run_after_hours(self, state: SimulationState, **kwargs):
        events = self.threat_agent.scenario_after_hours_access(state)
        return self._process(events, state)

    def _run_bulk_copy(self, state: SimulationState, **kwargs):
        events = self.threat_agent.scenario_bulk_copy(state)
        return self._process(events, state)

    def _run_contractor_escalation(self, state: SimulationState, **kwargs):
        events = self.threat_agent.scenario_contractor_escalation(state)
        return self._process(events, state)

    def _run_exfiltration(self, state: SimulationState, **kwargs):
        events = self.threat_agent.scenario_data_exfiltration(state)
        return self._process(events, state)

    def _run_multi_stage_chain(self, state: SimulationState, **kwargs):
        events = self.threat_agent.scenario_multi_stage_chain(state)
        return self._process(events, state)

    def _run_benign_exception(self, state: SimulationState, **kwargs):
        events = self.threat_agent.scenario_benign_exception(state)
        return self._process(events, state)

    def _run_full_demo(self, state: SimulationState, **kwargs):
        """
        Executes a complete demonstration flow representing a live day of corporate operations:
        1. Baseline normal business operations (Legitimate Employee)
        2. Negligent insider policy breach (Careless storage share)
        3. Unauthorized restricted database breach (Malicious Insider)
        4. Benign scheduled maintenance exception (False-positive evaluation)
        5. Coordinated Multi-Stage Attack Chain (Recon -> Staging -> Exfil)
        """
        all_events: List[SimulationEvent] = []
        all_incidents: List[Incident] = []

        demo_stages = [
            ("normal",                  {"num_events": 4}),
            ("negligent_policy_spill",  {}),
            ("unauthorized_access",     {}),
            ("benign_exception",        {}),
            ("multi_stage_chain",       {}),
            ("normal",                  {"num_events": 3}),
        ]

        for sc_name, kw in demo_stages:
            evs, incs = self.run_scenario(sc_name, state, **kw)
            all_events.extend(evs)
            all_incidents.extend(incs)

        return all_events, all_incidents

    def reset_simulation(self, state: SimulationState) -> None:
        """Reset state, employee restrictions, and all agent metrics."""
        state.clear()
        reset_company_state()
        for agent in self.get_all_agents():
            agent.reset_metrics()
