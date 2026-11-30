"""
SENTINEL – Incident Response Agent
For high-risk events: records a simulated incident, restricts the actor account
within the simulation, captures before/after state snapshots, and generates a response summary.

⚠ SIMULATION ONLY ⚠
This agent does NOT disable real accounts, modify the host operating system,
send real alerts, or access any external system. All "response actions" are
fictional records created within the simulation's in-memory state.
"""

from datetime import datetime
from typing import Dict, List, Optional

from agents.base_agent import AgentStatus, BaseSentinelAgent
from simulation.company_data import EMPLOYEES
from simulation.event_model import ActionType, AgentType, Decision, Incident, RiskLevel, SimulationEvent
from simulation.scenarios_library import SCENARIO_CATALOG, ScenarioCategory
from simulation.state_manager import SimulationState


# Human-readable response playbooks keyed by scenario tag
RESPONSE_PLAYBOOKS = {
    "unauthorized_access": [
        "[SIM] Access request denied and logged.",
        "[SIM] Actor account flagged for supervisor review.",
        "[SIM] Notification sent to department head (simulated).",
    ],
    "bulk_copy": [
        "[SIM] Bulk copy operation intercepted and blocked.",
        "[SIM] Actor account suspended pending investigation (simulation only).",
        "[SIM] Data Loss Prevention alert raised (simulated).",
        "[SIM] Forensic snapshot of activity log created (simulated).",
    ],
    "repeated_failed_access": [
        "[SIM] Account temporarily locked after repeated failures.",
        "[SIM] IT Security team notified (simulated).",
        "[SIM] Activity pattern flagged for behavioural analysis.",
    ],
    "after_hours_access": [
        "[SIM] After-hours access flagged for next-business-day review.",
        "[SIM] Manager notified via security system (simulated).",
        "[SIM] Access allowed but session closely monitored (simulated).",
    ],
    "data_exfiltration": [
        "[SIM] Data transfer blocked by DLP system (simulated).",
        "[SIM] Actor account immediately suspended (simulation only).",
        "[SIM] Incident escalated to CISO and Legal (simulated).",
        "[SIM] Regulatory disclosure timeline initiated (simulated).",
    ],
    "contractor_escalation": [
        "[SIM] Contractor access token revoked (simulation only).",
        "[SIM] All contractor sessions terminated (simulated).",
        "[SIM] Vendor notified of policy violation (simulated).",
        "[SIM] Full access log exported for audit (simulated).",
    ],
    "negligent_policy_spill": [
        "[SIM] External file share link revoked immediately (simulated).",
        "[SIM] Data classification alert logged to compliance portal.",
        "[SIM] Mandatory data security retraining module assigned to user.",
        "[SIM] Document recalled from staging cache (simulated).",
    ],
    "multi_stage_chain": [
        "[SIM] Coordinated multi-stage attack pattern isolated.",
        "[SIM] Host network isolation enacted in simulation.",
        "[SIM] Compromised service session invalidated across enterprise.",
        "[SIM] Forensic dump generated for IR correlation (simulated).",
    ],
    "benign_exception": [
        "[SIM] Approved after-hours access verified against calendar ticket.",
        "[SIM] Non-disruptive telemetry tag added to user session.",
        "[SIM] Escalation suppressed; no account lockout enacted.",
    ],
    "normal": [
        "[SIM] High-risk anomaly logged for security review.",
        "[SIM] Actor account flagged for review (simulation only).",
        "[SIM] Security operations team alerted (simulated).",
    ],
}


def _build_summary(event: SimulationEvent, actions: List[str]) -> str:
    return (
        f"INCIDENT SUMMARY [{event.risk_level.value.upper()}] | "
        f"Actor: {event.actor_name} ({event.actor_role}) | "
        f"Action: {event.action.value} on '{event.asset_name}' "
        f"[{event.asset_classification}] | "
        f"Risk Score: {event.risk_score}/100 | "
        f"Response: {len(actions)} automated actions taken (simulation). "
        f"All actions are simulated and confined to this environment."
    )


class IncidentResponseAgent(BaseSentinelAgent):
    """
    Handles high-risk events by creating incident records and simulated responses.
    Captures before/after state snapshots and passes incident records to AuditReviewerAgent.
    No real-world actions are taken.
    """

    agent_id = "AGT-IR-01"
    name = "Incident Response Agent"
    role_description = "Recommends and applies simulated containment actions."
    purpose_and_boundaries = (
        "Consumes high-risk/critical alerts from Analyst. "
        "Applies simulated playbooks, isolates accounts in simulation memory, and records snapshots. "
        "Does NOT affect real operating system or external networks."
    )
    input_schema_desc = "SimulationEvents with RiskLevel.HIGH or CRITICAL."
    output_schema_desc = "Incident records with containment status, before/after snapshots, and response summaries."
    icon = "🚨"

    def __init__(self) -> None:
        super().__init__(
            agent_id=self.agent_id,
            name=self.name,
            role_description=self.role_description,
        )

    def respond(
        self,
        event: SimulationEvent,
        state: SimulationState,
        auto_restrict: bool = True,
    ) -> Optional[Incident]:
        """
        Create an incident for a high/critical risk event.
        Returns the created Incident, or None if the event is below threshold.
        """
        if event.risk_level not in (RiskLevel.HIGH, RiskLevel.CRITICAL):
            return None

        # Build response actions from playbook (legacy tag, then category/action mapping)
        actions = self._select_playbook(event)

        # Capture Before State Snapshot
        employee = EMPLOYEES.get(event.actor_id)
        before_state: Dict[str, object] = {
            "actor_id": event.actor_id,
            "actor_name": event.actor_name,
            "is_restricted": employee.is_restricted if employee else False,
            "failed_attempts": state.get_failed_attempts(event.actor_id),
            "department": employee.department.value if employee else "Unknown",
        }

        # Containment execution (in simulation memory only)
        after_restricted = employee.is_restricted if employee else False
        containment_status = "CONTAINED_SIMULATED"

        spec = SCENARIO_CATALOG.get(event.scenario_id)
        is_fp_context = (
            (event.scenario_tag in ("benign_exception", "after_hours_access") and event.actor_profile_id == "PROF-BEN-01")
            or (spec is not None and spec.is_false_positive)
        )

        if is_fp_context:
            containment_status = "EXCEPTION_LOGGED"
        elif auto_restrict and event.risk_level == RiskLevel.CRITICAL:
            if employee and not employee.is_restricted:
                employee.is_restricted = True
                after_restricted = True
                actions.append(
                    f"[SIM] Actor account '{event.actor_name}' marked as RESTRICTED "
                    f"within the simulation environment."
                )
        else:
            containment_status = "MONITORED_SIMULATED"

        after_state: Dict[str, object] = {
            "actor_id": event.actor_id,
            "actor_name": event.actor_name,
            "is_restricted": after_restricted,
            "containment_status": containment_status,
            "session_terminated": True if (event.risk_level == RiskLevel.CRITICAL and not is_fp_context) else False,
            "access_token_revoked": True if (event.is_contractor or "contractor" in event.scenario_tag.lower()) else False,
            "bayesian_posterior": event.bayesian_posterior,
            "kill_chain_stage": event.kill_chain_stage,
        }

        incident = Incident(
            triggering_event_id=event.event_id,
            actor_id=event.actor_id,
            actor_name=event.actor_name,
            severity=event.risk_level,
            reasons=event.reasons.copy(),
            response_actions=actions,
            status="Open",
            summary=_build_summary(event, actions),
            run_id=event.run_id,
            correlation_id=event.correlation_id,
            containment_status=containment_status,
            before_state=before_state,
            after_state=after_state,
            audit_verdict="PENDING_AUDIT",
            reviewer_notes="",
        )

        state.add_incident(incident)

        # Update the event decision to show it is blocked
        event.decision = Decision.BLOCKED

        return incident

    @staticmethod
    def _select_playbook(event: SimulationEvent) -> List[str]:
        """Select tailored response playbook by legacy tag, scenario category, or action."""
        if event.scenario_tag in RESPONSE_PLAYBOOKS:
            return RESPONSE_PLAYBOOKS[event.scenario_tag].copy()

        spec = SCENARIO_CATALOG.get(event.scenario_id)
        if spec and spec.is_false_positive:
            return RESPONSE_PLAYBOOKS["benign_exception"].copy()

        if "RULE-CORR-01" in event.matched_rule_ids or (
            spec and spec.category == ScenarioCategory.MULTI_STEP
        ):
            return RESPONSE_PLAYBOOKS["multi_stage_chain"].copy()
        if event.action == ActionType.TRANSFER:
            return RESPONSE_PLAYBOOKS["data_exfiltration"].copy()
        if event.action == ActionType.BULK_COPY:
            return RESPONSE_PLAYBOOKS["bulk_copy"].copy()
        if event.action == ActionType.STAGING:
            return RESPONSE_PLAYBOOKS["negligent_policy_spill"].copy()
        if event.is_contractor:
            return RESPONSE_PLAYBOOKS["contractor_escalation"].copy()
        if event.failed_attempt_count >= 3:
            return RESPONSE_PLAYBOOKS["repeated_failed_access"].copy()
        if event.action == ActionType.DELETE:
            return [
                "[SIM] Destructive write/purge intercepted before commit.",
                "[SIM] Immutable backup snapshot verified for target repository.",
                "[SIM] Actor endpoint isolated pending forensic inspection.",
            ]
        if not event.is_permitted:
            return RESPONSE_PLAYBOOKS["unauthorized_access"].copy()
        if event.is_after_hours:
            return RESPONSE_PLAYBOOKS["after_hours_access"].copy()
        return RESPONSE_PLAYBOOKS["normal"].copy()

    def close_incident(self, incident_id: str, state: SimulationState) -> bool:
        """Mark an incident as Resolved."""
        for incident in state.incidents:
            if incident.incident_id == incident_id:
                incident.status = "Resolved"
                return True
        return False

    def triage_incident(
        self,
        incident_id: str,
        triage_action: str,
        state: SimulationState,
        operator_note: str = "",
    ) -> bool:
        """
        Execute an interactive SOC operator triage decision on an incident ticket:
        - 'investigate': transitions status to Investigating
        - 'contain': enforces simulated actor restriction
        - 'dismiss_fp': lifts simulated restriction & closes as benign FP
        - 'resolve': marks ticket Resolved
        """
        for inc in state.incidents:
            if inc.incident_id != incident_id:
                continue
            emp = EMPLOYEES.get(inc.actor_id)
            if triage_action == "investigate":
                inc.status = "Investigating"
                inc.response_actions.append("[OPERATOR] Ticket claimed for Tier-2 SOC investigation.")
            elif triage_action == "contain":
                if emp:
                    emp.is_restricted = True
                inc.containment_status = "CONTAINED_SIMULATED"
                inc.after_state["is_restricted"] = True
                inc.after_state["containment_status"] = "CONTAINED_SIMULATED"
                inc.response_actions.append(f"[OPERATOR] Manual containment enforced on {inc.actor_name}.")
            elif triage_action == "dismiss_fp":
                if emp:
                    emp.is_restricted = False
                inc.containment_status = "DISMISSED_BENIGN"
                inc.status = "Resolved"
                inc.audit_verdict = "OPERATOR_FALSE_POSITIVE_DISMISSED"
                inc.after_state["is_restricted"] = False
                inc.after_state["containment_status"] = "DISMISSED_BENIGN"
                inc.response_actions.append("[OPERATOR] Dismissed as verified false positive; restriction lifted.")
            elif triage_action == "resolve":
                inc.status = "Resolved"
                inc.response_actions.append("[OPERATOR] Incident resolved and archived.")
            else:
                return False

            if operator_note:
                inc.reviewer_notes = (
                    f"{inc.reviewer_notes} | Operator: {operator_note}"
                    if inc.reviewer_notes
                    else f"Operator: {operator_note}"
                )
            handoff = self.create_handoff(
                to_agent="Audit / Reviewer Agent",
                task_type=f"OPERATOR_TRIAGE_{triage_action.upper()}",
                correlation_id=inc.correlation_id,
                summary=f"SOC operator applied '{triage_action}' to {inc.incident_id}.",
                payload_count=1,
                evidence_keys=["incident_id", "containment_status", "status"],
            )
            state.add_handoff(handoff)
            return True
        return False

    def respond_batch(
        self,
        events: List[SimulationEvent],
        state: SimulationState,
    ) -> List[Incident]:
        """
        Process multiple events, generate incidents for high/critical risks,
        and log observable handoff to the AuditReviewerAgent.
        """
        run_id = events[0].run_id if events else state.active_run_id
        corr_id = events[0].correlation_id if events else state.current_correlation_id

        self.set_running(run_id)
        high_risk_events = [e for e in events if e.risk_level in (RiskLevel.HIGH, RiskLevel.CRITICAL)]
        self.record_received(len(high_risk_events))

        incidents: List[Incident] = []
        for event in events:
            inc = self.respond(event, state)
            if inc:
                incidents.append(inc)

        self.record_handed_off(len(incidents))

        if incidents:
            handoff = self.create_handoff(
                to_agent="Audit / Reviewer Agent",
                task_type="INCIDENT_CONTAINMENT_DISPATCH",
                correlation_id=corr_id,
                summary=f"Dispatched {len(incidents)} containment incident records for quality & false-positive audit.",
                payload_count=len(incidents),
                evidence_keys=["incident_id", "containment_status", "before_state", "after_state"],
            )
            state.add_handoff(handoff)

        self.set_completed(
            decision=f"CONTAINED_{len(incidents)}_INCIDENTS",
            rationale=f"Created {len(incidents)} simulated incident responses with before/after state tracking.",
        )
        return incidents
