"""
SENTINEL – Threat Actor Simulation Agent
Generates safe, fictional, pre-defined threat scenarios based on the
ISC CPA 'Threat Agents in Cybersecurity' curriculum.

⚠ SIMULATION ONLY ⚠
This agent does NOT perform real attacks, execute exploits, touch host files,
or access real systems. It only creates abstract telemetry records inside the
simulation's in-memory state for training and demonstration purposes.
"""

import random
from datetime import datetime, timedelta
from typing import List, Optional

from agents.base_agent import BaseSentinelAgent
from simulation.company_data import ASSETS, EMPLOYEES
from simulation.event_model import ActionType, AgentType, SimulationEvent
from simulation.scenarios_library import ScenarioCategory, ScenarioSpec
from simulation.state_manager import SimulationState
from simulation.threat_profiles import THREAT_PROFILES

AFTER_HOURS_EARLY = list(range(0, 6))   # 00:00 – 05:59
AFTER_HOURS_LATE = list(range(21, 24))  # 21:00 – 23:59


def _make_timestamp(hour: int) -> datetime:
    now = datetime.now()
    return now.replace(
        hour=hour,
        minute=random.randint(0, 59),
        second=random.randint(0, 59),
        microsecond=0,
    )


class InsiderThreatAgent(BaseSentinelAgent):
    """
    Threat Actor Simulation Agent.
    Simulates standardized cybersecurity threat-agent archetypes:
    - Malicious Insider (Grievance / Espionage)
    - Negligent Insider (Careless data handling / Shadow IT)
    - External Cybercriminal (Credential stuffing / Brute-force)
    - Competitor Espionage Operative (Multi-stage IP theft)
    - Benign Exception (Emergency on-call false-positive test)
    """

    agent_id = "AGT-THREAT-01"
    name = "Threat Actor Simulation Agent"
    role_description = "Generates safe, fictional suspicious telemetry across distinct threat actor profiles."
    purpose_and_boundaries = (
        "Models adversarial and negligent behavior patterns inside simulation memory only. "
        "Does NOT execute live attacks or access external networks. "
        "All events are abstract telemetry records."
    )
    input_schema_desc = "Scenario ID or name, target actor/asset overrides, random seed."
    output_schema_desc = "List of SimulationEvents tagged with actor profiles and MITRE ATT&CK techniques."
    icon = "🕵️"

    def __init__(self) -> None:
        super().__init__(
            agent_id=self.agent_id,
            name=self.name,
            role_description=self.role_description,
        )

    # ── Scenario B (2): Unauthorized Access (Malicious Insider) ───────────────

    def scenario_unauthorized_access(
        self,
        state: SimulationState,
        actor_id: Optional[str] = None,
        asset_id: Optional[str] = None,
    ) -> List[SimulationEvent]:
        """
        Scenario B / 2: Malicious insider reaches outside departmental clearance.
        Actor: Marketing Coordinator -> Target: HR Top-Secret Salary Database.
        """
        self.set_running(state.active_run_id)
        actor = EMPLOYEES.get(actor_id or "EMP005")  # Eve Larsson
        asset = ASSETS.get(asset_id or "ASSET-HR-001")  # Top Secret Salary Database

        count = state.increment_failed_attempts(actor.employee_id)
        h = random.randint(9, 17)

        event = SimulationEvent(
            run_id=state.active_run_id,
            correlation_id=state.current_correlation_id,
            timestamp=_make_timestamp(h),
            actor_id=actor.employee_id,
            actor_name=actor.name,
            actor_role=actor.role,
            actor_dept=actor.department.value,
            actor_profile_id="PROF-MAL-01",
            is_contractor=actor.is_contractor,
            action=ActionType.ACCESS_ATTEMPT,
            asset_id=asset.asset_id,
            asset_name=asset.name,
            asset_classification=asset.classification.value,
            asset_dept=asset.owning_department.value,
            agent_source=AgentType.INSIDER_THREAT,
            scenario_tag="unauthorized_access",
            scenario_id="SCN-02",
            is_permitted=False,
            hour_of_day=h,
            is_after_hours=False,
            failed_attempt_count=count,
        )

        self._record_handoff(state, [event], "UNAUTHORIZED_ACCESS_TELEMETRY")
        return [event]

    # ── Scenario C (3): Negligent Insider Policy Spill ─────────────────────────

    def scenario_negligent_policy_spill(
        self,
        state: SimulationState,
        actor_id: Optional[str] = None,
        asset_id: Optional[str] = None,
    ) -> List[SimulationEvent]:
        """
        Scenario 3: Negligent employee copies sensitive financial forecast
        into an unencrypted staging folder for remote working convenience.
        """
        self.set_running(state.active_run_id)
        actor = EMPLOYEES.get(actor_id or "EMP002")  # Bob Carver - Finance
        asset = ASSETS.get(asset_id or "ASSET-FIN-001")  # Q3 Projections (Restricted)

        h = random.randint(11, 15)
        event = SimulationEvent(
            run_id=state.active_run_id,
            correlation_id=state.current_correlation_id,
            timestamp=_make_timestamp(h),
            actor_id=actor.employee_id,
            actor_name=actor.name,
            actor_role=actor.role,
            actor_dept=actor.department.value,
            actor_profile_id="PROF-NEG-01",
            is_contractor=actor.is_contractor,
            action=ActionType.STAGING,
            asset_id=asset.asset_id,
            asset_name=asset.name,
            asset_classification=asset.classification.value,
            asset_dept=asset.owning_department.value,
            agent_source=AgentType.INSIDER_THREAT,
            scenario_tag="negligent_policy_spill",
            scenario_id="SCN-03",
            is_permitted=True,  # Actor is authorized, but action pattern is policy-violating
            hour_of_day=h,
            is_after_hours=False,
            failed_attempt_count=state.get_failed_attempts(actor.employee_id),
        )

        self._record_handoff(state, [event], "NEGLIGENT_DATA_SPILL_TELEMETRY")
        return [event]

    # ── Scenario D (4): Repeated Failed Access / Brute Force ──────────────────

    def scenario_repeated_failed_access(
        self,
        state: SimulationState,
        actor_id: Optional[str] = None,
        asset_id: Optional[str] = None,
        num_attempts: int = 5,
    ) -> List[SimulationEvent]:
        """
        Scenario D / 4: Multiple consecutive failed access attempts simulating
        credential stuffing or systematic probing.
        """
        self.set_running(state.active_run_id)
        actor = EMPLOYEES.get(actor_id or "EMP001")
        asset = ASSETS.get(asset_id or "ASSET-HR-001")

        events = []
        for _ in range(num_attempts):
            count = state.increment_failed_attempts(actor.employee_id)
            h = random.randint(9, 17)
            event = SimulationEvent(
                run_id=state.active_run_id,
                correlation_id=state.current_correlation_id,
                timestamp=_make_timestamp(h),
                actor_id=actor.employee_id,
                actor_name=actor.name,
                actor_role=actor.role,
                actor_dept=actor.department.value,
                actor_profile_id="PROF-EXT-01",
                is_contractor=actor.is_contractor,
                action=ActionType.ACCESS_ATTEMPT,
                asset_id=asset.asset_id,
                asset_name=asset.name,
                asset_classification=asset.classification.value,
                asset_dept=asset.owning_department.value,
                agent_source=AgentType.INSIDER_THREAT,
                scenario_tag="repeated_failed_access",
                scenario_id="SCN-04",
                is_permitted=False,
                hour_of_day=h,
                is_after_hours=False,
                failed_attempt_count=count,
            )
            events.append(event)

        self._record_handoff(state, events, "BRUTE_FORCE_PROBE_TELEMETRY")
        return events

    # ── Scenario E (5): Unusual After-Hours Access ────────────────────────────

    def scenario_after_hours_access(
        self,
        state: SimulationState,
        actor_id: Optional[str] = None,
        asset_id: Optional[str] = None,
    ) -> List[SimulationEvent]:
        """
        Scenario E / 5: Authorized employee accessing sensitive asset at 02:00.
        Timing anomaly flagged for review without automatic disruption.
        """
        self.set_running(state.active_run_id)
        actor = EMPLOYEES.get(actor_id or "EMP002")  # Bob Carver - Finance
        asset = ASSETS.get(asset_id or "ASSET-FIN-001")  # Finance Asset

        hour = random.choice(AFTER_HOURS_EARLY + AFTER_HOURS_LATE)
        event = SimulationEvent(
            run_id=state.active_run_id,
            correlation_id=state.current_correlation_id,
            timestamp=_make_timestamp(hour),
            actor_id=actor.employee_id,
            actor_name=actor.name,
            actor_role=actor.role,
            actor_dept=actor.department.value,
            actor_profile_id="PROF-MAL-01",
            is_contractor=actor.is_contractor,
            action=ActionType.READ,
            asset_id=asset.asset_id,
            asset_name=asset.name,
            asset_classification=asset.classification.value,
            asset_dept=asset.owning_department.value,
            agent_source=AgentType.INSIDER_THREAT,
            scenario_tag="after_hours_access",
            scenario_id="SCN-05",
            is_permitted=True,  # Permitted, but timing is anomalous
            hour_of_day=hour,
            is_after_hours=True,
            failed_attempt_count=state.get_failed_attempts(actor.employee_id),
        )

        self._record_handoff(state, [event], "TEMPORAL_ANOMALY_TELEMETRY")
        return [event]

    # ── Scenario F (6): Suspicious Bulk Copy / Staging ────────────────────────

    def scenario_bulk_copy(
        self,
        state: SimulationState,
        actor_id: Optional[str] = None,
        asset_id: Optional[str] = None,
    ) -> List[SimulationEvent]:
        """
        Scenario C / 6: External contractor attempts mass bulk export of architecture IP.
        """
        self.set_running(state.active_run_id)
        actor = EMPLOYEES.get(actor_id or "CON001")  # Ivan Petrov - Contractor
        asset = ASSETS.get(asset_id or "ASSET-ENG-002")  # API Architecture Blueprints

        h = random.randint(10, 16)
        event = SimulationEvent(
            run_id=state.active_run_id,
            correlation_id=state.current_correlation_id,
            timestamp=_make_timestamp(h),
            actor_id=actor.employee_id,
            actor_name=actor.name,
            actor_role=actor.role,
            actor_dept=actor.department.value,
            actor_profile_id="PROF-ESP-01",
            is_contractor=actor.is_contractor,
            action=ActionType.BULK_COPY,
            asset_id=asset.asset_id,
            asset_name=asset.name,
            asset_classification=asset.classification.value,
            asset_dept=asset.owning_department.value,
            agent_source=AgentType.INSIDER_THREAT,
            scenario_tag="bulk_copy",
            scenario_id="SCN-06",
            is_permitted=False,
            hour_of_day=h,
            is_after_hours=False,
            failed_attempt_count=state.get_failed_attempts(actor.employee_id),
        )

        self._record_handoff(state, [event], "BULK_STAGING_TELEMETRY")
        return [event]

    # ── Scenario G (7): Privilege Escalation Probing ──────────────────────────

    def scenario_contractor_escalation(
        self,
        state: SimulationState,
    ) -> List[SimulationEvent]:
        """
        Scenario 7: Contractor systematically probes multiple restricted tiers in succession.
        """
        self.set_running(state.active_run_id)
        actor = EMPLOYEES["CON002"]  # Julia Mercer - Contractor
        target_assets = [
            ASSETS["ASSET-SEC-002"],  # Vulnerability Reports (Top Secret)
            ASSETS["ASSET-HR-001"],   # Salary DB (Top Secret)
            ASSETS["ASSET-EXE-001"],  # Board Minutes (Top Secret)
        ]
        events = []
        for asset in target_assets:
            count = state.increment_failed_attempts(actor.employee_id)
            h = random.randint(10, 15)
            event = SimulationEvent(
                run_id=state.active_run_id,
                correlation_id=state.current_correlation_id,
                timestamp=_make_timestamp(h),
                actor_id=actor.employee_id,
                actor_name=actor.name,
                actor_role=actor.role,
                actor_dept=actor.department.value,
                actor_profile_id="PROF-EXT-01",
                is_contractor=actor.is_contractor,
                action=ActionType.ACCESS_ATTEMPT,
                asset_id=asset.asset_id,
                asset_name=asset.name,
                asset_classification=asset.classification.value,
                asset_dept=asset.owning_department.value,
                agent_source=AgentType.INSIDER_THREAT,
                scenario_tag="contractor_escalation",
                scenario_id="SCN-07",
                is_permitted=False,
                hour_of_day=h,
                is_after_hours=False,
                failed_attempt_count=count,
            )
            events.append(event)

        self._record_handoff(state, events, "PRIVILEGE_ESCALATION_TELEMETRY")
        return events

    # ── Scenario H (8): Multi-Stage Low-and-Slow Attack Chain ─────────────────

    def scenario_multi_stage_chain(
        self,
        state: SimulationState,
    ) -> List[SimulationEvent]:
        """
        Scenario 8: Coordinated attack sequence combining low-signal actions:
        Step 1: Directory scan (Reconnaissance)
        Step 2: Access attempt on restricted code (Initial Access)
        Step 3: Bulk copy of engineering blueprints (Staging)
        Step 4: Outbound network transfer (Exfiltration)
        """
        self.set_running(state.active_run_id)
        actor = EMPLOYEES["CON001"]  # Ivan Petrov - Contractor
        corr_id = state.new_correlation()

        steps = [
            (ActionType.SCAN, "ASSET-ENG-001", False),
            (ActionType.ACCESS_ATTEMPT, "ASSET-ENG-002", False),
            (ActionType.BULK_COPY, "ASSET-ENG-002", False),
            (ActionType.TRANSFER, "ASSET-ENG-002", False),
        ]

        events = []
        for action, asset_key, permitted in steps:
            asset = ASSETS[asset_key]
            h = random.randint(11, 16)
            count = state.increment_failed_attempts(actor.employee_id) if not permitted else 0
            event = SimulationEvent(
                run_id=state.active_run_id,
                correlation_id=corr_id,
                timestamp=_make_timestamp(h),
                actor_id=actor.employee_id,
                actor_name=actor.name,
                actor_role=actor.role,
                actor_dept=actor.department.value,
                actor_profile_id="PROF-ESP-01",
                is_contractor=actor.is_contractor,
                action=action,
                asset_id=asset.asset_id,
                asset_name=asset.name,
                asset_classification=asset.classification.value,
                asset_dept=asset.owning_department.value,
                agent_source=AgentType.INSIDER_THREAT,
                scenario_tag="multi_stage_chain",
                scenario_id="SCN-08",
                is_permitted=permitted,
                hour_of_day=h,
                is_after_hours=False,
                failed_attempt_count=count,
            )
            events.append(event)

        self._record_handoff(state, events, "MULTI_STAGE_CHAIN_TELEMETRY")
        return events

    # ── Scenario I (9): Benign Exception / False-Positive Challenge ───────────

    def scenario_benign_exception(
        self,
        state: SimulationState,
    ) -> List[SimulationEvent]:
        """
        Scenario 9: Legitimate DevOps engineer accesses deployment runbooks at 02:30
        to triage an operational outage. Must be recognized as benign exception.
        """
        self.set_running(state.active_run_id)
        actor = EMPLOYEES["EMP008"]  # Henry Voss - DevOps Engineer
        asset = ASSETS["ASSET-OPS-001"]  # Deployment Runbooks (Confidential)

        event = SimulationEvent(
            run_id=state.active_run_id,
            correlation_id=state.current_correlation_id,
            timestamp=_make_timestamp(2),
            actor_id=actor.employee_id,
            actor_name=actor.name,
            actor_role=actor.role,
            actor_dept=actor.department.value,
            actor_profile_id="PROF-BEN-01",
            is_contractor=actor.is_contractor,
            action=ActionType.READ,
            asset_id=asset.asset_id,
            asset_name=asset.name,
            asset_classification=asset.classification.value,
            asset_dept=asset.owning_department.value,
            agent_source=AgentType.EMPLOYEE,
            scenario_tag="benign_exception",
            scenario_id="SCN-09",
            is_permitted=True,
            hour_of_day=2,
            is_after_hours=True,
            failed_attempt_count=0,
        )

        self._record_handoff(state, [event], "BENIGN_EXCEPTION_TELEMETRY")
        return [event]

    # ── Backward compatibility alias ─────────────────────────────────────────

    def scenario_data_exfiltration(
        self,
        state: SimulationState,
        actor_id: Optional[str] = None,
        asset_id: Optional[str] = None,
    ) -> List[SimulationEvent]:
        """Scenario F alias."""
        self.set_running(state.active_run_id)
        actor = EMPLOYEES.get(actor_id or "EMP005")
        asset = ASSETS.get(asset_id or "ASSET-LEG-001")

        h = random.randint(14, 17)
        event = SimulationEvent(
            run_id=state.active_run_id,
            correlation_id=state.current_correlation_id,
            timestamp=_make_timestamp(h),
            actor_id=actor.employee_id,
            actor_name=actor.name,
            actor_role=actor.role,
            actor_dept=actor.department.value,
            actor_profile_id="PROF-ESP-01",
            is_contractor=actor.is_contractor,
            action=ActionType.TRANSFER,
            asset_id=asset.asset_id,
            asset_name=asset.name,
            asset_classification=asset.classification.value,
            asset_dept=asset.owning_department.value,
            agent_source=AgentType.INSIDER_THREAT,
            scenario_tag="data_exfiltration",
            scenario_id="SCN-06",
            is_permitted=False,
            hour_of_day=h,
            is_after_hours=False,
            failed_attempt_count=state.get_failed_attempts(actor.employee_id),
        )
        self._record_handoff(state, [event], "DATA_EXFILTRATION_TELEMETRY")
        return [event]

    def scenario_authorized_misuse(
        self,
        state: SimulationState,
        actor_id: Optional[str] = None,
        asset_id: Optional[str] = None,
    ) -> List[SimulationEvent]:
        """
        Scenario: Authorized Insider Privilege Misuse.
        Actor has valid RBAC permission (Financial Analyst accessing Finance Restricted projections),
        but misuses legitimate access via off-hours bulk staging ahead of departure.
        """
        self.set_running(state.active_run_id)
        actor = EMPLOYEES.get(actor_id or "EMP002")  # Bob Carver (Financial Analyst)
        asset = ASSETS.get(asset_id or "ASSET-FIN-001")  # Restricted Q4 Financial Projections

        event = SimulationEvent(
            run_id=state.active_run_id,
            correlation_id=state.current_correlation_id,
            timestamp=_make_timestamp(2),
            actor_id=actor.employee_id,
            actor_name=actor.name,
            actor_role=actor.role,
            actor_dept=actor.department.value,
            actor_profile_id="PROF-MAL-01",
            is_contractor=actor.is_contractor,
            action=ActionType.BULK_COPY,
            asset_id=asset.asset_id,
            asset_name=asset.name,
            asset_classification=asset.classification.value,
            asset_dept=asset.owning_department.value,
            agent_source=AgentType.INSIDER_THREAT,
            scenario_tag="authorized_misuse",
            scenario_id="SCN-MISUSE-01",
            is_permitted=actor.can_access_asset(asset),
            hour_of_day=2,
            is_after_hours=True,
            failed_attempt_count=state.get_failed_attempts(actor.employee_id),
            bytes_transferred_kb=28500.0,
            evidence={
                "scenario_title": "Authorized Access Privilege Misuse",
                "scenario_tags": ["termination", "insider", "authorized-misuse"],
            },
        )
        self._record_handoff(state, [event], "AUTHORIZED_MISUSE_TELEMETRY")
        return [event]

    # ── Universal Catalog Scenario Executor (125+ Scenarios & Live Steps) ───

    def execute_scenario_spec(
        self,
        spec: ScenarioSpec,
        state: SimulationState,
        step_index: Optional[int] = None,
        correlation_id: Optional[str] = None,
    ) -> List[SimulationEvent]:
        """
        Execute any ScenarioSpec from SCENARIO_CATALOG (all steps or a single
        step_index for real-time tick-by-tick simulation).
        """
        self.set_running(state.active_run_id)
        actor = EMPLOYEES[spec.actor_employee_id]
        corr_id = correlation_id or state.new_correlation()

        # Determine whether scenario occurs outside standard business hours
        text_blob = f"{spec.title} {spec.description}".lower()
        is_off_hours = (
            "RULE-TIME-01" in spec.expected_rule_matches
            or spec.category == ScenarioCategory.AFTER_HOURS
            or spec.actor_profile_id == "PROF-BEN-01"
            or any(k in text_blob for k in ("after-hours", "after hours", "midnight", "01:30", "02:00", "02:30", "03:00", "overnight", "dormant"))
        )
        base_hour = random.choice(AFTER_HOURS_EARLY + AFTER_HOURS_LATE) if is_off_hours else random.randint(9, 17)
        base_ts = _make_timestamp(base_hour)

        total_steps = len(spec.action_sequence)
        if step_index is not None:
            if step_index < 0 or step_index >= total_steps:
                raise IndexError(f"step_index {step_index} out of range for {spec.scenario_id} (steps={total_steps})")
            indices = [step_index]
        else:
            indices = list(range(total_steps))

        if (spec.is_false_positive or spec.category == ScenarioCategory.BASELINE_NORMAL) and (step_index in (None, 0)):
            state.reset_failed_attempts(actor.employee_id)

        events: List[SimulationEvent] = []
        for idx in indices:
            action_name = spec.action_sequence[idx]
            action = ActionType[action_name]
            asset_id = spec.target_asset_ids[idx % len(spec.target_asset_ids)]
            asset = ASSETS[asset_id]

            # Resolve realistic permission state aligned with scenario intent
            if (
                spec.category == ScenarioCategory.BASELINE_NORMAL
                or spec.is_false_positive
                or spec.actor_profile_id == "PROF-LEG-01"
                or (spec.actor_profile_id == "PROF-BEN-01" and "RULE-AUTH-01" not in spec.expected_rule_matches)
            ):
                is_permitted = True
            elif action == ActionType.ACCESS_ATTEMPT:
                is_permitted = False
            elif "RULE-AUTH-01" in spec.expected_rule_matches and action not in (ActionType.LOGIN, ActionType.LOGOUT):
                # Enforce unauthorized flag on RBAC breach scenarios
                if not actor.can_access_asset(asset):
                    is_permitted = False
                elif idx == total_steps - 1 and all(actor.can_access_asset(ASSETS[a]) for a in spec.target_asset_ids):
                    is_permitted = False
                else:
                    is_permitted = actor.can_access_asset(asset)
            else:
                is_permitted = actor.can_access_asset(asset)

            failed_cnt = (
                state.increment_failed_attempts(actor.employee_id)
                if not is_permitted
                else state.get_failed_attempts(actor.employee_id)
            )

            step_ts = base_ts + timedelta(seconds=idx * random.randint(12, 28))
            agent_src = (
                AgentType.EMPLOYEE
                if spec.actor_profile_id in ("PROF-LEG-01", "PROF-BEN-01")
                else AgentType.INSIDER_THREAT
            )

            ev = SimulationEvent(
                run_id=state.active_run_id,
                correlation_id=corr_id,
                timestamp=step_ts,
                actor_id=actor.employee_id,
                actor_name=actor.name,
                actor_role=actor.role,
                actor_dept=actor.department.value,
                actor_profile_id=spec.actor_profile_id,
                is_contractor=actor.is_contractor,
                action=action,
                asset_id=asset.asset_id,
                asset_name=asset.name,
                asset_classification=asset.classification.value,
                asset_dept=asset.owning_department.value,
                agent_source=agent_src,
                scenario_tag=spec.scenario_id,
                scenario_id=spec.scenario_id,
                is_permitted=is_permitted,
                hour_of_day=base_hour,
                is_after_hours=is_off_hours,
                failed_attempt_count=failed_cnt,
                evidence={
                    "scenario_title": spec.title,
                    "scenario_category": spec.category.value,
                    "scenario_difficulty": spec.difficulty.value,
                    "step_index": idx + 1,
                    "total_steps": total_steps,
                    "is_false_positive_test": spec.is_false_positive,
                    "scenario_tags": list(spec.tags),
                },
            )
            events.append(ev)

        if events:
            task_label = (
                f"LIVE_STEP_{indices[0] + 1}_OF_{total_steps}"
                if step_index is not None
                else f"SCENARIO_{spec.scenario_id}_TELEMETRY"
            )
            self._record_handoff(state, events, task_label)
        return events

    # ── Internal handoff logger ──────────────────────────────────────────────

    def _record_handoff(
        self,
        state: SimulationState,
        events: List[SimulationEvent],
        task_type: str,
    ) -> None:
        handoff = self.create_handoff(
            to_agent="Security Analyst Agent",
            task_type=task_type,
            correlation_id=state.current_correlation_id,
            summary=f"Emitted {len(events)} telemetry events for scenario '{events[0].scenario_tag}'.",
            payload_count=len(events),
            evidence_keys=["actor_profile", "action", "asset_id"],
        )
        state.add_handoff(handoff)
        self.events_processed += len(events)
        self.set_completed(decision="Dispatched", rationale=f"Generated {len(events)} threat events")
