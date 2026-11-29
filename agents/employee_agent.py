"""
SENTINEL – Employee Activity Agent
Generates realistic, permitted employee activities (normal business operations).
Represents legitimate day-to-day work adhering strictly to Role-Based Access Control.
"""

import random
from datetime import datetime
from typing import List, Optional

from agents.base_agent import BaseSentinelAgent
from simulation.company_data import ASSETS, EMPLOYEES, AssetClassification, Department
from simulation.event_model import ActionType, AgentType, SimulationEvent
from simulation.state_manager import SimulationState

NORMAL_ACTIONS = [
    ActionType.READ,
    ActionType.WRITE,
    ActionType.QUERY,
    ActionType.PERMISSION_REQUEST,
    ActionType.PRINT,
    ActionType.LOGIN,
    ActionType.LOGOUT,
]

BUSINESS_HOURS = list(range(9, 18))  # 09:00 – 17:59


def _make_timestamp(hour: Optional[int] = None) -> datetime:
    now = datetime.now()
    h = hour if hour is not None else random.choice(BUSINESS_HOURS)
    m = random.randint(0, 59)
    return now.replace(hour=h, minute=m, second=random.randint(0, 59), microsecond=0)


class EmployeeAgent(BaseSentinelAgent):
    """
    Simulates normal, permitted employee activities.
    Adheres strictly to employee allowed departments and clearance tiers.
    Produces low-risk baseline events that establish normal operational profiles.
    """

    agent_id = "AGT-EMP-01"
    name = "Employee Activity Agent"
    role_description = "Generates authorized, day-to-day business operations strictly within RBAC permissions."
    purpose_and_boundaries = (
        "Generates baseline legitimate business activity. "
        "Never attempts unauthorized access or policy-violating actions. "
        "Operates only during business hours on authorized assets."
    )
    input_schema_desc = "SimulationState, target employee ID (optional), action/hour parameters."
    output_schema_desc = "List of permitted SimulationEvent records with LOW risk profiles."
    icon = "👤"

    def __init__(self) -> None:
        super().__init__(
            agent_id=self.agent_id,
            name=self.name,
            role_description=self.role_description,
        )

    def generate_event(
        self,
        state: SimulationState,
        employee_id: Optional[str] = None,
        action: Optional[ActionType] = None,
        asset_id: Optional[str] = None,
        hour: Optional[int] = None,
    ) -> SimulationEvent:
        """Generate a single normal business activity event."""
        self.set_running(state.active_run_id)

        emp_id = employee_id or random.choice(list(EMPLOYEES.keys()))
        employee = EMPLOYEES[emp_id]

        permitted_assets = [
            a
            for a in ASSETS.values()
            if a.owning_department in employee.allowed_departments
            and self._clearance_sufficient(employee.clearance_level, a.classification)
        ]

        if not permitted_assets:
            permitted_assets = [
                a for a in ASSETS.values()
                if a.classification == AssetClassification.PUBLIC
            ]

        selected_asset = ASSETS.get(asset_id) if asset_id else random.choice(permitted_assets)
        selected_action = action or self._pick_action(selected_asset.classification)

        ts = _make_timestamp(hour)
        h = ts.hour

        event = SimulationEvent(
            run_id=state.active_run_id,
            correlation_id=state.current_correlation_id,
            timestamp=ts,
            actor_id=employee.employee_id,
            actor_name=employee.name,
            actor_role=employee.role,
            actor_dept=employee.department.value,
            actor_profile_id="PROF-LEG-01",
            is_contractor=employee.is_contractor,
            action=selected_action,
            asset_id=selected_asset.asset_id,
            asset_name=selected_asset.name,
            asset_classification=selected_asset.classification.value,
            asset_dept=selected_asset.owning_department.value,
            agent_source=AgentType.EMPLOYEE,
            scenario_tag="normal",
            scenario_id="SCN-01",
            is_permitted=True,
            hour_of_day=h,
            is_after_hours=(h < 9 or h >= 18),
        )

        self.events_processed += 1
        self.set_completed(decision="Generated", rationale=f"Authorized {selected_action.value} on {selected_asset.name}")
        return event

    def run_normal_workday(
        self, state: SimulationState, num_events: int = 8
    ) -> List[SimulationEvent]:
        """Generate a batch of normal business activity events with traceable handoff."""
        self.set_running(state.active_run_id)
        events = []
        for _ in range(num_events):
            emp_ids = [eid for eid, e in EMPLOYEES.items() if not e.is_contractor]
            emp_id = random.choice(emp_ids)
            event = self.generate_event(state, employee_id=emp_id)
            events.append(event)

        # Record observable handoff to Security Analyst
        handoff = self.create_handoff(
            to_agent="Security Analyst Agent",
            task_type="INGEST_TELEMETRY_BATCH",
            correlation_id=state.current_correlation_id,
            summary=f"Emitted {len(events)} baseline employee events for security evaluation.",
            payload_count=len(events),
            evidence_keys=["actor_role", "is_permitted", "asset_classification"],
        )
        state.add_handoff(handoff)

        self.set_completed(decision="Batch Complete", rationale=f"Generated {len(events)} baseline events")
        return events

    # ── Helpers ──────────────────────────────────────────────────────────────

    @staticmethod
    def _clearance_sufficient(
        employee_clearance: AssetClassification,
        asset_classification: AssetClassification,
    ) -> bool:
        order = [
            AssetClassification.PUBLIC,
            AssetClassification.CONFIDENTIAL,
            AssetClassification.RESTRICTED,
            AssetClassification.TOP_SECRET,
        ]
        return order.index(employee_clearance) >= order.index(asset_classification)

    @staticmethod
    def _pick_action(classification: AssetClassification) -> ActionType:
        if classification in (AssetClassification.TOP_SECRET, AssetClassification.RESTRICTED):
            return random.choice([ActionType.READ, ActionType.READ, ActionType.QUERY, ActionType.PRINT])
        return random.choice(NORMAL_ACTIONS)
