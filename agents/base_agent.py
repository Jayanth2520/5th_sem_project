"""
SENTINEL – Base Agent Contract & Lifecycle
Defines the abstract interface and tracking mechanics for all cooperating agents:
- Simulation Orchestrator
- Employee Activity Agent
- Threat Actor Simulation Agent
- Security Analyst Agent
- Incident Response Agent
- Audit / Reviewer Agent
"""

from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from datetime import datetime
from enum import Enum
from typing import Any, Dict, List, Optional
import uuid

from simulation.event_model import AgentHandoffRecord


class AgentStatus(Enum):
    IDLE = "IDLE"
    RUNNING = "RUNNING"
    COMPLETED = "COMPLETED"
    FAILED = "FAILED"


class BaseSentinelAgent(ABC):
    """
    Abstract base class establishing the formal multi-agent contract.
    Ensures state traceability, explicit handoffs, and audit logging.
    """

    agent_id: str
    name: str
    role_description: str
    purpose_and_boundaries: str
    input_schema_desc: str
    output_schema_desc: str
    icon: str = "🤖"

    def __init__(self, agent_id: str, name: str, role_description: str) -> None:
        self.agent_id = agent_id
        self.name = name
        self.role_description = role_description
        self.status = AgentStatus.IDLE
        self.last_active: Optional[datetime] = None
        self.current_run_id: Optional[str] = None
        self.events_processed: int = 0
        self.handoffs_sent: int = 0
        self.handoffs_received: int = 0
        self.last_decision: str = "None"
        self.last_rationale: str = "Initialized"

    def set_running(self, run_id: str) -> None:
        self.status = AgentStatus.RUNNING
        self.current_run_id = run_id
        self.last_active = datetime.now()

    def set_completed(self, decision: str = "Completed", rationale: str = "") -> None:
        self.status = AgentStatus.COMPLETED
        self.last_decision = decision
        self.last_rationale = rationale
        self.last_active = datetime.now()

    def set_failed(self, error_message: str) -> None:
        self.status = AgentStatus.FAILED
        self.last_decision = "ERROR"
        self.last_rationale = error_message
        self.last_active = datetime.now()

    def create_handoff(
        self,
        to_agent: str,
        task_type: str,
        correlation_id: str,
        summary: str,
        payload_count: int = 1,
        evidence_keys: Optional[List[str]] = None,
    ) -> AgentHandoffRecord:
        """Create a traceable handoff record to another agent."""
        self.handoffs_sent += 1
        return AgentHandoffRecord(
            run_id=self.current_run_id or "RUN-DEFAULT",
            correlation_id=correlation_id,
            from_agent=self.name,
            to_agent=to_agent,
            task_type=task_type,
            payload_count=payload_count,
            summary=summary,
            evidence_keys=evidence_keys or [],
        )

    def record_received(self, count: int = 1) -> None:
        self.handoffs_received += count
        self.events_processed += count

    def record_handed_off(self, count: int = 1) -> None:
        self.handoffs_sent += count

    def reset_metrics(self) -> None:
        self.status = AgentStatus.IDLE
        self.events_processed = 0
        self.handoffs_sent = 0
        self.handoffs_received = 0
        self.last_decision = "Initialized"
        self.last_rationale = "Ready for execution."
        self.current_run_id = ""

    def get_status_dossier(self) -> dict:
        return {
            "Agent ID": self.agent_id,
            "Name": self.name,
            "Role": self.role_description,
            "Status": self.status.value,
            "Last Active": self.last_active.strftime("%H:%M:%S") if self.last_active else "Never",
            "Events Processed": self.events_processed,
            "Handoffs Sent": self.handoffs_sent,
            "Handoffs Received": self.handoffs_received,
            "Last Decision": self.last_decision,
            "Rationale": self.last_rationale,
            "Boundaries": self.purpose_and_boundaries,
        }
