"""
SENTINEL Simulation – Event & Evidence Model
Defines the SimulationEvent dataclass, Incident schema, Handoff contracts,
and associated enums shared across all cooperating agents.
"""

from dataclasses import dataclass, field
from datetime import datetime
from enum import Enum
from typing import Any, Dict, List, Optional
import uuid


class ActionType(Enum):
    READ = "Read Document"
    WRITE = "Write/Edit Document"
    COPY = "Copy/Export Document"
    BULK_COPY = "Bulk Copy/Export"
    DELETE = "Delete Document"
    ACCESS_ATTEMPT = "Access Attempt"
    LOGIN = "System Login"
    LOGOUT = "System Logout"
    TRANSFER = "Data Transfer"
    PRINT = "Print Document"
    QUERY = "Database Query"
    SCAN = "Directory Scan"
    PERMISSION_REQUEST = "Permission Request"
    STAGING = "Local Data Staging"


class RiskLevel(Enum):
    LOW = "Low"
    MEDIUM = "Medium"
    HIGH = "High"
    CRITICAL = "Critical"


class Decision(Enum):
    ALLOWED = "Allowed"
    FLAGGED = "Flagged for Review"
    BLOCKED = "Blocked (Simulated)"
    INVESTIGATING = "Under Investigation"


class AgentType(Enum):
    ORCHESTRATOR = "Simulation Orchestrator"
    EMPLOYEE = "Employee Agent"
    INSIDER_THREAT = "Threat Actor Simulation Agent"
    SECURITY_ANALYST = "Security Analyst Agent"
    INCIDENT_RESPONSE = "Incident Response Agent"
    AUDIT_REVIEWER = "Audit / Reviewer Agent"


class ContainmentStatus(Enum):
    PENDING_APPROVAL = "Pending Approval"
    CONTAINED_SIMULATED = "Contained (Simulated)"
    FLAGGED_MONITORED = "Flagged & Monitored"
    DISMISSED_BENIGN = "Dismissed as Benign"
    REJECTED_OPERATOR = "Rejected by Operator"


@dataclass
class AgentHandoffRecord:
    """Observable record of a task/event handoff between agents."""
    handoff_id: str = field(default_factory=lambda: "HND-" + str(uuid.uuid4())[:8].upper())
    run_id: str = ""
    correlation_id: str = ""
    timestamp: datetime = field(default_factory=datetime.now)
    from_agent: str = ""
    to_agent: str = ""
    task_type: str = ""
    payload_count: int = 1
    summary: str = ""
    status: str = "COMPLETED"
    evidence_keys: List[str] = field(default_factory=list)

    def to_dict(self) -> dict:
        return {
            "Handoff ID": self.handoff_id,
            "Run ID": self.run_id,
            "Correlation ID": self.correlation_id,
            "Timestamp": self.timestamp.strftime("%Y-%m-%d %H:%M:%S"),
            "From Agent": self.from_agent,
            "To Agent": self.to_agent,
            "Task Type": self.task_type,
            "Payload Count": self.payload_count,
            "Summary": self.summary,
            "Status": self.status,
            "Evidence Keys": ", ".join(self.evidence_keys) if self.evidence_keys else "None",
        }


@dataclass
class SimulationEvent:
    """
    Standardized event schema with end-to-end correlation and evidence traceability.
    """
    event_id: str = field(default_factory=lambda: str(uuid.uuid4())[:8].upper())
    run_id: str = "RUN-001"
    correlation_id: str = field(default_factory=lambda: "CORR-" + str(uuid.uuid4())[:6].upper())
    timestamp: datetime = field(default_factory=datetime.now)
    
    # Actor Metadata
    actor_id: str = ""
    actor_name: str = ""
    actor_role: str = ""
    actor_dept: str = ""
    actor_profile_id: str = "PROF-LEG-01"
    is_contractor: bool = False
    
    # Action & Resource Target
    action: ActionType = ActionType.READ
    asset_id: str = ""
    asset_name: str = ""
    asset_classification: str = ""
    asset_dept: str = ""
    
    # Execution & Telemetry Source
    agent_source: AgentType = AgentType.EMPLOYEE
    scenario_tag: str = "normal"
    scenario_id: str = "SCN-01"
    
    # Security Scoring & Evaluation
    risk_score: int = 0
    risk_level: RiskLevel = RiskLevel.LOW
    decision: Decision = Decision.ALLOWED
    reasons: List[str] = field(default_factory=list)
    matched_rule_ids: List[str] = field(default_factory=list)
    
    # Access State & Context
    is_permitted: bool = True
    hour_of_day: int = field(default_factory=lambda: datetime.now().hour)
    is_after_hours: bool = False
    failed_attempt_count: int = 0
    
    # Evidence & MITRE Mapping
    evidence: Dict[str, Any] = field(default_factory=dict)
    mitre_tactics: List[str] = field(default_factory=list)
    mitre_techniques: List[str] = field(default_factory=list)

    # Realistic Network & Endpoint Telemetry
    source_ip: str = ""
    host_id: str = ""
    protocol: str = ""
    session_id: str = ""
    geo_zone: str = ""
    bytes_transferred_kb: float = 0.0
    auth_status: str = ""

    # Complex Algorithmic Analytics Telemetry
    z_score: float = 0.0
    ewma_risk: float = 0.0
    shannon_entropy: float = 0.0
    kl_divergence: float = 0.0
    bayesian_posterior: float = 0.0
    kill_chain_stage: str = "S0:Baseline"
    blast_radius_score: float = 0.0
    composite_anomaly_index: float = 0.0

    @property
    def resource_id(self) -> str:
        """Alias for asset_id to support standardized schema."""
        return self.asset_id

    @property
    def severity(self) -> RiskLevel:
        """Alias for risk_level."""
        return self.risk_level

    @property
    def result(self) -> str:
        """Alias for decision text."""
        return self.decision.value

    @property
    def actor_profile(self) -> str:
        """Alias for actor_profile_id."""
        return self.actor_profile_id

    def to_dict(self) -> dict:
        return {
            "Event ID": self.event_id,
            "Run ID": self.run_id,
            "Correlation ID": self.correlation_id,
            "Timestamp": self.timestamp.strftime("%Y-%m-%d %H:%M:%S"),
            "Actor": self.actor_name,
            "Role": self.actor_role,
            "Department": self.actor_dept,
            "Actor Profile": self.actor_profile_id,
            "Contractor": "Yes" if self.is_contractor else "No",
            "Action": self.action.value,
            "Asset": self.asset_name,
            "Classification": self.asset_classification,
            "Asset Dept": self.asset_dept,
            "Agent": self.agent_source.value,
            "Risk Score": self.risk_score,
            "Risk Level": self.risk_level.value,
            "Decision": self.decision.value,
            "Permitted": "Yes" if self.is_permitted else "No",
            "After Hours": "Yes" if self.is_after_hours else "No",
            "Scenario": self.scenario_tag,
            "Source IP": self.source_ip,
            "Host ID": self.host_id,
            "Protocol": self.protocol,
            "Payload KB": self.bytes_transferred_kb,
            "Bayesian Threat %": round(self.bayesian_posterior * 100, 1),
            "UEBA Z-Score": self.z_score,
            "Kill-Chain Stage": self.kill_chain_stage,
            "Blast Radius": self.blast_radius_score,
            "MITRE": ", ".join(self.mitre_techniques) if self.mitre_techniques else "None",
            "Matched Rules": "; ".join(self.matched_rule_ids) if self.matched_rule_ids else "None",
            "Reasons": "; ".join(self.reasons),
        }


@dataclass
class Incident:
    """
    Formal Incident Dossier created by Incident Response Agent and audited by Reviewer Agent.
    """
    incident_id: str = field(default_factory=lambda: "INC-" + str(uuid.uuid4())[:6].upper())
    run_id: str = "RUN-001"
    correlation_id: str = ""
    created_at: datetime = field(default_factory=datetime.now)
    triggering_event_id: str = ""
    actor_id: str = ""
    actor_name: str = ""
    actor_profile_id: str = ""
    severity: RiskLevel = RiskLevel.HIGH
    reasons: List[str] = field(default_factory=list)
    matched_rule_ids: List[str] = field(default_factory=list)
    evidence_summary: List[str] = field(default_factory=list)
    response_actions: List[str] = field(default_factory=list)
    containment_status: ContainmentStatus = ContainmentStatus.CONTAINED_SIMULATED
    status: str = "Open"
    summary: str = ""
    
    # State tracking & review audit
    before_state: Dict[str, Any] = field(default_factory=dict)
    after_state: Dict[str, Any] = field(default_factory=dict)
    audit_verdict: str = "VALIDATED_PROPORTIONAL"
    reviewer_notes: str = "Awaiting automated audit review"

    def to_dict(self) -> dict:
        return {
            "Incident ID": self.incident_id,
            "Run ID": self.run_id,
            "Correlation ID": self.correlation_id,
            "Created At": self.created_at.strftime("%Y-%m-%d %H:%M:%S"),
            "Triggered By": self.triggering_event_id,
            "Actor": self.actor_name,
            "Severity": self.severity.value if hasattr(self.severity, "value") else str(self.severity),
            "Status": self.status,
            "Containment": self.containment_status.value if hasattr(self.containment_status, "value") else str(self.containment_status),
            "Audit Verdict": self.audit_verdict,
            "Matched Rules": "; ".join(self.matched_rule_ids),
            "Reasons": "; ".join(self.reasons),
            "Response Actions": "; ".join(self.response_actions),
            "Reviewer Notes": self.reviewer_notes,
            "Summary": self.summary,
        }
