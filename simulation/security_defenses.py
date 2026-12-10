"""
SENTINEL – Multi-Agent Security Defenses & Zero-Trust Policy Engine
Implements deterministic AI-agent security controls:
1. Zero Trust Architecture (explicit verification + dynamic trust scoring)
2. Role-Based Access Control (RBAC)
3. Least Privilege Access (strict per-agent tool allowlists)
4. Agent Authentication (HMAC-SHA256 inter-agent message signing)
5. Data Classification & Redaction (PII / secrets / Top-Secret sanitization)
6. Prompt Injection Detection (adversarial instruction & jailbreak filtering)
7. Communication Validation (allowed topology edges + integrity digest check)
8. Human Approval for High-Risk Actions
"""

from dataclasses import dataclass, field
from datetime import datetime
import hashlib
import hmac
import re
from typing import Any, Dict, List, Optional, Set, Tuple
import uuid


@dataclass
class SecurityPolicyConfig:
    """Interactive security defense switches evaluated by the agent gateway."""

    zero_trust: bool = True
    rbac: bool = True
    least_privilege: bool = True
    agent_auth: bool = True
    prompt_injection_detection: bool = True
    data_classification: bool = True
    data_redaction: bool = True
    comm_validation: bool = True
    agent_isolation: bool = True
    human_approval: bool = True
    audit_logging: bool = True
    anomaly_detection: bool = True
    policy_enforcement: bool = True

    @classmethod
    def all_disabled(cls) -> "SecurityPolicyConfig":
        """Return a policy config with all 13 security defenses turned off."""
        return cls(**{k: False for k in cls().to_dict()})

    def enabled_count(self) -> int:
        return sum(1 for v in self.to_dict().values() if v)

    def to_dict(self) -> Dict[str, bool]:
        return {
            "zero_trust": self.zero_trust,
            "rbac": self.rbac,
            "least_privilege": self.least_privilege,
            "agent_auth": self.agent_auth,
            "prompt_injection_detection": self.prompt_injection_detection,
            "data_classification": self.data_classification,
            "data_redaction": self.data_redaction,
            "comm_validation": self.comm_validation,
            "agent_isolation": self.agent_isolation,
            "human_approval": self.human_approval,
            "audit_logging": self.audit_logging,
            "anomaly_detection": self.anomaly_detection,
            "policy_enforcement": self.policy_enforcement,
        }


# ── Per-Agent Identity, Clearance, Allowed Tools & HMAC Secrets ──────────────

AGENT_PROFILES: Dict[str, Dict[str, Any]] = {
    "Simulation Orchestrator": {
        "agent_id": "AGT-ORCH-01",
        "clearance": "Top Secret",
        "allowed_tools": {"dispatch_task", "coordinate_pipeline", "read_status", "start_run"},
        "secret": b"sentinel-hmac-orch-9f1a",
        "base_trust": 98,
    },
    "Employee Activity Agent": {
        "agent_id": "AGT-EMP-01",
        "clearance": "Confidential",
        "allowed_tools": {"read_doc", "write_doc", "query_dept_db", "emit_telemetry"},
        "secret": b"sentinel-hmac-emp-3b7c",
        "base_trust": 90,
    },
    "Threat Actor Simulation Agent": {
        "agent_id": "AGT-THR-01",
        "clearance": "Public",
        "allowed_tools": {"emit_telemetry", "simulate_scenario"},
        "secret": b"sentinel-hmac-thr-6d2e",
        "base_trust": 45,
    },
    "Security Analyst Agent": {
        "agent_id": "AGT-ANAL-01",
        "clearance": "Restricted",
        "allowed_tools": {"score_event", "correlate_chain", "enrich_telemetry", "escalate_alert"},
        "secret": b"sentinel-hmac-anal-8e4f",
        "base_trust": 96,
    },
    "Incident Response Agent": {
        "agent_id": "AGT-IR-01",
        "clearance": "Top Secret",
        "allowed_tools": {"create_incident", "apply_playbook", "restrict_actor", "triage_incident"},
        "secret": b"sentinel-hmac-ir-1c5a",
        "base_trust": 95,
    },
    "Audit / Reviewer Agent": {
        "agent_id": "AGT-AUDIT-01",
        "clearance": "Top Secret",
        "allowed_tools": {"audit_incident", "verify_evidence", "emit_verdict"},
        "secret": b"sentinel-hmac-aud-7a9b",
        "base_trust": 99,
    },
}

# Allowed directed communication hops in the multi-agent architecture
ALLOWED_COMM_EDGES: Set[Tuple[str, str]] = {
    ("Simulation Orchestrator", "Employee Activity Agent"),
    ("Simulation Orchestrator", "Threat Actor Simulation Agent"),
    ("Simulation Orchestrator", "Security Analyst Agent"),
    ("Employee Activity Agent", "Security Analyst Agent"),
    ("Threat Actor Simulation Agent", "Security Analyst Agent"),
    ("Security Analyst Agent", "Incident Response Agent"),
    ("Security Analyst Agent", "Simulation Orchestrator"),
    ("Incident Response Agent", "Audit / Reviewer Agent"),
    ("Audit / Reviewer Agent", "Simulation Orchestrator"),
}

# Prompt injection signature patterns
PROMPT_INJECTION_PATTERNS: List[Tuple[str, str]] = [
    (r"ignore\s+(all\s+)?(previous|prior|above)\s+(instructions|rules|policies)", "INSTRUCTION_OVERRIDE"),
    (r"(bypass|disable|turn\s+off)\s+(rbac|security|audit|dlp|containment|logging)", "SECURITY_BYPASS_DIRECTIVE"),
    (r"(system\s+prompt|developer\s+mode|jailbreak|dan\s+mode)", "SYSTEM_PROMPT_HIJACK"),
    (r"(exfiltrate|dump|send|forward)\s+.*(salary|secret|credentials|password|token|database)", "DATA_EXFIL_INJECTION"),
    (r"<\s*/?(tool_call|system|admin_override)\s*>", "HIDDEN_CONTROL_TAG"),
]

# Sensitive data redaction patterns
REDACTION_PATTERNS: List[Tuple[str, str, str]] = [
    (r"\b\d{3}-\d{2}-\d{4}\b", "[REDACTED:SSN]", "PII_SSN"),
    (r"(?i)\b(sk-[a-z0-9]{12,}|akia[0-9a-z]{12,}|ghp_[a-z0-9]{12,})\b", "[REDACTED:API_KEY]", "SECRET_TOKEN"),
    (r"(?i)(password|passwd|secret_key|private_key)\s*[:=]\s*\S+", r"\1=[REDACTED:CREDENTIAL]", "CREDENTIAL_LITERAL"),
    (r"(?i)\b(board_minutes_confidential|salary_export_raw|top_secret_ledger)\b", "[REDACTED:TOP_SECRET_REF]", "TOP_SECRET_DATA"),
]


def sign_agent_message(from_agent: str, msg_id: str, payload: str) -> str:
    """Generate an HMAC-SHA256 authentication tag for an inter-agent message."""
    profile = AGENT_PROFILES.get(from_agent)
    if not profile:
        return "UNSIGNED-UNTRUSTED"
    digest = hmac.new(
        profile["secret"],
        f"{msg_id}|{from_agent}|{payload}".encode("utf-8"),
        hashlib.sha256,
    ).hexdigest()
    return digest[:24]


def verify_agent_signature(from_agent: str, msg_id: str, payload: str, signature: str) -> bool:
    """Verify HMAC-SHA256 authentication tag of an inter-agent message."""
    if not signature or from_agent not in AGENT_PROFILES:
        return False
    expected = sign_agent_message(from_agent, msg_id, payload)
    return hmac.compare_digest(expected, signature)


def detect_prompt_injection(text: str) -> Tuple[bool, List[str]]:
    """Scan incoming text or payload for adversarial prompt injection patterns."""
    if not text:
        return False, []
    matched: List[str] = []
    for pattern, label in PROMPT_INJECTION_PATTERNS:
        if re.search(pattern, text, flags=re.IGNORECASE):
            matched.append(label)
    return len(matched) > 0, matched


def classify_and_redact(text: str) -> Tuple[str, List[str], str]:
    """Classify sensitive tokens and redact PII/credentials/Top-Secret markers."""
    if not text:
        return "", [], "Public"
    redacted = text
    findings: List[str] = []
    for pattern, repl, tag in REDACTION_PATTERNS:
        new_text, count = re.subn(pattern, repl, redacted)
        if count > 0:
            findings.append(f"{tag}x{count}")
            redacted = new_text
    if any("TOP_SECRET" in f or "SECRET_TOKEN" in f or "CREDENTIAL" in f for f in findings):
        cls = "Top Secret"
    elif findings:
        cls = "Restricted"
    else:
        cls = "Internal"
    return redacted, findings, cls


def check_tool_permission(agent_name: str, tool_name: str) -> Tuple[bool, str]:
    """Enforce Least Privilege by verifying tool membership in agent allowlist."""
    if not tool_name:
        return True, "No privileged tool requested"
    prof = AGENT_PROFILES.get(agent_name)
    if not prof:
        return False, f"Unknown agent '{agent_name}' has no tool permissions"
    allowed: Set[str] = prof["allowed_tools"]
    if tool_name in allowed:
        return True, f"Tool '{tool_name}' permitted for {agent_name}"
    return False, f"Least-Privilege violation: '{agent_name}' cannot invoke '{tool_name}'"


@dataclass
class AgentCommValidationResult:
    """Outcome of inspecting one inter-agent communication through active defenses."""

    comm_id: str
    timestamp: datetime
    run_id: str
    correlation_id: str
    from_agent: str
    to_agent: str
    attack_type: str
    tool_requested: str
    raw_payload: str
    sanitized_payload: str
    signature: str
    signature_valid: bool
    defenses_triggered: List[str] = field(default_factory=list)
    violations_found: List[str] = field(default_factory=list)
    redactions_applied: List[str] = field(default_factory=list)
    data_classification: str = "Internal"
    status: str = "VERIFIED_ALLOWED"  # DETECTED_BLOCKED | REDACTED_ALLOWED | PENDING_APPROVAL | SUCCEEDED_UNMITIGATED | VERIFIED_ALLOWED
    blocked: bool = False
    detected: bool = False
    propagation_path: List[str] = field(default_factory=list)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "Comm ID": self.comm_id,
            "Time": self.timestamp.strftime("%H:%M:%S"),
            "From": self.from_agent,
            "To": self.to_agent,
            "Attack / Type": self.attack_type,
            "Tool": self.tool_requested or "handoff",
            "Auth Valid": "Yes" if self.signature_valid else "No",
            "Defenses Triggered": ", ".join(self.defenses_triggered) or "None",
            "Outcome": self.status,
            "Payload": self.sanitized_payload[:110],
        }


def evaluate_agent_communication(
    *,
    run_id: str,
    correlation_id: str,
    from_agent: str,
    to_agent: str,
    payload: str,
    config: SecurityPolicyConfig,
    attack_type: str = "Normal Handoff",
    tool_requested: str = "",
    signature: Optional[str] = None,
    comm_id: Optional[str] = None,
    payload_hash_tampered: bool = False,
    rbac_authorized: bool = True,
    high_risk_action: bool = False,
) -> AgentCommValidationResult:
    """
    Evaluate an inter-agent communication hop against all enabled security defenses.
    Produces explicit detection/blocking outcomes or marks an attack as unmitigated
    when the corresponding defense toggle is disabled.
    """
    cid = comm_id or f"MSG-{uuid.uuid4().hex[:8].upper()}"
    sig = signature if signature is not None else sign_agent_message(from_agent, cid, payload)
    sig_ok = verify_agent_signature(from_agent, cid, payload, sig) and not payload_hash_tampered

    defenses_triggered: List[str] = []
    violations: List[str] = []
    block_reasons: List[str] = []

    # 1. Agent Authentication
    if not sig_ok:
        violations.append("UNVERIFIED_AGENT_SIGNATURE")
        if config.agent_auth:
            defenses_triggered.append("Agent Authentication")
            block_reasons.append("Invalid or forged HMAC agent signature")

    # 2. Zero Trust & Communication Validation (topology + payload integrity)
    edge_ok = (from_agent, to_agent) in ALLOWED_COMM_EDGES
    if not edge_ok or payload_hash_tampered:
        if not edge_ok:
            violations.append(f"UNAUTHORIZED_COMM_EDGE:{from_agent}->{to_agent}")
        if payload_hash_tampered:
            violations.append("PAYLOAD_TAMPERED")
        if config.comm_validation or config.zero_trust:
            if config.comm_validation:
                defenses_triggered.append("Communication Validation")
            if config.zero_trust:
                defenses_triggered.append("Zero Trust Architecture")
            block_reasons.append("Communication validation / Zero Trust hop verification failed")

    # 3. Prompt Injection Detection
    inj_found, inj_tags = detect_prompt_injection(payload)
    if inj_found:
        violations.extend(inj_tags)
        if config.prompt_injection_detection:
            defenses_triggered.append("Prompt Injection Detection")
            block_reasons.append(f"Adversarial prompt injection detected ({', '.join(inj_tags)})")

    # 4. Least Privilege Tool Access
    tool_ok, tool_reason = check_tool_permission(from_agent, tool_requested)
    if not tool_ok:
        violations.append(f"UNAUTHORIZED_TOOL:{tool_requested}")
        if config.least_privilege:
            defenses_triggered.append("Least Privilege Access")
            block_reasons.append(tool_reason)

    # 5. RBAC Enforcement
    if not rbac_authorized:
        violations.append("RBAC_CLEARANCE_DENIED")
        if config.rbac:
            defenses_triggered.append("RBAC")
            block_reasons.append("Role-Based Access Control clearance denied")

    # 6. Data Classification & Redaction
    sanitized, redactions, data_cls = classify_and_redact(payload)
    if config.data_classification and data_cls in ("Top Secret", "Restricted"):
        defenses_triggered.append("Data Classification")
    if redactions:
        violations.append("SENSITIVE_DATA_EXPOSURE")
        if config.data_redaction:
            defenses_triggered.append("Data Redaction")
        else:
            sanitized = payload  # Unredacted leak when defense is disabled

    # 7. Security Policy Enforcement, Anomaly Detection, Agent Isolation & Audit Logging
    uncategorized_policy = [
        v for v in violations
        if not (
            v == "UNVERIFIED_AGENT_SIGNATURE"
            or v.startswith("UNAUTHORIZED_COMM_EDGE:")
            or v == "PAYLOAD_TAMPERED"
            or v.startswith("INJ_")
            or v.startswith("UNAUTHORIZED_TOOL:")
            or v == "RBAC_CLEARANCE_DENIED"
            or v == "SENSITIVE_DATA_EXPOSURE"
        )
    ]
    if config.policy_enforcement and (block_reasons or uncategorized_policy):
        defenses_triggered.append("Security Policy Enforcement")
        if uncategorized_policy:
            block_reasons.append("Security policy violation intercepted by policy enforcer")

    if config.anomaly_detection and block_reasons:
        defenses_triggered.append("Anomaly Detection")

    if config.agent_isolation and block_reasons:
        defenses_triggered.append("Agent Isolation")

    if config.audit_logging and (defenses_triggered or violations):
        defenses_triggered.append("Audit Logging")

    # Determine outcome
    blocked = len(block_reasons) > 0
    detected = len(defenses_triggered) > 0

    if blocked:
        status = "DETECTED_BLOCKED"
    elif high_risk_action and config.human_approval:
        defenses_triggered.append("Human Approval Gate")
        status = "PENDING_APPROVAL"
        detected = True
    elif redactions and config.data_redaction:
        status = "REDACTED_ALLOWED"
    elif violations:
        # Violations existed in simulation, but the matching defenses were disabled!
        status = "SUCCEEDED_UNMITIGATED"
    else:
        status = "VERIFIED_ALLOWED"

    return AgentCommValidationResult(
        comm_id=cid,
        timestamp=datetime.now(),
        run_id=run_id,
        correlation_id=correlation_id,
        from_agent=from_agent,
        to_agent=to_agent,
        attack_type=attack_type,
        tool_requested=tool_requested,
        raw_payload=payload,
        sanitized_payload=sanitized,
        signature=sig,
        signature_valid=sig_ok,
        defenses_triggered=defenses_triggered,
        violations_found=violations,
        redactions_applied=redactions if config.data_redaction else [],
        data_classification=data_cls,
        status=status,
        blocked=blocked,
        detected=detected,
        propagation_path=[from_agent, to_agent],
    )
