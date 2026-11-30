"""
SENTINEL – Security Scoring Engine
Deterministic, transparent, rule-based risk evaluation module.

METHODOLOGY DISCLOSURE:
All risk evaluations are computed by documented deterministic security rules.
This engine does NOT use generative AI, neural networks, or black-box heuristics.
Every rule contributes an explicit point weight (clamped between 0 and 100),
records structured evidence, and maps conceptually to the MITRE ATT&CK framework.
"""

from dataclasses import dataclass
from typing import Dict, List, Optional, Tuple

from simulation.company_data import AssetClassification
from simulation.event_model import (
    ActionType,
    Decision,
    RiskLevel,
    SimulationEvent,
)


@dataclass(frozen=True)
class SecurityRuleDefinition:
    rule_id: str
    name: str
    points: int
    severity: RiskLevel
    description: str
    mitre_tactic: str
    mitre_technique: str
    rationale: str


# ═════════════════════════════════════════════════════════════════════
#  DETERMINISTIC SECURITY RULE REGISTRY
# ═════════════════════════════════════════════════════════════════════

RULES_CATALOG: Dict[str, SecurityRuleDefinition] = {
    "RULE-AUTH-01": SecurityRuleDefinition(
        rule_id="RULE-AUTH-01",
        name="RBAC Permission Breach",
        points=40,
        severity=RiskLevel.HIGH,
        description="Actor attempted access to an asset outside their authorized department or clearance tier.",
        mitre_tactic="Initial Access / Privilege Escalation",
        mitre_technique="T1078 (Valid Accounts)",
        rationale="Role-Based Access Control is the primary authorization boundary. Unauthorized requests indicate credential abuse or lateral traversal.",
    ),
    "RULE-SENS-01": SecurityRuleDefinition(
        rule_id="RULE-SENS-01",
        name="Top-Secret Asset Target",
        points=20,
        severity=RiskLevel.HIGH,
        description="Target asset carries Top-Secret classification (Board minutes, salary databases, litigations).",
        mitre_tactic="Collection",
        mitre_technique="T1530 (Data from Cloud Storage)",
        rationale="Critical corporate assets represent high-impact targets for corporate espionage or sabotage.",
    ),
    "RULE-SENS-02": SecurityRuleDefinition(
        rule_id="RULE-SENS-02",
        name="Restricted Asset Target",
        points=10,
        severity=RiskLevel.MEDIUM,
        description="Target asset carries Restricted classification (Financial projections, architecture blueprints).",
        mitre_tactic="Collection",
        mitre_technique="T1530 (Data from Cloud Storage)",
        rationale="Restricted materials warrant heightened scrutiny due to proprietary business sensitivity.",
    ),
    "RULE-VOL-01": SecurityRuleDefinition(
        rule_id="RULE-VOL-01",
        name="Bulk Document Export / Staging",
        points=25,
        severity=RiskLevel.HIGH,
        description="Action represents bulk download, mass export, or archive creation.",
        mitre_tactic="Collection / Staging",
        mitre_technique="T1530 (Data from Cloud Storage)",
        rationale="Insiders rarely require bulk exports in routine workflows; frequently precedes exfiltration.",
    ),
    "RULE-DESTR-01": SecurityRuleDefinition(
        rule_id="RULE-DESTR-01",
        name="Document Deletion",
        points=15,
        severity=RiskLevel.MEDIUM,
        description="Action attempts unauthorized document deletion or purge.",
        mitre_tactic="Impact",
        mitre_technique="T1485 (Data Destruction)",
        rationale="Unplanned deletion of business records presents immediate data integrity or sabotage risks.",
    ),
    "RULE-TRUST-01": SecurityRuleDefinition(
        rule_id="RULE-TRUST-01",
        name="Contractor Sensitive Access",
        points=20,
        severity=RiskLevel.HIGH,
        description="External contractor account accessing Confidential, Restricted, or Top-Secret assets.",
        mitre_tactic="Initial Access",
        mitre_technique="T1078.004 (Valid Accounts: Cloud/Contractor Accounts)",
        rationale="Third-party vendor accounts are high-risk insider vectors under the principle of Least Privilege.",
    ),
    "RULE-TIME-01": SecurityRuleDefinition(
        rule_id="RULE-TIME-01",
        name="Off-Hours Temporal Anomaly",
        points=10,
        severity=RiskLevel.LOW,
        description="Activity executed outside standard business window (09:00 to 18:00).",
        mitre_tactic="Execution",
        mitre_technique="T1078 (Valid Accounts)",
        rationale="Contextual anomaly flag; by design, low weight so permitted overtime is never auto-blocked.",
    ),
    "RULE-BEHAV-01": SecurityRuleDefinition(
        rule_id="RULE-BEHAV-01",
        name="Repeated Failure Threshold (>=3)",
        points=15,
        severity=RiskLevel.MEDIUM,
        description="Actor has accumulated 3 or more consecutive failed access attempts.",
        mitre_tactic="Credential Access",
        mitre_technique="T1110 (Brute Force)",
        rationale="Persistent authorization failures indicate automated probing or repeated boundary testing.",
    ),
    "RULE-SCOPE-01": SecurityRuleDefinition(
        rule_id="RULE-SCOPE-01",
        name="Cross-Department Asset Access",
        points=10,
        severity=RiskLevel.LOW,
        description="Permitted access crossing departmental boundary (e.g. Engineer viewing Operations).",
        mitre_tactic="Discovery",
        mitre_technique="T1083 (File and Directory Discovery)",
        rationale="Monitors lateral movement patterns even when permitted by secondary clearance.",
    ),
    "RULE-EXFIL-01": SecurityRuleDefinition(
        rule_id="RULE-EXFIL-01",
        name="Outbound Network Data Transfer",
        points=20,
        severity=RiskLevel.HIGH,
        description="Action attempts remote network transmission of internal documents.",
        mitre_tactic="Exfiltration",
        mitre_technique="T1048 (Exfiltration Over Alternative Protocol)",
        rationale="Direct exfiltration vector bypassing standard internal document repository perimeters.",
    ),
    "RULE-LEAK-01": SecurityRuleDefinition(
        rule_id="RULE-LEAK-01",
        name="Hardcopy Print of Sensitive Document",
        points=10,
        severity=RiskLevel.LOW,
        description="Physical print spooling of Restricted or Top-Secret records.",
        mitre_tactic="Collection",
        mitre_technique="T1052 (Exfiltration Over Physical Medium)",
        rationale="Physical prints circumvent electronic Data Loss Prevention (DLP) telemetry trails.",
    ),
    "RULE-RECON-01": SecurityRuleDefinition(
        rule_id="RULE-RECON-01",
        name="Directory Enumeration / Permission Scan",
        points=15,
        severity=RiskLevel.MEDIUM,
        description="Broad scan of network directories, file shares, or permission ACLs.",
        mitre_tactic="Discovery",
        mitre_technique="T1083 (File and Directory Discovery)",
        rationale="Systematic scanning indicates internal reconnaissance prior to staging or lateral movement.",
    ),
    "RULE-CORR-01": SecurityRuleDefinition(
        rule_id="RULE-CORR-01",
        name="Multi-Stage Killchain Correlation",
        points=15,
        severity=RiskLevel.HIGH,
        description="Correlation engine detected multi-stage sequence (Reconnaissance + Staging + Exfiltration).",
        mitre_tactic="Multiple",
        mitre_technique="T1078, T1530, T1048",
        rationale="Combined low/medium signals in sequence elevate risk to coordinated attack pattern.",
    ),
}

# Rule weight shortcuts for backward compatibility
RULE_PERMISSION_VIOLATION = RULES_CATALOG["RULE-AUTH-01"].points
RULE_TOP_SECRET_ACCESS = RULES_CATALOG["RULE-SENS-01"].points
RULE_RESTRICTED_ACCESS = RULES_CATALOG["RULE-SENS-02"].points
RULE_BULK_COPY = RULES_CATALOG["RULE-VOL-01"].points
RULE_DELETE_ACTION = RULES_CATALOG["RULE-DESTR-01"].points
RULE_CONTRACTOR_SENSITIVE = RULES_CATALOG["RULE-TRUST-01"].points
RULE_AFTER_HOURS = RULES_CATALOG["RULE-TIME-01"].points
RULE_REPEATED_FAILURES = RULES_CATALOG["RULE-BEHAV-01"].points
RULE_CROSS_DEPARTMENT = RULES_CATALOG["RULE-SCOPE-01"].points
RULE_DATA_TRANSFER = RULES_CATALOG["RULE-EXFIL-01"].points
RULE_PRINT_SENSITIVE = RULES_CATALOG["RULE-LEAK-01"].points
RULE_SCAN_DIRECTORY = RULES_CATALOG["RULE-RECON-01"].points

# Scoring thresholds
THRESHOLD_CRITICAL = 75
THRESHOLD_HIGH = 50
THRESHOLD_MEDIUM = 25

BUSINESS_HOUR_START = 9
BUSINESS_HOUR_END = 18


def _classification_label(cls: str) -> AssetClassification:
    mapping = {
        "Public": AssetClassification.PUBLIC,
        "Confidential": AssetClassification.CONFIDENTIAL,
        "Restricted": AssetClassification.RESTRICTED,
        "Top Secret": AssetClassification.TOP_SECRET,
    }
    return mapping.get(cls, AssetClassification.PUBLIC)


def calculate_risk(
    event: SimulationEvent,
    is_multi_stage_chain: bool = False,
) -> SimulationEvent:
    """
    Apply all scoring rules to the event and return the updated event with:
    - risk_score (0–100, clamped)
    - risk_level (Low / Medium / High / Critical)
    - decision (Allowed / Flagged / Blocked)
    - reasons (list of human-readable rule explanations)
    - matched_rule_ids (list of rule codes for auditability)
    - mitre_techniques & mitre_tactics (conceptual mappings)
    """
    score = 0
    reasons: List[str] = []
    matched_rules: List[str] = []
    tactics: List[str] = []
    techniques: List[str] = []

    def _trigger(rule_code: str, custom_text: Optional[str] = None) -> None:
        nonlocal score
        r = RULES_CATALOG[rule_code]
        score += r.points
        matched_rules.append(r.rule_id)
        if r.mitre_tactic and r.mitre_tactic not in tactics:
            tactics.append(r.mitre_tactic)
        if r.mitre_technique and r.mitre_technique not in techniques:
            techniques.append(r.mitre_technique)
        if custom_text:
            reasons.append(custom_text)
        else:
            reasons.append(f"[{r.rule_id}] {r.name} (+{r.points} pts): {r.description}")

    # ── Rule 1: Permission violation ─────────────────────────────────────────
    if not event.is_permitted:
        _trigger(
            "RULE-AUTH-01",
            f"[Rule-Permission] Actor '{event.actor_name}' does not have permission "
            f"to access '{event.asset_name}' (+{RULE_PERMISSION_VIOLATION} pts)."
        )

    # ── Rule 2: Asset sensitivity ─────────────────────────────────────────────
    asset_cls = _classification_label(event.asset_classification)
    if asset_cls == AssetClassification.TOP_SECRET:
        _trigger(
            "RULE-SENS-01",
            f"[Rule-Classification] Asset is classified Top Secret "
            f"(+{RULE_TOP_SECRET_ACCESS} pts)."
        )
    elif asset_cls == AssetClassification.RESTRICTED:
        _trigger(
            "RULE-SENS-02",
            f"[Rule-Classification] Asset is classified Restricted "
            f"(+{RULE_RESTRICTED_ACCESS} pts)."
        )

    # ── Rule 3: Bulk copy / export ────────────────────────────────────────────
    if event.action == ActionType.BULK_COPY:
        _trigger(
            "RULE-VOL-01",
            f"[Rule-BulkCopy] Bulk copy/export action detected – potential data staging "
            f"(+{RULE_BULK_COPY} pts)."
        )

    # ── Rule 4: Delete action ─────────────────────────────────────────────────
    if event.action == ActionType.DELETE:
        _trigger(
            "RULE-DESTR-01",
            f"[Rule-Delete] Document deletion action detected "
            f"(+{RULE_DELETE_ACTION} pts)."
        )

    # ── Rule 5: Contractor accessing sensitive assets ─────────────────────────
    if event.is_contractor and asset_cls in (
        AssetClassification.CONFIDENTIAL,
        AssetClassification.RESTRICTED,
        AssetClassification.TOP_SECRET,
    ):
        _trigger(
            "RULE-TRUST-01",
            f"[Rule-Contractor] Contractor account accessing {asset_cls.value} asset "
            f"(+{RULE_CONTRACTOR_SENSITIVE} pts)."
        )

    # ── Rule 6: After-hours access ────────────────────────────────────────────
    if event.is_after_hours:
        _trigger(
            "RULE-TIME-01",
            f"[Rule-AfterHours] Action at hour {event.hour_of_day:02d}:00, "
            f"outside business hours ({BUSINESS_HOUR_START}–{BUSINESS_HOUR_END}) "
            f"(+{RULE_AFTER_HOURS} pts)."
        )

    # ── Rule 7: Repeated failed attempts ──────────────────────────────────────
    if event.failed_attempt_count >= 3:
        _trigger(
            "RULE-BEHAV-01",
            f"[Rule-RepeatedFailure] {event.failed_attempt_count} failed access attempts "
            f"recorded for this actor (+{RULE_REPEATED_FAILURES} pts)."
        )

    # ── Rule 8: Cross-department access (permitted but outside own dept) ───────
    if event.is_permitted and event.actor_dept != event.asset_dept:
        _trigger(
            "RULE-SCOPE-01",
            f"[Rule-CrossDept] Actor from '{event.actor_dept}' accessing "
            f"'{event.asset_dept}' asset – cross-department access "
            f"(+{RULE_CROSS_DEPARTMENT} pts)."
        )

    # ── Rule 9: Data transfer ─────────────────────────────────────────────────
    if event.action == ActionType.TRANSFER:
        _trigger(
            "RULE-EXFIL-01",
            f"[Rule-DataTransfer] Data transfer action detected – exfiltration risk "
            f"(+{RULE_DATA_TRANSFER} pts)."
        )

    # ── Rule 10: Print sensitive document ────────────────────────────────────
    if event.action == ActionType.PRINT and asset_cls in (
        AssetClassification.RESTRICTED,
        AssetClassification.TOP_SECRET,
    ):
        _trigger(
            "RULE-LEAK-01",
            f"[Rule-PrintSensitive] Printing a {asset_cls.value} document "
            f"(+{RULE_PRINT_SENSITIVE} pts)."
        )

    # ── Rule 11: Directory/permission scan ────────────────────────────────────
    if event.action == ActionType.SCAN:
        _trigger(
            "RULE-RECON-01",
            f"[Rule-DirScan] Directory/permission scan detected – possible reconnaissance "
            f"(+{RULE_SCAN_DIRECTORY} pts)."
        )

    # ── Rule 12: Multi-stage sequence correlation bonus ──────────────────────
    if is_multi_stage_chain:
        _trigger(
            "RULE-CORR-01",
            f"[Rule-Correlation] Multi-stage attack chain correlation bonus applied "
            f"(+{RULES_CATALOG['RULE-CORR-01'].points} pts)."
        )

    # ── Clamp score to 0–100 ─────────────────────────────────────────────────
    score = min(score, 100)
    event.risk_score = score

    # ── Assign risk level ─────────────────────────────────────────────────────
    if score >= THRESHOLD_CRITICAL:
        event.risk_level = RiskLevel.CRITICAL
    elif score >= THRESHOLD_HIGH:
        event.risk_level = RiskLevel.HIGH
    elif score >= THRESHOLD_MEDIUM:
        event.risk_level = RiskLevel.MEDIUM
    else:
        event.risk_level = RiskLevel.LOW

    # ── Assign decision ───────────────────────────────────────────────────────
    if score >= THRESHOLD_HIGH:
        event.decision = Decision.BLOCKED
    elif score >= THRESHOLD_MEDIUM:
        event.decision = Decision.FLAGGED
    else:
        event.decision = Decision.ALLOWED

    # ── Add clean reason if no violations ───────────────────────────────────
    if not reasons:
        reasons.append(
            "[Rule-Clean] No policy violations detected. Access within authorized role parameters."
        )

    event.reasons = reasons
    event.matched_rule_ids = matched_rules
    event.mitre_tactics = tactics
    event.mitre_techniques = techniques

    # Populate structured evidence dictionary (preserving upstream scenario context)
    event.evidence.update({
        "score": score,
        "is_permitted": event.is_permitted,
        "matched_rules_count": len(matched_rules),
        "target_classification": event.asset_classification,
        "failed_attempts": event.failed_attempt_count,
        "is_after_hours": event.is_after_hours,
        "is_contractor": event.is_contractor,
    })

    return event


def risk_level_from_score(score: int) -> RiskLevel:
    if score >= THRESHOLD_CRITICAL:
        return RiskLevel.CRITICAL
    if score >= THRESHOLD_HIGH:
        return RiskLevel.HIGH
    if score >= THRESHOLD_MEDIUM:
        return RiskLevel.MEDIUM
    return RiskLevel.LOW
