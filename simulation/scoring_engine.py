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
        points=45,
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
    "RULE-PRIV-01": SecurityRuleDefinition(
        rule_id="RULE-PRIV-01",
        name="Elevated Privilege Request",
        points=20,
        severity=RiskLevel.MEDIUM,
        description="Actor requested elevated role or cross-department access outside baseline duty.",
        mitre_tactic="Privilege Escalation",
        mitre_technique="T1548 (Abuse Elevation Control Mechanism)",
        rationale="Unsolicited privilege requests often precede lateral traversal or containment evasion.",
    ),
    "RULE-WRITE-01": SecurityRuleDefinition(
        rule_id="RULE-WRITE-01",
        name="Sensitive Configuration / Policy Write",
        points=20,
        severity=RiskLevel.MEDIUM,
        description="Modification attempt targeting security controls, policies, or production records.",
        mitre_tactic="Defense Evasion",
        mitre_technique="T1562 (Impair Defenses)",
        rationale="Direct writes to sensitive security or production targets carry high integrity risk.",
    ),
    "RULE-TAMPER-01": SecurityRuleDefinition(
        rule_id="RULE-TAMPER-01",
        name="Security Control / Audit Trail Tampering",
        points=40,
        severity=RiskLevel.CRITICAL,
        description="Attempt to alter security policy handbooks, audit logs, or defense configurations.",
        mitre_tactic="Defense Evasion",
        mitre_technique="T1070 (Indicator Removal)",
        rationale="Tampering with audit logs or security policy indicates active evasion of SOC visibility.",
    ),
    "RULE-CRED-01": SecurityRuleDefinition(
        rule_id="RULE-CRED-01",
        name="Credential Exposure / Secret Misuse",
        points=30,
        severity=RiskLevel.HIGH,
        description="Plaintext credentials exposed in shared documents or misused across environment tiers.",
        mitre_tactic="Credential Access",
        mitre_technique="T1552 (Unsecured Credentials)",
        rationale="Exposed production secrets create immediate account-takeover and lateral-movement risk.",
    ),
    "RULE-DLP-01": SecurityRuleDefinition(
        rule_id="RULE-DLP-01",
        name="External DLP Policy Violation",
        points=35,
        severity=RiskLevel.HIGH,
        description="Unauthorized transfer to personal email, external consultant, or unsanctioned cloud channel.",
        mitre_tactic="Exfiltration",
        mitre_technique="T1048 (Exfiltration Over Alternative Protocol)",
        rationale="Bypassing approved file-sharing governance exposes regulated financial and security data.",
    ),
    "RULE-RESTR-01": SecurityRuleDefinition(
        rule_id="RULE-RESTR-01",
        name="Containment Evasion by Restricted Actor",
        points=45,
        severity=RiskLevel.CRITICAL,
        description="Actor with active containment restriction attempted access or privilege restoration.",
        mitre_tactic="Defense Evasion",
        mitre_technique="T1562 (Impair Defenses)",
        rationale="Active evasion of incident containment requires immediate escalation and lockout.",
    ),
    "RULE-DEVICE-01": SecurityRuleDefinition(
        rule_id="RULE-DEVICE-01",
        name="Unmanaged / Shadow IT Device Access",
        points=25,
        severity=RiskLevel.MEDIUM,
        description="Confidential asset accessed from an unmanaged or personal BYOD endpoint.",
        mitre_tactic="Initial Access",
        mitre_technique="T1200 (Hardware Additions)",
        rationale="Unmanaged endpoints lack corporate EDR, DLP hooks, and disk encryption attestation.",
    ),
    "RULE-ORPHAN-01": SecurityRuleDefinition(
        rule_id="RULE-ORPHAN-01",
        name="Orphaned / Expired Account Activity",
        points=35,
        severity=RiskLevel.HIGH,
        description="Dormant or expired contractor credential authenticated past contract end date.",
        mitre_tactic="Initial Access",
        mitre_technique="T1078 (Valid Accounts)",
        rationale="Active sessions on de-provisioned identities indicate stale IAM controls or compromise.",
    ),
    "RULE-SHARED-01": SecurityRuleDefinition(
        rule_id="RULE-SHARED-01",
        name="Concurrent Shared Credential Usage",
        points=35,
        severity=RiskLevel.HIGH,
        description="Simultaneous logins detected from divergent network context windows.",
        mitre_tactic="Credential Access",
        mitre_technique="T1552 (Unsecured Credentials)",
        rationale="Credential sharing breaks non-repudiation and masks true operator attribution.",
    ),
    "RULE-CLASS-01": SecurityRuleDefinition(
        rule_id="RULE-CLASS-01",
        name="Unauthorized Classification Downgrade",
        points=35,
        severity=RiskLevel.HIGH,
        description="Attempt to downgrade an asset security classification tier without executive sign-off.",
        mitre_tactic="Defense Evasion",
        mitre_technique="T1562 (Impair Defenses)",
        rationale="Lowering asset classification can bypass DLP and Top-Secret alerting policies.",
    ),
    "RULE-ENV-01": SecurityRuleDefinition(
        rule_id="RULE-ENV-01",
        name="Production-to-Test Boundary Crossing",
        points=20,
        severity=RiskLevel.MEDIUM,
        description="Production credentials or sensitive records copied into non-production environment.",
        mitre_tactic="Credential Access",
        mitre_technique="T1552 (Unsecured Credentials)",
        rationale="Test environments have weaker isolation and broader developer visibility.",
    ),
    "RULE-BULK-01": SecurityRuleDefinition(
        rule_id="RULE-BULK-01",
        name="Termination-Period Mass Collection",
        points=35,
        severity=RiskLevel.HIGH,
        description="Large-scale repository export during notice/termination window.",
        mitre_tactic="Collection",
        mitre_technique="T1560 (Archive Collected Data)",
        rationale="Departing personnel copying source repositories represents acute IP theft risk.",
    ),
    "RULE-CONT-01": SecurityRuleDefinition(
        rule_id="RULE-CONT-01",
        name="Third-Party Contractor Policy Breach",
        points=20,
        severity=RiskLevel.HIGH,
        description="External vendor or contractor exceeded approved operational boundary.",
        mitre_tactic="Initial Access",
        mitre_technique="T1078.004 (Cloud/Contractor Accounts)",
        rationale="Contractor identities require strict scoping to contracted engagements.",
    ),
    "RULE-DES-01": SecurityRuleDefinition(
        rule_id="RULE-DES-01",
        name="Destructive Integrity Impact",
        points=20,
        severity=RiskLevel.HIGH,
        description="Unauthorized destruction or wipe of protected records.",
        mitre_tactic="Impact",
        mitre_technique="T1485 (Data Destruction)",
        rationale="Indicates sabotage or ransomware-style anti-forensic impact.",
    ),
    "RULE-FAIL-01": SecurityRuleDefinition(
        rule_id="RULE-FAIL-01",
        name="Authentication Failure Spike",
        points=15,
        severity=RiskLevel.MEDIUM,
        description="Repeated denied authentication or access probes.",
        mitre_tactic="Credential Access",
        mitre_technique="T1110 (Brute Force)",
        rationale="Suggests password guessing or automated access enumeration.",
    ),
    "RULE-FREQ-01": SecurityRuleDefinition(
        rule_id="RULE-FREQ-01",
        name="High-Frequency Automated Access",
        points=20,
        severity=RiskLevel.MEDIUM,
        description="Abnormally rapid bursts of queries or file reads.",
        mitre_tactic="Collection",
        mitre_technique="T1119 (Automated Collection)",
        rationale="Exceeds human browsing cadence; typical of scripted scraping.",
    ),
    "RULE-PII-01": SecurityRuleDefinition(
        rule_id="RULE-PII-01",
        name="Regulated PII Record Exposure",
        points=25,
        severity=RiskLevel.HIGH,
        description="Access or staging involving employee compensation or regulated PII.",
        mitre_tactic="Collection",
        mitre_technique="T1530 (Data from Cloud Storage)",
        rationale="Creates immediate GDPR/CCPA and HR privacy compliance exposure.",
    ),
    "RULE-PRINT-01": SecurityRuleDefinition(
        rule_id="RULE-PRINT-01",
        name="Sensitive Physical Print Spool",
        points=15,
        severity=RiskLevel.MEDIUM,
        description="Physical print job targeting restricted corporate documents.",
        mitre_tactic="Exfiltration",
        mitre_technique="T1052 (Exfiltration Over Physical Medium)",
        rationale="Circumvents digital outbound network DLP inspection.",
    ),
    "RULE-REPEAT-01": SecurityRuleDefinition(
        rule_id="RULE-REPEAT-01",
        name="Sustained Boundary Probing",
        points=15,
        severity=RiskLevel.MEDIUM,
        description="Repeated unauthorized probes across restricted targets.",
        mitre_tactic="Credential Access",
        mitre_technique="T1110 (Brute Force)",
        rationale="Indicates persistent adversary probing rather than a single misclick.",
    ),
    "RULE-RET-01": SecurityRuleDefinition(
        rule_id="RULE-RET-01",
        name="Retaliatory Sabotage Indicator",
        points=25,
        severity=RiskLevel.HIGH,
        description="Destructive action aligned with insider grievance or retaliation context.",
        mitre_tactic="Impact",
        mitre_technique="T1485 (Data Destruction)",
        rationale="High likelihood of intentional data destruction.",
    ),
    "RULE-SCAN-01": SecurityRuleDefinition(
        rule_id="RULE-SCAN-01",
        name="Systematic Discovery Scan",
        points=15,
        severity=RiskLevel.MEDIUM,
        description="Automated file share or permission enumeration.",
        mitre_tactic="Discovery",
        mitre_technique="T1083 (File and Directory Discovery)",
        rationale="Prepares target lists ahead of privilege escalation or collection.",
    ),
    "RULE-STG-01": SecurityRuleDefinition(
        rule_id="RULE-STG-01",
        name="Local Archive Staging",
        points=20,
        severity=RiskLevel.MEDIUM,
        description="Sensitive records staged locally prior to potential transfer.",
        mitre_tactic="Collection",
        mitre_technique="T1074 (Data Staged)",
        rationale="Intermediate staging frequently precedes external exfiltration.",
    ),
    "RULE-XFR-01": SecurityRuleDefinition(
        rule_id="RULE-XFR-01",
        name="External Network Data Transfer",
        points=20,
        severity=RiskLevel.HIGH,
        description="Outbound network transmission of internal records.",
        mitre_tactic="Exfiltration",
        mitre_technique="T1048 (Exfiltration Over Alternative Protocol)",
        rationale="Direct movement of company files across perimeter boundaries.",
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
THRESHOLD_HARD_BLOCK = 60
THRESHOLD_HIGH = 50
THRESHOLD_MEDIUM = 30
THRESHOLD_ZERO_TRUST_HOLD = 30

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
    contributions: List[Dict[str, object]] = []
    tactics: List[str] = []
    techniques: List[str] = []

    def _trigger(rule_code: str, custom_text: Optional[str] = None) -> None:
        nonlocal score
        r = RULES_CATALOG[rule_code]
        score += r.points
        matched_rules.append(r.rule_id)
        contributions.append({
            "rule_id": r.rule_id,
            "triggered_rule": r.name,
            "risk_contribution": r.points,
            "severity": r.severity.value,
            "mitre_technique": r.mitre_technique,
            "rationale": r.rationale,
        })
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

    # ── Rule 13: Contextual DLP, Tamper, Credential & Policy Threat Rules ──────
    if event.actor_profile_id not in ("PROF-LEG-01", "PROF-BEN-01"):
        tags = {str(t).lower() for t in event.evidence.get("scenario_tags", [])}

        if event.action == ActionType.PERMISSION_REQUEST:
            _trigger("RULE-PRIV-01")
        if "termination" in tags and event.action in (ActionType.BULK_COPY, ActionType.STAGING, ActionType.COPY):
            _trigger("RULE-BULK-01")
        if ("tamper" in tags or "audit-trail" in tags) and event.action in (ActionType.WRITE, ActionType.DELETE, ActionType.ACCESS_ATTEMPT):
            _trigger("RULE-TAMPER-01")
        elif event.action == ActionType.WRITE and (
            event.asset_id in ("ASSET-SEC-001", "ASSET-SEC-002") or "credentials" in tags
        ):
            _trigger("RULE-WRITE-01")
        if "credentials" in tags or "exposure" in tags:
            _trigger("RULE-CRED-01")
        if "environment" in tags:
            _trigger("RULE-ENV-01")
        if event.action == ActionType.TRANSFER and (
            "dlp" in tags or "personal-account" in tags or "unauthorized-share" in tags
        ):
            _trigger("RULE-DLP-01")
        if "restricted" in tags and "evasion" in tags:
            _trigger("RULE-RESTR-01")
        if "shadow-it" in tags or "byod" in tags:
            _trigger("RULE-DEVICE-01")
        if "orphaned-account" in tags:
            _trigger("RULE-ORPHAN-01")
        if "shared-credentials" in tags or "concurrent-sessions" in tags:
            _trigger("RULE-SHARED-01")
        if "classification" in tags and "evasion" in tags:
            _trigger("RULE-CLASS-01")

    # ── Clamp score to 0–100 ─────────────────────────────────────────────────
    score = min(score, 100)
    event.risk_score = score

    # ── Assign risk level & decision (<30 hold/issue, 30-60 flag, >60 block) ─
    if score >= THRESHOLD_CRITICAL:
        event.risk_level = RiskLevel.CRITICAL
    elif score >= THRESHOLD_HIGH:
        event.risk_level = RiskLevel.HIGH
    elif score >= THRESHOLD_MEDIUM:
        event.risk_level = RiskLevel.MEDIUM
    else:
        event.risk_level = RiskLevel.LOW

    if score > THRESHOLD_HARD_BLOCK:
        event.decision = Decision.BLOCKED
        risk_band = "ABOVE_60_BLOCKED"
        requires_perm_review = False
        reasons.append(
            f"[Policy-HardBlock >60] Risk score {score}/100 exceeds 60 — "
            "access is blocked immediately and containment incident raised."
        )
    elif score >= THRESHOLD_ZERO_TRUST_HOLD:
        event.decision = Decision.FLAGGED
        risk_band = "30_TO_60_FLAGGED"
        requires_perm_review = False
        reasons.append(
            f"[Policy-Monitor 30-60] Risk score {score}/100 is between 30 and 60 — "
            "access flagged for SOC monitoring."
        )
    else:
        event.decision = Decision.BLOCKED
        risk_band = "BELOW_30_ZERO_TRUST_HOLD"
        requires_perm_review = True
        reasons.append(
            f"[Zero-Trust Hold <30] Risk score {score}/100 is below 30 — "
            "blocked pending permission issue: should this access be permitted or not?"
        )

    # ── Add clean reason if no violations ───────────────────────────────────
    if not matched_rules:
        reasons.insert(
            0,
            "[Rule-Clean] No direct rule violations detected; Zero-Trust review policy evaluated.",
        )

    event.reasons = reasons
    event.matched_rule_ids = matched_rules
    event.mitre_tactics = tactics
    event.mitre_techniques = techniques

    # Populate structured evidence dictionary (preserving upstream scenario context)
    event.evidence.update({
        "score": score,
        "risk_band": risk_band,
        "requires_permission_review": requires_perm_review,
        "is_permitted": event.is_permitted,
        "matched_rules_count": len(matched_rules),
        "rule_contributions": contributions,
        "target_classification": event.asset_classification,
        "failed_attempts": event.failed_attempt_count,
        "is_after_hours": event.is_after_hours,
        "is_contractor": event.is_contractor,
    })

    return event


def get_rule_breakdown(event: SimulationEvent) -> List[Dict[str, object]]:
    """Return an explainable per-rule risk contribution breakdown for a scored event."""
    stored = event.evidence.get("rule_contributions")
    if isinstance(stored, list) and stored:
        return list(stored)
    rows: List[Dict[str, object]] = []
    for rid in event.matched_rule_ids:
        r = RULES_CATALOG.get(rid)
        if r:
            rows.append({
                "rule_id": r.rule_id,
                "triggered_rule": r.name,
                "risk_contribution": r.points,
                "severity": r.severity.value,
                "mitre_technique": r.mitre_technique,
                "rationale": r.rationale,
            })
    return rows


def risk_level_from_score(score: int) -> RiskLevel:
    if score >= THRESHOLD_CRITICAL:
        return RiskLevel.CRITICAL
    if score >= THRESHOLD_HIGH:
        return RiskLevel.HIGH
    if score >= THRESHOLD_MEDIUM:
        return RiskLevel.MEDIUM
    return RiskLevel.LOW
