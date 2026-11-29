"""
SENTINEL – Threat Actor Profiles & Taxonomy
Models cybersecurity threat-agent categories and motivations derived from
the ISC CPA 'Threat Agents in Cybersecurity' curriculum.

IMPORTANT DOMAIN DISTINCTION:
- A 'Cybersecurity Threat Actor' is an adversarial persona/archetype (fictional motive & capability).
- A 'Software Multi-Agent' is a software component (Orchestrator, Analyst, Responder, Reviewer).
These concepts are kept strictly decoupled.
"""

from dataclasses import dataclass, field
from enum import Enum
from typing import Dict, List, Optional


class ThreatActorCategory(Enum):
    MALICIOUS_INSIDER = "Malicious Insider"
    NEGLIGENT_INSIDER = "Negligent Insider"
    EXTERNAL_CYBERCRIMINAL = "External Cybercriminal"
    COMPETITOR_ESPIONAGE = "Competitor / Espionage Operative"
    LEGITIMATE_EMPLOYEE = "Legitimate Employee"
    BENIGN_EXCEPTION = "Benign Exception (False-Positive Control)"


class MotivationType(Enum):
    FINANCIAL_GAIN = "Financial Gain"
    CORPORATE_ESPIONAGE = "Corporate Espionage / IP Theft"
    SABOTAGE_REVENGE = "Sabotage / Grievance"
    CONVENIENCE_CARELESSNESS = "Convenience / Policy Avoidance"
    OPPORTUNISTIC_EXPLOITATION = "Opportunistic Credential Exploitation"
    LEGITIMATE_DUTY = "Authorized Business Duty"


class CapabilityLevel(Enum):
    LOW = "Low (Basic user tools, standard privileges)"
    MODERATE = "Moderate (Scripting, departmental access, tools)"
    HIGH = "High (Privileged credentials, systematic probing)"
    ADVANCED = "Advanced (Targeted exfiltration, multi-stage chain)"


@dataclass
class ThreatActorProfile:
    profile_id: str
    name: str
    category: ThreatActorCategory
    motivation: MotivationType
    capability: CapabilityLevel
    access_assumptions: str
    target_asset_categories: List[str]
    observable_behaviors: List[str]
    defensive_signals: List[str]
    mitre_techniques: List[str]
    description: str

    @property
    def capability_level(self) -> str:
        return self.capability.value

    def to_dict(self) -> dict:
        return {
            "Profile ID": self.profile_id,
            "Name": self.name,
            "Category": self.category.value,
            "Motivation": self.motivation.value,
            "Capability": self.capability.value,
            "Access Assumptions": self.access_assumptions,
            "Target Categories": ", ".join(self.target_asset_categories),
            "Observable Behaviors": "; ".join(self.observable_behaviors),
            "Defensive Signals": "; ".join(self.defensive_signals),
            "MITRE Techniques": ", ".join(self.mitre_techniques),
            "Description": self.description,
        }


# ═════════════════════════════════════════════════════════════════════
#  STANDARDIZED THREAT ACTOR PROFILE CATALOG (Fictional Scenario Models)
# ═════════════════════════════════════════════════════════════════════

THREAT_PROFILES: Dict[str, ThreatActorProfile] = {
    "PROF-MAL-01": ThreatActorProfile(
        profile_id="PROF-MAL-01",
        name="Disgruntled Insider Saboteur",
        category=ThreatActorCategory.MALICIOUS_INSIDER,
        motivation=MotivationType.SABOTAGE_REVENGE,
        capability=CapabilityLevel.MODERATE,
        access_assumptions="Valid employee credentials, legitimate engineering/marketing clearance",
        target_asset_categories=["Human Resources", "Finance", "Legal"],
        observable_behaviors=[
            "Accessing departments outside scope of duties",
            "Attempts to read executive salary or litigation files",
            "Off-schedule access attempts to sensitive databases",
        ],
        defensive_signals=[
            "RBAC boundary violations",
            "Sudden access request spikes to Top-Secret assets",
        ],
        mitre_techniques=["T1078 (Valid Accounts)", "T1530 (Data from Cloud Storage)"],
        description="Fictional scenario model of an employee deliberately misusing legitimate network credentials to access restricted records out of grievance or personal leverage.",
    ),
    "PROF-NEG-01": ThreatActorProfile(
        profile_id="PROF-NEG-01",
        name="Negligent Data Handler",
        category=ThreatActorCategory.NEGLIGENT_INSIDER,
        motivation=MotivationType.CONVENIENCE_CARELESSNESS,
        capability=CapabilityLevel.LOW,
        access_assumptions="Legitimate access to source documents, no malicious intent",
        target_asset_categories=["Finance", "Operations", "Engineering"],
        observable_behaviors=[
            "Exporting sensitive records to shared staging folders",
            "Unencrypted mass document transfers for remote convenience",
            "Careless sharing across unauthorized internal teams",
        ],
        defensive_signals=[
            "Bulk document read/export from authorized users",
            "Anomalous outbound document replication",
        ],
        mitre_techniques=["T1530 (Data from Cloud Storage)", "T1052 (Exfiltration Over Physical/Local Medium)"],
        description="Fictional model of well-meaning employees violating data handling policies for workflow speed or convenience, creating accidental data spill risks.",
    ),
    "PROF-EXT-01": ThreatActorProfile(
        profile_id="PROF-EXT-01",
        name="External Credential Stuffer",
        category=ThreatActorCategory.EXTERNAL_CYBERCRIMINAL,
        motivation=MotivationType.OPPORTUNISTIC_EXPLOITATION,
        capability=CapabilityLevel.MODERATE,
        access_assumptions="Compromised low-privilege contractor credentials or session tokens",
        target_asset_categories=["Human Resources", "Legal", "Executive"],
        observable_behaviors=[
            "Rapid repeated authentication and access failures",
            "Broad directory enumeration and permission discovery scans",
            "Probing cross-departmental assets sequentially",
        ],
        defensive_signals=[
            "Multiple consecutive 403 access denials within short timeframe",
            "Failure count threshold breaches",
        ],
        mitre_techniques=["T1110 (Brute Force)", "T1083 (File and Directory Discovery)"],
        description="Fictional scenario modeling an external attacker testing compromised third-party contractor credentials across corporate directories.",
    ),
    "PROF-ESP-01": ThreatActorProfile(
        profile_id="PROF-ESP-01",
        name="Corporate Espionage Operative",
        category=ThreatActorCategory.COMPETITOR_ESPIONAGE,
        motivation=MotivationType.CORPORATE_ESPIONAGE,
        capability=CapabilityLevel.ADVANCED,
        access_assumptions="Legitimate third-party contractor access with targeted intent",
        target_asset_categories=["Engineering", "Executive", "Legal"],
        observable_behaviors=[
            "Low-and-slow reconnaissance of proprietary source repositories",
            "Bulk staging of API architecture blueprints and board minutes",
            "Coordinated data transfer actions during low-visibility hours",
        ],
        defensive_signals=[
            "Contractor accessing Tier-1 intellectual property",
            "Bulk copy followed by network transfer action",
        ],
        mitre_techniques=[
            "T1078.004 (Valid Accounts: Cloud/Contractor Accounts)",
            "T1530 (Data from Cloud Storage)",
            "T1048 (Exfiltration Over Alternative Protocol)",
        ],
        description="Fictional model of an adversary operating under contractor cover to systematically identify, stage, and exfiltrate proprietary trade secrets.",
    ),
    "PROF-LEG-01": ThreatActorProfile(
        profile_id="PROF-LEG-01",
        name="Standard Business Operator",
        category=ThreatActorCategory.LEGITIMATE_EMPLOYEE,
        motivation=MotivationType.LEGITIMATE_DUTY,
        capability=CapabilityLevel.LOW,
        access_assumptions="Legitimate credentials, strict compliance with RBAC",
        target_asset_categories=["Own Department Assets", "Public Materials"],
        observable_behaviors=[
            "Reading approved departmental documentation during business hours",
            "Routine database queries and task management updates",
        ],
        defensive_signals=[
            "Zero policy violation flags",
            "Normal business-hour access cadence",
        ],
        mitre_techniques=[],
        description="Baseline fictional persona representing compliant employee business activity used to establish normal activity profiles.",
    ),
    "PROF-BEN-01": ThreatActorProfile(
        profile_id="PROF-BEN-01",
        name="Emergency On-Call Engineer",
        category=ThreatActorCategory.BENIGN_EXCEPTION,
        motivation=MotivationType.LEGITIMATE_DUTY,
        capability=CapabilityLevel.MODERATE,
        access_assumptions="Authorized operational engineer, legitimate after-hours access",
        target_asset_categories=["Operations", "Engineering"],
        observable_behaviors=[
            "Accessing deployment runbooks at 02:00 for emergency server maintenance",
            "Querying operations logs during off-peak outage response",
        ],
        defensive_signals=[
            "After-hours timing flag (timing anomaly only, zero permission breach)",
            "Expected score in low-medium range; must NOT trigger Critical incident",
        ],
        mitre_techniques=[],
        description="Deliberate false-positive benchmark: authorized employee acting outside regular hours during emergency support.",
    ),
}


def get_profile(profile_id: str) -> Optional[ThreatActorProfile]:
    return THREAT_PROFILES.get(profile_id)


def get_all_profiles() -> List[ThreatActorProfile]:
    return list(THREAT_PROFILES.values())


# Aliases for consistent naming
THREAT_ACTOR_PROFILES = THREAT_PROFILES
get_threat_profile = get_profile
