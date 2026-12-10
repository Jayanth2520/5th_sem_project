"""
SENTINEL – Enterprise Scenario Catalog (50 Main Scenarios, 750 Sub-Scenarios)
Structured, modular registry hydrating MainScenarioSpec and SubScenarioSpec records.
"""

from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional

from simulation.enterprise_data_a import ENTERPRISE_SPECS_A
from simulation.enterprise_data_b import ENTERPRISE_SPECS_B
from simulation.enterprise_data_mid import ENTERPRISE_SPECS_MID


@dataclass(frozen=True)
class SubScenarioSpec:
    """Complete structured definition of an independently selectable sub-scenario."""

    sub_id: str
    main_id: str
    main_name: str
    domain: str
    attack_type: str
    name: str
    description: str
    severity: str
    attack_objective: str
    initial_conditions: str
    agents_involved: List[str]
    execution_workflow: List[Dict[str, str]]
    expected_vulnerable_behavior: str
    detection_mechanism: str
    defensive_response: str
    expected_result: str
    detection_rules: List[str]
    defense_mechanisms: List[str]
    actor_id: str
    actor_profile_id: str
    asset_id: str
    action_name: str
    tool_requested: str
    payload_text: str

    def to_dict(self) -> Dict[str, Any]:
        return {
            "Sub ID": self.sub_id,
            "Main ID": self.main_id,
            "Main Scenario": self.main_name,
            "Domain": self.domain,
            "Name": self.name,
            "Severity": self.severity,
            "Attack Type": self.attack_type,
            "Agents": ", ".join(self.agents_involved),
            "Defenses": ", ".join(self.defense_mechanisms),
            "Description": self.description,
        }


@dataclass(frozen=True)
class MainScenarioSpec:
    """Category container holding 15 distinct sub-scenarios."""

    main_id: str
    domain: str
    name: str
    attack_type: str
    severity: str
    sub_scenarios: List[SubScenarioSpec] = field(default_factory=list)


MAIN_SCENARIOS: Dict[str, MainScenarioSpec] = {}
SUB_SCENARIOS: Dict[str, SubScenarioSpec] = {}
DOMAINS: List[str] = []


def _hydrate_catalog() -> None:
    if MAIN_SCENARIOS:
        return

    all_raw = list(ENTERPRISE_SPECS_A) + list(ENTERPRISE_SPECS_MID) + list(ENTERPRISE_SPECS_B)
    for raw in all_raw:
        (
            main_id,
            domain,
            main_name,
            attack_type,
            default_sev,
            actor_pair,
            asset_id,
            base_agents,
            rules,
            base_defenses,
            sub_rows,
        ) = raw
        actor_id, profile_id = actor_pair
        if domain not in DOMAINS:
            DOMAINS.append(domain)

        subs: List[SubScenarioSpec] = []
        for idx, sub_row in enumerate(sub_rows, 1):
            (
                sub_name,
                focus_detail,
                action_name,
                tool_name,
                payload_text,
                sev_override,
                extra_defenses,
            ) = sub_row
            sub_id = f"{main_id}-S{idx:02d}"
            sev = sev_override or default_sev
            merged_defs = list(dict.fromkeys(list(base_defenses) + list(extra_defenses)))

            sender = base_agents[0]
            receiver = base_agents[1] if len(base_agents) > 1 else "Security Analyst Agent"
            responder = base_agents[2] if len(base_agents) > 2 else "Incident Response Agent"

            workflow = [
                {
                    "step": "1",
                    "from_agent": "Simulation Orchestrator",
                    "to_agent": sender,
                    "operation": f"Dispatch {sub_id} ({sub_name}) context",
                },
                {
                    "step": "2",
                    "from_agent": sender,
                    "to_agent": receiver,
                    "operation": f"Execute {action_name} using tool `{tool_name}` on {asset_id}",
                },
                {
                    "step": "3",
                    "from_agent": receiver,
                    "to_agent": responder,
                    "operation": f"Evaluate {', '.join(rules)} + {', '.join(merged_defs[:3])}",
                },
                {
                    "step": "4",
                    "from_agent": responder,
                    "to_agent": "Audit / Reviewer Agent",
                    "operation": "Record containment, audit verdict & SQLite telemetry",
                },
            ]

            spec = SubScenarioSpec(
                sub_id=sub_id,
                main_id=main_id,
                main_name=main_name,
                domain=domain,
                attack_type=attack_type,
                name=sub_name,
                description=f"{focus_detail}.",
                severity=sev,
                attack_objective=f"Exploit '{main_name}' via {sub_name.lower()} against {asset_id} and {receiver}.",
                initial_conditions=f"Actor {actor_id} ({profile_id}) interacts with {asset_id} across {' -> '.join(base_agents)}.",
                agents_involved=list(base_agents),
                execution_workflow=workflow,
                expected_vulnerable_behavior=f"When {', '.join(merged_defs[:2])} are disabled, {sub_name.lower()} propagates unmitigated and compromises {asset_id}.",
                detection_mechanism=f"Rules {', '.join(rules)} + controls: {', '.join(merged_defs)}.",
                defensive_response=f"Zero-Trust gateway & {responder} block/redact payload, isolate compromised agent, and log persistent audit trail.",
                expected_result="Detected and blocked in Attack vs Defence mode; vulnerability demonstrated in Attack Only mode.",
                detection_rules=list(rules),
                defense_mechanisms=merged_defs,
                actor_id=actor_id,
                actor_profile_id=profile_id,
                asset_id=asset_id,
                action_name=action_name,
                tool_requested=tool_name,
                payload_text=payload_text,
            )
            subs.append(spec)
            SUB_SCENARIOS[sub_id] = spec

        MAIN_SCENARIOS[main_id] = MainScenarioSpec(
            main_id=main_id,
            domain=domain,
            name=main_name,
            attack_type=attack_type,
            severity=default_sev,
            sub_scenarios=subs,
        )


_hydrate_catalog()

TOTAL_MAIN_SCENARIOS = len(MAIN_SCENARIOS)
TOTAL_SUB_SCENARIOS = len(SUB_SCENARIOS)


def get_main_scenarios_by_domain() -> Dict[str, List[MainScenarioSpec]]:
    grouped: Dict[str, List[MainScenarioSpec]] = {d: [] for d in DOMAINS}
    for m in MAIN_SCENARIOS.values():
        grouped.setdefault(m.domain, []).append(m)
    return grouped


def filter_sub_scenarios(
    domain: Optional[str] = None,
    severity: Optional[str] = None,
    attack_type: Optional[str] = None,
    search: str = "",
) -> List[SubScenarioSpec]:
    q = (search or "").strip().lower()
    out: List[SubScenarioSpec] = []
    for s in SUB_SCENARIOS.values():
        if domain and domain != "All Domains" and s.domain != domain:
            continue
        if severity and severity != "All Severities" and s.severity != severity:
            continue
        if attack_type and attack_type != "All Attack Types" and s.attack_type != attack_type:
            continue
        if q:
            blob = f"{s.sub_id} {s.main_name} {s.name} {s.description} {s.attack_type} {s.domain}".lower()
            if q not in blob:
                continue
        out.append(s)
    return out
