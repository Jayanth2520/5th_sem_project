"""
SENTINEL – Security Analyst Agent
Evaluates every simulation event using the rule-based scoring engine, performs
multi-event sequence correlation, and records the analysis outcome back onto the event.

METHODOLOGY DISCLOSURE:
This is a rule-based system, NOT generative AI or trained machine learning.
Analysis is deterministic, explainable, and fully audited. All rules are documented in
simulation/scoring_engine.py and can be inspected and edited by the user.
"""

from typing import Dict, List, Optional
from agents.base_agent import AgentStatus, BaseSentinelAgent
from simulation.event_model import AgentType, Decision, RiskLevel, SimulationEvent
from simulation.scoring_engine import THRESHOLD_CRITICAL, THRESHOLD_HIGH, calculate_risk
from simulation.state_manager import SimulationState
from simulation.telemetry_enrichment import enrich_event_telemetry, format_cef_line


class SecurityAnalystAgent(BaseSentinelAgent):
    """
    Evaluates incoming simulation events against documented security rules.
    Performs multi-stage sequence correlation (Recon -> Staging -> Exfil).
    Returns enriched events with risk_score, risk_level, decision, matched rules, and evidence.

    Methodology: Rule-based (deterministic). NOT AI/ML.
    """

    agent_id = "AGT-ANAL-01"
    name = "Security Analyst Agent"
    role_description = "Evaluates event sequences against explicit rules and records evidence."
    purpose_and_boundaries = (
        "Applies deterministic policy rules to incoming event telemetry. "
        "Calculates risk score (0-100), severity, and maps to MITRE ATT&CK. "
        "Does NOT generate synthetic threats or execute containment actions."
    )
    input_schema_desc = "Raw SimulationEvent objects containing actor, asset, action, and timestamp."
    output_schema_desc = "Enriched SimulationEvent with risk_score, decision, matched_rule_ids, and evidence."
    icon = "🔍"

    def __init__(self) -> None:
        super().__init__(
            agent_id=self.agent_id,
            name=self.name,
            role_description=self.role_description,
        )

    def analyse(
        self, event: SimulationEvent, state: SimulationState
    ) -> SimulationEvent:
        """
        Apply the scoring engine to the event.
        Attaches failed attempt count from simulation state.
        Returns the enriched event.
        """
        # Inject live failed-attempt count before scoring
        event.failed_attempt_count = max(
            event.failed_attempt_count,
            state.get_failed_attempts(event.actor_id),
        )

        # Enrich network/endpoint telemetry before scoring
        enrich_event_telemetry(event)

        # Run rule-based scoring (see simulation/scoring_engine.py)
        event = calculate_risk(event)

        # Prepend methodology disclaimer to reasons list if not already present
        disclaimer = (
            "⚙ Rule-Based Analysis: This score is computed by deterministic policy rules, "
            "not by AI or machine learning."
        )
        if disclaimer not in event.reasons:
            event.reasons = [disclaimer] + event.reasons

        return event

    def analyse_batch(
        self, events: List[SimulationEvent], state: SimulationState
    ) -> List[SimulationEvent]:
        """
        Analyse a list of events with sequence correlation:
        1. Evaluates each event using calculate_risk().
        2. Detects multi-event attack chains (Recon -> Staging -> Exfil) across correlation_id or actor_id.
        3. Adds each event to state.
        4. Logs observable handoff to state for Incident Response / Orchestrator.
        """
        run_id = events[0].run_id if events else state.active_run_id
        corr_id = events[0].correlation_id if events else state.current_correlation_id

        self.set_running(run_id)
        self.record_received(len(events))

        analysed: List[SimulationEvent] = []
        high_risk_count = 0

        # Step 1: Base analysis for each event
        for event in events:
            ev = self.analyse(event, state)
            analysed.append(ev)

        # Step 2: Multi-event sequence correlation check (supports both batch and live step streaming)
        actor_events: Dict[str, List[SimulationEvent]] = {}
        for ev in analysed:
            actor_events.setdefault(ev.actor_id, []).append(ev)

        for actor_id, ev_list in actor_events.items():
            prior_correlated = [
                prev for prev in state.events[-25:]
                if prev.actor_id == actor_id and prev.correlation_id == ev_list[0].correlation_id
            ]
            combined_chain = prior_correlated + ev_list
            if len(combined_chain) >= 2:
                # Check for combination of recon + staging/bulk + exfil/impact
                has_recon = any(
                    "RULE-RECON-01" in ev.matched_rule_ids
                    or "scan" in ev.action.value.lower()
                    or "list" in ev.action.value.lower()
                    for ev in combined_chain
                )
                has_bulk = any(
                    "RULE-VOL-01" in ev.matched_rule_ids
                    or "bulk" in ev.action.value.lower()
                    or "staging" in ev.action.value.lower()
                    for ev in combined_chain
                )
                has_exfil = any(
                    "RULE-EXFIL-01" in ev.matched_rule_ids
                    or "transfer" in ev.action.value.lower()
                    or "upload" in ev.action.value.lower()
                    or "export" in ev.action.value.lower()
                    or ("RULE-DESTR-01" in ev.matched_rule_ids and not ev.is_permitted)
                    for ev in combined_chain
                )

                if (has_recon and has_bulk) or (has_bulk and has_exfil) or (has_recon and has_exfil):
                    # Flag the final event in the chain with RULE-CORR-01
                    final_ev = ev_list[-1]
                    if "RULE-CORR-01" not in final_ev.matched_rule_ids:
                        final_ev.matched_rule_ids.append("RULE-CORR-01")
                        final_ev.risk_score = min(100, final_ev.risk_score + 15)
                        if final_ev.risk_score >= THRESHOLD_CRITICAL:
                            final_ev.risk_level = RiskLevel.CRITICAL
                            final_ev.decision = Decision.BLOCKED
                        elif final_ev.risk_score > 60:
                            final_ev.risk_level = RiskLevel.HIGH
                            final_ev.decision = Decision.BLOCKED
                        elif final_ev.risk_score >= THRESHOLD_HIGH:
                            final_ev.risk_level = RiskLevel.HIGH
                            final_ev.decision = Decision.FLAGGED

                        final_ev.reasons.append(
                            "Multi-Stage Killchain Correlated: Sequence of reconnaissance, staging, and transfer detected across correlation chain."
                        )
                        final_ev.evidence["correlation_chain"] = f"Correlated {len(combined_chain)} events for actor {actor_id}"
                        if "Execution / Exfiltration" not in final_ev.mitre_tactics:
                            final_ev.mitre_tactics.append("Execution / Exfiltration")
                        if "T1078, T1530, T1048" not in final_ev.mitre_techniques:
                            final_ev.mitre_techniques.append("T1078, T1530, T1048")

        # Step 3: Complex 5-Algorithm UEBA, Entropy, Bayesian & Graph Evaluation + State Storage
        for ev in analysed:
            state.analytics_engine.evaluate_event(ev)
            state.add_event(ev)
            state.add_cef_log(format_cef_line(ev))
            if self.should_escalate(ev):
                high_risk_count += 1

        self.record_handed_off(high_risk_count)

        # Log observable handoff
        if high_risk_count > 0:
            handoff = self.create_handoff(
                to_agent="Incident Response Agent",
                task_type="TRIAGED_ESCALATION_QUEUE",
                correlation_id=corr_id,
                summary=f"Analysed {len(analysed)} events. Escalating {high_risk_count} High/Critical alerts for containment.",
                payload_count=high_risk_count,
                evidence_keys=["matched_rule_ids", "risk_score", "mitre_tactics"],
            )
            state.add_handoff(handoff)
        else:
            handoff = self.create_handoff(
                to_agent="Simulation Orchestrator",
                task_type="TELEMETRY_INGESTION_COMPLETED",
                correlation_id=corr_id,
                summary=f"Analysed {len(analysed)} events. All events within baseline risk parameters (0 escalations).",
                payload_count=len(analysed),
                evidence_keys=["risk_score"],
            )
            state.add_handoff(handoff)

        self.set_completed(
            decision=f"TRIAGED_{len(analysed)}_EVENTS",
            rationale=f"Completed deterministic rule analysis. Identified {high_risk_count} high-risk events requiring containment.",
        )
        return analysed

    @staticmethod
    def should_escalate(event: SimulationEvent) -> bool:
        """Return True if event warrants IR ticket (score < 30 permission review or score >= 50)."""
        return event.risk_score < 30 or event.risk_level in (RiskLevel.HIGH, RiskLevel.CRITICAL)
