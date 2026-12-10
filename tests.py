"""SENTINEL test suite. Run with `python test_sentinel.py` (exit code 0 = all passed)."""

import csv
import io
import random
import sys
import traceback

from orchestrator import SentinelOrchestrator
from simulation.company_data import ASSETS, EMPLOYEES, get_all_assets, get_all_employees
from simulation.event_model import ActionType, AgentType, Decision, RiskLevel, SimulationEvent
from simulation.scoring_engine import calculate_risk
from simulation.state_manager import SimulationState

if hasattr(sys.stdout, "reconfigure"):
    try:
        sys.stdout.reconfigure(encoding="utf-8")
    except Exception:
        pass

results = []
HIGH = (RiskLevel.HIGH, RiskLevel.CRITICAL)

# Scenario names used by the dashboard sidebar
THREAT_SCENARIOS = ["unauthorized_access", "bulk_copy", "repeated_failed", "after_hours",
                    "exfiltration", "contractor_escalation"]
CHAINS = {
    "H": ["unauthorized_access", "bulk_copy", "exfiltration"],
    "I": ["after_hours", "repeated_failed"],
    "J": ["contractor_escalation", "bulk_copy"],
    "K": ["repeated_failed", "unauthorized_access", "exfiltration"],
}


def check(name, condition, detail=""):
    results.append((bool(condition), name, detail))
    print(f"  {'[PASS]' if condition else '[FAIL]'}  {name}" + (f"\n       -> {detail}" if detail else ""))


def section(title):
    print(f"\n{'=' * 60}\n  {title}\n{'=' * 60}")


def make_event(**overrides):
    """Baseline permitted, business-hours event. Override fields per test."""
    base = dict(
        actor_id="EMP001", actor_name="Alice Morgan", actor_role="Senior Software Engineer",
        actor_dept="Engineering", is_contractor=False, action=ActionType.READ,
        asset_id="ASSET-ENG-001", asset_name="Source Code Repository – CoreEngine",
        asset_classification="Confidential", asset_dept="Engineering",
        agent_source=AgentType.EMPLOYEE, is_permitted=True, scenario_tag="normal",
        hour_of_day=10, is_after_hours=False, failed_attempt_count=0,
    )
    base.update(overrides)
    return SimulationEvent(**base)


def unauthorized(**overrides):
    """Baseline blocked-type event: Marketing user reaching for an HR Top Secret asset."""
    base = dict(
        actor_id="EMP005", actor_name="Eve Larsson", actor_role="Marketing Coordinator",
        actor_dept="Marketing", action=ActionType.ACCESS_ATTEMPT, asset_id="ASSET-HR-001",
        asset_name="Employee Salary Database", asset_classification="Top Secret",
        asset_dept="Human Resources", agent_source=AgentType.INSIDER_THREAT,
        is_permitted=False, scenario_tag="unauthorized_access", hour_of_day=14,
    )
    base.update(overrides)
    return make_event(**base)


def describe(s):
    return f"Score: {s.risk_score}, Level: {s.risk_level.value}, Decision: {s.decision.value}"


def run(names, seed=42, **kwargs):
    """Run scenarios in order on a fresh state. Returns (state, events, incidents, error)."""
    random.seed(seed)
    orch, state = SentinelOrchestrator(), SimulationState()
    events, incidents = [], []
    try:
        for name in names:
            ev, inc = orch.run_scenario(name, state, **kwargs)
            events += ev
            incidents += inc
    except Exception as exc:
        traceback.print_exc()
        return state, events, incidents, str(exc)
    return state, events, incidents, None


# 1 - Data integrity
section("1. Company Data Integrity")
check("Employees loaded", len(get_all_employees()) >= 8, f"{len(get_all_employees())} employees")
check("Assets loaded", len(get_all_assets()) >= 10, f"{len(get_all_assets())} assets")
check("Employee IDs are unique", len({e.employee_id for e in get_all_employees()}) == len(get_all_employees()))
check("Asset IDs are unique", len({a.asset_id for a in get_all_assets()}) == len(get_all_assets()))
alice, ceo = EMPLOYEES["EMP001"], EMPLOYEES["EMP007"]
check("Engineer can access Engineering asset", alice.can_access_asset(ASSETS["ASSET-ENG-001"]))
check("Engineer cannot access HR Top Secret asset", not alice.can_access_asset(ASSETS["ASSET-HR-001"]))
check("CEO can access all assets", all(ceo.can_access_asset(a) for a in get_all_assets()))

# 2 - Permitted access (Zero-Trust <30 policy)
section("2. Scoring: Low-Risk Access (<30) Triggers Zero-Trust Hold & Permit Issue")
s = calculate_risk(make_event())
check("Risk level Low/Medium", s.risk_level in (RiskLevel.LOW, RiskLevel.MEDIUM), describe(s))
check("Score < 30 triggers Zero-Trust Hold (Blocked pending permission)", s.decision == Decision.BLOCKED and s.evidence.get("requires_permission_review"), describe(s))
check("Score < 50", s.risk_score < 50, describe(s))

# 3 - Unauthorized access
section("3. Scoring: Unauthorized Access Is High Risk")
s = calculate_risk(unauthorized())
check("Risk level High/Critical", s.risk_level in HIGH, describe(s))
check("Decision is Blocked", s.decision == Decision.BLOCKED, describe(s))
check("Score >= 50", s.risk_score >= 50, describe(s))
check("Multiple reasons recorded", len(s.reasons) > 1, f"{len(s.reasons)} reason(s)")

# 4 - Bulk copy
section("4. Scoring: Bulk Copy")
s = calculate_risk(make_event(
    actor_id="CON001", actor_name="Ivan Petrov", actor_role="External Contractor", is_contractor=True,
    action=ActionType.BULK_COPY, asset_id="ASSET-ENG-002", asset_name="API Architecture Blueprints",
    asset_classification="Restricted", agent_source=AgentType.INSIDER_THREAT, is_permitted=False,
    scenario_tag="bulk_copy", hour_of_day=13))
check("Score >= 50", s.risk_score >= 50, describe(s))
check("Decision is Blocked", s.decision == Decision.BLOCKED, describe(s))

# 5 - After hours
section("5. Scoring: After-Hours Access (Permitted)")
after = make_event(
    actor_id="EMP002", actor_name="Bob Carver", actor_role="Financial Analyst", actor_dept="Finance",
    asset_id="ASSET-FIN-001", asset_name="Q3 Financial Projections", asset_classification="Restricted",
    asset_dept="Finance", agent_source=AgentType.INSIDER_THREAT, scenario_tag="after_hours_access",
    hour_of_day=2, is_after_hours=True)
day = make_event(
    actor_id="EMP002", actor_name="Bob Carver", actor_dept="Finance", asset_id="ASSET-FIN-001",
    asset_classification="Restricted", asset_dept="Finance", hour_of_day=11)
s, s_day = calculate_risk(after), calculate_risk(day)
check("Not automatically Critical", s.risk_level != RiskLevel.CRITICAL, describe(s))
check("AfterHours rule applied", any("AfterHours" in r for r in s.reasons), "; ".join(s.reasons))
check("After-hours scores higher than the same access by day", s.risk_score > s_day.risk_score,
      f"{s.risk_score} vs {s_day.risk_score}")

# 6 - Repeated failures
section("6. Scoring: Repeated Failures")
s = calculate_risk(unauthorized(actor_id="EMP001", actor_name="Alice Morgan", actor_dept="Engineering",
                                scenario_tag="repeated_failed_access", hour_of_day=11, failed_attempt_count=5))
check("RepeatedFailure rule applied", any("RepeatedFailure" in r for r in s.reasons), "Failure count = 5")
check("Risk level High/Critical", s.risk_level in HIGH, describe(s))
below = calculate_risk(unauthorized(failed_attempt_count=2))
check("RepeatedFailure rule not applied below 3 failures",
      not any("RepeatedFailure" in r for r in below.reasons), f"Failure count = 2")

# 7 - Bounds and ordering
section("7. Scoring: Bounds & Ordering")
worst = calculate_risk(make_event(
    is_contractor=True, action=ActionType.BULK_COPY, asset_classification="Top Secret",
    asset_dept="Human Resources", is_permitted=False, hour_of_day=3, is_after_hours=True,
    failed_attempt_count=9))
check("Score clamped to 0-100", 0 <= worst.risk_score <= 100, f"Score = {worst.risk_score}")
check("Worst case is Critical", worst.risk_level == RiskLevel.CRITICAL, describe(worst))
check("Failures never lower the score",
      calculate_risk(unauthorized(failed_attempt_count=4)).risk_score
      >= calculate_risk(unauthorized(failed_attempt_count=0)).risk_score)
check("Scoring is deterministic", calculate_risk(unauthorized()).risk_score == calculate_risk(unauthorized()).risk_score)
check("Unauthorized scores higher than permitted for the same asset",
      calculate_risk(unauthorized()).risk_score > calculate_risk(unauthorized(is_permitted=True)).risk_score)
by_class = [calculate_risk(unauthorized(asset_classification=c)).risk_score
            for c in ("Confidential", "Restricted", "Top Secret")]
check("Higher classification never scores lower", by_class == sorted(by_class), f"{by_class}")
check("Contractor never scores lower than an employee",
      calculate_risk(unauthorized(is_contractor=True)).risk_score >= calculate_risk(unauthorized()).risk_score)
check("Risk level matches score thresholds",
      all((c.risk_level in HIGH) == (c.risk_score >= 50) for c in
          [calculate_risk(unauthorized(failed_attempt_count=n)) for n in range(6)]))

# 8 - Every scenario
section("8. Every Dashboard Scenario Runs")
for name in ["normal"] + THREAT_SCENARIOS:
    state, events, incidents, err = run([name])
    check(f"Scenario '{name}' runs and generates events", err is None and len(events) >= 1,
          err or f"{len(events)} events, {len(incidents)} incidents")
for name in THREAT_SCENARIOS:
    if name == "after_hours":
        continue  # permitted access; may stay below the incident threshold
    _, _, incidents, _ = run([name])
    check(f"Scenario '{name}' creates an incident", len(incidents) >= 1, f"{len(incidents)} incidents")

# 9 - Chained scenarios
section("9. Chained Scenarios (H-K)")
for key, names in CHAINS.items():
    state, events, incidents, err = run(names)
    check(f"Chain {key} ({' + '.join(names)}) accumulates in one state",
          err is None and state.total_events == len(events) and len(events) > 0,
          err or f"{state.total_events} events in state, {len(events)} returned")
state, events, _, err = run(["normal"], num_events=20)
check("Scenario L: normal day honours num_events", err is None and len(events) >= 20, f"{len(events)} events")

# 10 - Incidents
section("10. Incident Creation for High-Risk Events")
state_a, events, incidents, _ = run(["unauthorized_access"])
check("Scenario generates events", len(events) >= 1, f"{len(events)} event(s)")
check("High-risk event creates an incident", len(incidents) >= 1, f"{len(incidents)} incident(s)")
if incidents:
    inc = incidents[0]
    check("Incident has response actions", len(inc.response_actions) > 0, f"{len(inc.response_actions)} actions")
    check("Incident status is Open", inc.status == "Open", f"Status: {inc.status}")
    check("Incident summary populated", len(inc.summary) > 10, f"{len(inc.summary)} chars")
    check("Incident links to a recorded event",
          any(e.event_id == inc.triggering_event_id for e in state_a.events), inc.triggering_event_id)

# 11 - Normal activity
section("11. Normal Activity: Minimal False Positives")
for seed in range(5):
    _, events_n, _, _ = run(["normal"], seed=seed, num_events=8)
    noisy = [e for e in events_n if e.risk_level in HIGH]
    check(f"Normal workday (seed {seed}): at most 2 high-risk events", len(events_n) >= 1 and len(noisy) <= 2,
          f"{len(noisy)} of {len(events_n)}")

# 12 - Full demo and dashboard totals
section("12. Full Demo & Dashboard Totals")
state_d, all_events, all_incidents, err = run(["full_demo"])
check("Full demo completes", err is None, err or f"{len(all_events)} events, {len(all_incidents)} incidents")
check("Generates >10 events", len(all_events) > 10, f"{len(all_events)} events")
check("Creates at least 3 incidents", len(all_incidents) >= 3, f"{len(all_incidents)} incidents")
check("State total matches output", state_d.total_events == len(all_events), f"State: {state_d.total_events}")
check("Event IDs are unique", len({e.event_id for e in state_d.events}) == len(state_d.events))
check("Incident IDs are unique", len({i.incident_id for i in state_d.incidents}) == len(state_d.incidents))
check("High-risk KPI matches High/Critical events",
      state_d.high_risk_events == sum(1 for e in state_d.events if e.risk_level in HIGH),
      f"KPI {state_d.high_risk_events}")
check("Blocked KPI matches Blocked decisions",
      state_d.blocked_attempts == sum(1 for e in state_d.events if e.decision == Decision.BLOCKED),
      f"KPI {state_d.blocked_attempts}")
check("Every <30 hold or >=50 High/Critical event has an incident",
      len(state_d.incidents) == sum(1 for e in state_d.events if e.risk_score >= 50 or e.risk_score < 30),
      f"{len(state_d.incidents)} incidents")
if state_d.events:
    mean = sum(e.risk_score for e in state_d.events) / len(state_d.events)
    check("Average risk KPI matches the events", abs(state_d.average_risk_score - mean) < 0.1,
          f"KPI {state_d.average_risk_score}, mean {mean:.2f}")


# 13 - CSV export
def to_csv(records):
    buf = io.StringIO()
    writer = csv.DictWriter(buf, fieldnames=list(records[0].keys()))
    writer.writeheader()
    writer.writerows(records)
    return buf.getvalue()


section("13. CSV Export")
try:
    ev_records, inc_records = state_d.events_as_records(), state_d.incidents_as_records()
    check("Events CSV has content", bool(ev_records) and len(to_csv(ev_records)) > 0)
    check("Events CSV has required columns", {"Risk Score", "Decision"} <= set(ev_records[0]))
    parsed = list(csv.DictReader(io.StringIO(to_csv(ev_records))))
    check("Events CSV round-trips row count", len(parsed) == len(ev_records), f"{len(parsed)} rows")
    check("Events CSV round-trips risk scores",
          [int(float(r["Risk Score"])) for r in parsed] == [int(float(r["Risk Score"])) for r in ev_records])
    check("Incidents CSV has content", bool(inc_records) and len(to_csv(inc_records)) > 0)
    parsed_inc = list(csv.DictReader(io.StringIO(to_csv(inc_records))))
    check("Incidents CSV round-trips row count", len(parsed_inc) == len(inc_records), f"{len(parsed_inc)} rows")
except Exception as exc:
    check("CSV export", False, str(exc))

# 14 - Reset
section("14. Reset")
state_d.reset()
check("Reset clears events", len(state_d.events) == 0)
check("Reset clears incidents", len(state_d.incidents) == 0)
check("Reset clears failed attempts", len(state_d.failed_attempts) == 0)
check("Reset zeroes the KPIs", state_d.total_events == 0 and state_d.high_risk_events == 0
      and state_d.blocked_attempts == 0 and state_d.open_incidents == 0)
check("Reset restores employee restrictions", not EMPLOYEES["EMP005"].is_restricted)
random.seed(42)
ev_again, _ = SentinelOrchestrator().run_scenario("unauthorized_access", state_d)
check("State is reusable after reset", state_d.total_events == len(ev_again), f"{state_d.total_events} events")

# ════════════════════════════════════════════════════════════
# 15. Threat Actor Taxonomy (ISC CPA Profiles)
# ════════════════════════════════════════════════════════════
section("15. Threat Actor Profiles & ISC CPA Taxonomy")
from simulation.threat_profiles import THREAT_ACTOR_PROFILES, ThreatActorCategory, get_threat_profile

check("Threat profiles catalog loaded", len(THREAT_ACTOR_PROFILES) >= 6)
prof_mal = get_threat_profile("PROF-MAL-01")
check("Malicious Insider profile loaded", prof_mal.category == ThreatActorCategory.MALICIOUS_INSIDER)
check("Malicious Insider has capability defined", bool(prof_mal.capability_level))
check("Malicious Insider has observable behaviors", len(prof_mal.observable_behaviors) > 0)

prof_neg = get_threat_profile("PROF-NEG-01")
check("Negligent Insider profile loaded", prof_neg.category == ThreatActorCategory.NEGLIGENT_INSIDER)
check("Negligent Insider motivation is Carelessness", "Carelessness" in prof_neg.motivation.value or "Convenience" in prof_neg.motivation.value)

prof_ext = get_threat_profile("PROF-EXT-01")
check("External Cybercriminal profile loaded", prof_ext.category == ThreatActorCategory.EXTERNAL_CYBERCRIMINAL)

prof_ben = get_threat_profile("PROF-BEN-01")
check("Benign Exception profile loaded", prof_ben.category == ThreatActorCategory.BENIGN_EXCEPTION)

# ════════════════════════════════════════════════════════════
# 16. Multi-Agent Lifecycle & Observable Handoffs
# ════════════════════════════════════════════════════════════
section("16. Multi-Agent Lifecycle & Observable Handoffs")
orch_inst = SentinelOrchestrator()
agents_list = orch_inst.get_all_agents()
check("Orchestrator exposes all 6 agents", len(agents_list) == 6)

test_state_hnd = SimulationState()
ev_chain, inc_chain = orch_inst.run_scenario("multi_stage_chain", test_state_hnd)
check("Multi-agent pipeline produces handoffs", len(test_state_hnd.handoffs) >= 2, f"{len(test_state_hnd.handoffs)} handoffs")
first_hnd = test_state_hnd.handoffs[0]
check("Handoff has valid ID", first_hnd.handoff_id.startswith("HND-"))
check("Handoff tracks source and target agent", bool(first_hnd.from_agent and first_hnd.to_agent))
check("Handoff tracks correlation ID", bool(first_hnd.correlation_id))

# ════════════════════════════════════════════════════════════
# 17. New Advanced Scenarios (Negligent, Multi-Stage, Benign)
# ════════════════════════════════════════════════════════════
section("17. New Advanced Scenarios")
test_state_new = SimulationState()

# Negligent policy spill
ev_neg, inc_neg = orch_inst.run_scenario("negligent_policy_spill", test_state_new)
check("Negligent policy spill generates events", len(ev_neg) == 1)
check("Negligent spill actor profile is PROF-NEG-01", ev_neg[0].actor_profile_id == "PROF-NEG-01")

# Benign exception (<30 raises Permit Review issue instead of silent allow)
ev_ben, inc_ben = orch_inst.run_scenario("benign_exception", test_state_new)
check("Benign exception generates events", len(ev_ben) == 1)
check("Benign exception actor profile is PROF-BEN-01", ev_ben[0].actor_profile_id == "PROF-BEN-01")
check("Benign exception (<30) raises Permit Review issue", bool(inc_ben) and inc_ben[0].containment_status == "PERMIT_REVIEW_REQUIRED")
check("Operator Permit action allows benign exception", orch_inst.ir_agent.triage_incident(inc_ben[0].incident_id, "permit", test_state_new, "Approved overtime") and ev_ben[0].decision == Decision.ALLOWED)

# Multi-stage attack chain
ev_multi, inc_multi = orch_inst.run_scenario("multi_stage_chain", test_state_new)
check("Multi-stage chain generates sequential events", len(ev_multi) >= 3, f"{len(ev_multi)} events")
check("Multi-stage chain final event has high/critical risk", ev_multi[-1].risk_score >= 70)
check("Multi-stage chain final event has correlation rule", "RULE-CORR-01" in ev_multi[-1].matched_rule_ids)

# ════════════════════════════════════════════════════════════
# 18. Audit / Reviewer Agent Verification & False Positives
# ════════════════════════════════════════════════════════════
section("18. Audit / Reviewer Agent Quality Verification")
check("Incidents audited by Reviewer Agent", len(test_state_new.incidents) > 0)
for inc in test_state_new.incidents:
    check("Incident has audit verdict", bool(inc.audit_verdict))
    check("Incident has reviewer notes", bool(inc.reviewer_notes))
    check("Incident has before state snapshot", bool(inc.before_state))
    check("Incident has after state snapshot", bool(inc.after_state))

# ════════════════════════════════════════════════════════════
# 19. Simulation Evaluation Metrics (Precision / Recall / F1)
# ════════════════════════════════════════════════════════════
section("19. Simulation Evaluation Metrics")
from simulation.audit_engine import compute_simulation_metrics
metrics = compute_simulation_metrics(test_state_new.events)
check("Metrics calculates total events", metrics.total_events == len(test_state_new.events))
check("Metrics calculates precision >= 0.0", metrics.precision >= 0.0)
check("Metrics calculates recall >= 0.0", metrics.recall >= 0.0)
check("Metrics calculates F1 score >= 0.0", metrics.f1_score >= 0.0)
check("Metrics calculates FPR between 0 and 1", 0.0 <= metrics.false_positive_rate <= 1.0)
check("Simulation metrics summary string exists", bool(metrics.summary_str()))

# ════════════════════════════════════════════════════════════
# 20. SQLite Database Persistence & Round-Trip
# ════════════════════════════════════════════════════════════
section("20. SQLite Database Persistence & Round-Trip")
from simulation.database import SentinelDatabase

db_mem = SentinelDatabase(":memory:")
db_state = SimulationState(db=db_mem, auto_load=True)
db_orch = SentinelOrchestrator()
ev_db, inc_db = db_orch.run_scenario("multi_stage_chain", db_state)
counts = db_mem.get_table_counts()
check("SQLite persists events", counts["events"] == len(db_state.events) and counts["events"] > 0, f"{counts['events']} events")
check("SQLite persists incidents", counts["incidents"] == len(db_state.incidents) and counts["incidents"] > 0, f"{counts['incidents']} incidents")
check("SQLite persists handoffs", counts["handoffs"] == len(db_state.handoffs) and counts["handoffs"] > 0, f"{counts['handoffs']} handoffs")
check("SQLite persists simulation runs", counts["simulation_runs"] >= 1, f"{counts['simulation_runs']} runs")
check("SQLite persists actor states", counts["actor_state"] >= 1, f"{counts['actor_state']} actors")

# Hydrate a brand new SimulationState from the same DB (simulates app restart)
reloaded_state = SimulationState(db=db_mem, auto_load=True)
check("Reloaded state restores all events", len(reloaded_state.events) == len(db_state.events))
check("Reloaded state restores all incidents", len(reloaded_state.incidents) == len(db_state.incidents))
check("Reloaded state restores audit verdicts",
      all(r.audit_verdict == o.audit_verdict for r, o in zip(reloaded_state.incidents, db_state.incidents)))
check("Reloaded state restores final event decisions",
      all(r.decision == o.decision for r, o in zip(reloaded_state.events, db_state.events)))

# Read-only SQL query check
cols, rows = db_mem.execute_readonly_sql("SELECT event_id, risk_score FROM events ORDER BY seq_id ASC")
check("Read-only SELECT query returns persisted rows", len(rows) == len(db_state.events) and "event_id" in cols)

# Reject mutating SQL in read-only console
mut_blocked = False
try:
    db_mem.execute_readonly_sql("DELETE FROM events")
except Exception:
    mut_blocked = True
check("Read-only SQL rejects mutating statements", mut_blocked)

# Reset clears SQLite tables too
reloaded_state.reset()
counts_after = db_mem.get_table_counts()
check("Reset clears SQLite database tables",
      counts_after["events"] == 0 and counts_after["incidents"] == 0 and counts_after["handoffs"] == 0)
db_mem.close()

# ════════════════════════════════════════════════════════════
# 21. Enhanced Simulator: 125-Scenario Catalog, Live Tick, Custom Lab & Triage
# ════════════════════════════════════════════════════════════
section("21. Enhanced Simulator & 125-Scenario Coverage")
from simulation.audit_engine import compute_threshold_sensitivity
from simulation.scenarios_library import SCENARIO_CATALOG, TOTAL_SCENARIOS
from simulation.scoring_engine import RULES_CATALOG

check("Catalog contains at least 125 scenarios", TOTAL_SCENARIOS >= 125 and len(SCENARIO_CATALOG) == TOTAL_SCENARIOS, f"{TOTAL_SCENARIOS} scenarios")
referenced_rules = {rid for s in SCENARIO_CATALOG.values() for rid in s.expected_rule_matches}
check("All scenario rule IDs exist in RULES_CATALOG", referenced_rules.issubset(set(RULES_CATALOG.keys())))

enh_orch = SentinelOrchestrator()
fp_hits = 0
for sid, spec in SCENARIO_CATALOG.items():
    sc_state = SimulationState()
    evs, _ = enh_orch.run_scenario(sid, sc_state)
    if spec.is_false_positive and any(e.risk_level in HIGH for e in evs):
        fp_hits += 1
check("Zero High/Critical false positives across all FP control scenarios", fp_hits == 0, f"FP hits={fp_hits}")

lab_state = SimulationState()
c_evs, c_incs = enh_orch.run_custom_event(
    "EMP005", "ASSET-HR-001", ActionType.TRANSFER, lab_state,
    hour_of_day=2, bytes_transferred_kb=45000.0, force_unauthorized=True,
)
check("Custom lab event triggers high-risk scoring and incident", len(c_evs) == 1 and c_evs[0].risk_score >= 75 and len(c_incs) == 1)
check("SOC triage transitions incident status", enh_orch.ir_agent.triage_incident(c_incs[0].incident_id, "investigate", lab_state, "Investigating"))
check("Unrestrict actor clears simulation lock", enh_orch.unrestrict_actor("EMP005", lab_state) and not EMPLOYEES["EMP005"].is_restricted)

camp = None
tick_events = 0
for _ in range(4):
    te, _, t_label, camp = enh_orch.run_live_tick(lab_state, attack_probability=0.5, active_campaign=camp)
    tick_events += len(te)
check("Live streaming ticks generate events cleanly", tick_events >= 4)

tuned_m = compute_threshold_sensitivity(lab_state.events, score_threshold=45, bayesian_threshold=0.65, fusion_mode="Either")
check("What-if threshold sensitivity evaluates all events", tuned_m.total_events == len(lab_state.events))

# ════════════════════════════════════════════════════════════
# 22. Multi-Agent AI Attacks, 8 Defenses, Human Approval & Audit Persistence
# ════════════════════════════════════════════════════════════
section("22. AI Agent Attacks, Defenses & Audit Persistence")
from simulation.security_defenses import SecurityPolicyConfig

db_sec = SentinelDatabase(":memory:")
sec_state = SimulationState(db=db_sec, auto_load=True)
sec_orch = SentinelOrchestrator()

for atk in (
    "prompt_injection",
    "privilege_escalation",
    "data_leakage",
    "unauthorized_tool",
    "malicious_agent_comm",
    "insider_threat",
):
    res = sec_orch.run_ai_attack_simulation(atk, sec_state)
    check(f"AI Attack '{atk}' detected when defenses ON", res["detected"], res["outcome_label"])
    check(f"AI Attack '{atk}' does not succeed unmitigated when defenses ON", not res["succeeded"], res["outcome_label"])

leak_comms = [c for c in sec_state.agent_comms if c.attack_type == "Data Leakage"]
check("Data Leakage redacts sensitive tokens", bool(leak_comms) and "[REDACTED:" in leak_comms[0].sanitized_payload)

# Human approval gate & operator sign-off
pending_incs = [i for i in sec_state.incidents if i.containment_status == "PENDING_APPROVAL"]
check("Human Approval Gate queues critical incidents", len(pending_incs) >= 1, f"{len(pending_incs)} pending")
if pending_incs:
    target_inc = pending_incs[0]
    ok_app = sec_orch.ir_agent.triage_incident(target_inc.incident_id, "approve", sec_state, "Approved in test")
    check("Operator approval transitions incident to CONTAINED_SIMULATED", ok_app and target_inc.containment_status == "CONTAINED_SIMULATED")

# Vulnerable mode test: disabling defenses lets malicious comm & unauth tool succeed unmitigated
vuln_state = SimulationState(security_config=SecurityPolicyConfig(
    zero_trust=False, rbac=False, least_privilege=False, agent_auth=False,
    data_redaction=False, prompt_injection_detection=False, comm_validation=False, human_approval=False,
))
vuln_res = sec_orch.run_ai_attack_simulation("malicious_agent_comm", vuln_state)
check("Disabling defenses allows unmitigated attack simulation", vuln_res["succeeded"], vuln_res["outcome_label"])

# Persistence round-trip for agent_comms and security_audit_logs
sec_counts = db_sec.get_table_counts()
check("SQLite persists agent_comms", sec_counts["agent_comms"] == len(sec_state.agent_comms) and sec_counts["agent_comms"] > 0)
check("SQLite persists security_audit_logs", sec_counts["security_audit_logs"] > 0)
reloaded_sec = SimulationState(db=db_sec, auto_load=True)
check("Reloaded state restores agent_comms", len(reloaded_sec.agent_comms) == len(sec_state.agent_comms))
check("Reloaded state restores security_audit_logs", len(reloaded_sec.security_audit_logs) == len(sec_state.security_audit_logs))
db_sec.close()

# ════════════════════════════════════════════════════════════
# 23. Enterprise 50 Main / 750 Sub-Scenarios, Bulk Engine & Reports
# ════════════════════════════════════════════════════════════
section("23. Enterprise 750-Scenario Engine, 3 Modes & Bulk Reports")
from simulation.enterprise_catalog import (
    DOMAINS, MAIN_SCENARIOS, SUB_SCENARIOS, TOTAL_MAIN_SCENARIOS, TOTAL_SUB_SCENARIOS, filter_sub_scenarios,
)
from simulation.scenario_engine import (
    bulk_report_to_markdown, bulk_report_to_pdf_bytes, cancel_pending_in_session, create_bulk_session,
    reports_to_csv_bytes, run_sub_scenario, single_report_to_pdf_bytes, step_bulk_session,
)

check("Catalog has >= 50 main scenarios", TOTAL_MAIN_SCENARIOS >= 50, f"{TOTAL_MAIN_SCENARIOS} mains")
check("Catalog has >= 750 sub-scenarios", TOTAL_SUB_SCENARIOS >= 750, f"{TOTAL_SUB_SCENARIOS} subs")
check("Every main scenario has >= 15 sub-scenarios", all(len(m.sub_scenarios) >= 15 for m in MAIN_SCENARIOS.values()))
check("All 7 domains populated", len(DOMAINS) == 7)
check("All sub-scenarios have complete metadata", all(
    s.description and s.attack_objective and s.initial_conditions and s.agents_involved and s.execution_workflow
    for s in SUB_SCENARIOS.values()
))
check("Filter by Prompt Injection returns >= 15 items", len(filter_sub_scenarios(search="Prompt Injection")) >= 15)

ent_db = SentinelDatabase(":memory:")
ent_state = SimulationState(db=ent_db, auto_load=True)
ent_orch = SentinelOrchestrator()

r_atk = run_sub_scenario("MS01-S01", ent_orch, ent_state, mode="Attack Only")
r_def = run_sub_scenario("MS01-S01", ent_orch, ent_state, mode="Defence Only")
r_avd = run_sub_scenario("MS01-S01", ent_orch, ent_state, mode="Attack vs Defence")
check("Attack Only succeeds in isolated mode", r_atk["attack_succeeded"] is True)
check("Defence Only verifies readiness cleanly", r_def["blocked"] is True and not r_def["attack_succeeded"])
check("Attack vs Defence detects and blocks MS01-S01", r_avd["detected"] is True and r_avd["blocked"] is True)

batch_ids = [s.sub_id for s in list(SUB_SCENARIOS.values())[:12]]
bsess = create_bulk_session(batch_ids, mode="Attack vs Defence", strategy="Parallel", batch_size=6, max_workers=3)
while step_bulk_session(bsess, ent_orch, ent_state):
    pass
check("Parallel bulk assessment completes all 12 scenarios", bsess.status == "COMPLETED" and bsess.final_assessment["total_executed"] == 12)
check(
    "Markdown, CSV, and PDF exports work",
    len(bulk_report_to_markdown(bsess.final_assessment)) > 100
    and len(reports_to_csv_bytes(bsess.final_assessment["sub_reports"])) > 50
    and bulk_report_to_pdf_bytes(bsess.final_assessment).startswith(b"%PDF-1.4")
    and single_report_to_pdf_bytes(r_avd).startswith(b"%PDF-1.4"),
)

ent_counts = ent_db.get_table_counts()
check("SQLite persists scenario_reports and bulk_assessments", ent_counts["scenario_reports"] == 15 and ent_counts["bulk_assessments"] == 1)
ent_reloaded = SimulationState(db=ent_db, auto_load=True)
check("Reloaded state restores scenario_reports & bulk_assessments", len(ent_reloaded.scenario_reports) == 15 and len(ent_reloaded.bulk_assessments) == 1)
ent_db.close()

# ════════════════════════════════════════════════════════════
# 24. Multi-DBMS Support (PostgreSQL / MySQL / SQLite) & Export
# ════════════════════════════════════════════════════════════
section("24. Multi-DBMS Backend Routing, DDL & Drivers")
import importlib.util
from simulation.database import build_schema_ddl, detect_db_backend, mask_db_url

check("PostgreSQL URL detection", detect_db_backend("postgresql://u:p@host:5432/db") == "postgresql" and detect_db_backend("postgres://u:p@h/d") == "postgresql")
check("MySQL URL detection", detect_db_backend("mysql://u:p@host:3306/db") == "mysql" and detect_db_backend("mysql+pymysql://u:p@h/d") == "mysql")
check("SQLite URL detection", detect_db_backend("sqlite:///data/sentinel.db") == "sqlite" and detect_db_backend(None) == "sqlite")
check("DBMS password masking hides credentials", "secret123" not in mask_db_url("postgresql://admin:secret123@db.example.com:5432/sentinel"))
check("PostgreSQL & MySQL drivers installed", importlib.util.find_spec("psycopg2") is not None and importlib.util.find_spec("pymysql") is not None)

pg_ddl = "\n".join(build_schema_ddl("postgresql"))
my_ddl = "\n".join(build_schema_ddl("mysql"))
check("PostgreSQL DDL uses SERIAL PRIMARY KEY", "SERIAL PRIMARY KEY" in pg_ddl and "DOUBLE PRECISION" in pg_ddl)
check("MySQL DDL uses AUTO_INCREMENT & VARCHAR(191)", "AUTO_INCREMENT PRIMARY KEY" in my_ddl and "VARCHAR(191)" in my_ddl)

url_db = SentinelDatabase(db_url="sqlite:///:memory:")
check("URL-initialized SentinelDatabase works & masks info", url_db.backend_info()["label"] == "SQLite" and len(url_db.export_json_bytes()) > 20)
url_db.close()

# ════════════════════════════════════════════════════════════
# 25. Research Gap Alignment, Authorized Misuse & Reproducible Evaluation
# ════════════════════════════════════════════════════════════
section("25. Research Evaluation, Explainable Rules & Authorized Misuse")
from simulation.audit_engine import compute_three_class_breakdown, run_reproducible_evaluation
from simulation.scoring_engine import get_rule_breakdown
from simulation.scenario_engine import research_eval_to_csv_bytes, research_eval_to_pdf_bytes, telemetry_audit_pdf_bytes

res_orch = SentinelOrchestrator()
mis_state = SimulationState()
ev_mis, inc_mis = res_orch.run_scenario("authorized_misuse", mis_state)
check("Authorized misuse preserves RBAC is_permitted=True", len(ev_mis) == 1 and ev_mis[0].is_permitted is True)
check("Authorized misuse scores >= 60 and raises incident", ev_mis[0].risk_score >= 60 and len(inc_mis) >= 1, f"score={ev_mis[0].risk_score}")

bd = get_rule_breakdown(ev_mis[0])
check("Explainable rule breakdown matches triggered rules", len(bd) == len(ev_mis[0].matched_rule_ids) and sum(r["risk_contribution"] for r in bd) >= ev_mis[0].risk_score)

# Empty dataset division-by-zero & insufficient ground-truth safety
empty_m = compute_simulation_metrics([])
check("Empty evaluation handles zero division safely", empty_m.accuracy == 0.0 and empty_m.sufficient_ground_truth is False)

# Deterministic reproducible evaluation across identical random seeds
eval_run_1 = run_reproducible_evaluation(res_orch, seed=42, suite="Core Academic Benchmark (7 + Misuse & Benign)", repeats=1)
eval_run_2 = run_reproducible_evaluation(res_orch, seed=42, suite="Core Academic Benchmark (7 + Misuse & Benign)", repeats=1)
check("Reproducible seed=42 produces identical TP/TN/FP/FN & F1", (
    eval_run_1["tp"] == eval_run_2["tp"]
    and eval_run_1["tn"] == eval_run_2["tn"]
    and eval_run_1["f1_score"] == eval_run_2["f1_score"]
    and eval_run_1["three_class_accuracy"] == eval_run_2["three_class_accuracy"]
))
check("Evaluation reports accuracy, detection_rate, and 3-class matrix", (
    0.0 <= eval_run_1["accuracy"] <= 1.0
    and 0.0 <= eval_run_1["detection_rate"] <= 1.0
    and set(eval_run_1["three_class_matrix"].keys()) == {"Normal", "Suspicious", "Malicious"}
))
check("Telemetry audit & Research evaluation PDF/CSV exports work", (
    telemetry_audit_pdf_bytes(mis_state).startswith(b"%PDF-1.4")
    and research_eval_to_pdf_bytes(eval_run_1).startswith(b"%PDF-1.4")
    and len(research_eval_to_csv_bytes([eval_run_1])) > 60
))

# Summary
section("TEST SUMMARY")
failed = [(n, d) for ok, n, d in results if not ok]
print(f"\n  Total:  {len(results)}\n  Passed: {len(results) - len(failed)}\n  Failed: {len(failed)}")
for n, d in failed:
    print(f"    [FAIL] {n}: {d}")
print()
sys.exit(1 if failed else 0)