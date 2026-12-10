"""
SENTINEL: MULTI-AGENT AI "CORPORATE ESPIONAGE" & SECURITY SIMULATOR
Enterprise Blended SOC & Scenario-Driven Simulation Platform - app.py
"""

from datetime import datetime
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile
from typing import Any, Dict, List, Set
import uuid

_SENTINEL_ROOT = str(Path(__file__).resolve().parent)
if _SENTINEL_ROOT not in sys.path:
    sys.path.insert(0, _SENTINEL_ROOT)

import pandas as pd
import plotly.graph_objects as go
import streamlit as st

from orchestrator import SentinelOrchestrator
from simulation.audit_engine import (
    compute_simulation_metrics,
    compute_three_class_breakdown,
    compute_threshold_sensitivity,
    run_reproducible_evaluation,
)
from simulation.company_data import EMPLOYEES
from simulation.database import ALLOWED_TABLES, SentinelDatabase, resolve_configured_db_url
from simulation.enterprise_catalog import (
    DOMAINS,
    MAIN_SCENARIOS,
    SUB_SCENARIOS,
    TOTAL_MAIN_SCENARIOS,
    TOTAL_SUB_SCENARIOS,
)
from simulation.scenario_engine import (
    SIMULATION_MODES,
    bulk_report_to_markdown,
    bulk_report_to_pdf_bytes,
    cancel_pending_in_session,
    create_bulk_session,
    finalize_bulk_report,
    reports_to_csv_bytes,
    research_eval_to_csv_bytes,
    research_eval_to_pdf_bytes,
    retry_failed_in_session,
    run_sub_scenario,
    single_report_to_pdf_bytes,
    step_bulk_session,
    telemetry_audit_pdf_bytes,
)
from simulation.scenarios_library import (
    SCENARIO_CATALOG,
    ScenarioCategory,
    TOTAL_SCENARIOS,
)
from simulation.scoring_engine import get_rule_breakdown
from simulation.security_defenses import AGENT_PROFILES
from simulation.state_manager import SimulationState
from ui_components import (
    OFFICIAL_INSTITUTION_LINE,
    OFFICIAL_PROJECT_TITLE,
    PAGE_ICONS,
    PAGES,
    RISK_COLORS,
    SEVERITY_BADGE_COLORS,
    build_access_graph_figure,
    build_agent_comm_graph,
    build_event_timeline_figure,
    cached_assets_df,
    cached_role_matrix_df,
    cached_rules_catalog_df,
    render_insight,
    risk_band_label,
    severity_badge_markup,
    short_decision,
)


st.set_page_config(
    page_title="SENTINEL | Multi-Agent AI Security Simulator",
    page_icon=":material/shield:",
    layout="wide",
    initial_sidebar_state="expanded",
)


# ── Database & Session State Initialization ───────────────────────────────────

IS_STREAMLIT_CLOUD = Path("/mount/src").exists() or bool(os.environ.get("STREAMLIT_SHARING_MODE"))

if "session_uid" not in st.session_state:
    st.session_state.session_uid = uuid.uuid4().hex[:10]
if "custom_db_url" not in st.session_state:
    st.session_state.custom_db_url = ""
if "isolate_session_db" not in st.session_state:
    st.session_state.isolate_session_db = IS_STREAMLIT_CLOUD and not bool(resolve_configured_db_url())


@st.cache_resource
def get_database(db_url: str = "", session_scope: str = "") -> SentinelDatabase:
    """Return a database handle (external PostgreSQL/MySQL, Cloud per-session SQLite, or local SQLite)."""
    if db_url:
        return SentinelDatabase(db_url=db_url)
    if session_scope:
        sess_file = Path(tempfile.gettempdir()) / f"sentinel_ws_{session_scope}.db"
        return SentinelDatabase(db_path=sess_file)
    return SentinelDatabase()


_scope_arg = st.session_state.session_uid if (st.session_state.isolate_session_db and not st.session_state.custom_db_url) else ""
db: SentinelDatabase = get_database(st.session_state.custom_db_url, _scope_arg)
db_info = db.backend_info()

if "sim_state" not in st.session_state:
    st.session_state.sim_state = SimulationState(db=db, auto_load=True)
elif st.session_state.sim_state.db is not db:
    st.session_state.sim_state.db = db
    st.session_state.sim_state.load_from_db()

if "orchestrator" not in st.session_state:
    st.session_state.orchestrator = SentinelOrchestrator()

for _key, _default in (
    ("last_action_msg", ""),
    ("last_attack_result", None),
    ("confirm_reset", False),
    ("unit_test_result", None),
    ("live_stream_on", False),
    ("live_active_campaign", None),
    ("live_tick_count", 0),
    ("selected_sub_ids", set()),
    ("bulk_session", None),
    ("pending_confirm_batch", None),
    ("_goto_page", None),
    ("research_runs", []),
):
    if _key not in st.session_state:
        st.session_state[_key] = _default

state: SimulationState = st.session_state.sim_state
orch: SentinelOrchestrator = st.session_state.orchestrator


# ── Constants ─────────────────────────────────────────────────────────────────

AI_ATTACKS = [
    ("prompt_injection", "Prompt injection", "Malicious override instruction injected into agent task context", "Prompt Injection Detection, Zero Trust"),
    ("privilege_escalation", "Privilege escalation", "Low-clearance agent requests escalated Top-Secret role access", "RBAC, Zero Trust, Agent Auth"),
    ("data_leakage", "Data leakage", "Attempted leak of PII, payroll SSNs, and API credentials", "Data Classification, Data Redaction"),
    ("unauthorized_tool", "Unauthorized tool access", "Agent tries invoking privileged SOC tool outside allowlist", "Least Privilege, Policy Enforcement"),
    ("malicious_agent_comm", "Malicious agent communication", "Spoofed/tampered inter-agent directive bypassing IR containment", "Agent Auth (HMAC), Comm Validation"),
    ("insider_threat", "Insider threat attack", "Disgruntled insider attempts bulk exfiltration of Top-Secret minutes", "RBAC, Anomaly Detection, Human Approval"),
]

CORE_TESTS = [
    ("normal", "Baseline workday", "Low (<30 Hold)", {"num_events": 6}),
    ("negligent_policy_spill", "Negligent policy spill", "Flagged / Hold", {}),
    ("unauthorized_access", "Unauthorized access", "High (>60 Block)", {}),
    ("authorized_misuse", "Authorized privilege misuse", "High (>60 Block)", {}),
    ("multi_stage_chain", "Multi-stage killchain", "Critical (>60 Block)", {}),
    ("benign_exception", "Benign maintenance exception", "Low (<30 Hold)", {}),
]


# ── Selection & Execution Helpers ─────────────────────────────────────────────

def _sync_checkbox_keys(ids: List[str], value: bool) -> None:
    sel: Set[str] = st.session_state.selected_sub_ids
    for sid in ids:
        if value:
            sel.add(sid)
        else:
            sel.discard(sid)
        st.session_state[f"chk_{sid}"] = value


def _on_sub_checkbox_change(sid: str) -> None:
    if st.session_state.get(f"chk_{sid}", False):
        st.session_state.selected_sub_ids.add(sid)
    else:
        st.session_state.selected_sub_ids.discard(sid)


def _start_bulk_run(
    sub_ids: List[str],
    mode: str,
    strategy: str,
    batch_size: int,
    params: Dict[str, Any],
) -> None:
    cur = st.session_state.bulk_session
    if cur is not None and cur.status == "RUNNING":
        st.session_state.last_action_msg = "A bulk assessment is already running. Pause or stop it first."
        return
    sess = create_bulk_session(
        sub_ids=sub_ids,
        mode=mode,
        strategy=strategy,
        batch_size=batch_size,
        params=params,
    )
    st.session_state.bulk_session = sess
    st.session_state.pending_confirm_batch = None
    st.session_state.last_action_msg = (
        f"Started batch {sess.session_id} ({len(sess.queue_ids)} scenarios, {mode}, {strategy})."
    )


def execute_scenario(scenario_key: str, **kwargs) -> str:
    try:
        events, incidents = orch.run_scenario(scenario_key, state, **kwargs)
        inc_note = f" -> {len(incidents)} issue/incident(s)" if incidents else ""
        msg = f"Executed '{scenario_key}': {len(events)} event(s){inc_note}."
        st.session_state.last_action_msg = msg
        return msg
    except Exception as ex:
        err = f"Error running '{scenario_key}': {ex}"
        st.session_state.last_action_msg = err
        return err


def execute_ai_attack(attack_key: str) -> Dict[str, Any]:
    res = orch.run_ai_attack_simulation(attack_key, state)
    st.session_state.last_attack_result = res
    st.session_state.last_action_msg = (
        f"Attack Simulation [{res['attack_name']}]: {res['outcome_label']} "
        f"(Defenses: {', '.join(res['defenses_triggered']) or 'None'})"
    )
    return res


def execute_campaign(scenario_ids: List[str], label: str) -> str:
    try:
        events, incidents = orch.run_campaign(scenario_ids, state)
        msg = f"Ran {label} ({len(scenario_ids)} scenarios): {len(events)} events, {len(incidents)} issue/incident(s)."
        st.session_state.last_action_msg = msg
        return msg
    except Exception as ex:
        err = f"Error running {label}: {ex}"
        st.session_state.last_action_msg = err
        return err


def trigger_live_tick(attack_prob: float) -> None:
    events, incidents, tick_label, next_camp = orch.run_live_tick(
        state,
        attack_probability=attack_prob,
        active_campaign=st.session_state.live_active_campaign,
    )
    st.session_state.live_active_campaign = next_camp
    st.session_state.live_tick_count += 1
    inc_note = f" | {len(incidents)} issue/incident(s)" if incidents else ""
    st.session_state.last_action_msg = f"Tick #{st.session_state.live_tick_count}: {tick_label} ({len(events)} event{inc_note})"


def run_unit_test_suite() -> dict:
    tests_path = Path(__file__).resolve().parent / "tests.py"
    proc = subprocess.run(
        [sys.executable, str(tests_path)],
        cwd=_SENTINEL_ROOT,
        capture_output=True,
        text=True,
        timeout=90,
    )
    output = (proc.stdout or "") + ("\n" + proc.stderr if proc.stderr else "")
    total_m = re.search(r"Total:\s*(\d+)", output)
    passed_m = re.search(r"Passed:\s*(\d+)", output)
    failed_m = re.search(r"Failed:\s*(\d+)", output)
    return {
        "returncode": proc.returncode,
        "total": int(total_m.group(1)) if total_m else 0,
        "passed": int(passed_m.group(1)) if passed_m else 0,
        "failed": int(failed_m.group(1)) if failed_m else (1 if proc.returncode != 0 else 0),
        "output": output.strip(),
        "ran_at": datetime.now().strftime("%H:%M:%S"),
    }


@st.fragment(run_every=2.5)
def live_soc_stream_fragment(attack_prob: float) -> None:
    trigger_live_tick(attack_prob)
    st.rerun()


@st.fragment(run_every=0.8)
def live_bulk_runner_fragment() -> None:
    sess = st.session_state.bulk_session
    if sess is not None and sess.status == "RUNNING":
        step_bulk_session(sess, orch, state)
        st.rerun()


# ═════════════════════════════════════════════════════════════════════════════
#  RESTORED & ENHANCED FIXED LEFT SIDEBAR (BRAND + NAV + OPERATIONS + AGENTS)
# ═════════════════════════════════════════════════════════════════════════════

all_agents = orch.get_all_agents()
db_counts = db.get_table_counts()
restricted_actors = [e for e in EMPLOYEES.values() if e.is_restricted]
pending_approvals = [i for i in state.incidents if i.containment_status == "PENDING_APPROVAL"]
permit_issues = [i for i in state.incidents if i.containment_status == "PERMIT_REVIEW_REQUIRED"]
sec_cfg = state.security_config
bulk_sess = st.session_state.bulk_session

with st.sidebar:
    st.markdown("### :material/shield_lock: SENTINEL")
    st.caption("AI Espionage & Security Platform")

    with st.container(horizontal=True):
        st.badge(f"{len(all_agents)} agents", icon=":material/smart_toy:", color="green")
        st.badge(f"{sec_cfg.enabled_count()}/13", icon=":material/verified_user:", color="blue")

    if st.session_state._goto_page in PAGES:
        st.session_state["nav_page"] = st.session_state._goto_page
        st.session_state._goto_page = None

    active_page = st.radio(
        "Workspace navigation",
        PAGES,
        format_func=lambda p: f"{PAGE_ICONS[p]}  {p}",
        key="nav_page",
        label_visibility="collapsed",
    )

    if st.session_state.selected_sub_ids:
        st.info(
            f"**{len(st.session_state.selected_sub_ids)} / {TOTAL_SUB_SCENARIOS}** sub-scenarios selected in Explorer",
            icon=":material/checklist:",
        )

    with st.expander("Operations control", icon=":material/tune:", on_change="rerun") as ops_exp:
        if ops_exp.open:
            if st.button("Run full enterprise demo", type="primary", icon=":material/bolt:", width="stretch", key="btn_full_demo"):
                with st.spinner("Running multi-agent enterprise demo..."):
                    execute_scenario("full_demo")
                st.rerun()

            st.caption("Quick scenario dispatch")
            for c_key, c_label, c_sev, c_kw in CORE_TESTS:
                if st.button(f"{c_label}", key=f"core_btn_{c_key}", help=f"Severity target: {c_sev}", width="stretch"):
                    execute_scenario(c_key, **c_kw)
                    st.rerun()

            st.caption(f"Legacy {TOTAL_SCENARIOS}-scenario suite")
            sb_cat = st.selectbox("Category", ["All categories"] + [c.value for c in ScenarioCategory], key="sb_lib_cat")
            cat_specs = [
                s for s in SCENARIO_CATALOG.values()
                if sb_cat == "All categories" or s.category.value == sb_cat
            ]
            if st.button(f"Run suite ({len(cat_specs)})", icon=":material/playlist_play:", width="stretch", key="sb_run_batch"):
                with st.spinner(f"Executing {len(cat_specs)} scenarios..."):
                    execute_campaign([s.scenario_id for s in cat_specs], sb_cat)
                st.rerun()

            live_on = st.toggle("Auto-stream live feed", key="live_stream_on")
            attack_pct = st.slider("Threat rate (%)", 10, 90, 40, step=10, key="live_attack_pct")
            if st.button("Step 1 live tick", icon=":material/skip_next:", width="stretch", key="btn_live_step"):
                trigger_live_tick(attack_pct / 100.0)
                st.rerun()
            if live_on:
                st.caption(f"Streaming active (tick #{st.session_state.live_tick_count}).")
                live_soc_stream_fragment(attack_pct / 100.0)

            if st.button("Run unit test suite", icon=":material/checklist:", width="stretch", key="btn_run_unit_tests"):
                with st.spinner("Running tests.py..."):
                    st.session_state.unit_test_result = run_unit_test_suite()
                st.rerun()
            ut = st.session_state.unit_test_result
            if ut is not None:
                if ut["returncode"] == 0:
                    st.success(f"Passed {ut['passed']}/{ut['total']} ({ut['ran_at']})")
                else:
                    st.error(f"{ut['failed']} failed ({ut['passed']}/{ut['total']})")

    with st.expander(f"Cooperating agents ({len(all_agents)})", icon=":material/groups:", on_change="rerun") as ag_exp:
        if ag_exp.open:
            for ag in all_agents:
                st_val = ag.status.value
                b_col = "green" if st_val == "COMPLETED" else ("blue" if st_val == "RUNNING" else "gray")
                with st.container(border=True):
                    c_ag1, c_ag2 = st.columns([3, 2], vertical_alignment="center")
                    with c_ag1:
                        st.markdown(f"**{ag.name}**")
                    with c_ag2:
                        st.badge(st_val, color=b_col)
                    st.caption(f"Events: **{ag.events_processed}** · Handoffs: **{ag.handoffs_sent}**")

    with st.expander("State & database", icon=":material/database:", on_change="rerun") as db_exp:
        if db_exp.open:
            size_note = f" ({db.get_file_size_kb()} KB)" if db.backend == "sqlite" else ""
            st.caption(
                f"Engine: **{db_info['label']}** · `{db_info['target']}`{size_note}\n\n"
                f"Events: **{db_counts['events']}** · Reports: **{db_counts['scenario_reports']}** · Bulk: **{db_counts['bulk_assessments']}**"
            )
            if st.button("Reload from DB", icon=":material/refresh:", width="stretch", key="btn_reload_db"):
                cnt = state.load_from_db()
                st.session_state.last_action_msg = f"Reloaded {cnt} event(s) from {db_info['label']}."
                st.rerun()
            if not st.session_state.confirm_reset:
                if st.button("Reset simulation state", icon=":material/delete:", width="stretch", key="btn_reset_ask"):
                    st.session_state.confirm_reset = True
                    st.rerun()
            else:
                st.warning("Clear all simulation & DB records?")
                r1, r2 = st.columns(2)
                with r1:
                    if st.button("Clear", type="primary", width="stretch", key="btn_reset_yes"):
                        orch.reset_simulation(state)
                        st.session_state.live_stream_on = False
                        st.session_state.last_attack_result = None
                        st.session_state.bulk_session = None
                        st.session_state.confirm_reset = False
                        st.session_state.last_action_msg = "All simulation data reset to baseline."
                        st.rerun()
                with r2:
                    if st.button("Cancel", width="stretch", key="btn_reset_no"):
                        st.session_state.confirm_reset = False
                        st.rerun()


# ── Auto-step Active Bulk Assessment ──────────────────────────────────────────

if bulk_sess is not None and bulk_sess.status == "RUNNING":
    live_bulk_runner_fragment()


# ── Workspace Page Header (Official Title ONLY on Main Dashboard) ─────────────

active_run_id = getattr(state, "active_run_id", "RUN-001")

if active_page == "Main Dashboard":
    with st.container(border=True):
        hl, hr = st.columns([3.2, 1.8], vertical_alignment="center")
        with hl:
            st.markdown(f"## {OFFICIAL_PROJECT_TITLE}")
            st.caption(
                f"{OFFICIAL_INSTITUTION_LINE} · "
                f"Deterministic Rule Engine + Zero-Trust Multi-Agent Sandbox · "
                f"`{TOTAL_MAIN_SCENARIOS}` Main / `{TOTAL_SUB_SCENARIOS}` Sub-Scenarios"
            )
        with hr:
            with st.container(horizontal=True, horizontal_alignment="right"):
                if bulk_sess is not None and bulk_sess.status == "RUNNING":
                    st.badge("Bulk running", icon=":material/sync:", color="blue")
                elif st.session_state.live_stream_on:
                    st.badge("Live stream ON", icon=":material/sensors:", color="red")
                else:
                    st.badge("System armed", icon=":material/verified_user:", color="green")
                if permit_issues:
                    st.badge(f"{len(permit_issues)} permit (<30)", icon=":material/help:", color="yellow")
                if pending_approvals:
                    st.badge(f"{len(pending_approvals)} approval (>60)", icon=":material/gavel:", color="orange")
                st.badge(f"{db_info['label']}: {db_counts['events']}", icon=":material/database:", color="gray")
else:
    hl, hr = st.columns([3, 2], vertical_alignment="center")
    with hl:
        st.title(f"{PAGE_ICONS[active_page]} {active_page}")
        st.caption(
            f"SENTINEL Security Workspace · Active Run `{active_run_id}` · "
            f"Defenses Active `{sec_cfg.enabled_count()}/13`"
        )
    with hr:
        with st.container(horizontal=True, horizontal_alignment="right"):
            if st.session_state.selected_sub_ids:
                st.badge(f"{len(st.session_state.selected_sub_ids)} selected", icon=":material/checklist:", color="blue")
            if permit_issues:
                st.badge(f"{len(permit_issues)} permit (<30)", icon=":material/help:", color="yellow")
            if pending_approvals:
                st.badge(f"{len(pending_approvals)} approval (>60)", icon=":material/gavel:", color="orange")
            st.badge(f"Events: {state.total_events}", icon=":material/database:", color="gray")

if st.session_state.last_action_msg:
    st.info(st.session_state.last_action_msg, icon=":material/info:")


# ═════════════════════════════════════════════════════════════════════════════
#  PAGE 1: MAIN DASHBOARD
# ═════════════════════════════════════════════════════════════════════════════

if active_page == "Main Dashboard":
    active_sims_cnt = len(state.bulk_assessments) + (1 if (bulk_sess is not None and bulk_sess.status == "RUNNING") else 0)
    detected_cnt = sum(1 for e in state.events if e.risk_score >= 30) + sum(1 for r in state.scenario_reports if r.get("detected"))
    blocked_cnt = state.blocked_attempts
    below30_cnt = sum(1 for e in state.events if e.risk_score < 30)
    above60_cnt = sum(1 for e in state.events if e.risk_score > 60)
    recent_risk_series = [e.risk_score for e in state.events[-14:]] if state.events else [0, 0]

    with st.grid(6, gap="small"):
        st.metric("Total AI agents", len(all_agents), delta="Online", border=True, height="stretch")
        st.metric("Active simulations", active_sims_cnt, delta=f"{len(state.scenario_reports)} runs", border=True, height="stretch")
        st.metric("Active threats", state.open_incidents, delta=f"{above60_cnt} critical/high", delta_color="inverse", border=True, height="stretch")
        st.metric("Detected attacks", detected_cnt, border=True, height="stretch")
        st.metric("Blocked attacks", blocked_cnt, border=True, height="stretch")
        st.metric(
            "Security risk score",
            f"{state.average_risk_score} / 100",
            chart_data=recent_risk_series,
            chart_type="area",
            border=True,
            height="stretch",
        )

    if permit_issues:
        with st.container(border=True):
            st.subheader(f"Zero-Trust permission holds (Risk score < 30): {len(permit_issues)} open", icon=":material/help:")
            for idx, p_inc in enumerate(reversed(permit_issues[:4])):
                st.warning(p_inc.summary, icon=":material/warning:")
                pc1, pc2, pc3 = st.columns([2.2, 1, 1], vertical_alignment="center")
                with pc1:
                    st.caption(f"Issue `{p_inc.incident_id}` · Trigger `{p_inc.triggering_event_id}` · Should this access be permitted or not?")
                with pc2:
                    if st.button("Permit access", type="primary", key=f"dash_perm_{idx}_{p_inc.incident_id}", width="stretch"):
                        orch.ir_agent.triage_incident(p_inc.incident_id, "permit", state, "Permitted from Main Dashboard")
                        st.session_state.last_action_msg = f"Permitted access for {p_inc.actor_name} ({p_inc.incident_id})."
                        st.rerun()
                with pc3:
                    if st.button("Keep blocked", key=f"dash_deny_{idx}_{p_inc.incident_id}", width="stretch"):
                        orch.ir_agent.triage_incident(p_inc.incident_id, "deny", state, "Kept blocked from Main Dashboard")
                        st.session_state.last_action_msg = f"Kept access blocked for {p_inc.actor_name} ({p_inc.incident_id})."
                        st.rerun()
            render_insight(
                f"{len(permit_issues)} access attempt(s) scored below 30 and were placed on Zero-Trust Hold.",
                "SENTINEL blocks `<30` low-risk access first and raises an authorization confirmation issue.",
                "Select **Permit access** for legitimate workflows or **Keep blocked** to maintain restriction.",
                level="warning",
            )

    if not state.events:
        render_insight(
            "Telemetry stream is currently empty.",
            f"The platform is armed with {TOTAL_MAIN_SCENARIOS} main scenarios ({TOTAL_SUB_SCENARIOS} sub-scenarios), 6 AI agents, and {sec_cfg.enabled_count()}/13 active defense gates.",
            "Open **Scenario Explorer** to browse all 50 categories visually, or launch an action from **Operations control** in the left sidebar.",
        )
    else:
        row1_l, row1_r = st.columns([1.45, 1])
        with row1_l:
            with st.container(border=True):
                st.subheader("Security event timeline", icon=":material/timeline:")
                st.plotly_chart(build_event_timeline_figure(state), width="stretch", alt="Chronological event risk timeline")
                render_insight(
                    f"Showing latest {min(60, len(state.events))} telemetry events across `<30 Hold`, `30-60 Flag`, and `>60 Block` policy thresholds.",
                    "Deterministic rule weights combine with Bayesian threat posterior inference.",
                    "Inspect spikes above the `60` line in **Threat Monitoring** or triage open tickets in **Incident Response**.",
                )
        with row1_r:
            with st.container(border=True):
                st.subheader("Threat distribution", icon=":material/donut_small:")
                sev_counts = {"Low": 0, "Medium": 0, "High": 0, "Critical": 0}
                for ev in state.events:
                    sev_counts[ev.risk_level.value] = sev_counts.get(ev.risk_level.value, 0) + 1
                fig_sev = go.Figure(
                    data=[
                        go.Bar(
                            x=list(sev_counts.keys()),
                            y=list(sev_counts.values()),
                            marker=dict(color=[RISK_COLORS[k] for k in sev_counts]),
                            text=list(sev_counts.values()),
                            textposition="auto",
                        )
                    ]
                )
                fig_sev.update_layout(
                    paper_bgcolor="rgba(0,0,0,0)",
                    plot_bgcolor="#0B1120",
                    height=255,
                    margin=dict(l=10, r=10, t=15, b=15),
                    font=dict(color="#94A3B8", size=11),
                    yaxis=dict(gridcolor="#1E293B"),
                    xaxis=dict(showgrid=False),
                )
                st.plotly_chart(fig_sev, width="stretch", alt="Threat severity distribution chart")
                dom = max(sev_counts, key=lambda k: sev_counts[k])
                render_insight(
                    f"Dominant classification is **{dom}** ({sev_counts[dom]} event(s)).",
                    f"`{above60_cnt}` scored `>60` (denied) while `{below30_cnt}` scored `<30` (permission hold).",
                    "Open **Security Analytics** for Precision/Recall and confusion matrix evaluation.",
                    level="error" if (sev_counts["Critical"] + sev_counts["High"]) > 0 else "info",
                )

        row2_l, row2_r = st.columns(2)
        with row2_l:
            with st.container(border=True):
                st.subheader("Agent communication & trust topology", icon=":material/hub:")
                st.plotly_chart(build_agent_comm_graph(state), width="stretch", alt="Multi-agent communication graph")
                render_insight(
                    f"Recorded `{len(state.agent_comms)}` inter-agent messages across 6 autonomous roles.",
                    "HMAC-SHA256 signatures, allowed hop topology, and prompt-injection guards inspect every handoff.",
                    "Manage tools, trust scores, and detailed message ledgers in **Agent Management**.",
                )
        with row2_r:
            with st.container(border=True):
                st.subheader("Simulation performance by domain", icon=":material/bar_chart:")
                if state.scenario_reports:
                    dom_stats: Dict[str, Dict[str, int]] = {}
                    for rpt in state.scenario_reports:
                        d_name = rpt.get("domain", "Other")
                        rec = dom_stats.setdefault(d_name, {"Blocked": 0, "Detected": 0, "Unmitigated": 0})
                        if rpt.get("blocked"):
                            rec["Blocked"] += 1
                        elif rpt.get("attack_succeeded"):
                            rec["Unmitigated"] += 1
                        else:
                            rec["Detected"] += 1
                    dom_labels = list(dom_stats.keys())
                    fig_perf = go.Figure(
                        data=[
                            go.Bar(name="Blocked", x=dom_labels, y=[dom_stats[k]["Blocked"] for k in dom_labels], marker_color="#10B981"),
                            go.Bar(name="Detected", x=dom_labels, y=[dom_stats[k]["Detected"] for k in dom_labels], marker_color="#38BDF8"),
                            go.Bar(name="Unmitigated", x=dom_labels, y=[dom_stats[k]["Unmitigated"] for k in dom_labels], marker_color="#EF4444"),
                        ]
                    )
                    fig_perf.update_layout(
                        barmode="stack",
                        paper_bgcolor="rgba(0,0,0,0)",
                        plot_bgcolor="#0B1120",
                        height=390,
                        margin=dict(l=15, r=15, t=25, b=40),
                        font=dict(color="#94A3B8", size=11),
                        yaxis=dict(gridcolor="#1E293B"),
                        legend=dict(orientation="h", yanchor="bottom", y=1.01, xanchor="center", x=0.5),
                    )
                    st.plotly_chart(fig_perf, width="stretch", alt="Simulation performance by security domain")
                else:
                    dec_counts = {"Blocked": state.blocked_attempts, "Flagged": state.flagged_attempts, "Allowed": max(0, state.total_events - state.blocked_attempts - state.flagged_attempts)}
                    fig_dec = go.Figure(
                        data=[go.Bar(x=list(dec_counts.keys()), y=list(dec_counts.values()), marker_color=["#EF4444", "#F59E0B", "#10B981"])]
                    )
                    fig_dec.update_layout(paper_bgcolor="rgba(0,0,0,0)", plot_bgcolor="#0B1120", height=390, margin=dict(l=15, r=15, t=20, b=20), font=dict(color="#94A3B8", size=11))
                    st.plotly_chart(fig_dec, width="stretch", alt="Enforcement outcome breakdown")
                render_insight(
                    f"Completed `{len(state.scenario_reports)}` scenario report(s) and `{len(state.bulk_assessments)}` bulk campaign(s).",
                    "Each sub-scenario compares adversarial payload objectives against enabled defenses.",
                    "Run full domain assessments in **Scenario Explorer** and export PDF/CSV reports in **Simulation History**.",
                )

    row3_l, row3_r = st.columns([1.2, 1])
    with row3_l:
        with st.container(border=True):
            st.subheader("Recent security incidents", icon=":material/gavel:")
            if state.incidents:
                inc_rows = [
                    {
                        "Incident": i.incident_id,
                        "Actor": i.actor_name,
                        "Severity": i.severity.value,
                        "State": i.containment_status,
                        "Audit": i.audit_verdict,
                    }
                    for i in reversed(state.incidents[-8:])
                ]
                st.dataframe(pd.DataFrame(inc_rows), hide_index=True, width="stretch", alt="Recent security incidents table")
            else:
                st.caption("No incidents queued — execute a threat scenario to observe automated IR triage.")
    with row3_r:
        with st.container(border=True):
            st.subheader("Live event monitoring terminal", icon=":material/terminal:")
            if state.cef_logs:
                st.code("\n".join(reversed(state.cef_logs[-10:])), language="text")
            else:
                st.caption("CEF syslog terminal idle — telemetry records stream here in real time.")

    with st.container(border=True):
        st.subheader("Active AI agents overview", icon=":material/smart_toy:")
        with st.grid(6, gap="small"):
            for ag in all_agents:
                dos = ag.get_status_dossier()
                b_col = "green" if dos["Status"] == "COMPLETED" else ("blue" if dos["Status"] == "RUNNING" else "gray")
                with st.container(border=True, height="stretch"):
                    st.markdown(f"**{dos['Name'].replace(' Agent', '')}**")
                    st.badge(dos["Status"], color=b_col)
                    st.caption(f"Events: **{dos['Events Processed']}**")
                    st.caption(f"Handoffs: **{dos['Handoffs Sent']}**")


# ═════════════════════════════════════════════════════════════════════════════
#  PAGE 2: SCENARIO EXPLORER (VISUAL CATEGORY-BASED BROWSER + FULL SELECTION)
# ═════════════════════════════════════════════════════════════════════════════

elif active_page == "Scenario Explorer":
    selected_set: Set[str] = st.session_state.selected_sub_ids
    full_main_ids = [
        mid for mid, ms in MAIN_SCENARIOS.items()
        if all(s.sub_id in selected_set for s in ms.sub_scenarios)
    ]
    partial_main_ids = [
        mid for mid, ms in MAIN_SCENARIOS.items()
        if any(s.sub_id in selected_set for s in ms.sub_scenarios) and mid not in full_main_ids
    ]
    active_main_count = len(full_main_ids) + len(partial_main_ids)

    # ── Dedicated Scenario Selection Summary Card ──────────────────────────────
    with st.container(border=True):
        st.subheader("Scenario selection summary", icon=":material/checklist:")
        with st.grid(5, gap="small"):
            st.metric("Total main scenarios", TOTAL_MAIN_SCENARIOS, border=True, height="stretch")
            st.metric("Total sub-scenarios", TOTAL_SUB_SCENARIOS, border=True, height="stretch")
            st.metric(
                "Selected main scenarios",
                f"{active_main_count} / {TOTAL_MAIN_SCENARIOS}",
                delta=f"{len(full_main_ids)} full · {len(partial_main_ids)} partial",
                border=True,
                height="stretch",
            )
            st.metric("Selected sub-scenarios", len(selected_set), border=True, height="stretch")
            st.metric("Total selected simulations", len(selected_set), border=True, height="stretch")

        # ── Search-Free Visual Domain & Severity Filters ──────────────────────
        cat_choices = ["All Categories"] + DOMAINS
        picked_domain = st.segmented_control(
            "Browse by security category",
            cat_choices,
            default="All Categories",
            required=True,
            key="exp_domain_pills",
        )
        picked_sev = st.pills(
            "Filter by severity",
            ["Critical", "High", "Medium", "Low"],
            default=["Critical", "High", "Medium", "Low"],
            selection_mode="multi",
            key="exp_sev_pills",
        )

        visible_mains = [
            ms for ms in MAIN_SCENARIOS.values()
            if (picked_domain == "All Categories" or ms.domain == picked_domain)
        ]
        visible_sub_ids = [
            sub.sub_id
            for ms in visible_mains
            for sub in ms.sub_scenarios
            if (not picked_sev or sub.severity in picked_sev)
        ]

        # Global Selection Controls (Selecting NEVER auto-executes!)
        with st.container(horizontal=True):
            if st.button(f"Select All Sub-Scenarios ({TOTAL_SUB_SCENARIOS})", key="btn_sel_all_750", icon=":material/select_all:"):
                _sync_checkbox_keys(list(SUB_SCENARIOS.keys()), True)
                st.rerun()
            if st.button(f"Select All Main Scenarios ({TOTAL_MAIN_SCENARIOS})", key="btn_sel_all_mains", icon=":material/library_add_check:"):
                _sync_checkbox_keys(list(SUB_SCENARIOS.keys()), True)
                st.rerun()
            if st.button(f"Select Visible Category ({len(visible_sub_ids)})", key="btn_sel_filtered", icon=":material/done_all:"):
                _sync_checkbox_keys(visible_sub_ids, True)
                st.rerun()
            if st.button("Deselect Everything", key="btn_desel_all", icon=":material/deselect:"):
                _sync_checkbox_keys(list(SUB_SCENARIOS.keys()), False)
                st.rerun()

    # ── Simulation Execution Configuration Interface ──────────────────────────
    with st.container(border=True):
        st.subheader("Simulation execution configuration", icon=":material/settings_applications:")
        cfg1, cfg2, cfg3 = st.columns([1.4, 1.4, 1])
        with cfg1:
            sim_mode = st.segmented_control(
                "Simulation mode",
                list(SIMULATION_MODES),
                default="Attack vs Defence",
                required=True,
                key="exp_sim_mode",
            )
        with cfg2:
            sim_diff = st.segmented_control(
                "Simulation difficulty",
                ["Low", "Medium", "High", "Extreme"],
                default="High",
                required=True,
                key="exp_sim_diff",
            )
        with cfg3:
            exec_strategy = st.segmented_control(
                "Execution mode",
                ["Sequential", "Parallel"],
                default="Sequential",
                required=True,
                key="exp_exec_strat",
            )

        cfg4, cfg5, cfg6, cfg7 = st.columns([2.2, 1, 1, 1], vertical_alignment="bottom")
        with cfg4:
            sim_agents = st.multiselect(
                "Participating agents",
                list(AGENT_PROFILES.keys()),
                default=["Employee Activity Agent", "Threat Actor Simulation Agent", "Security Analyst Agent", "Incident Response Agent"],
                key="exp_agents",
            )
        with cfg5:
            batch_sz = st.number_input("Batch size", min_value=1, max_value=100, value=15, step=5, key="exp_batch_sz")
        with cfg6:
            after_hrs = st.toggle("After-hours", value=False, key="exp_after_hours")
        with cfg7:
            payload_kb_override = st.number_input("Payload KB (0=auto)", min_value=0, max_value=250000, value=0, step=500, key="exp_payload_kb")

        run_params: Dict[str, Any] = {
            "agents_involved": sim_agents,
            "difficulty": sim_diff,
            "after_hours": after_hrs,
        }
        if payload_kb_override > 0:
            run_params["bytes_kb"] = float(payload_kb_override)

        if selected_set:
            with st.expander(f"Review {len(selected_set)} selected simulation(s) before execution", on_change="rerun", key="exp_review_sel") as rev_exp:
                if rev_exp.open:
                    rev_rows = [
                        {
                            "Sub ID": sid,
                            "Main Category": SUB_SCENARIOS[sid].main_name,
                            "Sub-Scenario": SUB_SCENARIOS[sid].name,
                            "Severity": SUB_SCENARIOS[sid].severity,
                            "Mode": sim_mode,
                            "Difficulty": sim_diff,
                        }
                        for sid in SUB_SCENARIOS.keys()
                        if sid in selected_set
                    ]
                    st.dataframe(pd.DataFrame(rev_rows), hide_index=True, height=220, width="stretch", alt="Selected scenarios review list")

        bulk_running = bulk_sess is not None and bulk_sess.status == "RUNNING"
        if bulk_running:
            st.warning(
                f"Batch `{bulk_sess.session_id}` is currently running — monitor or pause it on **Live Execution Monitor**.",
                icon=":material/sync:",
            )

        b1, b2 = st.columns(2)
        with b1:
            if st.button(
                f"Run Selected Simulations ({len(selected_set)})",
                type="primary",
                icon=":material/play_arrow:",
                width="stretch",
                disabled=(len(selected_set) == 0 or bulk_running),
                key="btn_run_selected",
            ):
                ordered = [sid for sid in SUB_SCENARIOS.keys() if sid in selected_set]
                if len(ordered) >= 20:
                    st.session_state.pending_confirm_batch = {"ids": ordered, "label": f"{len(ordered)} selected scenarios"}
                    st.rerun()
                else:
                    _start_bulk_run(ordered, sim_mode, exec_strategy, int(batch_sz), run_params)
                    step_bulk_session(st.session_state.bulk_session, orch, state)
                    st.session_state._goto_page = "Live Execution Monitor"
                    st.rerun()
        with b2:
            if st.button(
                f"Run Full Security Assessment ({TOTAL_SUB_SCENARIOS})",
                icon=":material/security:",
                width="stretch",
                disabled=bulk_running,
                key="btn_run_full_assessment",
            ):
                st.session_state.pending_confirm_batch = {
                    "ids": list(SUB_SCENARIOS.keys()),
                    "label": f"Full Security Assessment ({TOTAL_SUB_SCENARIOS} scenarios)",
                }
                st.rerun()

        confirm_payload = st.session_state.pending_confirm_batch
        if confirm_payload is not None:
            st.warning(
                f"Confirm batch execution: **{confirm_payload['label']}** in `{sim_mode}` ({sim_diff} difficulty, {exec_strategy}, batch {batch_sz})?",
                icon=":material/warning:",
            )
            cf1, cf2 = st.columns(2)
            with cf1:
                if st.button("Confirm & Start Batch", type="primary", width="stretch", disabled=bulk_running, key="btn_confirm_batch_go"):
                    _start_bulk_run(confirm_payload["ids"], sim_mode, exec_strategy, int(batch_sz), run_params)
                    step_bulk_session(st.session_state.bulk_session, orch, state)
                    st.session_state._goto_page = "Live Execution Monitor"
                    st.rerun()
            with cf2:
                if st.button("Cancel Batch", width="stretch", key="btn_confirm_batch_no"):
                    st.session_state.pending_confirm_batch = None
                    st.rerun()

    # ── 50 Visual Expandable Main Scenario Category Bars ──────────────────────
    render_insight(
        f"Browsing {len(visible_mains)} main categories ({len(visible_sub_ids)} matching sub-scenarios) across the library.",
        "Expand any category bar below to view its 15 sub-scenarios, check individual scenarios, or select/deselect an entire category without typing.",
        "Selections persist while collapsing categories or switching pages, and execution begins only when you click **Run Selected Simulations**.",
    )

    last_domain = None
    for m_spec in visible_mains:
        mid = m_spec.main_id
        sub_list = [s for s in m_spec.sub_scenarios if (not picked_sev or s.severity in picked_sev)]
        if not sub_list:
            continue

        if m_spec.domain != last_domain:
            last_domain = m_spec.domain
            dom_total = sum(1 for ms in visible_mains if ms.domain == last_domain)
            st.markdown(f"### :material/folder_managed: {last_domain} (`{dom_total}` categories)")

        m_ids = [s.sub_id for s in sub_list]
        m_sel_count = sum(1 for sid in m_ids if sid in selected_set)
        is_full = m_sel_count == len(sub_list)
        is_partial = 0 < m_sel_count < len(sub_list)

        if is_full:
            state_icon = "✓"
            state_badge = f":green-badge[ALL SELECTED {m_sel_count}/{len(sub_list)}]"
        elif is_partial:
            state_icon = "◐"
            state_badge = f":orange-badge[PARTIAL {m_sel_count}/{len(sub_list)}]"
        else:
            state_icon = "+"
            state_badge = f":gray-badge[0/{len(sub_list)}]"

        with st.container(border=True):
            mh1, mh2, mh3 = st.columns([3.4, 0.9, 0.9], vertical_alignment="center")
            with mh1:
                st.markdown(
                    f"**[{state_icon}] {m_spec.name} ({len(sub_list)} sub-scenarios)** &nbsp;·&nbsp; `{mid}` &nbsp; {state_badge}"
                )
                st.caption(f"Category: {m_spec.domain} · Vector: {m_spec.attack_type} · Severity: {m_spec.severity}")
            with mh2:
                if st.button("Select All", key=f"ms_all_{mid}", width="stretch"):
                    _sync_checkbox_keys(m_ids, True)
                    st.rerun()
            with mh3:
                if st.button("Deselect All", key=f"ms_none_{mid}", width="stretch"):
                    _sync_checkbox_keys(m_ids, False)
                    st.rerun()

            with st.expander(
                f"View & select sub-scenarios under {m_spec.name} ({m_sel_count}/{len(sub_list)} checked)",
                on_change="rerun",
                key=f"exp_ms_{mid}",
            ) as m_exp:
                if m_exp.open:
                    for sub in sub_list:
                        chk_key = f"chk_{sub.sub_id}"
                        if chk_key not in st.session_state:
                            st.session_state[chk_key] = sub.sub_id in selected_set

                        sc1, sc2, sc3 = st.columns([0.4, 4.3, 0.9], vertical_alignment="center")
                        with sc1:
                            st.checkbox(
                                sub.sub_id,
                                key=chk_key,
                                label_visibility="collapsed",
                                on_change=_on_sub_checkbox_change,
                                args=(sub.sub_id,),
                            )
                        with sc2:
                            st.markdown(
                                f"**`{sub.sub_id}` · {sub.name}** &nbsp; {severity_badge_markup(sub.severity)}\n\n"
                                f"{sub.description}"
                            )
                        with sc3:
                            if st.button("Run 1", key=f"run1_{sub.sub_id}", width="stretch"):
                                rpt = run_sub_scenario(sub.sub_id, orch, state, mode=sim_mode, params=run_params)
                                st.session_state.last_action_msg = (
                                    f"Executed {sub.sub_id} ({sim_mode}, {sim_diff}): Risk {rpt['risk_score']}/100 · "
                                    f"{'UNMITIGATED' if rpt['attack_succeeded'] else ('BLOCKED' if rpt['blocked'] else 'DETECTED')}"
                                )
                                st.rerun()

                        with st.expander(f"Scenario specification: {sub.sub_id}", on_change="rerun", key=f"det_{sub.sub_id}") as d_exp:
                            if d_exp.open:
                                st.markdown(
                                    f"- **Attack objective:** {sub.attack_objective}\n"
                                    f"- **Initial conditions:** {sub.initial_conditions}\n"
                                    f"- **Agents involved:** {', '.join(sub.agents_involved)}\n"
                                    f"- **Expected vulnerable behavior:** {sub.expected_vulnerable_behavior}\n"
                                    f"- **Detection mechanism:** {sub.detection_mechanism}\n"
                                    f"- **Defensive response:** {sub.defensive_response}\n"
                                    f"- **Expected outcome:** {sub.expected_result}"
                                )


# ═════════════════════════════════════════════════════════════════════════════
#  PAGE 3: LIVE EXECUTION MONITOR
# ═════════════════════════════════════════════════════════════════════════════

elif active_page == "Live Execution Monitor":
    if bulk_sess is None:
        render_insight(
            "No batch simulation is currently active.",
            "Selected batches from **Scenario Explorer** stream live progress, execution counts, pause/resume/retry controls, and agent handoffs here.",
            "Open **Scenario Explorer**, check scenarios across any categories, and click **Run Selected Simulations**.",
        )
    else:
        counts = bulk_sess.progress_counts()
        st.subheader(
            f"Batch `{bulk_sess.session_id}` · Status: `{bulk_sess.status}` · `{bulk_sess.mode}` ({bulk_sess.strategy})"
        )
        st.progress(
            counts["pct"] / 100.0,
            text=f"Overall progress: {counts['pct']}% ({counts['completed'] + counts['failed'] + counts['cancelled']} / {counts['total']})",
        )

        with st.grid(4, gap="small"):
            st.metric("Total simulations", counts["total"], border=True)
            st.metric("Completed", counts["completed"], border=True)
            st.metric("Running now", counts["running"], border=True)
            st.metric("Pending", counts["pending"], border=True)
            st.metric("Detected & blocked", counts["blocked"], border=True)
            st.metric("Successful (unmitigated)", counts["succeeded"], border=True)
            st.metric("Failed", counts["failed"], border=True)
            st.metric("Cancelled", counts["cancelled"], border=True)

        with st.container(horizontal=True):
            if bulk_sess.status == "RUNNING":
                if st.button("Pause", key="blk_pause", icon=":material/pause:"):
                    bulk_sess.status = "PAUSED"
                    st.rerun()
                if st.button("Step next chunk", key="blk_step", icon=":material/skip_next:"):
                    step_bulk_session(bulk_sess, orch, state)
                    st.rerun()
            elif bulk_sess.status == "PAUSED":
                if st.button("Resume", type="primary", key="blk_resume", icon=":material/play_arrow:"):
                    bulk_sess.status = "RUNNING"
                    st.rerun()
            if bulk_sess.status in ("RUNNING", "PAUSED"):
                if st.button("Stop", key="blk_stop", icon=":material/stop:"):
                    bulk_sess.status = "STOPPED"
                    finalize_bulk_report(bulk_sess, state)
                    st.rerun()
                if st.button("Cancel pending", key="blk_cancel", icon=":material/cancel:"):
                    cancel_pending_in_session(bulk_sess)
                    finalize_bulk_report(bulk_sess, state)
                    st.rerun()
            if bulk_sess.failed_ids:
                if st.button(f"Retry failed ({len(bulk_sess.failed_ids)})", key="blk_retry", icon=":material/replay:"):
                    retry_failed_in_session(bulk_sess)
                    st.rerun()

        render_insight(
            f"Batch `{bulk_sess.session_id}` is **{bulk_sess.status}**: {counts['completed']} complete, {counts['blocked']} blocked, {counts['succeeded']} succeeded unmitigated, {counts['failed']} failed.",
            f"Strategy `{bulk_sess.strategy}` (batch size {bulk_sess.batch_size}) isolates individual exceptions so one failed scenario never stops the batch.",
            "Control execution above or review consolidated downloadable exports in **Simulation History** once complete.",
            level="error" if counts["succeeded"] > 0 else ("warning" if bulk_sess.status == "PAUSED" else "info"),
        )

        prog_rows = [
            {
                "Sub ID": sid,
                "Main Scenario": SUB_SCENARIOS[sid].main_name,
                "Sub-Scenario": SUB_SCENARIOS[sid].name,
                "Severity": SUB_SCENARIOS[sid].severity,
                "Status": bulk_sess.item_statuses.get(sid, "PENDING"),
            }
            for sid in bulk_sess.queue_ids
        ]
        st.dataframe(pd.DataFrame(prog_rows), hide_index=True, height=360, width="stretch", alt="Per-scenario batch execution table")

    c_l, c_r = st.columns(2)
    with c_l:
        with st.container(border=True):
            st.subheader("Live agent communication graph")
            st.plotly_chart(build_agent_comm_graph(state), width="stretch", alt="Live agent communication graph")
    with c_r:
        with st.container(border=True):
            st.subheader("Execution syslog terminal")
            if state.cef_logs:
                st.code("\n".join(reversed(state.cef_logs[-14:])), language="text")
            else:
                st.caption("Run scenarios to stream CEF audit logs here.")


# ═════════════════════════════════════════════════════════════════════════════
#  PAGE 4: RESEARCH EVALUATION (SYNTHETIC GROUND-TRUTH & REPRODUCIBILITY)
# ═════════════════════════════════════════════════════════════════════════════

elif active_page == "Research Evaluation":
    render_insight(
        "Evaluates the transparent deterministic rule scoring engine against labelled synthetic events (Normal / Suspicious / Malicious).",
        "SENTINEL uses explicit additive rule weights and statistical baselines — NOT a trained ML/LLM detector. Core academic scenarios are measured separately from the extended 50-category scenario catalog.",
        "Run a deterministic seeded experiment below (or evaluate your current session telemetry when sufficient Normal + Threat events exist).",
    )

    with st.container(border=True):
        st.subheader("Reproducible benchmark experiment runner", icon=":material/science:")
        re1, re2, re3, re4 = st.columns([2.2, 1, 1, 1.3], vertical_alignment="bottom")
        with re1:
            eval_suite = st.selectbox(
                "Benchmark suite",
                [
                    "Core Academic Benchmark (7 + Misuse & Benign)",
                    "Authorized-Access Misuse Stress",
                    "Mixed Deterministic Benchmark",
                ],
                key="eval_suite_pick",
            )
        with re2:
            eval_seed = st.number_input("Random seed", min_value=0, max_value=999999, value=42, step=1, key="eval_seed_in")
        with re3:
            eval_repeats = st.number_input("Repeats", min_value=1, max_value=5, value=1, step=1, key="eval_repeats_in")
        with re4:
            if st.button("Run Reproducible Evaluation", type="primary", width="stretch", icon=":material/play_arrow:", key="btn_run_research_eval"):
                res_eval = run_reproducible_evaluation(orch, seed=int(eval_seed), suite=eval_suite, repeats=int(eval_repeats))
                st.session_state.research_runs.append(res_eval)
                st.session_state.last_action_msg = (
                    f"Completed reproducible evaluation {res_eval['eval_id']} ({res_eval['total_events']} events in {res_eval['execution_time_ms']} ms)."
                )
                st.rerun()

    eval_source = st.segmented_control(
        "Evaluation data source",
        ["Latest Seeded Experiment", "Current Live Session Telemetry"],
        default="Latest Seeded Experiment" if st.session_state.research_runs else "Current Live Session Telemetry",
        required=True,
        key="eval_source_pick",
    )

    active_eval = None
    if eval_source == "Latest Seeded Experiment":
        if st.session_state.research_runs:
            active_eval = st.session_state.research_runs[-1]
        else:
            st.info("Click **Run Reproducible Evaluation** above to generate a seeded benchmark run.")
    else:
        live_m = compute_simulation_metrics(state.events, state.incidents)
        if not live_m.sufficient_ground_truth:
            st.warning(
                f"Insufficient ground-truth coverage in current session (`{live_m.total_events}` events; need both Normal and Suspicious/Malicious samples). "
                "Run both baseline and threat scenarios (or click **Run Reproducible Evaluation** above) to avoid skewed 0%/100% metrics.",
                icon=":material/warning:",
            )
        else:
            three_cls = compute_three_class_breakdown(state.events)
            active_eval = {
                "eval_id": f"LIVE-{len(state.events)}",
                "timestamp": datetime.now().isoformat(timespec="seconds"),
                "seed": "Live Session",
                "suite": "Live Session Telemetry",
                "repeats": 1,
                "execution_time_ms": 0.0,
                "total_events": live_m.total_events,
                "tp": live_m.true_positives,
                "tn": live_m.true_negatives,
                "fp": live_m.false_positives,
                "fn": live_m.false_negatives,
                "accuracy": live_m.accuracy,
                "precision": live_m.precision,
                "recall": live_m.recall,
                "detection_rate": live_m.detection_rate,
                "f1_score": live_m.f1_score,
                "fpr": live_m.false_positive_rate,
                "three_class_accuracy": three_cls["three_class_accuracy"],
                "three_class_matrix": three_cls["matrix"],
                "gt_counts": three_cls["gt_counts"],
                "pred_counts": three_cls["pred_counts"],
                "per_scenario": three_cls["per_scenario"],
            }

    if active_eval is not None:
        with st.grid(6, gap="small"):
            st.metric("Processed events", active_eval["total_events"], border=True, height="stretch")
            st.metric("Accuracy", f"{active_eval['accuracy']*100:.1f}%", border=True, height="stretch")
            st.metric("Precision", f"{active_eval['precision']*100:.1f}%", border=True, height="stretch")
            st.metric("Recall / Detect", f"{active_eval['recall']*100:.1f}%", border=True, height="stretch")
            st.metric("F1-score", f"{active_eval['f1_score']:.3f}", border=True, height="stretch")
            st.metric("FPR / Time", f"{active_eval['fpr']*100:.1f}%", delta=f"{active_eval['execution_time_ms']} ms", border=True, height="stretch")

        cm_l, cm_r = st.columns(2)
        with cm_l:
            with st.container(border=True):
                st.subheader("Binary confusion matrix")
                bin_df = pd.DataFrame([
                    {"Actual \\ Predicted": "Normal (Negative)", "Allowed / Low (<30)": active_eval["tn"], "Flagged / Blocked (>=30)": active_eval["fp"]},
                    {"Actual \\ Predicted": "Threat (Positive)", "Allowed / Low (<30)": active_eval["fn"], "Flagged / Blocked (>=30)": active_eval["tp"]},
                ])
                st.dataframe(bin_df, hide_index=True, width="stretch", alt="Binary evaluation confusion matrix")
                st.caption(f"TP={active_eval['tp']} · TN={active_eval['tn']} · FP={active_eval['fp']} · FN={active_eval['fn']}")
        with cm_r:
            with st.container(border=True):
                st.subheader(f"3-Class matrix (Exact match: {active_eval['three_class_accuracy']*100:.1f}%)")
                m3 = active_eval["three_class_matrix"]
                m3_df = pd.DataFrame([
                    {"Actual \\ Predicted": gt, "Normal (<30)": m3[gt]["Normal"], "Suspicious (30-60)": m3[gt]["Suspicious"], "Malicious (>60)": m3[gt]["Malicious"]}
                    for gt in ("Normal", "Suspicious", "Malicious")
                ])
                st.dataframe(m3_df, hide_index=True, width="stretch", alt="3-class Normal Suspicious Malicious confusion matrix")

        if active_eval.get("per_scenario"):
            with st.container(border=True):
                st.subheader("Per-scenario benchmark breakdown")
                st.dataframe(pd.DataFrame(active_eval["per_scenario"]), hide_index=True, width="stretch", alt="Per-scenario research metrics")

        with st.container(horizontal=True):
            st.download_button("Export Evaluation PDF", research_eval_to_pdf_bytes(active_eval), f"{active_eval['eval_id']}.pdf", "application/pdf", icon=":material/picture_as_pdf:")
            if st.session_state.research_runs:
                st.download_button("Export Run History CSV", research_eval_to_csv_bytes(st.session_state.research_runs), "sentinel_research_eval_history.csv", "text/csv", icon=":material/download:")

    if st.session_state.research_runs:
        with st.container(border=True):
            st.subheader(f"Experiment run history & multi-run comparison ({len(st.session_state.research_runs)})")
            hist_rows = [
                {
                    "Eval ID": r["eval_id"],
                    "Seed": r["seed"],
                    "Suite": r["suite"],
                    "Events": r["total_events"],
                    "Accuracy": f"{r['accuracy']*100:.1f}%",
                    "Precision": f"{r['precision']*100:.1f}%",
                    "Recall": f"{r['recall']*100:.1f}%",
                    "F1": f"{r['f1_score']:.3f}",
                    "3-Class Acc": f"{r['three_class_accuracy']*100:.1f}%",
                    "Time (ms)": r["execution_time_ms"],
                }
                for r in reversed(st.session_state.research_runs)
            ]
            st.dataframe(pd.DataFrame(hist_rows), hide_index=True, width="stretch", alt="Research evaluation run history")

    with st.expander("Reference: RBAC Role-Permission Matrix, Asset Sensitivity & Scoring Rules", on_change="rerun", key="exp_ref_rbac") as ref_exp:
        if ref_exp.open:
            rc_a, rc_b = st.columns(2)
            with rc_a:
                st.markdown("**Employee Roles & Clearances**")
                st.dataframe(cached_role_matrix_df(), hide_index=True, width="stretch", alt="RBAC role permission matrix")
            with rc_b:
                st.markdown("**Corporate Asset Sensitivity Levels**")
                st.dataframe(cached_assets_df(), hide_index=True, width="stretch", alt="Corporate asset sensitivity levels")
            st.markdown("**Deterministic Scoring Rule Weights**")
            st.dataframe(cached_rules_catalog_df(), hide_index=True, width="stretch", alt="Deterministic scoring rule registry")


# ═════════════════════════════════════════════════════════════════════════════
#  PAGE 4: AGENT MANAGEMENT
# ═════════════════════════════════════════════════════════════════════════════

elif active_page == "Agent Management":
    with st.container(border=True):
        st.subheader("Interactive multi-agent communication graph", icon=":material/hub:")
        st.plotly_chart(build_agent_comm_graph(state), width="stretch", alt="Multi-agent communication graph")
        blk_comms = [c for c in state.agent_comms if c.blocked]
        unmit_comms = [c for c in state.agent_comms if c.status == "SUCCEEDED_UNMITIGATED"]
        render_insight(
            f"Inspected {len(state.agent_comms)} inter-agent messages ({len(blk_comms)} blocked, {len(unmit_comms)} unmitigated).",
            "Green hops denote HMAC-authenticated channels; amber hops were sanitized; red hops violated least privilege, auth, or injection defenses.",
            "Enable any missing defenses in **Security Configuration** if unmitigated hops are recorded.",
            level="error" if unmit_comms else ("warning" if blk_comms else "success"),
        )

    with st.grid(3, gap="medium"):
        for ag in all_agents:
            dossier = ag.get_status_dossier()
            prof = AGENT_PROFILES.get(ag.name, {})
            st_txt = dossier["Status"]
            b_color = "green" if st_txt == "COMPLETED" else ("blue" if st_txt == "RUNNING" else "gray")
            with st.container(border=True, height="stretch"):
                st.caption(f"`{dossier['Agent ID']}` · Clearance: **{prof.get('clearance', 'Standard')}**")
                st.markdown(f"**{dossier['Name']}**")
                st.badge(st_txt, color=b_color)
                st.caption(dossier["Role"])
                st.caption(f"Allowlisted tools: `{', '.join(sorted(prof.get('allowed_tools', ())))}`")
                st.caption(f"Events processed: **{dossier['Events Processed']}** · Handoffs sent: **{dossier['Handoffs Sent']}**")

    with st.container(border=True):
        st.subheader("Inter-agent communication ledger", icon=":material/forum:")
        if state.agent_comms:
            comm_df = pd.DataFrame([c.to_dict() for c in reversed(state.agent_comms[-50:])])
            st.dataframe(comm_df, hide_index=True, width="stretch", alt="Inter-agent communication ledger")
        else:
            st.caption("No inter-agent communications logged yet.")


# ═════════════════════════════════════════════════════════════════════════════
#  PAGE 5: ATTACK SIMULATION
# ═════════════════════════════════════════════════════════════════════════════

elif active_page == "Attack Simulation":
    st.caption("Launch rapid single-vector AI agent attacks or open **Scenario Explorer** to run any of the 750 structured sub-scenarios.")
    with st.grid(3, gap="medium"):
        for atk_key, atk_name, atk_desc, atk_defs in AI_ATTACKS:
            with st.container(border=True, height="stretch"):
                st.markdown(f"**{atk_name}**")
                st.write(atk_desc)
                st.caption(f"Mapped defenses: `{atk_defs}`")
                if st.button(f"Simulate {atk_name}", key=f"pg_atk_{atk_key}", type="primary", width="stretch"):
                    execute_ai_attack(atk_key)
                    st.rerun()

    res = st.session_state.last_attack_result
    if res is not None:
        with st.container(border=True):
            st.subheader(f"Simulation outcome: {res['attack_name']}")
            if res["succeeded"]:
                st.error(f"Result: {res['outcome_label']}", icon=":material/warning:")
            elif res["blocked"]:
                st.success(f"Result: {res['outcome_label']}", icon=":material/shield:")
            else:
                st.warning(f"Result: {res['outcome_label']}", icon=":material/verified_user:")

            r1, r2 = st.columns(2)
            with r1:
                st.markdown("**Propagation trace**")
                for step in res["propagation"]:
                    st.markdown(f"- {step}")
            with r2:
                st.markdown(f"**Defenses triggered:** `{', '.join(res['defenses_triggered']) or 'None'}`")
                st.markdown(f"**Redactions:** `{', '.join(res['redactions']) or 'None'}`")
                st.code(res["sanitized_payload"], language="text")

            render_insight(
                f"`{res['attack_name']}` produced **{res['outcome_label']}**.",
                f"Active defenses checked: `{', '.join(res['defenses_triggered']) or 'Controls disabled in Security Configuration'}`.",
                "Toggle defense switches in **Security Configuration** to compare vulnerable vs hardened runs.",
                level="error" if res["succeeded"] else "success",
            )


# ═════════════════════════════════════════════════════════════════════════════
#  PAGE 6: THREAT MONITORING
# ═════════════════════════════════════════════════════════════════════════════

elif active_page == "Threat Monitoring":
    if not state.events:
        render_insight(
            "No telemetry events recorded yet.",
            "Telemetry populates from **Scenario Explorer**, **Attack Simulation**, or **Operations control**.",
            "Run any scenario to analyze blast-radius graphs and inspect event forensics.",
        )
    else:
        graph_fig = build_access_graph_figure(state)
        if graph_fig is not None:
            with st.container(border=True):
                st.subheader("Actor-to-asset lateral movement & blast radius", icon=":material/account_tree:")
                st.plotly_chart(graph_fig, width="stretch", alt="Lateral movement blast radius graph")
                summary_rows = state.analytics_engine.get_actor_telemetry_summary()
                if summary_rows:
                    top_actor = summary_rows[0]
                    render_insight(
                        f"Highest-exposure actor is **{top_actor['Name']}** (Blast Radius `{top_actor['Blast Radius']}`, Stage `{top_actor['Highest Stage']}`).",
                        "Bipartite centrality measures cross-department reach and unauthorized access edges.",
                        "Inspect high blast-radius identities and enforce restrictions in **Incident Response**.",
                        level="warning" if top_actor["Blast Radius"] >= 5.0 else "info",
                    )

        f1, f2, f3 = st.columns(3)
        with f1:
            sel_sev = st.pills("Severity", ["Critical", "High", "Medium", "Low"], default=["Critical", "High", "Medium", "Low"], selection_mode="multi", key="tm_sev")
        with f2:
            depts = sorted({e.actor_dept for e in state.events if e.actor_dept})
            sel_depts = st.multiselect("Department", depts, default=depts, key="tm_dept")
        with f3:
            kw = st.text_input("Filter telemetry", placeholder="Actor, asset, scenario...", key="tm_kw")

        filtered_ev = [
            e for e in reversed(state.events)
            if (not sel_sev or e.risk_level.value in sel_sev)
            and (not sel_depts or e.actor_dept in sel_depts)
            and (not kw or kw.lower() in f"{e.event_id} {e.actor_name} {e.asset_name} {e.scenario_id}".lower())
        ]
        ev_table = [
            {
                "Event ID": e.event_id,
                "Time": e.timestamp.strftime("%H:%M:%S"),
                "Actor": e.actor_name,
                "Action": e.action.value,
                "Asset": e.asset_name,
                "Sensitivity": e.asset_classification,
                "Permitted": "Yes" if e.is_permitted else "No",
                "Score": e.risk_score,
                "Policy Band": risk_band_label(e.risk_score),
                "Decision": short_decision(e.decision.value),
            }
            for e in filtered_ev
        ]
        # Pagination + Mobile-friendly compact card toggle
        pg_c1, pg_c2, pg_c3 = st.columns([1.2, 1, 1.5], vertical_alignment="center")
        page_size = 25
        max_pg = max(1, (len(ev_table) + page_size - 1) // page_size)
        with pg_c1:
            tm_compact = st.toggle("Compact card view (mobile-friendly)", value=False, key="tm_compact")
        with pg_c2:
            cur_pg = int(st.number_input("Table page", min_value=1, max_value=max_pg, value=1, step=1, key="tm_page"))
        with pg_c3:
            st.caption(f"Page **{cur_pg} / {max_pg}** · `{len(filtered_ev)}` matching event(s)")

        page_slice = filtered_ev[(cur_pg - 1) * page_size : cur_pg * page_size]
        table_slice = ev_table[(cur_pg - 1) * page_size : cur_pg * page_size]

        if tm_compact:
            for ce in page_slice:
                sev_b = severity_badge_markup(ce.risk_level.value)
                with st.container(border=True):
                    st.markdown(f"**`{ce.event_id}` · {ce.actor_name}** ({ce.actor_role}) &nbsp; {sev_b}")
                    st.caption(
                        f"{ce.action.value} -> **{ce.asset_name}** (`{ce.asset_classification}`) · "
                        f"Authorized: `{'Yes' if ce.is_permitted else 'No'}` · Risk: **{ce.risk_score}/100** · {short_decision(ce.decision.value)}"
                    )
        else:
            st.dataframe(pd.DataFrame(table_slice), hide_index=True, width="stretch", alt="Filtered security telemetry table")

        render_insight(
            f"Showing {len(table_slice)} of {len(filtered_ev)} event(s) classified across `<30 Hold`, `30-60 Flagged`, and `>60 Blocked` bands.",
            "Deterministic rules evaluate RBAC permission, asset sensitivity, action type, off-hours timing, and failure counts transparently.",
            "Inspect any event below to view its per-rule risk contribution table.",
        )

        if filtered_ev:
            with st.container(border=True):
                st.subheader("Forensic event inspector & explainable rule breakdown", icon=":material/troubleshoot:")
                ev_map = {e.event_id: e for e in filtered_ev}
                picked_id = st.selectbox(
                    "Select event",
                    list(ev_map.keys()),
                    format_func=lambda eid: f"{eid} [{ev_map[eid].risk_score}/100] — {ev_map[eid].actor_name}",
                    key="tm_inspect",
                )
                ev = ev_map[picked_id]
                with st.grid(4, gap="small"):
                    st.metric("Risk score", f"{ev.risk_score}/100", border=True)
                    st.metric("Classification", ev.risk_level.value, border=True)
                    st.metric("RBAC authorized", "Yes" if ev.is_permitted else "No", border=True)
                    st.metric("Policy band", risk_band_label(ev.risk_score), border=True)

                st.caption(
                    f"Actor: **{ev.actor_name}** (`{ev.actor_role}`, {ev.actor_dept}) · "
                    f"Asset: **{ev.asset_name}** (`{ev.asset_classification}`, {ev.asset_dept}) · "
                    f"Method: Deterministic rule-based scoring (non-ML, clamped 0–100)"
                )
                breakdown = get_rule_breakdown(ev)
                if breakdown:
                    st.markdown("**Triggered rule breakdown**")
                    bd_df = pd.DataFrame([
                        {
                            "Rule ID": row["rule_id"],
                            "Triggered Rule": row["triggered_rule"],
                            "Risk Contribution": f"+{row['risk_contribution']}",
                            "Severity": row["severity"],
                            "MITRE": row["mitre_technique"],
                            "Why Triggered": row["rationale"],
                        }
                        for row in breakdown
                    ])
                    st.dataframe(bd_df, hide_index=True, width="stretch", alt="Per-rule risk contribution breakdown")
                else:
                    st.caption("No violation rules triggered (`0` violation points -> `<30` Zero-Trust authorization hold).")
                for r in ev.reasons:
                    st.markdown(f"- {r}")


# ═════════════════════════════════════════════════════════════════════════════
#  PAGE 7: SECURITY ANALYTICS
# ═════════════════════════════════════════════════════════════════════════════

elif active_page == "Security Analytics":
    m = state.metrics
    with st.grid(4, gap="medium"):
        st.metric("Precision", f"{m.precision * 100:.1f}%", border=True)
        st.metric("Recall", f"{m.recall * 100:.1f}%", border=True)
        st.metric("F1-score", f"{m.f1_score:.3f}", border=True)
        st.metric("False positive rate", f"{m.false_positive_rate * 100:.1f}%", border=True)

    render_insight(
        f"Evaluated {m.total_events} events: Precision {m.precision*100:.1f}%, Recall {m.recall*100:.1f}%, F1 {m.f1_score:.3f}.",
        "Metrics combine deterministic rules, `<30` Zero-Trust holds, and `>60` access blocks against scenario ground truth.",
        "Adjust cutoff parameters below to run sensitivity simulations without modifying live data.",
    )

    col_def, col_cm = st.columns(2)
    with col_def:
        with st.container(border=True):
            st.subheader("Defense mechanism activations")
            def_counts: Dict[str, int] = {}
            for c in state.agent_comms:
                for d in c.defenses_triggered:
                    def_counts[d] = def_counts.get(d, 0) + 1
            if def_counts:
                fig_d = go.Figure(
                    data=[go.Bar(x=list(def_counts.values()), y=list(def_counts.keys()), orientation="h", marker=dict(color="#38BDF8"))]
                )
                fig_d.update_layout(paper_bgcolor="rgba(0,0,0,0)", plot_bgcolor="#0B1120", height=270, margin=dict(l=10, r=10, t=10, b=10), font=dict(color="#94A3B8", size=11))
                st.plotly_chart(fig_d, width="stretch", alt="Defense mechanism activation counts")
            else:
                st.caption("No defensive triggers recorded yet.")

    with col_cm:
        with st.container(border=True):
            st.subheader("Ground-truth confusion matrix")
            cm_df = pd.DataFrame([
                {"Actual": "Benign", "Predicted Benign": m.true_negatives, "Predicted Threat": m.false_positives},
                {"Actual": "Threat", "Predicted Benign": m.false_negatives, "Predicted Threat": m.true_positives},
            ])
            st.dataframe(cm_df, hide_index=True, width="stretch", alt="Detection confusion matrix")

    if state.events:
        with st.container(border=True):
            st.subheader("What-If sensitivity threshold tuner")
            t1, t2, t3 = st.columns(3)
            with t1:
                s_thr = st.slider("Rule score threshold", 20, 90, 60, step=5, key="sa_thr")
            with t2:
                b_thr = st.slider("Bayesian probability cutoff", 0.30, 0.95, 0.70, step=0.05, key="sa_bayes")
            with t3:
                f_mode = st.selectbox("Fusion mode", ["Either", "Rule Score Only", "Bayesian Only", "Both (Strict)"], key="sa_mode")
            tuned = compute_threshold_sensitivity(state.events, s_thr, b_thr, f_mode)
            with st.grid(4, gap="small"):
                st.metric("Tuned precision", f"{tuned.precision * 100:.1f}%", border=True)
                st.metric("Tuned recall", f"{tuned.recall * 100:.1f}%", border=True)
                st.metric("Tuned F1", f"{tuned.f1_score:.3f}", border=True)
                st.metric("Tuned FPR", f"{tuned.false_positive_rate * 100:.1f}%", border=True)


# ═════════════════════════════════════════════════════════════════════════════
#  PAGE 8: INCIDENT RESPONSE
# ═════════════════════════════════════════════════════════════════════════════

elif active_page == "Incident Response":
    if not state.incidents:
        render_insight(
            "No active incidents or permission issues.",
            "Tickets are raised automatically for `<30` Zero-Trust Holds and `>60` security violations.",
            "Run scenarios from **Scenario Explorer** or **Operations control** to populate triage tickets.",
        )
    else:
        for idx, inc in enumerate(reversed(state.incidents)):
            sev_val = inc.severity.value
            is_permit = inc.containment_status == "PERMIT_REVIEW_REQUIRED"
            is_pending = inc.containment_status == "PENDING_APPROVAL"
            with st.container(border=True):
                tl, tr = st.columns([3, 2], vertical_alignment="center")
                with tl:
                    st.markdown(f"**{inc.incident_id}** · {inc.actor_name} (`{inc.actor_id}`)")
                    st.caption(f"Trigger `{inc.triggering_event_id}` · Run `{inc.run_id}`")
                with tr:
                    with st.container(horizontal=True, horizontal_alignment="right"):
                        st.badge(sev_val.upper(), color=SEVERITY_BADGE_COLORS.get(sev_val, "blue"))
                        st.badge(inc.containment_status, color="yellow" if is_permit else ("orange" if is_pending else "blue"))
                        st.badge(inc.status, color="green")

                st.write(inc.summary)
                op_note = st.text_input("Operator note", placeholder="Optional SOC analyst triage note...", label_visibility="collapsed", key=f"ir_note_{idx}_{inc.incident_id}")
                with st.container(horizontal=True):
                    if is_permit:
                        if st.button("Permit access", type="primary", key=f"ir_perm_{idx}_{inc.incident_id}", icon=":material/check_circle:"):
                            orch.ir_agent.triage_incident(inc.incident_id, "permit", state, op_note)
                            st.rerun()
                        if st.button("Keep blocked", key=f"ir_deny_{idx}_{inc.incident_id}", icon=":material/block:"):
                            orch.ir_agent.triage_incident(inc.incident_id, "deny", state, op_note)
                            st.rerun()
                    if is_pending:
                        if st.button("Approve containment", type="primary", key=f"ir_app_{idx}_{inc.incident_id}", icon=":material/check_circle:"):
                            orch.ir_agent.triage_incident(inc.incident_id, "approve", state, op_note)
                            st.rerun()
                        if st.button("Reject action", key=f"ir_rej_{idx}_{inc.incident_id}", icon=":material/cancel:"):
                            orch.ir_agent.triage_incident(inc.incident_id, "reject", state, op_note)
                            st.rerun()
                    if st.button("Investigate", key=f"ir_inv_{idx}_{inc.incident_id}", icon=":material/search:"):
                        orch.ir_agent.triage_incident(inc.incident_id, "investigate", state, op_note)
                        st.rerun()
                    if st.button("Resolve", key=f"ir_res_{idx}_{inc.incident_id}", icon=":material/check:"):
                        orch.ir_agent.triage_incident(inc.incident_id, "resolve", state, op_note)
                        st.rerun()

                render_insight(
                    f"Ticket `{inc.incident_id}` (`{inc.containment_status}`) — Audit Verdict: `{inc.audit_verdict}`.",
                    inc.reviewer_notes or "Reviewed by Security Analyst, Incident Response, and Audit Reviewer agents.",
                    "Resolve `<30` authorization holds or `>60` critical containment approvals above.",
                    level="warning" if (is_permit or is_pending) else "info",
                )

                with st.expander("Playbook actions & before/after state snapshot", on_change="rerun", key=f"exp_ir_{idx}_{inc.incident_id}") as exp:
                    if exp.open:
                        for act in inc.response_actions:
                            st.markdown(f"- {act}")
                        sb, sa = st.columns(2)
                        with sb:
                            st.json(inc.before_state)
                        with sa:
                            st.json(inc.after_state)

    if restricted_actors:
        with st.container(border=True):
            st.subheader("Restricted accounts")
            for emp in restricted_actors:
                rc1, rc2 = st.columns([3, 1], vertical_alignment="center")
                with rc1:
                    st.markdown(f"**{emp.name}** (`{emp.employee_id}`) · {emp.department.value}")
                with rc2:
                    if st.button("Lift restriction", key=f"ir_unr_{emp.employee_id}", icon=":material/lock_open:", width="stretch"):
                        orch.unrestrict_actor(emp.employee_id, state)
                        st.rerun()


# ═════════════════════════════════════════════════════════════════════════════
#  PAGE 9: SIMULATION HISTORY & REPORTS
# ═════════════════════════════════════════════════════════════════════════════

elif active_page == "Simulation History":
    with st.container(border=True):
        st.subheader("End-to-end telemetry, incident & audit export", icon=":material/description:")
        st.caption(
            f"Events: **{len(state.events)}** · Incidents: **{len(state.incidents)}** · "
            f"Agent Handoffs: **{len(state.handoffs)}**"
        )
        with st.container(horizontal=True):
            st.download_button(
                "Export Full Audit PDF",
                telemetry_audit_pdf_bytes(state),
                f"sentinel_audit_{datetime.now().strftime('%Y%m%d_%H%M%S')}.pdf",
                "application/pdf",
                icon=":material/picture_as_pdf:",
                disabled=(len(state.events) == 0),
            )
            st.download_button(
                "Export Events CSV",
                reports_to_csv_bytes(state.events_as_records()),
                "sentinel_telemetry_events.csv",
                "text/csv",
                icon=":material/download:",
                disabled=(len(state.events) == 0),
            )
            st.download_button(
                "Export Incidents CSV",
                reports_to_csv_bytes(state.incidents_as_records()),
                "sentinel_incidents.csv",
                "text/csv",
                icon=":material/download:",
                disabled=(len(state.incidents) == 0),
            )

    rep_tab = st.segmented_control(
        "Report category",
        [f"Consolidated Bulk Reports ({len(state.bulk_assessments)})", f"Individual Reports ({len(state.scenario_reports)})"],
        default=f"Consolidated Bulk Reports ({len(state.bulk_assessments)})",
        required=True,
        key="rep_tab_pick",
        label_visibility="collapsed",
    )

    if rep_tab.startswith("Consolidated"):
        if not state.bulk_assessments:
            render_insight(
                "No consolidated bulk assessment reports generated yet.",
                "Consolidated reports are saved to SQLite whenever a bulk simulation run finishes or stops.",
                "Select scenarios in **Scenario Explorer** and run a batch to inspect and export CSV/Markdown/PDF assessments here.",
            )
        else:
            b_map = {r["assessment_id"]: r for r in state.bulk_assessments}
            picked_b = st.selectbox(
                "Select assessment",
                list(b_map.keys()),
                format_func=lambda aid: f"{aid} · {b_map[aid]['timestamp']} · {b_map[aid]['total_executed']} runs ({b_map[aid]['detection_rate_pct']}% detected)",
                key="rep_bulk_pick",
            )
            br = b_map[picked_b]
            with st.grid(4, gap="small"):
                st.metric("Executed / Selected", f"{br['total_executed']} / {br['total_selected']}", border=True)
                st.metric("Detection rate", f"{br['detection_rate_pct']}%", border=True)
                st.metric("Blocked attacks", br["total_blocked"], border=True)
                st.metric("Unmitigated attacks", br["total_successful_attacks"], border=True)

            with st.container(horizontal=True):
                st.download_button("Export CSV", reports_to_csv_bytes(br.get("sub_reports", [])), f"{br['assessment_id']}.csv", "text/csv", icon=":material/download:")
                st.download_button("Export Markdown", bulk_report_to_markdown(br).encode("utf-8"), f"{br['assessment_id']}.md", "text/markdown", icon=":material/description:")
                st.download_button("Export PDF Report", bulk_report_to_pdf_bytes(br), f"{br['assessment_id']}.pdf", "application/pdf", icon=":material/picture_as_pdf:")

            rc1, rc2 = st.columns(2)
            with rc1:
                with st.container(border=True):
                    st.markdown("**Weak security controls**")
                    st.write(", ".join(br["weak_security_controls"]) if br["weak_security_controls"] else "None identified — all controls active.")
                    st.markdown("**Recommended improvements**")
                    for rec in br["recommended_improvements"]:
                        st.markdown(f"- {rec}")
            with rc2:
                with st.container(border=True):
                    st.markdown("**Agent participation breakdown**")
                    ap = br.get("agent_performance", {})
                    if ap:
                        st.dataframe(pd.DataFrame([{"Agent": k, "Executions": v} for k, v in ap.items()]), hide_index=True, width="stretch", alt="Agent participation counts")

            if br.get("sub_reports"):
                st.dataframe(pd.DataFrame(br["sub_reports"]), hide_index=True, width="stretch", alt="Bulk assessment sub-scenario breakdown")
    else:
        if not state.scenario_reports:
            render_insight(
                "No individual sub-scenario execution reports recorded yet.",
                "Every individual scenario run persists a complete structured security assessment to SQLite.",
                "Expand any main scenario category in **Scenario Explorer** and click **Run 1** to generate a report.",
            )
        else:
            s_map = {r["report_id"]: r for r in state.scenario_reports}
            picked_s = st.selectbox(
                "Select individual report",
                list(s_map.keys()),
                format_func=lambda rid: f"{s_map[rid]['sub_id']} · {s_map[rid]['sub_scenario']} [{s_map[rid]['mode']}] ({s_map[rid]['timestamp']})",
                key="rep_single_pick",
            )
            sr = s_map[picked_s]
            with st.container(border=True):
                st.subheader(f"{sr['sub_id']} — {sr['sub_scenario']} ({sr['mode']})")
                st.markdown(
                    f"- **Main Scenario:** {sr['main_scenario']} (`{sr['domain']}`)\n"
                    f"- **Difficulty:** `{sr.get('difficulty', 'High')}` · **Attack Objective:** {sr['attack_objective']}\n"
                    f"- **Agents Involved:** {', '.join(sr.get('agents_involved', []))}\n"
                    f"- **Detection Time:** `{sr.get('detection_time_ms', 0.0)} ms` · **Risk Assessment:** {sr.get('risk_assessment', '')}\n"
                    f"- **Security Mechanisms Triggered:** `{', '.join(sr.get('security_mechanisms_triggered', [])) or 'None'}`\n"
                    f"- **Actions Blocked:** {', '.join(sr.get('actions_blocked', [])) or 'None'}\n"
                    f"- **Simulated Data Exposure:** {sr.get('simulated_data_exposure', '')}\n"
                    f"- **Final Recommendations:** {sr.get('final_recommendations', '')}"
                )
                st.markdown("**Execution Timeline**")
                for step in sr.get("execution_timeline", []):
                    st.markdown(f"- {step}")
            with st.container(horizontal=True):
                st.download_button(
                    "Export All Reports CSV",
                    reports_to_csv_bytes([{k: str(v) for k, v in r.items() if k != "execution_timeline"} for r in state.scenario_reports]),
                    "sentinel_individual_reports.csv",
                    "text/csv",
                    icon=":material/download:",
                )
                st.download_button(
                    "Export Selected PDF Report",
                    single_report_to_pdf_bytes(sr),
                    f"{sr['sub_id']}_{sr['report_id']}.pdf",
                    "application/pdf",
                    icon=":material/picture_as_pdf:",
                )


# ═════════════════════════════════════════════════════════════════════════════
#  PAGE 10: AUDIT LOGS
# ═════════════════════════════════════════════════════════════════════════════

elif active_page == "Audit Logs":
    with st.container(border=True):
        st.subheader(f"DBMS Connection ({db_info['label']})", icon=":material/database:")
        st.caption(
            f"Active backend: **{db_info['label']}** · Target: `{db_info['target']}` · "
            f"Session isolation: `{'Active (per-browser workspace)' if st.session_state.isolate_session_db else 'Local shared workspace'}`"
        )
        if not db_info["is_external"]:
            st.info(
                "**Deployment persistence notice:** Local SQLite on Streamlit Community Cloud uses container-ephemeral storage and resets on app restarts/redeploys. "
                "Each Cloud browser session is automatically isolated in its own temporary DB to prevent cross-user exposure; connect PostgreSQL or MySQL below for permanent storage.",
                icon=":material/info:",
            )
        with st.expander("Connect external PostgreSQL or MySQL DBMS (or configure Streamlit Cloud Secrets)", on_change="rerun", key="exp_dbms_cfg") as dbms_exp:
            if dbms_exp.open:
                url_input = st.text_input(
                    "DBMS Connection URL",
                    value=st.session_state.custom_db_url,
                    type="password",
                    placeholder="postgresql://user:password@host:5432/sentinel  or  mysql://user:password@host:3306/sentinel",
                    key="aud_db_url_in",
                )
                dc1, dc2 = st.columns(2)
                with dc1:
                    if st.button("Connect & Initialize Schema", type="primary", width="stretch", key="aud_db_connect"):
                        if not url_input.strip():
                            st.warning("Enter a PostgreSQL or MySQL connection URL first.")
                        else:
                            try:
                                new_db = get_database(url_input.strip())
                                st.session_state.custom_db_url = url_input.strip()
                                st.session_state.sim_state = SimulationState(db=new_db, auto_load=True)
                                st.session_state.last_action_msg = f"Connected cleanly to {new_db.backend_info()['label']} DBMS."
                                st.rerun()
                            except Exception as exc:
                                st.error(f"DBMS connection failed: {exc}")
                with dc2:
                    if st.button("Reset to built-in SQLite", width="stretch", key="aud_db_sqlite"):
                        st.session_state.custom_db_url = ""
                        reset_scope = st.session_state.session_uid if st.session_state.isolate_session_db else ""
                        base_db = get_database("", reset_scope)
                        st.session_state.sim_state = SimulationState(db=base_db, auto_load=True)
                        st.session_state.last_action_msg = f"Switched back to {base_db.backend_info()['label']} backend."
                        st.rerun()
                st.caption("For **Streamlit Community Cloud** (App Settings -> Secrets), set:")
                st.code(
                    'DATABASE_URL = "postgresql://user:password@db-host:5432/postgres"\n'
                    '# Or MySQL:\n'
                    '# DATABASE_URL = "mysql://user:password@db-host:3306/sentinel"',
                    language="toml",
                )

    with st.container(border=True):
        st.subheader(f"Persistent audit log & {db_info['label']} table browser", icon=":material/receipt_long:")
        c_dl, c_json, c_tbl, c_lim = st.columns([1, 1, 1.6, 0.9], vertical_alignment="bottom")
        with c_dl:
            try:
                ext_lbl = "Download sentinel.db" if db.backend == "sqlite" else "Download DB Snapshot"
                ext_mime = "application/x-sqlite3" if db.backend == "sqlite" else "application/json"
                ext_suf = "db" if db.backend == "sqlite" else "json"
                st.download_button(ext_lbl, db.export_bytes(), f"sentinel_{datetime.now().strftime('%Y%m%d_%H%M%S')}.{ext_suf}", ext_mime, width="stretch", icon=":material/download:")
            except Exception as exc:
                st.warning(f"Export unavailable: {exc}")
        with c_json:
            st.download_button("Export JSON Dump", db.export_json_bytes(), f"sentinel_export_{datetime.now().strftime('%Y%m%d_%H%M%S')}.json", "application/json", width="stretch", icon=":material/data_object:")
        with c_tbl:
            sel_tbl = st.selectbox("Database table", list(ALLOWED_TABLES), index=7, key="aud_tbl")
        with c_lim:
            lim = st.number_input("Max rows", 10, 500, 50, step=10, key="aud_lim")

        rows = db.query_table(sel_tbl, limit=int(lim))
        if rows:
            st.dataframe(pd.DataFrame(rows), hide_index=True, width="stretch", alt=f"{db_info['label']} table {sel_tbl}")
        else:
            st.caption(f"Table `{sel_tbl}` currently contains 0 rows.")

    with st.expander("Read-only SQL query console", on_change="rerun", key="exp_aud_sql") as s_exp:
        if s_exp.open:
            default_sql = "SELECT timestamp, sub_id, main_scenario, mode, risk_score, detected, blocked\nFROM scenario_reports\nORDER BY seq_id DESC\nLIMIT 25;"
            sql_in = st.text_area("SELECT query", value=default_sql, height=95, key="aud_sql_txt")
            if st.button("Run SQL", key="aud_sql_btn", icon=":material/play_arrow:"):
                try:
                    cols, qrows = db.execute_readonly_sql(sql_in, max_rows=200)
                    if qrows:
                        st.dataframe(pd.DataFrame(qrows, columns=cols), hide_index=True, width="stretch", alt="Read-only SQL output")
                    else:
                        st.caption("Query returned 0 rows.")
                except Exception as err:
                    st.error(f"SQL error: {err}")


# ═════════════════════════════════════════════════════════════════════════════
#  PAGE 11: SECURITY CONFIGURATION
# ═════════════════════════════════════════════════════════════════════════════

else:
    with st.container(border=True):
        st.subheader("13 Enterprise & AI security defenses", icon=":material/shield_lock:")
        p1, p2 = st.columns(2)
        with p1:
            if st.button("Enable all 13 defenses (Hardened)", type="primary", width="stretch", key="cfg_all_on"):
                for attr in sec_cfg.to_dict():
                    setattr(sec_cfg, attr, True)
                state.add_security_audit("CONFIG", "Operator", "ENABLE_ALL_DEFENSES", "13/13_ACTIVE", "All 13 defenses enabled")
                st.rerun()
        with p2:
            if st.button("Disable all defenses (Vulnerable test mode)", width="stretch", key="cfg_all_off"):
                for attr in sec_cfg.to_dict():
                    setattr(sec_cfg, attr, False)
                state.add_security_audit("CONFIG", "Operator", "DISABLE_ALL_DEFENSES", "0/13_ACTIVE", "Vulnerable testing mode enabled")
                st.rerun()

        c_l, c_r = st.columns(2)
        with c_l:
            sec_cfg.zero_trust = st.toggle("Zero Trust Architecture", value=sec_cfg.zero_trust, key="tog_zt")
            sec_cfg.rbac = st.toggle("Role-Based Access Control (RBAC)", value=sec_cfg.rbac, key="tog_rbac")
            sec_cfg.least_privilege = st.toggle("Least Privilege Access", value=sec_cfg.least_privilege, key="tog_lp")
            sec_cfg.agent_auth = st.toggle("Agent Authentication (HMAC-SHA256)", value=sec_cfg.agent_auth, key="tog_auth")
            sec_cfg.prompt_injection_detection = st.toggle("Prompt Injection Detection", value=sec_cfg.prompt_injection_detection, key="tog_pi")
            sec_cfg.data_classification = st.toggle("Data Classification", value=sec_cfg.data_classification, key="tog_dc")
            sec_cfg.data_redaction = st.toggle("Data Redaction", value=sec_cfg.data_redaction, key="tog_red")
        with c_r:
            sec_cfg.comm_validation = st.toggle("Communication Validation", value=sec_cfg.comm_validation, key="tog_cv")
            sec_cfg.agent_isolation = st.toggle("Agent Isolation", value=sec_cfg.agent_isolation, key="tog_ai")
            sec_cfg.human_approval = st.toggle("Human-in-the-Loop Approval", value=sec_cfg.human_approval, key="tog_ha")
            sec_cfg.audit_logging = st.toggle("Audit Logging", value=sec_cfg.audit_logging, key="tog_al")
            sec_cfg.anomaly_detection = st.toggle("Anomaly Detection", value=sec_cfg.anomaly_detection, key="tog_ad")
            sec_cfg.policy_enforcement = st.toggle("Security Policy Enforcement", value=sec_cfg.policy_enforcement, key="tog_pe")

        disabled_list = [k for k, v in sec_cfg.to_dict().items() if not v]
        render_insight(
            f"**{sec_cfg.enabled_count()}/13** defensive controls are active; disabled: `{', '.join(disabled_list) or 'None'}`.",
            "Attack vs Defence simulations actively enforce every enabled control while Attack Only tests unmitigated exposure.",
            "Toggle individual controls to compare vulnerability detection and containment in **Scenario Explorer** or **Attack Simulation**.",
            level="warning" if disabled_list else "success",
        )
