"""
SENTINEL: Multi-Agent Cyber Defense & Insider Threat Telemetry Console
Streamlit SOC Operations Dashboard  -  app.py
Production-grade Dark SOC Console | Deterministic Rule-Based Engine | Offline & Self-Contained
"""

import csv
from datetime import datetime
import io
import json
from pathlib import Path
import random
import sys
from typing import Dict, List, Optional

# Ensure SENTINEL root directory is in sys.path regardless of execution working directory
_SENTINEL_ROOT = str(Path(__file__).resolve().parent)
if _SENTINEL_ROOT not in sys.path:
    sys.path.insert(0, _SENTINEL_ROOT)

import plotly.graph_objects as go
import streamlit as st

from orchestrator import SentinelOrchestrator
from simulation.company_data import ASSETS, EMPLOYEES, Department
from simulation.event_model import ContainmentStatus, Decision, RiskLevel
from simulation.scoring_engine import RULES_CATALOG
from simulation.state_manager import SimulationState
from simulation.threat_profiles import THREAT_ACTOR_PROFILES, ThreatActorCategory
from simulation.scenarios_library import (
    SCENARIO_CATALOG,
    ScenarioCategory,
    DifficultyLevel,
    get_scenario_summary,
    get_scenarios_by_category,
    get_false_positives,
    TOTAL_SCENARIOS,
)

# ── Page configuration ────────────────────────────────────────────────────────
st.set_page_config(
    page_title="SENTINEL // Cyber Defense & Insider Threat Console",
    page_icon="🛡️",
    layout="wide",
    initial_sidebar_state="expanded",
)

# ── High-Density SOC Theme CSS (CrowdStrike / Splunk / Cortex XDR Aesthetic) ────
st.markdown(
    """
    <style>
    /* ─── Global Background & Core Palette ─── */
    .stApp {
        background-color: #0B0F19;
        color: #E2E8F0;
        font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, "Helvetica Neue", sans-serif;
    }
    
    /* ─── Console Top Bar ─── */
    .soc-header {
        background: linear-gradient(180deg, #111827 0%, #0F172A 100%);
        border: 1px solid #1F2937;
        border-radius: 8px;
        padding: 16px 24px;
        margin-bottom: 20px;
        display: flex;
        justify-content: space-between;
        align-items: center;
        box-shadow: 0 4px 12px rgba(0, 0, 0, 0.5);
    }
    .soc-title-area {
        display: flex;
        flex-direction: column;
    }
    .soc-title {
        font-size: 1.6rem;
        font-weight: 800;
        letter-spacing: 1.5px;
        color: #F8FAFC;
        margin: 0;
        display: flex;
        align-items: center;
        gap: 10px;
    }
    .soc-subtitle {
        color: #94A3B8;
        font-size: 0.85rem;
        margin-top: 4px;
        letter-spacing: 0.5px;
    }
    .soc-badges {
        display: flex;
        gap: 8px;
        align-items: center;
    }
    .soc-pill {
        background: #1E293B;
        color: #38BDF8;
        border: 1px solid #334155;
        border-radius: 4px;
        padding: 4px 10px;
        font-size: 0.72rem;
        font-family: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace;
        font-weight: 600;
        letter-spacing: 0.8px;
    }
    .soc-pill.active {
        background: rgba(16, 185, 129, 0.12);
        color: #34D399;
        border-color: rgba(16, 185, 129, 0.3);
    }
    
    /* ─── High-Density Metric KPI Cards ─── */
    .kpi-grid {
        display: grid;
        grid-template-columns: repeat(6, 1fr);
        gap: 12px;
        margin-bottom: 20px;
    }
    .kpi-card {
        background: #111827;
        border: 1px solid #1F2937;
        border-radius: 6px;
        padding: 14px 12px;
        text-align: center;
        border-top: 3px solid #3B82F6;
        transition: border-color 0.15s ease;
    }
    .kpi-card:hover {
        border-color: #38BDF8;
    }
    .kpi-value {
        font-size: 1.85rem;
        font-weight: 800;
        margin: 0;
        font-family: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace;
        letter-spacing: -0.5px;
    }
    .kpi-label {
        font-size: 0.7rem;
        color: #94A3B8;
        margin-top: 4px;
        text-transform: uppercase;
        letter-spacing: 1px;
        font-weight: 600;
    }
    
    /* ─── Section Header ─── */
    .soc-section-title {
        font-size: 0.92rem;
        font-weight: 700;
        color: #38BDF8;
        text-transform: uppercase;
        letter-spacing: 1.2px;
        margin: 16px 0 10px 0;
        padding-bottom: 6px;
        border-bottom: 1px solid #1F2937;
        display: flex;
        align-items: center;
        gap: 8px;
    }
    
    /* ─── Cyber Dark Data Table ─── */
    .cyber-table-container {
        overflow-x: auto;
        border: 1px solid #1F2937;
        border-radius: 6px;
        background: #111827;
        margin-bottom: 16px;
        max-height: 420px;
        overflow-y: auto;
    }
    .cyber-table {
        width: 100%;
        border-collapse: collapse;
        font-size: 0.8rem;
        color: #E2E8F0;
        font-family: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace;
    }
    .cyber-table th {
        background: #1E293B;
        color: #38BDF8;
        padding: 10px 12px;
        text-align: left;
        font-weight: 700;
        letter-spacing: 0.6px;
        border-bottom: 1px solid #334155;
        position: sticky;
        top: 0;
        z-index: 2;
        font-size: 0.75rem;
    }
    .cyber-table td {
        padding: 8px 12px;
        border-bottom: 1px solid #1E293B;
        white-space: nowrap;
        font-size: 0.78rem;
    }
    .cyber-table tr:hover {
        background: #1A2234;
    }
    
    /* ─── High-Contrast Severity Badges ─── */
    .badge {
        display: inline-block;
        padding: 2px 7px;
        border-radius: 4px;
        font-size: 0.7rem;
        font-weight: 700;
        font-family: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace;
        letter-spacing: 0.5px;
    }
    .badge-critical { background: rgba(239, 68, 68, 0.2); color: #F87171; border: 1px solid rgba(239, 68, 68, 0.5); }
    .badge-high     { background: rgba(249, 115, 22, 0.2); color: #FB923C; border: 1px solid rgba(249, 115, 22, 0.5); }
    .badge-medium   { background: rgba(245, 158, 11, 0.2); color: #FBBF24; border: 1px solid rgba(245, 158, 11, 0.5); }
    .badge-low      { background: rgba(16, 185, 129, 0.2); color: #34D399; border: 1px solid rgba(16, 185, 129, 0.5); }
    
    .badge-blocked  { background: rgba(239, 68, 68, 0.2); color: #F87171; border: 1px solid rgba(239, 68, 68, 0.4); }
    .badge-flagged  { background: rgba(245, 158, 11, 0.2); color: #FBBF24; border: 1px solid rgba(245, 158, 11, 0.4); }
    .badge-allowed  { background: rgba(16, 185, 129, 0.15); color: #34D399; border: 1px solid rgba(16, 185, 129, 0.4); }
    
    /* ─── Incident Dossier Card ─── */
    .incident-panel {
        background: #111827;
        border: 1px solid #1F2937;
        border-left: 4px solid #EF4444;
        border-radius: 6px;
        padding: 14px 16px;
        margin-bottom: 12px;
    }
    .incident-panel.high { border-left-color: #F97316; }
    .incident-panel.critical { border-left-color: #EF4444; }
    
    /* ─── Agent Dossier Card ─── */
    .agent-card {
        background: #111827;
        border: 1px solid #1F2937;
        border-radius: 6px;
        padding: 14px;
        height: 100%;
        display: flex;
        flex-direction: column;
        justify-content: space-between;
    }
    .agent-id-tag {
        font-family: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace;
        font-size: 0.72rem;
        color: #94A3B8;
        margin-bottom: 4px;
    }
    .agent-title {
        font-size: 0.95rem;
        font-weight: 700;
        color: #F8FAFC;
    }
    .agent-desc {
        font-size: 0.76rem;
        color: #94A3B8;
        margin: 6px 0;
        line-height: 1.4;
    }
    
    /* ─── Clean Streamlit Adjustments ─── */
    div[data-testid="stMetricValue"] {
        font-family: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace;
    }
    </style>
    """,
    unsafe_allow_html=True,
)

# ── Session State Initialisation ──────────────────────────────────────────────

if "sim_state" not in st.session_state:
    st.session_state.sim_state = SimulationState()

if "orchestrator" not in st.session_state:
    st.session_state.orchestrator = SentinelOrchestrator()

if "last_action_msg" not in st.session_state:
    st.session_state.last_action_msg = ""

if "confirm_reset" not in st.session_state:
    st.session_state.confirm_reset = False

state: SimulationState = st.session_state.sim_state
orch: SentinelOrchestrator = st.session_state.orchestrator

# ── Color Configuration ───────────────────────────────────────────────────────

RISK_COLORS = {
    "Critical": "#EF4444",
    "High": "#F97316",
    "Medium": "#F59E0B",
    "Low": "#10B981",
}

DECISION_COLORS = {
    "Blocked": "#EF4444",
    "Flagged for Review": "#F59E0B",
    "Under Investigation": "#F59E0B",
    "Allowed": "#10B981",
}

def flat(markup: str) -> str:
    """Format inline HTML cleanly without triggering Markdown code block behavior."""
    return "".join(line.strip() for line in markup.splitlines())

def get_risk_badge(level: str) -> str:
    lvl = level.lower()
    return f'<span class="badge badge-{lvl}">{level.upper()}</span>'

def get_decision_badge(decision: str) -> str:
    dec = decision.replace(" (Simulated)", "").strip()
    if "Blocked" in dec:
        return f'<span class="badge badge-blocked">BLOCKED</span>'
    elif "Flagged" in dec:
        return f'<span class="badge badge-flagged">FLAGGED</span>'
    return f'<span class="badge badge-allowed">ALLOWED</span>'

def make_csv_bytes(records: List[dict]) -> bytes:
    """RFC-4180 standard CSV generation using pure standard library."""
    if not records:
        return b""
    output = io.StringIO()
    writer = csv.DictWriter(output, fieldnames=list(records[0].keys()))
    writer.writeheader()
    writer.writerows(records)
    return output.getvalue().encode("utf-8")

def execute_scenario(scenario_key: str, **kwargs) -> str:
    """Executes a scenario through the orchestrator and logs the outcome."""
    try:
        events, incidents = orch.run_scenario(scenario_key, state, **kwargs)
        inc_note = f" -> {len(incidents)} Incident(s) Enacted" if incidents else ""
        msg = f"Executed '{scenario_key}': Ingested {len(events)} event(s){inc_note}."
        st.session_state.last_action_msg = msg
        return msg
    except Exception as ex:
        err = f"Execution error in scenario '{scenario_key}': {ex}"
        st.session_state.last_action_msg = err
        return err

# ════════════════════════════════════════════════════════════════════
#  TOP CONSOLE BAR (NO VIBE CODING / ENTERPRISE SOC HEADER)
# ════════════════════════════════════════════════════════════════════

active_run_id = state.active_run_id if hasattr(state, "active_run_id") else "RUN-001"

st.markdown(
    f"""
    <div class="soc-header">
        <div class="soc-title-area">
            <div class="soc-title">
                <span>🛡️ SENTINEL</span>
                <span style="color:#64748B;font-weight:400;font-size:1.1rem;">//</span>
                <span style="font-size:1.15rem;font-weight:600;color:#94A3B8;">Insider Threat &amp; Multi-Agent Security Console</span>
            </div>
            <div class="soc-subtitle">
                Deterministic Policy Evaluation &bull; Fictional Telemetry Simulator &bull; ISC CPA Threat Agent Modeling
            </div>
        </div>
        <div class="soc-badges">
            <span class="soc-pill active">&bull; SYSTEM ACTIVE</span>
            <span class="soc-pill">&bull; RUN: {active_run_id}</span>
            <span class="soc-pill">&bull; 6 AGENTS ONLINE</span>
            <span class="soc-pill">&bull; {TOTAL_SCENARIOS} SCENARIOS</span>
            <span class="soc-pill">&bull; DETERMINISTIC RULE-BASED</span>
        </div>
    </div>
    """,
    unsafe_allow_html=True,
)

if st.session_state.last_action_msg:
    st.info(st.session_state.last_action_msg)

# ════════════════════════════════════════════════════════════════════
#  SIDEBAR: OPERATIONS & TELEMETRY CONTROLS
# ════════════════════════════════════════════════════════════════════

with st.sidebar:
    st.markdown("### 🎛️ Operations Control")
    st.markdown("---")

    st.markdown("**Quick Dispatch**")
    if st.button("▶ Run Baseline Workday", use_container_width=True):
        execute_scenario("normal", num_events=6)
        st.rerun()

    if st.button("⚠️ Run Negligent Policy Spill", use_container_width=True):
        execute_scenario("negligent_policy_spill")
        st.rerun()

    if st.button("🚨 Run Unauthorized Access Breach", use_container_width=True):
        execute_scenario("unauthorized_access")
        st.rerun()

    if st.button("🔥 Run Multi-Stage Killchain", use_container_width=True):
        execute_scenario("multi_stage_chain")
        st.rerun()

    if st.button("✅ Run Benign Maintenance Exception", use_container_width=True):
        execute_scenario("benign_exception")
        st.rerun()

    st.markdown("---")
    if st.button("⚡ Run Full Enterprise Demo", type="primary", use_container_width=True):
        execute_scenario("full_demo")
        st.rerun()

    st.markdown("---")
    st.markdown("### 🤖 Cooperating Agents")
    all_agents = orch.get_all_agents()
    for ag in all_agents:
        status_color = "#10B981" if ag.status.value == "COMPLETED" else ("#38BDF8" if ag.status.value == "RUNNING" else "#94A3B8")
        st.markdown(
            f"""
            <div style="background:#111827;border:1px solid #1F2937;border-left:3px solid {status_color};border-radius:4px;padding:6px 10px;margin-bottom:6px;">
                <div style="display:flex;justify-content:space-between;align-items:center;">
                    <span style="font-size:0.75rem;font-weight:700;color:#F8FAFC;">{ag.icon} {ag.name}</span>
                    <span style="font-size:0.65rem;color:{status_color};font-family:monospace;font-weight:700;">{ag.status.value}</span>
                </div>
                <div style="font-size:0.68rem;color:#94A3B8;margin-top:2px;">Events: {ag.events_processed} &bull; Handoffs: {ag.handoffs_sent}</div>
            </div>
            """,
            unsafe_allow_html=True,
        )

    st.markdown("---")
    st.markdown("### 🔄 State Management")
    if not st.session_state.confirm_reset:
        if st.button("Reset Simulation State", use_container_width=True):
            st.session_state.confirm_reset = True
            st.rerun()
    else:
        st.warning("Confirm complete state reset?")
        c1, c2 = st.columns(2)
        with c1:
            if st.button("Yes, Clear", use_container_width=True):
                orch.reset_simulation(state)
                st.session_state.confirm_reset = False
                st.session_state.last_action_msg = "Simulation state and agent metrics reset to baseline."
                st.rerun()
        with c2:
            if st.button("Cancel", use_container_width=True):
                st.session_state.confirm_reset = False
                st.rerun()

# ════════════════════════════════════════════════════════════════════
#  TOP-LEVEL TAB NAVIGATION (8 COMPREHENSIVE SOC PANELS)
# ════════════════════════════════════════════════════════════════════

tab_overview, tab_scenarios, tab_scenario_lib, tab_agents, tab_telemetry, tab_incidents, tab_profiles, tab_metrics, tab_docs = st.tabs([
    "📊 Executive SOC Overview",
    "🎯 Scenario Control Matrix",
    f"📚 Scenario Library ({TOTAL_SCENARIOS})",
    "🤖 Multi-Agent Handoff & Architecture",
    "📋 Telemetry & Evidence Ledger",
    "🚨 Incident Response Workbench",
    "👤 Threat Actor Taxonomy (ISC CPA)",
    "📈 Audit & Simulation Evaluation",
    "📖 System Architecture & Viva Guide",
])

# ════════════════════════════════════════════════════════════════════
#  TAB 1: EXECUTIVE SOC OVERVIEW
# ════════════════════════════════════════════════════════════════════

with tab_overview:
    # ── High-Density KPI Cards Row ──
    sim_metrics = state.metrics
    f1_display = f"{sim_metrics.f1_score:.3f}" if state.events else "0.000"

    st.markdown(
        f"""
        <div class="kpi-grid">
            <div class="kpi-card" style="border-top-color:#38BDF8;">
                <p class="kpi-value" style="color:#38BDF8;">{state.total_events}</p>
                <p class="kpi-label">Telemetry Ingested</p>
            </div>
            <div class="kpi-card" style="border-top-color:#EF4444;">
                <p class="kpi-value" style="color:#EF4444;">{state.high_risk_events}</p>
                <p class="kpi-label">High / Critical Alerts</p>
            </div>
            <div class="kpi-card" style="border-top-color:#F97316;">
                <p class="kpi-value" style="color:#F97316;">{state.blocked_attempts}</p>
                <p class="kpi-label">Simulated Containments</p>
            </div>
            <div class="kpi-card" style="border-top-color:#F59E0B;">
                <p class="kpi-value" style="color:#F59E0B;">{state.open_incidents}</p>
                <p class="kpi-label">Active Incidents</p>
            </div>
            <div class="kpi-card" style="border-top-color:#A855F7;">
                <p class="kpi-value" style="color:#A855F7;">{state.average_risk_score}</p>
                <p class="kpi-label">Mean Risk Index</p>
            </div>
            <div class="kpi-card" style="border-top-color:#10B981;">
                <p class="kpi-value" style="color:#10B981;">{f1_display}</p>
                <p class="kpi-label">Simulation F1-Score</p>
            </div>
        </div>
        """,
        unsafe_allow_html=True,
    )

    if state.events:
        c_chart1, c_chart2, c_chart3 = st.columns([1, 1, 1])

        with c_chart1:
            st.markdown('<div class="soc-section-title">📊 Threat Severity Breakdown</div>', unsafe_allow_html=True)
            sev_counts = {"Low": 0, "Medium": 0, "High": 0, "Critical": 0}
            for e in state.events:
                sev_counts[e.risk_level.value] = sev_counts.get(e.risk_level.value, 0) + 1

            fig_sev = go.Figure(
                data=[
                    go.Bar(
                        x=["Low", "Medium", "High", "Critical"],
                        y=[sev_counts["Low"], sev_counts["Medium"], sev_counts["High"], sev_counts["Critical"]],
                        marker=dict(color=[RISK_COLORS["Low"], RISK_COLORS["Medium"], RISK_COLORS["High"], RISK_COLORS["Critical"]]),
                        text=[sev_counts["Low"], sev_counts["Medium"], sev_counts["High"], sev_counts["Critical"]],
                        textposition="auto",
                    )
                ]
            )
            fig_sev.update_layout(
                paper_bgcolor="#111827",
                plot_bgcolor="#0B0F19",
                height=230,
                margin=dict(l=10, r=10, t=10, b=10),
                font=dict(color="#94A3B8", size=11),
                yaxis=dict(gridcolor="#1F2937"),
                xaxis=dict(showgrid=False),
            )
            st.plotly_chart(fig_sev, use_container_width=True)

        with c_chart2:
            st.markdown('<div class="soc-section-title">👤 Actor Profile Activity</div>', unsafe_allow_html=True)
            prof_counts = {}
            for e in state.events:
                pid = e.actor_profile_id or "UNKNOWN"
                prof_counts[pid] = prof_counts.get(pid, 0) + 1

            p_labels = list(prof_counts.keys())
            p_vals = list(prof_counts.values())

            fig_prof = go.Figure(
                data=[
                    go.Pie(
                        labels=p_labels,
                        values=p_vals,
                        hole=0.45,
                        textinfo="label+value",
                        marker=dict(colors=["#3B82F6", "#EF4444", "#F59E0B", "#10B981", "#8B5CF6", "#EC4899"]),
                    )
                ]
            )
            fig_prof.update_layout(
                paper_bgcolor="#111827",
                height=230,
                margin=dict(l=10, r=10, t=10, b=10),
                font=dict(color="#94A3B8", size=10),
                showlegend=False,
            )
            st.plotly_chart(fig_prof, use_container_width=True)

        with c_chart3:
            st.markdown('<div class="soc-section-title">⏱️ Telemetry Risk Timeline</div>', unsafe_allow_html=True)
            ev_times = [e.timestamp for e in state.events]
            ev_scores = [e.risk_score for e in state.events]
            ev_colors = [RISK_COLORS.get(e.risk_level.value, "#38BDF8") for e in state.events]

            fig_time = go.Figure(
                data=[
                    go.Scatter(
                        x=list(range(1, len(state.events) + 1)),
                        y=ev_scores,
                        mode="lines+markers",
                        line=dict(color="#334155", width=2),
                        marker=dict(size=8, color=ev_colors),
                        hovertext=[f"[{e.risk_level.value}] {e.actor_name}: {e.action.value} ({e.risk_score} pts)" for e in state.events],
                    )
                ]
            )
            fig_time.update_layout(
                paper_bgcolor="#111827",
                plot_bgcolor="#0B0F19",
                height=230,
                margin=dict(l=10, r=10, t=10, b=10),
                font=dict(color="#94A3B8", size=10),
                yaxis=dict(range=[0, 105], gridcolor="#1F2937", title="Risk Score"),
                xaxis=dict(gridcolor="#1F2937", title="Sequence"),
            )
            st.plotly_chart(fig_time, use_container_width=True)

        # ── Recent Telemetry Snippet ──
        st.markdown('<div class="soc-section-title">⚡ Ingested Telemetry Stream (Latest 10 Events)</div>', unsafe_allow_html=True)
        recent_events = list(reversed(state.events))[:10]
        table_rows = []
        for ev in recent_events:
            row_html = f"""
            <tr>
                <td><code>{ev.timestamp.strftime("%H:%M:%S")}</code></td>
                <td><code>{ev.correlation_id}</code></td>
                <td><strong>{ev.actor_name}</strong> <span style="color:#64748B;">({ev.actor_profile_id})</span></td>
                <td>{ev.actor_dept}</td>
                <td>{ev.action.value}</td>
                <td>{ev.asset_name}</td>
                <td><strong style="color:{RISK_COLORS.get(ev.risk_level.value, '#E2E8F0')};">{ev.risk_score}</strong></td>
                <td>{get_risk_badge(ev.risk_level.value)}</td>
                <td>{get_decision_badge(ev.decision.value)}</td>
            </tr>
            """
            table_rows.append(row_html)

        t_html = f"""
        <div class="cyber-table-container">
            <table class="cyber-table">
                <thead>
                    <tr>
                        <th>Time</th>
                        <th>Correlation ID</th>
                        <th>Actor</th>
                        <th>Dept</th>
                        <th>Action</th>
                        <th>Target Asset</th>
                        <th>Score</th>
                        <th>Severity</th>
                        <th>Decision</th>
                    </tr>
                </thead>
                <tbody>{"".join(table_rows)}</tbody>
            </table>
        </div>
        """
        st.markdown(flat(t_html), unsafe_allow_html=True)

    else:
        st.info("No telemetry recorded in session. Dispatch a scenario from the sidebar or Scenario Control Matrix.", icon="ℹ️")

# ════════════════════════════════════════════════════════════════════
#  TAB 2: SCENARIO CONTROL MATRIX
# ════════════════════════════════════════════════════════════════════

with tab_scenarios:
    st.markdown('<div class="soc-section-title">🎯 Scenario Dispatch &amp; Attack Simulation Catalog</div>', unsafe_allow_html=True)
    st.write(
        "Each scenario configures a distinct threat actor archetype, authorization state, target classification, "
        "and behavioral signals to evaluate the multi-agent detection pipeline."
    )

    scenarios_meta = [
        ("normal", "1. Baseline Workday Activity", "PROF-LEG-01", "Routine authorized business tasks executed by genuine employees.", "Low", "None"),
        ("unauthorized_access", "2. Malicious Restricted Access", "PROF-MAL-01", "Disgruntled marketing employee accessing restricted litigation and financial assets.", "High", "T1078, T1530"),
        ("negligent_policy_spill", "3. Negligent Policy Data Spill", "PROF-NEG-01", "Careless employee exporting confidential customer records to public cloud bucket.", "Medium", "T1530"),
        ("repeated_failed", "4. Persistent Credential Failures", "PROF-EXT-01", "External attacker attempting repeated credential guessing against Top Secret DB.", "Critical", "T1110"),
        ("after_hours", "5. Off-Hours Temporal Anomaly", "PROF-MAL-01", "Off-schedule access at 02:00 outside standard operational business window.", "Medium", "T1078"),
        ("bulk_copy", "6. Bulk Document Staging", "PROF-ESP-01", "Contractor initiating unauthorized mass export of API source code blueprints.", "Critical", "T1530, T1052"),
        ("contractor_escalation", "7. Privilege Escalation Probing", "PROF-ESP-01", "Contractor systematically probing multiple restricted tiers in succession.", "High", "T1083, T1078"),
        ("multi_stage_chain", "8. Coordinated Attack Chain", "PROF-ESP-01", "Reconnaissance scan followed by staging and outbound exfiltration.", "Critical", "T1083, T1530, T1048"),
        ("benign_exception", "9. Benign Maintenance Exception", "PROF-BEN-01", "Authorized DevOps engineer triaging midnight outage. Ground truth negative.", "Low", "None"),
    ]

    for key, name, prof, desc, sev, mitre in scenarios_meta:
        with st.container():
            c_info, c_btn = st.columns([4, 1])
            with c_info:
                st.markdown(
                    f"""
                    <div style="background:#111827;border:1px solid #1F2937;border-radius:6px;padding:12px;margin-bottom:8px;">
                        <div style="display:flex;justify-content:space-between;align-items:center;">
                            <span style="font-weight:700;color:#F8FAFC;font-size:0.9rem;">{name}</span>
                            <span>{get_risk_badge(sev)}</span>
                        </div>
                        <div style="color:#94A3B8;font-size:0.78rem;margin:4px 0;">{desc}</div>
                        <div style="font-size:0.72rem;color:#64748B;font-family:monospace;">
                            Archetype: <span style="color:#38BDF8;">{prof}</span> &bull; ATT&amp;CK: <span style="color:#E2E8F0;">{mitre}</span>
                        </div>
                    </div>
                    """,
                    unsafe_allow_html=True,
                )
            with c_btn:
                st.markdown("<div style='height:8px;'></div>", unsafe_allow_html=True)
                if st.button(f"Execute", key=f"btn_sc_{key}", use_container_width=True):
                    execute_scenario(key)
                    st.rerun()

# ════════════════════════════════════════════════════════════════════
#  TAB 3: SCENARIO LIBRARY (109 Realistic Scenarios)
# ════════════════════════════════════════════════════════════════════

DIFF_COLORS = {
    "Easy": "#34D399",
    "Medium": "#FBBF24",
    "Hard": "#F97316",
    "Expert": "#EF4444",
}

CAT_ICONS = {
    "Baseline Normal Activity": "🟢",
    "Malicious Insider": "🔴",
    "Negligent Insider": "🟠",
    "Benign Exception / False Positive": "🔵",
    "After-Hours Anomaly": "🌙",
    "Privilege Escalation": "⬆️",
    "Multi-Step Attack Chain": "🔗",
    "Account Compromise": "🔑",
    "Reconnaissance & Discovery": "🔍",
    "Data Exfiltration": "📤",
    "Compliance Violation": "⚖️",
    "Policy Violation": "📋",
    "Social Engineering": "🎭",
    "Supply Chain Risk": "🏭",
}

with tab_scenario_lib:
    st.markdown('<div class="soc-section-title">📚 Comprehensive Scenario Intelligence Library</div>', unsafe_allow_html=True)

    # Library summary KPIs
    lib_sum = get_scenario_summary()
    ka, kb, kc, kd, ke = st.columns(5)
    ka.metric("Total Scenarios", lib_sum["total"])
    kb.metric("Threat Scenarios", lib_sum["threat_scenarios"])
    kc.metric("False Positive Tests", lib_sum["false_positives"])
    kd.metric("Categories", len(lib_sum["by_category"]))
    ke.metric("Expert Difficulty", lib_sum["by_difficulty"].get("Expert", 0))

    st.markdown("---")

    # Category + Difficulty filters
    fl1, fl2, fl3 = st.columns([2, 2, 2])
    with fl1:
        all_cats = ["All Categories"] + [c.value for c in ScenarioCategory]
        sel_cat = st.selectbox("Filter by Category", all_cats, key="lib_cat")
    with fl2:
        all_diffs = ["All Difficulties", "Easy", "Medium", "Hard", "Expert"]
        sel_diff = st.selectbox("Filter by Difficulty", all_diffs, key="lib_diff")
    with fl3:
        fp_filter = st.radio("Scenario Type", ["All", "Threat Only", "False Positives Only"], horizontal=True, key="lib_fp")
    
    search_term = st.text_input("🔍 Search by title, description, MITRE technique, or tag", key="lib_search")

    # Apply filters
    filtered = list(SCENARIO_CATALOG.values())
    if sel_cat != "All Categories":
        filtered = [s for s in filtered if s.category.value == sel_cat]
    if sel_diff != "All Difficulties":
        filtered = [s for s in filtered if s.difficulty.value == sel_diff]
    if fp_filter == "Threat Only":
        filtered = [s for s in filtered if not s.is_false_positive]
    elif fp_filter == "False Positives Only":
        filtered = [s for s in filtered if s.is_false_positive]
    if search_term:
        st_lower = search_term.lower()
        filtered = [
            s for s in filtered
            if st_lower in s.title.lower()
            or st_lower in s.description.lower()
            or any(st_lower in t.lower() for t in s.mitre_techniques)
            or any(st_lower in t.lower() for t in s.tags)
        ]

    st.markdown(f"**Showing {len(filtered)} of {TOTAL_SCENARIOS} scenarios**")

    # Grouped display by category
    shown_cats = {}
    for s in filtered:
        cat = s.category.value
        shown_cats.setdefault(cat, []).append(s)

    for cat_name, cat_scenarios in shown_cats.items():
        cat_icon = CAT_ICONS.get(cat_name, "📌")
        with st.expander(f"{cat_icon} {cat_name} — {len(cat_scenarios)} scenario(s)", expanded=len(shown_cats) == 1):
            for s in cat_scenarios:
                diff_color = DIFF_COLORS.get(s.difficulty.value, "#94A3B8")
                sev_badge = get_risk_badge(s.expected_severity)
                fp_badge = '<span style="background:rgba(56,189,248,0.15);color:#38BDF8;border:1px solid #1E40AF;border-radius:3px;padding:2px 7px;font-size:0.68rem;font-weight:700;">FP TEST</span>' if s.is_false_positive else ""
                mitre_str = " · ".join(s.mitre_techniques) if s.mitre_techniques else "<em style='color:#475569;'>No MITRE mapping</em>"
                tags_str = " ".join(f'<code style="font-size:0.65rem;background:#1E293B;color:#94A3B8;padding:1px 5px;border-radius:3px;">{t}</code>' for t in s.tags[:5])
                action_seq = " → ".join(s.action_sequence)

                st.markdown(
                    f"""
                    <div style="background:#0F172A;border:1px solid #1E293B;border-left:3px solid {diff_color};border-radius:6px;padding:12px 14px;margin-bottom:8px;">
                        <div style="display:flex;justify-content:space-between;align-items:flex-start;gap:10px;">
                            <div style="flex:1;">
                                <div style="display:flex;align-items:center;gap:8px;flex-wrap:wrap;margin-bottom:4px;">
                                    <code style="font-size:0.72rem;color:#64748B;">{s.scenario_id}</code>
                                    <span style="font-weight:700;color:#F8FAFC;font-size:0.88rem;">{s.title}</span>
                                    {fp_badge}
                                </div>
                                <div style="font-size:0.78rem;color:#94A3B8;margin-bottom:6px;">{s.description}</div>
                                <div style="font-size:0.72rem;color:#64748B;font-family:monospace;">
                                    Action Flow: <span style="color:#A5B4FC;">{action_seq}</span>
                                </div>
                                <div style="font-size:0.70rem;color:#4B5563;margin-top:4px;">
                                    ATT&CK: <span style="color:#A78BFA;">{mitre_str}</span>
                                </div>
                                <div style="margin-top:5px;">{tags_str}</div>
                            </div>
                            <div style="text-align:right;min-width:120px;">
                                <div>{sev_badge}</div>
                                <div style="margin-top:4px;font-size:0.70rem;color:{diff_color};font-weight:700;">◈ {s.difficulty.value}</div>
                                <div style="font-size:0.68rem;color:#64748B;margin-top:2px;">{s.actor_profile_id}</div>
                            </div>
                        </div>
                        <div style="border-top:1px solid #1E293B;margin-top:8px;padding-top:6px;font-size:0.72rem;color:#34D399;">
                            🎓 <strong>Learning:</strong> <span style="color:#94A3B8;">{s.learning_objective}</span>
                        </div>
                        <div style="font-size:0.70rem;color:#475569;margin-top:3px;">
                            Expected: <strong style="color:#E2E8F0;">{s.expected_outcome}</strong>
                            {' | Rules: <code style="font-size:0.65rem;">' + ', '.join(s.expected_rule_matches[:3]) + '</code>' if s.expected_rule_matches else ''}
                        </div>
                    </div>
                    """,
                    unsafe_allow_html=True,
                )

    # Category statistics chart
    st.markdown("---")
    st.markdown('<div class="soc-section-title">📊 Scenario Library Distribution</div>', unsafe_allow_html=True)
    chc1, chc2 = st.columns(2)

    with chc1:
        cat_data = lib_sum["by_category"]
        fig_cat = go.Figure(data=[go.Bar(
            x=list(cat_data.values()),
            y=list(cat_data.keys()),
            orientation="h",
            marker=dict(color="#38BDF8"),
            text=list(cat_data.values()),
            textposition="auto",
        )])
        fig_cat.update_layout(
            paper_bgcolor="#111827", plot_bgcolor="#0B0F19",
            height=400, margin=dict(l=10, r=10, t=10, b=10),
            font=dict(color="#94A3B8", size=10),
            xaxis=dict(gridcolor="#1F2937"),
            yaxis=dict(gridcolor="#1F2937"),
        )
        st.plotly_chart(fig_cat, use_container_width=True)

    with chc2:
        diff_data = lib_sum["by_difficulty"]
        diff_colors_list = [DIFF_COLORS.get(d, "#94A3B8") for d in diff_data.keys()]
        fig_diff = go.Figure(data=[go.Pie(
            labels=list(diff_data.keys()),
            values=list(diff_data.values()),
            hole=0.4,
            marker=dict(colors=diff_colors_list),
            textinfo="label+value+percent",
        )])
        fig_diff.update_layout(
            paper_bgcolor="#111827", height=400,
            margin=dict(l=10, r=10, t=10, b=10),
            font=dict(color="#94A3B8", size=11),
        )
        st.plotly_chart(fig_diff, use_container_width=True)


# ════════════════════════════════════════════════════════════════════
#  TAB 4: MULTI-AGENT HANDOFF & ARCHITECTURE
# ════════════════════════════════════════════════════════════════════

with tab_agents:
    st.markdown('<div class="soc-section-title">🤖 Cooperating Software Multi-Agent System</div>', unsafe_allow_html=True)
    st.write(
        "SENTINEL implements 6 distinct software agents with formal lifecycle contracts, "
        "explicit input/output schemas, and observable inter-agent handoff tracking."
    )

    agent_cols = st.columns(3)
    for idx, ag in enumerate(all_agents):
        col = agent_cols[idx % 3]
        with col:
            dossier = ag.get_status_dossier()
            status_color = "#10B981" if dossier["Status"] == "COMPLETED" else ("#38BDF8" if dossier["Status"] == "RUNNING" else "#94A3B8")
            st.markdown(
                f"""
                <div class="agent-card" style="margin-bottom:12px;">
                    <div>
                        <div class="agent-id-tag">{dossier["Agent ID"]}</div>
                        <div class="agent-title">{ag.icon} {dossier["Name"]}</div>
                        <div class="agent-desc">{dossier["Role"]}</div>
                        <div style="font-size:0.72rem;color:#64748B;margin:6px 0;">
                            <strong>Boundaries:</strong> {dossier["Boundaries"]}
                        </div>
                    </div>
                    <div style="border-top:1px solid #1F2937;padding-top:8px;margin-top:8px;">
                        <div style="display:flex;justify-content:space-between;font-size:0.72rem;font-family:monospace;">
                            <span>Status: <strong style="color:{status_color};">{dossier["Status"]}</strong></span>
                            <span>Processed: <strong>{dossier["Events Processed"]}</strong></span>
                        </div>
                        <div style="font-size:0.7rem;color:#94A3B8;margin-top:4px;">
                            Handoffs Sent: <strong>{dossier["Handoffs Sent"]}</strong> | Received: <strong>{dossier["Handoffs Received"]}</strong>
                        </div>
                        <div style="font-size:0.68rem;color:#64748B;margin-top:4px;">
                            Decision: <code>{dossier["Last Decision"]}</code>
                        </div>
                    </div>
                </div>
                """,
                unsafe_allow_html=True,
            )

    # ── Observable Handoff Ledger ──
    st.markdown('<div class="soc-section-title">🔄 Observable Inter-Agent Handoff Ledger</div>', unsafe_allow_html=True)
    if state.handoffs:
        h_rows = []
        for h in reversed(state.handoffs):
            h_rows.append(f"""
            <tr>
                <td><code>{h.handoff_id}</code></td>
                <td><code>{h.correlation_id}</code></td>
                <td>{h.timestamp.strftime("%H:%M:%S")}</td>
                <td><strong style="color:#38BDF8;">{h.from_agent}</strong></td>
                <td>&rarr; <strong style="color:#A855F7;">{h.to_agent}</strong></td>
                <td><code>{h.task_type}</code></td>
                <td>{h.payload_count}</td>
                <td><span style="color:#94A3B8;">{h.summary}</span></td>
            </tr>
            """)

        h_table = f"""
        <div class="cyber-table-container">
            <table class="cyber-table">
                <thead>
                    <tr>
                        <th>Handoff ID</th>
                        <th>Correlation ID</th>
                        <th>Time</th>
                        <th>From Agent</th>
                        <th>To Agent</th>
                        <th>Task Type</th>
                        <th>Payload</th>
                        <th>Summary</th>
                    </tr>
                </thead>
                <tbody>{"".join(h_rows)}</tbody>
            </table>
        </div>
        """
        st.markdown(flat(h_table), unsafe_allow_html=True)
    else:
        st.info("No inter-agent handoffs recorded yet. Execute a scenario to observe agent handoffs.", icon="ℹ️")

# ════════════════════════════════════════════════════════════════════
#  TAB 5: TELEMETRY & EVIDENCE LEDGER
# ════════════════════════════════════════════════════════════════════

with tab_telemetry:
    st.markdown('<div class="soc-section-title">📋 Raw Simulation Telemetry Ledger</div>', unsafe_allow_html=True)

    if state.events:
        fc1, fc2, fc3 = st.columns([1, 1, 2])
        with fc1:
            sel_sev = st.multiselect("Filter Severity", ["Critical", "High", "Medium", "Low"], default=["Critical", "High", "Medium", "Low"])
        with fc2:
            all_depts = sorted(list(set(e.actor_dept for e in state.events)))
            sel_dept = st.multiselect("Filter Department", all_depts, default=all_depts)
        with fc3:
            kw_search = st.text_input("Search Telemetry (Actor, Asset, Correlation ID)", "")

        filtered = [
            e for e in reversed(state.events)
            if e.risk_level.value in sel_sev and e.actor_dept in sel_dept
            and (not kw_search or kw_search.lower() in f"{e.actor_name} {e.asset_name} {e.correlation_id} {e.scenario_tag}".lower())
        ]

        t_rows = []
        for ev in filtered:
            rules_str = ", ".join(ev.matched_rule_ids) if ev.matched_rule_ids else "None"
            t_rows.append(f"""
            <tr>
                <td><code>{ev.event_id}</code></td>
                <td><code>{ev.correlation_id}</code></td>
                <td>{ev.timestamp.strftime("%H:%M:%S")}</td>
                <td><strong>{ev.actor_name}</strong></td>
                <td>{ev.actor_dept}</td>
                <td>{ev.action.value}</td>
                <td>{ev.asset_name}</td>
                <td><span style="color:#94A3B8;">{ev.asset_classification}</span></td>
                <td><strong style="color:{RISK_COLORS.get(ev.risk_level.value, '#FFF')};">{ev.risk_score}</strong></td>
                <td>{get_risk_badge(ev.risk_level.value)}</td>
                <td>{get_decision_badge(ev.decision.value)}</td>
                <td><code>{rules_str}</code></td>
            </tr>
            """)

        table_markup = f"""
        <div class="cyber-table-container">
            <table class="cyber-table">
                <thead>
                    <tr>
                        <th>Event ID</th>
                        <th>Correlation</th>
                        <th>Time</th>
                        <th>Actor</th>
                        <th>Dept</th>
                        <th>Action</th>
                        <th>Target Asset</th>
                        <th>Classification</th>
                        <th>Score</th>
                        <th>Severity</th>
                        <th>Decision</th>
                        <th>Triggered Rules</th>
                    </tr>
                </thead>
                <tbody>{"".join(t_rows)}</tbody>
            </table>
        </div>
        """
        st.markdown(flat(table_markup), unsafe_allow_html=True)
        st.caption(f"Showing {len(filtered)} of {len(state.events)} events.")

        # ── Forensic Evidence Dossier Inspector ──
        st.markdown('<div class="soc-section-title">🔍 Forensic Evidence Dossier Inspector</div>', unsafe_allow_html=True)
        for ev in filtered[:5]:
            with st.expander(f"Event {ev.event_id} [{ev.risk_level.value.upper()}] — {ev.actor_name} &bull; {ev.action.value} on {ev.asset_name}"):
                c_d1, c_d2 = st.columns(2)
                with c_d1:
                    st.markdown("**Scoring Rationale & Evidence:**")
                    for r in ev.reasons:
                        st.markdown(f"- {r}")
                    if ev.matched_rule_ids:
                        st.markdown("**Matched Rule Codes:**")
                        for r_id in ev.matched_rule_ids:
                            r_def = RULES_CATALOG.get(r_id)
                            desc = f": {r_def.name} (+{r_def.points} pts)" if r_def else ""
                            st.markdown(f"- `[{r_id}]`{desc}")
                with c_d2:
                    st.markdown("**ATT&CK Conceptual Mapping:**")
                    st.markdown(f"- Tactics: `{', '.join(ev.mitre_tactics) if ev.mitre_tactics else 'None'}`")
                    st.markdown(f"- Techniques: `{', '.join(ev.mitre_techniques) if ev.mitre_techniques else 'None'}`")
                    st.markdown("**Structured Evidence Key-Value Pairs:**")
                    st.json(ev.evidence if ev.evidence else {"status": "baseline_telemetry"})
    else:
        st.info("No telemetry recorded.", icon="ℹ️")

# ════════════════════════════════════════════════════════════════════
#  TAB 5: INCIDENT RESPONSE WORKBENCH
# ════════════════════════════════════════════════════════════════════

with tab_incidents:
    st.markdown('<div class="soc-section-title">🚨 Incident Containment &amp; State Tracking Workbench</div>', unsafe_allow_html=True)

    if state.incidents:
        for inc in reversed(state.incidents):
            sev_class = inc.severity.value.lower()
            verdict_badge = f'<span class="soc-pill">{inc.audit_verdict}</span>'
            st.markdown(
                f"""
                <div class="incident-panel {sev_class}">
                    <div style="display:flex;justify-content:space-between;align-items:center;">
                        <div>
                            <strong style="color:#F8FAFC;font-size:0.95rem;">{inc.incident_id}</strong>
                            <span style="color:#64748B;font-size:0.75rem;margin-left:8px;">Run: {inc.run_id} | Corr: {inc.correlation_id}</span>
                        </div>
                        <div style="display:flex;gap:6px;align-items:center;">
                            {get_risk_badge(inc.severity.value)}
                            {verdict_badge}
                            <span class="badge badge-low">{inc.status}</span>
                        </div>
                    </div>
                    <div style="margin-top:8px;font-size:0.8rem;color:#E2E8F0;">
                        <strong>Target Actor:</strong> {inc.actor_name} ({inc.actor_id}) &bull;
                        <strong>Triggering Telemetry ID:</strong> <code>{inc.triggering_event_id}</code>
                    </div>
                    <div style="color:#94A3B8;font-size:0.78rem;margin-top:4px;">
                        {inc.summary}
                    </div>
                    <div style="margin-top:8px;padding-top:8px;border-top:1px solid #1F2937;">
                        <strong style="font-size:0.75rem;color:#38BDF8;">Enacted Playbook Actions:</strong>
                        <ul style="margin:4px 0 0 16px;padding:0;font-size:0.75rem;color:#CBD5E1;">
                            {"".join(f"<li>{a}</li>" for a in inc.response_actions)}
                        </ul>
                    </div>
                    <div style="margin-top:6px;font-size:0.72rem;color:#64748B;">
                        <strong>Reviewer Audit Notes:</strong> {inc.reviewer_notes}
                    </div>
                </div>
                """,
                unsafe_allow_html=True,
            )

            # Before / After state snapshot diff
            with st.expander(f"Inspect State Snapshots for {inc.incident_id}"):
                c_snap1, c_snap2 = st.columns(2)
                with c_snap1:
                    st.markdown("**Before Containment Snapshot:**")
                    st.json(inc.before_state)
                with c_snap2:
                    st.markdown("**After Containment Snapshot:**")
                    st.json(inc.after_state)

    else:
        st.info("No active incident tickets. Incidents are automatically generated when events trigger High or Critical severity.", icon="ℹ️")

# ════════════════════════════════════════════════════════════════════
#  TAB 6: THREAT ACTOR PROFILES & MITRE ATT&CK
# ════════════════════════════════════════════════════════════════════

with tab_profiles:
    st.markdown('<div class="soc-section-title">👤 Threat Actor Taxonomy (ISC CPA Curriculum)</div>', unsafe_allow_html=True)
    st.write(
        "Derived from the ISC CPA 'Threat Agents in Cybersecurity' curriculum. "
        "Separates human threat actor archetypes from software agents. Each profile defines "
        "adversarial motivations, capability tiers, access assumptions, and observable behaviors."
    )

    prof_cols = st.columns(2)
    for idx, (p_id, p_obj) in enumerate(THREAT_ACTOR_PROFILES.items()):
        col = prof_cols[idx % 2]
        with col:
            st.markdown(
                f"""
                <div style="background:#111827;border:1px solid #1F2937;border-radius:6px;padding:14px;margin-bottom:12px;">
                    <div style="display:flex;justify-content:space-between;align-items:center;">
                        <span style="font-weight:700;color:#38BDF8;font-size:0.9rem;">{p_obj.name}</span>
                        <code>{p_obj.profile_id}</code>
                    </div>
                    <div style="font-size:0.75rem;color:#E2E8F0;margin:6px 0;">
                        <strong>Category:</strong> {p_obj.category.value} | <strong>Motivation:</strong> {p_obj.motivation.value}
                    </div>
                    <div style="font-size:0.73rem;color:#94A3B8;">
                        <strong>Capability:</strong> {p_obj.capability.value}
                    </div>
                    <div style="font-size:0.73rem;color:#94A3B8;margin-top:4px;">
                        <strong>Access Assumptions:</strong> {p_obj.access_assumptions}
                    </div>
                    <div style="margin-top:8px;font-size:0.72rem;color:#64748B;">
                        <strong>Observable Signals:</strong> {'; '.join(p_obj.observable_behaviors[:2])}
                    </div>
                </div>
                """,
                unsafe_allow_html=True,
            )

    # ── MITRE ATT&CK Conceptual Matrix ──
    st.markdown('<div class="soc-section-title">🗺️ MITRE ATT&CK Conceptual Technique Mapping</div>', unsafe_allow_html=True)
    st.markdown(
        """
        | Technique ID | Technique Name | Tactic | Simulated Scenario | Defensive Rules Triggered |
        | :--- | :--- | :--- | :--- | :--- |
        | **T1078** | Valid Accounts | Initial Access / Defense Evasion | Unauthorized Access & Off-Hours | `RULE-AUTH-01`, `RULE-TIME-01` |
        | **T1078.004** | Cloud / Contractor Accounts | Initial Access | Contractor Boundary Breach | `RULE-TRUST-01`, `RULE-AUTH-01` |
        | **T1530** | Data from Cloud Storage | Collection / Staging | Bulk Document Staging | `RULE-VOL-01`, `RULE-SENS-01` |
        | **T1048** | Exfiltration Over Alternative Protocol | Exfiltration | Network Data Exfiltration | `RULE-EXFIL-01` |
        | **T1052** | Exfiltration Over Physical Medium | Exfiltration | Hardcopy Print of Restricted IP | `RULE-LEAK-01` |
        | **T1083** | File & Directory Discovery | Discovery | Internal Reconnaissance Scan | `RULE-RECON-01`, `RULE-SCOPE-01` |
        | **T1110** | Brute Force / Password Guessing | Credential Access | Repeated Failed Access | `RULE-BEHAV-01` |
        """
    )

# ════════════════════════════════════════════════════════════════════
#  TAB 7: AUDIT & SIMULATION EVALUATION METRICS
# ════════════════════════════════════════════════════════════════════

with tab_metrics:
    st.markdown('<div class="soc-section-title">📈 Simulation Evaluation Benchmark Metrics</div>', unsafe_allow_html=True)
    st.write(
        "Authentic confusion matrix and performance statistics calculated against ground truth "
        "scenario labels. Used for empirical evaluation of rule precision and false-positive resilience."
    )

    m = state.metrics

    mc1, mc2, mc3, mc4 = st.columns(4)
    mc1.metric("Simulation Precision", f"{m.precision * 100:.1f}%")
    mc2.metric("Simulation Recall", f"{m.recall * 100:.1f}%")
    mc3.metric("Simulation F1-Score", f"{m.f1_score:.3f}")
    mc4.metric("False Positive Rate", f"{m.false_positive_rate * 100:.1f}%")

    st.markdown("---")
    cm1, cm2 = st.columns(2)

    with cm1:
        st.markdown('<div class="soc-section-title">🧮 Ground Truth Confusion Matrix</div>', unsafe_allow_html=True)
        cm_html = f"""
        <table class="cyber-table" style="text-align:center;">
            <thead>
                <tr>
                    <th></th>
                    <th style="color:#34D399;">Predicted Benign (Low/Med)</th>
                    <th style="color:#F87171;">Predicted Threat (High/Crit)</th>
                </tr>
            </thead>
            <tbody>
                <tr>
                    <td style="text-align:left;font-weight:700;">Ground Truth Benign</td>
                    <td style="background:rgba(16,185,129,0.15);color:#34D399;font-weight:700;">TN: {m.true_negatives}</td>
                    <td style="background:rgba(239,68,68,0.15);color:#F87171;font-weight:700;">FP: {m.false_positives}</td>
                </tr>
                <tr>
                    <td style="text-align:left;font-weight:700;">Ground Truth Threat</td>
                    <td style="background:rgba(245,158,11,0.15);color:#FBBF24;font-weight:700;">FN: {m.false_negatives}</td>
                    <td style="background:rgba(56,189,248,0.15);color:#38BDF8;font-weight:700;">TP: {m.true_positives}</td>
                </tr>
            </tbody>
        </table>
        """
        st.markdown(flat(cm_html), unsafe_allow_html=True)

    with cm2:
        st.markdown('<div class="soc-section-title">⚖️ Audit / Reviewer Verdict Breakdown</div>', unsafe_allow_html=True)
        if m.audit_verdicts:
            v_fig = go.Figure(
                data=[
                    go.Bar(
                        x=list(m.audit_verdicts.keys()),
                        y=list(m.audit_verdicts.values()),
                        marker=dict(color="#38BDF8"),
                    )
                ]
            )
            v_fig.update_layout(
                paper_bgcolor="#111827",
                plot_bgcolor="#0B0F19",
                height=200,
                margin=dict(l=10, r=10, t=10, b=10),
                font=dict(color="#94A3B8", size=10),
            )
            st.plotly_chart(v_fig, use_container_width=True)
        else:
            st.info("No incident audit records yet.")

    # ── Audit Export Buttons ──
    st.markdown('<div class="soc-section-title">💾 RFC-4180 Compliance Audit Export</div>', unsafe_allow_html=True)
    e_col1, e_col2, e_col3 = st.columns(3)

    with e_col1:
        if state.events:
            ev_csv = make_csv_bytes(state.events_as_records())
            st.download_button(
                label="⬇ Export Telemetry CSV",
                data=ev_csv,
                file_name=f"sentinel_telemetry_{datetime.now().strftime('%Y%m%d_%H%M%S')}.csv",
                mime="text/csv",
                use_container_width=True,
            )
        else:
            st.button("⬇ Export Telemetry CSV", disabled=True, use_container_width=True)

    with e_col2:
        if state.incidents:
            inc_csv = make_csv_bytes(state.incidents_as_records())
            st.download_button(
                label="⬇ Export Incidents CSV",
                data=inc_csv,
                file_name=f"sentinel_incidents_{datetime.now().strftime('%Y%m%d_%H%M%S')}.csv",
                mime="text/csv",
                use_container_width=True,
            )
        else:
            st.button("⬇ Export Incidents CSV", disabled=True, use_container_width=True)

    with e_col3:
        if state.handoffs:
            hnd_csv = make_csv_bytes(state.handoffs_as_records())
            st.download_button(
                label="⬇ Export Agent Handoffs CSV",
                data=hnd_csv,
                file_name=f"sentinel_handoffs_{datetime.now().strftime('%Y%m%d_%H%M%S')}.csv",
                mime="text/csv",
                use_container_width=True,
            )
        else:
            st.button("⬇ Export Agent Handoffs CSV", disabled=True, use_container_width=True)

# ════════════════════════════════════════════════════════════════════
#  TAB 8: SYSTEM ARCHITECTURE & VIVA DEFENSE GUIDE
# ════════════════════════════════════════════════════════════════════

with tab_docs:
    st.markdown('<div class="soc-section-title">📖 Architecture, Methodology &amp; Viva Defense Guide</div>', unsafe_allow_html=True)

    st.markdown(
        """
        ### 1. Conceptual Distinction: Threat Actors vs. Software Agents
        - **Cybersecurity Threat Actor (Domain Persona):** Fictional human profile defining who might attack an organization, their motive, access level, and tactics (e.g. Malicious Insider, Negligent Handler, Cybercriminal).
        - **Software Multi-Agent (Engineering Component):** Dedicated Python software modules collaborating through formal lifecycle contracts (Orchestrator, Generator, Analyst, Responder, Reviewer).

        ### 2. Multi-Agent Pipeline Graph
        ```
        [Simulation Orchestrator]
                   │
                   ▼ (Task Dispatch: Run ID & Correlation ID)
        ┌──────────────────────────────────────────────┐
        │ [Employee Agent]   OR   [Threat Actor Agent] │
        └──────────────────────────────────────────────┘
                   │
                   ▼ (Observable Handoff: Raw Telemetry)
        [Security Analyst Agent] (Deterministic Rule Scoring & Sequence Correlation)
                   │
                   ▼ (Observable Handoff: Escalated Alerts)
        [Incident Response Agent] (Simulated Playbook Execution & State Snapshots)
                   │
                   ▼ (Observable Handoff: Containment Tickets)
        [Audit / Reviewer Agent] (Quality Verification, Proportionality & False-Positive Audit)
                   │
                   ▼
        [Simulation State Manager] & [Evaluation Metrics Engine]
        ```

        ### 3. Viva Presentation Questions & Answers
        - **Q: Why deterministic rule-based analysis instead of generative AI or deep learning?**
          - *Answer:* In enterprise cybersecurity, auditability, deterministic explainability, and zero hallucination risk are paramount. Security teams need to know exactly which rule triggered, what points were assigned, and what evidence backed the alert.
        - **Q: How does SENTINEL prevent false positives on legitimate overtime?**
          - *Answer:* The Off-Hours rule contributes only +10 points (Low severity). Access to authorized files outside business hours is allowed and flagged for review, never blocked. Only unauthorized attempts or anomalous bulk operations escalate to High/Critical.
        - **Q: What safety boundaries exist in the simulator?**
          - *Answer:* 100% in-memory simulation. No real system credentials, host files, external networks, or operating system accounts are touched. All containment actions operate exclusively on Python simulation state objects.
        """
    )

    st.markdown("---")
    st.caption(f"SENTINEL v3.0 // Autonomous Security Operations & Multi-Agent Insider Threat Simulator // {TOTAL_SCENARIOS} Scenarios // Pure Python Offline Architecture")
