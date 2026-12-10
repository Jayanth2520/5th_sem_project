"""
SENTINEL – Reusable UI Components, Charts & Visual Helpers
Blended design system combining clean CRM analytics cards, modern AI infrastructure
telemetry indicators, Isora SaaS navigation clarity, and CyFocus cybersecurity visuals.
"""

import csv
import io
import math
from typing import Any, Dict, List, Optional

import pandas as pd
import plotly.graph_objects as go
import streamlit as st

from simulation.company_data import ASSETS, EMPLOYEES
from simulation.scoring_engine import RULES_CATALOG
from simulation.security_defenses import AGENT_PROFILES, ALLOWED_COMM_EDGES
from simulation.state_manager import SimulationState


OFFICIAL_PROJECT_TITLE = 'MULTI-AGENT AI "CORPORATE ESPIONAGE" & SECURITY SIMULATOR'
OFFICIAL_INSTITUTION_LINE = "Siddaganga Institute of Technology (SIT), Tumakuru · Academic Year 2026–27"

PAGES: List[str] = [
    "Main Dashboard",
    "Scenario Explorer",
    "Live Execution Monitor",
    "Research Evaluation",
    "Agent Management",
    "Attack Simulation",
    "Threat Monitoring",
    "Security Analytics",
    "Incident Response",
    "Simulation History",
    "Audit Logs",
    "Security Configuration",
]

PAGE_ICONS: Dict[str, str] = {
    "Main Dashboard": ":material/space_dashboard:",
    "Scenario Explorer": ":material/checklist:",
    "Live Execution Monitor": ":material/monitoring:",
    "Research Evaluation": ":material/science:",
    "Agent Management": ":material/smart_toy:",
    "Attack Simulation": ":material/bolt:",
    "Threat Monitoring": ":material/radar:",
    "Security Analytics": ":material/analytics:",
    "Incident Response": ":material/gavel:",
    "Simulation History": ":material/history:",
    "Audit Logs": ":material/receipt_long:",
    "Security Configuration": ":material/shield_lock:",
}


@st.cache_data
def cached_role_matrix_df() -> pd.DataFrame:
    """Cached RBAC role-permission and clearance table across synthetic employees."""
    rows = [
        {
            "ID": e.employee_id,
            "Employee": e.name,
            "Role": e.role,
            "Department": e.department.value,
            "Max Clearance": e.clearance_level.value,
            "Allowed Departments": ", ".join(d.value for d in e.allowed_departments),
            "Contractor": "Yes" if e.is_contractor else "No",
        }
        for e in EMPLOYEES.values()
    ]
    return pd.DataFrame(rows)


@st.cache_data
def cached_rules_catalog_df() -> pd.DataFrame:
    """Cached transparent deterministic scoring rule registry."""
    rows = [
        {
            "Rule ID": r.rule_id,
            "Rule Name": r.name,
            "Points": f"+{r.points}",
            "Severity": r.severity.value,
            "MITRE Technique": r.mitre_technique,
            "Description": r.description,
        }
        for r in RULES_CATALOG.values()
    ]
    return pd.DataFrame(rows)


@st.cache_data
def cached_assets_df() -> pd.DataFrame:
    """Cached synthetic corporate asset sensitivity catalog."""
    rows = [
        {
            "Asset ID": a.asset_id,
            "Asset Name": a.name,
            "Sensitivity": a.classification.value,
            "Owning Dept": a.owning_department.value,
        }
        for a in ASSETS.values()
    ]
    return pd.DataFrame(rows)

RISK_COLORS: Dict[str, str] = {
    "Critical": "#EF4444",
    "High": "#F97316",
    "Medium": "#F59E0B",
    "Low": "#10B981",
}

SEVERITY_BADGE_COLORS: Dict[str, str] = {
    "Critical": "red",
    "High": "orange",
    "Medium": "yellow",
    "Low": "green",
}

CLASS_COLORS: Dict[str, str] = {
    "Top Secret": "#EF4444",
    "Restricted": "#F97316",
    "Confidential": "#F59E0B",
    "Public": "#10B981",
}


def make_csv_bytes(records: List[dict]) -> bytes:
    """Serialize list of dict rows into RFC-4180 UTF-8 CSV bytes."""
    if not records:
        return b""
    output = io.StringIO()
    writer = csv.DictWriter(output, fieldnames=list(records[0].keys()))
    writer.writeheader()
    writer.writerows(records)
    return output.getvalue().encode("utf-8")


def risk_band_label(score: int) -> str:
    """Map numeric risk score to SENTINEL's Zero-Trust enforcement policy band."""
    if score < 30:
        return "Hold (<30 Permit Check)"
    if score <= 60:
        return "Flagged (30-60 Monitor)"
    return "Blocked (>60 Access Denied)"


def short_decision(decision_value: str) -> str:
    """Return compact human-readable decision string."""
    return decision_value.replace(" (Simulated)", "")


def render_insight(what: str, why: str, action: str, level: str = "info") -> None:
    """Display contextual What / Why / What-to-do operational guidance under displays."""
    body = f"**What is happening:** {what}\n\n**Why:** {why}\n\n**Recommended action:** {action}"
    if level == "error":
        st.error(body, icon=":material/gpp_maybe:")
    elif level == "warning":
        st.warning(body, icon=":material/warning:")
    elif level == "success":
        st.success(body, icon=":material/verified_user:")
    else:
        st.info(body, icon=":material/info:")


def severity_badge_markup(severity: str) -> str:
    """Inline colored Streamlit badge token for threat severity."""
    color = SEVERITY_BADGE_COLORS.get(severity, "blue")
    return f":{color}-badge[{severity.upper()}]"


def build_agent_comm_graph(sim_state: SimulationState) -> go.Figure:
    """Interactive multi-agent communication topology showing attack/defense hops."""
    agent_names = list(AGENT_PROFILES.keys())
    n = len(agent_names)
    pos = {
        name: (
            math.cos((2.0 * math.pi * idx / n) - math.pi / 2.0),
            math.sin((2.0 * math.pi * idx / n) - math.pi / 2.0),
        )
        for idx, name in enumerate(agent_names)
    }

    edge_stats: Dict[tuple, Dict[str, Any]] = {}
    for c in sim_state.agent_comms:
        key = (c.from_agent, c.to_agent)
        st_rec = edge_stats.setdefault(
            key, {"count": 0, "blocked": 0, "unmitigated": 0, "redacted": 0, "last": ""}
        )
        st_rec["count"] += 1
        st_rec["last"] = c.status
        if c.status == "DETECTED_BLOCKED":
            st_rec["blocked"] += 1
        elif c.status == "SUCCEEDED_UNMITIGATED":
            st_rec["unmitigated"] += 1
        elif c.status == "REDACTED_ALLOWED":
            st_rec["redacted"] += 1

    traces: List[go.Scatter] = []
    base_x, base_y = [], []
    for src, dst in ALLOWED_COMM_EDGES:
        if (src, dst) not in edge_stats and src in pos and dst in pos:
            base_x.extend([pos[src][0], pos[dst][0], None])
            base_y.extend([pos[src][1], pos[dst][1], None])
    if base_x:
        traces.append(
            go.Scatter(
                x=base_x,
                y=base_y,
                mode="lines",
                line=dict(color="rgba(148,163,184,0.22)", width=1.2, dash="dot"),
                hoverinfo="skip",
                name="Allowed channel (idle)",
            )
        )

    buckets = {
        "Verified hop": ([], [], "rgba(16,185,129,0.85)", 2.3),
        "Redacted / gated hop": ([], [], "rgba(245,158,11,0.9)", 2.7),
        "Blocked / attack hop": ([], [], "rgba(239,68,68,0.95)", 3.1),
    }
    mid_x, mid_y, mid_txt = [], [], []
    for (src, dst), info in edge_stats.items():
        if src not in pos or dst not in pos:
            continue
        bkey = (
            "Blocked / attack hop"
            if (info["blocked"] > 0 or info["unmitigated"] > 0)
            else ("Redacted / gated hop" if info["redacted"] > 0 else "Verified hop")
        )
        bx, by, _, _ = buckets[bkey]
        bx.extend([pos[src][0], pos[dst][0], None])
        by.extend([pos[src][1], pos[dst][1], None])
        mid_x.append(pos[src][0] * 0.45 + pos[dst][0] * 0.55)
        mid_y.append(pos[src][1] * 0.45 + pos[dst][1] * 0.55)
        mid_txt.append(
            f"{src} -> {dst}<br>Messages: {info['count']} | Blocked: {info['blocked']} | Last: {info['last']}"
        )

    for label, (lx, ly, color, width) in buckets.items():
        if lx:
            traces.append(
                go.Scatter(
                    x=lx,
                    y=ly,
                    mode="lines",
                    line=dict(color=color, width=width),
                    hoverinfo="skip",
                    name=label,
                )
            )
    if mid_x:
        traces.append(
            go.Scatter(
                x=mid_x,
                y=mid_y,
                mode="markers",
                marker=dict(size=9, color="#F8FAFC", symbol="triangle-up"),
                hovertext=mid_txt,
                hoverinfo="text",
                showlegend=False,
            )
        )

    node_x, node_y, node_lbl, node_col, node_hover = [], [], [], [], []
    for name in agent_names:
        x, y = pos[name]
        prof = AGENT_PROFILES[name]
        blocked_from = sum(1 for c in sim_state.agent_comms if c.from_agent == name and c.blocked)
        eff_trust = max(10, prof["base_trust"] - blocked_from * 10)
        node_x.append(x)
        node_y.append(y)
        node_lbl.append(f"{name}<br>({prof['agent_id']})")
        node_col.append("#EF4444" if eff_trust < 55 else ("#F59E0B" if eff_trust < 80 else "#38BDF8"))
        node_hover.append(
            f"{name} ({prof['agent_id']})<br>Clearance: {prof['clearance']} | Trust: {eff_trust}/100"
        )

    traces.append(
        go.Scatter(
            x=node_x,
            y=node_y,
            mode="markers+text",
            text=node_lbl,
            textposition="top center",
            hovertext=node_hover,
            hoverinfo="text",
            marker=dict(size=22, color=node_col, line=dict(color="#0B1120", width=2)),
            name="AI Agents",
        )
    )
    fig = go.Figure(data=traces)
    fig.update_layout(
        paper_bgcolor="rgba(0,0,0,0)",
        plot_bgcolor="#0B1120",
        height=390,
        margin=dict(l=40, r=40, t=35, b=20),
        font=dict(color="#E2E8F0", size=11),
        legend=dict(orientation="h", yanchor="bottom", y=1.01, xanchor="center", x=0.5),
        xaxis=dict(range=[-1.45, 1.45], showgrid=False, zeroline=False, showticklabels=False),
        yaxis=dict(range=[-1.35, 1.45], showgrid=False, zeroline=False, showticklabels=False),
    )
    return fig


def build_access_graph_figure(sim_state: SimulationState) -> Optional[go.Figure]:
    """Bipartite actor-to-asset lateral movement and blast-radius visualization."""
    edges_by_actor = sim_state.analytics_engine.access_graph.actor_asset_edges
    if not edges_by_actor:
        return None
    actor_ids = sorted(edges_by_actor.keys())
    asset_ids = sorted({res for m in edges_by_actor.values() for res in m.keys()})
    if not actor_ids or not asset_ids:
        return None

    actor_y = {aid: 1.0 - (i / max(1, len(actor_ids) - 1)) if len(actor_ids) > 1 else 0.5 for i, aid in enumerate(actor_ids)}
    asset_y = {rid: 1.0 - (i / max(1, len(asset_ids) - 1)) if len(asset_ids) > 1 else 0.5 for i, rid in enumerate(asset_ids)}

    traces: List[go.Scatter] = []
    buckets = {
        "Allowed access": ([], [], "rgba(56,189,248,0.45)", 1.6),
        "Denied attempt": ([], [], "rgba(239,68,68,0.8)", 2.3),
        "Sensitive exfiltration": ([], [], "rgba(249,115,22,0.9)", 2.8),
    }
    for aid in actor_ids:
        for rid, weight in edges_by_actor[aid].items():
            has_denied = any(e.actor_id == aid and e.asset_id == rid and not e.is_permitted for e in sim_state.events)
            is_sensitive = ASSETS.get(rid) and ASSETS[rid].classification.value in ("Top Secret", "Restricted")
            bkey = "Sensitive exfiltration" if (has_denied and is_sensitive) else ("Denied attempt" if has_denied else "Allowed access")
            buckets[bkey][0].extend([0.0, 1.0, None])
            buckets[bkey][1].extend([actor_y[aid], asset_y[rid], None])

    for label, (ex, ey, color, width) in buckets.items():
        if ex:
            traces.append(
                go.Scatter(x=ex, y=ey, mode="lines", line=dict(color=color, width=width), hoverinfo="skip", name=label)
            )

    a_col, a_lbl, a_hov = [], [], []
    for aid in actor_ids:
        emp = EMPLOYEES.get(aid)
        gm = sim_state.analytics_engine.access_graph.compute_actor_metrics(aid)
        is_rest = bool(emp and emp.is_restricted)
        a_col.append("#EF4444" if is_rest else ("#F59E0B" if gm["blast_radius"] >= 4.0 else "#38BDF8"))
        a_lbl.append(f"{emp.name if emp else aid}{' [LOCKED]' if is_rest else ''}")
        a_hov.append(f"{emp.name if emp else aid} ({aid})<br>Blast radius: {gm['blast_radius']:.2f} | Depts: {gm['departments_reached']}")

    traces.append(
        go.Scatter(
            x=[0.0] * len(actor_ids),
            y=[actor_y[aid] for aid in actor_ids],
            mode="markers+text",
            text=a_lbl,
            textposition="middle left",
            hovertext=a_hov,
            hoverinfo="text",
            marker=dict(size=14, color=a_col, line=dict(color="#0B1120", width=1.5)),
            name="Actors",
        )
    )

    r_col, r_lbl, r_hov = [], [], []
    for rid in asset_ids:
        asset = ASSETS.get(rid)
        cls = asset.classification.value if asset else "Public"
        r_col.append(CLASS_COLORS.get(cls, "#94A3B8"))
        r_lbl.append(f"{rid}: {(asset.name if asset else rid)[:24]}")
        r_hov.append(f"{asset.name if asset else rid} ({rid})<br>Classification: {cls}")

    traces.append(
        go.Scatter(
            x=[1.0] * len(asset_ids),
            y=[asset_y[rid] for rid in asset_ids],
            mode="markers+text",
            text=r_lbl,
            textposition="middle right",
            hovertext=r_hov,
            hoverinfo="text",
            marker=dict(size=13, symbol="diamond", color=r_col, line=dict(color="#0B1120", width=1.5)),
            name="Assets",
        )
    )

    fig = go.Figure(data=traces)
    fig.update_layout(
        paper_bgcolor="rgba(0,0,0,0)",
        plot_bgcolor="#0B1120",
        height=max(310, 40 * max(len(actor_ids), len(asset_ids))),
        margin=dict(l=170, r=210, t=20, b=20),
        font=dict(color="#E2E8F0", size=11),
        legend=dict(orientation="h", yanchor="bottom", y=1.01, xanchor="center", x=0.5),
        xaxis=dict(range=[-0.45, 1.55], showgrid=False, zeroline=False, showticklabels=False),
        yaxis=dict(range=[-0.1, 1.1], showgrid=False, zeroline=False, showticklabels=False),
    )
    return fig


def build_event_timeline_figure(sim_state: SimulationState) -> go.Figure:
    """Chronological risk trajectory chart showing <30 / 30-60 / >60 enforcement bands."""
    recent = sim_state.events[-60:]
    xs = [f"#{i + 1} ({e.event_id[-4:]})" for i, e in enumerate(recent)]
    ys = [e.risk_score for e in recent]
    pt_colors = [RISK_COLORS.get(e.risk_level.value, "#38BDF8") for e in recent]
    hover = [
        f"{e.event_id} · {e.actor_name}<br>Action: {e.action.value} -> {e.asset_id}<br>Risk: {e.risk_score}/100 ({e.decision.value})"
        for e in recent
    ]

    fig = go.Figure()
    fig.add_hrect(y0=60, y1=105, fillcolor="rgba(239,68,68,0.08)", line_width=0)
    fig.add_hrect(y0=30, y1=60, fillcolor="rgba(245,158,11,0.06)", line_width=0)
    fig.add_hrect(y0=0, y1=30, fillcolor="rgba(16,185,129,0.06)", line_width=0)
    fig.add_hline(y=60, line_dash="dash", line_color="#EF4444", opacity=0.7)
    fig.add_hline(y=30, line_dash="dash", line_color="#F59E0B", opacity=0.7)
    fig.add_trace(
        go.Scatter(
            x=xs,
            y=ys,
            mode="lines+markers",
            line=dict(color="#60A5FA", width=2),
            marker=dict(size=8, color=pt_colors, line=dict(color="#0B1120", width=1)),
            hovertext=hover,
            hoverinfo="text",
            name="Risk Score",
        )
    )
    fig.update_layout(
        paper_bgcolor="rgba(0,0,0,0)",
        plot_bgcolor="#0B1120",
        height=255,
        margin=dict(l=15, r=15, t=15, b=15),
        font=dict(color="#94A3B8", size=11),
        yaxis=dict(range=[0, 105], title="Risk Score", gridcolor="#1E293B"),
        xaxis=dict(showgrid=False, title="Recent Telemetry Sequence"),
        showlegend=False,
    )
    return fig
