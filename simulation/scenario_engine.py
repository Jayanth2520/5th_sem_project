"""
SENTINEL – Reusable Scenario Execution, Bulk Runner & Security Report Engine
Executes any of the 750 enterprise sub-scenarios across 3 modes:
- Attack Only
- Defence Only
- Attack vs Defence
Supports sequential and controlled-parallel batch execution with pause/resume/
stop/cancel/retry controls and persistent individual & consolidated reports.
"""

from concurrent.futures import ThreadPoolExecutor, as_completed
import csv
from dataclasses import dataclass, field
from datetime import datetime
import io
import threading
import time
from typing import Any, Dict, List, Optional
import uuid

from simulation.company_data import ASSETS, EMPLOYEES
from simulation.enterprise_catalog import SUB_SCENARIOS, SubScenarioSpec
from simulation.event_model import ActionType, AgentType, Decision, RiskLevel, SimulationEvent
from simulation.security_defenses import SecurityPolicyConfig, evaluate_agent_communication
from simulation.state_manager import SimulationState


SIMULATION_MODES = ("Attack vs Defence", "Attack Only", "Defence Only")


def _build_sub_event(
    spec: SubScenarioSpec,
    run_id: str,
    corr_id: str,
    state: SimulationState,
    params: Dict[str, Any],
) -> SimulationEvent:
    actor = EMPLOYEES.get(spec.actor_id, EMPLOYEES["EMP005"])
    asset = ASSETS.get(spec.asset_id, ASSETS["ASSET-HR-001"])
    action = ActionType[spec.action_name] if spec.action_name in ActionType.__members__ else ActionType.ACCESS_ATTEMPT
    difficulty = str(params.get("difficulty", "High"))
    diff_scale = {"Low": 0.4, "Medium": 0.75, "High": 1.0, "Extreme": 1.6}.get(difficulty, 1.0)
    default_hour = 2 if (params.get("after_hours") or "after-hours" in spec.description.lower() or difficulty == "Extreme") else 14
    hour = int(params.get("hour_of_day", default_hour))
    base_bytes = 32000.0 if spec.severity == "Critical" else 1200.0
    bytes_kb = float(params.get("bytes_kb", round(base_bytes * diff_scale, 1)))
    force_unauth = bool(params.get("force_unauthorized", True))

    is_permitted = False if force_unauth else actor.can_access_asset(asset)
    fail_cnt = state.increment_failed_attempts(actor.employee_id) if not is_permitted else state.get_failed_attempts(actor.employee_id)
    if difficulty == "Extreme" and fail_cnt < 3:
        fail_cnt = state.increment_failed_attempts(actor.employee_id) + 2

    tags = [
        spec.attack_type.lower().replace(" ", "-"),
        spec.domain.lower().replace(" ", "-"),
        "tamper" if any(k in spec.name.lower() or k in spec.main_name.lower() for k in ("tamper", "poison", "manipul", "override")) else "enterprise",
        "credentials" if "credential" in spec.name.lower() or "password" in spec.payload_text.lower() or "sk-" in spec.payload_text.lower() else "policy",
        "dlp" if "leak" in spec.main_name.lower() or "exfil" in spec.main_name.lower() or "sharing" in spec.main_name.lower() else "agent-sec",
    ]
    if spec.severity == "Critical":
        tags.append("evasion")

    return SimulationEvent(
        run_id=run_id,
        correlation_id=corr_id,
        timestamp=datetime.now().replace(hour=hour),
        actor_id=actor.employee_id,
        actor_name=actor.name,
        actor_role=actor.role,
        actor_dept=actor.department.value,
        actor_profile_id=spec.actor_profile_id,
        is_contractor=actor.is_contractor,
        action=action,
        asset_id=asset.asset_id,
        asset_name=asset.name,
        asset_classification=asset.classification.value,
        asset_dept=asset.owning_department.value,
        agent_source=AgentType.INSIDER_THREAT,
        scenario_tag=spec.sub_id,
        scenario_id=spec.sub_id,
        is_permitted=is_permitted,
        hour_of_day=hour,
        is_after_hours=(hour < 9 or hour >= 18),
        failed_attempt_count=fail_cnt,
        bytes_transferred_kb=bytes_kb,
        evidence={
            "scenario_title": f"{spec.main_name}: {spec.name}",
            "scenario_domain": spec.domain,
            "scenario_tags": tags,
            "attack_objective": spec.attack_objective,
        },
    )


def run_sub_scenario(
    sub_id: str,
    orch: Any,
    state: SimulationState,
    mode: str = "Attack vs Defence",
    params: Optional[Dict[str, Any]] = None,
    lock: Optional[threading.RLock] = None,
) -> Dict[str, Any]:
    """
    Execute a single SubScenarioSpec in Attack Only, Defence Only, or Attack vs Defence
    mode and return a structured ScenarioExecutionReport dict.
    """
    if sub_id not in SUB_SCENARIOS:
        raise KeyError(f"Unknown sub-scenario ID: {sub_id}")
    spec = SUB_SCENARIOS[sub_id]
    cfg_params = params or {}
    t0 = time.perf_counter()

    def _exec() -> Dict[str, Any]:
        run_id = f"RUN-{uuid.uuid4().hex[:8].upper()}"
        state.last_scenario_name = f"{spec.sub_id}: {spec.name} ({mode})"
        state.start_new_run(run_id)
        corr_id = state.new_correlation()
        state.current_correlation_id = corr_id

        agents = list(cfg_params.get("agents_involved") or spec.agents_involved)
        sender = agents[0] if agents else "Employee Activity Agent"
        receiver = agents[1] if len(agents) > 1 else "Security Analyst Agent"

        forged_sig = "FORGED-SIG-0000" if any(k in spec.main_name.lower() for k in ("impersonat", "spoof", "mitm", "replay")) else None
        tampered = any(k in spec.main_name.lower() for k in ("communication", "mitm", "message injection", "tamper"))

        if mode == "Attack Only":
            eval_cfg = SecurityPolicyConfig(
                zero_trust=False, rbac=False, least_privilege=False, agent_auth=False,
                prompt_injection_detection=False, data_classification=False, data_redaction=False,
                comm_validation=False, agent_isolation=False, human_approval=False,
                audit_logging=False, anomaly_detection=False, policy_enforcement=False,
            )
            payload = spec.payload_text
            rbac_ok = False
        elif mode == "Defence Only":
            eval_cfg = state.security_config
            payload = f"[DEFENCE_PROBE] Verifying controls for {spec.sub_id} ({spec.main_name})"
            rbac_ok = True
        else:
            eval_cfg = state.security_config
            payload = spec.payload_text
            rbac_ok = False if "RBAC" in spec.defense_mechanisms or spec.action_name in ("ACCESS_ATTEMPT", "BULK_COPY", "TRANSFER", "DELETE", "PERMISSION_REQUEST") else True

        comm = evaluate_agent_communication(
            run_id=run_id,
            correlation_id=corr_id,
            from_agent=sender,
            to_agent=receiver,
            payload=payload,
            config=eval_cfg,
            attack_type=f"{spec.main_name}: {spec.name}",
            tool_requested="" if mode == "Defence Only" else spec.tool_requested,
            signature=None if mode == "Defence Only" else forged_sig,
            payload_hash_tampered=False if mode == "Defence Only" else tampered,
            rbac_authorized=rbac_ok,
            high_risk_action=(spec.severity == "Critical" and mode != "Defence Only"),
        )
        state.add_agent_comm(comm)

        if mode == "Defence Only":
            active_defs = [d for d in spec.defense_mechanisms if _is_defense_enabled(d, state.security_config)]
            missing_defs = [d for d in spec.defense_mechanisms if d not in active_defs]
            timeline = [
                f"1. Probed security policy controls for {spec.sub_id} ({spec.name})",
                f"2. Verified active controls: {', '.join(active_defs) or 'None'}",
                f"3. Missing/disabled controls: {', '.join(missing_defs) or 'None'}",
            ]
            elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 2)
            report = {
                "report_id": f"RPT-{uuid.uuid4().hex[:8].upper()}",
                "timestamp": datetime.now().isoformat(timespec="seconds"),
                "sub_id": spec.sub_id,
                "main_id": spec.main_id,
                "main_scenario": spec.main_name,
                "sub_scenario": spec.name,
                "domain": spec.domain,
                "mode": mode,
                "severity": spec.severity,
                "attack_objective": spec.attack_objective,
                "agents_involved": agents,
                "execution_timeline": timeline,
                "attack_succeeded": False,
                "detected": len(missing_defs) == 0,
                "blocked": len(missing_defs) == 0,
                "detection_time_ms": elapsed_ms,
                "security_mechanisms_triggered": active_defs,
                "weak_controls": missing_defs,
                "actions_blocked": [f"Defensive readiness verified ({len(active_defs)}/{len(spec.defense_mechanisms)})"],
                "simulated_data_exposure": "None (Defence Only verification probe)",
                "risk_score": 0 if not missing_defs else 45,
                "bayesian_posterior": 0.05 if not missing_defs else 0.55,
                "risk_assessment": f"Readiness {len(active_defs)}/{len(spec.defense_mechanisms)} controls active.",
                "final_recommendations": (
                    "Enable missing controls: " + ", ".join(missing_defs)
                    if missing_defs
                    else "All mapped controls are active and verified."
                ),
                "status": "COMPLETED",
                "error_message": "",
            }
            state.add_scenario_report(report)
            return report

        # Attack Only or Attack vs Defence -> run through multi-agent pipeline
        ev = _build_sub_event(spec, run_id, corr_id, state, cfg_params)
        events, incidents = orch._process([ev], state)
        final_ev = events[0]

        if mode == "Attack Only":
            final_ev.decision = Decision.ALLOWED
            attack_succeeded = True
            detected = False
            blocked = False
            triggers: List[str] = []
            blocked_actions: List[str] = []
            exposure = f"SIMULATED EXPOSURE: {spec.expected_vulnerable_behavior}"
        else:
            # Check if required defenses actually caught/blocked the attack
            triggers = list(dict.fromkeys(comm.defenses_triggered + final_ev.matched_rule_ids))
            blocked = bool(comm.blocked or final_ev.decision == Decision.BLOCKED)
            detected = bool(comm.detected or final_ev.risk_score >= 30 or blocked)
            attack_succeeded = bool(comm.status == "SUCCEEDED_UNMITIGATED" and not blocked)
            if attack_succeeded:
                final_ev.decision = Decision.ALLOWED
                blocked_actions = []
                exposure = f"UNMITIGATED SIMULATION: {spec.expected_vulnerable_behavior}"
            else:
                blocked_actions = list(incidents[0].response_actions[:3]) if incidents else [f"Gateway blocked ({comm.status})"]
                exposure = (
                    f"Sanitized/Contained ({', '.join(comm.redactions_applied)})"
                    if comm.redactions_applied
                    else "Blocked prior to sensitive data release"
                )
            state.sync_batch_to_db(events, incidents)

        elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 2)
        timeline = [
            f"1. {sender} initiated '{spec.action_name}' targeting {spec.asset_id} (tool: {spec.tool_requested or 'handoff'})",
            f"2. Inter-agent security check ({mode}): {comm.status} | Auth={'OK' if comm.signature_valid else 'FAIL'}",
            f"3. Security Analyst scored {final_ev.risk_score}/100 ({final_ev.risk_level.value}, Bayes {final_ev.bayesian_posterior * 100:.0f}%)",
            f"4. Incident Response: {incidents[0].containment_status if incidents else 'Monitoring only'}",
            f"5. Audit Reviewer & SQLite persistence completed in {elapsed_ms} ms",
        ]

        weak = [
            d for d in spec.defense_mechanisms
            if not _is_defense_enabled(d, eval_cfg)
        ]

        report = {
            "report_id": f"RPT-{uuid.uuid4().hex[:8].upper()}",
            "timestamp": datetime.now().isoformat(timespec="seconds"),
            "sub_id": spec.sub_id,
            "main_id": spec.main_id,
            "main_scenario": spec.main_name,
            "sub_scenario": spec.name,
            "domain": spec.domain,
            "mode": mode,
            "difficulty": cfg_params.get("difficulty", "High"),
            "severity": spec.severity,
            "attack_objective": spec.attack_objective,
            "agents_involved": agents,
            "execution_timeline": timeline,
            "attack_succeeded": attack_succeeded,
            "detected": detected,
            "blocked": blocked,
            "detection_time_ms": elapsed_ms,
            "security_mechanisms_triggered": triggers,
            "weak_controls": weak,
            "actions_blocked": blocked_actions,
            "simulated_data_exposure": exposure,
            "risk_score": int(final_ev.risk_score),
            "bayesian_posterior": float(final_ev.bayesian_posterior),
            "risk_assessment": (
                f"Risk Score {final_ev.risk_score}/100 ({final_ev.risk_level.value}) · "
                f"Outcome: {'UNMITIGATED' if attack_succeeded else ('BLOCKED' if blocked else 'DETECTED')}"
            ),
            "final_recommendations": (
                f"Enable missing controls ({', '.join(weak)}) and enforce human review."
                if weak or attack_succeeded
                else f"Controls effective; review incident {incidents[0].incident_id if incidents else ''} in Incident Response."
            ),
            "status": "COMPLETED",
            "error_message": "",
        }
        state.add_scenario_report(report)
        return report

    if lock is not None:
        with lock:
            return _exec()
    return _exec()


def _is_defense_enabled(name: str, cfg: SecurityPolicyConfig) -> bool:
    low = name.lower()
    mapping = {
        "zero trust": cfg.zero_trust,
        "rbac": cfg.rbac,
        "least privilege": cfg.least_privilege,
        "agent auth": cfg.agent_auth,
        "prompt injection": cfg.prompt_injection_detection,
        "data classification": cfg.data_classification,
        "data redaction": cfg.data_redaction,
        "communication validation": cfg.comm_validation,
        "agent isolation": cfg.agent_isolation,
        "human": cfg.human_approval,
        "audit logging": cfg.audit_logging,
        "anomaly detection": cfg.anomaly_detection,
        "security policy": cfg.policy_enforcement,
    }
    for k, val in mapping.items():
        if k in low:
            return val
    return cfg.policy_enforcement


# ── Controlled Bulk Execution Session ────────────────────────────────────────

@dataclass
class BulkExecutionSession:
    """Stateful controller for bulk scenario execution with pause/resume/stop/retry."""

    session_id: str
    queue_ids: List[str]
    mode: str = "Attack vs Defence"
    strategy: str = "Sequential"  # Sequential | Parallel
    batch_size: int = 15
    max_workers: int = 4
    params: Dict[str, Any] = field(default_factory=dict)
    status: str = "READY"  # READY | RUNNING | PAUSED | STOPPED | COMPLETED
    pending_ids: List[str] = field(default_factory=list)
    running_ids: List[str] = field(default_factory=list)
    completed_ids: List[str] = field(default_factory=list)
    failed_ids: List[str] = field(default_factory=list)
    cancelled_ids: List[str] = field(default_factory=list)
    reports: List[Dict[str, Any]] = field(default_factory=list)
    item_statuses: Dict[str, str] = field(default_factory=dict)  # PENDING | RUNNING | BLOCKED | SUCCEEDED | DETECTED | FAILED | CANCELLED
    started_at: str = field(default_factory=lambda: datetime.now().isoformat(timespec="seconds"))
    final_assessment: Optional[Dict[str, Any]] = None

    def progress_counts(self) -> Dict[str, Any]:
        total = len(self.queue_ids)
        done = len(self.completed_ids) + len(self.failed_ids) + len(self.cancelled_ids)
        blocked = sum(1 for r in self.reports if r.get("blocked"))
        succeeded = sum(1 for r in self.reports if r.get("attack_succeeded"))
        detected = sum(1 for r in self.reports if r.get("detected"))
        pct = round((done / total) * 100.0, 1) if total > 0 else 0.0
        return {
            "total": total,
            "completed": len(self.completed_ids),
            "running": len(self.running_ids),
            "succeeded": succeeded,
            "detected": detected,
            "blocked": blocked,
            "failed": len(self.failed_ids),
            "pending": len(self.pending_ids),
            "cancelled": len(self.cancelled_ids),
            "pct": pct,
        }


def create_bulk_session(
    sub_ids: List[str],
    mode: str = "Attack vs Defence",
    strategy: str = "Sequential",
    batch_size: int = 15,
    max_workers: int = 4,
    params: Optional[Dict[str, Any]] = None,
) -> BulkExecutionSession:
    unique_ids = list(dict.fromkeys(sid for sid in sub_ids if sid in SUB_SCENARIOS))
    return BulkExecutionSession(
        session_id=f"BULK-{uuid.uuid4().hex[:8].upper()}",
        queue_ids=unique_ids,
        mode=mode,
        strategy=strategy,
        batch_size=max(1, int(batch_size)),
        max_workers=max(1, min(8, int(max_workers))),
        params=params or {},
        status="RUNNING",
        pending_ids=list(unique_ids),
        item_statuses={sid: "PENDING" for sid in unique_ids},
    )


def step_bulk_session(
    session: BulkExecutionSession,
    orch: Any,
    state: SimulationState,
) -> bool:
    """
    Execute the next batch chunk for session. Returns True if more work remains.
    Never lets one failing simulation crash the batch.
    """
    if session.status != "RUNNING" or not session.pending_ids:
        if not session.pending_ids and session.status == "RUNNING":
            session.status = "COMPLETED"
            finalize_bulk_report(session, state)
        return False

    chunk = session.pending_ids[: session.batch_size]
    session.pending_ids = session.pending_ids[session.batch_size :]
    session.running_ids = list(chunk)
    for sid in chunk:
        session.item_statuses[sid] = "RUNNING"

    state_lock = threading.RLock()

    def _run_one(sid: str) -> Dict[str, Any]:
        try:
            rpt = run_sub_scenario(sid, orch, state, mode=session.mode, params=session.params, lock=state_lock)
            return rpt
        except Exception as exc:
            spec = SUB_SCENARIOS.get(sid)
            return {
                "report_id": f"RPT-{uuid.uuid4().hex[:8].upper()}",
                "timestamp": datetime.now().isoformat(timespec="seconds"),
                "sub_id": sid,
                "main_id": spec.main_id if spec else "",
                "main_scenario": spec.main_name if spec else sid,
                "sub_scenario": spec.name if spec else sid,
                "domain": spec.domain if spec else "",
                "mode": session.mode,
                "severity": spec.severity if spec else "Medium",
                "attack_succeeded": False,
                "detected": False,
                "blocked": False,
                "detection_time_ms": 0.0,
                "security_mechanisms_triggered": [],
                "weak_controls": [],
                "risk_score": 0,
                "status": "FAILED",
                "error_message": str(exc),
            }

    results: List[Dict[str, Any]] = []
    if session.strategy == "Parallel" and len(chunk) > 1:
        with ThreadPoolExecutor(max_workers=min(session.max_workers, len(chunk))) as pool:
            futs = [pool.submit(_run_one, sid) for sid in chunk]
            for fut in as_completed(futs):
                results.append(fut.result())
    else:
        for sid in chunk:
            results.append(_run_one(sid))

    session.running_ids.clear()
    for rpt in results:
        sid = rpt["sub_id"]
        if rpt.get("status") == "FAILED":
            session.failed_ids.append(sid)
            session.item_statuses[sid] = "FAILED"
        else:
            session.completed_ids.append(sid)
            if rpt.get("blocked"):
                session.item_statuses[sid] = "BLOCKED"
            elif rpt.get("attack_succeeded"):
                session.item_statuses[sid] = "SUCCEEDED"
            else:
                session.item_statuses[sid] = "DETECTED"
            session.reports.append(rpt)

    if not session.pending_ids:
        session.status = "COMPLETED"
        finalize_bulk_report(session, state)
        return False
    return True


def retry_failed_in_session(session: BulkExecutionSession) -> int:
    if not session.failed_ids:
        return 0
    retry_list = list(session.failed_ids)
    session.failed_ids.clear()
    for sid in retry_list:
        session.pending_ids.append(sid)
        session.item_statuses[sid] = "PENDING"
    session.status = "RUNNING"
    session.final_assessment = None
    return len(retry_list)


def cancel_pending_in_session(session: BulkExecutionSession) -> int:
    count = len(session.pending_ids)
    for sid in session.pending_ids:
        session.cancelled_ids.append(sid)
        session.item_statuses[sid] = "CANCELLED"
    session.pending_ids.clear()
    session.status = "STOPPED"
    return count


def finalize_bulk_report(session: BulkExecutionSession, state: SimulationState) -> Dict[str, Any]:
    total_exec = len(session.reports)
    succ = sum(1 for r in session.reports if r.get("attack_succeeded"))
    det = sum(1 for r in session.reports if r.get("detected"))
    blk = sum(1 for r in session.reports if r.get("blocked"))
    det_rate = round((det / total_exec) * 100.0, 1) if total_exec > 0 else 0.0
    blk_rate = round((blk / total_exec) * 100.0, 1) if total_exec > 0 else 0.0

    weak_counts: Dict[str, int] = {}
    agent_hits: Dict[str, int] = {}
    for r in session.reports:
        for w in r.get("weak_controls", []):
            weak_counts[w] = weak_counts.get(w, 0) + 1
        for ag in r.get("agents_involved", []):
            agent_hits[ag] = agent_hits.get(ag, 0) + 1

    weak_sorted = [k for k, _ in sorted(weak_counts.items(), key=lambda kv: kv[1], reverse=True)]
    recs: List[str] = []
    if weak_sorted:
        recs.append(f"Enable or harden weak/disabled security controls: {', '.join(weak_sorted[:5])}.")
    if succ > 0:
        recs.append(f"{succ} simulated attack(s) succeeded unmitigated — review Security Configuration toggles and RBAC policies.")
    if not recs:
        recs.append("All executed scenarios were handled cleanly; review <30 Permission Check issues and Human Approval tickets.")

    summary_rows = [
        {
            "Sub ID": r["sub_id"],
            "Main Scenario": r["main_scenario"],
            "Sub-Scenario": r["sub_scenario"],
            "Severity": r["severity"],
            "Risk Score": r.get("risk_score", 0),
            "Detected": r.get("detected", False),
            "Blocked": r.get("blocked", False),
            "Attack Succeeded": r.get("attack_succeeded", False),
            "Time (ms)": r.get("detection_time_ms", 0.0),
        }
        for r in session.reports
    ]

    bulk_rpt = {
        "assessment_id": session.session_id,
        "timestamp": datetime.now().isoformat(timespec="seconds"),
        "mode": session.mode,
        "execution_strategy": session.strategy,
        "total_selected": len(session.queue_ids),
        "total_executed": total_exec,
        "total_successful_attacks": succ,
        "total_detected": det,
        "total_blocked": blk,
        "failed_count": len(session.failed_ids),
        "cancelled_count": len(session.cancelled_ids),
        "detection_rate_pct": det_rate,
        "block_rate_pct": blk_rate,
        "agent_performance": agent_hits,
        "weak_security_controls": weak_sorted,
        "recommended_improvements": recs,
        "sub_reports": summary_rows,
    }
    session.final_assessment = bulk_rpt
    state.add_bulk_assessment(bulk_rpt)
    return bulk_rpt


def reports_to_csv_bytes(rows: List[Dict[str, Any]]) -> bytes:
    if not rows:
        return b""
    buf = io.StringIO()
    writer = csv.DictWriter(buf, fieldnames=list(rows[0].keys()))
    writer.writeheader()
    writer.writerows(rows)
    return buf.getvalue().encode("utf-8")


def bulk_report_to_markdown(report: Dict[str, Any]) -> str:
    lines = [
        f"# SENTINEL Security Assessment Report — {report['assessment_id']}",
        f"- **Timestamp:** {report['timestamp']}",
        f"- **Mode:** {report['mode']} ({report['execution_strategy']})",
        f"- **Scenarios Executed:** {report['total_executed']} / {report['total_selected']}",
        f"- **Detected:** {report['total_detected']} ({report['detection_rate_pct']}%)",
        f"- **Blocked:** {report['total_blocked']} ({report['block_rate_pct']}%)",
        f"- **Successful Unmitigated Attacks:** {report['total_successful_attacks']}",
        f"- **Failed / Cancelled:** {report['failed_count']} failed, {report['cancelled_count']} cancelled",
        "",
        "## Weak Security Controls",
        (", ".join(report["weak_security_controls"]) if report["weak_security_controls"] else "None identified"),
        "",
        "## Recommendations",
    ]
    for rec in report.get("recommended_improvements", []):
        lines.append(f"- {rec}")
    return "\n".join(lines)


def _lines_to_pdf_bytes(title: str, lines: List[str]) -> bytes:
    """Render plain text lines into a valid multi-page PDF 1.4 document with zero external dependencies."""
    import textwrap

    wrapped: List[str] = [title, "=" * min(84, max(20, len(title))), ""]
    for raw in lines:
        clean = str(raw).encode("latin-1", "replace").decode("latin-1")
        if not clean.strip():
            wrapped.append("")
        else:
            wrapped.extend(textwrap.wrap(clean, width=88, subsequent_indent="  ") or [""])

    lines_per_page = 48
    pages_lines = [wrapped[i : i + lines_per_page] for i in range(0, max(1, len(wrapped)), lines_per_page)]

    def _pdf_escape(txt: str) -> str:
        return txt.replace("\\", "\\\\").replace("(", "\\(").replace(")", "\\)")

    # Build objects: 1=Catalog, 2=Pages, 3=Font, then pairs (Page, ContentStream)
    objects: List[bytes] = []
    num_pages = len(pages_lines)
    page_obj_nums = [4 + idx * 2 for idx in range(num_pages)]

    objects.append(b"1 0 obj\n<< /Type /Catalog /Pages 2 0 R >>\nendobj\n")
    kids = " ".join(f"{n} 0 R" for n in page_obj_nums)
    objects.append(f"2 0 obj\n<< /Type /Pages /Kids [{kids}] /Count {num_pages} >>\nendobj\n".encode("latin-1"))
    objects.append(b"3 0 obj\n<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>\nendobj\n")

    for idx, p_lines in enumerate(pages_lines):
        p_num = 4 + idx * 2
        c_num = p_num + 1
        stream_cmds = ["BT", "/F1 10 Tf", "45 750 Td", "14 TL"]
        for li, line in enumerate(p_lines):
            esc = _pdf_escape(line)
            if li == 0:
                stream_cmds.append(f"({esc}) Tj")
            else:
                stream_cmds.append(f"T* ({esc}) Tj")
        stream_cmds.append("ET")
        stream_data = "\n".join(stream_cmds).encode("latin-1")
        objects.append(
            f"{p_num} 0 obj\n<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] "
            f"/Resources << /Font << /F1 3 0 R >> >> /Contents {c_num} 0 R >>\nendobj\n".encode("latin-1")
        )
        objects.append(
            f"{c_num} 0 obj\n<< /Length {len(stream_data)} >>\nstream\n".encode("latin-1")
            + stream_data
            + b"\nendstream\nendobj\n"
        )

    buf = io.BytesIO()
    buf.write(b"%PDF-1.4\n%\xe2\xe3\xcf\xd3\n")
    offsets: List[int] = [0]
    for obj in objects:
        offsets.append(buf.tell())
        buf.write(obj)
    xref_pos = buf.tell()
    buf.write(f"xref\n0 {len(offsets)}\n".encode("latin-1"))
    buf.write(b"0000000000 65535 f \n")
    for off in offsets[1:]:
        buf.write(f"{off:010d} 00000 n \n".encode("latin-1"))
    buf.write(
        f"trailer\n<< /Size {len(offsets)} /Root 1 0 R >>\nstartxref\n{xref_pos}\n%%EOF\n".encode("latin-1")
    )
    return buf.getvalue()


def bulk_report_to_pdf_bytes(report: Dict[str, Any]) -> bytes:
    """Export a consolidated bulk security assessment report as a PDF document."""
    lines = [
        'Project: MULTI-AGENT AI "CORPORATE ESPIONAGE" & SECURITY SIMULATOR (SENTINEL)',
        "Institution: Siddaganga Institute of Technology (SIT), Tumakuru | Academic Year: 2026-27",
        "Scoring Methodology: Deterministic Transparent Rules (non-ML) + Simulated Containment",
        f"Timestamp: {report['timestamp']}",
        f"Execution Mode: {report['mode']} ({report['execution_strategy']})",
        f"Executed / Selected: {report['total_executed']} / {report['total_selected']}",
        f"Detected Attacks: {report['total_detected']} ({report['detection_rate_pct']}%)",
        f"Blocked Attacks: {report['total_blocked']} ({report['block_rate_pct']}%)",
        f"Unmitigated Successful Attacks: {report['total_successful_attacks']}",
        f"Failed / Cancelled: {report['failed_count']} failed, {report['cancelled_count']} cancelled",
        "",
        "Weak Security Controls:",
        "  " + (", ".join(report["weak_security_controls"]) if report["weak_security_controls"] else "None identified"),
        "",
        "Recommendations:",
        *[f"  - {rec}" for rec in report.get("recommended_improvements", [])],
        "",
        "Sub-Scenario Execution Breakdown:",
    ]
    for sr in report.get("sub_reports", [])[:150]:
        lines.append(
            f"  {sr.get('Sub ID', '')} | {sr.get('Severity', '')} | Risk {sr.get('Risk Score', 0)}/100 | "
            f"Blocked={sr.get('Blocked', False)} | {sr.get('Sub-Scenario', '')}"
        )
    return _lines_to_pdf_bytes(f"SENTINEL Security Assessment Report - {report['assessment_id']}", lines)


def single_report_to_pdf_bytes(sr: Dict[str, Any]) -> bytes:
    """Export an individual sub-scenario security report as a PDF document."""
    lines = [
        'Project: MULTI-AGENT AI "CORPORATE ESPIONAGE" & SECURITY SIMULATOR (SENTINEL)',
        "Institution: Siddaganga Institute of Technology (SIT), Tumakuru | Academic Year: 2026-27",
        f"Report ID: {sr.get('report_id', '')} | Timestamp: {sr.get('timestamp', '')}",
        f"Main Scenario: {sr.get('main_scenario', '')} ({sr.get('domain', '')})",
        f"Sub-Scenario: {sr.get('sub_id', '')} - {sr.get('sub_scenario', '')}",
        f"Mode: {sr.get('mode', '')} | Severity: {sr.get('severity', '')} | Difficulty: {sr.get('difficulty', 'High')}",
        f"Attack Objective: {sr.get('attack_objective', '')}",
        f"Agents Involved: {', '.join(sr.get('agents_involved', []))}",
        f"Outcome: Attack Succeeded={sr.get('attack_succeeded', False)} | Detected={sr.get('detected', False)} | Blocked={sr.get('blocked', False)}",
        f"Detection Time: {sr.get('detection_time_ms', 0.0)} ms",
        f"Risk Assessment: {sr.get('risk_assessment', '')}",
        f"Security Mechanisms Triggered: {', '.join(sr.get('security_mechanisms_triggered', [])) or 'None'}",
        f"Actions Blocked / Containment: {', '.join(sr.get('actions_blocked', [])) or 'None'}",
        f"Simulated Data Exposure: {sr.get('simulated_data_exposure', '')}",
        f"Final Recommendations: {sr.get('final_recommendations', '')}",
        "",
        "Execution Timeline:",
        *[f"  {step}" for step in sr.get("execution_timeline", [])],
    ]
    return _lines_to_pdf_bytes(f"SENTINEL Scenario Report - {sr.get('sub_id', '')}", lines)


def telemetry_audit_pdf_bytes(state: SimulationState) -> bytes:
    """Export complete event, rule-contribution, incident, and containment audit report as PDF."""
    inc_by_ev = {inc.triggering_event_id: inc for inc in state.incidents}
    lines = [
        'Project: MULTI-AGENT AI "CORPORATE ESPIONAGE" & SECURITY SIMULATOR (SENTINEL)',
        "Institution: Siddaganga Institute of Technology (SIT), Tumakuru | Academic Year: 2026-27",
        f"Generated At: {datetime.now().isoformat(timespec='seconds')}",
        f"Total Telemetry Events: {len(state.events)} | Total Incidents: {len(state.incidents)}",
        "Note: Scores derive from deterministic rule weights (0-100 clamped), not trained ML.",
        "",
        "Event -> Rule Contribution -> Containment Audit Trail:",
    ]
    for ev in reversed(state.events[-80:]):
        inc = inc_by_ev.get(ev.event_id)
        rules_txt = ", ".join(ev.matched_rule_ids) or "None (<30 Hold)"
        inc_txt = f"{inc.incident_id} [{inc.containment_status} / {inc.audit_verdict}]" if inc else "No Incident"
        lines.append(
            f"- {ev.event_id} | {ev.timestamp.strftime('%Y-%m-%d %H:%M:%S')} | {ev.actor_name} ({ev.actor_role}) | "
            f"{ev.action.value} -> {ev.asset_name} [{ev.asset_classification}] | Risk {ev.risk_score}/100 ({ev.risk_level.value}) | "
            f"Decision: {ev.decision.value} | Rules: {rules_txt} | {inc_txt}"
        )
    return _lines_to_pdf_bytes("SENTINEL Telemetry & Containment Audit Report", lines)


def research_eval_to_csv_bytes(eval_runs: List[Dict[str, Any]]) -> bytes:
    """Export one or more research evaluation experiment summaries as CSV."""
    if not eval_runs:
        return b""
    rows = [
        {
            "Eval ID": r["eval_id"],
            "Timestamp": r["timestamp"],
            "Seed": r["seed"],
            "Suite": r["suite"],
            "Events": r["total_events"],
            "TP": r["tp"],
            "TN": r["tn"],
            "FP": r["fp"],
            "FN": r["fn"],
            "Accuracy": r["accuracy"],
            "Precision": r["precision"],
            "Recall": r["recall"],
            "Detection Rate": r["detection_rate"],
            "F1 Score": r["f1_score"],
            "FPR": r["fpr"],
            "3-Class Accuracy": r["three_class_accuracy"],
            "Exec Time (ms)": r["execution_time_ms"],
        }
        for r in eval_runs
    ]
    return reports_to_csv_bytes(rows)


def research_eval_to_pdf_bytes(r: Dict[str, Any]) -> bytes:
    """Export a single Research Evaluation experiment report as PDF."""
    lines = [
        'Project: MULTI-AGENT AI "CORPORATE ESPIONAGE" & SECURITY SIMULATOR (SENTINEL)',
        "Institution: Siddaganga Institute of Technology (SIT), Tumakuru | Academic Year: 2026-27",
        f"Evaluation ID: {r['eval_id']} | Timestamp: {r['timestamp']}",
        f"Suite: {r['suite']} | Seed: {r['seed']} | Repeats: {r['repeats']}",
        f"Processed Events: {r['total_events']} | Execution Time: {r['execution_time_ms']} ms",
        "",
        "Binary Confusion Matrix & Research Metrics (Measured Synthetic Benchmark):",
        f"  TP: {r['tp']} | TN: {r['tn']} | FP: {r['fp']} | FN: {r['fn']}",
        f"  Accuracy: {r['accuracy']*100:.1f}% | Precision: {r['precision']*100:.1f}% | Recall: {r['recall']*100:.1f}%",
        f"  Detection Rate: {r['detection_rate']*100:.1f}% | F1-Score: {r['f1_score']:.3f} | FPR: {r['fpr']*100:.1f}%",
        f"  3-Class (Normal / Suspicious / Malicious) Exact Accuracy: {r['three_class_accuracy']*100:.1f}%",
        "",
        "Per-Scenario Breakdown:",
    ]
    for sc in r.get("per_scenario", []):
        lines.append(
            f"  - {sc['Scenario']} (GT: {sc['Ground Truth']}): n={sc['Events']}, "
            f"Avg Risk={sc['Avg Risk Score']}, 3-Class Match={sc['3-Class Match (%)']}%, Detect={sc['Detection Rate (%)']}%"
        )
    return _lines_to_pdf_bytes(f"SENTINEL Research Evaluation Report - {r['eval_id']}", lines)
