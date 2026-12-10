"""
SENTINEL – Simulation Audit & Research Evaluation Engine
Evaluates detection performance on labelled synthetic benchmark events.
Calculates authentic TP, TN, FP, FN, Accuracy, Precision, Recall, F1-Score,
False-Positive Rate, Detection Rate, and 3-class confusion matrices
(Normal / Suspicious / Malicious) with reproducible random seeds.

NOTE: All metrics reflect measured performance against deterministic
benchmark scenarios and are never fabricated or hardcoded.
"""

from dataclasses import dataclass, field
from datetime import datetime
import random
import time
from typing import Any, Dict, List, Optional

from simulation.event_model import Decision, Incident, RiskLevel, SimulationEvent


THREE_CLASSES = ("Normal", "Suspicious", "Malicious")


@dataclass
class SimulationMetrics:
    total_events: int = 0
    true_positives: int = 0      # Suspicious/Malicious correctly detected
    true_negatives: int = 0      # Normal events not misclassified as High/Critical threat
    false_positives: int = 0     # Normal events incorrectly flagged High/Critical
    false_negatives: int = 0     # Threat events missed (Low risk)
    accuracy: float = 0.0
    precision: float = 0.0
    recall: float = 0.0
    f1_score: float = 0.0
    false_positive_rate: float = 0.0
    detection_rate: float = 0.0
    sufficient_ground_truth: bool = False
    audit_verdicts: Dict[str, int] = field(default_factory=dict)

    def summary_str(self) -> str:
        return (
            f"Events: {self.total_events} | TP: {self.true_positives} | FP: {self.false_positives} | "
            f"Acc: {self.accuracy*100:.1f}% | Precision: {self.precision*100:.1f}% | "
            f"Recall: {self.recall*100:.1f}% | F1: {self.f1_score:.3f}"
        )

    def to_dict(self) -> dict:
        return {
            "Total Events Evaluated": self.total_events,
            "True Positives (TP)": self.true_positives,
            "True Negatives (TN)": self.true_negatives,
            "False Positives (FP)": self.false_positives,
            "False Negatives (FN)": self.false_negatives,
            "Accuracy": f"{self.accuracy * 100:.1f}%",
            "Simulation Precision": f"{self.precision * 100:.1f}%",
            "Simulation Recall (Sensitivity)": f"{self.recall * 100:.1f}%",
            "Detection Rate": f"{self.detection_rate * 100:.1f}%",
            "Simulation F1-Score": f"{self.f1_score:.3f}",
            "Simulation False Positive Rate": f"{self.false_positive_rate * 100:.1f}%",
            "Audit Verdict Counts": self.audit_verdicts,
        }


def classify_ground_truth_label(event: SimulationEvent) -> str:
    """Derive 3-class ground-truth label ('Normal', 'Suspicious', 'Malicious') from scenario profile."""
    prof = event.actor_profile_id
    if prof in ("PROF-LEG-01", "PROF-BEN-01") and event.is_permitted:
        return "Normal"
    if prof == "PROF-NEG-01" or event.scenario_tag in ("after_hours",):
        return "Suspicious"
    if prof in ("PROF-MAL-01", "PROF-EXT-01", "PROF-ESP-01") or not event.is_permitted:
        return "Malicious"
    return "Suspicious"


def classify_predicted_label(event: SimulationEvent) -> str:
    """Map deterministic risk score / level into predicted class ('Normal', 'Suspicious', 'Malicious')."""
    if event.risk_score > 60 or event.risk_level in (RiskLevel.HIGH, RiskLevel.CRITICAL):
        return "Malicious"
    if event.risk_score >= 30 or event.risk_level == RiskLevel.MEDIUM or event.decision == Decision.FLAGGED:
        return "Suspicious"
    return "Normal"


def compute_simulation_metrics(
    events: List[SimulationEvent],
    incidents: Optional[List[Incident]] = None,
) -> SimulationMetrics:
    """
    Compute binary confusion matrix & research metrics across simulated events:
    - Ground Truth Positive: event label in ('Suspicious', 'Malicious')
    - Ground Truth Negative: event label == 'Normal'
    - Predicted Positive: High/Critical risk OR Flagged (30-60) OR >60 Blocked
      (note: <30 Zero-Trust Hold raises a permission confirmation issue without mislabeling Low-risk events as Critical threats)
    """
    if incidents is None:
        incidents = []
    tp = tn = fp = fn = 0
    verdicts: Dict[str, int] = {}

    for event in events:
        gt_label = classify_ground_truth_label(event)
        is_ground_truth_threat = gt_label in ("Suspicious", "Malicious")
        is_predicted_threat = (
            event.risk_score >= 30
            or event.risk_level in (RiskLevel.MEDIUM, RiskLevel.HIGH, RiskLevel.CRITICAL)
            or event.decision == Decision.FLAGGED
        )

        if is_ground_truth_threat and is_predicted_threat:
            tp += 1
        elif not is_ground_truth_threat and not is_predicted_threat:
            tn += 1
        elif not is_ground_truth_threat and is_predicted_threat:
            fp += 1
        else:
            fn += 1

    for inc in incidents:
        verdicts[inc.audit_verdict] = verdicts.get(inc.audit_verdict, 0) + 1

    total = len(events)
    accuracy = ((tp + tn) / total) if total > 0 else 0.0
    precision = (tp / (tp + fp)) if (tp + fp) > 0 else (1.0 if tp == 0 and fp == 0 else 0.0)
    recall = (tp / (tp + fn)) if (tp + fn) > 0 else (1.0 if tp == 0 and fn == 0 else 0.0)
    f1 = (2 * precision * recall / (precision + recall)) if (precision + recall) > 0 else 0.0
    fpr = (fp / (fp + tn)) if (fp + tn) > 0 else 0.0
    sufficient = total > 0 and (tp + fn) > 0 and (tn + fp) > 0

    return SimulationMetrics(
        total_events=total,
        true_positives=tp,
        true_negatives=tn,
        false_positives=fp,
        false_negatives=fn,
        accuracy=round(accuracy, 4),
        precision=round(precision, 4),
        recall=round(recall, 4),
        f1_score=round(f1, 4),
        false_positive_rate=round(fpr, 4),
        detection_rate=round(recall, 4),
        sufficient_ground_truth=sufficient,
        audit_verdicts=verdicts,
    )


def compute_three_class_breakdown(events: List[SimulationEvent]) -> Dict[str, Any]:
    """Build 3-class confusion matrix (Normal / Suspicious / Malicious) and per-scenario stats."""
    matrix: Dict[str, Dict[str, int]] = {
        gt: {pred: 0 for pred in THREE_CLASSES}
        for gt in THREE_CLASSES
    }
    gt_counts = {c: 0 for c in THREE_CLASSES}
    pred_counts = {c: 0 for c in THREE_CLASSES}
    per_scn: Dict[str, Dict[str, Any]] = {}

    for ev in events:
        gt = classify_ground_truth_label(ev)
        pred = classify_predicted_label(ev)
        matrix[gt][pred] += 1
        gt_counts[gt] += 1
        pred_counts[pred] += 1

        sc_key = ev.scenario_tag or ev.scenario_id or "custom"
        rec = per_scn.setdefault(sc_key, {
            "Scenario": sc_key,
            "Ground Truth": gt,
            "Events": 0,
            "Exact Matches": 0,
            "Threat Detected": 0,
            "Total Risk": 0,
        })
        rec["Events"] += 1
        rec["Total Risk"] += ev.risk_score
        if gt == pred:
            rec["Exact Matches"] += 1
        if ev.risk_score >= 30:
            rec["Threat Detected"] += 1

    per_scenario_rows: List[Dict[str, Any]] = []
    for rec in per_scn.values():
        n = rec["Events"]
        per_scenario_rows.append({
            "Scenario": rec["Scenario"],
            "Ground Truth": rec["Ground Truth"],
            "Events": n,
            "Avg Risk Score": round(rec["Total Risk"] / n, 1) if n else 0.0,
            "3-Class Match (%)": round((rec["Exact Matches"] / n) * 100.0, 1) if n else 0.0,
            "Detection Rate (%)": round((rec["Threat Detected"] / n) * 100.0, 1) if n else 0.0,
        })

    exact_total = sum(matrix[c][c] for c in THREE_CLASSES)
    multi_acc = round((exact_total / len(events)), 4) if events else 0.0
    return {
        "labels": list(THREE_CLASSES),
        "matrix": matrix,
        "gt_counts": gt_counts,
        "pred_counts": pred_counts,
        "three_class_accuracy": multi_acc,
        "per_scenario": per_scenario_rows,
    }


def compute_threshold_sensitivity(
    events: List[SimulationEvent],
    score_threshold: int = 50,
    bayesian_threshold: float = 0.70,
    fusion_mode: str = "Either",
) -> SimulationMetrics:
    """
    Evaluate hypothetical detection performance under custom risk-score and
    Bayesian posterior thresholds without mutating simulation state.
    """
    tp = tn = fp = fn = 0
    for event in events:
        is_gt_threat = classify_ground_truth_label(event) in ("Suspicious", "Malicious")
        score_hit = event.risk_score >= score_threshold
        bayes_hit = event.bayesian_posterior >= bayesian_threshold
        if fusion_mode == "Rule Score Only":
            pred_threat = score_hit
        elif fusion_mode == "Bayesian Only":
            pred_threat = bayes_hit
        elif fusion_mode == "Both (Strict)":
            pred_threat = score_hit and bayes_hit
        else:
            pred_threat = score_hit or bayes_hit

        if is_gt_threat and pred_threat:
            tp += 1
        elif not is_gt_threat and not pred_threat:
            tn += 1
        elif not is_gt_threat and pred_threat:
            fp += 1
        else:
            fn += 1

    total = len(events)
    accuracy = ((tp + tn) / total) if total > 0 else 0.0
    precision = (tp / (tp + fp)) if (tp + fp) > 0 else (1.0 if tp == 0 and fp == 0 else 0.0)
    recall = (tp / (tp + fn)) if (tp + fn) > 0 else (1.0 if tp == 0 and fn == 0 else 0.0)
    f1 = (2 * precision * recall / (precision + recall)) if (precision + recall) > 0 else 0.0
    fpr = (fp / (fp + tn)) if (fp + tn) > 0 else 0.0
    return SimulationMetrics(
        total_events=total,
        true_positives=tp,
        true_negatives=tn,
        false_positives=fp,
        false_negatives=fn,
        accuracy=round(accuracy, 4),
        precision=round(precision, 4),
        recall=round(recall, 4),
        f1_score=round(f1, 4),
        false_positive_rate=round(fpr, 4),
        detection_rate=round(recall, 4),
        sufficient_ground_truth=(total > 0 and (tp + fn) > 0 and (tn + fp) > 0),
    )


def run_reproducible_evaluation(
    orch: Any,
    seed: int = 42,
    suite: str = "Core Academic Benchmark (7 + Misuse & Benign)",
    repeats: int = 1,
) -> Dict[str, Any]:
    """
    Run a deterministic, seed-controlled evaluation experiment in an isolated
    state so results are 100% reproducible across repeated runs.
    """
    from simulation.state_manager import SimulationState

    suite_scenarios = {
        "Core Academic Benchmark (7 + Misuse & Benign)": [
            ("normal", {"num_events": 6}),
            ("benign_exception", {}),
            ("negligent_policy_spill", {}),
            ("unauthorized_access", {}),
            ("repeated_failed", {"num_attempts": 5}),
            ("bulk_copy", {}),
            ("contractor_escalation", {}),
            ("exfiltration", {}),
            ("authorized_misuse", {}),
            ("multi_stage_chain", {}),
        ],
        "Authorized-Access Misuse Stress": [
            ("normal", {"num_events": 6}),
            ("benign_exception", {}),
            ("authorized_misuse", {}),
            ("negligent_policy_spill", {}),
            ("after_hours", {}),
        ],
        "Mixed Deterministic Benchmark": [
            ("normal", {"num_events": 8}),
            ("benign_exception", {}),
            ("negligent_policy_spill", {}),
            ("unauthorized_access", {}),
            ("authorized_misuse", {}),
            ("bulk_copy", {}),
            ("contractor_escalation", {}),
            ("exfiltration", {}),
            ("multi_stage_chain", {}),
        ],
    }.get(suite, [("normal", {"num_events": 6}), ("unauthorized_access", {}), ("authorized_misuse", {})])

    py_rng_state = random.getstate()
    random.seed(int(seed))
    t0 = time.perf_counter()
    eval_state = SimulationState()
    try:
        for _ in range(max(1, int(repeats))):
            for sc_key, kw in suite_scenarios:
                orch.run_scenario(sc_key, eval_state, **kw)
    finally:
        random.setstate(py_rng_state)

    elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 2)
    metrics = compute_simulation_metrics(eval_state.events, eval_state.incidents)
    three_cls = compute_three_class_breakdown(eval_state.events)

    return {
        "eval_id": f"EVAL-S{seed}-{len(eval_state.events)}",
        "timestamp": datetime.now().isoformat(timespec="seconds"),
        "seed": int(seed),
        "suite": suite,
        "repeats": int(repeats),
        "execution_time_ms": elapsed_ms,
        "total_events": metrics.total_events,
        "tp": metrics.true_positives,
        "tn": metrics.true_negatives,
        "fp": metrics.false_positives,
        "fn": metrics.false_negatives,
        "accuracy": metrics.accuracy,
        "precision": metrics.precision,
        "recall": metrics.recall,
        "detection_rate": metrics.detection_rate,
        "f1_score": metrics.f1_score,
        "fpr": metrics.false_positive_rate,
        "sufficient_ground_truth": metrics.sufficient_ground_truth,
        "three_class_accuracy": three_cls["three_class_accuracy"],
        "three_class_matrix": three_cls["matrix"],
        "gt_counts": three_cls["gt_counts"],
        "pred_counts": three_cls["pred_counts"],
        "per_scenario": three_cls["per_scenario"],
    }
