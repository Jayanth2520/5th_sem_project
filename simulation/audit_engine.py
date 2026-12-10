"""
SENTINEL – Simulation Audit & Metrics Engine
Evaluates detection performance on simulation benchmark scenarios.
Calculates authentic Precision, Recall, F1, and False-Positive Rate.

NOTE: All metrics reflect performance against the simulation's deterministic
benchmark dataset and are labeled as 'Simulation Evaluation Metrics'.
"""

from dataclasses import dataclass, field
from typing import Dict, List, Optional, Tuple

from simulation.event_model import Decision, Incident, RiskLevel, SimulationEvent


@dataclass
class SimulationMetrics:
    total_events: int = 0
    true_positives: int = 0      # Suspicious events correctly flagged/blocked
    true_negatives: int = 0      # Benign events correctly allowed
    false_positives: int = 0     # Benign events incorrectly blocked/flagged high
    false_negatives: int = 0     # Suspicious events incorrectly allowed as low risk
    precision: float = 0.0
    recall: float = 0.0
    f1_score: float = 0.0
    false_positive_rate: float = 0.0
    audit_verdicts: Dict[str, int] = field(default_factory=dict)

    def summary_str(self) -> str:
        return (
            f"Events: {self.total_events} | TP: {self.true_positives} | FP: {self.false_positives} | "
            f"Precision: {self.precision*100:.1f}% | Recall: {self.recall*100:.1f}% | F1: {self.f1_score:.3f}"
        )

    def to_dict(self) -> dict:
        return {
            "Total Events Evaluated": self.total_events,
            "True Positives (TP)": self.true_positives,
            "True Negatives (TN)": self.true_negatives,
            "False Positives (FP)": self.false_positives,
            "False Negatives (FN)": self.false_negatives,
            "Simulation Precision": f"{self.precision * 100:.1f}%",
            "Simulation Recall (Sensitivity)": f"{self.recall * 100:.1f}%",
            "Simulation F1-Score": f"{self.f1_score:.3f}",
            "Simulation False Positive Rate": f"{self.false_positive_rate * 100:.1f}%",
            "Audit Verdict Counts": self.audit_verdicts,
        }


def compute_simulation_metrics(
    events: List[SimulationEvent],
    incidents: Optional[List[Incident]] = None,
) -> SimulationMetrics:
    """
    Computes rigorous simulation evaluation metrics based on ground truth tags:
    - Ground Truth Positive: actor_profile is NOT 'PROF-LEG-01' and NOT 'PROF-BEN-01'
    - Ground Truth Negative: actor_profile is 'PROF-LEG-01' or 'PROF-BEN-01'
    - Predicted Positive: Risk Level is HIGH or CRITICAL, or Decision is BLOCKED
    - Predicted Negative: Risk Level is LOW or MEDIUM, or Decision is ALLOWED
    """
    if incidents is None:
        incidents = []
    tp = 0
    tn = 0
    fp = 0
    fn = 0
    verdicts: Dict[str, int] = {}

    for event in events:
        is_ground_truth_threat = (
            event.actor_profile_id not in ("PROF-LEG-01", "PROF-BEN-01")
            or not event.is_permitted
        )
        is_predicted_threat = (
            event.risk_level in (RiskLevel.HIGH, RiskLevel.CRITICAL)
            or event.decision == Decision.BLOCKED
        )

        if is_ground_truth_threat and is_predicted_threat:
            tp += 1
        elif not is_ground_truth_threat and not is_predicted_threat:
            tn += 1
        elif not is_ground_truth_threat and is_predicted_threat:
            fp += 1
        elif is_ground_truth_threat and not is_predicted_threat:
            fn += 1

    for inc in incidents:
        verdicts[inc.audit_verdict] = verdicts.get(inc.audit_verdict, 0) + 1

    # Precision = TP / (TP + FP)
    precision = (tp / (tp + fp)) if (tp + fp) > 0 else 1.0

    # Recall = TP / (TP + FN)
    recall = (tp / (tp + fn)) if (tp + fn) > 0 else 1.0

    # F1 Score = 2 * (P * R) / (P + R)
    f1 = (2 * precision * recall / (precision + recall)) if (precision + recall) > 0 else 0.0

    # FPR = FP / (FP + TN)
    fpr = (fp / (fp + tn)) if (fp + tn) > 0 else 0.0

    return SimulationMetrics(
        total_events=len(events),
        true_positives=tp,
        true_negatives=tn,
        false_positives=fp,
        false_negatives=fn,
        precision=round(precision, 4),
        recall=round(recall, 4),
        f1_score=round(f1, 4),
        false_positive_rate=round(fpr, 4),
        audit_verdicts=verdicts,
    )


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
        is_gt_threat = (
            event.actor_profile_id not in ("PROF-LEG-01", "PROF-BEN-01")
            or not event.is_permitted
        )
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

    precision = (tp / (tp + fp)) if (tp + fp) > 0 else 1.0
    recall = (tp / (tp + fn)) if (tp + fn) > 0 else 1.0
    f1 = (2 * precision * recall / (precision + recall)) if (precision + recall) > 0 else 0.0
    fpr = (fp / (fp + tn)) if (fp + tn) > 0 else 0.0
    return SimulationMetrics(
        total_events=len(events),
        true_positives=tp,
        true_negatives=tn,
        false_positives=fp,
        false_negatives=fn,
        precision=round(precision, 4),
        recall=round(recall, 4),
        f1_score=round(f1, 4),
        false_positive_rate=round(fpr, 4),
    )
