"""
SENTINEL – Complex UEBA, Information-Theoretic, Graph & Bayesian Analytics Engine

Implements five deterministic, explainable cybersecurity algorithms (pure Python,
zero black-box ML or external APIs):
1. Adaptive UEBA Behavioral Baseline (Welford online variance + EWMA drift + circadian score)
2. Information-Theoretic Behavioral Anomaly (Shannon Entropy & KL-Divergence vs role priors)
3. Time-Decayed Kill-Chain Finite-State Automaton (6-stage FSM + Hawkes-style intensity decay)
4. Bayesian Log-Odds Threat Fusion (Sequential posterior probability with FP attenuation)
5. Lateral Movement & Asset Blast-Radius Graph Engine (Bipartite PageRank + shortest hop)
"""

from collections import Counter, deque
from dataclasses import dataclass, field
import math
from typing import Any, Deque, Dict, List, Optional, Tuple

from simulation.company_data import ASSETS, EMPLOYEES, AssetClassification
from simulation.event_model import ActionType, SimulationEvent


# ── Algorithm Constants & Role Priors ────────────────────────────────────────

ASSET_WEIGHTS: Dict[str, float] = {
    "Public": 1.0,
    "Confidential": 2.0,
    "Restricted": 4.0,
    "Top Secret": 7.0,
}

# Prior action probability distributions by department/role family (smoothed later)
ROLE_ACTION_PRIORS: Dict[str, Dict[str, float]] = {
    "Engineering": {
        "Read Document": 0.36, "Write/Edit Document": 0.24, "Database Query": 0.18,
        "System Login": 0.10, "System Logout": 0.06, "Copy/Export Document": 0.03,
        "Permission Request": 0.02, "Print Document": 0.01,
    },
    "Operations": {
        "Read Document": 0.34, "Database Query": 0.24, "System Login": 0.16,
        "Write/Edit Document": 0.12, "System Logout": 0.08, "Permission Request": 0.04,
        "Print Document": 0.02,
    },
    "Finance": {
        "Read Document": 0.35, "Write/Edit Document": 0.22, "Database Query": 0.20,
        "Print Document": 0.08, "System Login": 0.08, "System Logout": 0.05,
        "Copy/Export Document": 0.02,
    },
    "Human Resources": {
        "Read Document": 0.42, "Write/Edit Document": 0.20, "Database Query": 0.14,
        "Print Document": 0.08, "System Login": 0.10, "System Logout": 0.06,
    },
    "Legal": {
        "Read Document": 0.46, "Write/Edit Document": 0.18, "Print Document": 0.12,
        "Copy/Export Document": 0.08, "System Login": 0.10, "System Logout": 0.06,
    },
    "Marketing": {
        "Read Document": 0.42, "Write/Edit Document": 0.24, "Copy/Export Document": 0.10,
        "Print Document": 0.08, "System Login": 0.10, "System Logout": 0.06,
    },
    "IT Security": {
        "Read Document": 0.30, "Database Query": 0.24, "Directory Scan": 0.14,
        "Permission Request": 0.10, "System Login": 0.12, "System Logout": 0.10,
    },
    "Executive": {
        "Read Document": 0.50, "Print Document": 0.14, "System Login": 0.16,
        "System Logout": 0.10, "Write/Edit Document": 0.10,
    },
}

DEFAULT_ACTION_PRIOR: Dict[str, float] = {
    "Read Document": 0.40,
    "Write/Edit Document": 0.20,
    "Database Query": 0.15,
    "System Login": 0.12,
    "System Logout": 0.08,
    "Print Document": 0.05,
}

# Kill-Chain Finite-State Automaton Stage Definitions
KILL_CHAIN_STAGES: Dict[int, str] = {
    0: "S0:Baseline",
    1: "S1:Reconnaissance",
    2: "S2:Credential-Access",
    3: "S3:Privilege-Escalation",
    4: "S4:Collection-Staging",
    5: "S5:Exfiltration-Impact",
}

STAGE_WEIGHTS: Dict[int, float] = {
    0: 0.05,
    1: 0.55,
    2: 0.75,
    3: 0.90,
    4: 1.15,
    5: 1.50,
}


# ── Mathematical Helper Functions ────────────────────────────────────────────

def compute_shannon_entropy(counts: Dict[str, int]) -> float:
    """Compute Shannon entropy H(X) = -sum p(x) log2 p(x) in bits."""
    total = sum(v for v in counts.values() if v > 0)
    if total <= 0:
        return 0.0
    entropy = 0.0
    for count in counts.values():
        if count > 0:
            p = count / total
            entropy -= p * math.log2(p)
    return round(entropy, 4)


def compute_kl_divergence(
    observed_counts: Dict[str, int],
    prior_probs: Dict[str, float],
    smoothing: float = 1e-3,
) -> float:
    """
    Compute smoothed Kullback-Leibler divergence D_KL(P || Q) in bits,
    measuring how strongly recent actor behavior deviates from role norms.
    """
    total = sum(v for v in observed_counts.values() if v > 0)
    if total <= 0:
        return 0.0

    vocab = set(observed_counts.keys()) | set(prior_probs.keys()) | {a.value for a in ActionType}
    denom_p = total + smoothing * len(vocab)
    prior_sum = sum(prior_probs.get(k, 0.0) + smoothing for k in vocab)

    kl = 0.0
    for key in vocab:
        p = (observed_counts.get(key, 0) + smoothing) / denom_p
        q = (prior_probs.get(key, 0.0) + smoothing) / prior_sum
        kl += p * math.log2(p / q)
    return round(max(0.0, kl), 4)


def circadian_anomaly_score(hour_of_day: int) -> float:
    """
    Smooth Gaussian circadian deviation score in [0.0, 1.0].
    Core business center at 13:30 (sigma=3.0h); 02:00 yields ~0.99 deviation.
    """
    # Wrap hour distance symmetrically around 24h clock
    diff = abs(hour_of_day - 13.5)
    diff = min(diff, 24.0 - diff)
    # Normal likelihood peaks at 1.0 during midday and decays cleanly off-hours
    likelihood = math.exp(-0.5 * (diff / 3.0) ** 2)
    return round(1.0 - likelihood, 4)


def sigmoid(x: float) -> float:
    """Numerically stable logistic sigmoid mapping log-odds to probability."""
    if x >= 0:
        z = math.exp(-x)
        return 1.0 / (1.0 + z)
    z = math.exp(x)
    return z / (1.0 + z)


# ── Per-Actor UEBA & Kill-Chain State ────────────────────────────────────────

@dataclass
class ActorBehavioralProfile:
    """Tracks streaming statistics and kill-chain transitions for a single actor."""
    actor_id: str
    event_count: int = 0
    # Welford online stats for risk score
    mean_risk: float = 10.0
    m2_risk: float = 0.0
    # Welford online stats for payload volume (KB)
    mean_bytes_kb: float = 150.0
    m2_bytes_kb: float = 0.0
    # Exponentially Weighted Moving Average risk momentum
    ewma_risk: float = 8.0
    ewma_bytes_kb: float = 150.0
    # Sliding behavioral history
    recent_actions: Deque[str] = field(default_factory=lambda: deque(maxlen=25))
    recent_depts: Deque[str] = field(default_factory=lambda: deque(maxlen=25))
    recent_assets: Deque[str] = field(default_factory=lambda: deque(maxlen=25))
    # Kill-chain FSM state & Hawkes-like decayed stage log: (event_seq, stage_id, weight)
    stage_history: Deque[Tuple[int, int, float]] = field(default_factory=lambda: deque(maxlen=20))
    highest_stage: int = 0
    last_stage: int = 0

    def update_welford_risk(self, value: float) -> float:
        """Update Welford online mean/variance and return Z-score for current value."""
        # Compute Z-score against historical baseline BEFORE folding current extreme spike
        if self.event_count >= 2:
            variance = max(0.0, self.m2_risk / (self.event_count - 1))
            std = max(math.sqrt(variance), 8.0)
            z_score = (value - self.mean_risk) / std
        else:
            # Cold-start baseline centered around expected benign score ~10, std ~12
            z_score = (value - 10.0) / 12.0

        self.event_count += 1
        delta = value - self.mean_risk
        self.mean_risk += delta / self.event_count
        delta2 = value - self.mean_risk
        self.m2_risk = max(0.0, self.m2_risk + delta * delta2)

        alpha = 0.35
        self.ewma_risk = alpha * value + (1.0 - alpha) * self.ewma_risk
        return round(z_score, 3)

    def update_welford_bytes(self, bytes_kb: float) -> float:
        """Update volume baseline and return payload volume Z-score."""
        if self.event_count >= 3:
            variance = max(0.0, self.m2_bytes_kb / (self.event_count - 1))
            std = max(math.sqrt(variance), 250.0)
            z_vol = (bytes_kb - self.mean_bytes_kb) / std
        else:
            z_vol = (bytes_kb - 250.0) / 1500.0

        n = max(1, self.event_count)
        delta = bytes_kb - self.mean_bytes_kb
        self.mean_bytes_kb += delta / n
        delta2 = bytes_kb - self.mean_bytes_kb
        self.m2_bytes_kb = max(0.0, self.m2_bytes_kb + delta * delta2)

        alpha = 0.30
        self.ewma_bytes_kb = alpha * bytes_kb + (1.0 - alpha) * self.ewma_bytes_kb
        return round(z_vol, 3)


# ── Lateral Movement & Blast-Radius Graph Engine ─────────────────────────────

class AccessGraphEngine:
    """
    In-memory Bipartite Security Graph (Actors <-> Assets <-> Departments).
    Computes lateral traversal hops, asset blast-radius exposure, and
    iterative PageRank-like threat propagation centrality.
    """

    def __init__(self) -> None:
        self.actor_asset_edges: Dict[str, Dict[str, Dict[str, Any]]] = {}
        self.asset_actor_edges: Dict[str, Dict[str, float]] = {}
        self.actor_depts_touched: Dict[str, set] = {}
        self.node_centrality: Dict[str, float] = {}

    def record_interaction(self, event: SimulationEvent) -> None:
        """Record an actor->asset edge and update propagation centrality."""
        aid = event.actor_id
        res = event.asset_id
        if not aid or not res:
            return

        edge_map = self.actor_asset_edges.setdefault(aid, {})
        edge = edge_map.get(res)
        edge_weight = (
            1.0
            + (2.5 if not event.is_permitted else 0.0)
            + (event.risk_score / 40.0)
        )
        if edge is None:
            edge_map[res] = {
                "count": 1,
                "denied": 0 if event.is_permitted else 1,
                "max_risk": event.risk_score,
                "weight": edge_weight,
                "asset_name": event.asset_name,
                "asset_dept": event.asset_dept,
                "classification": event.asset_classification,
                "last_action": event.action.value,
            }
        else:
            edge["count"] += 1
            if not event.is_permitted:
                edge["denied"] += 1
            edge["max_risk"] = max(edge["max_risk"], event.risk_score)
            edge["weight"] = max(edge["weight"], edge_weight) + 0.25
            edge["last_action"] = event.action.value

        self.asset_actor_edges.setdefault(res, {})[aid] = edge_map[res]["weight"]
        self.actor_depts_touched.setdefault(aid, set()).add(event.asset_dept)
        self._recompute_centrality()

    def _recompute_centrality(self, iterations: int = 12, damping: float = 0.85) -> None:
        """Run weighted bipartite power-iteration centrality over actor and asset nodes."""
        nodes = list(self.actor_asset_edges.keys()) + list(self.asset_actor_edges.keys())
        if not nodes:
            self.node_centrality = {}
            return

        n = len(nodes)
        ranks: Dict[str, float] = {node: 1.0 / n for node in nodes}

        # Build symmetric adjacency weights
        adj: Dict[str, Dict[str, float]] = {node: {} for node in nodes}
        for actor_id, assets in self.actor_asset_edges.items():
            for asset_id, meta in assets.items():
                w = float(meta["weight"])
                adj[actor_id][asset_id] = w
                adj[asset_id][actor_id] = w

        for _ in range(iterations):
            next_ranks = {node: (1.0 - damping) / n for node in nodes}
            for src, nbrs in adj.items():
                total_w = sum(nbrs.values())
                if total_w <= 0:
                    continue
                share = damping * ranks[src] / total_w
                for dst, w in nbrs.items():
                    next_ranks[dst] += share * w
            ranks = next_ranks

        max_rank = max(ranks.values()) or 1.0
        self.node_centrality = {k: round(v / max_rank, 4) for k, v in ranks.items()}

    def compute_actor_metrics(self, actor_id: str) -> Dict[str, Any]:
        """Compute blast radius, unauthorized dept crossings, and centrality for actor."""
        edges = self.actor_asset_edges.get(actor_id, {})
        emp = EMPLOYEES.get(actor_id)
        allowed_depts = {d.value for d in emp.allowed_departments} if emp else set()

        touched_depts = self.actor_depts_touched.get(actor_id, set())
        unauth_depts = [d for d in touched_depts if d not in allowed_depts]

        blast = 0.0
        denied_edges = 0
        top_secret_hits = 0
        for meta in edges.values():
            w = ASSET_WEIGHTS.get(meta["classification"], 1.0)
            blast += w * (1.5 if meta["denied"] > 0 else 1.0)
            denied_edges += meta["denied"]
            if meta["classification"] == "Top Secret" and meta["denied"] > 0:
                top_secret_hits += 1

        blast += 3.5 * len(unauth_depts)

        # Shortest escalation hop distance to unauthorized Top-Secret assets
        if top_secret_hits > 0:
            esc_hops = 1
        elif unauth_depts:
            esc_hops = 2
        else:
            esc_hops = 0

        return {
            "blast_radius": round(blast, 2),
            "unique_assets_touched": len(edges),
            "departments_reached": len(touched_depts),
            "unauthorized_depts": len(unauth_depts),
            "denied_edges": denied_edges,
            "escalation_hops": esc_hops,
            "graph_centrality": self.node_centrality.get(actor_id, 0.0),
        }

    def export_topology(self) -> Tuple[List[dict], List[dict]]:
        """Export actor/asset nodes and weighted edges for network visualization."""
        nodes: List[dict] = []
        edges: List[dict] = []

        for actor_id, asset_map in self.actor_asset_edges.items():
            emp = EMPLOYEES.get(actor_id)
            metrics = self.compute_actor_metrics(actor_id)
            nodes.append({
                "id": actor_id,
                "label": emp.name if emp else actor_id,
                "kind": "Contractor" if (emp and emp.is_contractor) else "Employee",
                "dept": emp.department.value if emp else "Unknown",
                "centrality": metrics["graph_centrality"],
                "blast_radius": metrics["blast_radius"],
                "denied_edges": metrics["denied_edges"],
            })
            for asset_id, meta in asset_map.items():
                edges.append({
                    "source": actor_id,
                    "target": asset_id,
                    "count": meta["count"],
                    "denied": meta["denied"],
                    "max_risk": meta["max_risk"],
                    "weight": round(meta["weight"], 2),
                    "last_action": meta["last_action"],
                })

        for asset_id in self.asset_actor_edges.keys():
            asset = ASSETS.get(asset_id)
            nodes.append({
                "id": asset_id,
                "label": asset.name if asset else asset_id,
                "kind": "Asset",
                "dept": asset.owning_department.value if asset else "Unknown",
                "classification": asset.classification.value if asset else "Public",
                "centrality": self.node_centrality.get(asset_id, 0.0),
                "blast_radius": ASSET_WEIGHTS.get(
                    asset.classification.value if asset else "Public", 1.0
                ),
                "denied_edges": sum(
                    m[asset_id]["denied"]
                    for m in self.actor_asset_edges.values()
                    if asset_id in m
                ),
            })

        return nodes, edges


# ── Unified 5-Algorithm Analytics Engine ─────────────────────────────────────

class SentinelAnalyticsEngine:
    """
    Coordinates all 5 analytical engines over live simulation telemetry:
    1. Welford Z-Score + EWMA Drift + Circadian Likelihood
    2. Shannon Entropy + KL-Divergence against Role Baseline
    3. 6-Stage Kill-Chain Automaton + Exponentially Decayed Hawkes Intensity
    4. Bayesian Log-Odds Threat Fusion with Benign Operational Attenuation
    5. Bipartite Actor-Asset Lateral Movement & Blast-Radius Graph
    """

    def __init__(self) -> None:
        self.actor_profiles: Dict[str, ActorBehavioralProfile] = {}
        self.access_graph = AccessGraphEngine()
        self.global_seq: int = 0

    def reset(self) -> None:
        self.actor_profiles.clear()
        self.access_graph = AccessGraphEngine()
        self.global_seq = 0

    def _get_actor_profile(self, actor_id: str) -> ActorBehavioralProfile:
        if actor_id not in self.actor_profiles:
            self.actor_profiles[actor_id] = ActorBehavioralProfile(actor_id=actor_id)
        return self.actor_profiles[actor_id]

    @staticmethod
    def classify_kill_chain_stage(event: SimulationEvent) -> int:
        """Map an event action and context onto the 6-stage Kill-Chain FSM."""
        act = event.action
        if act in (ActionType.TRANSFER, ActionType.DELETE):
            if not event.is_permitted or event.risk_score >= 25 or act == ActionType.TRANSFER:
                return 5  # Exfiltration / Impact
        if act in (ActionType.BULK_COPY, ActionType.STAGING) or (
            act in (ActionType.COPY, ActionType.PRINT)
            and event.asset_classification in ("Restricted", "Top Secret")
        ):
            return 4  # Collection / Staging
        if act == ActionType.PERMISSION_REQUEST or (
            act == ActionType.WRITE and not event.is_permitted
        ):
            return 3  # Privilege Escalation
        if act == ActionType.ACCESS_ATTEMPT or (
            act == ActionType.LOGIN and event.failed_attempt_count >= 2
        ):
            return 2  # Credential / Initial Access
        if act == ActionType.SCAN or (
            act == ActionType.QUERY and event.actor_dept != event.asset_dept
        ):
            return 1  # Reconnaissance / Discovery
        return 0  # Baseline

    def evaluate_event(self, event: SimulationEvent) -> SimulationEvent:
        """
        Compute multi-algorithm behavioral, graph, information-theoretic, and
        Bayesian analytics for a scored SimulationEvent and attach to event fields
        and structured evidence.
        """
        self.global_seq += 1
        prof = self._get_actor_profile(event.actor_id or "UNKNOWN")

        # 1. Welford Z-score, EWMA drift, and Circadian anomaly
        z_risk = prof.update_welford_risk(float(event.risk_score))
        z_vol = prof.update_welford_bytes(float(event.bytes_transferred_kb))
        circadian = circadian_anomaly_score(event.hour_of_day)

        # 2. Sliding-window Shannon Entropy & KL-Divergence
        prof.recent_actions.append(event.action.value)
        prof.recent_depts.append(event.asset_dept or event.actor_dept)
        prof.recent_assets.append(event.asset_id)

        action_counts = Counter(prof.recent_actions)
        dept_counts = Counter(prof.recent_depts)
        action_entropy = compute_shannon_entropy(action_counts)
        dept_entropy = compute_shannon_entropy(dept_counts)

        role_prior = ROLE_ACTION_PRIORS.get(event.actor_dept, DEFAULT_ACTION_PRIOR)
        kl_div = compute_kl_divergence(action_counts, role_prior)

        # 3. Time-Decayed Kill-Chain FSM & Hawkes Intensity
        stage_id = self.classify_kill_chain_stage(event)
        stage_label = KILL_CHAIN_STAGES[stage_id]
        if stage_id > 0:
            prof.stage_history.append((self.global_seq, stage_id, STAGE_WEIGHTS[stage_id]))
        prof.last_stage = stage_id
        prof.highest_stage = max(prof.highest_stage, stage_id)

        # Exponentially decayed intensity over recent suspicious transitions
        decay_lambda = 0.28
        hawkes_intensity = 0.0
        active_stages = set()
        for seq_idx, s_id, s_weight in prof.stage_history:
            delta_seq = max(0, self.global_seq - seq_idx)
            if delta_seq <= 15:
                hawkes_intensity += s_weight * math.exp(-decay_lambda * delta_seq)
                active_stages.add(s_id)
        hawkes_intensity = round(hawkes_intensity, 3)

        # 4. Graph Blast Radius & Lateral Movement
        self.access_graph.record_interaction(event)
        graph_metrics = self.access_graph.compute_actor_metrics(event.actor_id)

        # 5. Bayesian Log-Odds Threat Fusion
        prior_prob = 0.22 if event.is_contractor else (
            0.03 if event.actor_profile_id == "PROF-BEN-01" else 0.08
        )
        log_odds = math.log(prior_prob / (1.0 - prior_prob))
        llr_breakdown: Dict[str, float] = {"prior_logit": round(log_odds, 3)}

        def _add_llr(name: str, val: float) -> None:
            nonlocal log_odds
            if abs(val) > 1e-6:
                log_odds += val
                llr_breakdown[name] = round(val, 3)

        if not event.is_permitted:
            _add_llr("rbac_breach", 2.30)
        if event.asset_classification == "Top Secret":
            _add_llr("top_secret_target", 1.25)
        elif event.asset_classification == "Restricted":
            _add_llr("restricted_target", 0.65)

        action_llrs = {
            ActionType.TRANSFER: 1.55,
            ActionType.BULK_COPY: 1.45,
            ActionType.DELETE: 1.35,
            ActionType.SCAN: 0.95,
            ActionType.STAGING: 0.85,
            ActionType.PERMISSION_REQUEST: 0.70,
        }
        if event.action in action_llrs:
            _add_llr("action_severity", action_llrs[event.action])

        if event.failed_attempt_count >= 3:
            _add_llr("repeated_failures", min(2.2, 0.9 + 0.2 * event.failed_attempt_count))

        if z_risk >= 1.5:
            _add_llr("ueba_zscore_spike", 0.45 * min(z_risk, 3.5))
        if z_vol >= 2.0:
            _add_llr("payload_volume_spike", 0.35 * min(z_vol, 3.5))
        if kl_div >= 0.75:
            _add_llr("kl_divergence_shift", 0.55 * min(kl_div, 3.0))
        if len(active_stages) >= 2:
            _add_llr("killchain_progression", 0.85 * (len(active_stages) - 1))
        if event.is_after_hours and circadian >= 0.6:
            _add_llr("circadian_deviation", 0.45 * circadian)

        # False-positive attenuation for legitimate authorized operational exceptions
        if (
            event.is_permitted
            and event.actor_profile_id in ("PROF-BEN-01", "PROF-LEG-01")
            and event.action not in (ActionType.BULK_COPY, ActionType.TRANSFER, ActionType.DELETE)
        ):
            _add_llr("benign_context_attenuation", -1.35)

        posterior = round(sigmoid(log_odds), 4)
        composite_index = round(
            min(
                100.0,
                0.55 * event.risk_score
                + 30.0 * posterior
                + 15.0 * min(1.0, hawkes_intensity / 3.0),
            ),
            1,
        )

        # Attach metrics onto event
        event.z_score = z_risk
        event.ewma_risk = round(prof.ewma_risk, 2)
        event.shannon_entropy = action_entropy
        event.kl_divergence = kl_div
        event.bayesian_posterior = posterior
        event.kill_chain_stage = stage_label
        event.blast_radius_score = graph_metrics["blast_radius"]
        event.composite_anomaly_index = composite_index

        event.evidence["algorithms"] = {
            "ueba_z_score": z_risk,
            "volume_z_score": z_vol,
            "ewma_risk_velocity": round(prof.ewma_risk, 2),
            "ewma_volume_kb": round(prof.ewma_bytes_kb, 1),
            "circadian_anomaly": circadian,
            "action_entropy_bits": action_entropy,
            "dept_entropy_bits": dept_entropy,
            "kl_divergence_bits": kl_div,
            "kill_chain_stage": stage_label,
            "kill_chain_stages_active": len(active_stages),
            "hawkes_intensity": hawkes_intensity,
            "bayesian_prior": prior_prob,
            "bayesian_posterior": posterior,
            "bayesian_llr": llr_breakdown,
            "graph_blast_radius": graph_metrics["blast_radius"],
            "graph_centrality": graph_metrics["graph_centrality"],
            "escalation_hops": graph_metrics["escalation_hops"],
            "composite_anomaly_index": composite_index,
        }
        return event

    def get_actor_telemetry_summary(self) -> List[Dict[str, Any]]:
        """Return tabular UEBA + Graph metrics across all observed actors."""
        rows: List[Dict[str, Any]] = []
        for actor_id, prof in self.actor_profiles.items():
            emp = EMPLOYEES.get(actor_id)
            g = self.access_graph.compute_actor_metrics(actor_id)
            action_counts = Counter(prof.recent_actions)
            dept_counts = Counter(prof.recent_depts)
            role_prior = ROLE_ACTION_PRIORS.get(
                emp.department.value if emp else "", DEFAULT_ACTION_PRIOR
            )
            rows.append({
                "Actor ID": actor_id,
                "Name": emp.name if emp else actor_id,
                "Dept": emp.department.value if emp else "Unknown",
                "Events": prof.event_count,
                "Mean Risk": round(prof.mean_risk, 1),
                "EWMA Risk": round(prof.ewma_risk, 1),
                "Action Entropy": compute_shannon_entropy(action_counts),
                "Dept Entropy": compute_shannon_entropy(dept_counts),
                "KL-Div": compute_kl_divergence(action_counts, role_prior),
                "Highest Stage": KILL_CHAIN_STAGES.get(prof.highest_stage, "S0:Baseline"),
                "Blast Radius": g["blast_radius"],
                "Centrality": g["graph_centrality"],
                "Escalation Hops": g["escalation_hops"],
            })
        rows.sort(key=lambda r: (r["Blast Radius"], r["EWMA Risk"]), reverse=True)
        return rows
