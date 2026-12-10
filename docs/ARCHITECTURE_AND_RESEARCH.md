# Architecture, Research Alignment & Technical Documentation

**Project:** MULTI-AGENT AI "CORPORATE ESPIONAGE" & SECURITY SIMULATOR (`SENTINEL`)  
**Institution:** Siddaganga Institute of Technology (SIT), Tumakuru · **Academic Year:** 2026–27

---

## 1. Research Gap Addressed
Existing insider-threat benchmarks rely primarily on post-hoc machine-learning detectors over large synthetic logs (e.g., CERT) or ungrounded LLM/RL agents. They rarely close the **complete loop from role/sensitivity-aware event generation to explainable rule scoring, simulated containment, audit verification, and reproducible metric evaluation** inside a lightweight browser-accessible simulator.

SENTINEL closes that loop with:
1. Connected pipeline: **Event Generation → Security Analysis → Explainable Risk Scoring → Threat Classification → Incident Creation → Response Decision → Simulated Containment → Audit Logging → PDF/CSV Export**.
2. Explicit **authorized-access insider misuse** simulation (`authorized_misuse`), proving high-risk detection even when RBAC checks pass (`is_permitted=True`).
3. Transparent additive **rule-based scoring + statistical baselines** (`RULE-AUTH-01` .. `RULE-CORR-01`, clamped `0–100`) — explicitly non-ML/non-LLM.
4. Deterministic, seed-controlled **Research Evaluation** (`Normal` / `Suspicious` / `Malicious` 3-class + Binary metrics).

---

## 2. System Architecture Diagram

```mermaid
flowchart LR
    UI["Streamlit Web UI (12 Pages + Mobile Compact Views)"] --> ORCH["Orchestrator Agent (AGT-ORCH-01)"]
    ORCH --> EMP["Employee Agent (AGT-EMP-01)"]
    ORCH --> THR["Insider Threat Agent (AGT-THREAT-01)"]
    EMP --> ANAL["Security Analyst Agent (AGT-ANAL-01)"]
    THR --> ANAL
    ANAL --> SCORE["Explainable Rule Scoring Engine (0-100 + Breakdown)"]
    SCORE --> IR["Incident Response Agent (AGT-IR-01)\n<30 Hold | 30-60 Flag | >60 Block"]
    IR --> AUD["Audit / Reviewer Agent (AGT-AUDIT-01)"]
    AUD --> DB["Multi-DBMS Layer (PostgreSQL / MySQL / SQLite)"]
    ANAL --> EVAL["Research Evaluation Engine (Seeded 3-Class & Binary Metrics)"]
```

---

## 3. Agent Responsibilities (Implemented vs Boundary)
| Agent | Actual Implementation Role | Scope Disclosure |
| :--- | :--- | :--- |
| **Orchestrator Agent** | Assigns run/correlation IDs, coordinates pipeline execution, manages batch state. | Deterministic workflow controller (not an autonomous LLM). |
| **Employee Agent** | Emits RBAC-compliant routine business events (`PROF-LEG-01`). | Synthetic employee profiles (`company_data.py`). |
| **Insider Threat Agent** | Generates scripted insider, negligent, espionage, misuse, and overtime exception events. | Predefined deterministic/seeded scenario logic; zero external network targets. |
| **Security Analyst Agent** | Checks RBAC, asset sensitivity, temporal rules, sequence correlation, and anomaly baselines. | Deterministic point rules + online Welford/EWMA/Bayesian math. |
| **Incident Response Agent** | Raises incidents, applies `<30` Zero-Trust Hold (`PERMIT_REVIEW_REQUIRED`) or `>60` lockouts, and handles operator triage. | Simulated account restriction flags only. |
| **Audit / Reviewer Agent** | Validates containment proportionality and logs append-only audit verdicts. | Verifies evidence consistency across pipeline stages. |

---

## 4. Role-Based Access Control (RBAC) & Asset Sensitivity
- **Employee Roles Implemented:** Software Engineer / Developer, Financial Analyst (`Finance`), HR Specialist (`HR`), Security Analyst / Administrator (`IT Security`), Marketing Coordinator / General Employee, Legal Counsel, Executive, External Contractor.
- **Asset Sensitivity Tiers:** `Public`, `Confidential`, `Restricted`, `Top Secret`.
- **Policy Enforcement:** An employee can only read departmental assets within both `allowed_departments` and `clearance_level`. Misuse of authorized access (`authorized_misuse`, e.g., `EMP002` performing off-hours `BULK_COPY` on authorized `ASSET-FIN-001`) still triggers behavioral, sensitivity, and volume rules (`65/100 High`).

---

## 5. Risk Scoring & Decision Policy
- **`< 30` Zero-Trust Hold:** Access is held (`Decision.BLOCKED`) and raises a `PERMIT_REVIEW_REQUIRED` confirmation issue (`Permit access` / `Keep blocked`).
- **`30 – 60` Flagged Monitoring:** Suspicious/policy activity is `Decision.FLAGGED` for analyst review and correlation.
- **`> 60` Hard Block & Containment:** Immediate `Decision.BLOCKED` with simulated account restriction and `PENDING_APPROVAL` human review gate.
- Every scored event records exact per-rule point contributions inside `event.evidence["rule_contributions"]` (`get_rule_breakdown(event)`).

---

## 6. Research Evaluation Methodology & Equations
- **Ground Truth Labels:** `Normal` (`PROF-LEG-01`, `PROF-BEN-01` with `is_permitted=True`), `Suspicious` (`PROF-NEG-01`, off-hours anomalies), `Malicious` (`PROF-MAL-01`, `PROF-EXT-01`, `PROF-ESP-01`, unauthorized breaches).
- **Metrics Computed (with safe zero-division guards):**
  - `Accuracy = (TP + TN) / (TP + TN + FP + FN)`
  - `Precision = TP / (TP + FP)`
  - `Recall / Detection Rate = TP / (TP + FN)`
  - `F1-Score = 2 * Precision * Recall / (Precision + Recall)`
  - `False Positive Rate (FPR) = FP / (FP + TN)`
  - `3-Class Accuracy = sum(diag(Matrix_3x3)) / Total`
- **Distinction:** Core academic scenarios are quantitatively benchmarked in **Research Evaluation** (`simulation/audit_engine.py`). The extended `50` Main / `750` Sub-Scenario catalog in **Scenario Explorer** (`simulation/enterprise_catalog.py`) provides breadth for attack-vs-defense testing and is clearly separated from academic benchmark metrics until evaluated per suite.

---

## 7. Known Limitations & Planned Scope
- Simulated agents use deterministic/rule-driven logic rather than live LLM reasoning.
- On Streamlit Community Cloud without an external PostgreSQL/MySQL secret, SQLite files live in container-ephemeral `/tmp` storage and reset across redeployments.
- Multi-threaded batch execution (`Parallel`) shares in-process Python GIL and is capped cleanly for low-RAM hosting environments.
