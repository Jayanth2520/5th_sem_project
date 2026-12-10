# SENTINEL — MULTI-AGENT AI "CORPORATE ESPIONAGE" & SECURITY SIMULATOR

> **Institution:** Siddaganga Institute of Technology (SIT), Tumakuru · **Academic Year:** 2026–27  
> *Lightweight, deterministic multi-agent cybersecurity simulation platform integrating scripted insider scenarios, explainable rule scoring, simulated incident response, multi-DBMS persistence, and reproducible evaluation.*

---

## 1. Project Abstract & Research Gap Closed

Existing insider-threat research largely trains learned detectors on static synthetic logs (e.g., CERT), applies post-hoc explanations, or explores LLM/RL agents without closing the operational loop from detection to containment.

**SENTINEL** integrates the complete operational security workflow in a browser-accessible Streamlit platform:
`Event Generation → Security Analysis → Explainable Risk Scoring → Threat Classification → Incident Creation → Response Decision → Simulated Containment → Audit Logging → CSV / PDF Report Export`.

### Key Capabilities
- **Explainable Deterministic Rule Scoring**: Every score (`0–100`) records per-rule point contributions, descriptions, MITRE ATT&CK conceptual mappings, and policy rationale (`RULE-AUTH-01` .. `RULE-CORR-01`). Scores are **rule-based + statistical baselines**, not trained black-box ML.
- **Role-Based Access Control & Authorized-Access Misuse**: Evaluates employee roles, department scopes, and `Public / Confidential / Restricted / Top Secret` clearances—including legitimate-permission misuse (`authorized_misuse`).
- **Cooperating Scripted Agents**: Orchestrator, Employee Activity, Threat Actor Simulation, Security Analyst, Incident Response, and Audit / Reviewer agents communicating via observable handoffs.
- **Core Benchmark + 50×15 = 750 Enterprise Scenario Explorer**: Preserves the core academic evaluation scenarios while providing visual, category-based accordion browsing across `50` main categories (`750` sub-scenarios) with `Attack Only`, `Defence Only`, and `Attack vs Defence` execution modes.
- **Research Evaluation Module**: Seed-controlled reproducible experiments computing Binary (`TP/TN/FP/FN`, `Accuracy`, `Precision`, `Recall`, `F1`, `FPR`, `Detection Rate`) and 3-class (`Normal` / `Suspicious` / `Malicious`) metrics with run history comparison.
- **Multi-DBMS Support**: Built-in SQLite (session-isolated ephemeral storage on Streamlit Community Cloud) plus optional PostgreSQL or MySQL/MariaDB persistence via Secrets.

---

## 2. System Architecture

See [Architecture, Research & Technical Reference](docs/ARCHITECTURE_AND_RESEARCH.md) and [Streamlit Cloud & Multi-DBMS Deployment Guide](DEPLOYMENT.md).

SENTINEL strictly decouples **Software Multi-Agents** (engineering software modules) from **Threat Actors** (fictional behavioral archetypes).

```mermaid
flowchart TD
    subgraph Orchestration ["Simulation Lifecycle"]
        ORCH["🎛️ Simulation Orchestrator (AGT-ORCH-01)\nAssigns Run ID & Correlation ID"]
    end

    subgraph Generation_Plane ["Telemetry Generation"]
        EMP["👤 Employee Agent (AGT-EMP-01)\nNormal Workday Activity"]
        THREAT["🕵️ Threat Actor Agent (AGT-THR-01)\nISC CPA Threat Scenarios"]
    end

    subgraph Defense_Plane ["Autonomous Security Operations"]
        ANALYST["🔍 Security Analyst Agent (AGT-ANAL-01)\nDeterministic Rule Scoring & Sequence Correlation"]
        IR["🚨 Incident Response Agent (AGT-IR-01)\nSimulated Playbooks & Before/After State Diffs"]
        AUDIT["⚖️ Audit / Reviewer Agent (AGT-AUDIT-01)\nIndependent Review & False-Positive Verification"]
    end

    subgraph Shared_State ["Shared State & Traceability"]
        STATE["Simulation State Manager\n- Event Stream\n- Incident Tickets\n- Observable Handoff Ledger\n- Benchmark Metrics Engine"]
    end

    ORCH -->|Task Dispatch| EMP
    ORCH -->|Task Dispatch| THREAT
    EMP -->|Observable Handoff: Raw Events| ANALYST
    THREAT -->|Observable Handoff: Raw Events| ANALYST
    ANALYST -->|Observable Handoff: Escalated Alerts (Score >= 50)| IR
    ANALYST -->|Observable Handoff: Baseline Telemetry| ORCH
    IR -->|Observable Handoff: Incident Tickets| AUDIT
    AUDIT -->|Observable Handoff: Audit Verdicts & Notes| ORCH
    ORCH -.-> STATE
    ANALYST -.-> STATE
    IR -.-> STATE
    AUDIT -.-> STATE
```

### The 6 Cooperating Software Agents

| Agent ID | Agent Name | Formal Boundary & Responsibility | Input / Output Contract |
| :--- | :--- | :--- | :--- |
| `AGT-ORCH-01` | **Simulation Orchestrator** | Manages execution runs (`RUN-XXXX`), correlation IDs (`CORR-XXXX`), scenario dispatch, and cross-agent pipeline coordination. | Dispatches scenario tasks &rarr; Returns completed pipeline results. |
| `AGT-EMP-01` | **Employee Activity Agent** | Generates baseline legitimate telemetry adhering to Role-Based Access Control (RBAC) boundaries. Emits archetype `PROF-LEG-01`. | Generates `SimulationEvent` stream (Normal business hours, authorized assets). |
| `AGT-THR-01` | **Threat Actor Simulation Agent** | Simulates safe, predefined threat scenarios across 6 ISC CPA categories. Never touches real systems. | Emits categorized `SimulationEvent` streams with ground truth tags. |
| `AGT-ANAL-01` | **Security Analyst Agent** | Ingests events, checks RBAC permissions, asset sensitivity, attempt histories, and multi-event sequences (Recon &rarr; Staging &rarr; Exfiltration). Assigns risk score (0–100) and MITRE ATT&CK techniques. | Raw `SimulationEvent` &rarr; Enriched event with matched rules and evidence. |
| `AGT-IR-01` | **Incident Response Agent** | Activates on High/Critical events (Score &ge; 50). Executes simulated playbooks, captures before/after state snapshots, and records containment tickets (`INC-XXXX`). | Enriched high-risk event &rarr; Simulated `Incident` record. |
| `AGT-AUDIT-01` | **Audit / Reviewer Agent** | Independently reviews incident tickets, verifies evidence-to-rule consistency, evaluates containment proportionality, and audits false positives on benign exceptions. | `Incident` + Telemetry &rarr; Audited incident with verdict (`VALIDATED_PROPORTIONAL`, `BENIGN_EXCEPTION_VERIFIED`, etc.). |

---

## 👤 3. ISC CPA Threat Actor Taxonomy

Derived from the ISC CPA "Threat Agents in Cybersecurity" domain curriculum:

| Profile ID | Profile Name | Domain Category | Motivation | Capability | Target Assets |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `PROF-LEG-01` | **Legitimate Employee** | Legitimate Employee | Business Duty | Low | Departmental assets within RBAC scope |
| `PROF-MAL-01` | **Disgruntled Insider** | Malicious Insider | Sabotage / Grievance | Moderate | Executive minutes, litigation, payroll |
| `PROF-NEG-01` | **Negligent Data Handler** | Negligent Insider | Convenience / Carelessness | Low | Customer records, finance spreadsheets |
| `PROF-EXT-01` | **External Attacker** | External Cybercriminal | Financial Extortion | High | Top-Secret credential repositories |
| `PROF-ESP-01` | **Corporate Espionage Operative** | Competitor / Espionage | Intellectual Property Theft | Advanced | Source code blueprints, API architectures |
| `PROF-BEN-01` | **Benign Operational Exception** | Benign Exception (FP Control) | Emergency Support | Moderate | Operations runbooks during off-hours maintenance |

---

## 🎯 4. Simulated Scenarios Matrix

| Scenario Key | Scenario Name | Threat Profile | Observable Behavior | Expected Severity | MITRE ATT&CK |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `normal` | Baseline Workday | `PROF-LEG-01` | Routine file reads within allowed departments | **Low** (0–20) | Baseline |
| `unauthorized_access` | Malicious Restricted Access | `PROF-MAL-01` | Marketing employee accessing Legal litigation files | **High** (60) | T1078, T1530 |
| `negligent_policy_spill` | Negligent Data Spill | `PROF-NEG-01` | Unencrypted export of client database to public share | **Medium** (35) | T1530 |
| `repeated_failed` | Persistent Credential Probing | `PROF-EXT-01` | &ge;5 consecutive failed login attempts on Top-Secret DB | **Critical** (75) | T1110 |
| `after_hours` | Off-Hours Temporal Anomaly | `PROF-MAL-01` | Access attempt at 02:00 outside operational window | **Low/Med** (20) | T1078 |
| `bulk_copy` | Bulk Document Staging | `PROF-ESP-01` | Mass export of API architecture documents | **Critical** (95) | T1530, T1052 |
| `contractor_escalation` | Privilege Escalation Probing | `PROF-ESP-01` | External contractor traversing multiple unauthorized tiers | **High** (60) | T1078.004, T1083 |
| `multi_stage_chain` | Multi-Stage Attack Chain | `PROF-ESP-01` | Directory Scan &rarr; Access Attempt &rarr; Bulk Copy &rarr; Network Transfer | **Critical** (85) | T1083, T1530, T1048 |
| `benign_exception` | Benign Maintenance Exception | `PROF-BEN-01` | DevOps engineer reading runbooks at 02:30 during outage | **Low** (20) | Allowed Exception |
| `full_demo` | Full Enterprise Demo | Mixed | Sequence of baseline, policy spills, breaches, and attack chains | Mixed | Full ATT&CK Chain |

---

## 🔢 5. Deterministic Scoring Engine Rules

All rules are defined in [`simulation/scoring_engine.py`](file:///simulation/scoring_engine.py). Scores are purely additive and clamped between 0 and 100:

| Rule Code | Rule Name | Points | Severity | Description | MITRE Mapping |
| :--- | :--- | :---: | :--- | :--- | :--- |
| `RULE-AUTH-01` | RBAC Permission Breach | +40 | High | Actor attempted access outside clearance or department tier | T1078 |
| `RULE-SENS-01` | Top-Secret Target | +20 | High | Asset is classified Top Secret (Board minutes, salary databases) | T1530 |
| `RULE-SENS-02` | Restricted Target | +10 | Medium | Asset is classified Restricted (Financial models, IP blueprints) | T1530 |
| `RULE-VOL-01` | Bulk Document Export | +25 | High | Mass export, staging, or archive operation | T1530 |
| `RULE-DESTR-01` | Document Deletion | +15 | Medium | Unplanned record deletion or integrity sabotage attempt | T1485 |
| `RULE-TRUST-01` | Contractor Boundary Breach | +20 | High | External contractor accessing Confidential or higher records | T1078.004 |
| `RULE-TIME-01` | Off-Hours Temporal Anomaly | +10 | Low | Activity executed outside 09:00–18:00 window | T1078 |
| `RULE-BEHAV-01` | Repeated Failure Threshold | +15 | Medium | Actor has accumulated &ge;3 consecutive failed attempts | T1110 |
| `RULE-SCOPE-01` | Cross-Department Access | +10 | Low | Permitted access crossing departmental boundary | T1083 |
| `RULE-EXFIL-01` | Outbound Data Transfer | +20 | High | Remote network transmission of internal documents | T1048 |
| `RULE-LEAK-01` | Hardcopy Spool of Sensitive IP | +10 | Low | Physical printing of Restricted or Top-Secret records | T1052 |
| `RULE-RECON-01` | Directory Enumeration | +15 | Medium | Systematic directory scanning or permission probe | T1083 |
| `RULE-CORR-01` | Multi-Stage Killchain Correlated | +15 | High | Multi-event correlation detects sequence across actor session | T1078, T1530, T1048 |

---

## 🚀 6. Installation & Launch Instructions

### Prerequisites
- Python 3.11+
- Windows, macOS, or Linux
- Standard modern web browser

### Option A: One-Click Quick Launch (Windows)
Double-click [`run_sentinel.bat`](file:///run_sentinel.bat) or in PowerShell:
```powershell
.\start.ps1
```

### Option B: Manual Terminal Execution
```bash
# 1. Clone or navigate to the SENTINEL repository
cd SENTINEL

# 2. Install dependencies
python -m pip install -r requirements.txt

# 3. Launch the Streamlit SOC Dashboard
python -m streamlit run app.py
```
The dashboard will open automatically in your browser at `http://localhost:8501`.

---

## 🧪 7. Automated Verification & Launch

```bash
# Run full unit & integration test suite
.venv/bin/python tests.py

# Launch Streamlit dashboard locally
./run.sh
```

See [DEPLOYMENT.md](DEPLOYMENT.md) for Streamlit Community Cloud (`app.py`, `requirements.txt`, PostgreSQL/MySQL secrets, and browser-only cross-device access).

---

## 📁 8. Repository Structure

```text
SENTINEL_v3/
├── app.py                              # Multi-page Streamlit application (12 workspace pages)
├── ui_components.py                    # Reusable Plotly charts, cached RBAC/rule tables & badges
├── orchestrator.py                     # Coordinated multi-agent workflow orchestrator
├── requirements.txt                    # Streamlit, Plotly, Pandas, psycopg2-binary, PyMySQL
├── tests.py                            # Automated regression & verification test suite
├── run.sh                              # Ubuntu launcher
├── README.md                           # Project overview
├── DEPLOYMENT.md                       # Streamlit Cloud & multi-DBMS persistence guide
├── docs/
│   └── ARCHITECTURE_AND_RESEARCH.md    # Research alignment, rules math & agent specs
├── simulation/
│   ├── company_data.py                 # Synthetic employees, roles & asset sensitivity tiers
│   ├── event_model.py                  # Telemetry, incident & handoff dataclasses
│   ├── scoring_engine.py               # Explainable deterministic rule engine & contributions
│   ├── algorithms.py                   # Online Welford, EWMA, Bayesian & blast-radius baselines
│   ├── security_defenses.py            # 13 Zero-Trust / RBAC / DLP / Auth / Injection controls
│   ├── enterprise_catalog.py           # 50 main categories x 15 sub-scenarios = 750 catalog
│   ├── scenario_engine.py              # 3-mode runner, controlled batch engine, CSV/MD/PDF export
│   ├── audit_engine.py                 # Reproducible evaluation metrics (Binary & 3-class)
│   ├── database.py                     # Multi-DBMS layer (PostgreSQL / MySQL / SQLite)
│   └── state_manager.py                # Session simulation state & synchronization
└── agents/
    ├── base_agent.py                   # Shared agent lifecycle & handoff contract
    ├── employee_agent.py               # Normal workday RBAC telemetry generator
    ├── insider_threat_agent.py         # Scripted insider, misuse & breach scenarios
    ├── security_analyst_agent.py       # Scoring, correlation & triage routing agent
    ├── incident_response_agent.py      # Playbook execution & permit/approval containment
    └── audit_reviewer_agent.py         # Audit verification & proportionality checks
```

---

## ⚖️ Academic & Ethical Simulation Guarantee
SENTINEL was engineered exclusively as an educational simulation. It does **not** inspect real network packets, access production company databases, or alter host operating system user accounts. All entities, credentials, and telemetry streams are in-memory Python structures.
