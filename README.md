# 🛡️ SENTINEL: Multi-Agent Corporate Espionage & Security Simulator

> **College Presentation & Academic Capstone Project**  
> *Deterministic, offline-first cybersecurity operations simulator featuring 6 cooperating software agents, ISC CPA threat actor modeling, observable handoffs, and real-time SOC telemetry.*

---

## 📌 1. Project Abstract & Overview

**SENTINEL** is an interactive, multi-agent cybersecurity operations center (SOC) simulator that models insider threat detection, behavioral telemetry analysis, and incident containment in a safe corporate sandbox.

Unlike toy mockups or opaque black-box AI demos, SENTINEL uses **transparent, deterministic rule-based analysis** (clamped between 0 and 100), explicit MITRE ATT&CK mappings, and rigorous evaluation metrics.

### Key Highlights
- 🧠 **Explainable Scoring Engine**: Deterministic points-based evaluation. Every risk score is calculated from documented security rules with human-readable rationale and structured evidence keys.
- 🤖 **6 Cooperating Software Agents**: Formal multi-agent lifecycle contracts (`IDLE`, `RUNNING`, `COMPLETED`, `FAILED`), state tracking, and an observable inter-agent handoff ledger.
- 👤 **ISC CPA Threat Actor Taxonomy**: Fictional adversary profiles derived from the ISC CPA "Threat Agents in Cybersecurity" curriculum (Malicious Insider, Negligent Insider, External Cybercriminal, Espionage Operative, Legitimate Employee, Benign Exception).
- 🎯 **9 Comprehensive Scenarios**: Covers routine business, negligent storage leaks, unauthorized access, repeated brute-force failures, off-hours timing anomalies, bulk staging, privilege escalation, multi-stage killchains, and benign overtime exceptions.
- 📊 **Restrained Enterprise SOC Console**: Dark slate/charcoal CrowdStrike/Splunk aesthetic without cartoonish graphics or vibe-coding emojis.
- 📈 **Simulation Evaluation Metrics**: Authentic calculation of Ground Truth Confusion Matrix (TP, TN, FP, FN), Simulation Precision, Recall, F1-Score, and False Positive Rate.
- 🔌 **100% Offline & Free**: Pure Python architecture. Zero external AI API keys, zero cloud dependencies, and zero paid services.

---

## 🏗️ 2. Multi-Agent Architecture & Handoff Pipeline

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

## 🧪 7. Automated Test Suite (124/124 Tests Passing)

SENTINEL includes an automated test suite verifying data integrity, rule scoring math, agent lifecycles, handoffs, scenario outputs, audit verdicts, and CSV serialization:

```powershell
python tests.py
```

### Verification Coverage
- **1. Company Data Integrity**: RBAC permission checks, department boundaries, unique IDs.
- **2–7. Scoring Engine Math**: Deterministic score bounds (0–100), severity thresholds, rule weights.
- **8–9. Scenarios & Chains**: All 9 scenarios execute successfully and produce telemetry.
- **10. Incident Response**: Playbook execution, before/after state snapshots.
- **11. False Positive Protection**: Legitimate employee workdays produce zero false-positive containment.
- **12. Full Demo Pipeline**: End-to-end multi-agent execution.
- **13. RFC-4180 CSV Export**: Standard compliant serialization of events, incidents, and handoffs.
- **14. Simulation Reset**: Safe state reset and restriction flag restoration.
- **15. ISC CPA Threat Taxonomy**: Catalog coverage, motivation, and capability models.
- **16. Multi-Agent Lifecycle**: Observable handoff tracking (`HND-XXXX`, correlation IDs).
- **17. Advanced Scenarios**: Negligent spill, multi-stage killchains, benign exceptions.
- **18. Reviewer Quality Verification**: Independent audit verdicts and notes.
- **19. Simulation Evaluation Metrics**: Calculation of Precision, Recall, F1, and FPR.

---

## 📁 8. Repository Structure

```text
SENTINEL/
├── app.py                      # Enterprise Dark SOC Dashboard (Streamlit + Plotly)
├── orchestrator.py             # SentinelOrchestrator coordinating all 6 agents
├── requirements.txt            # Dependency specifications (streamlit, plotly, pandas)
├── tests.py                    # Automated test suite (124 test assertions)
├── run_sentinel.bat            # Windows Command Prompt one-click launcher
├── start.ps1                   # Windows PowerShell launcher (WDAC compliant)
├── README.md                   # System documentation & architectural reference
├── presentation_script.md      # 3-minute presentation script & Viva defense guide
│
├── simulation/                 # Simulation domain logic & state
│   ├── company_data.py         # Fictional enterprise model (Employees, Assets, Clearances)
│   ├── event_model.py          # Standardized schemas (SimulationEvent, Incident, Handoffs)
│   ├── scoring_engine.py       # Deterministic rule catalog & sequence scoring engine
│   ├── state_manager.py        # In-memory shared state & telemetry counters
│   ├── threat_profiles.py      # ISC CPA threat actor taxonomy catalog
│   └── audit_engine.py         # Ground truth evaluation metrics engine (Precision, Recall, F1)
│
└── agents/                     # Software agent implementations
    ├── base_agent.py           # Abstract BaseSentinelAgent contract & lifecycle
    ├── employee_agent.py       # Agent 1: Normal authorized employee activities
    ├── insider_threat_agent.py # Agent 2: Fictional threat scenario generator
    ├── security_analyst_agent.py # Agent 3: Rule-based risk analysis agent
    ├── incident_response_agent.py# Agent 4: Playbook containment & state snapshots
    └── audit_reviewer_agent.py # Agent 5: Independent reviewer & FP assurance agent
```

---

## ⚖️ Academic & Ethical Simulation Guarantee
SENTINEL was engineered exclusively as an educational simulation. It does **not** inspect real network packets, access production company databases, or alter host operating system user accounts. All entities, credentials, and telemetry streams are in-memory Python structures.
