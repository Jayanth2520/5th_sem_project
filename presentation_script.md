# 🎓 SENTINEL: Presentation & Viva Defense Preparation Guide

---

## 📋 1. Project Abstract
**SENTINEL** is an interactive, multi-agent cybersecurity operations center (SOC) simulator designed to model corporate insider threat dynamics, autonomous telemetry analysis, and incident containment. The architecture implements **6 distinct software agents**—Simulation Orchestrator, Employee Activity Agent, Threat Actor Simulation Agent, Security Analyst Agent, Incident Response Agent, and Audit/Reviewer Agent—cooperating via formal lifecycle contracts and an observable inter-agent handoff ledger. Fictional threat profiles are modeled directly on the **ISC CPA "Threat Agents in Cybersecurity"** curriculum. Telemetry events are evaluated via a transparent, deterministic rule-based scoring engine (0–100 risk score), rejecting black-box generative AI in favor of verifiable auditability and zero hallucination risk. An enterprise-grade Streamlit and Plotly dashboard delivers live KPI metrics, dynamic event streams, incident containment diffs, ground-truth confusion matrix analytics, and RFC-4180 compliance CSV exports.

---

## 🎯 2. Project Objectives & Engineering Highlights
1. **Model Realistic Insider Threat Vectors**: Safely simulate nuanced insider scenarios (malicious restricted access, negligent storage leaks, persistent brute-force attempts, contractor boundary breaches, and multi-stage attack chains) within an isolated, in-memory sandbox.
2. **Implement Formal Multi-Agent Collaboration**: Design 6 distinct software agents with explicit boundaries, status lifecycles (`IDLE`, `RUNNING`, `COMPLETED`, `FAILED`), and observable handoffs (`AgentHandoffRecord`).
3. **Decouple Domain Personas from Software Agents**: Separate fictional threat actor archetypes (derived from ISC CPA categories) from software multi-agent components.
4. **Ensure Explainable Risk Scoring**: Provide fully deterministic scoring rules with explicit point-value breakdowns (clamped 0–100), human-readable rationale, and conceptual MITRE ATT&CK mappings.
5. **Independent Review & False-Positive Assurance**: Implement a dedicated Audit/Reviewer Agent to verify containment proportionality and audit false positives on benign exceptions.
6. **Deliver an Enterprise SOC Console**: Build a high-density, authoritative dark-mode operations dashboard (CrowdStrike / Splunk aesthetic) without cartoonish graphics or vibe-coding emojis.
7. **Portability & Zero-Cost Guarantee**: 100% offline, pure-Python architecture. Zero API keys, zero cloud dependencies, and zero paid services.

---

## 🏗️ 3. Multi-Agent System Architecture

```
[Simulation Orchestrator (AGT-ORCH-01)]
           │
           ▼ (Run ID & Correlation ID Dispatch)
┌──────────────────────────────────────────────┐
│ [Employee Agent]   OR   [Threat Actor Agent] │
└──────────────────────────────────────────────┘
           │
           ▼ (Observable Handoff: Raw Telemetry Stream)
[Security Analyst Agent (AGT-ANAL-01)] (Rule Scoring & Multi-Event Sequence Correlation)
           │
           ▼ (Observable Handoff: Escalated Alerts Score >= 50)
[Incident Response Agent (AGT-IR-01)] (Simulated Playbooks & Before/After State Snapshots)
           │
           ▼ (Observable Handoff: Containment Tickets)
[Audit / Reviewer Agent (AGT-AUDIT-01)] (Independent Verification & FP Audit)
           │
           ▼
[Simulation State Manager] & [Ground Truth Evaluation Metrics Engine]
```

### The 6 Cooperating Software Agents

| Agent ID | Agent Name | Formal Boundary & Responsibility |
| :--- | :--- | :--- |
| `AGT-ORCH-01` | **Simulation Orchestrator** | Manages execution runs (`RUN-XXXX`), correlation contexts, and routes pipeline execution across agents. |
| `AGT-EMP-01` | **Employee Activity Agent** | Generates baseline legitimate telemetry adhering to Role-Based Access Control (RBAC) boundaries (`PROF-LEG-01`). |
| `AGT-THR-01` | **Threat Actor Simulation Agent** | Simulates safe, predefined threat scenarios across 6 ISC CPA categories (Malicious, Negligent, Cybercriminal, Espionage, Benign Exception). |
| `AGT-ANAL-01` | **Security Analyst Agent** | Ingests events, evaluates 12 deterministic rules, performs multi-event sequence correlation, and maps to MITRE ATT&CK. |
| `AGT-IR-01` | **Incident Response Agent** | Activates on High/Critical events (Score &ge; 50). Executes simulated playbooks, captures before/after state snapshots, and records containment tickets. |
| `AGT-AUDIT-01` | **Audit / Reviewer Agent** | Independently audits incident tickets, checks evidence-to-alert consistency, evaluates proportionality, and flags potential false positives. |

---

## ⏱️ 4. Three-Minute Presentation Script

### **[0:00 - 0:45] Introduction & The Insider Threat Problem**
> *"Respected evaluators and professors, good morning. Today I am presenting **SENTINEL: Multi-Agent Corporate Espionage & Security Operations Center Simulator**.*  
> *In cybersecurity, traditional firewalls protect against external threats, but over 30% of critical corporate breaches originate from trusted insiders—such as disgruntled employees, careless contractors, or compromised credentials.*  
> *To study and detect these threats safely without risking real corporate infrastructure, we developed SENTINEL: a fully offline, multi-agent cybersecurity operations simulator built with Python, Streamlit, and Plotly."*

### **[0:45 - 1:30] Software Multi-Agents vs. ISC CPA Threat Personas**
> *"A central design principle of our project is the strict separation between **Software Multi-Agents** and **Cybersecurity Threat Actors**.*  
> *From the software perspective, SENTINEL implements **6 cooperating software agents**: the Simulation Orchestrator, Employee Agent, Threat Actor Simulation Agent, Security Analyst Agent, Incident Response Agent, and an independent Audit Reviewer Agent. Every agent maintains formal lifecycle states, metric counters, and an observable inter-agent handoff ledger.*  
> *From the cybersecurity domain perspective, we modeled threat actors directly after the **ISC CPA 'Threat Agents in Cybersecurity' curriculum**—incorporating Malicious Insiders, Negligent Handlers, External Cybercriminals, Espionage Operatives, and Benign Exceptions."*

### **[1:30 - 2:30] Live Demonstration Walkthrough**
*(Click '🎯 Scenario Control Matrix' tab)*  
> *"Let us demonstrate three distinct operational scenarios:*
> 1. *First, **Baseline Workday Activity**: The Employee Agent generates routine file reads. The Analyst calculates a score of 0 to 10. Everything is allowed, showing zero false alarms.*
> 2. *Second, **Multi-Stage Attack Chain**: Here, an Espionage Operative performs internal reconnaissance, attempts restricted access, stages files via bulk export, and attempts outbound exfiltration. The Analyst correlates this sequence, applies Rule CORR-01, spikes the risk score to 85 (Critical), and blocks the transfer. The Incident Response Agent immediately executes containment and captures before/after account state snapshots.*
> 3. *Third, **Benign Maintenance Exception**: A DevOps engineer accesses deployment runbooks at 02:30 AM to fix an outage. Notice that although an off-hours timing anomaly is flagged (+10 points), the total score remains low (20), access is permitted, and our Audit Reviewer Agent verifies this as an approved exception rather than an adversarial breach."*

### **[2:30 - 3:00] Evaluation Metrics & Conclusion**
*(Click '📈 Audit & Simulation Evaluation' tab)*  
> *"Under our Audit tab, evaluators can inspect real **Simulation Evaluation Metrics**: Ground Truth Confusion Matrix, Precision, Recall, and F1-Score calculated across our ground-truth labeled scenarios.*  
> *Every telemetry stream, incident dossier, and agent handoff can be exported as RFC-4180 CSV files.*  
> *SENTINEL is 100% offline, uses deterministic rule-based analysis without black-box AI, and has 124 passing automated tests. Thank you, and I look forward to your questions."*

---

## ❓ 5. Top 12 Viva Questions & Comprehensive Technical Answers

### **Q1: Why did you choose a deterministic rule-based scoring engine instead of generative AI or machine learning?**
**Answer:**  
In enterprise Security Operations Centers (SOCs), **explainability, determinism, and auditability** are paramount. Black-box machine learning models and generative LLMs can hallucinate, suffer from non-deterministic variance, and cannot easily provide an unassailable audit trail required by regulatory frameworks (like GDPR, HIPAA, or ISO 27001). Our rule-based scoring engine uses documented, additive point weights (e.g. +40 for permission violation, +25 for bulk copy, +15 for repeated failures) clamped to 0–100. Every decision includes explicit rule identifiers (`RULE-AUTH-01`), point contributions, and human-readable explanations.

---

### **Q2: What is the difference between your Software Multi-Agents and your Threat Actors?**
**Answer:**  
This is a vital domain distinction:
- **Cybersecurity Threat Actor (Persona):** Represents a fictional human adversary archetype defined by motivations, capability level, and access assumptions (derived from the ISC CPA curriculum, such as Malicious Insider, Negligent Handler, or Competitor Espionage Operative).
- **Software Multi-Agent (Engineering Component):** Represents an autonomous software module implemented as a Python class inheriting from `BaseSentinelAgent`. Each agent has a dedicated responsibility (Orchestration, Telemetry Generation, Risk Analysis, Playbook Response, or Audit Review), its own lifecycle state (`IDLE`, `RUNNING`, `COMPLETED`), and emits observable handoff records.

---

### **Q3: How do your agents communicate and synchronize state?**
**Answer:**  
Agents communicate through a shared `SimulationState` object managed by the `SentinelOrchestrator`. Rather than opaque global variables, every inter-agent task dispatch creates an observable `AgentHandoffRecord` containing:
- Unique `Handoff ID` (`HND-XXXX`)
- Traceable `Run ID` (`RUN-XXXX`) and `Correlation ID` (`CORR-XXXX`)
- Timestamp, source agent (`from_agent`), target agent (`to_agent`), task type, payload count, and structured evidence keys.
This provides a complete, verifiable audit trail of how data moves from generation &rarr; analysis &rarr; containment &rarr; independent review.

---

### **Q4: How does the system handle sequence correlation across multiple events?**
**Answer:**  
In `agents/security_analyst_agent.py`, the Security Analyst Agent inspects the incoming event sequence grouped by actor and correlation ID. In scenario 8 (Multi-Stage Killchain), it detects the progression from internal reconnaissance (`RULE-RECON-01`) to staging (`RULE-VOL-01`) to outbound exfiltration (`RULE-EXFIL-01`). When this multi-stage sequence is identified, the agent attaches `RULE-CORR-01` ("Multi-Stage Killchain Correlated"), elevates the risk score by +15 points up to Critical severity, and tags the event with MITRE ATT&CK techniques `T1078`, `T1530`, and `T1048`.

---

### **Q5: How do you prevent false positives on legitimate after-hours work?**
**Answer:**  
Temporal anomalies are treated as **contextual indicators, not standalone attack proofs**. Under rule `RULE-TIME-01`, accessing assets outside business hours (09:00–18:00) contributes only +10 points (Low severity). If an authorized employee accesses a permitted file at 02:00 AM, the total risk score is only 10 to 20 points, well below the blocking threshold of 50. The event is allowed and flagged for review, but never blocked. In addition, our Audit Reviewer Agent verifies benign profiles (`PROF-BEN-01`) and confirms that no disruptive lockout occurs.

---

### **Q6: What role does the Audit / Reviewer Agent play?**
**Answer:**  
The `AuditReviewerAgent` acts as an independent quality assurance and compliance gatekeeper. After the Incident Response Agent generates an incident ticket, the Reviewer Agent inspects the underlying telemetry evidence. It verifies that rule triggers are present, assesses whether simulated containment was proportional, and assigns an audit verdict:
- `VALIDATED_PROPORTIONAL`: Containment matches confirmed malicious activity.
- `BENIGN_EXCEPTION_VERIFIED`: Proves temporal anomalies did not trigger disruptive lockouts.
- `NEGLIGENT_POLICY_SPILL`: Confirms policy violations without adversarial intent.
- `POTENTIAL_FALSE_POSITIVE`: Flags overreactive containment for operator review.

---

### **Q7: What is the ground truth basis for your Simulation Evaluation Metrics?**
**Answer:**  
In `simulation/audit_engine.py`, each simulated event carries ground truth labels:
- **Ground Truth Threat**: Emitted by threat profiles (`PROF-MAL-01`, `PROF-EXT-01`, `PROF-ESP-01`, `PROF-NEG-01`) or unauthorized permissions.
- **Ground Truth Benign**: Emitted by legitimate employee (`PROF-LEG-01`) or approved exceptions (`PROF-BEN-01`).
The engine compares ground truth against predicted threat decisions (High/Critical risk or Blocked decisions) to compute:
- **Precision**: $\frac{TP}{TP + FP}$
- **Recall**: $\frac{TP}{TP + FN}$
- **F1-Score**: $2 \cdot \frac{Precision \cdot Recall}{Precision + Recall}$
- **False Positive Rate**: $\frac{FP}{FP + TN}$
These are explicitly labeled as **Simulation Evaluation Metrics** to maintain academic honesty.

---

### **Q8: How does the Incident Response Agent track state changes?**
**Answer:**  
Whenever an incident ticket (`INC-XXXX`) is created, the Incident Response Agent captures **Before State** and **After State** snapshots:
- *Before State*: Records whether the account was restricted, department affiliation, and current failed attempt counts.
- *After State*: Records the updated restriction flag, session revocation status, containment playbook actions, and containment status (`CONTAINED_SIMULATED` or `EXCEPTION_LOGGED`).
These snapshots are persisted in the incident ticket and inspectable in the Incident Response Workbench.

---

### **Q9: How are the MITRE ATT&CK techniques mapped to your simulation?**
**Answer:**  
We mapped conceptual MITRE Enterprise techniques to each rule and scenario:
- **T1078 (Valid Accounts)**: Unauthorized access using legitimate credentials (`RULE-AUTH-01`).
- **T1078.004 (Cloud / Contractor Accounts)**: Contractor accessing beyond least-privilege scope (`RULE-TRUST-01`).
- **T1530 (Data from Cloud Storage)**: Bulk download or staging of corporate documents (`RULE-VOL-01`).
- **T1048 (Exfiltration Over Alternative Protocol)**: Outbound file transfer (`RULE-EXFIL-01`).
- **T1052 (Exfiltration Over Physical Medium)**: Spooling sensitive Top-Secret records to local printers (`RULE-LEAK-01`).
- **T1083 (File & Directory Discovery)**: Broad reconnaissance scanning of network shares (`RULE-RECON-01`).
- **T1110 (Brute Force)**: Repeated authentication failures (`RULE-BEHAV-01`).

---

### **Q10: What safety boundaries guarantee this does not affect real systems?**
**Answer:**  
SENTINEL is 100% self-contained:
1. **In-Memory State**: All telemetry events, employee records, and incident tickets live in Python memory (`SimulationState`).
2. **Zero OS Interaction**: Account "lockout" simply flips an in-memory boolean `employee.is_restricted = True`. No Windows user accounts, active directory domains, or OS credentials are ever accessed.
3. **No Network Access**: The engine does not send network packets or connect to remote servers; all data is synthetic.

---

### **Q11: What testing methodology did you implement?**
**Answer:**  
We engineered an automated test suite in [`tests.py`](file:///tests.py) containing **124 automated test assertions** across 19 distinct test sections. It validates:
- Role-based access permission matrices
- Score clamping [0, 100] and monotonic ordering
- All 9 scenarios and chained attack sequences
- Multi-agent lifecycle status and observable handoffs
- Reviewer audit verdicts and before/after state snapshots
- Ground-truth evaluation metrics calculation
- RFC-4180 CSV export integrity and round-trip verification
All 124 tests pass with zero failures.

---

### **Q12: If you had another month to expand the project, what would you add?**
**Answer:**  
1. **Local LLM Co-Pilot (Optional)**: Connect a local, open-weight LLM (e.g. Llama 3 via Ollama) to draft natural language incident executive briefings based on the deterministic evidence keys.
2. **Interactive Attack Path Graph**: Use NetworkX or PyVis to visualize lateral movement paths across department file repositories in real-time.
3. **Embedded SQLite Telemetry Store**: Store historical telemetry runs in a local SQLite database for cross-run regression analysis.
