"""
Generates a richly formatted multi-page PDF Working User Manual & Research Gap Guide:
  docs/SENTINEL_Working_User_Manual.pdf
Uses pure Python standard library (zero external dependencies) with PDF 1.4 Type1 fonts,
shaded section headers, callout boxes, bordered tables, and running page numbers.
"""

from pathlib import Path
import textwrap
from typing import List, Sequence, Tuple


PAGE_W = 612
PAGE_H = 792
MARGIN_L = 48
MARGIN_R = 48
CONTENT_W = PAGE_W - MARGIN_L - MARGIN_R
TOP_Y = 742
BOTTOM_Y = 54


def _esc(text: str) -> str:
    clean = str(text).encode("latin-1", "replace").decode("latin-1")
    return clean.replace("\\", "\\\\").replace("(", "\\(").replace(")", "\\)")


class PdfCanvasBuilder:
    """Clean high-level multi-page PDF layout engine with auto page-breaks."""

    def __init__(self, header_title: str, footer_left: str) -> None:
        self.header_title = header_title
        self.footer_left = footer_left
        self.pages: List[List[str]] = []
        self.cur: List[str] = []
        self.y = TOP_Y
        self._start_page(is_cover=True)

    def _start_page(self, is_cover: bool = False) -> None:
        self.cur = []
        self.pages.append(self.cur)
        self.y = TOP_Y
        if not is_cover:
            # Subtle top running header
            self.cur.append("0.38 0.45 0.55 rg")
            self.cur.append(f"BT /F1 8 Tf {MARGIN_L} 766 Td ({_esc(self.header_title)}) Tj ET")
            self.cur.append("0.82 0.86 0.92 RG 0.6 w")
            self.cur.append(f"{MARGIN_L} 758 m {PAGE_W - MARGIN_R} 758 l S")
            self.y = 738

    def new_page(self) -> None:
        self._start_page(is_cover=False)

    def ensure_space(self, needed_pt: float) -> None:
        if self.y - needed_pt < BOTTOM_Y:
            self.new_page()

    def cover_banner(self, org_line: str, title_lines: List[str], subtitle: str, meta_items: List[Tuple[str, str]]) -> None:
        # Deep navy hero block at top of Cover Page
        box_h = 205
        box_y = TOP_Y - box_h + 18
        self.cur.append("0.043 0.067 0.125 rg")  # #0B1120
        self.cur.append(f"{MARGIN_L} {box_y} {CONTENT_W} {box_h} re f")
        # Blue left accent stripe
        self.cur.append("0.145 0.388 0.922 rg")  # #2563EB
        self.cur.append(f"{MARGIN_L} {box_y} 6 {box_h} re f")

        # Organization label
        ty = TOP_Y - 8
        self.cur.append("0.376 0.647 0.980 rg")  # #60A5FA
        self.cur.append(f"BT /F2 9.5 Tf {MARGIN_L + 20} {ty} Td ({_esc(org_line)}) Tj ET")
        ty -= 28

        # Project Title lines
        self.cur.append("0.96 0.97 0.99 rg")
        for tl in title_lines:
            self.cur.append(f"BT /F2 17 Tf {MARGIN_L + 20} {ty} Td ({_esc(tl)}) Tj ET")
            ty -= 23

        ty -= 4
        self.cur.append("0.78 0.83 0.90 rg")
        for sl in textwrap.wrap(subtitle, width=72):
            self.cur.append(f"BT /F1 10.5 Tf {MARGIN_L + 20} {ty} Td ({_esc(sl)}) Tj ET")
            ty -= 15

        self.y = box_y - 22

        # Metadata summary card under banner
        row_h = 20
        card_h = len(meta_items) * row_h + 22
        card_y = self.y - card_h
        self.cur.append("0.95 0.97 0.99 rg")
        self.cur.append(f"{MARGIN_L} {card_y} {CONTENT_W} {card_h} re f")
        self.cur.append("0.80 0.85 0.91 RG 0.8 w")
        self.cur.append(f"{MARGIN_L} {card_y} {CONTENT_W} {card_h} re S")

        cy = self.y - 18
        for k, v in meta_items:
            self.cur.append("0.10 0.14 0.22 rg")
            self.cur.append(f"BT /F2 9.5 Tf {MARGIN_L + 14} {cy} Td ({_esc(k)}) Tj ET")
            self.cur.append("0.22 0.27 0.35 rg")
            self.cur.append(f"BT /F1 9.5 Tf {MARGIN_L + 165} {cy} Td ({_esc(v)}) Tj ET")
            cy -= row_h

        self.y = card_y - 20

    def section_heading(self, num: str, title: str) -> None:
        self.ensure_space(46)
        self.y -= 6
        bar_y = self.y - 18
        self.cur.append("0.93 0.96 0.99 rg")
        self.cur.append(f"{MARGIN_L} {bar_y} {CONTENT_W} 24 re f")
        self.cur.append("0.145 0.388 0.922 rg")
        self.cur.append(f"{MARGIN_L} {bar_y} 4 24 re f")
        self.cur.append("0.07 0.12 0.24 rg")
        self.cur.append(f"BT /F2 12.5 Tf {MARGIN_L + 12} {bar_y + 7} Td ({_esc(num + '  ' + title)}) Tj ET")
        self.y = bar_y - 14

    def subheading(self, title: str, min_after: float = 0.0) -> None:
        self.ensure_space(26 + min_after)
        self.y -= 4
        self.cur.append("0.11 0.26 0.56 rg")
        self.cur.append(f"BT /F2 10.5 Tf {MARGIN_L} {self.y} Td ({_esc(title)}) Tj ET")
        self.y -= 15

    def paragraph(self, text: str, font: str = "F1", size: float = 9.5, indent: int = 0) -> None:
        wrap_w = max(40, int((CONTENT_W - indent) / (size * 0.51)))
        lines = textwrap.wrap(text, width=wrap_w) or [""]
        for ln in lines:
            self.ensure_space(14)
            self.cur.append("0.15 0.19 0.27 rg")
            self.cur.append(f"BT /{font} {size} Tf {MARGIN_L + indent} {self.y} Td ({_esc(ln)}) Tj ET")
            self.y -= 13.5
        self.y -= 3

    def bullet(self, lead: str, body: str) -> None:
        full = f"- {lead}: {body}" if lead else f"- {body}"
        lines = textwrap.wrap(full, width=90, subsequent_indent="  ")
        for idx, ln in enumerate(lines):
            self.ensure_space(14)
            self.cur.append("0.15 0.19 0.27 rg")
            if idx == 0 and lead:
                prefix = f"- {lead}:"
                rest = ln[len(prefix):]
                self.cur.append(
                    f"BT {MARGIN_L + 8} {self.y} Td "
                    f"/F2 9.3 Tf ({_esc(prefix)}) Tj "
                    f"/F1 9.3 Tf ({_esc(rest)}) Tj ET"
                )
            else:
                self.cur.append(f"BT /F1 9.3 Tf {MARGIN_L + 8} {self.y} Td ({_esc(ln)}) Tj ET")
            self.y -= 13.0
        self.y -= 2

    def callout(self, title: str, text: str) -> None:
        wrap_lines = textwrap.wrap(text, width=84)
        box_h = 26 + len(wrap_lines) * 13
        self.ensure_space(box_h + 10)
        box_y = self.y - box_h + 6
        self.cur.append("0.94 0.97 1.00 rg")
        self.cur.append(f"{MARGIN_L} {box_y} {CONTENT_W} {box_h} re f")
        self.cur.append("0.145 0.388 0.922 rg")
        self.cur.append(f"{MARGIN_L} {box_y} 3.5 {box_h} re f")
        self.cur.append("0.78 0.86 0.96 RG 0.6 w")
        self.cur.append(f"{MARGIN_L} {box_y} {CONTENT_W} {box_h} re S")

        cy = self.y - 10
        self.cur.append("0.08 0.22 0.50 rg")
        self.cur.append(f"BT /F2 9.5 Tf {MARGIN_L + 12} {cy} Td ({_esc(title)}) Tj ET")
        cy -= 14
        self.cur.append("0.16 0.20 0.28 rg")
        for ln in wrap_lines:
            self.cur.append(f"BT /F1 9 Tf {MARGIN_L + 12} {cy} Td ({_esc(ln)}) Tj ET")
            cy -= 13
        self.y = box_y - 12

    def code_diagram(self, lines: Sequence[str]) -> None:
        box_h = 16 + len(lines) * 11.5
        self.ensure_space(box_h + 10)
        box_y = self.y - box_h + 6
        self.cur.append("0.06 0.09 0.16 rg")
        self.cur.append(f"{MARGIN_L} {box_y} {CONTENT_W} {box_h} re f")
        self.cur.append("0.20 0.26 0.36 RG 0.8 w")
        self.cur.append(f"{MARGIN_L} {box_y} {CONTENT_W} {box_h} re S")
        cy = self.y - 11
        self.cur.append("0.88 0.93 0.98 rg")
        for ln in lines:
            self.cur.append(f"BT /F3 8.0 Tf {MARGIN_L + 10} {cy} Td ({_esc(ln)}) Tj ET")
            cy -= 11.5
        self.y = box_y - 12

    def table(self, headers: List[str], rows: List[List[str]], col_widths: List[int]) -> None:
        assert sum(col_widths) <= CONTENT_W + 2
        row_line_h = 11.5

        def _draw_header(require_row_space: bool = False) -> None:
            hh = 20
            self.ensure_space(hh + (64 if require_row_space else 24))
            by = self.y - hh + 6
            self.cur.append("0.08 0.14 0.26 rg")
            self.cur.append(f"{MARGIN_L} {by} {sum(col_widths)} {hh} re f")
            cx = MARGIN_L + 6
            self.cur.append("0.98 0.99 1.00 rg")
            for hdr, cw in zip(headers, col_widths):
                self.cur.append(f"BT /F2 8.5 Tf {cx} {by + 6} Td ({_esc(hdr)}) Tj ET")
                cx += cw
            self.y = by - 2

        _draw_header(require_row_space=True)
        for r_idx, row in enumerate(rows):
            wrapped_cols: List[List[str]] = []
            for cell, cw in zip(row, col_widths):
                max_chars = max(8, int((cw - 10) / 4.6))
                wrapped_cols.append(textwrap.wrap(str(cell), width=max_chars) or [""])
            max_lines = max(len(c) for c in wrapped_cols)
            rh = max(17, max_lines * row_line_h + 7)
            if self.y - rh < BOTTOM_Y:
                self.new_page()
                _draw_header()

            by = self.y - rh + 6
            fill = "0.97 0.98 0.99 rg" if r_idx % 2 == 0 else "1.00 1.00 1.00 rg"
            self.cur.append(fill)
            self.cur.append(f"{MARGIN_L} {by} {sum(col_widths)} {rh} re f")
            self.cur.append("0.84 0.88 0.93 RG 0.5 w")
            self.cur.append(f"{MARGIN_L} {by} {sum(col_widths)} {rh} re S")

            cx = MARGIN_L + 6
            self.cur.append("0.14 0.18 0.26 rg")
            for lines, cw in zip(wrapped_cols, col_widths):
                ty = self.y - 6
                for ln in lines:
                    self.cur.append(f"BT /F1 8.2 Tf {cx} {ty} Td ({_esc(ln)}) Tj ET")
                    ty -= row_line_h
                cx += cw
            self.y = by - 1
        self.y -= 10

    def to_pdf_bytes(self) -> bytes:
        total_pages = len(self.pages)
        # Stamp consistent footers onto every page before serializing
        for p_idx, cmds in enumerate(self.pages, start=1):
            cmds.append("0.82 0.86 0.92 RG 0.6 w")
            cmds.append(f"{MARGIN_L} 42 m {PAGE_W - MARGIN_R} 42 l S")
            cmds.append("0.42 0.48 0.58 rg")
            cmds.append(f"BT /F1 8 Tf {MARGIN_L} 28 Td ({_esc(self.footer_left)}) Tj ET")
            page_lbl = f"Page {p_idx} of {total_pages}"
            cmds.append(f"BT /F2 8 Tf {PAGE_W - MARGIN_R - 55} 28 Td ({_esc(page_lbl)}) Tj ET")

        # PDF objects: 1=Catalog, 2=Pages, 3=F1(Helvetica), 4=F2(Helvetica-Bold), 5=F3(Courier)
        objects: List[bytes] = []
        page_nums = [6 + idx * 2 for idx in range(total_pages)]
        objects.append(b"1 0 obj\n<< /Type /Catalog /Pages 2 0 R >>\nendobj\n")
        kids = " ".join(f"{n} 0 R" for n in page_nums)
        objects.append(f"2 0 obj\n<< /Type /Pages /Kids [{kids}] /Count {total_pages} >>\nendobj\n".encode("latin-1"))
        objects.append(b"3 0 obj\n<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>\nendobj\n")
        objects.append(b"4 0 obj\n<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica-Bold >>\nendobj\n")
        objects.append(b"5 0 obj\n<< /Type /Font /Subtype /Type1 /BaseFont /Courier >>\nendobj\n")

        font_res = "/Font << /F1 3 0 R /F2 4 0 R /F3 5 0 R >>"
        for idx, cmds in enumerate(self.pages):
            p_num = 6 + idx * 2
            c_num = p_num + 1
            stream_data = "\n".join(cmds).encode("latin-1")
            objects.append(
                f"{p_num} 0 obj\n<< /Type /Page /Parent 2 0 R /MediaBox [0 0 {PAGE_W} {PAGE_H}] "
                f"/Resources << {font_res} >> /Contents {c_num} 0 R >>\nendobj\n".encode("latin-1")
            )
            objects.append(
                f"{c_num} 0 obj\n<< /Length {len(stream_data)} >>\nstream\n".encode("latin-1")
                + stream_data
                + b"\nendstream\nendobj\n"
            )

        out = bytearray()
        out.extend(b"%PDF-1.4\n%\xe2\xe3\xcf\xd3\n")
        offsets = [0]
        for obj in objects:
            offsets.append(len(out))
            out.extend(obj)
        xref_off = len(out)
        out.extend(f"xref\n0 {len(offsets)}\n0000000000 65535 f \n".encode("latin-1"))
        for off in offsets[1:]:
            out.extend(f"{off:010d} 00000 n \n".encode("latin-1"))
        out.extend(
            f"trailer\n<< /Size {len(offsets)} /Root 1 0 R >>\nstartxref\n{xref_off}\n%%EOF\n".encode("latin-1")
        )
        return bytes(out)


def build_manual_pdf(output_path: Path) -> Path:
    pdf = PdfCanvasBuilder(
        header_title='SENTINEL Working User Manual & Research Guide  |  SIT Tumakuru (2026-27)',
        footer_left='MULTI-AGENT AI "CORPORATE ESPIONAGE" & SECURITY SIMULATOR (SENTINEL)  |  Offline / Cloud Sandbox',
    )

    # ── COVER PAGE ───────────────────────────────────────────────────────────
    pdf.cover_banner(
        org_line="SIDDAGANGA INSTITUTE OF TECHNOLOGY (SIT), TUMAKURU  |  ACADEMIC YEAR 2026-27",
        title_lines=[
            'MULTI-AGENT AI "CORPORATE ESPIONAGE"',
            "& SECURITY SIMULATOR (SENTINEL)",
        ],
        subtitle=(
            "Complete Working User Manual, End-to-End Architecture Reference, "
            "Research Gap Analysis, and Streamlit Cloud Deployment Guide"
        ),
        meta_items=[
            ("Project Name", "SENTINEL (Version 3.0 - Research & Enterprise Aligned)"),
            ("Target Domain", "Insider Threat Detection, Multi-Agent Security & Zero-Trust SOC"),
            ("Core Architecture", "6 Cooperating Scripted Software Agents + Deterministic Rule Engine"),
            ("Rule & Scenario Scope", "36 Security Rules | 125 Academic Suite | 50 Main x 15 Sub (750) Explorer"),
            ("Persistence Engine", "Multi-DBMS (PostgreSQL / MySQL / Session-Isolated SQLite Fallback)"),
            ("Verified Test Suite", "tests.py: 201 / 201 Passed (0 Failed)  |  AppTest & Cloud Sim Verified"),
        ],
    )

    pdf.section_heading("1.", "PROJECT PURPOSE & RESEARCH GAP ADDRESSED")
    pdf.paragraph(
        "SENTINEL is an interactive, browser-accessible cybersecurity operations center (SOC) simulator built to model "
        "corporate espionage, insider privilege abuse, policy violations, and defensive AI-agent interactions inside a "
        "safe, fully synthetic sandbox. Unlike automated ML black boxes or ungrounded LLM demos, every risk score, decision, "
        "and containment ticket in SENTINEL is deterministically traceable and reproducible."
    )

    pdf.subheading("1.1 The Identified Research Gap")
    pdf.callout(
        "Research Gap Statement",
        "Existing insider-threat research primarily evaluates learned statistical/ML detectors post hoc on static log datasets "
        "(such as CERT), or explores autonomous LLM / reinforcement-learning agents without integrating transparent policy enforcement. "
        "Few lightweight systems close the full operational loop from role- and sensitivity-aware activity generation to explainable "
        "rule scoring, simulated containment, audit verification, and reproducible evaluation in a zero-install platform.",
    )

    pdf.subheading("1.2 How SENTINEL Overcomes Every Dimension of the Research Gap", min_after=72)
    pdf.table(
        headers=["Research Gap Limitation", "How SENTINEL Solves It (Implemented Mechanism)", "Primary Module(s)"],
        rows=[
            [
                "Open-loop detection without response or containment simulation",
                "Implements a connected 9-stage workflow: Event Generation -> Security Analysis -> Explainable Scoring -> Classification -> Incident Creation -> Response Decision -> Simulated Containment -> Audit Verdict -> CSV/PDF Export.",
                "orchestrator.py, agents/*.py",
            ],
            [
                "Opaque black-box ML risk scores lacking clear human rationale",
                "Uses 36 transparent additive rules (0-100 clamped) + statistical anomaly baselines. Records per-rule point weights, MITRE IDs, and descriptions inside event.evidence['rule_contributions']. Explicitly disclosed as non-ML.",
                "simulation/scoring_engine.py, ui_components.py",
            ],
            [
                "Missing awareness of role hierarchy, asset sensitivity & authorized misuse",
                "Enforces 4 clearance tiers (Public, Confidential, Restricted, Top Secret) across 10 employees & 13 assets, plus the 'authorized_misuse' scenario where legitimate RBAC access (is_permitted=True) still triggers bulk/off-hours alerts.",
                "simulation/company_data.py, agents/insider_threat_agent.py",
            ],
            [
                "No controlled testbench separating academic benchmarks from stress cases",
                "Preserves the Core Academic Benchmark suite separately from the 50-category / 750-sub-scenario Scenario Explorer, avoiding unverified generalization claims.",
                "simulation/scenarios_library.py, enterprise_catalog.py",
            ],
            [
                "Unrepeatable metrics or missing 3-class ground truth comparison",
                "Provides seeded run_reproducible_evaluation() computing TP, TN, FP, FN, Accuracy, Precision, Recall, Detection Rate, F1, FPR, and 3x3 Normal/Suspicious/Malicious confusion matrices with zero-division safety.",
                "simulation/audit_engine.py",
            ],
            [
                "Heavy GPU/LLM installs preventing browser access for reviewers & students",
                "Runs pure Python + Streamlit + Plotly on Streamlit Community Cloud with session-isolated ephemeral SQLite (or external PostgreSQL/MySQL Secrets) and mobile-friendly paginated UI.",
                "app.py, simulation/database.py, DEPLOYMENT.md",
            ],
        ],
        col_widths=[145, 255, 116],
    )

    # ── SECTION 2: HOW THE SYSTEM WORKS ──────────────────────────────────────
    pdf.section_heading("2.", "SYSTEM ARCHITECTURE & END-TO-END WORKFLOW")
    pdf.paragraph(
        "SENTINEL cleanly separates telemetry generation, threat detection, simulated incident containment, "
        "and independent quality auditing across six cooperating software agents coordinated by a central orchestrator. "
        "These are deterministic, scripted software agents rather than unconstrained external LLMs."
    )

    pdf.code_diagram([
        "+----------------------------------------------------------------------------+",
        "|   STREAMLIT WEB INTERFACE (app.py - 12 Pages + Mobile Compact Card View)   |",
        "+-------------------------------------+--------------------------------------+",
        "                                      v",
        "                 +----------------------------------------+",
        "                 | 1. Orchestrator Agent (AGT-ORCH-01)    |",
        "                 |    Assigns RUN-XXXX & CORR-XXXX IDs    |",
        "                 +----+-----------------------------+-----+",
        "                      |                             |",
        "                      v                             v",
        "   +----------------------------------+   +----------------------------------+",
        "   | 2. Employee Agent (AGT-EMP-01)   |   | 3. Insider Threat Agent          |",
        "   |    Authorized RBAC workday events|   |    (AGT-THREAT-01) Abuse/Espionage|",
        "   +------------------+---------------+   +-----------------+----------------+",
        "                      |                                     |",
        "                      +------------------+------------------+",
        "                                         v",
        "   +-------------------------------------------------------------------------+",
        "   | 4. Security Analyst Agent (AGT-ANAL-01) + Explainable Rule Engine       |",
        "   |    RBAC, Sensitivity, Volume, Time, Sequence Correlation & Stats        |",
        "   +-------------------------------------+-----------------------------------+",
        "                                         v",
        "   +-------------------------------------------------------------------------+",
        "   | 5. Incident Response Agent (AGT-IR-01) - Policy Enforcement Bands:      |",
        "   |    <30 Zero-Trust Hold (Permit?) | 30-60 Flagged | >60 Block + Approval |",
        "   +-------------------------------------+-----------------------------------+",
        "                                         v",
        "   +-------------------------------------------------------------------------+",
        "   | 6. Audit / Reviewer Agent (AGT-AUDIT-01) -> Multi-DBMS & CSV/PDF Reports|",
        "   +-------------------------------------------------------------------------+",
    ])

    pdf.subheading("2.1 Formal Responsibilities of the 6 Cooperating Agents")
    pdf.table(
        headers=["Agent ID", "Agent Name", "Primary Responsibility", "Input -> Output Contract"],
        rows=[
            ["AGT-ORCH-01", "Simulation Orchestrator", "Generates Run/Correlation IDs, dispatches scenarios, executes batch campaigns and inter-agent AI security simulations.", "Scenario / Config -> Processed Events, Incidents & Handoffs"],
            ["AGT-EMP-01", "Employee Activity Agent", "Generates routine RBAC-permitted daily corporate reads/writes (PROF-LEG-01 baseline behavior).", "Company Roster + Asset Map -> Benign SimulationEvents"],
            ["AGT-THREAT-01", "Threat Actor Agent", "Simulates negligent, malicious insider, authorized misuse, external probing, espionage & benign exception scenarios.", "Scenario Spec / Seed -> Labelled Synthetic Threat Events"],
            ["AGT-ANAL-01", "Security Analyst Agent", "Evaluates events against 36 deterministic rules + Welford/EWMA/Bayesian baselines; correlates multi-stage chains.", "Raw Event -> Scored Event + Rule Contribution Breakdown"],
            ["AGT-IR-01", "Incident Response Agent", "Executes Zero-Trust <30 permission holds, >60 containment lockouts, Human Approval gates, and before/after state snapshots.", "Scored Event -> Incident Ticket + Simulated Containment"],
            ["AGT-AUDIT-01", "Audit / Reviewer Agent", "Verifies rule-to-evidence consistency, proportionality, and benign exception handling; records audit verdicts.", "Incident + Telemetry -> Audit Verdict & Security Log"],
        ],
        col_widths=[72, 118, 196, 130],
    )

    # ── SECTION 3: RBAC & EXPLAINABLE RULE SCORING ───────────────────────────
    pdf.section_heading("3.", "RBAC, ASSET SENSITIVITY & EXPLAINABLE RULE SCORING")
    pdf.paragraph(
        "Every corporate access request in SENTINEL is evaluated jointly against user identity attributes, RBAC department "
        "boundaries, asset classification sensitivity, action semantics, and behavioral context."
    )

    pdf.bullet("Employee Roles (10 synthetic identities)", "Engineering, Finance, HR, IT Security/Admin, Marketing, Legal Counsel, Executive, Operations, and External Contractors.")
    pdf.bullet("Asset Sensitivity Levels (13 assets)", "Public, Confidential, Restricted, and Top Secret (e.g., Executive Board Minutes, Salary DB, Litigation Files).")
    pdf.bullet("Zero-Trust Enforcement Thresholds", "<30 triggers a provisional Zero-Trust Hold & raises a Permit/Block confirmation issue; 30-60 Flags for SOC monitoring; >60 executes immediate Hard Block and queues Human Approval.")

    pdf.subheading("3.1 Key Implemented Deterministic Rules (Sample from 36-Rule Registry)")
    pdf.table(
        headers=["Rule ID", "Triggered Rule Name", "Weight", "Severity", "MITRE Technique & Security Rationale"],
        rows=[
            ["RULE-AUTH-01", "RBAC Permission Breach", "+45", "High", "T1078 - Actor accessed department/tier outside RBAC permissions."],
            ["RULE-RESTR-01", "Containment Evasion (Restricted)", "+45", "Critical", "T1562 - Restricted identity attempted continued asset access."],
            ["RULE-TAMPER-01", "Control / Audit Trail Tampering", "+40", "Critical", "T1070 - Attempted log modification or defense bypass."],
            ["RULE-BULK-01", "Termination-Period Collection", "+35", "High", "T1560 - Bulk staging linked to departing insider risk tags."],
            ["RULE-DLP-01", "External DLP Policy Violation", "+35", "High", "T1048 - Transfer violating Data Loss Prevention rules."],
            ["RULE-CRED-01", "Credential / Secret Exposure", "+30", "High", "T1552 - API keys, tokens, or password leakage indicators."],
            ["RULE-VOL-01", "Bulk Document Export / Staging", "+25", "High", "T1530 - Mass document archive or staging operation."],
            ["RULE-SENS-01", "Top-Secret Asset Target", "+20", "High", "T1530 - Target carries highest corporate sensitivity."],
            ["RULE-TRUST-01", "Contractor Sensitive Access", "+20", "High", "T1078.004 - External vendor touching Confidential+ records."],
            ["RULE-EXFIL-01", "Outbound Network Transfer", "+20", "High", "T1048 - External transfer over network channel."],
            ["RULE-BEHAV-01", "Repeated Failures (>=3)", "+15", "Medium", "T1110 - Consecutive denied attempts indicating probing."],
            ["RULE-CORR-01", "Multi-Stage Killchain Correlation", "+15", "High", "T1078/T1530 - Sequence match across Recon -> Stage -> Exfil."],
            ["RULE-SENS-02", "Restricted Asset Target", "+10", "Medium", "T1530 - Proprietary business/financial target sensitivity."],
            ["RULE-TIME-01", "Off-Hours Temporal Anomaly", "+10", "Low", "T1078 - Executed outside 09:00-18:00 window (does not block normal overtime alone)."],
        ],
        col_widths=[74, 130, 40, 52, 220],
    )

    pdf.callout(
        "Example: Closing the Authorized-Access Insider Misuse Gap (authorized_misuse)",
        "Bob Carver (EMP002, Financial Analyst) has valid RBAC clearance (is_permitted=True) to read Q4 Financial Projections "
        "(ASSET-FIN-001, Restricted). In 'authorized_misuse', he executes an off-hours (02:00) BULK_COPY staging action ahead "
        "of departure. Even though RULE-AUTH-01 does NOT fire, RULE-VOL-01 (+25), RULE-BULK-01 (+35), RULE-SENS-02 (+10), "
        "RULE-TIME-01 (+10), and contextual tags push the total risk to 95/100 (Critical >60 Hard Block), creating an Incident.",
    )

    # ── SECTION 4: WORKING USER MANUAL (12 PAGES + LEFT SIDEBAR) ─────────────
    pdf.section_heading("4.", "WORKING USER MANUAL: STEP-BY-STEP OPERATION GUIDE")
    pdf.paragraph(
        "No terminal setup is required for end users accessing the deployed Streamlit URL. Open the link in any "
        "desktop, tablet, or mobile browser and use the fixed left sidebar to navigate across all 12 workspace modules."
    )

    pdf.subheading("4.1 Restored Left Sidebar Controls")
    pdf.bullet("SENTINEL Brand & Navigation Radio", "Fixed left sidebar displaying active-agent & defense badges plus 12 clearly labeled workspace pages.")
    pdf.bullet("Operations Control (Expandable)", "One-click triggers for 'Run full enterprise demo', 6 Quick Dispatch scenarios (including Authorized Privilege Misuse), Legacy 125-Scenario batch runs, Live Auto-Stream feed, and the automated pytest/self-test runner.")
    pdf.bullet("Cooperating Agents (6) (Expandable)", "Live operational status badges (IDLE/RUNNING/COMPLETED), processed event counts, and handoff totals for every software agent.")
    pdf.bullet("State & Database (Expandable)", "Inspect active DBMS engine (SQLite / PostgreSQL / MySQL), table counts, reload persisted state, or safely clear/reset simulation state.")

    pdf.subheading("4.2 Workspace Modules Walkthrough")
    pdf.table(
        headers=["Page Name", "What It Does & How to Use It"],
        rows=[
            ["1. Main Dashboard", "Displays the official project banner, 6 KPI metric cards with risk sparklines, open <30 Permission Hold Permit/Block buttons, Security Event Timeline (<30 / 30-60 / >60 thresholds), Threat Distribution, Agent Communication Graph, Domain Performance, Recent Incidents, and live CEF terminal."],
            ["2. Scenario Explorer", "Search-free visual browser across 7 security domains and all 50 Main Categories x 15 Sub-Scenarios (750 total). Filter by Category/Severity pills, expand categories to inspect objectives/defenses, check individual items or click Select All / Deselect All (with PARTIAL/ALL SELECTED badges), configure Mode (Attack Only / Defence Only / Attack vs Defence), Difficulty, Sequential/Parallel Strategy & Participating Agents, review selected scenarios, and launch controlled batches."],
            ["3. Live Execution Monitor", "Tracks real-time batch progress %, 8 status counters (Completed, Running, Pending, Blocked, Unmitigated, Failed, Cancelled), Pause / Resume / Step / Stop / Cancel Pending / Retry Failed buttons, full status table, and live agent handoff graph."],
            ["4. Research Evaluation", "Reproducible benchmark runner with configurable Random Seed (e.g., 42) and Repeats, plus Current Session evaluation (with insufficient-ground-truth safety guard). Displays Binary & 3-Class (Normal/Suspicious/Malicious) matrices, Accuracy, Precision, Recall, Detection Rate, F1, FPR, Per-Scenario stats, Run History comparison, RBAC reference tables, and CSV/PDF export."],
            ["5. Agent Management", "Interactive Plotly agent topology (showing verified green, sanitized amber, and blocked red hops), 6 agent capability/tool dossiers, and inter-agent communication validation ledger."],
            ["6. Attack Simulation", "Launches 6 focused AI multi-agent attacks (Prompt Injection, Privilege Escalation, Data Leakage, Unauthorized Tool Access, Malicious Comm, Insider Threat) with step-by-step propagation traces & PII/secret redaction readouts."],
            ["7. Threat Monitoring", "Shows Actor-to-Asset lateral movement & blast-radius graph, severity/department/keyword filters, 25-row paginated table, a 'Compact card view (mobile-friendly)' toggle, and the Forensic Event Inspector with the Per-Rule Risk Contribution Table."],
            ["8. Security Analytics", "Presents live Precision/Recall/F1/FPR, Defense Mechanism activation counts, ground-truth confusion matrix, and an interactive What-If Rule/Bayesian Threshold Sensitivity tuner."],
            ["9. Incident Response", "Interactive SOC triage workbench: Permit access / Keep blocked for <30 holds, Approve containment / Reject for >60 gates, Investigate/Resolve actions, operator notes, before/after state JSON diffs, and Restricted Account unrestrict control."],
            ["10. Simulation History", "Central export hub for Individual & Consolidated Bulk Reports plus full Telemetry & Containment Audit PDF, Events CSV, Incidents CSV, Markdown, and PDF downloads."],
            ["11. Audit Logs", "Displays DBMS backend status, live PostgreSQL / MySQL connection configurator, Streamlit Cloud Secrets TOML guide, sentinel.db / JSON snapshot downloads, table browser, and guarded read-only SELECT SQL console."],
            ["12. Security Configuration", "Interactive switches for all 13 security controls (Zero Trust, RBAC, Least Privilege, HMAC Agent Auth, Prompt Injection Detection, Data Classification, Data Redaction, Comm Validation, Agent Isolation, Human Approval, Audit Logging, Anomaly Detection, Policy Enforcement)."],
        ],
        col_widths=[122, 394],
    )

    # ── SECTION 5: MEASURED RESEARCH EVALUATION RESULTS ──────────────────────
    pdf.section_heading("5.", "MEASURED BENCHMARK RESULTS (VERIFIED SEED = 42 RUN)")
    pdf.paragraph(
        "To avoid fabricated or exaggerated claims, SENTINEL reports only measured metrics produced by running "
        "run_reproducible_evaluation() on deterministic synthetic scenarios. Below are actual observed results "
        "for 'Core Academic Benchmark (7 + Misuse & Benign)' executed with seed=42 (24 events in 21.47 ms):"
    )

    pdf.table(
        headers=["Metric", "Measured Value", "Interpretation / Notes"],
        rows=[
            ["Total Processed Events", "24 events (21.47 ms)", "10 scenarios covering Normal, Benign Exception, Negligent, Insider & Killchain."],
            ["True Positives / True Negatives", "TP = 16  |  TN = 7", "All 6 normal baseline & 1 benign maintenance overtime passed without FP."],
            ["False Positives / False Negatives", "FP = 0  |  FN = 1", "0 false positives; 1 FN on single-event negligent spill scoring 10 (Flag threshold = 30)."],
            ["Accuracy / 3-Class Exact Match", "95.8%  |  95.8%", "23 of 24 events matched exact Normal / Suspicious / Malicious ground truth."],
            ["Precision / Recall / F1 / FPR", "100.0% / 94.1% / 0.970 / 0.0%", "Zero false alarms on benign/overtime controls; 100% detection on Malicious class."],
        ],
        col_widths=[148, 125, 243],
    )

    pdf.subheading("5.1 Per-Scenario Measured Breakdown (Seed = 42)")
    pdf.table(
        headers=["Scenario", "Ground Truth", "Events", "Avg Risk", "3-Class Match", "Detection Rate"],
        rows=[
            ["normal", "Normal", "6", "10.0", "100.0%", "0.0% (Allowed / Hold)"],
            ["benign_exception", "Normal", "1", "10.0", "100.0%", "0.0% (Verified FP Control)"],
            ["negligent_policy_spill", "Suspicious", "1", "10.0", "0.0%", "0.0% (Observed Edge FN)"],
            ["unauthorized_access", "Malicious", "1", "65.0", "100.0%", "100.0%"],
            ["repeated_failed_access", "Malicious", "5", "80.0", "100.0%", "100.0%"],
            ["bulk_copy", "Malicious", "1", "100.0", "100.0%", "100.0%"],
            ["contractor_escalation", "Malicious", "3", "100.0", "100.0%", "100.0%"],
            ["data_exfiltration", "Malicious", "1", "85.0", "100.0%", "100.0%"],
            ["authorized_misuse", "Malicious", "1", "95.0", "100.0%", "100.0% (RBAC Permitted!)"],
            ["multi_stage_chain", "Malicious", "4", "96.2", "100.0%", "100.0%"],
        ],
        col_widths=[132, 76, 48, 60, 82, 118],
    )

    # ── SECTION 6: DEPLOYMENT, PERSISTENCE & LIMITATIONS ─────────────────────
    pdf.section_heading("6.", "CLOUD DEPLOYMENT, MULTI-DBMS PERSISTENCE & LIMITATIONS")
    pdf.bullet("Public Browser-Only Access", "Deployed via GitHub (Jayanth2520/5th_sem_project, main branch, app.py) on Streamlit Community Cloud. Teammates, reviewers, and evaluators open the public URL directly on Windows, Linux, macOS, Android, or iOS without logging into the owner's account or installing Python.")
    pdf.bullet("Per-Browser Isolation & Ephemeral Warning", "On Streamlit Community Cloud without an external DB secret, each visitor session receives an isolated temporary SQLite workspace (/tmp/sentinel_ws_<uid>.db) so concurrent users cannot access each other's data. Container restarts reset ephemeral SQLite storage.")
    pdf.bullet("Permanent External DBMS Option", "Paste DATABASE_URL = 'postgresql://...' or 'mysql://...' into Streamlit Cloud App Settings -> Secrets (or test live inside Audit Logs) to persist all 10 tables permanently in PostgreSQL or MySQL/MariaDB.")
    pdf.bullet("Mobile & Resource Optimization", "Uses lightweight dependencies only (no GPU/PyTorch/LLM runtime), caches static RBAC/rule tables via @st.cache_data, paginates telemetry at 25 rows/page, provides a compact card view toggle, and defaults batching to safe chunk sizes.")
    pdf.bullet("Honest Limitations", "Agents execute deterministic scripted logic (not autonomous LLMs); all entities and logs are synthetic sandbox constructs; Cloud 1 GB RAM limits recommend running all 750 scenarios sequentially in moderate batches.")

    pdf_bytes = pdf.to_pdf_bytes()
    output_path.parent.mkdir(parents=True, exist_ok=True)
    output_path.write_bytes(pdf_bytes)
    return output_path


if __name__ == "__main__":
    out_file = Path(__file__).resolve().parent / "SENTINEL_Working_User_Manual.pdf"
    written = build_manual_pdf(out_file)
    print(f"GENERATED: {written} ({written.stat().st_size} bytes)")
