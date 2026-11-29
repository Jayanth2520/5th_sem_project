#!/usr/bin/env bash
# ═══════════════════════════════════════════════════════════════════════
#  SENTINEL v3.0 — Ubuntu One-Click Setup Script
#  Run this ONCE after copying the project from your pendrive.
#
#  Usage:
#      chmod +x setup_ubuntu.sh
#      ./setup_ubuntu.sh
# ═══════════════════════════════════════════════════════════════════════

set -e  # Exit on any error

echo ""
echo "╔══════════════════════════════════════════════════════╗"
echo "║   🛡️  SENTINEL v3.0 — Ubuntu Setup                  ║"
echo "║   Multi-Agent Cyber Defense Simulation Console       ║"
echo "╚══════════════════════════════════════════════════════╝"
echo ""

# ── Step 1: Check Python 3 ─────────────────────────────────────────
echo "▶ Checking Python 3 installation..."
if ! command -v python3 &>/dev/null; then
    echo "  Python 3 not found. Installing..."
    sudo apt update -y
    sudo apt install -y python3 python3-pip python3-venv
else
    PY_VER=$(python3 --version)
    echo "  ✅ Found: $PY_VER"
fi

# ── Step 2: Check pip ──────────────────────────────────────────────
echo "▶ Checking pip..."
if ! command -v pip3 &>/dev/null; then
    echo "  pip3 not found. Installing..."
    sudo apt install -y python3-pip
else
    echo "  ✅ pip3 found"
fi

# ── Step 3: Create virtual environment ────────────────────────────
echo "▶ Creating Python virtual environment (.venv)..."
python3 -m venv .venv
echo "  ✅ Virtual environment created at ./.venv"

# ── Step 4: Activate and install dependencies ─────────────────────
echo "▶ Installing project dependencies..."
source .venv/bin/activate
pip install --upgrade pip --quiet
pip install -r requirements.txt --quiet
echo "  ✅ All dependencies installed:"
echo "     - streamlit >= 1.32.0"
echo "     - plotly    >= 5.18.0"
echo "     - pandas    >= 2.0.0"

# ── Step 5: Verify imports ────────────────────────────────────────
echo "▶ Verifying project imports..."
python3 -c "
import sys
sys.path.insert(0, '.')
from simulation.scenarios_library import TOTAL_SCENARIOS, get_scenario_summary
from simulation.threat_profiles import THREAT_PROFILES
from orchestrator import SentinelOrchestrator
print(f'  ✅ Orchestrator OK')
print(f'  ✅ Scenario Library: {TOTAL_SCENARIOS} scenarios loaded')
print(f'  ✅ Threat Profiles: {len(THREAT_PROFILES)} profiles loaded')
"

# ── Step 6: Run automated tests ───────────────────────────────────
echo "▶ Running automated test suite..."
python3 tests.py 2>&1 | tail -5
echo ""

# ── Done ──────────────────────────────────────────────────────────
echo "╔══════════════════════════════════════════════════════╗"
echo "║  ✅ SETUP COMPLETE                                   ║"
echo "║                                                      ║"
echo "║  To launch SENTINEL, run:                            ║"
echo "║      ./run.sh                                        ║"
echo "║                                                      ║"
echo "║  Or manually:                                        ║"
echo "║      source .venv/bin/activate                       ║"
echo "║      streamlit run app.py                            ║"
echo "╚══════════════════════════════════════════════════════╝"
echo ""
