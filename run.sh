#!/usr/bin/env bash
# ═══════════════════════════════════════════════════════════════════════
#  SENTINEL v3.0 — Ubuntu Launch Script
#  Activates the virtual environment and starts the Streamlit dashboard.
#
#  Usage:
#      ./run.sh
#      ./run.sh --port 8502        (custom port)
# ═══════════════════════════════════════════════════════════════════════

PORT="${1:-8501}"

# Parse --port flag if provided
while [[ "$#" -gt 0 ]]; do
    case $1 in
        --port) PORT="$2"; shift ;;
    esac
    shift
done

# Check virtual environment exists
if [ ! -d ".venv" ]; then
    echo ""
    echo "  ❌ Virtual environment not found."
    echo "  Please run setup first:  ./setup_ubuntu.sh"
    echo ""
    exit 1
fi

echo ""
echo "╔══════════════════════════════════════════════════════╗"
echo "║   🛡️  SENTINEL v3.0 — Launching Dashboard           ║"
echo "╚══════════════════════════════════════════════════════╝"
echo ""
echo "  Activating virtual environment..."
source .venv/bin/activate

echo "  Starting Streamlit on port $PORT..."
echo "  Open your browser at: http://localhost:$PORT"
echo ""
echo "  Press Ctrl+C to stop the server."
echo ""

streamlit run app.py --server.port "$PORT" --server.headless true
