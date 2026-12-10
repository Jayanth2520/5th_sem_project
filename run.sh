#!/usr/bin/env bash
# ═══════════════════════════════════════════════════════════════════════
#  SENTINEL v3.0 — Ubuntu Launch Script
#  Activates the virtual environment and starts the Streamlit dashboard.
#
#  Usage:
#      ./run.sh
#      ./run.sh --port 8502        (custom port)
# ═══════════════════════════════════════════════════════════════════════

PORT="8501"
HEADLESS="false"

# Parse flags if provided
while [[ "$#" -gt 0 ]]; do
    case $1 in
        --port) PORT="$2"; shift ;;
        --headless) HEADLESS="true" ;;
        *)
            if [[ "$1" =~ ^[0-9]+$ ]]; then
                PORT="$1"
            fi
            ;;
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

# If requested port is already in use, pick the next available port automatically
FREE_PORT=$(python - "$PORT" <<'PY'
import socket, sys
p = int(sys.argv[1])
while p < 8600:
    with socket.socket(socket.AF_INET6, socket.SOCK_STREAM) as s:
        try:
            s.bind(("::", p))
            print(p)
            break
        except OSError:
            p += 1
else:
    print(sys.argv[1])
PY
)
if [ "$FREE_PORT" != "$PORT" ]; then
    echo "  ⚠️  Port $PORT is already in use; using free port $FREE_PORT instead."
    PORT="$FREE_PORT"
fi

echo "  Starting Streamlit on port $PORT..."
echo "  Open your browser at: http://localhost:$PORT"
echo ""
echo "  Press Ctrl+C to stop the server (avoid Ctrl+Z, which pauses it)."
echo ""

streamlit run app.py --server.port "$PORT" --server.headless "$HEADLESS"
