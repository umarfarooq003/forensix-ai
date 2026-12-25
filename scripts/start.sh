#!/usr/bin/env bash
# Start the ForensiX AI backend and dashboard as separate processes.
set -euo pipefail

PROJECT_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$PROJECT_ROOT"

GREEN='\033[0;32m'; YELLOW='\033[1;33m'; RED='\033[0;31m'; NC='\033[0m'

if [ -d ".venv" ]; then
    # shellcheck disable=SC1091
    source .venv/bin/activate
else
    echo -e "${YELLOW}No .venv found - using the system Python. Run ./scripts/setup.sh first for an isolated install.${NC}"
fi

API_HOST="${FORENSIX_API_HOST:-127.0.0.1}"
API_PORT="${FORENSIX_API_PORT:-8000}"
DASH_PORT="${FORENSIX_DASHBOARD_PORT:-8501}"

mkdir -p logs .pids

port_in_use() { (command -v ss >/dev/null && ss -ltn 2>/dev/null | grep -q ":$1 ") || \
                (command -v lsof >/dev/null && lsof -iTCP:"$1" -sTCP:LISTEN >/dev/null 2>&1); }

if port_in_use "$API_PORT"; then
    echo -e "${RED}Port $API_PORT is already in use. Stop the existing service with ./scripts/stop.sh${NC}"
    exit 1
fi
if port_in_use "$DASH_PORT"; then
    echo -e "${RED}Port $DASH_PORT is already in use. Stop the existing service with ./scripts/stop.sh${NC}"
    exit 1
fi

echo "Initialising the database..."
python -c "from app.database.session import init_db; init_db()" >>logs/startup.log 2>&1

echo "Starting the FastAPI backend on $API_HOST:$API_PORT ..."
nohup python -m uvicorn app.main:app --host "$API_HOST" --port "$API_PORT" \
    >>logs/backend.log 2>&1 &
echo $! > .pids/backend.pid

for _ in $(seq 1 30); do
    if curl -fsS "http://$API_HOST:$API_PORT/health" >/dev/null 2>&1; then break; fi
    sleep 1
done
if curl -fsS "http://$API_HOST:$API_PORT/health" >/dev/null 2>&1; then
    echo -e "  ${GREEN}backend ready${NC} (pid $(cat .pids/backend.pid))"
else
    echo -e "  ${RED}backend did not become healthy - check logs/backend.log${NC}"
fi

echo "Starting the Streamlit dashboard on 127.0.0.1:$DASH_PORT ..."
nohup python -m streamlit run dashboard/Home.py \
    --server.address 127.0.0.1 --server.port "$DASH_PORT" --server.headless true \
    >>logs/dashboard.log 2>&1 &
echo $! > .pids/dashboard.pid
sleep 4
echo -e "  ${GREEN}dashboard started${NC} (pid $(cat .pids/dashboard.pid))"

cat <<BANNER

===============================================
  ForensiX AI is running
===============================================
  Backend API:        http://127.0.0.1:$API_PORT
  API documentation:  http://127.0.0.1:$API_PORT/docs
  Dashboard:          http://127.0.0.1:$DASH_PORT

  Logs:    logs/backend.log  logs/dashboard.log
  Stop:    ./scripts/stop.sh
  Health:  ./scripts/health_check.sh

  Services are bound to localhost only.
BANNER
