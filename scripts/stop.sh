#!/usr/bin/env bash
# Stop the ForensiX AI backend and dashboard started by start.sh.
set -uo pipefail

PROJECT_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$PROJECT_ROOT"

GREEN='\033[0;32m'; YELLOW='\033[1;33m'; NC='\033[0m'

stop_pid_file() {
    local name="$1" file=".pids/$2"
    if [ -f "$file" ]; then
        local pid; pid="$(cat "$file")"
        if kill -0 "$pid" 2>/dev/null; then
            kill "$pid" 2>/dev/null || true
            for _ in $(seq 1 10); do
                kill -0 "$pid" 2>/dev/null || break
                sleep 0.5
            done
            kill -9 "$pid" 2>/dev/null || true
            echo -e "  ${GREEN}stopped${NC} $name (pid $pid)"
        else
            echo -e "  ${YELLOW}not running${NC} $name (stale pid $pid)"
        fi
        rm -f "$file"
    else
        echo -e "  ${YELLOW}no pid file${NC} for $name"
    fi
}

echo "Stopping ForensiX AI..."
stop_pid_file "backend"   "backend.pid"
stop_pid_file "dashboard" "dashboard.pid"
echo "Done. Evidence, reports and the database are untouched."
