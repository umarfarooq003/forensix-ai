#!/usr/bin/env bash
# Report the health of a running ForensiX AI installation.
set -uo pipefail

PROJECT_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$PROJECT_ROOT"

API_HOST="${FORENSIX_API_HOST:-127.0.0.1}"
API_PORT="${FORENSIX_API_PORT:-8000}"
DASH_PORT="${FORENSIX_DASHBOARD_PORT:-8501}"
BASE="http://$API_HOST:$API_PORT"

GREEN='\033[0;32m'; YELLOW='\033[1;33m'; RED='\033[0;31m'; NC='\033[0m'

echo "==============================================="
echo "  ForensiX AI - health check"
echo "==============================================="

if curl -fsS "$BASE/health" -o /tmp/forensix_health.json 2>/dev/null; then
    echo -e "  ${GREEN}[ ok ]${NC} backend responding at $BASE"
    python3 - <<'PY'
import json
with open("/tmp/forensix_health.json") as handle:
    data = json.load(handle)
modules = data["modules"]
print(f"  [info] status: {data['status']} | version {data['version']} | schema v{data['schema_version']}")
print(f"  [info] database ready: {data['database_ready']}")
print(f"  [info] YARA: {'available' if modules['yara']['available'] else 'unavailable'} "
      f"({modules['yara']['rule_files']} rule files)")
print(f"  [info] EVTX parser: {'available' if modules['evtx_parser']['available'] else 'unavailable'}")
print(f"  [info] PDF reporting: {'available' if modules['pdf_reporting']['available'] else 'unavailable'}")
print(f"  [info] detection rules loaded: {modules['detection_rules']['loaded']}")
print(f"  [info] ATT&CK techniques: {modules['mitre_dataset'].get('technique_count', 0)}")
print(f"  [info] AI engine: {modules['ai']['engine']}")
print(f"  [info] external enrichment: "
      f"{'enabled' if modules['threat_intel']['external_enrichment_enabled'] else 'disabled'}")
PY
else
    echo -e "  ${RED}[fail]${NC} backend is not responding at $BASE"
    echo "         start it with ./scripts/start.sh"
fi

if curl -fsS "http://127.0.0.1:$DASH_PORT" -o /dev/null 2>/dev/null; then
    echo -e "  ${GREEN}[ ok ]${NC} dashboard responding at http://127.0.0.1:$DASH_PORT"
else
    echo -e "  ${YELLOW}[warn]${NC} dashboard is not responding at http://127.0.0.1:$DASH_PORT"
fi

if curl -fsS "$BASE/api/stats" -o /tmp/forensix_stats.json 2>/dev/null; then
    python3 - <<'PY'
import json
with open("/tmp/forensix_stats.json") as handle:
    stats = json.load(handle)
print(f"  [info] cases: {stats['total_investigations']} "
      f"({stats['open_cases']} open) | evidence: {stats['total_evidence']} | "
      f"findings: {stats['total_findings']} | alerts: {stats['total_alerts']}")
PY
fi

for directory in storage/evidence storage/reports storage/cases logs; do
    if [ -d "$directory" ] && [ -w "$directory" ]; then
        echo -e "  ${GREEN}[ ok ]${NC} $directory writable"
    else
        echo -e "  ${RED}[fail]${NC} $directory missing or not writable"
    fi
done

if [ -f "storage/forensix.db" ]; then
    echo -e "  ${GREEN}[ ok ]${NC} database file present ($(du -h storage/forensix.db | cut -f1))"
else
    echo -e "  ${YELLOW}[warn]${NC} storage/forensix.db not found - run ./scripts/setup.sh"
fi

if [ -f ".env" ]; then
    echo -e "  ${GREEN}[ ok ]${NC} .env present"
    if grep -qE '^(OPENAI_API_KEY|VIRUSTOTAL_API_KEY|ABUSEIPDB_API_KEY)=.+' .env 2>/dev/null; then
        echo -e "  ${YELLOW}[note]${NC} API key(s) configured in .env - keep this file out of version control"
    fi
else
    echo -e "  ${YELLOW}[warn]${NC} .env not found - copy it from .env.example"
fi
echo "==============================================="
