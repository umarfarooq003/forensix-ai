#!/usr/bin/env bash
# ForensiX AI - setup script for Kali Linux (and other Debian-based systems).
# Creates a virtual environment, installs dependencies, initialises the database
# and generates the demonstration cases.
set -euo pipefail

PROJECT_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$PROJECT_ROOT"

GREEN='\033[0;32m'; YELLOW='\033[1;33m'; RED='\033[0;31m'; BLUE='\033[0;34m'; NC='\033[0m'
ok()   { echo -e "  ${GREEN}[ ok ]${NC} $1"; }
warn() { echo -e "  ${YELLOW}[warn]${NC} $1"; }
fail() { echo -e "  ${RED}[fail]${NC} $1"; }
step() { echo -e "\n${BLUE}==>${NC} $1"; }

echo "==============================================="
echo "  ForensiX AI - setup"
echo "==============================================="

step "Checking Python version"
if ! command -v python3 >/dev/null 2>&1; then
    fail "python3 was not found. Install it with: sudo apt install -y python3 python3-venv python3-pip"
    exit 1
fi
PY_VERSION="$(python3 -c 'import sys; print("%d.%d" % sys.version_info[:2])')"
PY_OK="$(python3 -c 'import sys; print(1 if sys.version_info >= (3, 10) else 0)')"
if [ "$PY_OK" != "1" ]; then
    fail "Python 3.10 or newer is required (found $PY_VERSION)."
    exit 1
fi
ok "Python $PY_VERSION"

step "Creating the virtual environment"
if [ ! -d ".venv" ]; then
    python3 -m venv .venv || {
        fail "Could not create the virtual environment. Install python3-venv: sudo apt install -y python3-venv"
        exit 1
    }
    ok "Created .venv"
else
    ok ".venv already exists"
fi
# shellcheck disable=SC1091
source .venv/bin/activate
python -m pip install --upgrade pip --quiet
ok "pip upgraded"

step "Installing Python dependencies (this can take a few minutes)"
if pip install -r requirements.txt --quiet; then
    ok "Dependencies installed"
else
    warn "Some packages failed to install. Retrying individually so the core still works."
    while read -r line; do
        case "$line" in ''|\#*) continue ;; esac
        pip install "$line" --quiet || warn "could not install: $line"
    done < requirements.txt
fi

step "Checking optional system tools"
if command -v yara >/dev/null 2>&1; then
    ok "yara binary: $(yara --version 2>/dev/null | head -1)"
else
    warn "yara binary not found. YARA scanning uses the yara-python library, which is installed above."
    warn "To install the CLI too: sudo apt install -y yara"
fi
python - <<'PY'
import importlib, sys
checks = {
    "yara": "YARA scanning",
    "magic": "MIME detection (python-magic)",
    "Evtx": "Windows .evtx parsing",
    "reportlab": "PDF reporting",
    "streamlit": "dashboard",
    "fastapi": "REST API",
}
for module, description in checks.items():
    try:
        importlib.import_module(module)
        print(f"  [ ok ] {description}")
    except Exception as exc:
        print(f"  [warn] {description} unavailable ({type(exc).__name__}). "
              f"The platform runs without it; that module is disabled.")
PY
if ! python -c "import magic" 2>/dev/null; then
    warn "python-magic needs libmagic: sudo apt install -y libmagic1"
fi
if command -v vol >/dev/null 2>&1 || command -v volatility3 >/dev/null 2>&1; then
    ok "Volatility 3 detected (optional memory analysis)"
else
    warn "Volatility 3 not found. Memory images can still be registered and hashed; deep memory analysis is out of scope."
fi
if command -v log2timeline.py >/dev/null 2>&1; then
    ok "Plaso detected (optional super-timeline)"
else
    warn "Plaso/log2timeline not found. ForensiX builds its own timeline from parsed logs."
fi

step "Creating runtime directories"
mkdir -p storage/evidence storage/reports storage/cases logs
ok "storage/ and logs/ ready"

step "Preparing configuration"
if [ ! -f ".env" ]; then
    cp .env.example .env
    ok "Created .env from .env.example (all external services remain optional and off)"
else
    ok ".env already exists - leaving it untouched"
fi

step "Initialising the database"
python - <<'PY'
from app.database.session import init_db, database_ready, get_schema_version
init_db()
print(f"  [ ok ] database ready={database_ready()} schema v{get_schema_version()}")
PY

step "Generating demonstration cases"
if python scripts/generate_sample_data.py --reset >/tmp/forensix_sample.log 2>&1; then
    grep -E "^  CASE-" /tmp/forensix_sample.log | sed 's/^/  [ ok ] /' || ok "sample data generated"
else
    warn "Sample data generation failed. See /tmp/forensix_sample.log"
fi

step "Running a fast self-check"
if python -m pytest tests -q -x --no-header 2>/tmp/forensix_tests.log; then
    ok "Test suite passed"
else
    warn "Some tests failed. See /tmp/forensix_tests.log"
fi

echo
echo "==============================================="
echo -e "  ${GREEN}Setup complete${NC}"
echo "==============================================="
echo "  Start the platform:   ./scripts/start.sh"
echo "  Backend API:          http://127.0.0.1:8000"
echo "  API documentation:    http://127.0.0.1:8000/docs"
echo "  Dashboard:            http://127.0.0.1:8501"
echo
echo "  Use ForensiX AI only on systems and evidence you are authorised to examine."
