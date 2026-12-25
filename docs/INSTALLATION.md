# Installation guide

ForensiX AI runs on a single Linux virtual machine. These instructions target Kali
Linux; any Debian-based distribution with Python 3.10 or newer works the same way.

## Requirements

| Item | Minimum | Notes |
|---|---|---|
| Operating system | Kali Linux (or any Debian-based Linux) | Tested on a single VM |
| Python | 3.10 or newer | 3.11+ recommended |
| RAM | 4 GB | 8–16 GB is comfortable for large logs |
| Disk | 5 GB free | Plus space for the evidence you ingest |
| CPU | Any x86-64 | No GPU is required at any point |
| Network | None required | Only for installing packages and optional enrichment |

## 1. System packages

```bash
sudo apt update
sudo apt install -y python3 python3-venv python3-pip build-essential \
                    libmagic1 yara git curl
```

| Package | Why |
|---|---|
| `python3-venv` | Creates the isolated virtual environment |
| `libmagic1` | Content-based MIME detection via python-magic |
| `yara` | YARA command-line tool; the Python binding is installed by pip |
| `build-essential` | Needed if a wheel has to be compiled from source |

All of these are optional except Python itself. The platform starts and runs with
any of them missing; the affected module reports the limitation and disables itself.

## 2. Automated setup

```bash
cd forensix-ai
chmod +x scripts/*.sh
./scripts/setup.sh
```

The script:

1. checks the Python version (3.10+ required);
2. creates `.venv` and upgrades pip;
3. installs `requirements.txt`, retrying package by package if a batch fails;
4. probes the optional modules and prints what is and is not available;
5. creates `storage/evidence`, `storage/reports`, `storage/cases` and `logs/`;
6. copies `.env.example` to `.env` if no `.env` exists;
7. initialises the SQLite schema;
8. generates the three demonstration cases;
9. runs the test suite and reports the result.

## 3. Manual setup

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install --upgrade pip
pip install -r requirements.txt

cp .env.example .env
mkdir -p storage/evidence storage/reports storage/cases logs

python -c "from app.database.session import init_db; init_db()"
python scripts/generate_sample_data.py --reset
python -m pytest tests -q
```

## 4. Verify the installation

```bash
./scripts/start.sh
./scripts/health_check.sh
```

Expected output includes `backend responding`, `database ready: True`, and the status
of each optional module. Then open:

- http://127.0.0.1:8000/docs — API documentation
- http://127.0.0.1:8501 — dashboard

Stop with `./scripts/stop.sh`.

## 5. Optional components

### LLM-assisted analysis

The platform produces complete investigations without this. To enable it:

```bash
pip install openai langgraph langchain-core
```

In `.env`:

```
OPENAI_API_KEY=sk-...
FORENSIX_AI_ENABLED=true
FORENSIX_OPENAI_MODEL=gpt-4o-mini
```

Both the key and the flag are required. Check `/api/ai/status` to confirm. If
LangGraph is absent, the agent graph runs on the built-in sequential executor and
produces identical output.

Evidence excerpts are sanitised before being sent to the provider, but they are still
sent. Do not enable this for evidence you may not disclose to a third party.

### Threat-intelligence enrichment

```
FORENSIX_EXTERNAL_ENRICHMENT=true
VIRUSTOTAL_API_KEY=...
ABUSEIPDB_API_KEY=...
```

Even then, each lookup needs explicit per-request consent, and private, loopback,
reserved and documentation addresses are never submitted.

### Volatility 3 and Plaso

Neither is required. Memory images and PCAPs are registered, hashed and inventoried
regardless; deep analysis of them is out of scope for this release.

```bash
pip install volatility3          # optional
sudo apt install -y plaso        # optional
```

## 6. Upgrading

```bash
git pull
source .venv/bin/activate
pip install -r requirements.txt --upgrade
python -c "from app.database.session import init_db; init_db()"
python -m pytest tests -q
```

`init_db()` is additive and safe to run repeatedly. The schema version is recorded in
the `schema_version` table. Back up `storage/forensix.db` before upgrading a system
that holds real case data.

## 7. Uninstalling

```bash
./scripts/stop.sh
rm -rf .venv
# Evidence, reports and the database live under storage/ - remove only if you are
# certain no case data is still needed.
```

## Troubleshooting

**`python3 -m venv` fails**
`sudo apt install -y python3-venv`

**`ImportError: failed to find libmagic`**
`sudo apt install -y libmagic1`. Without it, MIME detection falls back to built-in
signature sniffing.

**`yara-python` fails to build**
`sudo apt install -y yara libyara-dev build-essential` then
`pip install yara-python`. If it still fails, skip it: only the YARA module is
disabled.

**`python-evtx` import error**
`pip install python-evtx`. Alternatively export Windows logs to CSV or JSON from
Event Viewer and upload those instead.

**`externally-managed-environment` from pip**
Use the virtual environment (`source .venv/bin/activate`). Avoid
`--break-system-packages` on a system Python.

**Permission denied writing to `storage/`**
Run as a user that owns the project directory, or
`sudo chown -R "$USER" storage logs`.

**Port already in use**
`./scripts/stop.sh`, or set `FORENSIX_API_PORT` / `FORENSIX_DASHBOARD_PORT` in
`.env`.
