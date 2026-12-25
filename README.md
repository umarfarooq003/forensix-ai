# ForensiX AI

**AI-Powered Digital Forensics and Incident Response Platform**

ForensiX AI helps a SOC analyst or digital forensic investigator examine security
evidence, identify suspicious activity, reconstruct an attack timeline, extract
indicators of compromise, and produce a professional incident report — on a single
Kali Linux virtual machine, with no GPU and no mandatory cloud service.

> **Authorised use only.** Use ForensiX AI only on systems and evidence you are
> permitted to examine. The platform performs no containment and no remediation;
> every proposed action requires human approval.

---

## Table of contents

- [What it does](#what-it-does)
- [Design principles](#design-principles)
- [Architecture](#architecture)
- [Technology stack](#technology-stack)
- [Installation](#installation)
- [Starting the platform](#starting-the-platform)
- [Walkthrough: your first investigation](#walkthrough-your-first-investigation)
- [Demonstration cases](#demonstration-cases)
- [Configuration](#configuration)
- [Screenshots](#screenshots)
- [Testing](#testing)
- [Troubleshooting](#troubleshooting)
- [Known limitations](#known-limitations)
- [Future improvements](#future-improvements)

---

## What it does

| Capability | Detail |
|---|---|
| Case management | Create, search, prioritise, update and close investigations, each with its own evidence, findings, alerts, timeline and reports |
| Evidence ingestion | `.evtx`, Linux/text logs, CSV, JSON, XML, registry exports, systemd units, scripts, executables, ZIP archives, PCAP and memory images (inventory), plus extensionless Unix artefacts such as `passwd` and `authorized_keys` |
| Integrity | SHA-256 baseline at intake, re-verified before and after analysis; append-only chain of custody; originals stored read-only |
| File analysis | Metadata, magic-byte signature identification, extension/MIME mismatch, hidden and SetUID files, notable content strings |
| Windows forensics | Event-log parsing (evtx/CSV/JSON), 27-entry event-ID catalogue, failed/successful logons, account and privilege changes, process creation, service installation, scheduled tasks, PowerShell script blocks, RDP, log clearing |
| Linux forensics | `auth.log`, `syslog`, `kern.log`, SSH authentication, sudo usage, account creation, group changes, cron and systemd activity |
| Process analysis | Parent/child anomalies, execution from world-writable paths, system-binary masquerading, suspicious arguments |
| Persistence analysis | Run keys, Startup, scheduled tasks, Windows services, cron, systemd units, `authorized_keys`, UID-0 accounts |
| YARA scanning | 23 bundled rules across PE, script and behavioural categories; static scanning only, uploaded files are never executed |
| IOC extraction | IPv4/IPv6, domains, URLs, MD5/SHA-1/SHA-256, emails, file paths, registry paths, process names, usernames — with address-scope classification |
| Timeline | Unified UTC timeline with the original timestamp preserved, correlation of known attack sequences, kill-chain staging, evidence-gap reporting, CSV/JSON export |
| MITRE ATT&CK | Mapping against a local 58-technique reference dataset, with a stated rationale and confidence for every mapping |
| Risk scoring | Explainable engine that keeps impact separate from evidential confidence |
| AI investigation | Seven LangGraph-coordinated agents, each with a deterministic local implementation so the platform works with no API key |
| Threat intelligence | Optional VirusTotal and AbuseIPDB enrichment, off by default, with manual investigation guidance when no key is present |
| Reporting | 18-section PDF incident report, plus JSON and seven CSV export sections |

---

## Design principles

These are enforced in code, not just documented:

1. **Evidence is never modified.** Originals are stored read-only; analysis uses the
   stored original or a working copy, and the hash is checked before and after.
2. **Fact, indicator and hypothesis are different things.** Every finding is classified
   as `confirmed_evidence`, `suspicious_indicator` or `hypothesis`.
3. **Severity is not confidence.** A high-impact hypothesis with weak evidence is
   capped in severity and reported as a hypothesis.
4. **Every detection explains itself.** No finding is stored without a
   `detection_reason` that states what was observed and why it matters.
5. **Nothing is invented.** Unparsable timestamps are flagged, not estimated. Evidence
   that cannot be parsed is labelled. An ATT&CK mapping is omitted when the evidence
   does not support it.
6. **Evidence is untrusted input.** Log content is screened for prompt-injection
   patterns, neutralised before any AI processing, and reported as a finding.
7. **Nothing leaves the machine by accident.** External enrichment is disabled by
   default and requires per-request consent; non-public addresses are never submitted;
   file contents are never uploaded.
8. **The platform does not act.** No process is terminated, no file is quarantined, no
   host is isolated. Recommendations are produced for a human to approve.

---

## Architecture

```
forensix-ai/
├── app/
│   ├── main.py                      FastAPI application and health endpoint
│   ├── config.py                    Environment configuration with secret redaction
│   ├── api/
│   │   ├── schemas.py               Pydantic request/response models
│   │   ├── dependencies.py          Shared FastAPI dependencies
│   │   └── routes/                  investigations, evidence, analysis, alerts,
│   │                                ai_investigation, reports, threat_intel
│   ├── core/
│   │   ├── hashing.py               SHA-256/MD5/SHA-1 streaming hashes
│   │   ├── evidence_manager.py      Intake, read-only storage, custody, archives
│   │   ├── ioc_extractor.py         Indicator extraction and scope classification
│   │   ├── severity_engine.py       Explainable impact/confidence scoring
│   │   ├── timeline_engine.py       Normalisation, ordering, correlation, export
│   │   └── analysis_service.py      Module orchestration and persistence
│   ├── forensic_modules/            file, metadata, windows, linux, eventlog,
│   │                                process, persistence, yara
│   ├── detection/                   rules_engine, suspicious_activity,
│   │                                ioc_detection, mitre_mapper
│   ├── ai/
│   │   ├── graph.py                 LangGraph graph with a built-in fallback runner
│   │   ├── agents/                  seven agents + shared runner
│   │   ├── prompts/                 system prompts with guardrails
│   │   ├── sanitizer.py             Prompt-injection detection and neutralisation
│   │   ├── llm_client.py            Optional OpenAI client
│   │   ├── fallback_engine.py       Deterministic local implementation
│   │   └── investigation_service.py State assembly and run persistence
│   ├── threat_intel/                virustotal, abuseipdb, enrichment
│   ├── database/                    models, session, repository
│   ├── reporting/                   report_data, pdf_report, json_report,
│   │                                csv_report, report_service
│   └── utils/                       validators, logging, timestamps
├── dashboard/
│   ├── Home.py                      Operations overview
│   ├── pages/                       8 functional pages
│   └── components/                  API client and shared UI
├── yara_rules/                      3 rule files, 23 rules
├── datasets/                        ATT&CK reference, detection rules, sample data
├── tests/                           160 automated tests
├── storage/                         evidence/ reports/ cases/ (runtime)
├── scripts/                         setup.sh start.sh stop.sh health_check.sh
│                                    generate_sample_data.py
└── docs/                            INSTALLATION, USER_GUIDE, ARCHITECTURE,
                                     API_DOCUMENTATION, SECURITY, PROJECT_REPORT
```

See [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) for the data flow and schema.

---

## Technology stack

**Backend:** Python 3.10+, FastAPI, Uvicorn, Pydantic v2, SQLAlchemy 2.x
**Frontend:** Streamlit, Plotly, pandas
**Database:** SQLite via SQLAlchemy ORM
**Forensics:** hashlib, python-magic, psutil, yara-python, python-evtx, PyYAML
**AI:** LangGraph (optional), OpenAI API (optional), local rule-based engine (default)
**Threat intel:** local indicator lists, VirusTotal and AbuseIPDB (both optional)
**Reporting:** ReportLab (PDF), JSON, CSV
**Testing:** pytest, FastAPI TestClient, Streamlit AppTest

---

## Installation

### Quick start (Kali Linux)

```bash
sudo apt update
sudo apt install -y python3 python3-venv python3-pip libmagic1 yara

cd forensix-ai
chmod +x scripts/*.sh
./scripts/setup.sh
```

`setup.sh` checks the Python version, creates `.venv`, installs dependencies,
verifies the optional modules, creates the storage directories, copies `.env`,
initialises the database, generates the three demonstration cases and runs the test
suite.

### Manual installation

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install --upgrade pip
pip install -r requirements.txt
cp .env.example .env
python -c "from app.database.session import init_db; init_db()"
python scripts/generate_sample_data.py
```

Full details, including troubleshooting for `libmagic` and `yara`, are in
[docs/INSTALLATION.md](docs/INSTALLATION.md).

---

## Starting the platform

```bash
./scripts/start.sh      # starts backend and dashboard as separate processes
./scripts/health_check.sh
./scripts/stop.sh
```

| Service | URL |
|---|---|
| Backend API | http://127.0.0.1:8000 |
| API documentation (Swagger) | http://127.0.0.1:8000/docs |
| Dashboard | http://127.0.0.1:8501 |

Both services bind to localhost only. Logs are written to `logs/backend.log` and
`logs/dashboard.log`.

To run them by hand in two terminals:

```bash
source .venv/bin/activate && uvicorn app.main:app --host 127.0.0.1 --port 8000
source .venv/bin/activate && streamlit run dashboard/Home.py --server.port 8501
```

---

## Walkthrough: your first investigation

### 1. Create an investigation

Dashboard → **Investigations** → *Create case*. Give it a title, category, priority
and analyst. Mark it synthetic if the evidence is generated for practice.

```bash
curl -X POST http://127.0.0.1:8000/api/investigations \
  -H 'Content-Type: application/json' \
  -d '{"title":"Suspicious SSH on web01","category":"unauthorised access",
       "priority":"high","analyst":"umar"}'
```

### 2. Upload evidence

Dashboard → **Evidence Management** → choose the case, pick a file, add a source
description, then *Register evidence*. The file is hashed, stored read-only and
recorded in the chain of custody. A ZIP of logs is expanded safely and each member is
registered separately.

```bash
curl -X POST http://127.0.0.1:8000/api/investigations/CASE-XXXX/evidence \
  -F 'file=@/var/log/auth.log' -F 'collected_by=umar' \
  -F 'source_description=Collected from web01'
```

### 3. Run forensic analysis

Press **Analyse every evidence item in this case**, or:

```bash
curl -X POST http://127.0.0.1:8000/api/investigations/CASE-XXXX/analyze \
  -H 'Content-Type: application/json' -d '{"actor":"umar"}'
```

The pipeline verifies integrity, runs each applicable module, extracts indicators,
builds the timeline, maps ATT&CK techniques, correlates alerts and verifies integrity
again.

### 4. Review the results

- **Forensic Analysis** — findings grouped by module, each with its reason and evidence reference
- **Timeline Analysis** — interactive timeline, correlated sequences, coverage gaps
- **Threat Intelligence** — extracted indicators by type and scope, local list matches
- **MITRE ATT&CK** — tactic coverage and the justification for every mapping

### 5. Run an AI investigation

Dashboard → **AI Investigator** → *Run investigation*. Seven agents produce an
executive summary, key findings, hypotheses and recommendations. With no API key the
local engine runs and the output says so. You can also ask a specific question; the
answer comes only from stored case data, and the platform says plainly when the data
does not answer it.

### 6. Generate a report

Dashboard → **Reports** → choose PDF, JSON or a CSV section → *Generate report* →
download. The report file is hashed and registered against the case.

```bash
curl -X POST http://127.0.0.1:8000/api/investigations/CASE-XXXX/reports \
  -H 'Content-Type: application/json' -d '{"report_format":"pdf","actor":"umar"}'
curl -OJ http://127.0.0.1:8000/api/reports/RPT-XXXX/download
```

---

## Demonstration cases

```bash
python scripts/generate_sample_data.py --reset
```

| Case | Scenario | Exercises |
|---|---|---|
| 1 | Suspicious SSH authentication on `web01` | Linux log parsing, brute force, successful login after failures, sudo review, cron/systemd persistence, UID-0 backdoor account |
| 2 | Suspicious Windows activity on `WIN-APP01` | Failed/successful logons, RDP, encoded PowerShell, process masquerading, service installation, scheduled task, account creation, audit-log clearing, Run-key persistence |
| 3 | Possible persistence on `db02` | Cron modification, systemd unit from `/var/tmp`, SSH key addition, reverse-shell one-liner, history tampering, YARA matches |

All three are flagged synthetic, use RFC 5737 documentation address ranges and
reserved `.example` domains, and produce a report that carries a prominent warning.

---

## Configuration

Configuration lives in `.env` (copied from `.env.example`). Nothing is required —
every external service is optional.

| Variable | Default | Purpose |
|---|---|---|
| `FORENSIX_API_HOST` / `FORENSIX_API_PORT` | `127.0.0.1` / `8000` | Backend bind address |
| `FORENSIX_DASHBOARD_PORT` | `8501` | Dashboard port |
| `FORENSIX_DATABASE_URL` | `sqlite:///./storage/forensix.db` | Database location |
| `FORENSIX_MAX_UPLOAD_MB` | `200` | Upload size ceiling |
| `FORENSIX_MAX_ARCHIVE_MEMBERS` | `500` | ZIP member limit |
| `FORENSIX_ARCHIVE_MAX_RATIO` | `120` | Zip-bomb compression-ratio limit |
| `FORENSIX_BRUTE_FORCE_THRESHOLD` | `5` | Failed authentications per window |
| `FORENSIX_BRUTE_FORCE_WINDOW_MINUTES` | `10` | Brute-force window |
| `OPENAI_API_KEY` + `FORENSIX_AI_ENABLED` | empty / `false` | Both required for LLM-assisted analysis |
| `FORENSIX_EXTERNAL_ENRICHMENT` | `false` | Master switch for outbound lookups |
| `VIRUSTOTAL_API_KEY` / `ABUSEIPDB_API_KEY` | empty | Optional reputation providers |

Detection rules and thresholds are editable without touching Python, in
`datasets/detection_rules.yaml`. Custom YARA rules go in `yara_rules/` as `.yar`
files and are picked up automatically.

---

## Screenshots

The repository does not ship screenshots. To capture your own for a portfolio:

1. `./scripts/start.sh`, then `python scripts/generate_sample_data.py --reset`
2. Open http://127.0.0.1:8501 and work through: Home → Investigations →
   Evidence Management → Forensic Analysis → Timeline Analysis →
   Threat Intelligence → MITRE ATT&CK → AI Investigator → Reports
3. Capture with Kali's built-in tool:
   ```bash
   sudo apt install -y flameshot
   flameshot gui -p docs/screenshots/
   ```
   or `gnome-screenshot -w -f docs/screenshots/01_home.png`
4. Save them as `docs/screenshots/01_home.png` … `09_report.png` and reference them
   here. Generate a PDF report too — its cover page is a strong portfolio artefact.

Use only the synthetic demonstration cases in screenshots, never real case data.

---

## Testing

```bash
source .venv/bin/activate
python -m pytest tests -q              # whole suite
python -m pytest tests -v              # verbose
python -m pytest tests -m "not slow"   # skip dashboard render tests
python -m pytest tests --cov=app       # with coverage (needs pytest-cov)
```

The suite covers hashing and integrity, evidence intake and security validation,
each forensic module, detection rules, severity scoring, ATT&CK mapping, the full
analysis pipeline, timeline reconstruction, IOC extraction and classification, the
REST API, report generation in all three formats, application start-up, and every
dashboard page rendered against the real backend.

Tests run against a temporary database and storage tree, so running them never
touches real case data.

---

## Troubleshooting

**`ModuleNotFoundError: No module named 'app'`**
Run commands from the project root with the virtual environment active.

**`ImportError: failed to find libmagic`**
`sudo apt install -y libmagic1`. Without it, MIME detection falls back to built-in
signature sniffing and everything else keeps working.

**YARA scanning is disabled**
`sudo apt install -y yara && pip install yara-python`. Only the YARA module is
affected; the rest of the platform is unchanged.

**`.evtx` files are not parsed**
`pip install python-evtx`. Alternatively export the log from Event Viewer to CSV or
JSON and upload that instead.

**Dashboard shows "Could not reach the backend"**
The backend is not running or is on another port. Check `./scripts/health_check.sh`
and `logs/backend.log`; confirm `FORENSIX_API_BASE_URL` matches the backend port.

**Port already in use**
`./scripts/stop.sh`, or change `FORENSIX_API_PORT` / `FORENSIX_DASHBOARD_PORT`.

**`database is locked`**
SQLite allows one writer at a time. Avoid two analysis runs on one case at once; the
schema uses WAL mode and a 30-second busy timeout.

**AI investigation says `rule_based_fallback` although a key is set**
Both `OPENAI_API_KEY` and `FORENSIX_AI_ENABLED=true` are required, and the `openai`
package must be installed. Check `/api/ai/status`.

**PDF generation fails**
`pip install reportlab`. JSON and CSV export are unaffected.

---

## Known limitations

- **Memory forensics is inventory-only.** Memory images are registered, hashed and
  listed, but not analysed. Volatility 3 integration is a future step.
- **PCAP support is metadata-only.** Packet captures are hashed and inventoried; no
  packet decoding is performed.
- **The ATT&CK dataset is a curated 58-technique subset**, not the full framework.
  Re-validate technique identifiers against the official release before quoting them
  in a formal report. The dataset is a plain JSON file you can extend.
- **Windows analysis depends on what the log contains.** Command lines appear in
  event 4688 only when command-line auditing is enabled; PowerShell script blocks
  need script-block logging.
- **Syslog timestamps carry no year or timezone.** The year is inferred and the event
  is flagged uncertain.
- **Detection is signature and heuristic based.** It finds the patterns it is
  configured to find; it is not a substitute for an EDR or a trained analyst.
- **No authentication on the API.** The platform binds to localhost and assumes a
  single-analyst workstation. Do not expose it to a network without adding
  authentication and TLS.
- **The bundled indicator list is synthetic.** Replace it with a real feed before
  operational use.
- **SQLite suits one analyst.** For a shared team deployment, move to PostgreSQL by
  changing `FORENSIX_DATABASE_URL`.

---

## Future improvements

- Volatility 3 integration for process, network and injection analysis from memory
- Plaso/log2timeline import to merge a super-timeline with the native one
- PCAP decoding for flow summaries and protocol-level indicators
- Sigma rule import so the detection engine consumes community rulesets
- Full ATT&CK dataset import via STIX/TAXII with automatic refresh
- Authentication, role-based access control and multi-analyst case assignment
- A Navigator-compatible ATT&CK layer export
- Evidence deduplication across cases and cross-case indicator pivoting

---

## Licence and responsible use

Provided for authorised forensic and educational use. You are responsible for
ensuring you have permission to examine any system or evidence you process with it.
