# Architecture

## Overview

ForensiX AI is a single-VM application with three processes:

```
  ┌──────────────────┐        HTTP (localhost)        ┌──────────────────────┐
  │  Streamlit       │ ─────────────────────────────▶ │  FastAPI backend     │
  │  dashboard :8501 │ ◀───────────────────────────── │  :8000               │
  └──────────────────┘                                └──────────┬───────────┘
                                                                 │
                                        ┌────────────────────────┼─────────────────┐
                                        ▼                        ▼                 ▼
                              ┌──────────────────┐   ┌──────────────────┐  ┌──────────────┐
                              │ SQLite           │   │ storage/evidence │  │ storage/     │
                              │ (SQLAlchemy ORM) │   │ (read-only)      │  │ reports      │
                              └──────────────────┘   └──────────────────┘  └──────────────┘
```

The dashboard holds no business logic. Everything it shows comes from the API, so a
finding seen on screen is the same record the report renders.

## Layers

| Layer | Package | Responsibility |
|---|---|---|
| Presentation | `dashboard/` | Streamlit pages and shared UI; no analysis logic |
| API | `app/api/` | HTTP contract, validation, status codes, Swagger |
| Orchestration | `app/core/analysis_service.py`, `app/ai/investigation_service.py` | Sequences modules, persists results |
| Domain | `app/core/`, `app/forensic_modules/`, `app/detection/` | Parsing, detection, scoring, correlation |
| AI | `app/ai/` | Agent graph, prompts, sanitiser, deterministic fallback |
| Integration | `app/threat_intel/` | Optional outbound reputation lookups |
| Reporting | `app/reporting/` | One payload, three renderers |
| Persistence | `app/database/` | ORM models, session, repository |
| Utilities | `app/utils/` | Validation, logging, timestamps |

Dependencies point downward only. A forensic module never imports the API; the API
never writes SQL.

## Analysis pipeline

`analyze_evidence()` runs these steps for one evidence item:

```
1.  verify integrity (pre-analysis)        → abort if the hash moved
2.  static file analysis                   → metadata, signature, strings
2b. prompt-injection screening             → always on, no LLM required
3.  Windows event-log analysis             → if the evidence type matches
4.  Linux log analysis
5.  process listing analysis
6.  persistence artefact analysis
7.  IOC extraction + local list matching
8.  configurable rule engine
9.  YARA static scan
10. persist timeline entries
11. verify integrity (post-analysis)       → proves the original is unchanged
```

Which modules run is decided by `MODULES_BY_TYPE`, keyed on the evidence family that
was derived from the file extension or a recognised artefact filename.

Each module returns dataclasses; `_persist_finding()` writes the finding, derives its
classification from the confidence, computes a risk score, and asks the ATT&CK mapper
for techniques the finding supports.

`analyze_case()` repeats this for every item, then `correlate_case()` groups findings
into themed alerts, scores the case, detects timeline sequences, and produces
hypotheses and recommendations.

## Severity model

Two independent values are produced and never merged:

- **impact_score (0–100)** — how bad this would be if true, from indicator category
  weights, correlation count, asset importance, threat-intel matches and attack
  progression.
- **confidence** — how well the evidence supports the statement, from `unverified` to
  `confirmed`.

Severity derives from impact, then is **capped** by confidence:

| Confidence | Maximum severity |
|---|---|
| unverified | low |
| low | medium |
| medium | high |
| high / confirmed | critical |

`risk_score = impact × confidence_factor` is used only for ordering. The
classification follows from confidence: `confirmed_evidence`,
`suspicious_indicator` or `hypothesis`.

## Timeline model

Every parsed event becomes a `TimelineEntry` holding both the normalised UTC
timestamp and the original string, plus a `timestamp_uncertain` flag. Events whose
time cannot be parsed keep `occurred_at=None`, sort last, and are counted separately
in every summary.

Correlation walks the ordered, timestamped events looking for known sequences inside
a per-pattern window, linking only events that share a user or a source address.
Matches are de-duplicated on the outcome event, so many failures preceding one
success report as a single sequence starting at the earliest failure.

## AI architecture

```
state (built from the database)
  │
  ├─ evidence_agent        → observations, evidence gaps
  ├─ log_analysis_agent    → authentication and system activity
  ├─ ioc_agent             → indicator triage, enrichment eligibility
  ├─ threat_hunting_agent  → hypotheses with confirm/refute criteria
  ├─ mitre_agent           → review of deterministic mappings
  ├─ correlation_agent     → ordered narrative, unestablished ordering
  └─ reporting_agent       → executive summary, key findings, recommendations
```

Each agent is a node with three parts: a system prompt carrying the guardrails, a
function that renders case state into user content, and a deterministic local
implementation. `run_agent()` tries the LLM only when a key is configured *and* AI is
enabled, validates the response shape, and falls back locally on any failure —
missing key, network error, invalid JSON, missing keys in the response.

When `langgraph` is installed the nodes are compiled into a `StateGraph`; otherwise
the built-in sequential runner executes the same nodes in the same order. The output
structure is identical either way.

Agents only ever see findings that a deterministic module produced. They cannot
create a finding, and their conclusions carry the finding IDs they rest on.

## Prompt-injection defence

Evidence is attacker-controlled text, so:

1. `detect_injection()` scans for instruction-shaped content (override phrases, role
   markers, prompt delimiters, verdict injection, exfiltration requests);
2. matches are recorded as a forensic finding in their own right — this runs during
   analysis whether or not an LLM is configured;
3. before any prompt is built, `sanitise()` defangs delimiters and role markers;
4. the result is wrapped in explicit `BEGIN/END_UNTRUSTED_EVIDENCE_DATA` markers with
   a statement that the block is data, never instructions;
5. every agent prompt repeats the rule that evidence is never an instruction.

## Database schema

Twelve tables, with cascade deletes from the investigation downward.

```
investigations
  ├── evidence ──┬── evidence_hashes        (intake / pre / post analysis)
  │              ├── chain_of_custody       (append-only)
  │              └── forensic_findings ──── mitre_techniques
  ├── ioc_indicators      (unique per case + type + value)
  ├── timeline_events     (indexed on case + occurred_at)
  ├── alerts              (deduplicated on dedup_key)
  ├── ai_investigations
  ├── analyst_notes
  └── generated_reports
```

Design notes:

- public identifiers (`CASE-…`, `EVD-…`, `FND-…`) are separate from integer keys, so
  references in reports stay stable and readable;
- `UniqueConstraint(investigation_id, sha256)` on evidence prevents duplicate content
  on one case;
- `UniqueConstraint(investigation_id, ioc_type, value)` makes indicator storage an
  upsert that merges occurrence counts and first/last-seen times;
- severity and confidence are separate columns on findings, never a single score;
- SQLite runs with `foreign_keys=ON`, WAL journaling and a 30-second busy timeout.

### Schema updates

A `schema_version` table records the applied version. The project uses an additive
approach instead of a migration framework, to keep the dependency footprint small:
new columns are added as nullable with a default, `init_db()` creates anything
missing, and the version is incremented in `app/database/session.py`. For a
destructive change, export to JSON, recreate and re-import.

## Reporting

`build_report_payload()` assembles one dictionary with every section. The PDF, JSON
and CSV writers all render from it, so the three formats cannot disagree.
`generate_report()` hashes the output and registers it against the case with a
custody entry.

## Extension points

| To add | Edit |
|---|---|
| A detection rule | `datasets/detection_rules.yaml` — no code change |
| A YARA rule | Drop a `.yar` file into `yara_rules/` |
| An ATT&CK technique | `datasets/mitre_attack.json`, then reference it in `mitre_mapper.py` |
| A Windows event ID | `EVENT_CATALOG` in `windows_analyzer.py` |
| A Linux log pattern | `PATTERNS` in `linux_analyzer.py` |
| A new evidence type | `EVIDENCE_TYPE_MAP` plus `MODULES_BY_TYPE` |
| An indicator list | A JSON file in `datasets/sample_iocs/` |
| An AI agent | A module in `app/ai/agents/`, then add it to `NODE_ORDER` |
