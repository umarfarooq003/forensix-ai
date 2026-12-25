# API documentation

Base URL: `http://127.0.0.1:8000`
Interactive documentation: `http://127.0.0.1:8000/docs` (Swagger) and `/redoc`
Machine-readable schema: `/openapi.json`

The API binds to localhost and has no authentication. It assumes a single-analyst
workstation. Do not expose it to a network without adding authentication and TLS.

All timestamps are ISO-8601 UTC. All request and response bodies are JSON unless
stated otherwise.

## Conventions

| Status | Meaning |
|---|---|
| 200 | Success |
| 201 | Resource created |
| 400 | Validation failure (bad extension, empty file, unknown format) |
| 404 | Case, evidence or report not found |
| 410 | Report record exists but the file is gone from disk |
| 413 | Upload exceeds the configured size limit |
| 422 | Request body failed schema validation |
| 500 | Unexpected error (details are logged, not returned) |

Errors return `{"detail": "...", "error_type": "..."}`.

---

## Service

### `GET /`
Service banner with links to the docs, health endpoint and dashboard.

### `GET /health`
Health and module availability.

```json
{
  "status": "ok",
  "app": "ForensiX AI",
  "version": "1.0.0",
  "database_ready": true,
  "schema_version": 1,
  "modules": {
    "yara": {"available": true, "rule_files": 3},
    "evtx_parser": {"available": true},
    "pdf_reporting": {"available": true},
    "ai": {"engine": "rule_based_fallback", "available": false, "model": null},
    "detection_rules": {"loaded": 8},
    "mitre_dataset": {"technique_count": 58},
    "threat_intel": {"external_enrichment_enabled": false}
  },
  "timestamp": "2026-12-24T11:00:00+00:00"
}
```

---

## Investigations

### `POST /api/investigations` → 201
Create a case.

```json
{"title": "Suspicious SSH on web01", "description": "...",
 "category": "unauthorised access", "priority": "high",
 "analyst": "umar", "is_synthetic": false}
```

`priority`: `low` | `medium` | `high` | `urgent`. `title` must be at least 3
characters.

### `GET /api/investigations`
Query parameters: `status`, `search`, `limit` (1–500), `offset`.

### `GET /api/investigations/{case_id}`
One case, with `evidence_count` and `finding_count`.

### `PATCH /api/investigations/{case_id}`
Update `title`, `description`, `category`, `priority`, `status` or `analyst`.
`status`: `open` | `in_progress` | `pending_review` | `closed` | `reopened`.
Setting `closed` records `closed_at`.

### `GET /api/investigations/{case_id}/custody`
The append-only chain-of-custody log.

### `POST /api/investigations/{case_id}/notes` → 201
### `GET /api/investigations/{case_id}/notes`
Analyst notes.

---

## Evidence

### `POST /api/investigations/{case_id}/evidence` → 201
`multipart/form-data`:

| Field | Type | Notes |
|---|---|---|
| `file` | file | Required |
| `source_description` | string | Where and how it was collected |
| `collected_by` | string | Defaults to `analyst` |
| `is_synthetic` | bool | Mark generated evidence |

```json
{
  "created": true,
  "message": "Registered as EVD-C5AAF88E3CB7",
  "evidence": {"evidence_id": "EVD-C5AAF88E3CB7", "sha256": "...", "md5": "...",
               "evidence_type": "linux_log", "status": "registered"},
  "extracted_members": [],
  "skipped_members": []
}
```

`created: false` means identical content was already registered; the existing
evidence record is returned. A ZIP returns the member evidence IDs in
`extracted_members` and anything refused in `skipped_members`.

### `GET /api/investigations/{case_id}/evidence`
### `GET /api/evidence/{evidence_id}`

### `POST /api/evidence/{evidence_id}/verify`
Re-hash and compare with the intake baseline.

```json
{"evidence_id": "EVD-...", "verified": true,
 "reason": "hash matches intake baseline",
 "baseline_sha256": "...", "current_sha256": "...",
 "checked_at": "2026-12-24T11:05:00+00:00"}
```

---

## Analysis

### `POST /api/investigations/{case_id}/analyze`
Body: `{"actor": "umar", "rebuild_timeline": true}`

```json
{"case_id": "CASE-...", "evidence_analysed": 3, "findings_created": 45,
 "iocs_recorded": 23, "timeline_events": 42,
 "case_severity": {"severity": "critical", "confidence": "confirmed",
                   "impact_score": 92.0, "explanation": "..."},
 "alerts_total": 5, "analysed_at": "2026-12-24T11:10:00+00:00"}
```

### `POST /api/evidence/{evidence_id}/analyze`
Analyse one item; returns the per-module breakdown with limitations and errors.

### `POST /api/investigations/{case_id}/correlate`
Recompute alerts, case severity, sequences, gaps, hypotheses and recommendations
from stored findings.

### `GET /api/investigations/{case_id}/findings`
Query parameters: `severity`, `module`, `limit`.

Every finding includes `classification`, `severity`, `confidence`, `risk_score`,
`detection_reason`, `evidence_id` and `evidence_reference`.

### `GET /api/investigations/{case_id}/iocs`
Query parameters: `ioc_type`, `public_only`.

### `GET /api/investigations/{case_id}/timeline`
Query parameters: `severity`, `event_type`, `source`. Ordered chronologically, with
events lacking a timestamp last.

### `GET /api/investigations/{case_id}/mitre`
### `GET /api/investigations/{case_id}/alerts`
### `GET /api/alerts`
### `GET /api/stats`
Dashboard counters, severity breakdown, recent cases and findings.

### Detection catalogue
- `GET /api/detection/rules` — loaded rules and thresholds
- `GET /api/detection/mitre-dataset` — local ATT&CK dataset metadata
- `GET /api/detection/yara` — YARA availability and rule files

---

## AI investigation

### `POST /api/investigations/{case_id}/ai-investigation` → 201
Body: `{"actor": "umar"}`

Runs the seven-agent graph. Works with no API key; `engine` then reads
`rule_based_fallback`.

```json
{"run_id": "AIR-...", "engine": "rule_based_fallback", "status": "completed",
 "executive_summary": "...", "hypotheses": [...], "recommendations": [...],
 "agent_results": {"evidence_agent": {...}, "...": {}},
 "evidence_refs": ["FND-..."], "duration_seconds": 0.21}
```

### `GET /api/investigations/{case_id}/ai-investigation`
Previous runs, newest first.

### `POST /api/investigations/{case_id}/ask`
Body: `{"question": "which account was used after the failed logins?"}`

```json
{"answer": "...", "classification": "confirmed_evidence",
 "engine": "rule_based_fallback", "evidence_refs": ["FND-..."],
 "missing_evidence": []}
```

`classification: "not_answerable"` means the case data does not answer the question;
`missing_evidence` says what would.

### `GET /api/ai/status`
Engine, model, orchestrator and the agent node order.

---

## Threat intelligence

### `GET /api/threat-intel/status`
Enrichment configuration, provider status and local indicator-list statistics.

### `POST /api/threat-intel/enrich`
```json
{"ioc_type": "ipv4", "value": "8.8.8.8", "consent": true,
 "providers": ["virustotal", "abuseipdb"]}
```

Possible `status` values per result: `ok`, `not_found`, `disabled`,
`consent_required`, `not_configured`, `skipped`, `rate_limited`, `unauthorised`,
`network_error`, `unsupported`.

Non-public addresses always return `skipped`. When no lookup can run, the response
includes `manual_guidance` with investigation steps that need no API key.

### `POST /api/threat-intel/investigations/{case_id}/enrich-all`
Query parameters: `consent` (bool), `limit` (default 20). Enriches the most
frequently observed public indicators and stores the results against them.

---

## Reports

### `POST /api/investigations/{case_id}/reports` → 201
```json
{"report_format": "pdf", "section": "findings", "actor": "umar"}
```

`report_format`: `pdf` | `json` | `csv`. `section` applies to CSV only.

### `GET /api/investigations/{case_id}/reports`
### `GET /api/reports/{report_id}/download`
Returns the file with the correct content type. 404 if the record is unknown, 410 if
the file is no longer on disk.

### `GET /api/investigations/{case_id}/report-preview`
The full report payload as JSON, without writing a file.

### `GET /api/reports/csv-sections`
Sections available for CSV export.

---

## Worked example

```bash
BASE=http://127.0.0.1:8000

CASE=$(curl -s -X POST $BASE/api/investigations \
  -H 'Content-Type: application/json' \
  -d '{"title":"SSH brute force on web01","priority":"high","analyst":"umar"}' \
  | python3 -c 'import sys,json; print(json.load(sys.stdin)["case_id"])')

curl -s -X POST $BASE/api/investigations/$CASE/evidence \
  -F 'file=@/var/log/auth.log' -F 'collected_by=umar' \
  -F 'source_description=Collected from web01 during triage' > /dev/null

curl -s -X POST $BASE/api/investigations/$CASE/analyze \
  -H 'Content-Type: application/json' -d '{"actor":"umar"}' | python3 -m json.tool

curl -s -X POST $BASE/api/investigations/$CASE/ai-investigation \
  -H 'Content-Type: application/json' -d '{"actor":"umar"}' \
  | python3 -c 'import sys,json; print(json.load(sys.stdin)["executive_summary"])'

RPT=$(curl -s -X POST $BASE/api/investigations/$CASE/reports \
  -H 'Content-Type: application/json' -d '{"report_format":"pdf","actor":"umar"}' \
  | python3 -c 'import sys,json; print(json.load(sys.stdin)["report_id"])')

curl -s -OJ $BASE/api/reports/$RPT/download
```
