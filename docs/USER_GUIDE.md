# User guide

A practical guide to running an investigation in ForensiX AI, written for a SOC
analyst or forensic investigator.

> Use the platform only on systems and evidence you are authorised to examine.

## Before you start

```bash
./scripts/start.sh
```

Open http://127.0.0.1:8501. The **Home** page shows case counts, findings by
severity, recent activity and — in the sidebar — which optional modules are
available on this installation.

## 1. Open an investigation

**Investigations → Create case**

| Field | Guidance |
|---|---|
| Case title | What you are investigating and where: "Suspicious SSH authentication on web01" |
| Incident category | `unauthorised access`, `malware`, `insider`, `persistence`, … |
| Priority | Drives ordering only; severity is calculated from evidence |
| Assigned analyst | Recorded in the custody log and on the report |
| Synthetic / training | Tick for practice data so reports carry a warning |
| Description | What prompted the investigation, and anything you already know |

The case receives an identifier such as `CASE-0C1882793C2D`. Creation is recorded in
the chain of custody.

## 2. Register evidence

**Evidence Management → choose the case → Register evidence**

Supported inputs:

| Category | Formats |
|---|---|
| Windows logs | `.evtx`, or CSV/JSON exports from Event Viewer, `wevtutil`, `Get-WinEvent` |
| Linux logs | `auth.log`, `syslog`, `kern.log`, `secure`, any `.log` or `.txt` |
| Structured data | `.csv`, `.tsv`, `.json`, `.jsonl`, `.xml` |
| Persistence artefacts | `.reg` exports, systemd `.service`, `crontab`, `passwd`, `authorized_keys` |
| Scripts and binaries | `.ps1`, `.sh`, `.py`, `.bat`, `.vbs`, `.exe`, `.dll`, `.bin` |
| Archives | `.zip` containing any of the above |
| Captures and images | `.pcap`, `.pcapng`, `.raw`, `.mem`, `.dmp` (registered and hashed; not decoded) |

Extensionless Unix artefacts (`syslog`, `passwd`, `authorized_keys`, `crontab`, …)
are accepted by name — you do not need to rename them.

**What happens on upload**

1. The filename is sanitised; path components are stripped.
2. The extension or artefact name is checked against the allow-list.
3. The size is checked against the configured limit.
4. The file is written read-only into `storage/evidence/<CASE-ID>/`.
5. SHA-256, MD5 and SHA-1 are computed and the SHA-256 baseline is recorded.
6. If identical content is already on the case, the upload is rejected as a duplicate
   and the existing evidence ID is returned.
7. A ZIP is expanded into a working directory with path-traversal, member-count,
   size and compression-ratio limits, and each supported member is registered
   separately.
8. Everything is written to the chain of custody.

**Source description** matters — record where the evidence came from and how it was
collected. It appears in the report's evidence inventory.

## 3. Verify integrity

Select an evidence item and press **Verify integrity**. The stored file is re-hashed
and compared with the intake baseline. The result, and the hash observed at that
moment, go into the custody log.

Do this when you receive evidence, before you rely on a finding, and before you issue
a report. SHA-256 is the integrity hash of record; MD5 is stored only for
compatibility with legacy tooling and indicator lookups.

## 4. Run the analysis

**Analyse this evidence item** runs the modules for one file.
**Analyse every evidence item in this case** runs the whole pipeline and rebuilds the
timeline.

The pipeline verifies integrity, runs each applicable module, extracts indicators,
builds the timeline, maps ATT&CK techniques, correlates alerts, then verifies
integrity again. Re-running is safe: the timeline is rebuilt rather than appended,
and alerts are deduplicated.

## 5. Read the findings

**Forensic Analysis** groups findings by the module that produced them. Each card
shows:

- **Severity** — potential impact: informational, low, medium, high, critical
- **Classification** — what kind of statement this is:
  - `CONFIRMED EVIDENCE` — directly observed in the evidence
  - `SUSPICIOUS INDICATOR` — consistent with malicious activity, innocent
    explanations available
  - `HYPOTHESIS` — a proposed explanation the evidence does not establish
- **Confidence** — how well the evidence supports it
- **Why this was flagged** — the specific observation and threshold that fired
- **Evidence reference** — the evidence ID and the line or record number

Severity and confidence are deliberately separate. A finding can be high impact and
low confidence; it is then reported as a hypothesis, not as a confirmed incident.

Use the severity filter and the search box to narrow down. Search matches titles,
descriptions, reasons, usernames, addresses, hostnames and process names.

## 6. Work the timeline

**Timeline Analysis** shows every event on one UTC axis.

- Filter by severity, event type or source.
- The metric cards separate events with a parsed timestamp, events with an
  *uncertain* timestamp (syslog carries no year or timezone, so the year is inferred)
  and events with *no* timestamp. Nothing is given an invented time.
- **Correlated sequences** lists recognised patterns such as brute force followed by
  a successful authentication, or privilege escalation followed by persistence, with
  the gap between the two events.
- **Periods with no recorded activity** flags coverage gaps — often it means evidence
  for that window was not collected.
- Export the timeline as CSV or the whole case as JSON.

## 7. Review indicators

**Threat Intelligence** lists every extracted indicator with its type, occurrence
count, first and last sighting, and whether it is publicly routable.

Non-public values — private, loopback, link-local, multicast and RFC 5737
documentation ranges — are marked and are never submitted to an external service.

Matches against the local indicator list appear as findings. The bundled list is
synthetic demonstration data; replace it with your own feed in
`datasets/sample_iocs/`.

**External lookup** requires `FORENSIX_EXTERNAL_ENRICHMENT=true` plus a provider API
key, and each lookup needs you to tick the confirmation box. Without a key you get a
manual investigation checklist instead — WHOIS, registration age, proxy correlation,
baseline comparison — which needs no API access.

## 8. Check the ATT&CK mapping

**MITRE ATT&CK** shows tactic coverage and, for every technique, why the mapping
applies and which finding supports it.

A technique only appears when the finding text or indicator category supports it. An
empty mapping is a valid result and means the evidence did not justify one — it is
not a gap in the tool.

Technique identifiers resolve against a curated local dataset. Re-validate them
against the official ATT&CK release before quoting them in a formal report.

## 9. Run an AI investigation

**AI Investigator → Run investigation**

Seven agents review the deterministic results and produce:

- an **executive summary** for a SOC manager;
- **key findings** with their classification;
- **hypotheses**, each with what would confirm it, what would refute it, and which
  evidence is missing;
- **recommended actions**, every one of which requires human approval.

The top of the page states which engine ran. Without an API key the local rule-based
engine runs, and the summary says so explicitly. The agents can only work from
findings the deterministic modules produced — they cannot create a finding.

**Ask a question** searches the case's stored findings, indicators and timeline. If
the data does not answer the question, the platform says so and lists what evidence
would be needed, rather than guessing.

## 10. Record notes

**Investigations → Case detail → Analyst notes** keeps your reasoning with the case.
Notes appear in the report. Record what you checked, who you spoke to and what you
ruled out — that is what makes an investigation defensible later.

## 11. Generate the report

**Reports → choose a format → Generate report**

| Format | Use |
|---|---|
| PDF | The 18-section incident report, for handover, review or a portfolio |
| JSON | The complete machine-readable payload, for pipelines or evidence archival |
| CSV | One section at a time: findings, IOCs, timeline, ATT&CK, evidence, custody, alerts |

The PDF contains: title and case summary, executive summary, investigation details,
scope, evidence inventory, integrity hashes with the verification log, methodology,
findings, correlated alerts, IOC table, ATT&CK mappings with justification, the
timeline, severity assessment, hypotheses, limitations, recommended remediation,
chain of custody, analyst notes and agent record, and the conclusion.

Reports built from synthetic cases carry a warning on the cover page.

Each generated file is hashed, registered against the case and recorded in the
custody log, so you can prove which report was issued when.

## Reading severity honestly

| Severity | Meaning | Typical response |
|---|---|---|
| Critical | Confirmed high-impact activity, e.g. a service installed from a temp path, a second UID-0 account | Preserve, escalate now |
| High | Strongly supported suspicious activity, e.g. login after a brute force, audit log cleared | Investigate within the shift |
| Medium | Worth review, innocent explanations available, e.g. a new account, a sudo shell | Correlate with change records |
| Low | Weak or contextual, e.g. a watch-list file extension | Note it; do not act alone on it |
| Informational | Recorded for the timeline, e.g. routine sudo | Context only |

When severity is capped because confidence is low, the explanation says so. Read it
before escalating.

## Tuning detections

`datasets/detection_rules.yaml` holds the thresholds and keyword rules. Edit it and
restart the backend — no code change is needed. Each rule carries an `explanation`
that is copied into the finding, so keep it accurate when you add one.

Environment variables override the brute-force threshold and window.

## Good practice

1. Record the source of every evidence item at upload time.
2. Verify integrity when you receive evidence and again before issuing the report.
3. Read the **detection reason**, not just the title, before escalating.
4. Treat hypotheses as questions to answer, never as conclusions.
5. Keep the chain-of-custody log intact — do not edit the database by hand.
6. Preserve evidence before anyone removes a persistence entry from a live host.
7. Have a second analyst review findings before a report leaves the team.
