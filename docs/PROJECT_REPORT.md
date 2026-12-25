# Project report — ForensiX AI

**AI-Powered Digital Forensics and Incident Response Platform**

---

## 1. Problem statement

A security analyst investigating an incident on one host typically receives a folder
of evidence: a Windows event-log export, `auth.log` and `syslog` from a Linux server,
a registry export, maybe a suspicious script. Turning that into an answer means doing
several unrelated jobs by hand:

- hashing each file and keeping a record that it was not altered;
- parsing each log format separately, each with its own tooling;
- noticing that a burst of failures and a later success are the same story;
- normalising timestamps that use different formats and timezones;
- extracting indicators and deciding which are safe to look up externally;
- mapping what was seen to a framework the organisation reports against;
- writing a report that distinguishes what is proven from what is suspected.

This is slow, and it is where mistakes happen. Three failure modes recur:

1. **Context is lost between sources.** The Windows logon and the Linux cron entry
   are read in different tools, so the connection is missed.
2. **Confidence is overstated.** A suspicious file extension becomes "malware
   detected" by the time it reaches a manager.
3. **The investigation is not defensible.** Nobody recorded which hash was verified
   when, or why a particular event was treated as significant.

Existing commercial DFIR suites address this but are expensive, heavyweight and often
require dedicated infrastructure. Open-source tooling exists for each individual step
but leaves the integration — and the discipline — to the analyst.

**ForensiX AI** is an attempt at the integration layer: one platform, on one virtual
machine, that ingests evidence safely, runs the analysis consistently, keeps fact and
hypothesis apart, and produces a report an investigator can defend.

---

## 2. Objectives

1. Ingest common DFIR evidence formats safely, preserving the originals and
   maintaining a chain of custody.
2. Analyse Windows and Linux artefacts with explained, configurable detections.
3. Reconstruct a unified incident timeline without inventing anything the evidence
   does not contain.
4. Extract indicators and classify them so internal data cannot leak to a third party.
5. Map findings to MITRE ATT&CK only where the evidence supports the mapping.
6. Score severity in a way that separates potential impact from evidential confidence.
7. Provide AI-assisted investigation that remains fully functional without any API key.
8. Produce a professional incident report in PDF, JSON and CSV.
9. Run on a single 16 GB Kali VM with no GPU and no mandatory cloud service.
10. Be verifiable: automated tests covering every subsystem.

---

## 3. Methodology

The project was built in twelve phases, each ending with a working, tested increment:

| Phase | Deliverable |
|---|---|
| 1 | Project structure, configuration, logging, validation utilities |
| 2 | Database schema, case management, evidence ingestion, hashing, custody |
| 3 | File, metadata, Windows, Linux, process, persistence and YARA modules |
| 4 | IOC extraction, detection rules, severity engine, ATT&CK mapping |
| 5 | Timeline reconstruction and event correlation |
| 6 | Agent graph, prompts, prompt-injection defence, rule-based fallback |
| 7 | Optional threat-intelligence integrations |
| 8 | PDF, JSON and CSV reporting |
| 9 | FastAPI backend and Streamlit dashboard |
| 10 | Synthetic datasets and three demonstration cases |
| 11 | Automated tests and defect correction |
| 12 | Documentation |

Every module was verified against realistic sample data as it was written, rather
than at the end. Several design decisions came directly from that testing — the
`systemctl status` false positive, the forced ATT&CK mappings and the duplicated
correlation sequences were all found by running the code on sample evidence and
reading the output critically.

---

## 4. System design

### 4.1 Architecture

Three processes on one VM: a Streamlit dashboard, a FastAPI backend and a SQLite
database, with evidence and reports on the local filesystem. The dashboard holds no
analysis logic; everything it displays comes from the API, so the screen and the
report can never disagree.

Dependencies point one way: presentation → API → orchestration → domain →
persistence. A forensic module never imports the API; the API never writes SQL.

### 4.2 Data model

Twelve tables rooted at `investigations`, with cascade deletes. The notable choices:

- **Public identifiers** (`CASE-…`, `EVD-…`, `FND-…`) are separate from integer
  primary keys, so report references stay stable and readable.
- **Severity and confidence are separate columns**, never a single score.
- **`finding_class`** records whether a statement is confirmed evidence, a suspicious
  indicator or a hypothesis.
- **Unique constraints** prevent duplicate evidence per case and make indicator
  storage an upsert that merges occurrence counts.
- **`evidence_hashes`** records a hash per stage, giving a verification history rather
  than a single value.

### 4.3 The severity engine

The design problem: a plausible but unproven claim of data exfiltration is
high-impact, and reporting it as "critical" would be wrong. The engine therefore
computes two independent values — an impact score from indicator categories,
correlation count, asset importance and attack progression, and a confidence level
from the evidence — then derives severity from impact and **caps** it by confidence.
An unverified finding can never exceed `low`.

Every assessment carries the list of factors that produced it, so the number can be
argued with.

### 4.4 The AI layer

The requirement was AI assistance that does not become a dependency. The solution:
each of the seven agents is defined by a prompt, a state-rendering function and a
**deterministic local implementation**. The runner attempts the LLM only when a key
is present and AI is explicitly enabled, validates the response shape, and falls back
locally on any failure. When LangGraph is installed the agents run as a compiled
graph; otherwise a built-in sequential runner executes the same nodes in the same
order, producing an identical output structure.

The agents read only findings that deterministic modules produced. They cannot create
a finding, change a severity or alter a hash — which is what makes it safe to run
them over attacker-controlled evidence.

---

## 5. Implementation

### 5.1 Statistics

| Measure | Value |
|---|---|
| Python modules (excluding `__init__.py`) | 67 |
| Lines of Python (application and dashboard) | ~15,200 |
| Lines of test code | ~1,900 |
| Automated tests | 160 |
| Database tables | 12 |
| REST endpoints | 38 operations across 32 paths |
| Dashboard pages | 9 |
| Forensic modules | 8 |
| AI agents | 7 |
| YARA rules | 23 across 3 files |
| ATT&CK techniques in the local dataset | 58 |
| Windows event IDs catalogued | 27 |
| Configurable detection rules | 8 |

### 5.2 Decisions worth recording

**No settings library.** Configuration is plain `os.environ` with a small `.env`
reader. It removes a dependency that could fail to install on a minimal Kali image,
and configuration is simple enough not to need one.

**Extensionless artefacts are valid evidence.** The first run of the sample-data
generator failed because `crontab`, `passwd` and `authorized_keys` have no extension.
Requiring an investigator to rename `/etc/passwd` before uploading it would be a
usability defect, so the validator recognises a list of Unix artefact names and maps
them to the right evidence family.

**Documentation IP ranges are classified separately.** Python's `ipaddress` reports
RFC 5737 ranges as "private", which is correct but unhelpful in a report. The
classifier identifies them explicitly as `documentation`, so the reason they are
excluded from external lookup is accurate.

**ATT&CK sub-techniques require their own evidence.** The first mapper version
attached every technique listed for a category, which produced "SSH Authorized Keys"
on a finding about cron. Each specific technique now carries the keywords that must
appear in the finding text before it may be suggested, and an empty mapping is an
accepted result.

**Read-only inspection is not a high-risk action.** The first Linux analyser flagged
`sudo systemctl status app.service` as a high-risk sudo command. A benign-pattern
list now suppresses read-only invocations, so the finding list is not buried in
noise.

### 5.3 Non-obvious engineering

- **Streaming hashes.** Evidence is hashed in 1 MiB chunks, so a multi-gigabyte image
  does not consume memory proportional to its size.
- **Correlation de-duplication.** Many failures preceding one success previously
  produced one sequence per failure. The de-duplication key is now the outcome event,
  keeping the earliest matching start.
- **Archive extraction limits.** Member count, uncompressed size and compression
  ratio are all checked before extraction, and each member is streamed with a
  declared-size check so a lying header cannot overrun the limit.
- **Idempotent re-analysis.** Re-running a case clears and rebuilds the timeline, and
  alerts carry a deterministic de-duplication key, so repeated runs do not inflate the
  data.

---

## 6. Testing

### 6.1 Approach

160 automated tests across nine files, running against a temporary database and
storage tree so no real case data is touched.

| File | Tests | Covers |
|---|---|---|
| `test_hashing.py` | 6 | Digests, streaming, verification, tamper detection |
| `test_evidence.py` | 23 | Intake, read-only storage, duplicates, custody, path traversal, zip bombs, extension and size validation |
| `test_analysis.py` | 33 | Each forensic module, rule engine, severity model, ATT&CK mapping, pipeline, prompt-injection screening |
| `test_timeline.py` | 15 | Timestamp parsing, ordering, correlation, gaps, exports, idempotence |
| `test_iocs.py` | 17 | Extraction, address classification, local list matching, enrichment refusals |
| `test_api.py` | 24 | Every endpoint group, validation failures, error codes |
| `test_reporting.py` | 18 | Payload assembly, PDF/JSON/CSV writers, download endpoint |
| `test_startup.py` | 15 | Database initialisation, config safety, secret redaction, module imports |
| `test_dashboard.py` | 9 | Every page rendered against the real backend |

### 6.2 Results

```
160 passed in 11.19s
```

All tests were executed; none are skipped on this installation. The YARA and PDF
tests are marked `optional_dep` and skip gracefully where those libraries are absent.

### 6.3 Defects found and fixed during testing

| Defect | Fix |
|---|---|
| `crontab`, `passwd`, `authorized_keys` rejected for having no extension | Recognised-artefact list with evidence-type mapping |
| `.reg` and `.service` files rejected | Extension allow-list extended with persistence-artefact types |
| Multi-line regexes for cron and `/etc/passwd` never matched | `re.MULTILINE` added |
| ATT&CK mapper attached unsupported sub-techniques | Keyword requirements per technique; empty mapping now valid |
| Correlation reported one sequence per failed login | De-duplication keyed on the outcome event |
| `systemctl status` flagged as high-risk sudo | Benign read-only command list |
| `169.254.0.0/16` classified as "private" | Scope checks reordered, most specific first |
| Threat-hunting agent crashed on serialised timeline state | `attack_stages()` accepts objects or dictionaries |
| Dashboard CSS crashed on `%` characters | Removed `%`-formatting from the stylesheet |
| `st.dataframe(height=None)` rejected by Streamlit | Height passed only when set |
| Question answering matched on stop-words | Stop-word filter plus a minimum match threshold |

Each was found by running the code against realistic data or by a test written to
assert the intended behaviour — not by inspection alone.

---

## 7. Results

The platform meets every acceptance criterion:

- the backend starts and reports healthy; the dashboard loads all nine pages;
- the database initialises automatically and records a schema version;
- cases can be created, searched, updated and closed;
- evidence uploads are hashed, stored read-only and verifiable;
- Windows and Linux artefacts are analysed with explained findings;
- indicators are extracted and classified by address scope;
- the timeline is reconstructed, correlated and exportable;
- ATT&CK mappings carry a rationale and a confidence;
- AI investigation works both with and without an API key;
- PDF, JSON and CSV reports generate and download;
- three synthetic demonstration cases produce meaningful results end to end;
- 160 automated tests pass.

On the demonstration data, a case containing one `auth.log`, a crontab and a passwd
file produces 45 findings, 23 indicators, 18 ATT&CK techniques and a 42-event
timeline, and is assessed `critical` with `confirmed` confidence — from a pipeline
run that takes under a second.

---

## 8. Limitations

**Analytical**

- Memory images and packet captures are inventoried and hashed, not analysed.
- Detection is signature and heuristic based: it finds configured patterns, not novel
  techniques.
- Windows coverage depends on audit configuration — command lines need command-line
  auditing, script blocks need script-block logging.
- The ATT&CK dataset is a curated 58-technique subset and must be re-validated
  against the official release before formal use.
- Syslog timestamps carry no year or timezone; the year is inferred and flagged.

**Architectural**

- No API authentication; the design assumes a single-analyst workstation.
- SQLite suits one analyst, not a team.
- Analysis is synchronous, so a very large upload blocks its request.
- The bundled indicator list is synthetic and must be replaced for operational use.

**Honest framing**

The platform reports what the supplied evidence shows. The absence of a finding is
not evidence that nothing happened — it means the evidence analysed contains no
indicator the configured detections recognise. Every generated report states this.

---

## 9. Future scope

1. **Volatility 3 integration** — process lists, network connections and injected
   code from memory images, feeding the same finding model.
2. **Plaso import** — merge a `log2timeline` super-timeline with the native one.
3. **PCAP decoding** — flow summaries, DNS and HTTP indicators, data-volume
   measurement to support or refute exfiltration hypotheses.
4. **Sigma rule support** — consume community rulesets instead of only the local YAML
   format.
5. **Full ATT&CK via STIX/TAXII** — automatic dataset refresh and a Navigator-
   compatible layer export.
6. **Multi-user deployment** — authentication, role-based access control, PostgreSQL,
   per-case authorisation and API audit logging.
7. **Asynchronous analysis** — a task queue so large evidence sets process in the
   background with progress reporting.
8. **Cross-case pivoting** — search an indicator across every case to spot a campaign.

---

## 10. Conclusion

ForensiX AI shows that a complete, defensible DFIR workflow — safe ingestion through
to a signed-off report — fits on one modest virtual machine, with no GPU and no
mandatory cloud dependency.

The engineering lesson worth keeping is that the hard part was not adding
capabilities but constraining them: refusing to force an ATT&CK mapping, capping
severity when confidence is weak, labelling evidence that could not be parsed,
treating a prompt injection as a finding rather than a bug, and keeping the AI layer
optional so the platform never depends on something that might not answer.

An investigation tool is only useful if its output can be defended. Those constraints
are what make the output defensible, and they are enforced in code and verified by
tests rather than left to the analyst to remember.
