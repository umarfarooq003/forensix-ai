"""Forensic analysis results by module."""
from __future__ import annotations

import sys
from collections import defaultdict
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parents[2]
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

import streamlit as st  # noqa: E402

from dashboard.components import api_client as api  # noqa: E402
from dashboard.components import ui  # noqa: E402

ui.page_setup("Forensic analysis")
st.title("Forensic analysis")
st.caption("Findings grouped by the module that produced them, each with its reason.")

ok, cases = api.get("/api/investigations", params={"limit": 500})
if not ok:
    ui.backend_error(str(cases))
    st.stop()
case = ui.case_selector(cases, key="analysis_case")
if case is None:
    st.stop()
case_id = case["case_id"]

controls = st.columns([2, 3, 2])
with controls[0]:
    severity = ui.severity_filter("analysis_severity")
with controls[1]:
    search = st.text_input("Search findings", placeholder="user, IP, rule, process...")
with controls[2]:
    st.write("")
    if st.button("Re-run analysis", type="primary"):
        with st.spinner("Analysing..."):
            ok, result = api.post(f"/api/investigations/{case_id}/analyze",
                                  json_body={"actor": case["analyst"]})
        st.success(f"{result['findings_created']} finding(s) produced.") if ok \
            else st.error(str(result))

params = {"limit": 1000}
if severity:
    params["severity"] = severity
ok, findings = api.get(f"/api/investigations/{case_id}/findings", params=params)
if not ok:
    ui.backend_error(str(findings))
    st.stop()

if search:
    needle = search.lower()
    findings = [
        f for f in findings
        if needle in " ".join(str(f.get(k, "")) for k in
                              ("title", "description", "detection_reason", "username",
                               "source_ip", "hostname", "process_name", "event_id")).lower()
    ]

if not findings:
    st.info("No findings match. Upload evidence and run analysis on the Evidence "
            "Management page.")
    st.stop()

counts: dict = defaultdict(int)
for finding in findings:
    counts[finding["severity"]] += 1
metric_columns = st.columns(5)
for column, level in zip(metric_columns,
                         ["critical", "high", "medium", "low", "informational"]):
    with column:
        ui.metric_card(level.capitalize(), counts.get(level, 0),
                       accent=ui.SEVERITY_COLOURS[level])

MODULE_LABELS = {
    "file_analyzer": "File analysis",
    "windows_analyzer": "Windows forensics",
    "linux_analyzer": "Linux forensics",
    "process_analyzer": "Process analysis",
    "persistence_analyzer": "Persistence analysis",
    "yara_scanner": "YARA scanning",
    "ioc_detection": "Indicator matching",
    "rules_engine": "Detection rules",
    "prompt_injection_screen": "Prompt-injection screening",
}

by_module: dict = defaultdict(list)
for finding in findings:
    by_module[finding["module"]].append(finding)

ordered = sorted(by_module.items(), key=lambda item: -len(item[1]))
tabs = st.tabs([f"{MODULE_LABELS.get(name, name)} ({len(items)})"
                for name, items in ordered])

for tab, (module_name, items) in zip(tabs, ordered):
    with tab:
        if module_name == "yara_scanner":
            ui.note("YARA matches come from static scanning only. No uploaded file is "
                    "ever executed.")
        if module_name == "prompt_injection_screen":
            ui.banner("Evidence in this case contains text shaped like instructions to "
                      "an AI system. It was neutralised before any AI processing and is "
                      "recorded as a finding in its own right.")
        for finding in sorted(items, key=lambda f: -f["risk_score"]):
            ui.finding_card(finding)

st.divider()
with st.expander("Detection rules and thresholds currently loaded"):
    ok, rules = api.get("/api/detection/rules")
    if ok:
        st.write("**Thresholds**")
        st.json(rules["thresholds"])
        ui.dataframe(rules["rules"], ["rule_id", "name", "severity", "confidence",
                                      "indicator_category", "applies_to", "explanation"])
    else:
        st.caption(str(rules))

with st.expander("YARA module status"):
    ok, yara = api.get("/api/detection/yara")
    st.json(yara) if ok else st.caption(str(yara))
