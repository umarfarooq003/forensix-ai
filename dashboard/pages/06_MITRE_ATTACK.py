"""MITRE ATT&CK coverage for a case."""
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

ui.page_setup("MITRE ATT&CK")
st.title("MITRE ATT&CK mapping")
st.caption("Techniques are only listed when the underlying finding supports them.")

ok, dataset = api.get("/api/detection/mitre-dataset")
if ok:
    ui.note(
        f"Local reference dataset: {dataset.get('technique_count', 0)} techniques, "
        f"version {dataset.get('dataset_version', 'unknown')}. "
        "Re-validate technique identifiers against the current official ATT&CK release "
        "before quoting them in a formal report."
    )

ok, cases = api.get("/api/investigations", params={"limit": 500})
if not ok:
    ui.backend_error(str(cases))
    st.stop()
case = ui.case_selector(cases, key="mitre_case")
if case is None:
    st.stop()
case_id = case["case_id"]

ok, mappings = api.get(f"/api/investigations/{case_id}/mitre")
if not ok:
    ui.backend_error(str(mappings))
    st.stop()

if not mappings:
    st.info(
        "No technique mapping is supported by this case's evidence yet. That is a valid "
        "result: a mapping is never forced when the evidence is insufficient."
    )
    st.stop()

by_tactic: dict = defaultdict(set)
for mapping in mappings:
    for tactic in str(mapping["tactic"]).split(", "):
        by_tactic[tactic].add((mapping["technique_id"], mapping["technique_name"]))

unique_techniques = {m["technique_id"] for m in mappings}
sub_techniques = {t for t in unique_techniques if "." in t}

metrics = st.columns(4)
with metrics[0]:
    ui.metric_card("Techniques", len(unique_techniques),
                   f"{len(sub_techniques)} sub-techniques")
with metrics[1]:
    ui.metric_card("Tactics covered", len(by_tactic))
with metrics[2]:
    ui.metric_card("Mappings", len(mappings), "one per supporting finding")
with metrics[3]:
    high = sum(1 for m in mappings if m["confidence"] in {"high", "confirmed"})
    ui.metric_card("High confidence", high, "of all mappings", accent="#4FB477")

st.subheader("Coverage by tactic")
TACTIC_ORDER = [
    "Reconnaissance", "Resource Development", "Initial Access", "Execution",
    "Persistence", "Privilege Escalation", "Defense Evasion", "Credential Access",
    "Discovery", "Lateral Movement", "Collection", "Command and Control",
    "Exfiltration", "Impact",
]
ordered_tactics = [t for t in TACTIC_ORDER if t in by_tactic] + \
                  [t for t in sorted(by_tactic) if t not in TACTIC_ORDER]

columns = st.columns(min(4, max(1, len(ordered_tactics))))
for index, tactic in enumerate(ordered_tactics):
    with columns[index % len(columns)]:
        techniques = sorted(by_tactic[tactic])
        items = "".join(
            f"<div style='color:#C3D0E2;font-size:0.8rem;margin-top:4px'>"
            f"<b>{tid}</b> {name}</div>" for tid, name in techniques
        )
        st.markdown(
            f"<div class='fx-card'><h4>{tactic}</h4>"
            f"<div class='meta'>{len(techniques)} technique(s)</div>{items}</div>",
            unsafe_allow_html=True,
        )

st.subheader("Mapping justifications")
st.caption("Every mapping states why it applies and which finding supports it.")
for mapping in sorted(mappings, key=lambda m: m["technique_id"]):
    with st.expander(
        f"{mapping['technique_id']} - {mapping['technique_name']} "
        f"({mapping['tactic']}) - confidence {mapping['confidence']}"
    ):
        st.write(mapping["rationale"])
        st.caption(f"Supporting evidence: {mapping['supporting_evidence'] or 'see findings'}")

st.subheader("All mappings")
ui.dataframe(mappings, ["technique_id", "technique_name", "tactic", "confidence",
                        "supporting_evidence"], height=320)
