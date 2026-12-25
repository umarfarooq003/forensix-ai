"""Indicators of compromise and optional reputation enrichment."""
from __future__ import annotations

import sys
from collections import Counter
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parents[2]
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

import streamlit as st  # noqa: E402

from dashboard.components import api_client as api  # noqa: E402
from dashboard.components import ui  # noqa: E402

ui.page_setup("Threat intelligence")
st.title("Threat intelligence")
st.caption("Extracted indicators, local list matches and optional external enrichment.")

ok, status = api.get("/api/threat-intel/status")
if not ok:
    ui.backend_error(str(status))
    st.stop()

enrichment = status["enrichment"]
local_lists = status["local_indicator_lists"]

if not enrichment["external_enrichment_enabled"]:
    ui.note(
        "External enrichment is disabled, so no indicator leaves this machine. Enable it "
        "by setting FORENSIX_EXTERNAL_ENRICHMENT=true in .env and adding the provider API "
        "keys. Manual investigation guidance is available without any key."
    )
if local_lists.get("synthetic_lists"):
    ui.banner(
        "The bundled indicator list is synthetic demonstration data: "
        + ", ".join(local_lists["synthetic_lists"])
        + ". Replace it with your own feed before operational use."
    )

ok, cases = api.get("/api/investigations", params={"limit": 500})
if not ok:
    ui.backend_error(str(cases))
    st.stop()
case = ui.case_selector(cases, key="ti_case")
if case is None:
    st.stop()
case_id = case["case_id"]

ok, iocs = api.get(f"/api/investigations/{case_id}/iocs")
if not ok:
    ui.backend_error(str(iocs))
    st.stop()

if not iocs:
    st.info("No indicators extracted yet. Run analysis on the Evidence Management page.")
    st.stop()

public = [i for i in iocs if i["is_public"]]
counts = Counter(i["ioc_type"] for i in iocs)

metrics = st.columns(4)
with metrics[0]:
    ui.metric_card("Indicators", len(iocs), f"{len(counts)} distinct types")
with metrics[1]:
    ui.metric_card("Publicly routable", len(public), "eligible for lookup")
with metrics[2]:
    ui.metric_card("Non-public", len(iocs) - len(public), "never sent externally",
                   accent="#4FB477")
with metrics[3]:
    ui.metric_card("Local list entries", local_lists["indicator_count"],
                   "matched during analysis")

chart_column, table_column = st.columns([2, 3], gap="large")
with chart_column:
    st.subheader("Indicator types")
    import plotly.express as px

    figure = px.bar(
        x=[c for _, c in counts.most_common()],
        y=[t for t, _ in counts.most_common()],
        orientation="h", color_discrete_sequence=["#3D7EBB"],
    )
    figure.update_layout(
        height=330, paper_bgcolor="rgba(0,0,0,0)", plot_bgcolor="rgba(0,0,0,0)",
        font=dict(color="#C3D0E2"), margin=dict(l=10, r=10, t=10, b=10),
        xaxis=dict(gridcolor="#243049", title="Occurrences"),
        yaxis=dict(title="", autorange="reversed"),
    )
    st.plotly_chart(figure, width="stretch")

with table_column:
    st.subheader("Extracted indicators")
    type_filter = st.selectbox("Type", ["all"] + sorted(counts))
    scope_filter = st.radio("Scope", ["all", "public only", "non-public only"],
                            horizontal=True)
    rows = iocs
    if type_filter != "all":
        rows = [i for i in rows if i["ioc_type"] == type_filter]
    if scope_filter == "public only":
        rows = [i for i in rows if i["is_public"]]
    elif scope_filter == "non-public only":
        rows = [i for i in rows if not i["is_public"]]
    ui.dataframe(rows, ["ioc_type", "value", "occurrences", "is_public", "confidence",
                        "first_seen", "last_seen", "source_evidence"], height=330)

st.subheader("Indicator matches against the local list")
ok, findings = api.get(f"/api/investigations/{case_id}/findings",
                       params={"module": "ioc_detection", "limit": 200})
if ok and findings:
    for finding in findings:
        ui.finding_card(finding)
elif ok:
    st.caption("No extracted indicator matched the local indicator lists.")

st.divider()
st.subheader("External reputation lookup")
ui.note(
    "Only hashes and publicly routable indicators are ever submitted. File contents are "
    "never uploaded. Each lookup needs explicit confirmation below."
)
provider_columns = st.columns(2)
with provider_columns[0]:
    st.write("**VirusTotal**")
    st.json(enrichment["providers"]["virustotal"])
with provider_columns[1]:
    st.write("**AbuseIPDB**")
    st.json(enrichment["providers"]["abuseipdb"])

with st.form("enrich_one"):
    columns = st.columns([2, 4, 2])
    ioc_type = columns[0].selectbox("Type", sorted(counts) or ["ipv4"])
    candidates = [i["value"] for i in iocs if i["ioc_type"] == ioc_type]
    value = columns[1].selectbox("Indicator", candidates or ["-"])
    consent = columns[2].checkbox("I confirm this may be sent externally")
    submitted = st.form_submit_button("Look up indicator")

if submitted:
    ok, result = api.post("/api/threat-intel/enrich", json_body={
        "ioc_type": ioc_type, "value": value, "consent": consent,
    })
    if not ok:
        st.error(str(result))
    else:
        for entry in result["results"]:
            if entry["status"] == "ok":
                st.success(f"{entry['provider']}: {entry['message']}")
                st.json(entry["data"])
            else:
                st.warning(f"{entry['provider']}: {entry['status']} - {entry['message']}")
        if result.get("manual_guidance"):
            st.subheader("Manual investigation steps (no API key required)")
            for step in result["manual_guidance"]["steps"]:
                st.markdown(f"- {step}")
            st.caption(result["manual_guidance"]["note"])
