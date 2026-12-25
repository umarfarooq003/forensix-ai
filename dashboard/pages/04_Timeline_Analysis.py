"""Interactive incident timeline."""
from __future__ import annotations

import sys
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parents[2]
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

import streamlit as st  # noqa: E402

from dashboard.components import api_client as api  # noqa: E402
from dashboard.components import ui  # noqa: E402

ui.page_setup("Timeline")
st.title("Incident timeline")
st.caption("Events from every evidence source, normalised to UTC and ordered.")

ok, cases = api.get("/api/investigations", params={"limit": 500})
if not ok:
    ui.backend_error(str(cases))
    st.stop()
case = ui.case_selector(cases, key="timeline_case")
if case is None:
    st.stop()
case_id = case["case_id"]

ok, events = api.get(f"/api/investigations/{case_id}/timeline")
if not ok:
    ui.backend_error(str(events))
    st.stop()
if not events:
    st.info("No timeline events yet. Run analysis on the Evidence Management page.")
    st.stop()

filters = st.columns(3)
severity = filters[0].selectbox(
    "Severity", ["all", "critical", "high", "medium", "low", "informational"])
types = sorted({e["event_type"] for e in events})
event_type = filters[1].selectbox("Event type", ["all"] + types)
sources = sorted({e["source"] for e in events})
source = filters[2].selectbox("Source", ["all"] + sources)

filtered = [
    e for e in events
    if (severity == "all" or e["severity"] == severity)
    and (event_type == "all" or e["event_type"] == event_type)
    and (source == "all" or e["source"] == source)
]

timed = [e for e in filtered if e["occurred_at"]]
untimed = [e for e in filtered if not e["occurred_at"]]
uncertain = [e for e in filtered if e["timestamp_uncertain"]]

metrics = st.columns(4)
with metrics[0]:
    ui.metric_card("Events shown", len(filtered), f"of {len(events)} total")
with metrics[1]:
    ui.metric_card("With timestamp", len(timed), "ordered chronologically")
with metrics[2]:
    ui.metric_card("Uncertain time", len(uncertain), "year or zone inferred",
                   accent="#FFC857")
with metrics[3]:
    ui.metric_card("No timestamp", len(untimed), "cannot be ordered", accent="#FF8C42")

if uncertain or untimed:
    ui.note(
        "Events with an uncertain or missing timestamp are shown but never given an "
        "invented time. Syslog formats omit the year and timezone, so the year is "
        "inferred and flagged."
    )

if timed:
    import pandas as pd
    import plotly.express as px

    frame = pd.DataFrame(timed)
    frame["occurred_at"] = pd.to_datetime(frame["occurred_at"], utc=True, errors="coerce")
    frame = frame.dropna(subset=["occurred_at"])
    frame["label"] = frame["description"].str.slice(0, 90)
    figure = px.scatter(
        frame, x="occurred_at", y="event_type", color="severity",
        hover_data={"label": True, "source": True, "username": True,
                    "source_ip": True, "raw_reference": True, "occurred_at": True},
        color_discrete_map=ui.SEVERITY_COLOURS,
        category_orders={"severity": ["critical", "high", "medium", "low",
                                      "informational"]},
    )
    figure.update_traces(marker=dict(size=13, line=dict(width=1, color="#0E1117")))
    figure.update_layout(
        height=430, paper_bgcolor="rgba(0,0,0,0)", plot_bgcolor="rgba(0,0,0,0)",
        font=dict(color="#C3D0E2"), margin=dict(l=10, r=10, t=30, b=10),
        xaxis=dict(gridcolor="#243049", title="Time (UTC)"),
        yaxis=dict(gridcolor="#243049", title=""),
        legend=dict(orientation="h", y=1.12),
    )
    st.plotly_chart(figure, width="stretch")

    st.subheader("Event volume over time")
    counts = (frame.set_index("occurred_at")
              .groupby([pd.Grouper(freq="1min"), "severity"]).size()
              .reset_index(name="events"))
    bars = px.bar(counts, x="occurred_at", y="events", color="severity",
                  color_discrete_map=ui.SEVERITY_COLOURS)
    bars.update_layout(
        height=230, paper_bgcolor="rgba(0,0,0,0)", plot_bgcolor="rgba(0,0,0,0)",
        font=dict(color="#C3D0E2"), margin=dict(l=10, r=10, t=10, b=10),
        xaxis=dict(gridcolor="#243049", title=""), yaxis=dict(gridcolor="#243049"),
        showlegend=False, bargap=0.1,
    )
    st.plotly_chart(bars, width="stretch")

st.subheader("Correlated sequences")
ok, correlation = api.post(f"/api/investigations/{case_id}/correlate")
if ok:
    sequences = correlation.get("correlated_sequences", [])
    if sequences:
        for sequence in sequences:
            st.markdown(
                f"<div class='fx-card'><h4>{sequence['pattern']}</h4>"
                f"<div class='meta'>{sequence['gap_seconds']} seconds apart</div>"
                f"<div class='reason'>{sequence['explanation']}</div>"
                f"<div class='meta' style='margin-top:6px'>"
                f"1. {sequence['first_event']['occurred_at']} - "
                f"{sequence['first_event']['description'][:110]}<br/>"
                f"2. {sequence['second_event']['occurred_at']} - "
                f"{sequence['second_event']['description'][:110]}</div></div>",
                unsafe_allow_html=True,
            )
    else:
        st.caption("No known suspicious sequence was identified in this timeline.")

    gaps = correlation.get("evidence_gaps", [])
    if gaps:
        st.subheader("Periods with no recorded activity")
        ui.dataframe(gaps, ["from", "to", "gap_minutes", "note"])

st.subheader("Timeline events")
ui.dataframe(filtered, ["occurred_at", "event_type", "severity", "source", "description",
                        "username", "source_ip", "timestamp_uncertain",
                        "original_timestamp", "raw_reference"], height=420)

st.subheader("Export")
export_columns = st.columns(2)
if export_columns[0].button("Prepare CSV export"):
    ok, report = api.post(f"/api/investigations/{case_id}/reports",
                          json_body={"report_format": "csv", "section": "timeline",
                                     "actor": case["analyst"]})
    if ok:
        ok_dl, content = api.download(f"/api/reports/{report['report_id']}/download")
        if ok_dl:
            st.download_button("Download timeline CSV", data=content,
                               file_name=report["filename"], mime="text/csv")
    else:
        st.error(str(report))

if export_columns[1].button("Prepare JSON export"):
    ok, report = api.post(f"/api/investigations/{case_id}/reports",
                          json_body={"report_format": "json", "actor": case["analyst"]})
    if ok:
        ok_dl, content = api.download(f"/api/reports/{report['report_id']}/download")
        if ok_dl:
            st.download_button("Download case JSON", data=content,
                               file_name=report["filename"], mime="application/json")
    else:
        st.error(str(report))
