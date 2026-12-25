"""ForensiX AI - dashboard home.

Run with:  streamlit run dashboard/Home.py
"""
from __future__ import annotations

import sys
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parents[1]
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

import streamlit as st  # noqa: E402

from dashboard.components import api_client as api  # noqa: E402
from dashboard.components import ui  # noqa: E402

ui.page_setup("Home")

st.title("ForensiX AI")
st.caption(
    "AI-powered digital forensics and incident response platform - "
    "for use only on systems and evidence you are authorised to examine."
)

ok, health = api.health()
if not ok:
    ui.backend_error(str(health))
    st.stop()

modules = health["modules"]
with st.sidebar:
    st.subheader("Platform status")
    st.write(f"**Backend:** {health['status']}")
    st.write(f"**Version:** {health['version']}")
    st.write(f"**Database:** {'ready' if health['database_ready'] else 'not ready'} "
             f"(schema v{health['schema_version']})")
    st.divider()
    st.subheader("Modules")
    st.write(f"YARA: {'available' if modules['yara']['available'] else 'unavailable'} "
             f"({modules['yara']['rule_files']} rule files)")
    st.write(f"EVTX parser: "
             f"{'available' if modules['evtx_parser']['available'] else 'unavailable'}")
    st.write(f"PDF reporting: "
             f"{'available' if modules['pdf_reporting']['available'] else 'unavailable'}")
    st.write(f"Detection rules: {modules['detection_rules']['loaded']} loaded")
    st.write(f"ATT&CK dataset: {modules['mitre_dataset'].get('technique_count', 0)} techniques")
    st.write(f"AI engine: **{modules['ai']['engine']}**")
    st.write("External enrichment: "
             + ("enabled" if modules["threat_intel"]["external_enrichment_enabled"]
                else "disabled"))

ok, stats = api.get("/api/stats")
if not ok:
    ui.backend_error(str(stats))
    st.stop()

st.subheader("Operations overview")
row1 = st.columns(4)
with row1[0]:
    ui.metric_card("Investigations", stats["total_investigations"],
                   f"{stats['closed_cases']} closed")
with row1[1]:
    ui.metric_card("Open cases", stats["open_cases"], "awaiting analyst action",
                   accent="#FFC857")
with row1[2]:
    ui.metric_card("Evidence items", stats["total_evidence"], "stored read-only")
with row1[3]:
    ui.metric_card("Findings", stats["total_findings"],
                   f"{stats['total_iocs']} indicators extracted")

row2 = st.columns(4)
with row2[0]:
    ui.metric_card("Critical alerts", stats["critical_alerts"], "needs attention now",
                   accent="#FF4B4B")
with row2[1]:
    ui.metric_card("High alerts", stats["high_alerts"], "triage next", accent="#FF8C42")
with row2[2]:
    ui.metric_card("Timeline events", stats["total_timeline_events"], "normalised to UTC")
with row2[3]:
    ui.metric_card("Reports generated", stats["total_reports"], "PDF / JSON / CSV")

left, right = st.columns([3, 2], gap="large")

with left:
    st.subheader("Findings by severity")
    breakdown = stats.get("severity_breakdown", {})
    if sum(breakdown.values()):
        import plotly.graph_objects as go

        order = ["critical", "high", "medium", "low", "informational"]
        figure = go.Figure(go.Bar(
            x=[breakdown.get(level, 0) for level in order],
            y=[level.capitalize() for level in order],
            orientation="h",
            marker_color=[ui.SEVERITY_COLOURS[level] for level in order],
            text=[breakdown.get(level, 0) for level in order],
            textposition="outside",
        ))
        figure.update_layout(
            height=260, margin=dict(l=10, r=10, t=10, b=10),
            paper_bgcolor="rgba(0,0,0,0)", plot_bgcolor="rgba(0,0,0,0)",
            font=dict(color="#C3D0E2"), xaxis=dict(gridcolor="#243049"),
            yaxis=dict(autorange="reversed"), showlegend=False,
        )
        st.plotly_chart(figure, width="stretch")
    else:
        st.caption("No findings recorded yet.")

    st.subheader("Recent investigations")
    ui.dataframe(
        stats.get("recent_investigations", []),
        ["case_id", "title", "status", "priority", "is_synthetic", "created_at"],
    )

with right:
    st.subheader("Recent findings")
    recent = stats.get("recent_findings", [])
    if recent:
        for finding in recent[:8]:
            st.markdown(
                f"{ui.severity_badge(finding['severity'])} "
                f"**{finding['title'][:72]}**  \n"
                f"<span style='color:#8FA3BF;font-size:0.78rem'>"
                f"{finding['case_id']} &middot; {finding['module']} &middot; "
                f"{finding['created_at'][:19]}</span>",
                unsafe_allow_html=True,
            )
    else:
        st.caption("No findings recorded yet.")

st.divider()
ui.note(
    "Getting started: create a case on the Investigations page, upload evidence on the "
    "Evidence Management page, then run analysis. For a guided demonstration run "
    "`python scripts/generate_sample_data.py`, which builds three synthetic cases."
)
st.caption(
    "Findings are classified as confirmed evidence, suspicious indicator or hypothesis. "
    "Severity describes potential impact and is reported separately from confidence in "
    "the underlying evidence."
)
