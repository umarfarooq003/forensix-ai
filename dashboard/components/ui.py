"""Shared Streamlit UI helpers: dark SOC theme, metric cards, tables."""
from __future__ import annotations

from typing import Any, Dict, Iterable, List, Optional

import streamlit as st

SEVERITY_COLOURS = {
    "critical": "#FF4B4B",
    "high": "#FF8C42",
    "medium": "#FFC857",
    "low": "#4FB477",
    "informational": "#6C8EBF",
}

CLASSIFICATION_LABELS = {
    "confirmed_evidence": "CONFIRMED EVIDENCE",
    "suspicious_indicator": "SUSPICIOUS INDICATOR",
    "hypothesis": "HYPOTHESIS",
}

# Plain string: the CSS contains literal % characters, so no %-formatting here.
_CSS = """
<style>
    .stApp { background-color: #0E1117; }
    section[data-testid="stSidebar"] { background-color: #121722; }
    .fx-metric {
        background: linear-gradient(145deg, #171D2B 0%, #121722 100%);
        border: 1px solid #243049; border-left: 4px solid #3D7EBB;
        border-radius: 7px; padding: 14px 16px; height: 100%;
    }
    .fx-metric .label {
        color: #8FA3BF; font-size: 0.72rem; letter-spacing: .09em;
        text-transform: uppercase; margin-bottom: 4px;
    }
    .fx-metric .value { color: #E8EEF7; font-size: 1.85rem; font-weight: 700; line-height: 1.1; }
    .fx-metric .hint { color: #6F829C; font-size: 0.72rem; margin-top: 3px; }
    .fx-badge {
        display: inline-block; padding: 2px 9px; border-radius: 11px;
        font-size: 0.70rem; font-weight: 700; letter-spacing: .05em;
        text-transform: uppercase;
    }
    .fx-card {
        background: #141A26; border: 1px solid #243049; border-radius: 7px;
        padding: 13px 16px; margin-bottom: 11px;
    }
    .fx-card h4 { margin: 0 0 6px 0; color: #E8EEF7; font-size: 1rem; }
    .fx-card .meta { color: #8FA3BF; font-size: 0.76rem; margin-bottom: 7px; }
    .fx-card .reason { color: #C3D0E2; font-size: 0.85rem; line-height: 1.45; }
    .fx-banner {
        background: #2A1515; border: 1px solid #5B2020; color: #FFB3B3;
        border-radius: 6px; padding: 9px 13px; font-size: 0.83rem; margin-bottom: 12px;
    }
    .fx-note {
        background: #121B26; border-left: 3px solid #3D5A80; color: #A9BBD0;
        border-radius: 4px; padding: 9px 13px; font-size: 0.81rem; margin-bottom: 12px;
    }
</style>
"""


def page_setup(title: str, icon: str = "shield", wide: bool = True) -> None:
    """Apply the shared page configuration and dark theme."""
    st.set_page_config(page_title=f"{title} - ForensiX AI", page_icon=icon,
                       layout="wide" if wide else "centered",
                       initial_sidebar_state="expanded")
    st.markdown(_CSS, unsafe_allow_html=True)


def metric_card(label: str, value: Any, hint: str = "", accent: str = "#3D7EBB") -> None:
    """Render a single metric tile."""
    st.markdown(
        f"<div class='fx-metric' style='border-left-color:{accent}'>"
        f"<div class='label'>{label}</div>"
        f"<div class='value'>{value}</div>"
        + (f"<div class='hint'>{hint}</div>" if hint else "")
        + "</div>",
        unsafe_allow_html=True,
    )


def severity_badge(severity: str) -> str:
    """HTML badge for a severity level."""
    colour = SEVERITY_COLOURS.get(str(severity).lower(), "#6C8EBF")
    return (f"<span class='fx-badge' style='background:{colour}22;color:{colour};"
            f"border:1px solid {colour}66'>{str(severity).upper()}</span>")


def classification_badge(classification: str) -> str:
    """HTML badge for a finding classification."""
    label = CLASSIFICATION_LABELS.get(str(classification), str(classification).upper())
    colour = {"confirmed_evidence": "#4FB477", "suspicious_indicator": "#FFC857",
              "hypothesis": "#8FA3BF"}.get(str(classification), "#8FA3BF")
    return (f"<span class='fx-badge' style='background:{colour}22;color:{colour};"
            f"border:1px solid {colour}66'>{label}</span>")


def finding_card(finding: Dict[str, Any]) -> None:
    """Render one finding with its detection reason and evidence reference."""
    context = ", ".join(
        part for part in [
            f"module {finding.get('module')}",
            f"evidence {finding.get('evidence_id')}" if finding.get("evidence_id") else "",
            f"ref {finding.get('evidence_reference')}"
            if finding.get("evidence_reference") else "",
            f"event ID {finding.get('event_id')}" if finding.get("event_id") else "",
            f"user {finding.get('username')}" if finding.get("username") else "",
            f"host {finding.get('hostname')}" if finding.get("hostname") else "",
            f"source IP {finding.get('source_ip')}" if finding.get("source_ip") else "",
            f"observed {finding.get('occurred_at')}" if finding.get("occurred_at") else "",
        ] if part
    )
    st.markdown(
        "<div class='fx-card'>"
        f"{severity_badge(finding.get('severity', 'informational'))} "
        f"{classification_badge(finding.get('classification', 'suspicious_indicator'))} "
        f"<span class='fx-badge' style='background:#1C2638;color:#8FA3BF;"
        f"border:1px solid #2C3A52'>confidence {finding.get('confidence', 'low')}</span>"
        f"<h4>{_escape(finding.get('title', 'Untitled finding'))}</h4>"
        f"<div class='meta'>{_escape(context)}</div>"
        + (f"<div class='reason'>{_escape(finding.get('description', ''))}</div>"
           if finding.get("description") else "")
        + f"<div class='reason'><b>Why this was flagged:</b> "
          f"{_escape(finding.get('detection_reason', ''))}</div>"
        f"<div class='meta' style='margin-top:6px'>Risk score "
        f"{finding.get('risk_score', 0)} &middot; {finding.get('finding_id', '')}</div>"
        "</div>",
        unsafe_allow_html=True,
    )


def banner(message: str) -> None:
    """Red banner for warnings that must not be missed."""
    st.markdown(f"<div class='fx-banner'>{_escape(message)}</div>", unsafe_allow_html=True)


def note(message: str) -> None:
    """Muted informational note."""
    st.markdown(f"<div class='fx-note'>{_escape(message)}</div>", unsafe_allow_html=True)


def _escape(value: Any) -> str:
    text = "" if value is None else str(value)
    return (text.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
            .replace("\n", "<br/>"))


def backend_error(message: str) -> None:
    """Standard treatment for an unreachable or failing backend."""
    st.error(message)
    st.caption(
        "Start the backend and dashboard together with ./scripts/start.sh, or run "
        "`uvicorn app.main:app --host 127.0.0.1 --port 8000` in a separate terminal."
    )


def case_selector(cases: List[Dict[str, Any]], key: str = "case_selector",
                  label: str = "Investigation") -> Optional[Dict[str, Any]]:
    """Sidebar/case picker shared by the analysis pages."""
    if not cases:
        st.info("No investigations yet. Create one on the Investigations page, or run "
                "`python scripts/generate_sample_data.py` for three demonstration cases.")
        return None
    labels = {
        f"{c['case_id']} - {c['title']}"
        + ("  [synthetic]" if c.get("is_synthetic") else ""): c
        for c in cases
    }
    chosen = st.selectbox(label, list(labels), key=key)
    return labels[chosen]


def severity_filter(key: str = "severity_filter") -> Optional[str]:
    """Shared severity filter control."""
    options = ["all", "critical", "high", "medium", "low", "informational"]
    value = st.selectbox("Severity", options, key=key)
    return None if value == "all" else value


def dataframe(records: Iterable[Dict[str, Any]], columns: Optional[List[str]] = None,
              height: Optional[int] = None) -> None:
    """Render records as a dataframe, or a friendly message when empty."""
    import pandas as pd

    rows = list(records)
    if not rows:
        st.caption("Nothing to display yet.")
        return
    frame = pd.DataFrame(rows)
    if columns:
        frame = frame[[c for c in columns if c in frame.columns]]
    # Streamlit rejects height=None, so only pass it when a height was requested.
    if height:
        st.dataframe(frame, width="stretch", height=height, hide_index=True)
    else:
        st.dataframe(frame, width="stretch", hide_index=True)
