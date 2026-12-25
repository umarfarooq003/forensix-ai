"""AI investigation workspace."""
from __future__ import annotations

import sys
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parents[2]
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

import streamlit as st  # noqa: E402

from dashboard.components import api_client as api  # noqa: E402
from dashboard.components import ui  # noqa: E402

ui.page_setup("AI investigator")
st.title("AI investigator")
st.caption(
    "Seven agents review the deterministic analysis results. Every agent has a local "
    "implementation, so an investigation completes with or without an API key."
)

ok, ai_status = api.get("/api/ai/status")
if not ok:
    ui.backend_error(str(ai_status))
    st.stop()

llm = ai_status["llm"]
graph = ai_status["graph"]

status_columns = st.columns(4)
with status_columns[0]:
    ui.metric_card("Engine", llm["engine"].replace("_", " "),
                   llm["model"] or "deterministic local analysis")
with status_columns[1]:
    ui.metric_card("Orchestrator", graph["orchestrator"].replace("_", " "),
                   "LangGraph installed" if graph["langgraph_installed"]
                   else "built-in sequential runner")
with status_columns[2]:
    ui.metric_card("Agents", len(graph["nodes"]), "run in declared order")
with status_columns[3]:
    ui.metric_card("API key", "configured" if llm["api_key_configured"] else "not set",
                   "AI enabled" if llm["ai_enabled_flag"] else "AI flag off")

ui.note(llm["note"])

with st.expander("Agent graph"):
    st.write(" -> ".join(graph["nodes"]))
    st.caption(graph["note"])

ok, cases = api.get("/api/investigations", params={"limit": 500})
if not ok:
    ui.backend_error(str(cases))
    st.stop()
case = ui.case_selector(cases, key="ai_case")
if case is None:
    st.stop()
case_id = case["case_id"]

st.divider()
action_columns = st.columns([1, 1, 3])
run_clicked = action_columns[0].button("Run investigation", type="primary")
refresh = action_columns[1].button("Load previous runs")

if run_clicked:
    with st.spinner("Running agents over the case..."):
        ok, result = api.post(f"/api/investigations/{case_id}/ai-investigation",
                              json_body={"actor": case["analyst"]})
    if ok:
        st.session_state["ai_result"] = result
        st.success(
            f"Investigation {result['run_id']} completed with the "
            f"'{result['engine']}' engine in {result['duration_seconds']:.2f}s."
        )
    else:
        st.error(str(result))

if refresh:
    ok, runs = api.get(f"/api/investigations/{case_id}/ai-investigation")
    if ok and runs:
        st.session_state["ai_result"] = runs[0]
    elif ok:
        st.info("No previous investigation runs for this case.")
    else:
        st.error(str(runs))

result = st.session_state.get("ai_result")
if result and result.get("case_id") == case_id:
    st.subheader("Executive summary")
    st.write(result["executive_summary"] or "No summary produced.")

    reporting = result["agent_results"].get("reporting_agent", {})
    key_findings = reporting.get("key_findings", [])
    if key_findings:
        st.subheader("Key findings")
        for item in key_findings:
            st.markdown(
                f"{ui.classification_badge(item.get('classification', 'suspicious_indicator'))} "
                f"**{item.get('statement', '')}**  \n"
                f"<span style='color:#8FA3BF;font-size:0.78rem'>"
                f"{item.get('reason', '')[:300]}</span>",
                unsafe_allow_html=True,
            )

    if result.get("hypotheses"):
        st.subheader("Investigation hypotheses")
        ui.note("These are hypotheses, not findings. Each lists what would confirm it, "
                "what would refute it, and which evidence is missing.")
        for index, item in enumerate(result["hypotheses"], start=1):
            with st.expander(f"Hypothesis {index}: {item.get('hypothesis', '')[:110]}"):
                st.write(f"**Supporting evidence:** {item.get('supporting_evidence', '')}")
                st.write(f"**Would confirm:** {item.get('would_confirm', '')}")
                st.write(f"**Would refute:** {item.get('would_refute', '')}")
                gaps = item.get("evidence_gaps", [])
                if gaps:
                    st.write("**Evidence gaps:**")
                    for gap in gaps:
                        st.markdown(f"- {gap}")

    if result.get("recommendations"):
        st.subheader("Recommended actions")
        ui.note("Every action requires human approval. This platform performs no "
                "containment or remediation.")
        ui.dataframe(result["recommendations"],
                     ["priority", "action", "rationale", "requires_approval"])

    st.subheader("Agent outputs")
    agent_results = result.get("agent_results", {})
    tabs = st.tabs([name.replace("_", " ") for name in agent_results])
    for tab, (name, payload) in zip(tabs, agent_results.items()):
        with tab:
            st.caption(
                f"Engine: {payload.get('engine', 'unknown')} &middot; "
                f"{payload.get('duration_seconds', 0)}s"
                + (f" &middot; fallback reason: {payload['fallback_reason']}"
                   if payload.get("fallback_reason") else "")
            )
            if payload.get("prompt_injection_detected"):
                ui.banner("Prompt-injection content was detected in this case's evidence "
                          "and neutralised before processing.")
            for key in ("observations", "correlations", "priority_indicators",
                        "assessments", "attack_narrative", "key_findings"):
                if payload.get(key):
                    st.write(f"**{key.replace('_', ' ').title()}**")
                    ui.dataframe(payload[key])
            with st.expander("Raw agent output"):
                st.json(payload)

    if result.get("evidence_refs"):
        st.caption(f"Evidence references cited: {len(result['evidence_refs'])}")

st.divider()
st.subheader("Ask a question about this case")
ui.note(
    "Answers come only from this case's stored findings, indicators and timeline. "
    "If the data does not answer the question, the platform says so rather than guessing."
)
question = st.text_input("Question",
                         placeholder="Which account was used after the failed logins?")
if st.button("Ask") and question.strip():
    with st.spinner("Searching case data..."):
        ok, answer = api.post(f"/api/investigations/{case_id}/ask",
                              json_body={"question": question, "actor": case["analyst"]})
    if not ok:
        st.error(str(answer))
    else:
        st.markdown(
            ui.classification_badge(answer["classification"])
            + f" <span class='fx-badge' style='background:#1C2638;color:#8FA3BF;"
              f"border:1px solid #2C3A52'>engine {answer['engine']}</span>",
            unsafe_allow_html=True,
        )
        st.code(answer["answer"], language="text")
        if answer.get("evidence_refs"):
            st.caption("Supporting findings: " + ", ".join(answer["evidence_refs"][:12]))
        if answer.get("missing_evidence"):
            st.warning("Missing evidence: " + "; ".join(answer["missing_evidence"]))
