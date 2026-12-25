"""Evidence upload, inventory and integrity verification."""
from __future__ import annotations

import sys
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parents[2]
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

import streamlit as st  # noqa: E402

from dashboard.components import api_client as api  # noqa: E402
from dashboard.components import ui  # noqa: E402

ui.page_setup("Evidence")
st.title("Digital evidence management")
st.caption("Uploads are stored read-only, hashed at intake and never executed.")

ok, cases = api.get("/api/investigations", params={"limit": 500})
if not ok:
    ui.backend_error(str(cases))
    st.stop()

case = ui.case_selector(cases, key="evidence_case")
if case is None:
    st.stop()
case_id = case["case_id"]

st.subheader("Upload evidence")
ui.note(
    "Supported: Windows event logs (.evtx), Linux/text logs (.log, .txt), CSV and JSON "
    "exports, scripts, executables for static analysis, ZIP archives of the above, and "
    "PCAP or memory images for inventory. Maximum size is set by FORENSIX_MAX_UPLOAD_MB."
)
with st.form("upload_evidence", clear_on_submit=True):
    uploaded = st.file_uploader(
        "Evidence file",
        type=["evtx", "log", "txt", "csv", "json", "jsonl", "xml", "zip", "pcap",
              "pcapng", "exe", "dll", "bin", "ps1", "sh", "py", "bat", "vbs", "raw",
              "mem", "dmp", "yar"],
    )
    columns = st.columns(3)
    source_description = columns[0].text_input(
        "Source description", placeholder="Collected from web01 /var/log on 24 Dec")
    collected_by = columns[1].text_input("Collected by", value=case["analyst"])
    is_synthetic = columns[2].checkbox("Synthetic evidence", value=case["is_synthetic"])
    submitted = st.form_submit_button("Register evidence", type="primary")

if submitted:
    if uploaded is None:
        st.error("Choose a file to upload.")
    else:
        ok, result = api.post(
            f"/api/investigations/{case_id}/evidence",
            files={"file": (uploaded.name, uploaded.getvalue(),
                            uploaded.type or "application/octet-stream")},
            data={"source_description": source_description,
                  "collected_by": collected_by or "analyst",
                  "is_synthetic": str(is_synthetic).lower()},
        )
        if ok:
            if result["created"]:
                st.success(result["message"])
            else:
                st.warning(result["message"])
            if result.get("extracted_members"):
                st.info(f"{len(result['extracted_members'])} archive member(s) registered: "
                        + ", ".join(result["extracted_members"][:10]))
            if result.get("skipped_members"):
                st.warning("Skipped archive members: " + "; ".join(
                    f"{m['member']} ({m['reason']})" for m in result["skipped_members"][:8]))
        else:
            st.error(str(result))

st.divider()
st.subheader("Evidence inventory")
ok, evidence_items = api.get(f"/api/investigations/{case_id}/evidence")
if not ok:
    ui.backend_error(str(evidence_items))
    st.stop()

if not evidence_items:
    st.info("No evidence registered to this case yet.")
    st.stop()

ui.dataframe(evidence_items, ["evidence_id", "original_filename", "evidence_type",
                              "mime_type", "file_size", "status", "is_synthetic",
                              "uploaded_at", "analyzed_at"])

failed = [e for e in evidence_items if e["status"] in {"parse_failed", "unsupported"}]
if failed:
    ui.banner(
        f"{len(failed)} evidence item(s) could not be parsed: "
        + "; ".join(f"{e['evidence_id']} ({e['parse_error'] or 'reason not recorded'})"
                    for e in failed[:5])
    )

st.subheader("Inspect and verify")
chosen = st.selectbox(
    "Evidence item",
    [f"{e['evidence_id']} - {e['original_filename']}" for e in evidence_items],
)
selected = next(e for e in evidence_items
                if chosen.startswith(e["evidence_id"]))

columns = st.columns(3)
with columns[0]:
    ui.metric_card("Type", selected["evidence_type"], selected["mime_type"] or "")
with columns[1]:
    ui.metric_card("Size", f"{selected['file_size']:,} B", selected["status"])
with columns[2]:
    ui.metric_card("Collected by", selected["collected_by"],
                   selected["uploaded_at"][:19])

st.code(
    f"SHA-256 (integrity hash of record): {selected['sha256']}\n"
    f"MD5     (identification only):      {selected['md5']}",
    language="text",
)

action_columns = st.columns(2)
if action_columns[0].button("Verify integrity", type="primary"):
    ok, result = api.post(f"/api/evidence/{selected['evidence_id']}/verify")
    if not ok:
        st.error(str(result))
    elif result["verified"]:
        st.success(f"Integrity verified: {result['reason']}")
    else:
        st.error(f"Integrity check failed: {result['reason']}")
        st.code(f"baseline: {result.get('baseline_sha256')}\n"
                f"current:  {result.get('current_sha256')}")

if action_columns[1].button("Analyse this evidence item"):
    with st.spinner("Running forensic modules..."):
        ok, result = api.post(f"/api/evidence/{selected['evidence_id']}/analyze")
    if not ok:
        st.error(str(result))
    else:
        st.success(
            f"{result['findings_created']} finding(s), {result['iocs_recorded']} "
            f"indicator(s), {result['timeline_events']} timeline event(s)."
        )
        for module in result["modules"]:
            label = (f"{module['module']}: {module['findings_created']} finding(s)")
            with st.expander(label):
                st.json(module)
        if result["limitations"]:
            st.warning("Limitations: " + "; ".join(result["limitations"][:5]))
        if result["errors"]:
            st.error("Errors: " + "; ".join(result["errors"][:5]))

st.divider()
if st.button("Analyse every evidence item in this case"):
    with st.spinner("Analysing case..."):
        ok, result = api.post(f"/api/investigations/{case_id}/analyze",
                              json_body={"actor": case["analyst"],
                                         "rebuild_timeline": True})
    if ok:
        st.success(
            f"Analysed {result['evidence_analysed']} item(s): "
            f"{result['findings_created']} finding(s), {result['iocs_recorded']} "
            f"indicator(s). Case severity: "
            f"{result['case_severity']['severity'].upper()}."
        )
    else:
        st.error(str(result))
