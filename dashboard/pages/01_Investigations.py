"""Investigation (case) management page."""
from __future__ import annotations

import sys
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parents[2]
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

import streamlit as st  # noqa: E402

from dashboard.components import api_client as api  # noqa: E402
from dashboard.components import ui  # noqa: E402

ui.page_setup("Investigations")
st.title("Investigation management")
st.caption("Create, search and update forensic cases.")

tab_list, tab_create, tab_detail = st.tabs(["All cases", "Create case", "Case detail"])

with tab_create:
    st.subheader("Open a new investigation")
    with st.form("create_case"):
        columns = st.columns(2)
        title = columns[0].text_input("Case title *", max_chars=255,
                                      placeholder="Suspicious SSH authentication on web01")
        category = columns[1].text_input("Incident category", value="unspecified",
                                         max_chars=80,
                                         placeholder="intrusion / malware / insider")
        columns = st.columns(3)
        priority = columns[0].selectbox("Priority", ["low", "medium", "high", "urgent"],
                                        index=1)
        analyst = columns[1].text_input("Assigned analyst", value="analyst", max_chars=120)
        is_synthetic = columns[2].checkbox(
            "Synthetic / training case", value=False,
            help="Mark cases built from generated evidence so reports carry a warning.")
        description = st.text_area("Description", height=120,
                                   placeholder="What prompted this investigation?")
        submitted = st.form_submit_button("Create investigation", type="primary")

    if submitted:
        if not title or len(title.strip()) < 3:
            st.error("A case title of at least 3 characters is required.")
        else:
            ok, result = api.post("/api/investigations", json_body={
                "title": title.strip(), "description": description,
                "category": category or "unspecified", "priority": priority,
                "analyst": analyst or "unassigned", "is_synthetic": is_synthetic,
            })
            if ok:
                st.success(f"Created case {result['case_id']}")
                st.session_state["selected_case"] = result["case_id"]
            else:
                ui.backend_error(str(result))

with tab_list:
    filters = st.columns([2, 2, 3])
    status_choice = filters[0].selectbox(
        "Status", ["all", "open", "in_progress", "pending_review", "closed", "reopened"])
    limit = filters[1].number_input("Maximum rows", min_value=10, max_value=500, value=100,
                                    step=10)
    search = filters[2].text_input("Search title, description or case ID",
                                   placeholder="e.g. ssh, ransomware, CASE-")

    params = {"limit": int(limit)}
    if status_choice != "all":
        params["status"] = status_choice
    if search:
        params["search"] = search

    ok, cases = api.get("/api/investigations", params=params)
    if not ok:
        ui.backend_error(str(cases))
        st.stop()

    st.caption(f"{len(cases)} case(s)")
    ui.dataframe(cases, ["case_id", "title", "status", "priority", "category", "analyst",
                         "evidence_count", "finding_count", "is_synthetic", "created_at"])

with tab_detail:
    ok, cases = api.get("/api/investigations", params={"limit": 500})
    if not ok:
        ui.backend_error(str(cases))
        st.stop()
    case = ui.case_selector(cases, key="investigations_detail")
    if case:
        if case.get("is_synthetic"):
            ui.banner("This case is marked as synthetic demonstration data.")

        columns = st.columns(4)
        with columns[0]:
            ui.metric_card("Status", case["status"].replace("_", " "))
        with columns[1]:
            ui.metric_card("Priority", case["priority"])
        with columns[2]:
            ui.metric_card("Evidence", case["evidence_count"])
        with columns[3]:
            ui.metric_card("Findings", case["finding_count"])

        st.write(f"**Description:** {case['description'] or 'none recorded'}")
        st.write(f"**Analyst:** {case['analyst']} &middot; **Opened:** {case['created_at']}",
                 unsafe_allow_html=True)

        st.subheader("Update case")
        with st.form("update_case"):
            update_columns = st.columns(3)
            new_status = update_columns[0].selectbox(
                "Status", ["open", "in_progress", "pending_review", "closed", "reopened"],
                index=["open", "in_progress", "pending_review", "closed",
                       "reopened"].index(case["status"]))
            new_priority = update_columns[1].selectbox(
                "Priority", ["low", "medium", "high", "urgent"],
                index=["low", "medium", "high", "urgent"].index(case["priority"]))
            new_analyst = update_columns[2].text_input("Analyst", value=case["analyst"])
            update = st.form_submit_button("Save changes")
        if update:
            ok, result = api.patch(f"/api/investigations/{case['case_id']}", json_body={
                "status": new_status, "priority": new_priority, "analyst": new_analyst,
            })
            st.success("Case updated.") if ok else ui.backend_error(str(result))

        st.subheader("Analyst notes")
        with st.form("add_note"):
            note_text = st.text_area("New note", height=90)
            note_author = st.text_input("Author", value=case["analyst"])
            add_note = st.form_submit_button("Add note")
        if add_note and note_text.strip():
            ok, result = api.post(f"/api/investigations/{case['case_id']}/notes",
                                  json_body={"content": note_text,
                                             "author": note_author or "analyst"})
            st.success("Note added.") if ok else ui.backend_error(str(result))

        ok, notes = api.get(f"/api/investigations/{case['case_id']}/notes")
        if ok:
            ui.dataframe(notes, ["created_at", "author", "content"])

        st.subheader("Chain of custody")
        ui.note("Every action taken on this case's evidence is recorded here, "
                "append-only, with the hash observed at the time.")
        ok, custody = api.get(f"/api/investigations/{case['case_id']}/custody")
        if ok:
            ui.dataframe(custody, ["recorded_at", "action", "actor", "evidence_id",
                                   "details", "hash_at_action"], height=320)
