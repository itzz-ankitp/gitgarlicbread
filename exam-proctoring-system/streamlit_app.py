from __future__ import annotations

import os

import pandas as pd
import requests
import streamlit as st
from streamlit_autorefresh import st_autorefresh
from dotenv import load_dotenv

load_dotenv()
st.set_page_config(page_title="Examination Monitor", page_icon="O", layout="wide")
st.markdown(
    """
    <style>
    :root { --ink: #17252a; --muted: #647276; --line: #d7e0df; --mint: #d9eee6; --accent: #147d69; }
    .stApp { background: linear-gradient(135deg, #f3f7f4 0%, #edf2f2 54%, #f7f5ef 100%); color: var(--ink); }
    h1, h2, h3 { font-family: Georgia, 'Times New Roman', serif; color: var(--ink); letter-spacing: 0; }
    [data-testid="stMetric"] { background: rgba(255,255,255,.82); border: 1px solid var(--line); padding: 14px; border-radius: 6px; }
    [data-testid="stSidebar"] { background: #e8f0ec; border-right: 1px solid var(--line); }
    div.stButton > button { border-radius: 4px; border-color: #9eb8ad; }
    </style>
    """,
    unsafe_allow_html=True,
)

st.title("Examination Monitor")
st.caption("Live observations for human review. Automated scores are not probabilities or findings of misconduct.")

with st.sidebar:
    st.subheader("Connection")
    api_url = st.text_input("API address", os.getenv("API_BASE_URL", "http://127.0.0.1:8000")).rstrip("/")
    api_token = st.text_input("Access token", os.getenv("API_ACCESS_TOKEN", ""), type="password")
    live_refresh = st.checkbox("Live refresh", value=True)
    st.button("Refresh data", use_container_width=True)
    if live_refresh:
        st_autorefresh(interval=2000, key="dashboard-refresh")

client = requests.Session()
client.headers.update({"Authorization": f"Bearer {api_token}"})


def get_json(path: str):
    response = client.get(f"{api_url}{path}", timeout=8)
    response.raise_for_status()
    return response.json()


def show_api_error(error: Exception) -> None:
    st.error(f"API request failed: {error}")


try:
    health = requests.get(f"{api_url}/health", timeout=3).json()
    summary = get_json("/api/summary")
    camera_sessions = get_json("/api/cameras")
    registered_cameras = get_json("/api/admin/cameras")
    event_rows = get_json("/api/events?limit=250")
except requests.RequestException as error:
    show_api_error(error)
    st.stop()

metric_a, metric_b, metric_c, metric_d = st.columns(4)
metric_a.metric("Recorded observations", summary["total_events"])
metric_b.metric("Awaiting review", summary["pending_review"])
metric_c.metric("Highest review score", summary["max_review_score"])
metric_d.metric("Language model", health.get("llm", "unknown").title())

tab_live, tab_events, tab_reports, tab_admin = st.tabs(
    ["Live monitoring", "Event review", "Reports", "Admin"]
)

with tab_live:
    st.subheader("Camera sessions")
    with st.expander("Connect a camera or prerecorded video", expanded=not camera_sessions):
        with st.form("start_camera"):
            enabled_cameras = [camera for camera in registered_cameras if camera["enabled"]]
            camera_labels = {
                f"{camera['name']} ({camera['camera_id']})": camera
                for camera in enabled_cameras
            }
            camera_choice = st.selectbox("Camera", [*camera_labels, "Manual source"])
            if camera_choice == "Manual source":
                input_a, input_b, input_c = st.columns(3)
                camera_id = input_a.text_input("Camera ID", "camera-1")
                source = input_b.text_input(
                    "Source", "0", help="Webcam index, video file path, or RTSP URL"
                )
                student_id = input_c.text_input("Student reference", "S001")
            else:
                camera_record = camera_labels[camera_choice]
                camera_id = camera_record["camera_id"]
                source = camera_record["source"]
                student_id = st.text_input("Student reference", "S001")
                st.caption(
                    f"{camera_record['location'] or 'Location not set'} | Source: {source}"
                )
            exam_id = st.text_input("Examination ID", "DEMO")
            submitted = st.form_submit_button("Start monitoring")
        if submitted:
            try:
                result = client.post(
                    f"{api_url}/api/cameras/{camera_id}/start",
                    json={"source": source, "student_id": student_id, "exam_id": exam_id},
                    timeout=8,
                )
                result.raise_for_status()
                st.success(f"Camera {camera_id} start requested.")
                st.rerun()
            except requests.RequestException as error:
                show_api_error(error)

    if not camera_sessions:
        st.info("No camera sessions are running.")
    for session in camera_sessions:
        with st.container(border=True):
            head_left, head_right = st.columns([4, 1])
            head_left.markdown(f"### {session['camera_id']} | {session['status']}")
            head_left.caption(f"Source: {session['source']} | Exam: {session['exam_id']} | Student: {session['student_id']}")
            if head_right.button("Stop", key=f"stop-{session['camera_id']}"):
                try:
                    client.post(f"{api_url}/api/cameras/{session['camera_id']}/stop", timeout=8).raise_for_status()
                    st.rerun()
                except requests.RequestException as error:
                    show_api_error(error)
            if session.get("last_error"):
                st.error(session["last_error"])
            image_col, detection_col = st.columns([3, 2])
            try:
                frame = client.get(f"{api_url}/api/cameras/{session['camera_id']}/frame.jpg", timeout=5)
                frame.raise_for_status()
                image_col.image(frame.content, caption="Most recent annotated frame", use_container_width=True)
            except requests.RequestException:
                image_col.info("Waiting for the first processed frame.")
            detection_col.metric("Review score", session["risk_score"], session["risk_category"].title())
            detection_col.caption(f"Frames processed: {session['frames_processed']}")
            detections = session.get("detections", [])
            if detections:
                detection_col.dataframe(
                    pd.DataFrame(detections)[["label", "confidence", "track_id", "bbox"]],
                    hide_index=True,
                    use_container_width=True,
                )
            else:
                detection_col.caption("No objects detected in the latest frame.")

with tab_events:
    st.subheader("Event history")
    if event_rows:
        dataframe = pd.DataFrame(event_rows)
        visible_columns = [
            "id", "timestamp", "student_id", "camera_id", "event_type", "confidence",
            "score_delta", "cumulative_risk", "verification_status",
        ]
        st.dataframe(dataframe[visible_columns], hide_index=True, use_container_width=True)
        if summary["events_by_type"]:
            st.bar_chart(pd.DataFrame.from_dict(summary["events_by_type"], orient="index", columns=["events"]))
        st.markdown("#### Manual verification")
        review_candidates = [row for row in event_rows if row["verification_status"] == "pending"]
        if review_candidates:
            labels = {f"#{row['id']} | {row['event_type']} | {row['timestamp']}": row for row in review_candidates}
            selected_label = st.selectbox("Select observation", list(labels))
            selected = labels[selected_label]
            st.json(selected["details"])
            verify_col, dismiss_col = st.columns(2)
            for col, status, label in (
                (verify_col, "confirmed", "Mark verified"),
                (dismiss_col, "dismissed", "Dismiss observation"),
            ):
                if col.button(label, key=f"review-{status}"):
                    try:
                        response = client.post(
                            f"{api_url}/api/events/{selected['id']}/verification",
                            json={"status": status},
                            timeout=8,
                        )
                        response.raise_for_status()
                        st.rerun()
                    except requests.RequestException as error:
                        show_api_error(error)
        else:
            st.caption("No observations are currently awaiting review.")
    else:
        st.info("No events have been recorded yet.")

with tab_reports:
    st.subheader("Examination report")
    if st.button("Generate incident summary"):
        try:
            response = client.post(f"{api_url}/api/reports/generate", timeout=35)
            response.raise_for_status()
            st.session_state["generated_report"] = response.json()
        except requests.RequestException as error:
            show_api_error(error)
    report = st.session_state.get("generated_report")
    if report:
        st.markdown(report["summary"])
        st.caption(f"Report #{report['report_id']} | {report['event_count']} event(s) | Exam {report['exam_id']}")
    download_col_a, download_col_b = st.columns(2)
    for col, path, label, mime, filename in (
        (download_col_a, "/api/reports.csv", "Download CSV", "text/csv", "examination-events.csv"),
        (download_col_b, "/api/reports.pdf", "Download PDF", "application/pdf", "examination-report.pdf"),
    ):
        try:
            response = client.get(f"{api_url}{path}", timeout=35)
            response.raise_for_status()
            col.download_button(label, response.content, file_name=filename, mime=mime, key=path)
        except requests.RequestException as error:
            col.caption(f"{label} unavailable: {error}")

with tab_admin:
    st.subheader("Camera registry")
    add_col, manage_col = st.columns([1, 1.4])
    with add_col:
        st.markdown("#### Add camera")
        with st.form("register_camera", clear_on_submit=True):
            new_camera_id = st.text_input("Camera ID", placeholder="exam-room-1")
            new_name = st.text_input("Display name", placeholder="Room 1 front camera")
            new_source = st.text_input("Source", value="0", help="Webcam index, video path, or RTSP URL")
            new_location = st.text_input("Location", placeholder="Building / room")
            new_notes = st.text_area("Notes", height=90)
            add_camera = st.form_submit_button("Add camera", type="primary")
        if add_camera:
            payload = {
                "camera_id": new_camera_id.strip(), "name": new_name.strip(),
                "source": new_source.strip(), "location": new_location.strip(),
                "notes": new_notes.strip(), "enabled": True,
            }
            try:
                response = client.post(f"{api_url}/api/admin/cameras", json=payload, timeout=8)
                response.raise_for_status()
                st.success(f"Registered {payload['name']}.")
                st.rerun()
            except requests.RequestException as error:
                show_api_error(error)

    with manage_col:
        st.markdown("#### Registered cameras")
        if registered_cameras:
            table_rows = [{
                "ID": camera["camera_id"], "Name": camera["name"],
                "Source": camera["source"], "Location": camera["location"],
                "Enabled": bool(camera["enabled"]),
            } for camera in registered_cameras]
            st.dataframe(pd.DataFrame(table_rows), hide_index=True, use_container_width=True)
            camera_options = {camera["camera_id"]: camera for camera in registered_cameras}
            selected_id = st.selectbox("Edit camera", list(camera_options))
            selected_record = camera_options[selected_id]
            with st.form(f"edit_camera_{selected_id}"):
                edit_name = st.text_input("Display name", value=selected_record["name"])
                edit_source = st.text_input("Source", value=selected_record["source"])
                edit_location = st.text_input("Location", value=selected_record["location"])
                edit_notes = st.text_area("Notes", value=selected_record["notes"], height=90)
                edit_enabled = st.checkbox("Enabled for monitoring", value=bool(selected_record["enabled"]))
                save_camera = st.form_submit_button("Save changes")
            if save_camera:
                payload = {
                    "camera_id": selected_id, "name": edit_name.strip(),
                    "source": edit_source.strip(), "location": edit_location.strip(),
                    "notes": edit_notes.strip(), "enabled": edit_enabled,
                }
                try:
                    response = client.put(f"{api_url}/api/admin/cameras/{selected_id}", json=payload, timeout=8)
                    response.raise_for_status()
                    st.success("Camera details saved.")
                    st.rerun()
                except requests.RequestException as error:
                    show_api_error(error)
            confirm_remove = st.checkbox(f"Confirm removal of {selected_id}", key=f"confirm_remove_{selected_id}")
            if st.button("Remove camera", disabled=not confirm_remove, key=f"remove_{selected_id}"):
                try:
                    response = client.delete(f"{api_url}/api/admin/cameras/{selected_id}", timeout=8)
                    response.raise_for_status()
                    st.success("Camera removed from the registry.")
                    st.rerun()
                except requests.RequestException as error:
                    show_api_error(error)
        else:
            st.info("No cameras are registered yet.")
