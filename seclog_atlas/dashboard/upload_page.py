"""Streamlit page for local investigation uploads and completed runs."""

from __future__ import annotations

from datetime import datetime
from pathlib import Path

import pandas as pd
import streamlit as st

from seclog_atlas.contracts import SourceType
from seclog_atlas.dashboard.data import load_cases, load_summary, queue_rows
from seclog_atlas.dashboard.uploads import (
    MAX_UPLOAD_MIB, completed_uploads, run_uploaded_investigation, upload_fingerprint,
)
from seclog_atlas.ingestion.timestamps import TimeBasis

SOURCES = {
    SourceType.AUTH: "Authentication",
    SourceType.PROCESS: "Process",
    SourceType.NETFLOW: "Network flow",
    SourceType.DNS: "DNS",
}


def _open_run(path: Path) -> None:
    st.session_state.selected_store = str(path / "store")
    st.session_state.selected_run = str(path / "run")
    st.session_state.selected_data_root = str(path / "data")
    st.session_state.selected_page = "Overview"


def show_upload_page(root: Path) -> None:
    st.title("New Investigation")
    st.caption("Choose the source for each headerless LANL-format log by using its upload field. "
               "Use UTF-8 text or gzip. The files stay on this host.")
    with st.form("investigation_upload"):
        columns = st.columns(2)
        uploaded = {
            source: columns[i % 2].file_uploader(label, type=["txt", "csv", "gz"], key=f"source_{source.value}",
                                                   max_upload_size=MAX_UPLOAD_MIB)
            for i, (source, label) in enumerate(SOURCES.items())
        }
        basis = TimeBasis(st.selectbox("Timestamp format", [value.value for value in TimeBasis]))
        anchor_text = st.text_input("Time anchor for relative seconds", placeholder="2026-01-05T00:00:00Z")
        submitted = st.form_submit_button("Start investigation", type="primary")

    if submitted:
        with st.status("Preparing investigation", expanded=True) as status:
            try:
                anchor = (datetime.fromisoformat(anchor_text.strip())
                          if basis == TimeBasis.RELATIVE_SECONDS and anchor_text.strip() else None)
                files = {source: (upload.name, upload.getvalue())
                         for source, upload in uploaded.items() if upload is not None}
                fingerprint = upload_fingerprint(files, basis, anchor)
                previous = st.session_state.get("last_upload")
                if previous and previous[0] == fingerprint and (previous[1] / "run/summary.json").is_file():
                    status.update(label="Identical submission already completed", state="complete", expanded=False)
                else:
                    result = run_uploaded_investigation(root, files, basis, anchor, progress=st.write)
                    st.session_state.last_upload = (fingerprint, result)
                    status.update(label="Investigation complete", state="complete", expanded=False)
            except (OSError, ValueError, EOFError, OverflowError) as exc:
                status.update(label="Investigation failed", state="error")
                st.error(str(exc))

    previous = st.session_state.get("last_upload")
    if previous and (previous[1] / "run/summary.json").is_file():
        path = previous[1]
        summary = load_summary(path / "run")
        if summary:
            st.subheader("Latest investigation")
            st.caption(f"Investigation ID {path.parent.name}")
            st.code(str(path), language=None)
            counters = st.columns(4)
            counters[0].metric("Rows read", summary["ingestion"]["rows_read"])
            counters[1].metric("Normalized events", summary["ingestion"]["events"])
            counters[2].metric("Signals", summary["signals"])
            counters[3].metric("Alerting cases", summary["alerting_cases"])
            ratios = summary["ingestion"]
            st.caption(f"Rejected {ratios['rejected']:,} rows and collapsed {ratios['duplicates_collapsed']:,} duplicates.")
            if summary["by_detector"]:
                st.dataframe(pd.DataFrame(summary["by_detector"].items(), columns=["Detector", "Signals"]),
                             hide_index=True, width="stretch")
            rows = queue_rows(load_cases(path / "run"), alerts_only=False)
            if rows:
                st.dataframe(pd.DataFrame(rows), hide_index=True, width="stretch")
            else:
                st.info("No cases were generated. Open the investigation to browse its entity timeline.")
            st.button("Open latest investigation", on_click=_open_run, args=(path,))

    history = completed_uploads(root)
    if history:
        st.subheader("Completed investigations")
        selected = st.selectbox("Investigation ID", history, format_func=lambda path: path.parent.name)
        st.button("Open selected investigation", on_click=_open_run, args=(selected,))
