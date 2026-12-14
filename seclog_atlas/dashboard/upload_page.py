"""Streamlit page for local investigation uploads and completed runs."""

from __future__ import annotations

from datetime import datetime
from pathlib import Path

import pandas as pd
import streamlit as st

from seclog_atlas.baselines import active_version, baseline_versions, load_baseline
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


def log_fields(prefix: str):
    columns = st.columns(2)
    uploaded = {
        source: columns[i % 2].file_uploader(label, type=["txt", "csv", "gz"], key=f"{prefix}_{source.value}",
                                             max_upload_size=MAX_UPLOAD_MIB)
        for i, (source, label) in enumerate(SOURCES.items())
    }
    basis = TimeBasis(st.selectbox("Timestamp format", [value.value for value in TimeBasis], key=f"{prefix}_time"))
    anchor = st.text_input("Time anchor for relative seconds", placeholder="2026-01-05T00:00:00Z",
                           key=f"{prefix}_anchor")
    return uploaded, basis, anchor


def read_log_fields(uploaded, basis, anchor_text):
    anchor = (datetime.fromisoformat(anchor_text.strip())
              if basis == TimeBasis.RELATIVE_SECONDS and anchor_text.strip() else None)
    return {source: (upload.name, upload.getvalue())
            for source, upload in uploaded.items() if upload is not None}, anchor


def show_coverage(summary: dict) -> None:
    coverage = summary.get("coverage")
    if coverage is None:
        return
    st.caption(f"Baseline used: {summary['baseline_version']} · processed in {summary['processing_seconds']:.3f} s")
    columns = st.columns(3)
    columns[0].metric("Total normalized events", f"{coverage['normalized_events']:,}")
    columns[1].metric("Rule-scanned events", f"{coverage['rule_scanned_events']:,}",
                      f"{coverage['rule_coverage_percent']:g}% of normalized events", delta_color="off")
    columns[2].metric("ML-scored events", f"{coverage['ml_scored_events']:,}",
                      f"{coverage['ml_coverage_percent']:g}% of normalized events", delta_color="off")
    st.caption(f"{coverage['ml_unscored_events']:,} events could not be scored. "
               "See the breakdown for ineligible events and sources with no saved model.")
    eligible = coverage["ml_eligible_coverage_percent"]
    if eligible is not None:
        st.caption(f"ML scored {eligible:g}% of {coverage['ml_eligible_events']:,} feature-eligible events.")
    with st.expander("Coverage by source"):
        st.dataframe(pd.DataFrame.from_dict(coverage["by_source"], orient="index"), width="stretch")


def show_upload_page(root: Path, registry: Path) -> None:
    st.title("New Investigation")
    versions = baseline_versions(registry)
    active = active_version(registry)
    st.caption(f"Active baseline: {active or 'none'}. Each investigation uses the version selected below.")
    st.caption("Choose the source for each headerless LANL-format log. Use UTF-8 text or gzip. "
               "Every investigation event must occur after the selected baseline's historical logs.")
    version_ids = [item.version for item in versions]
    selected = None
    submitted = False
    if not versions:
        st.info("Train a saved baseline on the Baseline Management page to run a new investigation.")
    with st.form("investigation_upload"):
        selected = st.selectbox("Saved baseline", version_ids,
                                index=version_ids.index(active) if active in version_ids else None,
                                placeholder="Select a baseline version")
        uploaded, basis, anchor_text = log_fields("source")
        submitted = st.form_submit_button("Start investigation", type="primary", disabled=not versions)

    if submitted:
        with st.status("Preparing investigation", expanded=True) as status:
            try:
                if selected is None:
                    raise ValueError("Select a saved baseline before starting")
                files, anchor = read_log_fields(uploaded, basis, anchor_text)
                fingerprint = (selected, upload_fingerprint(files, basis, anchor))
                previous = st.session_state.get("last_upload")
                if previous and previous[0] == fingerprint and (previous[1] / "run/summary.json").is_file():
                    status.update(label="Identical submission already completed", state="complete", expanded=False)
                else:
                    baseline = load_baseline(registry, selected)
                    result = run_uploaded_investigation(root, files, basis, anchor, baseline=baseline, progress=st.write)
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
            counters[1].metric("Detections", summary["signals"])
            counters[2].metric("Cases", summary["cases"])
            counters[3].metric("Alerting cases", summary["alerting_cases"])
            show_coverage(summary)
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
