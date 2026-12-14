"""Streamlit controls for training and activating local baseline versions."""

from pathlib import Path

import pandas as pd
import streamlit as st

from seclog_atlas.baselines import active_version, activate_baseline, baseline_versions
from seclog_atlas.dashboard.upload_page import log_fields, read_log_fields
from seclog_atlas.dashboard.uploads import train_uploaded_baseline


def show_baseline_page(root: Path) -> None:
    st.title("Baseline Management")
    st.caption("Upload historical LANL-format logs. Use representative activity from before the logs "
               "you plan to investigate. Training or retraining creates a new version.")
    with st.form("baseline_training"):
        uploaded, basis, anchor_text = log_fields("baseline")
        training = st.slider("Training share (%)", 10, 90, 70, step=5)
        submitted = st.form_submit_button("Train new version", type="primary")
    if submitted:
        with st.status("Preparing historical logs", expanded=True) as status:
            try:
                files, anchor = read_log_fields(uploaded, basis, anchor_text)
                info = train_uploaded_baseline(root, files, basis, anchor, training / 100, progress=st.write)
                status.update(label="Baseline saved", state="complete", expanded=False)
                st.success(f"Saved {info.version}. Select it below to activate it.")
            except (OSError, ValueError, EOFError, OverflowError) as exc:
                status.update(label="Baseline training failed", state="error")
                st.error(str(exc))
    versions = {info.version: info for info in baseline_versions(root)}
    active = active_version(root)
    st.subheader("Saved baseline versions")
    st.caption(f"Active baseline: {active or 'none'}")
    if not versions:
        return
    selected = st.selectbox("Baseline version", list(versions), format_func=lambda key: (
        f"{key} · {versions[key].created_at:%Y-%m-%d %H:%M UTC}" + (" · active" if key == active else "")))
    info = versions[selected]
    st.caption(f"{info.training_events:,} training events through {info.training_through.isoformat()} and "
               f"{info.calibration_events:,} calibration events through {info.history_through.isoformat()} "
               f"(requested split {info.training_fraction:.0%} / {1 - info.training_fraction:.0%}).")
    rows = [{"source": source, **{key: status.get(key) for key in
             ("status", "training_rows", "calibration_rows", "threshold")}}
            for source, status in info.models.items()]
    st.dataframe(pd.DataFrame(rows), hide_index=True, width="stretch")
    if st.button("Activate selected version", disabled=selected == active):
        try:
            activate_baseline(root, selected)
            st.rerun()
        except (OSError, ValueError, EOFError) as exc:
            st.error(str(exc))
