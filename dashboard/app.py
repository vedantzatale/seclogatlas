"""
SecLog Atlas investigation dashboard (Milestone 10).

    streamlit run dashboard/app.py -- --store <store dir> --run <run dir> [--data-root <dataset dir>]

Pages: overview (evaluation numbers), alert queue (cases ranked by risk), case
investigation (risk explanation, attack phases, cross-source timeline, raw-line
check) and entity timeline (one user or host over a window).
The store is opened read-only, so the dashboard works while other jobs run.
"""

from __future__ import annotations

import argparse
import os
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

import altair as alt
import pandas as pd
import streamlit as st

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from seclog_atlas.contracts import TimeWindow  # noqa: E402
from seclog_atlas.dashboard.data import (  # noqa: E402
    STAGE_COLOURS,
    activity_rows,
    attack_graph_dot,
    funnel_rows,
    load_cases,
    risk_rows,
    load_signals,
    load_summary,
    metric_rows,
    phase_rows,
    queue_rows,
    timeline_rows,
)
from seclog_atlas.storage import EventStore  # noqa: E402
from seclog_atlas.baselines import baseline_root  # noqa: E402
from seclog_atlas.dashboard.baseline_page import show_baseline_page  # noqa: E402
from seclog_atlas.dashboard.upload_page import show_coverage, show_upload_page  # noqa: E402
from seclog_atlas.timeline import TimelineConfig, build_case_timeline, build_entity_timeline, verify_timeline  # noqa: E402

st.set_page_config(page_title="SecLog Atlas", layout="wide")


def _args():
    parser = argparse.ArgumentParser()
    parser.add_argument("--store", default="")
    parser.add_argument("--run", default="")
    parser.add_argument("--data-root", default="")
    known, _ = parser.parse_known_args(sys.argv[1:])
    return known


ARGS = _args()


# ---- cached loaders ---------------------------------------------------------------------

@st.cache_resource(show_spinner="Loading cases and detections ...")
def cases_and_signals(run_dir: str):
    return load_cases(Path(run_dir)), load_signals(Path(run_dir))


@st.cache_data(show_spinner=False)
def summary_of(run_dir: str):
    return load_summary(Path(run_dir))


def _store(store_dir: str) -> EventStore:
    return EventStore(Path(store_dir) / "events.sqlite", read_only=True)


@st.cache_data(show_spinner="Reconstructing the timeline ...", max_entries=50)
def case_timeline(store_dir: str, run_dir: str, case_id: str, context_seconds: int):
    cases, signals = cases_and_signals(run_dir)
    case = next(c for c in cases if c.case_id == case_id)
    with _store(store_dir) as store:
        dataset_id = store.datasets()[0]
        return build_case_timeline(case, signals, store, TimelineConfig(context_seconds=context_seconds), dataset_id)


@st.cache_data(show_spinner="Reconstructing the timeline ...", max_entries=50)
def entity_timeline(store_dir: str, run_dir: str, key: str, start: datetime, end: datetime):
    _, signals = cases_and_signals(run_dir)
    with _store(store_dir) as store:
        dataset_id = store.datasets()[0]
        return build_entity_timeline(key, TimeWindow(start=start, end=end), store, signals.values(),
                                     TimelineConfig(), dataset_id)


def _highlight(df: pd.DataFrame):
    return df.style.apply(lambda row: ["background-color: rgba(220, 60, 60, 0.15)" if row["role"] == "evidence"
                                       else "" for _ in row], axis=1)


def _colour_name(hex_colour: str) -> str:
    return {"#4C78A8": "blue", "#F58518": "orange", "#E45756": "red", "#B279A2": "violet",
            "#9D2B2B": "red", "#54A24B": "green"}.get(hex_colour, "gray")


@st.cache_data(show_spinner=False)
def overview_frames(run_dir: str):
    cases, signals = cases_and_signals(run_dir)
    return (pd.DataFrame(funnel_rows(load_summary(Path(run_dir)), len(signals), cases)),
            pd.DataFrame(activity_rows(signals)), pd.DataFrame(risk_rows(cases)))


def show_overview_charts(run_dir: str, threshold: float) -> None:
    funnel, activity, risk = overview_frames(run_dir)
    scale = "log" if (funnel["count"] > 0).all() else "linear"
    st.subheader("From raw events to a short alert queue")
    st.altair_chart(alt.Chart(funnel).mark_bar(color="#4C78A8").encode(
        x=alt.X("count:Q", scale=alt.Scale(type=scale), title="count (log scale)" if scale == "log" else "count"),
        y=alt.Y("step:N", sort=None, title=None),
        tooltip=["step", alt.Tooltip("count:Q", format=",")]).properties(height=170)
        + alt.Chart(funnel).mark_text(align="left", dx=4).encode(
            x="count:Q", y=alt.Y("step:N", sort=None), text=alt.Text("count:Q", format=",")),
        width="stretch")
    left, right = st.columns(2)
    with left:
        st.subheader("Detections over time")
        if not activity.empty:
            st.altair_chart(alt.Chart(activity).mark_bar().encode(
                x=alt.X("time:T", title="time (UTC)"), y=alt.Y("detections:Q", stack=True),
                color=alt.Color("kind:N", scale=alt.Scale(range=["#F58518", "#4C78A8"])),
                tooltip=["time:T", "kind", "detections"]).properties(height=260), width="stretch")
    with right:
        st.subheader("Case risk scores")
        st.caption(f"Each dot is a case. Cases right of the line ({threshold:g}) become alerts.")
        if not risk.empty:
            dots = alt.Chart(risk).mark_circle(opacity=0.6).encode(
                x=alt.X("risk:Q", scale=alt.Scale(type="log"), title="risk (log scale)"),
                y=alt.Y("jitter:Q", axis=None), size=alt.Size("detections:Q", legend=None),
                color=alt.Color("alert:N", scale=alt.Scale(domain=["alert", "no alert"],
                                                           range=["#E45756", "#9E9E9E"])),
                tooltip=["rank", "risk", "detections", "anomaly types"]
            ).transform_calculate(jitter="random()")
            line = alt.Chart(pd.DataFrame({"risk": [threshold]})).mark_rule(strokeDash=[4, 4]).encode(x="risk:Q")
            st.altair_chart((dots + line).properties(height=260), width="stretch")


def show_timeline(timeline, key: str) -> None:
    c1, c2, c3 = st.columns(3)
    c1.metric("Evidence events", timeline.evidence_count)
    c2.metric("Context events", timeline.context_count)
    c3.metric("Span", f"{timeline.window.duration_seconds / 3600:.1f} h")
    for note in timeline.notes:
        st.caption(f"Note: {note}")
    if timeline.evidence_count:
        st.subheader("Attack graph")
        st.caption("Computers and what the evidence shows passing between them. Colour = attack stage: "
                   + "  ".join(f":{_colour_name(c)}[{s.replace('_', ' ')}]" for s, c in STAGE_COLOURS.items()))
        st.graphviz_chart(attack_graph_dot(timeline), width="stretch")
    if timeline.phases:
        st.subheader("Attack phases (indicative)")
        st.dataframe(pd.DataFrame(phase_rows(timeline)), hide_index=True, width="stretch")
    st.subheader("Timeline")
    evidence_only = st.toggle("Evidence only", value=False, key=f"ev-{key}")
    rows = timeline_rows(timeline, evidence_only)
    if rows:
        st.dataframe(_highlight(pd.DataFrame(rows)), hide_index=True, width="stretch", height=520)
    else:
        st.info("No events in this window.")
    root = st.session_state.get("data_root", "")
    if st.button("Verify every line against the raw logs", key=f"verify-{key}", disabled=not root):
        with st.spinner("Reading the raw files ..."):
            result = verify_timeline(timeline, Path(root))
        if result["mismatched"] == 0 and result["source_missing"] == 0:
            st.success(f"All {result['verified']:,} raw references verified (SHA-256 of each source line).")
        else:
            st.error(f"{result['mismatched']} mismatched and {result['source_missing']} missing of "
                     f"{result['references']} references.")
    if not root:
        st.caption("Set the dataset root in the sidebar to check entries against the raw log lines.")


# ---- sidebar ----------------------------------------------------------------------------

st.sidebar.title("SecLog Atlas")
st.session_state.setdefault("selected_store", ARGS.store)
st.session_state.setdefault("selected_run", ARGS.run)
st.session_state.setdefault("selected_data_root", ARGS.data_root)
store_dir = st.sidebar.text_input("Store directory", key="selected_store")
run_dir = st.sidebar.text_input("Run directory", key="selected_run")
st.session_state["data_root"] = st.sidebar.text_input("Dataset root (raw logs)", key="selected_data_root")
page = st.sidebar.radio("Page", ["Overview", "Alert queue", "Case investigation", "Entity timeline",
                                "New Investigation", "Baseline Management"], key="selected_page")

if page == "Baseline Management":
    show_baseline_page(baseline_root())
    st.stop()

if page == "New Investigation":
    upload_root = Path(os.environ.get("SECLOG_UPLOAD_ROOT", ROOT / "outputs" / "dashboard-investigations"))
    show_upload_page(upload_root, baseline_root())
    st.stop()

if not (store_dir and run_dir and Path(run_dir, "groups_B3.jsonl").exists()
        and Path(store_dir, "events.sqlite").exists()):
    st.title("SecLog Atlas")
    st.warning("Set the store directory (with events.sqlite) and the run directory from "
               "scripts/investigate_logs.py or scripts/run_baselines.py in the sidebar.")
    st.stop()

cases, signals = cases_and_signals(run_dir)
summary = summary_of(run_dir) or {}
alerting = [c for c in cases if c.alert]
operational = summary.get("mode") == "investigation"

# ---- pages ------------------------------------------------------------------------------

if page == "Overview":
    st.title("Overview")
    if operational:
        st.caption(f"Dataset {summary['dataset_id']} · Unlabeled investigation")
    else:
        st.caption(f"Dataset {summary.get('dataset_id', '?')}; labels {summary.get('label_completeness', '?')}")
    if summary.get("bundle"):
        b = summary["bundle"]
        st.info(f"Showing an exported subset: {b['cases_kept']} cases and {b['signals_kept']:,} detections out of "
                f"{b['total_cases']:,} cases and {b['total_signals']:,} detections in the full run. Cases with more "
                f"than {b['max_signals_per_case']:,} detections are left out. The funnel uses the full-run totals.")
    queue = summary.get("group_metrics", {}).get("B3", {})
    c1, c2, c3, c4 = st.columns(4)
    c1.metric("Alerting cases", len(alerting))
    if operational:
        c2.metric("Investigated events", f"{summary['investigated_events']:,}")
    else:
        c2.metric("Alerts per day", queue.get("alerts_per_day", "n/a"))
    c3.metric("Cases (all)", len(cases))
    c4.metric("Detections", f"{len(signals):,}")
    risk_threshold = next((f.value for c in cases for f in c.risk_factors if f.name == "alert_threshold"), None)
    show_overview_charts(run_dir, risk_threshold or float(summary.get("alert_min_risk", 6.0)))
    if operational:
        ingest = summary["ingestion"]
        st.caption(f"Read {ingest['rows_read']:,} rows. Rejected {ingest['rejected']:,} and collapsed "
                   f"{ingest['duplicates_collapsed']:,} duplicates.")
        if summary.get("baseline_version"):
            show_coverage(summary)
        else:
            st.caption(f"Trained on {summary['training_events']:,} events and set model thresholds using "
                       f"{summary['calibration_events']:,} later events.")
        if not cases:
            st.info("No investigation cases were generated for this window.")
    else:
        st.subheader("Detection quality on the test period")
        st.caption("Evaluation only: these numbers use ground-truth labels, which the detectors never see.")
    if summary.get("metrics"):
        st.dataframe(pd.DataFrame(metric_rows(summary)), hide_index=True, width="stretch")
    if queue:
        st.write(f"**Alert queue (B3):** {queue.get('alerting_cases')} alerting cases, "
                 f"{queue.get('alerting_cases_with_attack')} with attack events; incident recall "
                 f"{queue.get('incident_recall')}; first attack case at rank {queue.get('first_attack_rank')}.")
    if summary.get("population_by_source"):
        st.subheader("Test events by source")
        st.dataframe(pd.DataFrame(summary["population_by_source"]).T, width="stretch")
    if summary.get("label_caveat"):
        st.info(summary["label_caveat"])

elif page == "Alert queue":
    st.title("Alert queue")
    st.caption("Cases ranked by risk = evidence x diversity x context. Risk is a ranking, not a probability.")
    alerts_only = st.toggle("Alerting cases only", value=True)
    rows = queue_rows(cases, alerts_only)
    st.write(f"{len(rows)} case(s)")
    st.dataframe(pd.DataFrame(rows), hide_index=True, width="stretch", height=560)

elif page == "Case investigation":
    st.title("Case investigation")
    choices = alerting or cases
    if not choices:
        st.info("No cases to investigate. Use Entity timeline to browse available events.")
        st.stop()
    labels = {c.case_id: f"#{c.priority_rank}  risk {c.risk_score:.1f}  {c.window.start:%Y-%m-%d %H:%M}  "
                         f"{', '.join(c.anomaly_types)}" for c in choices}
    case_id = st.selectbox("Case", list(labels), format_func=labels.get)
    case = next(c for c in choices if c.case_id == case_id)
    st.markdown(f"**{case.case_id}**: {'ALERT' if case.alert else 'below threshold'}. {case.reason}")
    st.subheader("Why this risk score")
    st.dataframe(pd.DataFrame([{"factor": f.name, "value": f.value, "explanation": f.detail}
                               for f in case.risk_factors]), hide_index=True, width="stretch")
    context = st.slider("Context around each piece of evidence (minutes)", 0, 60, 15, step=5)
    show_timeline(case_timeline(store_dir, run_dir, case_id, context * 60), case_id)

else:
    st.title("Entity timeline")
    default = alerting[0] if alerting else (cases[0] if cases else None)
    key = st.text_input("Entity (host:C5 or user:U1@DOM1)",
                        default.entity_keys[0] if default and default.entity_keys else "")
    start = default.window.start if default else (
        datetime.fromisoformat(summary["investigated_from"])
        if summary.get("investigated_from") else datetime.now(timezone.utc).replace(hour=0, minute=0, second=0)
    )
    c1, c2, c3, c4 = st.columns(4)
    d0 = c1.date_input("From (UTC)", start.date())
    t0 = c2.time_input("at", start.time().replace(microsecond=0))
    hours = c3.number_input("Hours", min_value=0.25, max_value=72.0, value=2.0, step=0.25)
    c4.write("")
    if key and ":" in key:
        start = datetime.combine(d0, t0, tzinfo=timezone.utc)
        show_timeline(entity_timeline(store_dir, run_dir, key.strip(), start, start + timedelta(hours=hours)),
                      key)
