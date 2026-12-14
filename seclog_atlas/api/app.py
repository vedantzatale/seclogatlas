"""
SecLog Atlas REST API (Milestone 9; brief architecture: "... -> risk engine -> API/dashboard").

Read-only service over one detection run (cases + detections from run_baselines.py)
and the event store it ran on: SQLite on a laptop, PostgreSQL for a shared deployment.

    uvicorn seclog_atlas.api.app:app            # configured by environment variables:
      SECLOG_RUN        run directory (groups_B3.jsonl, signals.jsonl, summary.json)   required
      SECLOG_STORE      store directory with events.sqlite                              or
      SECLOG_PG_DSN     PostgreSQL connection options; libpq reads other settings from PG* variables
    Interactive docs at /docs.

Endpoints: /health, /summary, /cases, /cases/{id}, /cases/{id}/timeline,
/entities/{key}/timeline, /events/{id}.
"""

from __future__ import annotations

import os
from datetime import datetime, timedelta
from pathlib import Path
from typing import Callable, List

from fastapi import FastAPI, HTTPException, Query
from pydantic import BaseModel

from seclog_atlas.baselines import active_version, baseline_root, baseline_versions
from seclog_atlas.contracts import AlertCase, DetectionSignal, NormalizedEvent, RawEventReference, TimeWindow, Timeline
from seclog_atlas.dashboard.data import load_cases, load_signals, load_summary
from seclog_atlas.timeline import TimelineConfig, build_case_timeline, build_entity_timeline

API_VERSION = "m9-api-1.0.0"
MAX_ENTITY_WINDOW = timedelta(hours=72)


class CaseDetail(BaseModel):
    case: AlertCase
    signals: List[DetectionSignal]


class EventDetail(BaseModel):
    event: NormalizedEvent
    raw_references: List[RawEventReference]


def create_app(run_dir: Path, open_store: Callable[[], object], backend: str = "sqlite",
               registry: Path | None = None) -> FastAPI:
    """`open_store()` returns a context-managed read-only store (EventStore or PostgresEventStore)."""
    run_dir = Path(run_dir)
    cases = load_cases(run_dir)
    by_id = {c.case_id: c for c in cases}
    signals = load_signals(run_dir)
    summary = load_summary(run_dir) or {}
    app = FastAPI(title="SecLog Atlas API", version=API_VERSION,
                  description="Alert queue, explained risk, and timelines with provenance to raw log lines.")

    def dataset_of(store) -> str:
        datasets = store.datasets()
        if summary.get("dataset_id") in datasets:
            return summary["dataset_id"]
        if len(datasets) != 1:
            raise HTTPException(500, f"store holds {datasets}; cannot tell which dataset the run used")
        return datasets[0]

    def case_or_404(case_id: str) -> AlertCase:
        if case_id not in by_id:
            raise HTTPException(404, f"no case {case_id}")
        return by_id[case_id]

    @app.get("/health")
    def health():
        with open_store() as store:
            return {"status": "ok", "api_version": API_VERSION, "backend": backend, "datasets": store.datasets(),
                    "cases": len(cases), "alerting_cases": sum(c.alert for c in cases), "detections": len(signals)}

    @app.get("/summary")
    def get_summary():
        """Operational counts or the evaluation summary, depending on the run type."""
        return summary

    @app.get("/baselines")
    def get_baselines():
        """Active version and registry metadata. /summary identifies the version used by this run."""
        if registry is None:
            return {"active_baseline_version": None, "versions": []}
        return {
            "active_baseline_version": active_version(registry),
            "versions": [info.model_dump(exclude={"artifacts"}) for info in baseline_versions(registry)],
        }

    @app.get("/cases", response_model=List[AlertCase])
    def list_cases(alerts_only: bool = True, limit: int = Query(100, ge=1, le=10_000), offset: int = Query(0, ge=0)):
        """The alert queue, highest risk first."""
        chosen = [c for c in cases if c.alert or not alerts_only]
        return chosen[offset:offset + limit]

    @app.get("/cases/{case_id}", response_model=CaseDetail)
    def get_case(case_id: str):
        case = case_or_404(case_id)
        return CaseDetail(case=case, signals=[signals[s] for s in case.signal_ids if s in signals])

    @app.get("/cases/{case_id}/timeline", response_model=Timeline)
    def case_timeline(case_id: str, context_minutes: int = Query(15, ge=0, le=120)):
        case = case_or_404(case_id)
        with open_store() as store:
            return build_case_timeline(case, signals, store, TimelineConfig(context_seconds=context_minutes * 60),
                                       dataset_of(store))

    @app.get("/entities/{entity_key}/timeline", response_model=Timeline)
    def entity_timeline(entity_key: str, start: datetime, end: datetime):
        """entity_key is host:<name> or user:<name>; start/end in ISO 8601 with a timezone."""
        if start.tzinfo is None or end.tzinfo is None:
            raise HTTPException(422, "start and end need a timezone, e.g. 2026-01-13T10:00:00Z")
        if end < start or end - start > MAX_ENTITY_WINDOW:
            raise HTTPException(422, f"window must be ordered and at most {MAX_ENTITY_WINDOW}")
        if entity_key.partition(":")[0] not in ("host", "user"):
            raise HTTPException(422, "entity_key must start with host: or user:")
        with open_store() as store:
            return build_entity_timeline(entity_key, TimeWindow(start=start, end=end), store, signals.values(),
                                         TimelineConfig(), dataset_of(store))

    @app.get("/events/{event_id}", response_model=EventDetail)
    def get_event(event_id: str):
        with open_store() as store:
            event = store.get_event(event_id)
            if event is None:
                raise HTTPException(404, f"no event {event_id}")
            return EventDetail(event=event, raw_references=store.raw_references_for(event_id))

    return app


def create_app_from_env() -> FastAPI:
    run = os.environ.get("SECLOG_RUN")
    if not run:
        raise RuntimeError("set SECLOG_RUN to a completed investigation or evaluation run directory")
    if os.environ.get("SECLOG_PG_DSN"):
        from seclog_atlas.storage.postgres_store import PostgresEventStore
        dsn = os.environ["SECLOG_PG_DSN"]
        return create_app(Path(run), lambda: PostgresEventStore(dsn), backend="postgresql", registry=baseline_root())
    store = os.environ.get("SECLOG_STORE")
    if not store:
        raise RuntimeError("set SECLOG_STORE (SQLite store directory) or SECLOG_PG_DSN")
    from seclog_atlas.storage import EventStore
    path = Path(store) / "events.sqlite"
    return create_app(Path(run), lambda: EventStore(path, read_only=True), backend="sqlite", registry=baseline_root())


def __getattr__(name: str):
    # `uvicorn seclog_atlas.api.app:app` builds the app from the environment on first access
    if name == "app":
        value = create_app_from_env()
        globals()["app"] = value
        return value
    raise AttributeError(name)
