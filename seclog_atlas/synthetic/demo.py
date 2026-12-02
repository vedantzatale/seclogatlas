"""
Synthetic demo dataset in LANL Cyber1 auth format (FR-08, test data for Milestone 4).

Everything is driven by one seeded RNG, so the same DemoConfig always produces
byte-identical files. Ground truth goes to protected/ only.

Benign behaviour (with deliberate hard negatives):
- users log on to their workstation, then to 2-3 usual servers during work hours;
  ~2% password typos (one failure, then success); rare legitimate new-server visits;
  occasional exact duplicate rows; LogOff at the end of the day; light weekend use
- svc_backup: nightly burst of 60 logons across 15 servers in < 10 minutes
- svc_monitor: hourly logons to 8 servers
- data-quality cases: one night-time hour of '?' rows, one telemetry outage,
  three malformed rows

Attacks (labelled, campaign = incident):
- brute_force_lateral: 8 rapid failures, success, then logons from the target to 4 new servers
- password_spray: one host fails once against 15 accounts, then one success
- low_and_slow: 9 failures ~25-35 min apart (never 3 within 30 min), then success
"""

from __future__ import annotations

import csv
import io
import json
import random
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Dict, List, Optional, Tuple

DAY = 86_400
HOUR = 3_600
AUTH_COLUMNS = ["time", "src_user", "dst_user", "src_computer", "dst_computer", "auth_type", "logon_type",
                "auth_orientation", "success"]


@dataclass(frozen=True)
class DemoConfig:
    seed: int = 7
    days: int = 10                 # day 0 is a Monday
    users: int = 60
    servers: int = 20
    anchor_utc: str = "2026-01-05T00:00:00Z"
    dataset_id: str = "demo-synthetic"


# (incident_id, kind, day, second-of-day, victim user index or None)
INCIDENTS: Tuple[Tuple[str, str, int, int, Optional[int]], ...] = (
    ("INC-001", "brute_force_lateral", 1, 10 * HOUR + 1800, 7),
    ("INC-002", "password_spray", 7, 9 * HOUR + 1800, None),
    ("INC-003", "low_and_slow", 5, 20 * HOUR, 17),
    ("INC-004", "brute_force_lateral", 8, 11 * HOUR, 23),
    ("INC-005", "low_and_slow", 8, 15 * HOUR, 41),
    ("INC-006", "password_spray", 9, 10 * HOUR, None),
)


class _Writer:
    def __init__(self) -> None:
        self.rows: List[Tuple[int, int, str, Optional[Tuple[str, str]]]] = []

    def auth(self, t: int, user: str, src: str, dst: str, ok: bool = True, auth_type: str = "NTLM",
             logon_type: str = "Network", orientation: str = "LogOn", label: Optional[Tuple[str, str]] = None,
             dst_user: Optional[str] = None) -> None:
        line = ",".join([str(t), user, dst_user or user, src, dst, auth_type, logon_type, orientation,
                         "Success" if ok else "Fail"])
        self.rows.append((t, len(self.rows), line, label))

    def raw(self, t: int, line: str) -> None:
        self.rows.append((t, len(self.rows), line, None))


def generate_demo_dataset(out_dir: Path | str, config: DemoConfig = DemoConfig()) -> Dict:
    rng = random.Random(config.seed)
    out = Path(out_dir)
    w = _Writer()
    servers = [f"C{500 + i}" for i in range(config.servers)]
    usual = {i: rng.sample(servers, rng.randint(2, 3)) for i in range(1, config.users + 1)}

    for day in range(config.days):
        base = day * DAY
        weekday = day % 7 < 5
        _background_users(w, rng, base, weekday, usual, servers, config)
        _service_accounts(w, rng, base, day, servers)

    _quality_cases(w, rng, config)
    incident_meta = [_incident(w, rng, inc, usual, servers) for inc in INCIDENTS if inc[2] < config.days]

    ordered = sorted(w.rows, key=lambda r: (r[0], r[1]))
    (out / "raw").mkdir(parents=True, exist_ok=True)
    (out / "protected").mkdir(parents=True, exist_ok=True)
    (out / "raw" / "auth.txt").write_bytes("".join(r[2] + "\n" for r in ordered).encode("utf-8"))

    labels = io.StringIO(newline="")
    writer = csv.writer(labels, lineterminator="\n")
    writer.writerow(["source_event_id", "incident_id", "kind"])
    for line_no, (_, _, _, label) in enumerate(ordered, start=1):
        if label:
            writer.writerow([f"auth:{line_no}", *label])
    (out / "protected" / "labels.csv").write_bytes(labels.getvalue().encode("utf-8"))
    (out / "protected" / "incidents.json").write_text(json.dumps({
        "visibility": "EVALUATION_ONLY", "generator": "seclog_atlas.synthetic.demo", "config": asdict(config),
        "incidents": incident_meta}, indent=2) + "\n", encoding="utf-8")

    manifest = {
        "dataset_id": config.dataset_id,
        "kind": "controlled_synthetic",
        "disclaimer": "Seeded synthetic data in LANL auth format. Not real enterprise telemetry; results on it verify "
                      "the implementation, not real-world performance.",
        "format": "lanl_cyber1",
        "time_basis": "relative_seconds",
        "time_anchor_utc": config.anchor_utc,
        "observation_window_seconds": [0, config.days * DAY],
        "files": {"auth": {"path": "raw/auth.txt", "columns": AUTH_COLUMNS}},
        "protected_paths": ["protected/"],
        "label_completeness": "complete",
        "generator": {"module": "seclog_atlas.synthetic.demo", **asdict(config)},
    }
    (out / "dataset_manifest.json").write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
    attack_rows = sum(1 for r in ordered if r[3])
    return {"dataset_id": config.dataset_id, "rows": len(ordered), "attack_rows": attack_rows,
            "incidents": [m["incident_id"] for m in incident_meta], "out": str(out)}


def _background_users(w: _Writer, rng: random.Random, base: int, weekday: bool, usual, servers, config) -> None:
    for i in range(1, config.users + 1):
        if not weekday and rng.random() > 0.1:
            continue
        user, ws = f"U{i}@DOM1", f"C{100 + i}"
        start = base + 8 * HOUR + rng.randint(0, HOUR)
        w.auth(start, user, ws, ws, auth_type="Kerberos", logon_type="Interactive")
        n = rng.randint(10, 25) if weekday else rng.randint(2, 6)
        end = start + 9 * HOUR
        for t in sorted(rng.randint(start + 60, end) for _ in range(n)):
            dst = rng.choice(usual[i])
            if rng.random() < 0.005:
                dst = rng.choice([s for s in servers if s not in usual[i]])   # legitimate novelty
            if rng.random() < 0.02:                                            # typo
                w.auth(t, user, ws, dst, ok=False)
                w.auth(t + rng.randint(5, 20), user, ws, dst)
            else:
                w.auth(t, user, ws, dst)
                if rng.random() < 0.03:                                        # exact duplicate row
                    w.auth(t, user, ws, dst)
        w.auth(end + rng.randint(0, 600), user, ws, ws, auth_type="Kerberos", logon_type="Interactive",
               orientation="LogOff")


def _service_accounts(w: _Writer, rng: random.Random, base: int, day: int, servers) -> None:
    t0 = base + HOUR + rng.randint(0, 300)
    for k in range(60):
        w.auth(t0 + k * 9, "svc_backup@DOM1", "C600", servers[k % 15])
    outage = range(2, 6) if day == 4 else range(0)                       # telemetry gap on night 4
    for hour in range(24):
        if hour in outage:
            continue
        for k in range(8):
            w.auth(base + hour * HOUR + 120 + k * 3, "svc_monitor@DOM1", "C601", servers[k])


def _quality_cases(w: _Writer, rng: random.Random, config: DemoConfig) -> None:
    night = 2 * DAY + 3 * HOUR
    for k in range(15):
        w.raw(night + 300 + k * 60, f"{night + 300 + k * 60},?,?,C700,C500,?,?,LogOn,Success")
    for day in (1, 4, 7):
        if day < config.days:
            t = day * DAY + 12 * HOUR + rng.randint(0, 600)
            w.raw(t, f"{t},U9@DOM1,C109")                                     # malformed: 3 columns


def _incident(w: _Writer, rng: random.Random, inc, usual, servers) -> Dict:
    incident_id, kind, day, second, victim = inc
    label = (incident_id, kind)
    t = day * DAY + second
    attacker = f"C{900 + int(incident_id[-3:])}"
    meta = {"incident_id": incident_id, "kind": kind, "start_seconds": t, "attacker_host": attacker}

    if kind == "brute_force_lateral":
        user = f"U{victim}@DOM1"
        target = usual[victim][0]
        for k in range(8):
            w.auth(t + k * rng.randint(8, 15), user, attacker, target, ok=False, label=label)
        t += 8 * 15 + 10
        w.auth(t, user, attacker, target, label=label)
        new_hosts = [s for s in servers if s not in usual[victim]][:4]
        for k, host in enumerate(new_hosts):
            w.auth(t + 300 + k * rng.randint(120, 240), user, target, host, label=label)
        meta.update(victim=user, target=target, lateral_hosts=new_hosts)
    elif kind == "password_spray":
        accounts = rng.sample(range(1, 61), 15)
        for k, i in enumerate(accounts):
            w.auth(t + k * rng.randint(20, 40), f"U{i}@DOM1", attacker, servers[0], ok=False, label=label)
        w.auth(t + 15 * 40 + 30, f"U{accounts[-1]}@DOM1", attacker, servers[0], label=label)
        meta.update(accounts=[f"U{i}@DOM1" for i in accounts], target=servers[0])
    else:  # low_and_slow
        user = f"U{victim}@DOM1"
        target = next(s for s in servers if s not in usual[victim])
        for k in range(9):
            w.auth(t, user, attacker, target, ok=False, label=label)
            t += rng.randint(1500, 2100)
        w.auth(t - 1400, user, attacker, target, label=label)
        meta.update(victim=user, target=target)
    return meta
