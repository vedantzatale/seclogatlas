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

Process, network-flow and DNS sources (Milestone 6; the brief's three-source MVP)
come from a SEPARATE seeded RNG, so auth.txt is byte-identical with or without them:
- benign: per-user habitual processes on the workstation, service processes on
  servers, workstation->server flows (SMB/Kerberos/HTTP sizes), DNS lookups of usual servers
- hard negatives: a software rollout (new process P900 on every workstation on day 6),
  nightly backup flows of hundreds of MB from servers to C600, an IT inventory host
  (C602) resolving 15 workstation names every morning
- attack steps: reconnaissance (the attacker host resolves 12-16 server names in the
  15 minutes before the first attempt), DNS lookups of hosts about to be reached, a rare
  tool process (P7xx) on compromised hosts, SMB flows to new hosts, and an outbound
  transfer to the attacker host after the final step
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
SOURCE_FILES = {   # stem -> (manifest source type, columns)
    "proc": ("process", ["time", "user", "computer", "process_name", "start_end"]),
    "flows": ("netflow", ["time", "duration", "src_computer", "src_port", "dst_computer", "dst_port", "protocol",
                          "packet_count", "byte_count"]),
    "dns": ("dns", ["time", "src_computer", "computer_resolved"]),
}
ROLLOUT_PROCESS = "P900"
BACKUP_HOST = "C600"
INVENTORY_HOST = "C602"


@dataclass(frozen=True)
class DemoConfig:
    seed: int = 7
    days: int = 10                 # day 0 is a Monday
    users: int = 60
    servers: int = 20
    anchor_utc: str = "2026-01-05T00:00:00Z"
    dataset_id: str = "demo-synthetic"
    extra_sources: bool = True     # process, flows and DNS (auth.txt is identical either way)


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

    files = {"auth": {"path": "raw/auth.txt", "columns": AUTH_COLUMNS}}
    by_source: Dict[str, List[Tuple[int, int, str, Optional[Tuple[str, str]]]]] = {"auth": ordered}
    if config.extra_sources:
        others = _other_sources(config, ordered, usual, servers)
        for stem, rows in others.items():
            source_type, columns = SOURCE_FILES[stem]
            rows = sorted(rows, key=lambda r: (r[0], r[1]))
            by_source[stem] = rows
            (out / "raw" / f"{stem}.txt").write_bytes("".join(r[2] + "\n" for r in rows).encode("utf-8"))
            files[source_type] = {"path": f"raw/{stem}.txt", "columns": columns}

    labels = io.StringIO(newline="")
    writer = csv.writer(labels, lineterminator="\n")
    writer.writerow(["source_event_id", "incident_id", "kind"])
    for stem, rows in by_source.items():
        for line_no, (_, _, _, label) in enumerate(rows, start=1):
            if label:
                writer.writerow([f"{stem}:{line_no}", *label])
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
        "files": files,
        "protected_paths": ["protected/"],
        "label_completeness": "complete",
        "generator": {"module": "seclog_atlas.synthetic.demo", **asdict(config)},
    }
    (out / "dataset_manifest.json").write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
    attack_by_source = {stem: sum(1 for r in rows if r[3]) for stem, rows in by_source.items()}
    return {"dataset_id": config.dataset_id, "rows": len(ordered),
            "rows_by_source": {stem: len(rows) for stem, rows in by_source.items()},
            "attack_rows": attack_by_source["auth"], "attack_rows_by_source": attack_by_source,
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


# ---- process, flow and DNS sources ------------------------------------------------------

Row = Tuple[int, int, str, Optional[Tuple[str, str]]]


class _Sources:
    def __init__(self) -> None:
        self.rows: Dict[str, List[Row]] = {"proc": [], "flows": [], "dns": []}
        self._seq = 0

    def _add(self, stem: str, t: int, line: str, label) -> None:
        self.rows[stem].append((t, self._seq, line, label))
        self._seq += 1

    def proc(self, t: int, user: str, host: str, name: str, start: bool = True, label=None) -> None:
        self._add("proc", t, f"{t},{user},{host},{name},{'Start' if start else 'End'}", label)

    def flow(self, t: int, src: str, dst: str, dst_port: str, size: int, duration: int = 1, label=None,
             src_port: Optional[str] = None) -> None:
        packets = max(1, size // 1200)
        self._add("flows", t, f"{t},{duration},{src},{src_port or 'N' + str(1024 + t % 50000)},{dst},{dst_port},"
                              f"6,{packets},{size}", label)

    def dns(self, t: int, src: str, name: str, label=None) -> None:
        self._add("dns", t, f"{t},{src},{name}", label)


def _parse_auth(line: str):
    parts = line.split(",")
    if len(parts) != 9 or "?" in parts[1:5]:
        return None
    t, user, _, src, dst, _, _, orientation, success = parts
    return int(t), user, src, dst, orientation, success == "Success"


def _other_sources(config: DemoConfig, auth_rows: List[Row], usual, servers) -> Dict[str, List[Row]]:
    """Process, flow and DNS rows derived from the auth activity, from an independent RNG."""
    rng = random.Random(config.seed * 7919 + 1)
    s = _Sources()
    pool = [f"P{k}" for k in range(1, 41)]
    habits = {i: rng.sample(pool, rng.randint(4, 7)) for i in range(1, config.users + 1)}
    service_procs = ["P1", "P2", "P3"]

    # servers: service processes every morning; nightly backup transfers (hard negative: large volume)
    # IT inventory host: resolves 15 workstation names every morning (hard negative: many DNS names)
    workstations = [f"C{100 + i}" for i in range(1, config.users + 1)]
    for day in range(config.days):
        base = day * DAY
        for server in servers:
            for name in service_procs:
                s.proc(base + 30 + rng.randint(0, 120), f"{server}$@DOM1", server, name)
            t = base + HOUR + rng.randint(0, 600)
            s.flow(t, server, BACKUP_HOST, "445", rng.randint(200_000_000, 800_000_000), duration=rng.randint(60, 300))
        for k, name in enumerate(rng.sample(workstations, 15)):
            s.dns(base + 7 * HOUR + k * 30, INVENTORY_HOST, name)

    # users: habitual processes at the first logon of the day, end at log-off; flows and DNS for server logons
    first_logon: Dict[Tuple[str, int], int] = {}
    for t, _, line, label in auth_rows:
        parsed = _parse_auth(line)
        if parsed is None or label:
            continue
        t, user, src, dst, orientation, ok = parsed
        if not user.startswith("U"):
            continue
        index, day = int(user[1:].split("@")[0]), t // DAY
        if orientation == "LogOn" and src == dst and (user, day) not in first_logon:
            first_logon[(user, day)] = t
            for name in habits[index]:
                s.proc(t + rng.randint(5, 120), user, src, name)
            if day == 6:                                           # software rollout: new process everywhere
                s.proc(t + rng.randint(600, 3600), user, src, ROLLOUT_PROCESS)
        elif orientation == "LogOff" and (user, day) in first_logon:
            for name in habits[index]:
                s.proc(t - rng.randint(0, 60), user, src, name, start=False)
        elif orientation == "LogOn" and ok and src != dst and rng.random() < 0.6:
            if rng.random() < 0.3:
                s.dns(t - 1, src, dst)
            s.flow(t, src, dst, rng.choice(["445", "88", "80"]), rng.randint(1_000, 50_000))

    # attack steps, inside each incident's own time span
    attacks: Dict[Tuple[str, str], List[Tuple[int, str, str, str, bool]]] = {}
    for t, _, line, label in auth_rows:
        if label:
            parsed = _parse_auth(line)
            if parsed:
                attacks.setdefault(label, []).append((parsed[0], parsed[1], parsed[2], parsed[3], parsed[5]))
    for label, steps in sorted(attacks.items()):
        incident_no = int(label[0][-3:])
        tool = f"P7{incident_no:02d}"
        attacker = f"C{900 + incident_no}"
        successes = [step for step in steps if step[4]]
        first_t, last_t = min(step[0] for step in steps), max(step[0] for step in steps)
        # reconnaissance: the attacker host resolves many server names shortly before the first attempt
        recon = rng.sample(servers, rng.randint(12, 16))
        for k, name in enumerate(recon):
            s.dns(first_t - 900 + k * 40 + rng.randint(0, 20), attacker, name, label=label)
        for t, user, src, dst, _ in successes:
            s.dns(t - 1, src, dst, label=label)
            s.flow(t, src, dst, "445", rng.randint(2_000, 20_000), label=label)
            s.proc(min(t + 3, last_t), user, dst, tool, label=label)
        if successes:
            final_host = successes[-1][3]
            s.flow(last_t, final_host, attacker, "443", rng.randint(50_000_000, 150_000_000),
                   duration=rng.randint(30, 120), label=label)
    return s.rows
