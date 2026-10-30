# Fixture SCN-001 (controlled, synthetic)

A small hand-authored scenario in **LANL Cyber1 file format**, so the real LANL parser is what gets exercised. It is not real telemetry.

| Path | Visibility | Content |
|---|---|---|
| `raw/*.txt` | pipeline | 13 auth, 5 process, 2 dns, 3 flow rows |
| `dataset_manifest.json` | pipeline | columns, time anchor, ID convention |
| `coverage.json` | pipeline | telemetry availability: **process telemetry for C1024 is offline from t=3800 to 4800** |
| `protected/scenario.json` | **evaluation only** | expected attack steps, benign alternative, withheld IDs |
| `protected/redteam.txt` | **evaluation only** | partial labels (only step 5), like LANL |

## Story (t = seconds from the anchor)

| t | Rows | Meaning |
|---|---|---|
| 3600–3625 | auth:2–6 | U101: 4 NTLM failures C17→C305, then success |
| 3640–3700 | proc:2–3 | U101 runs P4021 on C305 |
| 3650–3655 | dns:1, flows:1 | C305 resolves C1024 and connects on 445 |
| 3900 | **auth:7** | U101 lateral logon C305→C1024. **Withheld** at the start of an experiment. |
| 3905 | flows:2 | 1.2 MB transfer C305→C1024 |
| 5400–5470 | auth:8, proc:4–5, dns:2, flows:3 | **Benign alternative:** admin U9 maintenance on C305 |
| 8000–8010 | auth:10–11 | U55 one typo then success. Must **not** fire a brute-force rule. |
| 8500 | auth:12 | `?` placeholder users/auth types (quality case) |
| 9000 | auth:13 | **Malformed row** (3 columns). Must go to the parse-error report. |

What this exercises: a rule firing; the benign alternative competing with the attack; a source-unavailable gap on C1024 that differs from a missing event; a withheld record recoverable only by a valid auth query; parse-error handling; and labels that are incomplete by design.
