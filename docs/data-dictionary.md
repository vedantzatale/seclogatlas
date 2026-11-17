# Data Dictionary (FR-07)

Normalized event contract: `seclog_atlas/contracts/events.py`, schema **1.1.0**. Rules and rationale: [contracts.md](contracts.md).

## NormalizedEvent fields

| Field | Type | Meaning | Missing = |
|---|---|---|---|
| `event_id` | `EVT-<16 hex>` | sha256(dataset_id, source_type, source_event_id) | never |
| `dataset_id` | str | Manifest dataset ID | never |
| `source_type` | auth / process / dns / netflow | Telemetry family | never |
| `source_event_id` | `<file stem>:<line>` | Pointer to the raw row | never |
| `event_time` | UTC datetime | When it happened | row rejected |
| `event_time_raw` | str | Timestamp exactly as in the source | never |
| `ingest_time` | UTC datetime | When it was processed | never |
| `host_id` | str | Host where the event was recorded (see mapping) | flagged |
| `src_host_id` / `dst_host_id` | str | Source / destination host | flagged |
| `user_id` | str | Acting principal (`user@domain`) | flagged |
| `target_user_id` | str | Principal acted upon (auth destination user) | flagged |
| `process_name` | str | Process name (LANL: anonymized `P123`) | flagged |
| `process_id`, `parent_process_id` | str | Not provided by LANL | `None`, not flagged (not collected) |
| `src_ip` / `dst_ip` | str | Not provided by LANL (hosts are anonymized computer IDs) | `None` |
| `src_port` / `dst_port` | str | Port number or anonymized token (`N2001`) | flagged |
| `protocol` | str | IP protocol number | flagged |
| `dns_query` | str | Resolved name | flagged |
| `event_action` | str | `auth_logon`, `auth_logoff`, `auth_tgs`, `auth_tgt`, `auth_authmap`, `auth_unknown`, `process_start`, `process_end`, `process_unknown`, `dns_resolve`, `flow` | never |
| `outcome` | success / failure / unknown / not_applicable | Auth result; `not_applicable` for process/dns/flow | — |
| `multiplicity` | int ≥ 1 | Identical raw rows collapsed into this event | — |
| `raw_attributes` | dict | All original columns, unmodified (flows: numeric counts parsed to int) | — |
| `quality_flags` | list | See below | — |

## LANL Cyber1 → contract mapping

| LANL file | Columns | host_id | Roles |
|---|---|---|---|
| `auth.txt` | time, src user@domain, dst user@domain, src computer, dst computer, auth type, logon type, orientation, Success/Fail | dst computer | user_id = src user; target_user_id = dst user |
| `proc.txt` | time, user@domain, computer, process, Start/End | computer | user_id = user |
| `dns.txt` | time, src computer, computer resolved | src computer | dns_query = dst_host_id = resolved computer |
| `flows.txt` | time, duration, src comp, src port, dst comp, dst port, protocol, packets, bytes | src computer | duration/packets/bytes in raw_attributes |
| `redteam.txt` | time, user@domain, src computer, dst computer | — | **Evaluation only.** Matched to auth rows with the same time, user, src and dst |

**Verified 2026-11-17** against the downloaded files: the first and last rows of all five files have the column counts and order above. Examples: auth `1,ANONYMOUS LOGON@C586,ANONYMOUS LOGON@C586,C1250,C586,NTLM,Network,LogOn,Success`; proc `1,C1$@DOM1,C1,P16,Start`; flows `1,0,C1065,389,C3799,N10451,6,10,5323` (ports mix numbers and `N…` tokens, which is why they are strings); dns `2,C4653,C5030`; redteam `150885,U620@DOM1,C17693,C1003`.

### LANL release inventory (stream-verified 2026-11-17)

| File | Rows | Uncompressed | Time span (s) | Status |
|---|---|---|---|---|
| redteam.txt.gz | 749 | <1 MB | 150,885 – 2,557,047 | complete |
| dns.txt | 40,821,591 | 0.81 GB | 2 – 5,011,199 | complete |
| flows.txt.gz | 129,977,412 | 5.24 GB | 1 – 3,126,928 (flows cover ~36 days) | complete |
| proc.txt.gz | 426,045,096 | 15.4 GB | 1 – 5,011,199 | complete |
| auth.txt.gz | 567,958,125 of 1,051,430,459 | 39.0 GB of ~70 GB | 1 – 2,912,142 | **truncated download; re-download pending** |

Every red-team event lies before t = 2,557,047, so subsets ending before t ≈ 2,900,000 are unaffected by the truncation. Computer accounts (`C594$@DOM1`) appear as users; they are real principals and are kept as-is.

## Quality flags

| Code | Raised when |
|---|---|
| `missing_field` | Empty value in an applicable field (also for a derived `host_id`) |
| `placeholder_entity` | Source wrote `?` (common in LANL auth). Value set to `None`, never guessed. |
| `unparseable_field` | Value present but outside the known vocabulary (e.g. outcome not Success/Fail) |
| `relative_timestamp` | Time is an offset from the manifest's documented anchor (every LANL event) |
| `timezone_assumed` | Naive ISO timestamp read as UTC |
| `timestamp_skew_suspected`, `delayed_arrival`, `duplicate_suspected` | Reserved for the missingness simulator |

`ANONYMOUS LOGON@…` is a real Windows principal, so it is kept as a value and not flagged.

## Row-level rules

| Situation | Handling |
|---|---|
| Wrong column count, empty row, non-integer/negative time, non-numeric flow counts | Row rejected → `ParseErrorRecord` with reason; raw reference status `parse_error` |
| Byte-identical repeated row (same file) | Collapsed into the first occurrence; `multiplicity` += 1; raw reference status `duplicate_collapsed` pointing at that event |
| Rows out of time order | Kept; counted in the quality report; output sorted by (time, source, line) |
| Conflicting duplicates | Not applicable: LANL rows have no source-side record ID, so two differing rows are two events |

## Stores

| File | Contents | Who may read |
|---|---|---|
| `events.sqlite` | events, raw references, parse errors, coverage, manifest | everything |
| `labels.sqlite` | `EvaluationLabel` rows | **evaluation code only** |
| `events.jsonl`, `parse_errors.jsonl` | Interchange copies | everything |
| `quality_report.json` / `.md` | FR-07 report | everyone |
