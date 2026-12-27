# HISTORY: mini-edr project log

## Current status
- Last updated: 2026-12-16
- Milestone in progress: none (M3 code/tests done; root-only steps pending: install audit rules, run coverage experiment)
- Last completed: M3 (auditd exec sensor) — 106 tests passing, 1 integration test skipped (needs root + installed audit rules); M0–M3 notebooks run top to bottom (M3 coverage cells wait for data/m3_coverage)
- Next: run the sudo commands (install audit rules, coverage experiment), then M4 (enrichment: process tree)

## Milestone log (newest first, append only)
| Date | Milestone | What was built | Result / notes |
|---|---|---|---|
| 2026-12-16 | M3 auditd exec sensor | **Schema 1.1**: optional Event `source` ("psutil"/"auditd"), `process.start_time_approx`; `SCHEMA_VERSION="1.1"`, backend still accepts "1.0"; `db.py` adds `source` column + `ALTER TABLE` migration for old DBs. `scripts/audit/99-edr.rules` (execve/execveat b64+b32 key edr_exec), `install_rules.sh`/`remove_rules.sh` (root check, print plan, copy/remove `/etc/audit/rules.d/99-edr.rules`, `augenrules --load`, immutable `enabled=2` reboot message). `agent/sensors/audit_parser.py` (pure: `parse_line` with quoted/hex/split args, `exec_args`, `RecordGrouper`/`group_records` by (ts,serial) completing on serial change/EOE/300 ms, `classify_group`, `build_exec_event`, `audit_ts_to_iso`). `agent/sensors/auditd_sensor.py` (`AuditdProcessSensor`: tail from EOF or `from_start`, inode+offset+buffer, rotation/truncate, never parses partial line, clear sudo -E error, /proc parent + psutil start_time fallback `start_time_approx`, `stats()` counters). `process_sensor.py` shared `round_start_time`/`read_start_time` (3 decimals), psutil sensors set `source="psutil"`. `run_sensors.py --process-source auditd|psutil` (config `process_source`, default psutil), prints sensor `stats()` on exit, `scripts/run_agent_root.sh` (`sudo -E "$(command -v python)" ... --send`). `scripts/coverage_experiment.py` (150 marked commands, psutil 2.0 s + 0.5 s + auditd, writes `data/m3_coverage/*.jsonl` + `workload.json`, `compute_coverage` helper). Fixtures `tests/fixtures/audit/*.log`; tests `test_audit_parser.py`, `test_auditd_sensor.py`, `test_audit_integration.py` (`@pytest.mark.audit`), `test_coverage_workload.py`, schema/db/ingest/config updates. `notebooks/M3_auditd.ipynb` | 106 passed, 1 skipped (integration: not root/no rules). Notebook parses all 8 fixtures (7 valid events, failed/other-key skipped) and shows coverage instructions until the root experiment is run |
| 2026-12-16 | M2 pipeline | `backend/storage/db.py` (SQLite WAL, flattened `events` table + `raw_json`, indexes on ts/host/type/process_key, `init_db`, `insert_events` via `INSERT OR IGNORE` → `(inserted, duplicates)`, `query_events`, `count_events`, `stats`, `EDR_DB_PATH` override); `backend/api/ingest.py` + `main.py` (`create_app()` refuses to start without `EDR_API_KEY`; `POST /ingest` max 1000 with per-event validation, `GET /events` with ISO-ms-normalized filters, `GET /stats`, all requiring `X-API-Key`; `/health` public); `agent/sender.py` (`Sender`: batching by size/interval, 3 tries exponential backoff on network/5xx, JSONL spool oldest-first resend, delete after success, 4xx logged not retried, spooled 4xx moved to `.rejected`); `agent/config.py` (`host: auto` via `socket.gethostname()`, rejects placeholder, resolves relative paths); `agent/run_sensors.py --send` + Ctrl+C flush; `agent/schema.py` `event_process_key`; tests `test_config.py`, `test_db.py`, `test_ingest.py`, `test_sender.py` (incl. end-to-end Sender→backend→DB); `notebooks/M2_pipeline.ipynb`; cleanup: `notebooks/ml/` → `notebooks/modeling/`, pinned `httpx2==2.18.1` to drop Starlette deprecation warning, `.gitignore` `.env`/spool/db | 73 passed, zero warnings. M2 notebook (real uvicorn subprocess): 51 events in 30 s stored, 31 collected while backend down spooled then resent, DB rows == unique event_ids (no loss/duplicates) |
| 2026-12-14 | M1 schema + sensors | `agent/schema.py` (Pydantic Event/ProcessInfo/NetInfo/FileInfo/AuthInfo, uuid4 + ISO-ms-UTC validators, exactly-one-payload validator, `make_process_key`, `new_event`, `utc_now_iso`); `agent/sensors/base.py` (ABC `Sensor.poll`); `process_sensor.py` (psutil diff, silent baseline, parent lookup, NoSuchProcess/AccessDenied safe); `net_sensor.py` (ESTABLISHED inet connections, dedupe by (pid,laddr,raddr,proto), pid→process_start_time); `agent/config.py` (single config loader); `agent/run_sensors.py` (JSONL CLI, `--duration/--interval/--config`, bounded loop shared with notebooks); tests `test_schema.py`, `test_process_sensor.py`, `test_net_sensor.py`, `test_run_sensors.py`; `notebooks/M1_sensors.ipynb` | 29 passed. 20 s CLI run: 21 events (3 process_exec, 18 net_connect); short-lived `ls`/`uname`/`find` produced no events — the polling blind spot M3 fixes |
| 2026-12-14 | M0 scaffold | Directory tree (`agent/sensors`, `backend/{api,storage,enrichment,detection,correlation,policy}`, `ml`, `rules`, `attacks`, `eval`, `dashboard`, `docs`, `scripts`, `tests`, `notebooks/ml`, `data`, `models`) with empty `__init__.py`; `pyproject.toml` (setuptools, editable install of `agent`/`backend`/`ml`); pinned `requirements.txt`; `config.yaml` (host, backend_url, poll_interval, dry_run: true); FastAPI `GET /health` in `backend/api/main.py`; `tests/test_health.py`; `README.md`; `.gitignore`; `notebooks/M0_environment_check.ipynb` | Python 3.13.5 venv, `pip install -e .` OK, Jupyter kernel `mini-edr` registered, `pytest`: 1 passed, notebook executes top to bottom |

## Decisions (append only)
| Date | Decision | Why |
|---|---|---|
| 2026-12-14 | Dev on Parrot OS; target victim Ubuntu 22.04 VM | Linux-native sensors, GPU for training |
| 2026-12-14 | Code in .py modules, walkthrough notebooks per milestone | Testable system + easy to follow |
| 2026-12-14 | Responder defaults to dry-run | Dev host is the laptop itself |
| 2026-12-14 | `agent/sensors/` is a package, `normalizer.py`/`sender.py`/`responder.py` are single modules | Sensors multiply per data source; the other three are one-purpose stages |
| 2026-12-14 | Config keys kept flat (`host`, `backend_url`, `poll_interval`, `dry_run`) | Fewest assumptions for M0; can nest per-section later if needed |
| 2026-12-14 | `data/` and `models/` fully gitignored, no `.gitkeep` | Rule 6: datasets and models never enter git; folders are recreated locally |
| 2026-12-14 | `process.start_time` = epoch seconds (float); `process_key` formats it with 3 decimals | Matches psutil `create_time()`; fixed precision keeps keys stable instead of depending on float repr |
| 2026-12-14 | Unknown field values are `None`, never `""` | "OS refused to tell us" (AccessDenied, dead parent) must be distinguishable from "genuinely empty" |
| 2026-12-14 | `cmdline` is a space-joined string | SPEC.md types it as a string; quoting/word boundaries are lost, acceptable until we need argument structure (M7 features) |
| 2026-12-14 | `net.direction` guessed from port numbers (higher port = client), `unknown` when equal | Kernel does not label direction; heuristic is enough to separate client traffic from inbound until M4 enrichment |
| 2026-12-14 | NetSensor skips connections with `pid = None` | Without a pid they cannot be linked to a `process_key`; visible only with root, added later if needed |
| 2026-12-14 | ProcessSensor's first poll is a silent baseline; NetSensor emits its first snapshot | A process table already has hundreds of entries (noise + fork-bomb look), the open-connection set is small and interesting |
| 2026-12-14 | `agent/config.py` is the only config loader | Avoid three components inventing three default paths (rule 9: paths from config) |
| 2026-12-16 | `host: auto` resolves to `socket.gethostname()`; `REPLACE_WITH_HOSTNAME` raises a clear error | Same config works on dev laptop and victim VM, placeholder can no longer leak into `process_key` |
| 2026-12-16 | Relative `db_path`/`spool_dir` resolved against the config file's folder | Running the agent from another cwd must not write to a different `data/` |
| 2026-12-16 | Ingest is idempotent (`event_id` uuid4 primary key, `INSERT OR IGNORE`); `accepted` = newly inserted, `duplicates` separate | Sender retries must be safe: lost responses would otherwise create duplicate rows/signals; `accepted + duplicates + rejected == batch size` |
| 2026-12-16 | API key auth via `X-API-Key` == `EDR_API_KEY` env; backend refuses to start without it; `/health` stays public | Prevent anyone on the network injecting fake telemetry or reading stored data; secrets never in config/git |
| 2026-12-16 | SQLite in WAL mode, one short-lived connection per operation | Readers (`/events`, `/stats`) and the batch writer don't block each other; no ORM dependency |
| 2026-12-16 | Store flattened columns + full `raw_json` | Indexed SQL filters for API/features, lossless original event for later layers |
| 2026-12-16 | Sender retries 3 times (network/5xx, exponential backoff), then spools JSONL under `spool_dir`; oldest-first resend; 4xx not retried | Bounded latency while backend is down, no data loss across agent/backend restarts; 4xx will never succeed so retrying/spooling forever would block the queue |
| 2026-12-16 | `notebooks/ml/` renamed `notebooks/modeling/`; notebooks no longer need `sys.path.insert` | Rule 13 folder name no longer shadows the top-level `ml/` package |
| 2026-12-16 | Pin `httpx2==2.18.1` alongside `httpx==0.29.0` | Starlette 1.10 TestClient prefers httpx2; removes the deprecation warning instead of silencing it |
| 2026-12-16 | Schema 1.1: optional `source` ("psutil"/"auditd") and `process.start_time_approx`; "1.0" still accepted; DB migrates by `ALTER TABLE ADD COLUMN source` | User-approved schema change; source tells where an event came from without a second event type; approx flag separates real psutil start times from audit-timestamp fallback; old stored events/agents keep working |
| 2026-12-16 | auditd is the process exec source (`process_source: psutil|auditd`; default psutil; `--process-source`), network stays psutil | Polling /proc misses short-lived commands; auditd sees every execve; keeping psutil default means non-root runs and earlier tests keep working |
| 2026-12-16 | auditd event `start_time`: if `/proc/<pid>` alive use the same psutil `create_time()` path rounded to 3 decimals (same `process_key` as psutil); if already exited use audit event timestamp and `start_time_approx=true` | Keeps process identity consistent between sensors; short-lived processes are usually already gone when the log line is read, so an approx flag is unavoidable and must be visible to later layers |
| 2026-12-16 | Group audit records by `(ts, serial)`; complete on EOE, on serial change when group has SYSCALL+EXECVE, or after 300 ms; retain multiple active serials | EOE is not reliably logged; concurrent processes can interleave records, so serial-change closing waits for a ready group instead of splitting a half-read event |
| 2026-12-16 | Run the auditd agent as root via `sudo -E "$(command -v python)"` (`scripts/run_agent_root.sh`) | The audit log is root-only; `sudo -E` preserves the venv python and `EDR_API_KEY` from the caller's shell |
| 2026-12-16 | audit rules live in `scripts/audit/99-edr.rules` and are installed/removed by small root-only scripts; immutable audit (`enabled=2`) stops with a reboot message | audit rules are system config; scripts only touch `/etc/audit/rules.d/99-edr.rules` and reload audit |

## Data registry
| ID | Description | Host / env | Collected on | Duration | Events | Path | sha256 |
|---|---|---|---|---|---|---|---|

## Model registry
| ID | Algorithm | Features | Trained on (data ID) | Metrics | Path | sha256 | Date |
|---|---|---|---|---|---|---|---|

## Experiments and results
(One entry per experiment: goal, setup, result, conclusion.)

### EXP-M3-01: psutil polling vs auditd coverage
- **Goal:** measure how many of 150 marked commands each process sensor detects and how short-lived vs long-lived commands differ.
- **Setup:** `scripts/coverage_experiment.py` (run with `sudo -E "$(command -v python)" scripts/coverage_experiment.py`): 150 commands (30 long-lived `bash -c 'sleep 3; : m_i'`, 120 short-lived `true`, `ls /nonexistent_m_i`, `uname -a m_i`, `bash -c 'sleep 0.05; : m_i'`), each with unique marker `m_<i>`; `ProcessSensor` at 2.0 s and 0.5 s poll intervals plus `AuditdProcessSensor` at the same time; outputs `data/m3_coverage/{psutil_2s,psutil_0.5s,auditd}.jsonl` and `workload.json`.
- **Result:** **pending** — to be filled after the root run (the M3 notebook computes coverage = detected markers / launched markers per sensor, split short/long, and shows the table and bar chart). Record `sha256` of the output files here when collected.
- **Conclusion:** pending.

## Open issues / ideas
- `parent_exe`/`parent_cmdline` can point at `systemd` instead of the real parent: if the launcher shell exits, Linux reparents the child to PID 1. M4 (enrichment) must treat "parent = pid 1" as "unknown parent".
- A `net_connect` event knows only `pid` + `process_start_time`; if that process started before collection it has no `exe`. M4 should resolve the exe from the stored process table.
- auditd events for processes that already exited use the audit timestamp as `start_time` with `start_time_approx=true`; that `process_key` is not guaranteed to equal a psutil-derived key for the same process. M4 enrichment/correlation must treat approx keys carefully (do not merge strictly by key across sources when approx).
- audit parent info (`/proc/<ppid>/exe`, `/proc/<ppid>/cmdline`) is read at parse time; if the parent already exited it is None (same limitation as psutil's `read_parent`).
- auditd blind spots: network connections are still polled by NetSensor; processes started before the rules were loaded are not seen; auditd can drop events under load; root can disable auditd (`auditctl -e 0`) or stop it.
- copytruncate rotation is detected only when the file shrank below the saved offset (`st_size < offset`); if a copytruncate log already grew past that offset before the next poll, lines may be skipped. Rename+create rotation (auditd's normal behavior) is handled exactly.
- `file` and `auth` events carry no process start time, so `event_process_key()` returns `None` for them; they cannot be linked by `process_key` until M4 enrichment adds context.
- SQLite is single-writer: WAL keeps readers unblocked, but a future multi-worker uvicorn deployment would need one writer process or a queue in front of the DB.
- M3 integration test `tests/test_audit_integration.py` (`@pytest.mark.audit`) is skipped until run as root with the edr_exec rules installed; coverage experiment results also pending the root run.
- Jupyter kernel `mini-edr` was installed with `--user` (lives in `~/.local/share/jupyter/kernels`), so it is visible outside the venv too.
