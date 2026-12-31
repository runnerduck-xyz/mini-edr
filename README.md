# mini-edr

A small Endpoint Detection and Response system for Linux, built as a learning project:
a lightweight agent collects endpoint telemetry (processes, network connections, file
changes, logins), ships it as JSON to a backend that inspects it in layers (IOC lists,
rules, behavior chains, ML anomaly detection), correlates the signals into incidents,
and applies a response policy (log, alert, kill, quarantine, isolate) which defaults to
dry-run so nothing on the host is harmed by accident.

## Install

Requires Python 3.11+ on Linux (developed on Parrot OS, targeted at Ubuntu 22.04).

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt   # pinned dependencies (CUDA 12.6 torch build)
# CPU-only machine? use the fallback with identical pins:
# pip install -r requirements-cpu.txt
pip install -e .                  # makes agent/, backend/ and ml/ importable
```

## Quick demo (one command)

Train the two ML models once (artifacts go to gitignored `models/` and `data/registry.json`):

```bash
python -m ml.train --synthetic --model iforest --id iforest-synth-v2 --seed 42
python -m ml.train --synthetic --model seq --id seq-synth-v2 --seed 42 --device auto
```

Then run the end-to-end demo: it starts the real backend on a free port with a throwaway
database, sends a **synthetic** benign + attack stream over HTTP, lets IOC + rules + chains
+ both ML models run, approves the pending responses, runs the responder in DRY-RUN mode
and renders every dashboard page against the live backend:

```bash
python scripts/demo_e2e.py
# keep the backend up for 5 minutes so you can browse the dashboard:
python scripts/demo_e2e.py --serve 300
```

Full written results of the evaluation are in [`docs/RESULTS.md`](docs/RESULTS.md) and the
stage-by-stage walkthrough is in [`docs/GUIDE.md`](docs/GUIDE.md).

## Run the backend

The backend refuses to start without `EDR_API_KEY` (the shared key the agent must send).
Keep it in your shell or in a gitignored `.env` file — never in `config.yaml`.

```bash
export EDR_API_KEY="change-me"
uvicorn backend.api.main:app --reload --port 8000
# public:  curl http://127.0.0.1:8000/health
#          -> {"status":"ok"}
# keyed:   curl -H "X-API-Key: change-me" http://127.0.0.1:8000/stats
```

| Endpoint | Auth | Purpose |
|---|---|---|
| `GET /health` | public | liveness probe |
| `POST /ingest` | `X-API-Key` | store a JSON list of events (max 1000); returns `accepted`, `duplicates`, `rejected` |
| `GET /events` | `X-API-Key` | stored rows, filters `host`, `type`, `since`, `until`, `process_key`, `limit<=1000` |
| `GET /stats` | `X-API-Key` | total + counts per type/host + first/last timestamp |

Events are stored in SQLite (`db_path`, default `data/edr.db`, WAL mode).

Interactive API docs: <http://127.0.0.1:8000/docs>

## Run the tests

```bash
ruff check .                        # minimal lint rules configured in pyproject.toml
pytest                              # -ra summary is configured in pyproject.toml
pytest -W error::ResourceWarning    # fails on unclosed file/sqlite resources
```

## Notebooks

```bash
jupyter kernelspec list            # the "mini-edr" kernel should be listed
jupyter lab notebooks/
```

Milestone notebooks (`notebooks/Mx_<name>.ipynb`) explain each step in plain words and
run the real code. ML experiments live under `notebooks/modeling/`.

## Run the sensors

```bash
python -m agent.run_sensors --duration 20       # JSONL events on stdout
python -m agent.run_sensors --duration 0        # run until Ctrl-C

export EDR_API_KEY="change-me"                  # same key the backend expects
python -m agent.run_sensors --send --duration 20   # batches to backend_url/ingest
```

The first poll is a silent baseline (already-running processes are not reported).
Progress and warnings go to stderr, so `python -m agent.run_sensors | jq .` stays clean.
With `--send`, batches are retried 3 times on network/5xx errors, then spooled as JSONL
under `spool_dir` (default `data/agent_spool/`) and resent oldest-first on later flushes.
Ctrl+C flushes remaining events before exit.

### auditd process sensor (root)

Polling cannot see short-lived commands. Install the execve audit rules (needs root;
see what the script does before it runs):

```bash
sudo scripts/audit/install_rules.sh     # copy 99-edr.rules, augenrules --load, show auditctl -l
sudo scripts/audit/remove_rules.sh      # reverse it
```

Then run the agent as root with the auditd process source (network is still polled):

```bash
export EDR_API_KEY="change-me"
scripts/run_agent_root.sh --duration 30
# equivalent to: sudo -E "$(command -v python)" -m agent.run_sensors --process-source auditd --send "$@"
# data files created as root are chowned back to SUDO_UID:SUDO_GID
```

`--process-source auditd|psutil` overrides `process_source` in `config.yaml`
(default `psutil`, so non-root runs keep working). Events carry
`schema_version: "1.1"` and `source: "psutil" | "auditd"`; old `1.0` events are
still accepted by `/ingest`. Coverage experiment (150 marked commands, psutil vs
auditd):

```bash
sudo -E "$(command -v python)" scripts/coverage_experiment.py --help
sudo -E "$(command -v python)" scripts/coverage_experiment.py
# output dir defaults to data/m3_coverage (override with --out-dir); files created as
# root are chowned back to SUDO_UID:SUDO_GID
```

## Configuration

Everything environment-specific is in `config.yaml`:

| Key | Meaning |
|---|---|
| `host` | `auto` = `socket.gethostname()`; part of every event and `process_key` |
| `backend_url` | where the agent sends events |
| `poll_interval` | seconds between sensor polls |
| `dry_run` | responder safety switch (stays `true` until M9) |
| `batch_size`, `flush_interval` | sender flush triggers |
| `db_path` | SQLite file (default `data/edr.db`) |
| `spool_dir` | failed-batch spool folder (default `data/agent_spool`) |
| `process_source` | `psutil` (default, no root) or `auditd` (needs root + audit rules) |
| `audit_log_path` | audit log tailed by the auditd sensor (default `/var/log/audit/audit.log`) |

Relative paths are resolved against the config file's folder. The API key comes from
the `EDR_API_KEY` env var, never from config. `data/` and `models/` are gitignored.
`EDR_DB_PATH` (env) overrides `db_path`, used by tests and the M2 notebook.

## Status

M3 (auditd exec sensor) is done: schema 1.1 (`source`, `start_time_approx`),
`agent/sensors/audit_parser.py`, `agent/sensors/auditd_sensor.py`,
`scripts/audit/*`, `scripts/run_agent_root.sh`, `scripts/coverage_experiment.py`,
`notebooks/M3_auditd.ipynb`. The root-only steps (installing the audit rules and
running the coverage experiment) are listed in `HISTORY.md`. The event schema, sensors
and detection layers are described in `SPEC.md`; progress is logged in `HISTORY.md`.
