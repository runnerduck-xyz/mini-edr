# mini-edr guide (learning path)

Plain-words guide to every stage. Each section says what the piece does, how to run it,
how to read its output and how to test it.

**Read in this order**

1. `README.md` quick start + one-command demo (`python scripts/demo_e2e.py`).
2. `docs/architecture.md` — how all pieces fit together (Mermaid diagrams, API, data model).
3. This guide, stage by stage: S4 -> S5 -> S6 -> S7 -> S8 -> S9 -> S10 -> S11 -> S12 -> S12b
   -> W2 -> E1 -> L1.
4. `docs/RESULTS.md` — generated evaluation numbers (per-scenario detection, ablation,
   benign false positives, ML by threshold, overhead).
5. `notebooks/M0`–`M13` — one runnable notebook per milestone (start with `M0`, end with
   `M13_demo_e2e.ipynb`).
6. `HISTORY.md` — milestone log, decisions, experiments and the data/model registry.
7. `SPEC.md` — exact contracts (event schema, signal/incident/response shapes).

Everything under `data/` and `models/` is gitignored: train the models first (see S9)
before running the demo or the backend with the shipped `config.yaml`.

## S4: Enrichment, inventory, schema 1.3

**What it does.** Events describe processes by `process_key = host:pid:start_time`,
because PIDs are reused. S4 adds two optional fields (schema 1.2): `preexisting`
(process was already running at agent start) and `exe_sha256` (hash of the executable,
so later layers can recognise known files). The agent hashes exes with a cache keyed by
(path, mtime, size), skipping files over 100 MB. In auditd mode the agent emits one
startup inventory of already-running processes with `preexisting=true`.

The backend keeps a `processes` table updated from every new `process_exec` event. It is
rebuilt deterministically from the raw events:

```bash
python -m backend.enrichment.rebuild          # idempotent; add --db PATH to override
```

Parent resolution happens at **query time**, so event arrival order does not matter. A
parent is the row on the same host with `pid == child.ppid` and the largest start time
not later than `child.start_time + 0.5s`. `psutil` events with `ppid == 1` are treated
as "unknown parent" (Linux reparents orphans to init). The walk has a cycle guard and a
depth cap of 12.

**How to run / test.**

```bash
pytest -q tests/test_enrichment.py tests/test_hashing.py tests/test_agent_inventory.py
python -m backend.enrichment.rebuild
```

API endpoints (all need `X-API-Key`):
`GET /processes`, `GET /processes/{process_key}`, `GET /processes/{process_key}/lineage`,
`GET /processes/{process_key}/tree`, and `GET /events?enriched=true`.

**How to read the output.** An enriched event adds `process` (the resolved row),
`ancestors` (root first), a readable `lineage` such as `systemd(1) > sshd(812) > bash(2201)`,
`parent_known` (false when the parent cannot be established), and `depth` (number of
ancestors). The tree endpoint nests `{process, children}`.

## S5: File telemetry

**What it does.** auditd watches important files and configuration directories (`file_watch`
in `config.yaml`, default `/etc/passwd`, `/etc/shadow`, `/etc/sudoers`, cron/systemd
paths, SSH directories, `/tmp/edr_sandbox`) with `-p wa -k edr_file`. `scripts/audit/
generate_file_rules.py` expands globs such as `/home/*/.ssh` to paths that actually
exist and writes `scripts/audit/98-edr-files.rules`. Regenerate it on each host before
installing rules:

```bash
python scripts/audit/generate_file_rules.py
sudo scripts/audit/install_rules.sh     # copies both 99-edr.rules and 98-edr-files.rules
sudo scripts/audit/remove_rules.sh
```

The auditd sensor turns `SYSCALL` + `PATH` groups with key `edr_file` into
`file_change` events (`pid`, `path`, `op`, `source: "auditd"`). `op` comes from audit
nametypes: `CREATE` -> create, `DELETE` -> delete, `NORMAL` -> modify; a rename (both
DELETE and CREATE in the same group) becomes one `rename` event on the destination path.
`PARENT` records (the containing directory) are ignored. Failed syscalls are skipped.
The backend resolves `file_change.pid` to a process row with `resolve_process` during
enrichment.

**How to run / test.**

```bash
pytest -q tests/test_file_telemetry.py
python -m agent.run_sensors --process-source auditd --duration 20   # as root, real watches
```

**How to read the output.** JSONL lines with `type: "file_change"` and
`file: {pid, path, op}`. With `GET /events?enriched=true` each file event carries the
resolved `process` and its `lineage`.

## S6: Detection layers L1 (IOC) and L2 (rules)

**What it does.** After an event is stored, the backend enriches it (parents, lineage)
and runs the detection layers. Each layer emits **Signals** instead of deciding
incidents itself:

- **L1 IOC** matches known-bad IPs (network `dst_ip`), executable sha256 hashes, and
  known-bad domains in command lines. Lists live in `rules/ioc/ips.txt`,
  `domains.txt`, `sha256.txt` — one entry per line, `#` starts a comment.
- **L2 Rules** are YAML files in `rules/rules/*.yml`: `id`, `title`, `technique`
  (MITRE ATT&CK id), `score` (0-1), `match` and optional `not`. `match` is AND across
  fields, a list inside a field is OR, and path-like strings accept globs. Supported
  fields: `type`, `exe`, `parent_exe`, `cmdline_regex`, `user`, `lineage_contains`,
  `dst_port`, `dst_ip_public`, `path`, `op`. `cmdline_regex` only sees the first
  4096 chars of the command line; `rules_lint` rejects nested quantifiers and
  obviously overlapping alternations to avoid catastrophic backtracking. Ingest
  rejects any event string field over 16384 chars; the agent normalizer truncates
  cmdline/exe/path to 8192 chars and sets schema 1.3 `process.truncated=true`.

Detection runs automatically (FastAPI background task) for newly ingested events, and
offline over stored events:

```bash
python -m backend.detection.rules_lint          # validate every rule file
python -m backend.detection.replay --since 2026-12-14T00:00:00Z
curl -H "X-API-Key: $EDR_API_KEY" "http://127.0.0.1:8000/signals?layer=rule"
```

The starter pack has 25 rules (`R001`..`R025`), each with a positive and negative
fixture in `tests/fixtures/rules/<id>.yml`.

**How to test.**

```bash
pytest -q tests/test_ioc.py tests/test_rules.py tests/test_detection_pipeline.py
```

**How to read the output.** `GET /signals` returns stored signals with `layer`,
`rule_id`, `host`, `ts`, `process_key`, `score`, `technique_id`, `reason`, and
`evidence_event_ids` (which events fired it). A signal's `signal_id` is deterministic,
so replaying the same events never creates duplicates.

## S7: Behavior chains (L3), correlation, incidents

**What it does.** A single rule can be noisy; real attacks are sequences. A **chain**
in `rules/chains/*.yml` lists ordered steps using the same predicate format as rules,
plus `window_seconds`. All steps must match in order, within the window, and inside the
same **process tree**. A tree is everything sharing an ancestor below the configurable
`tree_stop_set` (`systemd`, `sshd`, logins, multiplexers...): two unrelated SSH sessions
are two trees, while `bash -> curl` and `bash -> chmod` are one tree. Three starter
chains are provided: download -> chmod +x -> exec -> external connect (`C001`), four
recon commands in 60 s (`C002`), and a persistence write after a shell from a
non-interactive parent (`C003`).

**Correlation** takes every signal and groups them per `(host, tree root)` in a 5-minute
sliding window. Risk is a noisy-OR of each signal's `score * layer_weight` (IOC 1.0,
chain 1.0, rule 0.9, ML 0.6), capped at 1.0. An incident opens when risk >= 0.7 or at
least two distinct layers fire. A lone ML layer never raises an incident by default
(`ml_can_raise_incident_alone: false`); ML still contributes risk (weight 0.6) and
supports incidents when rules/chains/IOC fire too. Setting
`ml_can_raise_incident_alone: true` restores the lone-ML >= 0.9 exception.
New signals extend the same incident instead of creating another. Incidents are
`open`, become `contained` only when a real response action completes (dry-run
results are recorded as `dry_run` simulations and leave the incident open; incident
detail reports `would_have_contained` plus `simulated_actions`), and `closed` after
10 idle minutes.

**How to run / test.**

```bash
python -m backend.detection.replay --since 2026-12-14T00:00:00Z
pytest -q tests/test_chains.py tests/test_correlation.py tests/test_chain_pipeline.py
```

API endpoints (all need `X-API-Key`):
`GET /incidents` (`host`, `state`, `limit`) and `GET /incidents/{id}`.

**How to read the output.** An incident shows `host`, `first_ts`, `last_ts`,
`process_keys`, the full list of `signals`, `risk_score`, `techniques`, `state`, and a
`summary` sentence. The detail endpoint adds `lineage` (e.g.
`sshd(812) > bash(500) > curl(501)`) and the `tree_root` used for grouping.

## S8: Data tooling and synthetic simulator

**What it does.**
- `scripts/benign_activity.py` runs safe office/developer/admin commands (ls, ps, df,
  git, python3, curl to localhost, gcc/tar/gzip/grep, systemctl status, journalctl,
  pip list, `sudo -n true`) inside a sandbox work dir with human-like random timing,
  work sessions and idle periods. It logs a `start` and `end` record (with timestamps,
  profile, counts, stop reason) to `data/benign_runs.jsonl`. Stop it with the stop file
  `data/benign.stop`, Ctrl+C, or `--duration`. The curl health URL and local web
  target come from `config.yaml` (`backend_url`, `benign_web_target`) or the
  `--backend-url` / `--web-target` flags (nothing hard-coded in the script).
- `eval/simulator.py` generates **synthetic** labeled event streams (benign sessions
  for the three profiles + attack-like sessions covering the starter rules/chains).
  Given the same seed it produces exactly the same events, including event ids. It is
  only for tests, pipeline development and ML training until real data exists.
- `ml/export_dataset.py` exports stored events for a host/time range to a parquet file
  plus `metadata.json` (counts, time range, hosts, sha256) and registers the artifact
  in `data/registry.json`.
- `scripts/update_history_registry.py` renders the Data/Model registry tables in
  HISTORY.md from `data/registry.json`, between the `REGISTRY:START/END` markers.
- Root-run scripts (`scripts/run_agent_root.sh`, `scripts/coverage_experiment.py`)
  chown files/dirs they create back to `SUDO_UID:SUDO_GID`; the coverage experiment
  has argparse (`--help`, `--out-dir`) and does not run when only `--help` is passed.

**How to run.**

```bash
python scripts/benign_activity.py --profile developer --duration 3600
python scripts/benign_activity.py --profile office-user --dry-run --duration 5
python -m ml.export_dataset --host "$(hostname)" --since 2026-01-01T00:00:00Z --id demo
python scripts/update_history_registry.py
sudo -E "$(command -v python)" scripts/coverage_experiment.py --help
```

**How to test.**

```bash
pytest -q tests/test_simulator.py tests/test_benign_activity.py tests/test_export_registry.py
```

**How to read the output.** `data/benign_runs.jsonl` has JSON lines with
`event: start|end`, `run_id`, `profile`, timestamps and command counts; the matching
`start`/`end` pair defines a benign time window for evaluation. A dataset folder has
`events.parquet` (one row per event with flattened columns plus `raw_json`) and
`metadata.json`; the registry entry carries the parquet sha256 so artifacts are
traceable without committing data.


## S9: ML layer L4 (Isolation Forest + sequence LSTM)

**What it does.**
- **Model A, Isolation Forest** looks at one `process_exec` at a time and scores how
  unusual it is: rare executable, rare parent->child pair, deep lineage, long or
  high-entropy command line, many arguments, base64-looking token, executable in
  `/tmp`/home vs system dirs, root user, and time of day (sin/cos). Rarity
  statistics come from the benign training split only.
- **Model B, sequence model** is a small LSTM trained to predict the next token in
  a process tree. Tokens are the executable basename, `NET:<port class>`, and
  `FILE:<path class>`. It keeps a window of 32 tokens per `(host, tree root)` and
  scores the mean surprisal (how surprised the model is) of the last few events; an
  unknown token maps to `<unk>` instead of crashing.
- **Calibration** turns raw anomaly values into [0,1] with the empirical CDF of a
  held-out benign validation split: score 0.95 means more anomalous than 95% of
  benign validation events. Higher raw anomaly always gives an equal or higher score.
  Benign events are split 70/15/15 **by process tree** (session), so the same tree
  never appears in both training and validation/test; sessions are shuffled with the
  training seed before splitting, and a login daemon (`sshd`, a stop-set process)
  stays in the same split as the shell it spawned.
- **MLDetector** loads one model under `models_dir` and emits signals with layer
  `ml`, `rule_id=ML-iforest` or `ML-seq`, only when the calibrated score >=
  `ml_signal_min_score` (default 0.995). `config.yaml` lists every active model in
  `ml_models` (the shipped config runs `iforest-synth-v2` and `seq-synth-v2`, each
  as its own detector); the legacy single key `ml_model` still works and is merged
  first. Leave both empty to disable the ML layer. The pipeline runs the detectors
  with every ingest/replay; by default a lone ML signal never raises an incident
  (`ml_can_raise_incident_alone: false`), it only adds risk when another layer
  fires. Metadata records benign alert rates at 0.9/0.99/0.995/0.999 and a
  recommended threshold (lowest with <= 0.5% benign alerts); synthetic training
  prints benign vs attack signal rate per 1000 events at the configured threshold.

**How to run.**

```bash
# train on the synthetic development stream (clearly synthetic).
# Defaults are the v2 recipe: 480 benign + 110 attack sessions, 25 epochs, shuffled tree split.
python -m ml.train --synthetic --model iforest --id iforest-synth-v2 --seed 42
python -m ml.train --synthetic --model seq --id seq-synth-v2 --seed 42 --device auto
# force CPU or CUDA explicitly (auto picks CUDA when available)
python -m ml.train --synthetic --model seq --id seq-synth-v2 --device cpu
# train on an exported real/simulated dataset
python -m ml.train --dataset <dataset-id> --model iforest
# enable models in config.yaml: ml_models: ["iforest-synth-v2", "seq-synth-v2"]
# (legacy single key still works: ml_model: "iforest-synth-v2")
python -m backend.detection.replay --host synthetic-host
```

Training saves `models/<id>/` (gitignored) with `model.joblib` or
`model.pt` + `config.json`, `metadata.json` (data id, features, params, metrics,
sha256, date, and runtime info: `device`, `torch_version`, `torch_cuda_version`,
`cuda_available`), and registers the model in `data/registry.json`; rerun
`python scripts/update_history_registry.py` to refresh the HISTORY registry tables.
Loading verifies the artifact sha256 against the registry file (not only
`metadata.json`), refuses group/world-writable model files, and loads sequence models
with `torch.load(..., weights_only=True)` from a tensor state_dict + JSON config.
Isolation Forest `.joblib` is pickle-based (joblib) and can execute code on load, so
`models_dir` must be a trusted, non-shared location.

**How to test.**

```bash
pytest -q tests/test_ml.py
```

The tests train both models on synthetic data, check metadata/sha256/registry,
verify ECDF monotonicity, reload the saved models and compare scores, exercise
window/tree state, measure scoring latency (printed in ms/event), and run the
pipeline to confirm ML signals are stored.

**How to read the output.** `metadata.json` `metrics` shows the calibrated ROC AUC
(if both labels are present), attack recall/precision at the threshold, benign
alert rate on the held-out split, and scoring latency; `params` records training
hyperparameters and split sizes. In `GET /signals?layer=ml` each ML signal carries
the calibrated score and the evidence event ids (`ML-seq` includes the recent
window tokens' events).

## S10: Policy, responder and heartbeat

**What it does.**
- **Policy** reads each open incident and decides `log`, `alert` or `respond`.
  Low risk (< 0.4) is only logged; 0.4–0.75 is an alert; >= 0.75 responds only if at
  least two detection layers agree or a chain fired. When responding, it proposes:
  kill the top-scoring signal's process, quarantine its executable if it sits in a
  tmp-style directory and has a recorded sha256, and isolate the host only for an
  extreme incident (risk >= 0.95 and at least 3 signals).
- **Allowlist** (`rules/allowlist.yml`) suppresses responses for listed executable
  globs, users, or rule ids (an incident is rule-allowlisted only when every fired
  rule is listed).
- **Approval mode** (`response_mode: approval`, default) parks actions as
  `pending_approval` until someone calls `POST /responses/{id}/approve`; `auto` queues
  them immediately. An agent polls `GET /commands?host=...`, executes each action with
  guards, and posts the outcome to `POST /responses/{id}/result`. Every action stays in
  the `responses` table as the response log.
- **Responder safety:** DRY-RUN is the default; `--enforce` is required for real
  actions. Kill requires the expected `exe` from the process row, verifies both
  `/proc/<pid>/stat` start time and `/proc/<pid>/exe` match (PIDs are reused and
  paths can be swapped), and refuses pid 1, the agent itself or its ancestors, and
  kernel threads. Quarantine refuses any symlink component in the original path,
  resolves strictly and requires the result inside `tmp_dirs`, hashes/moves with
  `O_NOFOLLOW`, verifies sha256, then `chmod 000` and writes `quarantine_log.jsonl`
  with original path, sha256 and time. Isolate prints the exact nftables commands in
  dry-run, and real isolation additionally needs `--i-understand`. The nft table allows loopback
  and the backend IP only and auto-reverts after 10 minutes by default.
- **Heartbeat:** the agent posts event rate, spool size and sensor stats every 30 s;
  the backend stores `last_seen` per host for the dashboard's System health page.
- `scripts/demo_s10.py` runs the whole approval + dry-run response flow on a throwaway
  database without touching the host.

**How to run.**

```bash
# run the backend (needs EDR_API_KEY)
export EDR_API_KEY=change-me
python -m uvicorn backend.api.main:app --reload
# respond to incidents in DRY-RUN (default), polling every 5 s
python -m agent.responder --loop
# real kill/quarantine (isolate still refused until --i-understand)
python -m agent.responder --loop --enforce
# real kill/quarantine + isolate
python -m agent.responder --loop --enforce --i-understand
# send events and heartbeats from the sensor runner
python -m agent.run_sensors --send --heartbeat --duration 60
# or standalone heartbeat
python -m agent.heartbeat --once
# demo
python scripts/demo_s10.py
```

**How to test.**

```bash
pytest -q tests/test_policy.py tests/test_responder.py tests/test_heartbeat.py
```

The tests mock `/proc` (start-time + exe match, PID reuse mismatch, pid 1/self/
ancestor/kernel-thread refusals, missing process), parent-directory symlink escape
and path traversal for quarantine,
mock nftables (apply, failure, auto-revert) and use `httpx.MockTransport` for the
agent HTTP client; they also cover allowlist matching, approval, command dispatch,
response log updates, heartbeat storage and the safety guards.

**How to read the output.** `GET /responses` lists action status
(`suppressed|pending_approval|queued|dispatched|dry_run|completed|failed`), reason and
result. A `dry_run` result records the simulated action but does not change the
incident state; `GET /incidents/{id}` reports `would_have_contained` (count of
dry-run actions) and `simulated_actions`. Only a `completed` (real `--enforce`)
result marks the incident `contained`. `GET /responses/pending` is the approval
queue. Dry-run isolate output contains the exact `nft -f -` heredoc and
`nft delete table inet edr_isolate` commands. `GET /heartbeats` shows each host's
`last_seen`, `event_rate`, `spool_size` and `sensor_stats`.

## S11: Dashboard (Streamlit)

**What it does.**
- `dashboard/app.py` is a Streamlit app whose sidebar switches between six pages:
  - **Overview**: events per minute (from stored events), total hosts, last heartbeat,
    open incidents, host counts and a heartbeat snapshot.
  - **Incidents**: filterable incident table; selecting one shows a signal timeline
    (chart + table), ATT&CK techniques, process-tree graph, and the response actions
    for that incident with an **Approve** button for `pending_approval` actions.
  - **Process explorer**: search by host/pid/process_key/exe/cmdline/user, view process
    details, lineage and the process tree.
  - **Detection coverage**: ATT&CK technique × detection layer heatmap plus a per-rule
    signal count table.
  - **ML view**: histogram of stored ML signal scores with a threshold line, summary
    metrics and the signal table.
  - **System health**: backend `/health`, each host's heartbeat age/healthy flag,
    event rate, spool size and sensor stats JSON.
- Every page uses `dashboard/client.py` (`APIClient`), which sends `X-API-Key` from
  `EDR_API_KEY` and talks only to the backend HTTP API. The base URL comes from
  `EDR_BACKEND_URL` (default `http://127.0.0.1:8000`).
- Process-tree plots use `networkx` for a deterministic layout and `plotly` for
  rendering; charts are also plotly so they are interactive in Streamlit.

**How to run.**

```bash
export EDR_API_KEY=change-me
export EDR_BACKEND_URL=http://127.0.0.1:8000   # optional
python -m streamlit run dashboard/app.py
# open http://localhost:8501
```

**How to test.**

```bash
pytest -q tests/test_dashboard.py
```

The smoke tests import every page (and the app), call every `APIClient` method against
a mocked HTTP transport checking the API key/headers/paths, and check pure helpers:
event-per-minute buckets, signal timeline ordering, tree edges/graph figure, process
search, coverage matrix/heatmap, ML score summary/histogram, and heartbeat age/staleness.

**How to read the output.** Start the backend and agent first so `/events`,
`/incidents`, `/signals` and `/heartbeats` have data. The sidebar page radio switches
views; the Approve button posts the approval to `/responses/{id}/approve` and the next
agent poll receives the queued command. The ML threshold line uses `EDR_ML_THRESHOLD`
(default 0.995).

## S12: Evaluation harness and results

**What it does.** `eval/run.py` runs the real detection pipeline on clearly labeled
synthetic streams and writes reproducible artifacts plus a generated report:

1. **Per-scenario detection + ablation.** Every simulated attack scenario (`A01`-`A11`)
   is replayed alone through each layer combination (`rules`, `chains`, `ml`,
   `rules+chains`, `ioc+rules+chains`, `ioc+rules+chains+ml`) using fresh detectors and
   a throwaway SQLite database. For each scenario it records sessions/sessions detected,
   which rules/layers fired, signals, incidents and the median time-to-detect (first
   signal time minus session start).
2. **Benign false positives.** Benign-only streams are run through the same combinations;
   any signal or incident there is a false positive, reported per hour.
3. **ML precision/recall by threshold.** Both models score a mixed stream with the
   detector threshold lowered to `0.0`; precision, recall, ROC AUC and benign alert rate
   are computed for thresholds `0.5, 0.9, 0.95, 0.99, 0.995, 0.997, 0.999`, plus ROC and
   precision-recall curves.
4. **Backend overhead.** Wall time, CPU time and RSS change (`psutil.Process`) of
   `run_detection` over a mixed stream per layer combination, after a warm-up run.

**How to run.**

```bash
# full run: writes docs/results/{metrics.json,*.csv,figures/*.png} and docs/RESULTS.md
python -m eval.run
# faster, smaller streams (used by tests/demos)
python -m eval.run --quick
```

**How to read the output.** `docs/RESULTS.md` is generated from
`docs/results/metrics.json` — no number is typed by hand. `docs/results/*.csv` hold the
raw tables (`per_scenario.csv`, `ablation.csv`, `benign_fp.csv`, `ml_thresholds.csv`,
`ml_curves.csv`, `overhead.csv`) and `docs/results/figures/` the PNG charts. The
per-scenario table answers "did we catch each attack, by which layer, and how fast";
the ablation answers "what does each layer add"; the benign table answers "how many
false positives per hour"; the ML tables show the precision/recall trade-off that
motivates `ml_signal_min_score: 0.995` and advisory-only ML. Remember all data is
synthetic and ML alone never raises an incident (`ml_can_raise_incident_alone: false`).

**How to test.**

```bash
pytest -q tests/test_eval.py
```

## S12b: Attack simulation package (`attacks/`)

**What it does.** `attacks/scenarios.py` defines safe shell simulations for the 11 attack scenarios `A01`–`A11` (same ids as the simulator) with their MITRE ATT&CK techniques and the rule/chain ids the lab should trigger. `attacks/run.py` executes one scenario:

- every command runs with `HOME` inside a per-run sandbox folder (default under `/tmp/edr_sandbox`) and `cwd` = that folder; the folder is removed afterwards unless `--keep`;
- `--lab-ip` is validated and must be loopback or RFC1918 (`10/8`, `172.16/12`, `192.168/16`, `fc00::/7`); anything else is refused before any command runs;
- start and end records (`run_id`, scenario, techniques, expected detections, commands, exit codes, `cleaned_up`) are appended to `data/attack_runs.jsonl` (config key `attack_log_path`);
- A02 temporarily adds one line to the invoking user's crontab and restores (or removes) it in its cleanup steps; A03/A09 use the sandbox `HOME`; A04/A10 start sandbox HTTP + callback listeners on `--lab-ip`;
- real execution runs only on Linux with bash (refused on other platforms); `--dry-run` prints the exact command plan without touching disk or the log and works everywhere.

**How to run.**

```bash
python -m attacks.run --list                      # 11 scenarios, techniques, expected detections
python -m attacks.run --scenario A04 --dry-run    # print the commands, run nothing (works on Windows)
python -m attacks.run --scenario A06              # run on the Ubuntu victim VM
python -m attacks.run --scenario A04 --lab-ip 192.168.150.100 --keep
python -m attacks.run --scenario A10 --timeout 240 # A10 sleeps 30 s + 60 s between steps
```

**How to read the output.** Each step prints `[exit code] $ command` plus short stdout/stderr. Exit code 0 is success; A02/A11 steps that need optional tools (`crontab`, `gcc`, `gdb`, `nc`, `iptables`, `useradd`) may be nonzero without stopping the run. The log has one `start` and one `end` JSON line per run, both with the same `run_id`. `--list` shows the expected detections (`Rxxx` rules, `Cxxx` chains).

**How to test.**

```bash
pytest -q tests/test_attacks.py
```

Dry-run, IP validation, scenario definitions, logging and cleanup are tested on any platform; the real bash execution test is skipped outside Linux.

## W2: End-to-end demo (backend + ML models + responder + dashboard)

**What it does.** `scripts/demo_e2e.py` runs the whole stack for real, with no mocks:

1. checks that the ML models listed in `config.yaml` (`ml_models`) exist under `models/`
   and prints their metadata (sha256, ROC AUC, recall, benign alert rate, threshold);
2. starts the FastAPI backend (`uvicorn backend.api.main:app`) on a free local port with a
   throwaway SQLite database (`EDR_DB_PATH`);
3. generates a clearly **SYNTHETIC** labeled stream with `eval.simulator` (20 benign
   sessions + one session per attack scenario A01-A11);
4. sends the events to `POST /ingest` (batches of 500) and waits for the background
   detection pipeline (IOC + rules + chains + both ML models);
5. prints stats, signals by layer and by rule, and incidents with risk/state/techniques;
6. approves every pending response (`POST /responses/{id}/approve`, `response_mode:
   approval`), runs the real `agent.responder` CLI once in **DRY-RUN** mode (never
   `--enforce`) and prints the `"would have contained"` summary;
7. renders all six Streamlit dashboard pages against the live backend with Streamlit's
   `AppTest` (no browser needed).

**How to run.**

```bash
python scripts/demo_e2e.py              # full walkthrough (~30 s), cleans up its temp DB
python scripts/demo_e2e.py --keep       # keep the temp DB folder and print its path
python scripts/demo_e2e.py --serve 300  # keep the backend up 5 min so you can open the dashboard
python scripts/demo_e2e.py --seed 7 --benign-sessions 40 --attack-sessions 22
python scripts/demo_e2e.py --skip-dashboard-check
```

While `--serve` is running, open the dashboard in a second terminal with the
`EDR_API_KEY` and `EDR_BACKEND_URL` lines the script prints:

```bash
# PowerShell
$env:EDR_API_KEY="<printed key>"; $env:EDR_BACKEND_URL="<printed url>"; python -m streamlit run dashboard/app.py
# bash
EDR_API_KEY=<printed key> EDR_BACKEND_URL=<printed url> python -m streamlit run dashboard/app.py
```

**How to read the output.** The step log shows the real HTTP round trips: ingest
`accepted/duplicates/rejected`, signals per layer (`rule`, `chain`, `ml`) and per rule id,
incidents by state, then the responder subprocess output. `isolate_host` dry-run prints the
planned nftables rules and counts as a dry-run action; `kill_process` checks `/proc/<pid>`
and refuses synthetic pids that are not running (expected, and safe). The final
`=== DEMO SUMMARY ===` block repeats the key numbers. Nothing is ever killed, quarantined
or isolated: the responder runs without `--enforce`.

**How to test.**

```bash
pytest -q tests/test_demo_e2e.py
```

The test starts a real backend subprocess, runs the demo on a small stream and asserts that
signals come from rules, chains and ML, that every approved response is handled only as
dry-run/failed (never `completed`), that the dry-run summary is consistent, that all six
dashboard pages render, and that the temp DB folder is cleaned up.

## E1: CUDA environment and GPU training

**What it does.** The default torch wheel in `requirements.txt` is a CUDA 12.6
build (`torch==2.14.1+cu126`) for cp313 linux x86_64. The sequence LSTM trains and
scores on CUDA automatically when `torch.cuda.is_available()` is true; Isolation
Forest remains scikit-learn on CPU. Machines without an NVIDIA GPU install the CPU
fallback `requirements-cpu.txt` (same pins, CPU-only torch wheel). `--device
auto|cpu|cuda` on `python -m ml.train` overrides the choice; `cuda` fails with a
clear message if no CUDA device is usable.

**How to run.**

```bash
pip install -r requirements.txt        # CUDA wheel (cu126)
# or, on a CPU-only machine:
pip install -r requirements-cpu.txt    # CPU wheel, identical other pins
python -c 'import torch; print(torch.__version__, torch.version.cuda, torch.cuda.is_available())'
python scripts/benchmark_seq.py --epochs 2 --sessions 8
```

**How to test.**

```bash
pytest tests/test_ml.py
```

`@pytest.mark.gpu` tests run only when CUDA is available and are skipped otherwise;
the CPU benchmark test always runs.

**How to read the output.** `benchmark_seq.py` prints a markdown table: one row per
device with wall time for training+scoring, peak GPU allocated memory from
`torch.cuda.max_memory_allocated()` (n/a on CPU), number of training windows and
scored positions. The host driver must support the wheel's CUDA runtime; this dev
machine (driver 555 / CUDA 12.5) uses cu126 via minor-version compatibility. There
is no torch 2.16.0 cp313 wheel on any CUDA 12.x index (only CUDA 13.x, requiring a
newer driver), so the newest usable CUDA 12.x torch was chosen.


## L1: Lab tooling

**What it does.** A KVM/libvirt lab on the Parrot host for real benign baseline
collection: the host runs the backend, dashboard and ML; an Ubuntu Server 22.04 VM
`victim-01` runs the agent; a Kali VM `attacker-01` joins later. The full topology
and Mermaid diagram are in `docs/lab.md`. Two libvirt networks are used: `default`
(NAT, internet) only for installs/updates, and a new isolated network `edr-lab`
(no forwarding, bridge `virbr-edr`, `192.168.150.0/24`, host `192.168.150.1`, DHCP
`.100-.199`) for **all** EDR traffic. The backend binds only to `192.168.150.1:8000`;
all host tools and the dashboard set `EDR_BACKEND_URL=http://192.168.150.1:8000`.

### L1.1 Host network setup

`lab/libvirt/edr-lab-net.xml` defines `edr-lab` with no `<forward>` element and
DHCP range `.100-.199`. `lab/host_setup.sh` (run with `sudo`) is idempotent: it
defines the network only if missing, starts it if inactive, sets autostart, and
prints `virsh net-list --all` / `virsh net-info edr-lab` for verification. It
installs nothing else.

```bash
sudo lab/host_setup.sh
virsh net-list --all                 # edr-lab: active, autostart, persistent
ip -4 addr show dev virbr-edr        # 192.168.150.1/24
```

**How to read the output.** `Active: yes`, `Autostart: yes`, `Persistent: yes` and
the `192.168.150.1` address on `virbr-edr` mean the isolated lab network is ready.
If the script says the network is already defined it keeps the existing definition.

### L1.2 Agent bundle

`requirements-agent.txt` pins only what the victim needs to run the agent,
responder and heartbeat: `pydantic`, `pyyaml`, `httpx`, `psutil` (no torch,
FastAPI or Streamlit). `lab/build_bundle.sh` builds
`dist/edr-agent-bundle.tar.gz` plus `dist/edr-agent-bundle.tar.gz.sha256` (both
gitignored) containing `agent/`, the victim `config.yaml` template
(`lab/config.victim.yaml`), `rules/`, the audit rule scripts and syscall rules,
`scripts/benign_activity.py`, the lab scripts/systemd units, `requirements-agent.txt`
and an internal `SHA256SUMS` file.

```bash
lab/build_bundle.sh
cat dist/edr-agent-bundle.tar.gz.sha256
tar -tzf dist/edr-agent-bundle.tar.gz | head
```

**How to test.** `tests/test_lab_tooling.py` builds the bundle, checks the sidecar
sha256 and `SHA256SUMS`, then creates a clean venv under `/tmp`, installs only
`requirements-agent.txt` and imports `agent.run_sensors`, `agent.responder`,
`agent.heartbeat` and the auditd sensor, asserting that `fastapi`, `torch` and
`streamlit` are not installed.

```bash
pytest -q tests/test_lab_tooling.py -k bundle
```

### L1.3 Victim provisioning

`lab/provision_victim.sh` runs **inside the Ubuntu Server 22.04 VM as root** and is
idempotent. It first verifies the bundle sidecar sha256 (before changing anything),
then installs the required apt packages (`auditd`, `audispd-plugins`,
`python3-venv`, `python3-pip`, `nginx`, `git`, `curl`, `tar`, `gzip`,
`build-essential`, `jq`), sets hostname `victim-01`, creates `edruser` (normal
benign generator user) and `opsuser` (admin-style with sudo), unpacks the bundle to
`/opt/mini-edr` (checking internal `SHA256SUMS`), creates the venv from
`requirements-agent.txt`, writes `/etc/mini-edr/agent.env` mode `0600 root:root`
from env vars or prompts (`EDR_API_KEY` must be >= 32 hex chars, `EDR_BACKEND_URL`
defaults to `http://192.168.150.1:8000`), updates `config.yaml`'s `backend_url`,
generates and installs the audit exec/file rules, installs the systemd units, and
enables/starts `edr-agent` while leaving `edr-responder` disabled in DRY-RUN mode.
It ends with a status summary.

```bash
export EDR_API_KEY="$YOUR_KEY"
export EDR_BACKEND_URL="http://192.168.150.1:8000"
sudo --preserve-env=EDR_API_KEY,EDR_BACKEND_URL \
    bash /tmp/provision_victim.sh --bundle /tmp/edr-agent-bundle.tar.gz
# or run without env vars in an interactive SSH session to be prompted
```

**How to read the output.** `bundle sha256 verified` is followed by the summary:
`edr-agent: active=active enabled=enabled`, `edr-responder: active=inactive
enabled=disabled` (safety default), audit rules loaded count, `agent venv: imports OK`
and the `agent.env` permissions `600 root:root` (the API key is never printed).

### L1.4 systemd units and benign profile control

`lab/systemd/edr-agent.service` runs as root from `/opt/mini-edr` with
`EnvironmentFile=/etc/mini-edr/agent.env`, the auditd process source,
`--send --heartbeat --duration 0`, and `Restart=always`.
`lab/systemd/edr-responder.service` runs `agent.responder --loop` **without**
`--enforce` (DRY-RUN default) and is installed disabled by default; enable it
manually only when you want response polls. `lab/systemd/edr-benign@.service` is a
template: `edr-benign@<profile>.service` invokes `lab/benign_run_as.sh %i`, which
runs `scripts/benign_activity.py` as `edruser` for `office-user`/`developer` and as
`opsuser` for `admin`, with a per-profile stop file
`/opt/mini-edr/data/benign-<profile>.stop` and `Restart=on-failure`. It does not get
the API key.

`lab/benign_ctl.sh start|stop|status` controls all three profiles: `start` clears
stop files and starts the units, `stop` writes stop files, waits up to 25 s for a
clean exit (so the generator logs its end record), then stops any remaining unit,
and `status` prints active/enabled plus stop-file state.

```bash
sudo /opt/mini-edr/lab/benign_ctl.sh start
sudo /opt/mini-edr/lab/benign_ctl.sh status
sudo /opt/mini-edr/lab/benign_ctl.sh stop
```

**How to test.** `pytest -q tests/test_lab_tooling.py -k "systemd or benign_ctl"`
checks unit contracts, shell syntax and exercises `benign_ctl.sh` start/stop/status
with a fake `systemctl` and temporary data dir.

### L1.5 Host backend launcher and healthcheck

`lab/backend_run.sh` requires `EDR_API_KEY` (or `EDR_API_KEY_FILE`, >= 32 hex
chars), refuses to start without it, and launches uvicorn bound **only** to
`192.168.150.1:8000` (override with `EDR_BACKEND_HOST` / `EDR_BACKEND_PORT`) inside
`systemd-inhibit --what=idle:sleep:handle-lid-switch` so the laptop cannot suspend
during collection. Output appends to `data/logs/backend.log`.

```bash
export EDR_API_KEY=...                      # or EDR_API_KEY_FILE=/path/to/key
lab/backend_run.sh                          # foreground; logs to data/logs/backend.log
tail -f data/logs/backend.log
```

`lab/healthcheck.sh` runs on the host and prints `OK:`/`FAIL:` lines for: backend
`/health`; last heartbeat age of `victim-01`; events/min over the last 5 minutes;
heartbeat-reported spool size; and free disk space on `data/`. Any failure makes
the script exit non-zero and repeats a clear `healthcheck FAILED` summary.

```bash
export EDR_API_KEY=...
export EDR_BACKEND_URL=http://192.168.150.1:8000
lab/healthcheck.sh
# tunables: EDR_HEALTH_HOST, EDR_HEARTBEAT_MAX_AGE_SECONDS (120),
# EDR_MIN_EVENTS_PER_MIN (1), EDR_MAX_SPOOL_BYTES (5 MiB),
# EDR_MIN_DISK_FREE_MB (1024), EDR_DISK_PATH
```

**How to test.** `tests/test_lab_tooling.py` checks the scripts' syntax and key
guards (`bash -n`, `--help`, missing/weak key), and runs `healthcheck.sh` against a
local stub HTTP backend for both a healthy pass and a failure case (stale heartbeat,
no events, oversized spool).

### L1.6 Baseline quality report

`python -m ml.dataset_report` reads the stored SQLite database (read-only helpers),
builds a Markdown report for one host and window, and tells you whether a benign
baseline is clean enough to train on. Heartbeats are now appended to a
`heartbeat_history` table (the existing `/heartbeats` API still shows the latest row
per host) so real collection gaps can be found.

```bash
python -m ml.dataset_report --host victim-01 \
    --since 2026-12-28T09:00:00.000Z --until 2026-12-29T09:00:00.000Z \
    --out data/reports/l1-baseline-01.md
# optional: --db path/to/edr.db  --benign-log path/to/benign_runs.jsonl
```

The report contains: duration; events per type per hour with a Unicode text
sparkline; unique exe count and top 30 exes; distinct `(parent_exe, exe)` pairs with
a per-hour discovery curve; heartbeat gaps longer than 2 minutes (including edges
of the window); truncated and unknown-parent rates (`parent_exe` missing, or a
psutil event with `ppid == 1`); rule/chain/IOC signals that fired during benign
activity windows from `benign_runs.jsonl`, grouped by rule id with hit counts and up
to 3 sample cmdlines (falls back to the whole window with a note if no benign log
exists); and a verdict. The verdict is **NEEDS ATTENTION** if any warning applies:
window shorter than 6 hours, a new `(parent_exe, exe)` pair first seen in the last
2 hours, or any rule id firing more than 20 times in benign time.

**How to test.** `pytest -q tests/test_dataset_report.py tests/test_heartbeat.py`
covers the helpers, backlog/benign window parsing, heartbeat history, and builds
the report from deterministic simulator events with synthetic benign windows,
heartbeats, signals and one truncated/unknown-parent event. The CLI test runs the
module end to end.

### L1.7 Lab runbook

`lab/RUNBOOK.md` is the copy-paste step-by-step procedure tying L1.1–L1.6
together: host setup (`host_setup.sh`, venv, private API key file), creating
`victim-01` in virt-manager (2 vCPU / 3 GB RAM / 25 GB disk, default + `edr-lab`
NICs, OpenSSH server), `clean-base` and `provisioned` snapshots, building the
bundle and copying it over the default NAT network, provisioning, starting the
backend under `systemd-inhibit`, healthcheck, running all benign profiles, a
24-hour collection plan (bounded hourly healthcheck loop and checkpoint table),
graceful stop, fetching `benign_runs.jsonl`, dataset export + quality report,
GPU training commands (`--device cuda`), snapshot reset, and a symptom/cause/fix
troubleshooting table.

**How to test.** `pytest -q tests/test_lab_tooling.py -k runbook` checks that
`RUNBOOK.md` contains every required step and command and has balanced code
fences. All shell scripts in `lab/` are checked with `bash -n` (shellcheck is
not installed on the dev host).

## Test hygiene

`pyproject.toml` sets pytest `addopts = "-ra"` so a normal `pytest` run ends with a
short summary of skipped/failed tests (no duplicate `-q`). Sensors that hold OS
resources expose `close()` (e.g. `AuditdProcessSensor` closes its audit log handle and
supports `with`), and every SQLite connection is closed explicitly or through the
`connect_db` context manager. Run `pytest -W error::ResourceWarning` to verify the
suite leaks no file handles or database connections.

Formatting is left untouched: ruff runs a minimal rule set (`E4`, `E7`, `E9`, `F`;
target py311, notebooks excluded) configured under `[tool.ruff]` in `pyproject.toml`.
Check the code with `ruff check .` (pinned in `requirements.txt`).
