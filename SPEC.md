# SPEC: mini-edr

## 1. Goal
A Linux mini EDR: an agent collects endpoint telemetry, a backend detects threats in layers
(IOC, rules, behavior chains, ML), a correlation engine merges signals into incidents,
and a policy decides log / alert / respond. Built for the Advanced Network Architecture project.

## 2. Environment
- Dev: Parrot OS (Debian-based), Python 3.11+. Target victim (later): Ubuntu Server 22.04 VM.
- Backend + dashboard + ML run on the dev host. Agent runs on the monitored host.
- Transport: HTTP/JSON. Storage: SQLite (Postgres only if needed later).
- Config in config.yaml, never hard-coded.
- Tests: pytest with `addopts = "-ra"` (prints summary); `pytest -W
  error::ResourceWarning` must stay warning-free (sensors close file handles,
  SQLite connections close explicitly/through `connect_db`). Lint: `ruff check .`
  with a minimal rule set (`E4`, `E7`, `E9`, `F`, target py311, notebooks excluded).

## 3. Data flow
sensors -> normalizer -> Event -> sender -> backend /ingest -> storage -> enrichment
-> detection layers (each emits Signals) -> correlation (emits Incidents) -> policy -> response
-> dashboard

## 4. Event schema (schema_version "1.3"). DO NOT CHANGE WITHOUT ASKING.
Schema 1.1 (M3): added optional `source` and `process.start_time_approx`.
Schema 1.2 (M4/S4): added optional `process.preexisting` (default false) and
`process.exe_sha256` (optional sha256 of the executable).
Schema 1.3 (F1.5): added optional `process.truncated` (default false). The agent
normalizer truncates `cmdline`/`exe` (also parent exe/cmdline) and `file.path` to
8192 chars and sets `process.truncated=true` when a process string was truncated.
The backend still accepts "1.0"/"1.1"/"1.2" events (missing fields take defaults).
Ingest rejects any event with a string field longer than 16384 chars.
Common fields on every event:
  schema_version: "1.3"            # "1.0"/"1.1"/"1.2" still accepted on ingest
  event_id: uuid4 string
  host: string
  ts: ISO-8601 UTC with milliseconds
  type: "process_exec" | "net_connect" | "file_change" | "auth"
  source: "psutil" | "auditd" | null   # which sensor produced the event (optional)
Exactly one of these objects is filled, matching type:
  process: {pid, ppid, start_time, start_time_approx, exe, cmdline, user, uid,
            parent_exe, parent_cmdline, preexisting, exe_sha256, truncated}
           # start_time_approx (default false): true when start_time is the exec
           # timestamp because /proc/<pid> was gone before auditd's event was read
  net:     {pid, process_start_time, src_ip, src_port, dst_ip, dst_port, proto, direction}
  file:    {pid, path, op}        # op: create | modify | delete | rename
  auth:    {user, method, success, src_ip}
Process identity: PIDs are reused, so a process is identified by
  process_key = "{host}:{pid}:{start_time}"

## 5. Signal contract (every detection layer returns this)
  signal_id, layer ("ioc"|"rule"|"chain"|"ml"), host, ts, process_key,
  score (0.0-1.0), technique_id (MITRE ATT&CK id or null), reason (human sentence),
  evidence_event_ids (list), rule_id (optional detection rule/chain/IOC id, added S6)

## 6. Incident contract (correlation output)
  incident_id, host, first_ts, last_ts, process_keys, signals (list),
  risk_score (0.0-1.0), techniques (list), summary (human sentence)

## 7. Response contract
  Actions: log, alert, kill_process, quarantine_file, isolate_host.
  DRY-RUN is the default. Real actions require an explicit --enforce flag.
  Every action is written to a response log with reason, incident_id, and result.

## 8. Detection layers
  L1 IOC: known bad IPs/domains/hashes from a local list.
  L2 Rules: Sigma-style YAML in rules/ (e.g. web server spawning a shell).
  L3 Chains: ordered behaviors on one process tree (download -> chmod +x -> exec -> connect).
  L4 ML: unsupervised anomaly detection (Isolation Forest, then a sequence model).
  Correlation: groups signals by process tree and host, raises one incident, suppresses lone weak signals.

## 9. Milestones
  M0 scaffold | M1 schema + sensors | M2 sender + backend ingest + storage | M3 auditd exec sensor
  M4 enrichment (process tree) | M5 IOC + rules | M6 benign activity generator + baseline data
  M7 ML layers | M8 chains + correlation | M9 policy + responder | M10 dashboard
  M11 attacks + evaluation + ablation | M12 stretch: adversarial test, Falco comparison, eBPF

## 10. Non-goals
  No Kafka/Elasticsearch. No kernel modules. No Windows agent until stretch.

## 11. Enrichment contract (M4/S4)
Backend `processes` table (one row per process_key; rebuildable from events):
  process_key, host, pid, ppid, start_time, start_time_approx, exe, cmdline, user,
  exe_sha256, preexisting, source, first_seen_ts, last_seen_ts, exec_count

Parent resolution is done at query time: parent = same host, pid == child.ppid,
largest start_time <= child.start_time + 0.5s; unknown if none (psutil ppid==1 is
unknown). Cycle guard and depth cap 12.

`enrich_event(event) -> EnrichedEvent`:
  event, process (row or null), ancestors (root first, excluding process),
  lineage (e.g. "systemd(1) > sshd(812) > bash(2201)"), parent_known (bool),
  depth (number of ancestors).

`resolve_process(host, pid, ts)` resolves events without a process_key (file_change,
unmatched net) to the process row with that pid whose start_time <= ts (+0.5s).

## 12. File telemetry (S5)auditd rules generated from config `file_watch` watch paths with `-p wa -k edr_file`
(script `scripts/audit/generate_file_rules.py` -> `scripts/audit/98-edr-files.rules`).
The audit parser turns SYSCALL+PATH groups with key `edr_file` into `file_change`
events (source `auditd`): CREATE->create, DELETE->delete, NORMAL->modify, and a
group containing both DELETE and CREATE (rename) becomes one `rename` event on the
destination path. PARENT paths and failed syscalls are skipped. Process resolution
uses `resolve_process(host, pid, ts)` during enrichment.

Root-run helpers (`scripts/run_agent_root.sh`, `scripts/coverage_experiment.py`)
recursively chown files/dirs they create back to `SUDO_UID:SUDO_GID` so the invoking
user can read them; `coverage_experiment.py` uses argparse (`--help` prints options
without running the experiment, `--out-dir` selects the output directory).

## 13. Detection pipeline (S6)
- Detectors implement `Detector.evaluate(enriched_event) -> list[Signal]`.
- L1 IOC: `rules/ioc/{ips.txt,domains.txt,sha256.txt}` (one IOC per line, `#`
  comments). Matches `net.dst_ip`, `process.exe_sha256` (also via enriched process),
  and domains in `process.cmdline`; score 0.95.
- L2 rules: YAML in `rules/rules/*.yml` (`id`, `title`, `technique`, `score`,
  `match`, optional `not`). Predicate fields: type, exe, parent_exe, cmdline_regex,
  user, lineage_contains, dst_port, dst_ip_public, path, op. AND across fields, OR
  inside a list, globs on string path-like fields. `cmdline_regex` is evaluated on
  at most the first 4096 chars of cmdline; `rules_lint` rejects nested quantifiers
  and obviously overlapping alternations (catastrophic-backtracking guards).
- Signals are stored in `signals` (idempotent, deterministic signal_id).
  Ingest runs the pipeline in a FastAPI background task after storing newly inserted
  events; `python -m backend.detection.replay` runs it offline over stored events.
- `GET /signals` lists stored signals (filters: layer, rule_id, host, process_key,
  incident_id, since, until, limit).

## 14. Chains and correlation (S7)
- Chains: YAML in `rules/chains/*.yml` with `id`, `title`, `technique`, `score`,
  `window_seconds`, `steps` (ordered predicates in the same rule format). Steps must
  match in order within the window and in the same process tree.
- Same tree: processes sharing an ancestor below the configurable `tree_stop_set`
  (default systemd, init, sshd, login, gdm*, lightdm, sddm, tmux, screen). The tree
  root is the topmost process below the stop-set; state is kept per (host, tree root).
- Correlation groups signals by (host, tree root) in a 5-minute sliding window.
  `risk = noisy_OR(score * layer_weight)` with weights ioc 1.0, chain 1.0, rule 0.9,
  ml 0.6, capped at 1.0. An incident is raised when risk >= 0.7 OR at least 2
  distinct layers fired. A lone ML layer never raises an incident by default
  (`ml_can_raise_incident_alone: false`); when that flag is true a lone ML signal
  with score >= 0.9 raises one (explicit exception to the risk sum). ML still adds
  risk (weight 0.6) alongside any other layer.
  The same incident is extended as signals arrive (never duplicated). States: open,
  contained, closed after 10 idle minutes.
- `incidents` table; `GET /incidents` (filters host, state, limit) and
  `GET /incidents/{id}` (adds `signals`, `techniques`, `lineage`, `tree_root`,
  `summary`).

## 15. Data tooling (S8)
- `scripts/benign_activity.py`: safe profiles office-user/developer/admin, sandbox work
  dir under `/tmp/edr_sandbox`, random timing/sessions/idle, stop-file, logs start/end
  records to `data/benign_runs.jsonl`; curl backend/health and local web target come
  from config (`backend_url`, `benign_web_target`) or `--backend-url`/`--web-target`.
- `eval/simulator.py`: SYNTHETIC seedable labeled streams (benign profiles + attack
  scenarios) as schema Events; deterministic event ids for a given seed.
- `python -m ml.export_dataset --host H --since A --until B --id NAME` writes
  `data/datasets/<NAME>/events.parquet` + `metadata.json` (counts, time range, hosts,
  sha256) and registers the dataset in `data/registry.json`.
- `scripts/update_history_registry.py` regenerates Data/Model registry tables in
  HISTORY.md between `<!-- REGISTRY:START -->` and `<!-- REGISTRY:END -->`.
- `attacks/` (S12b): safe shell simulations of the A01-A11 lab scenarios:
  `python -m attacks.run --scenario <id> [--lab-ip IP] [--sandbox DIR] [--log PATH]
  [--dry-run] [--keep] [--timeout S]` (`--list` shows id, ATT&CK techniques and
  expected rule/chain detections). Commands run with `HOME` inside a per-run sandbox
  under `/tmp/edr_sandbox` (removed after the run unless `--keep`); `--lab-ip` must be
  loopback or RFC1918. Start/end JSON records (`event`, `run_id`, `scenario`,
  `techniques`, `expected_detections`, `exit_codes`, `cleaned_up`) are appended to
  config `attack_log_path` (default `data/attack_runs.jsonl`). Real execution needs
  bash; `--dry-run` prints the plan without touching disk or the log.


## 16. ML layer L4 (S9)
- Model A (Isolation Forest) scores each `process_exec` using 11 fixed features:
  exe rarity, `(parent_exe, exe)` pair rarity, lineage depth, cmdline length, cmdline
  entropy, arg count, base64-like token flag, exe dir class (0 system, 1 home, 2 tmp,
  3 other), is_root, hour-of-day sin/cos. Rarities are learned from the benign
  training split only.
- Model B (DeepLog-style LSTM next-token predictor) tokens per process tree are the
  exe basename, `NET:<port_class>` (exact 22/53/80/443, else high/low) and
  `FILE:<path_class>` (tmp/ssh/cron/systemd/etc_auth/etc/home/other), plus AUTH
  ok/fail. Vocabulary indices 0=`<pad>`, 1=`<unk>`, then tokens by frequency/name.
  Window is 32 tokens; the raw anomaly is the mean surprisal of the last 4 events.
- Calibration maps raw anomaly (higher = more anomalous) to [0,1] with the ECDF of
  held-out benign validation raw scores. The mapping is monotonic non-decreasing.
  Benign data is split 70/15/15 by process tree (session), never splitting a tree
  across train/validation/test; the trees are shuffled with the training seed before
  splitting (a chronological split would put the calibration/test trees at different
  times of day than training because of the `hour_sin`/`hour_cos` features).
  Isolation Forest uses 200 trees and `max_features=0.5` so the non-rarity features do
  not dilute the anomaly score.
- Training: `python -m ml.train --dataset <id> --model iforest|seq` (add `--synthetic`
  for the synthetic development stream). It saves `models/<id>/` (artifact +
  `metadata.json` with data id, features, params, metrics, date, sha256, runtime
  device info, `benign_alert_rates` at 0.9/0.99/0.995/0.999, and
  `recommended_threshold`: lowest threshold with <= 0.5% benign alerts) and registers
  the model in `data/registry.json`. Synthetic training also prints benign vs attack
  signal rate per 1000 events at the configured threshold. Dataset inputs need an
  existing export; labels are used only when present (synthetic).
- Model artifacts: sequence models store a tensor state_dict (`model.pt`, loaded with
  `torch.load(..., weights_only=True)`) plus `config.json`; Isolation Forest uses
  `model.joblib` (joblib/pickle-based, so `models_dir` is a trusted location). Load
  verifies sha256 against the registry file as well as `metadata.json` and refuses
  symlinked or group/world-writable model files.
- `MLDetector` implements `Detector` (layer `ml`) and loads one model under
  `models_dir`. Config `ml_models` is a list of model ids (or absolute paths), each run
  as its own `MLDetector` (`ML-iforest`, `ML-seq`, ...); the legacy single key
  `ml_model` is still accepted and is merged first, deduplicated
  (`agent.config.resolve_ml_models`). Empty `ml_models` and empty `ml_model` disable
  the layer; the shipped `config.yaml` enables `iforest-synth-v2` and `seq-synth-v2`.
  Signals are emitted only when calibrated score >= `ml_signal_min_score` (default
  0.995; old config key `ml_threshold` is accepted as an alias), with `rule_id`
  `ML-iforest` or `ML-seq` and evidence event ids. The sequence model keeps a
  32-token window per `(host, tree_root)`. Correlation uses
  `ml_can_raise_incident_alone` (default false) to decide whether lone ML signals may
  raise an incident.

## 17. Policy, responder and heartbeat (S10)
- Policy (`backend/policy/engine.py`) classifies an incident from its stored risk score
  and signals:
  - `risk < 0.4` -> log
  - `0.4 <= risk < 0.75` -> alert
  - `risk >= 0.75` and (`>= 2` distinct signal layers OR any `chain` signal) -> respond
- Respond-level incidents propose actions:
  - `kill_process`: highest-scoring signal's process (pid + start_time from process_key)
  - `quarantine_file`: that process's exe when it is under `tmp_dirs` and has an
    `exe_sha256`
  - `isolate_host`: only when `risk >= 0.95` and the incident has `>= 3` signals
  Allowlist YAML (`allowlist_file`, default `rules/allowlist.yml`) with `exe_globs`
  (path or basename globs), `users`, `rule_ids`: a matching exe/user or an incident
  whose contributing rule ids are all allowlisted suppresses the response records
  (`status=suppressed`, reason recorded).
- `response_mode` is `approval` (default; action stays `pending_approval` until
  approval) or `auto` (queued immediately). Responses are stored in the `responses`
  table with deterministic id, incident, host, action, target, params, status, reason,
  approver, result/detail and timestamps.
- Endpoints (API-key protected): `GET /responses` (filters host, incident_id, status,
  action, limit), `GET /responses/pending`, `GET /responses/{id}`,
  `POST /responses/{id}/approve` (pending -> queued), `POST /responses/{id}/result`
  (agent result; status inferred when omitted; only a `completed` real result moves
  the incident to `contained`; `dry_run` is recorded as a simulation and leaves the
  incident state unchanged), and `GET /commands?host=` (atomically hands queued
  actions to that host's agent and marks them `dispatched`).
- `GET /incidents/{id}` includes `would_have_contained` (count of dry-run response
  actions for the incident) and `simulated_actions` (action/target/detail list).
- Agent (`agent/responder.py`) polls `GET /commands?host=` and posts results to
  `POST /responses/{id}/result`. Default is DRY-RUN; real actions require `--enforce`.
  Guards: kill verifies `/proc/<pid>/stat` start time matches the process_key start
  time before SIGKILL (PID reuse protection); quarantine requires a regular non-symlink
  file under `tmp_dirs` and matching sha256, then moves it to `quarantine_dir`,
  `chmod 000`, and logs original path, sha256, quarantine path and time; isolate builds
  an `nft` table `edr_isolate` with policy drop and accepts only loopback + the backend
  IP, auto-reverts after `isolation_minutes` (default 10), prints the exact nft
  commands in dry-run, and refuses real isolation without `--i-understand`.
- Heartbeat: agent POSTs `/heartbeat` (host, event_rate, spool_size, sensor_stats) every
  `heartbeat_interval` (default 30 s); backend stores one `heartbeats` row per host
  with `last_seen`, event rate, spool size and sensor stats. `GET /heartbeats` (optional
  `host`) lists them. Every accepted heartbeat is also appended to
  `heartbeat_history(host, ts)` (queried by `list_heartbeat_history`) so baseline
  quality reports can find collection gaps while `GET /heartbeats` stays one row per
  host. `python -m agent.heartbeat --once` also sends one standalone beat;
  `agent.run_sensors --send --heartbeat` includes live sensor stats.
- Response and heartbeat tables are created by `db.init_db`; config keys added:
  `response_mode`, `allowlist_file`, `quarantine_dir`, `state_dir`,
  `isolation_minutes`, `tmp_dirs`, `heartbeat_interval`.

## 18. Dashboard (S11)
- Streamlit app at `dashboard/app.py` (`streamlit run dashboard/app.py`) with pages:
  Overview (events/min, hosts, last heartbeat, open incidents), Incidents (table +
  detail timeline, signals, process-tree graph, ATT&CK techniques, response actions,
  Would-have-contained dry-run count, Approve button), Process explorer (search + lineage + tree), Detection coverage
  (ATT&CK technique x layer heatmap from stored signals), ML view (ML score histogram
  vs threshold), System health (backend health, heartbeat last_seen/age, spool size,
  sensor stats).
- The dashboard reads/writes only through `dashboard/client.py` (`APIClient`), which
  calls the backend HTTP API with `X-API-Key` from the `EDR_API_KEY` environment
  variable and base URL from `EDR_BACKEND_URL` (default `http://127.0.0.1:8000`). It
  never opens SQLite or reads telemetry files. The Approve button calls
  `POST /responses/{id}/approve`. ML view threshold comes from `EDR_ML_THRESHOLD`
  (default 0.995, matching `ml_signal_min_score`).
- Process-tree graphs use a networkx deterministic spring layout rendered with
  plotly; heatmaps/timelines/histograms also use plotly.
- Dependencies pinned: `streamlit==1.69.0`, `plotly==7.3.0`, `networkx==3.7`;
  `pyarrow` pinned to `26.0.1` (streamlit 1.69 requires `pyarrow<27`).
- Tests (`tests/test_dashboard.py`) import every page and app, exercise every
  `APIClient` method through `httpx.MockTransport`, and test the pure helpers for
  timeline/graph/heatmap/histogram/heartbeat rows.
