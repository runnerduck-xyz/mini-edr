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

## 3. Data flow
sensors -> normalizer -> Event -> sender -> backend /ingest -> storage -> enrichment
-> detection layers (each emits Signals) -> correlation (emits Incidents) -> policy -> response
-> dashboard

## 4. Event schema (schema_version "1.2"). DO NOT CHANGE WITHOUT ASKING.
Schema 1.1 (M3): added optional `source` and `process.start_time_approx`.
Schema 1.2 (M4/S4): added optional `process.preexisting` (default false) and
`process.exe_sha256` (optional sha256 of the executable).
The backend still accepts "1.0"/"1.1" events (missing fields take defaults).
Common fields on every event:
  schema_version: "1.2"            # "1.0"/"1.1" still accepted on ingest
  event_id: uuid4 string
  host: string
  ts: ISO-8601 UTC with milliseconds
  type: "process_exec" | "net_connect" | "file_change" | "auth"
  source: "psutil" | "auditd" | null   # which sensor produced the event (optional)
Exactly one of these objects is filled, matching type:
  process: {pid, ppid, start_time, start_time_approx, exe, cmdline, user, uid,
            parent_exe, parent_cmdline, preexisting, exe_sha256}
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

## 13. Detection pipeline (S6)
- Detectors implement `Detector.evaluate(enriched_event) -> list[Signal]`.
- L1 IOC: `rules/ioc/{ips.txt,domains.txt,sha256.txt}` (one IOC per line, `#`
  comments). Matches `net.dst_ip`, `process.exe_sha256` (also via enriched process),
  and domains in `process.cmdline`; score 0.95.
- L2 rules: YAML in `rules/rules/*.yml` (`id`, `title`, `technique`, `score`,
  `match`, optional `not`). Predicate fields: type, exe, parent_exe, cmdline_regex,
  user, lineage_contains, dst_port, dst_ip_public, path, op. AND across fields, OR
  inside a list, globs on string path-like fields.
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
  distinct layers fired; a lone ML layer with all scores < 0.9 never raises one.
  The same incident is extended as signals arrive (never duplicated). States: open,
  contained, closed after 10 idle minutes.
- `incidents` table; `GET /incidents` (filters host, state, limit) and
  `GET /incidents/{id}` (adds `signals`, `techniques`, `lineage`, `tree_root`,
  `summary`).

## 15. Data tooling (S8)
- `scripts/benign_activity.py`: safe profiles office-user/developer/admin, sandbox work
  dir under `/tmp/edr_sandbox`, random timing/sessions/idle, stop-file, logs start/end
  records to `data/benign_runs.jsonl`.
- `eval/simulator.py`: SYNTHETIC seedable labeled streams (benign profiles + attack
  scenarios) as schema Events; deterministic event ids for a given seed.
- `python -m ml.export_dataset --host H --since A --until B --id NAME` writes
  `data/datasets/<NAME>/events.parquet` + `metadata.json` (counts, time range, hosts,
  sha256) and registers the dataset in `data/registry.json`.
- `scripts/update_history_registry.py` regenerates Data/Model registry tables in
  HISTORY.md between `<!-- REGISTRY:START -->` and `<!-- REGISTRY:END -->`.
