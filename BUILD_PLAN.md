SCOPE (overrides everything below): build stages S4-S11 ONLY. S12 (attacks and evaluation) and S13 (notebooks and
docs polish) are OUT OF SCOPE for now: do not build them. Do not create notebooks in S4-S11 (AGENTS.md rule 12 is
suspended until I say otherwise); docs/GUIDE.md sections are still required per stage. After S11 is DONE, write
"BUILD COMPLETE: S4-S11" in HISTORY.md, list every endpoint and every command to run each component under
"How to run everything", and stop.

# BUILD_PLAN.md: autonomous build of mini-edr (stages S4 to S13)

Repo state at start: M0-M3 are done (scaffold, schema 1.1, psutil sensors, sender, FastAPI ingest + SQLite,
auditd execve sensor). HISTORY.md has details.

## Rules for the agent
1. Work through the stages in order. A stage is DONE only when: code is written, `pytest -q` is green,
   a section is added to docs/GUIDE.md (plain words: what it does, how to run it, how to read its output),
   HISTORY.md is updated (status, milestone log, decisions, open issues), and it is committed as `S<n>: <title>`.
2. Never ask questions. If something is ambiguous, pick the simplest option that satisfies the contract and record
   it in HISTORY.md under Decisions.
3. No sudo. No destructive commands. Nothing outside the repo except sandbox dirs under /tmp/edr_sandbox.
   Responders and attack scripts default to dry-run / sandbox.
4. If tests are still red after 3 fix attempts in a stage: stop, record details in HISTORY.md "Open issues",
   write "RESUME AT: S<n>" there, and stop.
5. If your context is getting long: finish the current stage, commit, write "RESUME AT: S<n+1>" in HISTORY.md, stop.
6. Keep every contract in SPEC.md. Where this plan extends a contract, update SPEC.md in the same commit.
7. Code lives in .py modules with tests. data/ and models/ stay gitignored. Pin every new dependency.
8. No real benign/attack data exists yet: ML is built and tested on the synthetic simulator (S8), clearly labeled synthetic.

## S4: Enrichment, inventory, schema 1.2
- Schema 1.2 (backward compatible): process.preexisting (bool), process.exe_sha256 (optional str).
- Agent computes exe_sha256 for process_exec events, cached by (path, mtime_ns, size); skip files >100MB or unreadable.
- Agent startup inventory: in auditd mode emit one snapshot of running processes as process_exec with
  preexisting=true (skip kernel threads: no exe, or ppid == 2).
- Backend `processes` table (process_key PK, host, pid, ppid, start_time, start_time_approx, exe, cmdline, user,
  exe_sha256, preexisting, source, first_seen_ts, last_seen_ts, exec_count), updated at ingest and fully rebuildable
  from events (`python -m backend.enrichment.rebuild`, idempotent).
- Parent resolution happens at QUERY time (so arrival order doesn't matter): parent = row with host + pid == child.ppid
  and the largest start_time <= child.start_time + 0.5s (named constant). Unknown if none. psutil-sourced events
  with ppid == 1 get parent_known=false. Cycle guard, depth cap 12.
- resolve_process(host, pid, ts) for events without a process_key (file_change, unmatched net).
- enrich_event(event) -> EnrichedEvent {event, process, ancestors (root first), lineage string like
  "systemd(1) > sshd(812) > bash(2201)", parent_known, depth}. Add this contract to SPEC.md.
- API: GET /processes, /processes/{process_key}, /processes/{process_key}/lineage, /processes/{process_key}/tree,
  GET /events?enriched=true.
- Tests: pid reuse, out-of-order arrival, same-pid re-exec, pre-existing parent, ppid==1 psutil, rebuild == incremental.

## S5: File telemetry
- scripts/audit/98-edr-files.rules generated from config `file_watch` (defaults: /etc/passwd, /etc/shadow, /etc/sudoers,
  /etc/sudoers.d, /etc/cron.d, /etc/crontab, /etc/cron.daily, /var/spool/cron, /etc/systemd/system, /root/.ssh,
  each existing /home/*/.ssh, /tmp/edr_sandbox; `-p wa`, key edr_file) plus install/remove scripts with the same
  safety rules as the exec ones (I run them with sudo).
- Extend the audit parser: PATH+SYSCALL records with key edr_file -> file_change Events {pid, path, op} with
  op create|modify|delete|rename, source auditd. Resolve process via resolve_process.
- Tests with fixtures.

## S6: Detection layers L1 (IOC) and L2 (rules)
- backend/detection/base.py: Detector interface `evaluate(enriched_event) -> list[Signal]`; Signal per SPEC;
  `signals` table. Detection runs after enrichment at ingest (FastAPI BackgroundTasks) and offline via
  `python -m backend.detection.replay --since ...`.
- IOC: rules/ioc/{ips.txt,domains.txt,sha256.txt}; match dst_ip, exe_sha256, domains in cmdline. score 0.95.
- Rules: YAML in rules/rules/*.yml:
  ```yaml
  id: R001
  title: Web server spawns a shell
  technique: T1505.003
  score: 0.85
  match:                 # AND across fields, lists inside a field = OR, globs allowed
    type: process_exec
    exe: ["*/sh", "*/bash", "*/dash"]
    parent_exe: ["*/nginx", "*/apache2", "*/php-fpm*"]
  ```
  Supported fields: type, exe, parent_exe, cmdline_regex, user, lineage_contains, dst_port, dst_ip_public (bool),
  path, op, plus a `not:` block. Validate at load; `python -m backend.detection.rules_lint`.
- Starter pack, at least 20 rules with ATT&CK ids: web server spawns shell; execution from /tmp, /dev/shm, /var/tmp;
  curl/wget piped to sh; chmod +x on a tmp file; reverse shell patterns (bash -i >& /dev/tcp, nc -e, python pty.spawn,
  mkfifo); cron persistence write; authorized_keys modification; new systemd unit; passwd/shadow/sudoers modification;
  /etc/shadow read attempt; SUID enumeration (find / -perm -4000); recon commands (whoami/id/uname); base64 decode
  to shell; history clearing; kernel module load; compiling in /tmp; ptrace/gdb attach; netcat listener; nmap/masscan.
- Tests: every rule has a positive and a negative fixture in tests/fixtures/rules/<id>.yml; one test runs them all.

## S7: Chains (L3), correlation, incidents
- rules/chains/*.yml: ordered steps (same predicate format as rules) + window_seconds + technique + score.
  Steps must occur in the same process tree. "Same tree" = share an ancestor below a configurable stop-set
  (systemd, init, sshd, login, gdm*, lightdm, sddm, tmux, screen). Stateful matcher per (host, tree root).
  Starter chains: download -> chmod +x -> exec -> external connect; recon burst (>=4 recon commands in 60s);
  persistence (file write in cron/ssh/systemd + preceding shell from non-interactive parent).
- Correlation engine: group signals by (host, tree root) in a 5 min sliding window. risk = noisy-OR of
  score x layer_weight (ioc 1.0, chain 1.0, rule 0.9, ml 0.6), capped at 1.0. Raise an incident if risk >= 0.7 OR >= 2
  distinct layers. A lone ML signal below 0.9 never raises an incident. Update the same incident as signals arrive
  (never duplicate). States: open, contained, closed (idle 10 min).
- `incidents` table, GET /incidents, GET /incidents/{id} (signals, techniques, lineage, summary sentence).
- Tests: grouping, noisy-OR math, lone-ML suppression, incident extension, chain order/window/tree.

## S8: Data tooling and synthetic simulator
- scripts/benign_activity.py (safe, runs for hours on the victim VM, stop-file to end it): profiles office-user,
  developer, admin; mixes ls/ps/df/git in temp repos/python3 -c/curl to the backend health/nginx requests to localhost/
  gcc hello world/tar/gzip/grep -r/systemctl status/journalctl -n/pip list/sudo for admin; human-like random timing,
  work sessions, idle periods. Logs its own start/end to data/benign_runs.jsonl.
- eval/simulator.py: generates SYNTHETIC labeled event streams (benign sessions + attack-like sessions) as Events
  per schema, seedable. Used only for tests and pipeline development.
- Dataset export: `python -m ml.export_dataset --host H --since A --until B --id <name>` -> data/datasets/<id>/
  (parquet + metadata.json with counts, time range, hosts, sha256). Artifact registry in data/registry.json and
  `scripts/update_history_registry.py` regenerates the Data/Model tables in HISTORY.md between
  `<!-- REGISTRY:START -->` / `<!-- REGISTRY:END -->` markers.

## S9: ML layer L4
- Add torch, scikit-learn, pyarrow, joblib. Use CUDA if torch.cuda.is_available(), else CPU.
- Model A, Isolation Forest on exec-time features per process_exec: exe rarity, (parent_exe, exe) pair rarity, lineage
  depth, cmdline length, cmdline entropy, arg count, base64-like token flag, exe dir class (system/home/tmp), is_root,
  hour-of-day sin/cos.
- Model B, DeepLog-style sequence model (LSTM next-token predictor): tokens = exe basename, NET:<port class>,
  FILE:<path class> per process tree, window of 32; unknown token for unseen. Anomaly = mean surprisal of the last
  events.
- Calibration: raw scores -> [0,1] by ECDF over a held-out benign validation split. Signal.score = ECDF value.
- `python -m ml.train --dataset <id> --model iforest|seq`; saves models/<id>/ with metadata.json (data id, features,
  params, metrics, sha256, date); registers in registry. `--synthetic` for development.
- MLDetector implements Detector; loads the active model from config; batch-scores per tree window.
- Tests on synthetic data: training runs, calibration monotonic, scoring latency measured, model reload.

## S10: Policy, responder, heartbeat
- backend/policy: thresholds log < 0.4, alert 0.4-0.75, respond >= 0.75 AND (>= 2 distinct layers OR a chain signal).
  Actions: kill_process (malicious process in the incident), quarantine_file (exe in tmp-class dir with sha256),
  isolate_host only when risk >= 0.95 and >= 3 signals. Allowlist YAML (exe globs, users, rule ids) suppresses
  responses. Mode auto|approval (approval = actions wait in GET /responses/pending until POST /responses/{id}/approve).
- Agent polls GET /commands?host=, executes with guards, posts results to POST /responses/{id}/result.
  DRY-RUN default; real actions need --enforce.
  kill: verify current /proc start time equals the process_key start time before SIGKILL (PIDs get reused).
  quarantine: move to quarantine dir (config), chmod 000, record original path, sha256, time.
  isolate: build an nftables ruleset allowing only loopback and the backend IP; auto-revert after N minutes
  (default 10); dry-run prints the exact nft commands. Enforce on isolate requires an extra --i-understand flag.
- Response log table. Heartbeat: agent POSTs /heartbeat every 30s (event rate, spool size, sensor stats);
  backend stores last_seen per host.
- Tests with mocked /proc and mocked nft; every guard has a test.

## S11: Dashboard (Streamlit)
- Pages: Overview (events/min, hosts, last heartbeat, open incidents); Incidents (table; detail with timeline, signals,
  process-tree graph via networkx+matplotlib or plotly, ATT&CK techniques, response actions and an Approve button);
  Process explorer (search + tree); Detection coverage (ATT&CK technique heatmap of what fired); ML view (score
  distribution vs threshold); System health (heartbeat, spool, sensor stats).
- Reads only via the backend API (X-API-Key from env). Smoke tests import each page and exercise the API client layer.

## S12: Attack simulations and evaluation harness
- attacks/ package: `python -m attacks.run --scenario <id> [--lab-ip IP]`. Safe simulations only: they act inside
  /tmp/edr_sandbox, refuse non-RFC1918 targets, and clean up. Each scenario declares ATT&CK ids and expected
  detections and appends start/end/run_id to data/attack_runs.jsonl.
  A01 reverse shell to a lab listener, A02 cron persistence (user crontab, removed after), A03 authorized_keys planting
  (sandbox HOME), A04 download -> chmod -> exec -> connect chain (lab HTTP server), A05 ransomware-style mass
  encryption of 200 dummy files in the sandbox (then restore), A06 SUID/recon enumeration burst, A07 credential-access
  attempts (/etc/shadow read as non-root, ssh key read), A08 base64-encoded payload execution, A09 history tampering
  (sandbox HOME), A10 slow-and-low variant of A04 (30-120 s delays), A11 evasion variant mimicking benign
  parent/child names.
- eval/run.py: labels events by attack-run time windows (benign windows from benign_runs). Outputs to
  eval/results/<run_id>/ (metrics.json, CSVs, PNG figures) and a generated docs/RESULTS.md:
  per-scenario detection + time-to-detect + which layers fired; false-positive incidents per hour on benign data;
  ablation (rules only / chains only / ML only / rules+chains / all layers); ML precision-recall by threshold;
  agent CPU/RAM overhead sampled with psutil during a workload.
- Tests run the harness end to end on the synthetic simulator.

## S13: Walkthrough notebooks and docs
- One notebook per stage in notebooks/ (S4 ... S12): plain-words explanation, imports the real code, shows real output
  (tables, plots, process tree), ends with "What to understand". Run top to bottom without root.
- docs/architecture.md with a Mermaid diagram of the final system; README.md updated; docs/GUIDE.md polished into a
  single learning path ("read in this order"); HISTORY.md final status plus a "How to run everything" section
  (backend, agent as root, dashboard, benign generator, training, attacks, evaluation).
