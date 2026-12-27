# mini-edr S4–S11 verification audit

Read-only audit of existing work against AGENTS.md, SPEC.md, HISTORY.md and BUILD_PLAN.md. No existing repo files were edited, no commits were made, no sudo was used. Scratch files are under `/tmp/edr_audit`.

## 1. Git state

`git log --oneline --decorate --all` (13 commits; branch `main`; HEAD `50596cb`):

```
50596cb (HEAD -> main) S11: Streamlit dashboard
11157dd S10: policy, responder and heartbeat
da0f51c S9: ML layer L4 (isolation forest + sequence LSTM)
eb79fd7 S8: data tooling and synthetic simulator
88b1764 S7: chains, correlation and incidents
babe202 S6: IOC and rule detection layers
ec6a6e9 Build plan: scope S4-S11
da5a605 S5: file telemetry
2421585 S4: enrichment, inventory, schema 1.2
fe84acd (tag: m3) M0-M3: scaffold, schema, sensors, sender, ingest, auditd
1f2de51 (origin/main) Add HISTORY.md and notebook rules
abb988a Add SPEC.md
bb9e438 M0: add agent rules
```

`git status --short`: empty before this report was created. `git tag -l`: `m3`. Branch `main`; working tree clean.

## 2. Tests

- Literal `pytest -q` exits 0 but prints only progress lines, no pass/skip summary (pyproject `addopts = "-q"` double-quiets it).
- `pytest -p no:cacheprovider -o addopts="" -q -rs`: **266 passed, 1 skipped in 7.42s**.
- Skip: `tests/test_audit_integration.py:41: requires root and auditd rules installed (scripts/audit/install_rules.sh)`. No xfail.
- Warnings: default run prints none. `-W default` exposes **17 ResourceWarnings**: 13 unclosed file handles (`test_auditd_sensor.py`, `test_file_telemetry.py`) + 4 unclosed sqlite3 connections (`test_detection_pipeline.py::test_signals_endpoint_requires_key_and_filters`).
- Tests live flat in `tests/` (31 `test_*.py`; `tests/fixtures/` has no tests). Collected per file (267 total incl. parametrization): agent_inventory 2, audit_integration 1, audit_parser 13, auditd_sensor 11, benign_activity 4, chain_pipeline 2, chains 10, config 15, correlation 7, coverage_workload 1, dashboard 10, db 10, detection_pipeline 5, enrichment 9, export_registry 3, file_telemetry 7, hashing 3, health 1, heartbeat 7, ingest 18, ioc 3, ml 8, net_sensor 4, policy 15, process_sensor 3, responder 20, rules 36, run_sensors 5, schema 20, sender 11, simulator 3.
- No ruff/flake8/mypy config or dependency exists in the repo, so none was run.

## 3. BUILD_PLAN S4–S11 checklist (file + test evidence)

**S4 — DONE.** Schema 1.2 fields `process.preexisting`/`exe_sha256` (`agent/schema.py:53-56`, `tests/test_schema.py`). Cached sha256 skipping >100MB/unreadable (`agent/hashing.py`; `tests/test_hashing.py`). Startup inventory marked preexisting, skipping kernel threads, auditd-only (`agent/sensors/process_sensor.py:130`, `agent/sensors/auditd_sensor.py:246`, `agent/run_sensors.py:44`; `tests/test_agent_inventory.py`). `processes` table + idempotent rebuild (`backend/enrichment/process_table.py`, `backend/enrichment/rebuild.py`; E2E `rebuilt processes from 1364 process_exec events`). Query-time parent resolution 0.5s constant, ppid==1 psutil unknown, cycle guard/depth 12 (`backend/enrichment/processes.py`; `tests/test_enrichment.py` covers pid reuse, re-exec, out-of-order, preexisting parent, rebuild==incremental). `resolve_process`, `enrich_event`, lineage, API `/processes*`, `/events?enriched=true` (`backend/api/processes.py`, `backend/api/ingest.py:98-124`; `tests/test_enrichment.py:186`).

**S5 — DONE.** `file_watch` defaults incl. `/root/.ssh` and `/home/*/.ssh` (`agent/config.py:45-58`, `config.yaml:38-49`). Generator + generated rules + root install/remove scripts (`scripts/audit/generate_file_rules.py`, `98-edr-files.rules`, `install_rules.sh`, `remove_rules.sh`; E2E generator wrote 15 lines to `/tmp`). Audit parser PATH+SYSCALL key `edr_file` → file_change create/modify/delete/rename and process resolution (`agent/sensors/audit_parser.py`, `auditd_sensor.py`; `tests/test_file_telemetry.py`, `tests/test_auditd_sensor.py`, fixtures under `tests/fixtures/audit/`).

**S6 — DONE.** `Detector`/`Signal`/`signals` table, ingest BackgroundTasks + replay (`backend/detection/base.py`, `store.py`, `pipeline.py`, `replay.py`; `tests/test_detection_pipeline.py`). IOC lists and matching IP/hash/cmdline-domain score 0.95 (`backend/detection/ioc.py`, `rules/ioc/*.txt`; `tests/test_ioc.py`; repo IOC lists are empty placeholders). YAML rules with all 10 fields + `not:` + validation + lint (`backend/detection/rules.py`, `rules_lint.py`; 25 rules in `rules/rules/`, `tests/test_rules.py` incl. positive/negative fixture for every rule; E2E `ok: 25 rules valid`). Starter pack covers all listed patterns incl. web shell, tmp exec, downloads, chmod, reverse shells (dev/tcp, nc, pty, mkfifo), cron/keys/systemd/passwd, shadow read, SUID, recon, base64, history, kernel module, compile tmp, gdb/ptrace, listener, scanners.

**S7 — DONE (one incident snapshot defect, see A).** Chains C001–C003 with ordered steps/window/same-tree stop-set, stateful per `(host, tree_root)` (`rules/chains/*.yml`, `backend/detection/chains.py`, `backend/correlation/tree.py`; `tests/test_chains.py`, `test_chain_pipeline.py`). Correlation noisy-OR weights, 5-min window, risk>=0.7 or >=2 layers, lone-ML<0.9 suppression, extension without duplicates, open/contained/closed idle 10m (`backend/correlation/engine.py`; `tests/test_correlation.py`). `incidents` table + `/incidents`/detail with signals, techniques, lineage, summary (`backend/correlation/store.py`, `backend/api/incidents.py`).

**S8 — DONE.** Safe benign generator with office-user/developer/admin profiles, sessions/idles, stop-file, dry-run, JSONL start/end (`scripts/benign_activity.py`; `tests/test_benign_activity.py`; E2E temp run developer executed=2 failures=0). Seedable synthetic labeled simulator with 8 attack scenarios (`eval/simulator.py`; `tests/test_simulator.py`). Parquet export + metadata + registry (`ml/export_dataset.py`; `tests/test_export_registry.py`; E2E temp API export 385 events, 85,560-byte parquet). Registry markers/table updater (`scripts/update_history_registry.py`; E2E temp copy worked; `tests/test_export_registry.py`).

**S9 — DONE (GPU path untested).** Pinned torch/sklearn/pyarrow/joblib; CPU/GPU device selector (`ml/seq.py:18-20`), but environment torch is CPU-only (`torch.cuda.is_available()=False`). 11 IForest features (`ml/features.py`), LSTM next-token tokens/window 32 (`ml/seq.py`, `features.py`), ECDF calibration (`ml/calibration.py`; `tests/test_ml.py`), training CLI/API with metadata+sha256+registry (`ml/train.py`; E2E trained both to `/tmp`). MLDetector loads configured model, per-tree sequence windows, batch scoring (`backend/detection/ml.py:30-125`; `tests/test_ml.py`; E2E replay both models).

**S10 — DONE.** Thresholds log/alert/respond; respond when risk>=0.75 and (>=2 layers or a chain); actions kill, quarantine (tmp executable with sha256) and isolate (risk>=0.95 and >=3 signals), allowlist exe/users/rule_ids, approval/auto, response log (`backend/policy/{engine,allowlist,store}.py`, `rules/allowlist.yml`; `tests/test_policy.py`). Commands/approve/result endpoints + responder poll/post; DRY-RUN default, `--enforce`, kill `/proc` start-time guard, quarantine tmp+sha+chmod 000+log, nft isolation loopback+backend IP with auto-revert and `--i-understand` (`agent/responder.py`, `backend/api/{responses,commands}.py`; `tests/test_responder.py`; E2E dry-run/approval flow). Heartbeat 30s with event rate/spool/stats and backend `last_seen` (`agent/heartbeat.py`, `agent/run_sensors.py`, `backend/api/heartbeat.py`; `tests/test_heartbeat.py`; E2E POST/GET).

**S11 — DONE (browser E2E not run).** Six pages: Overview, Incidents (table/detail/timeline/signals/networkx+plotly tree/ATT&CK/actions/Approve), Process explorer, Detection coverage heatmap, ML view histogram vs threshold, System health (`dashboard/app.py`, `dashboard/helpers.py`, `dashboard/pages/*`; `tests/test_dashboard.py` imports all pages + MockTransport endpoint checks). API-only client with env `EDR_API_KEY`, optional `EDR_BACKEND_URL` (`dashboard/client.py:18-137`; `tests/test_dashboard.py`); E2E headless Streamlit HTTP 200 for 10s (see 6).

## 4. Code-smell / hygiene grep

- TODO/FIXME/XXX/HACK/NotImplemented: only `eval/simulator.py:269` (`TODO` is one of the benign grep command arguments). No TODO stubs.
- AST pass-only functions: 0. Uncalled-function heuristic: `scripts/coverage_experiment.py:112 compute_coverage`, `ml/features.py:188 extract_exec_feature_dict`, `backend/correlation/store.py:88 signal_dicts`, `backend/api/heartbeat.py:55 heartbeat_now`; route handlers/validators flagged are false positives due decorators.
- Hard-coded paths/users: defaults only, configurable: `agent/config.py:45-58,74`, `config.yaml:32,38-49` (`/root/.ssh`, `/home/*/.ssh`, `/var/log/audit/audit.log`, `/etc/shadow`). No `issam`, `/home/issam`, distro name, or dev username in source/config. `scripts/benign_activity.py:59-75` hard-codes `curl http://127.0.0.1:8000/health` (not config-driven).
- Secrets/keys: no key-like literals found in repo; `.env` ignored; smoke key was random 32 chars in `/tmp` only.
- Dangerous calls: no `shell=True`, `os.system`, `eval`/`exec`, `yaml.load`, `pickle.load`, or `verify=False`. `subprocess.run` list args at `agent/responder.py:437`; benign/coverage list argv (`benign_activity.py:224-228`, `coverage_experiment.py:202`). YAML uses `safe_load` (`agent/config.py:107`, `backend/detection/rules.py:160`, `chains.py:235`, `backend/policy/allowlist.py:94`). Model load uses `joblib.load` (`ml/models.py:181`) and `torch.load(..., weights_only=False)` (`ml/models.py:192`) — see 8.

## 5. Endpoints (from `app.openapi()`) and CLI `--help`

`app.openapi()` has 19 paths. Auth: all except `/health` return 401 without `X-API-Key` (verified `/stats`, `/events`, `/incidents`, `/responses`, `/commands`); `/docs`, `/openapi.json`, `/redoc` are public.

| Method & path | Auth | Purpose |
|---|---|---|
| GET `/health` | public | liveness `{"status":"ok"}` |
| POST `/ingest` | key | ingest ≤1000 events, per-event validation/idempotency |
| GET `/events` | key | list/filter stored events; `enriched=true` adds enrichment |
| GET `/stats` | key | event/process counts |
| GET `/processes` | key | list process inventory (host/limit) |
| GET `/processes/{process_key}` | key | one process row |
| GET `/processes/{process_key}/lineage` | key | ancestor chain/lineage |
| GET `/processes/{process_key}/tree` | key | process subtree |
| GET `/signals` | key | filter signals by layer/rule/host/key/incident/time |
| GET `/incidents` | key | filter incidents by host/state |
| GET `/incidents/{incident_id}` | key | incident detail + lineage + summary |
| GET `/responses` | key | response log filter host/incident/status/action |
| GET `/responses/pending` | key | pending-approval responses by host |
| GET `/responses/{response_id}` | key | one response |
| POST `/responses/{response_id}/approve` | key | pending_approval → queued (approver) |
| POST `/responses/{response_id}/result` | key | agent posts execution result, updates state |
| GET `/commands` | key | poll queued commands for `host` |
| POST `/heartbeat` | key | upsert host heartbeat/last_seen/stats |
| GET `/heartbeats` | key | list host heartbeats |

CLI help one-liners (all `--help` exited 0): `backend.detection.rules_lint [--rules-dir]` lint YAML rules; `backend.detection.replay [--host --since --until --db]` replay stored events through detection; `backend.enrichment.rebuild [--db]` rebuild processes table; `ml.train [--dataset|--synthetic] --model {iforest,seq} ...` train/save model; `ml.export_dataset [--host --since --until --id --db]` export parquet dataset; `agent.run_sensors [--config --duration --interval --process-source {psutil,auditd} --send --heartbeat]` collect/send telemetry; `agent.responder [--config --once --loop --enforce --i-understand ...]` response agent; `agent.heartbeat [--config --host --backend-url --spool-dir --once --interval --duration]` heartbeat. Scripts: `scripts/audit/generate_file_rules.py`, `scripts/benign_activity.py`, `scripts/update_history_registry.py` have `--help`; `scripts/demo_s10.py` is a no-arg demo; `coverage_experiment.py` is an M3 root experiment with no argparse (`--help` ran the experiment and failed permission on root-owned `data/m3_coverage/workload.json`).

## 6. E2E smoke (`/tmp/edr_audit/smoke.db`, port 8011, random 32-char key, no root)

- Backend started; `GET /health` → `{"status":"ok"}` HTTP 200. Synthetic benign stream: 385 events accepted, 0 dups, 0 rejected. Attack stream: 82 accepted, 0 rejected. At that point `/stats`=467 events, `/processes`=359, `/signals`=34, `/incidents`=15 (initial rule-layer run; ML replay adds more).
- One full incident JSON (`GET /incidents/3388fdc3-7c88-45b3-9762-e88be5397582`, minified; note malformed evidence list from bug A):
```
{"incident_id":"3388fdc3-7c88-45b3-9762-e88be5397582","host":"attack-host","tree_root":"attack-host:10146:1767606200.626","first_ts":"2026-01-05T09:43:22.078Z","last_ts":"2026-01-05T09:43:22.078Z","process_keys":["attack-host:10148:1767606202.078"],"signals":[{"signal_id":"d55d4eeb-6652-5a6d-9399-0b9f9b621a73","layer":"ml","rule_id":"ML-iforest","host":"attack-host","ts":"2026-01-05T09:43:22.078Z","process_key":"attack-host:10148:1767606202.078","score":1.0,"technique_id":null,"reason":"ML IsolationForest model smoke-iforest scored 1.00 for execution /bin/sh","evidence_event_ids":["[","\"","1","3","d","3","8","b","4","1","-","7","1","9","9","-","4","8","0","b","-","9","3","5","4","-","6","b","9","7","1","c","c","1","6","2","6","f","\"","]"]}],"risk_score":0.6,"techniques":[],"summary":"Closed incident on attack-host (1 signal(s) across ml; risk 0.60; techniques none). Top finding: ML IsolationForest model smoke-iforest scored 1.00 for execution /bin/sh","state":"closed","created_ts":"2026-12-27T22:33:20.646Z","updated_ts":"2026-01-05T09:53:59.699Z","lineage":"sshd(10142) > bash(10146) > sh(10148)"}
```
- `rules_lint`: `ok: 25 rules valid in /home/issam/mini-edr/rules/rules`; 25 rules, 3 chains, techniques: T1003.008 T1027 T1033 T1046 T1053.003 T1055 T1059 T1059.004 T1059.006 T1070.003 T1087 T1087.001 T1095 T1098 T1098.004 T1105 T1136.001 T1140 T1222 T1505.003 T1543.002 T1547.006 T1562.004.
- Training on synthetic short epochs (`/tmp/edr_audit/models`, registry `/tmp/edr_audit/registry.json`): `torch.cuda.is_available()=False`; `GPU name=N/A (AssertionError: Torch not compiled with CUDA enabled)`. IForest 0.97s, model.joblib 1,990,555 B, metadata 1,042 B, sha256 `5caf986e…f796`, metrics `roc_auc=0.7173 attack_recall=0.7143 benign_alert_rate=0.2222 precision=0.8333 n_scored=92`. Seq 0.80s, model.pt 33,655 B, metadata 924 B, sha256 `756f3dcf…853e`, metrics `roc_auc=0.6895 attack_recall=0.28 benign_alert_rate=0.025 precision=0.9333 n_scored=90`. Both `metadata.json` printed: id/kind/algorithm/data_id=`synthetic`/features/params/metrics/threshold=0.9/sha256/date/created_ts/synthetic=true.
- Replay with trained models (same temp DB): IForest added 28 ML signals on benign-host (23 incidents) vs 22 on attack-host (13 incidents); Seq added 12 ML signals on benign-host (6 incidents) vs 14 on attack-host (12 incidents).
- Policy/dry-run on crafted 5-signal chain incident (`risk_score=0.999782` → `respond`, 3 responses `pending_approval`): response log ids/actions shown; exact dry-run outputs: `would SIGKILL pid 32567 (start_time verified 1798410826.680)`; `would move /tmp/edr_audit/evil_payload -> /tmp/edr_audit/quarantine/e86cdacc-04d7-582b-9fc1-9f8df6496f2d_evil_payload and chmod 000`; nft commands:
```
nft -f - <<'NFT'
table inet edr_isolate {
    chain input {
        type filter hook input priority 0; policy drop;
        iif "lo" accept
        ip saddr 127.0.0.0/8 accept
        ip saddr 127.0.0.1 accept
    }
    chain output {
        type filter hook output priority 0; policy drop;
        oif "lo" accept
        ip daddr 127.0.0.0/8 accept
        ip daddr 127.0.0.1 accept
    }
}
NFT
nft delete table inet edr_isolate
```
- Approval mode: `GET /responses/pending` count 3; `POST /responses/{kill_id}/approve {"approver":"audit"}` → HTTP 200 `queued`; `agent.responder --once --no-heartbeat` posted dry-run result → response status `dry_run`, detail `would SIGKILL pid 32567 ...`, incident state `contained`.
- Heartbeat: `POST /heartbeat` 200 `last_seen=2026-12-27T22:35:22.809Z`; `GET /heartbeats?host=crafted-host` returns last_seen, event_rate 3.5, spool_size 128, sensor_stats `NetSensor.seen=2`.
- Dashboard headless 10s (`HOME=/tmp/edr_audit/home`, `STREAMLIT_BROWSER_GATHER_USAGE_STATS=false`, port 8511): `GET /` HTTP 200 (2943 bytes), log `Uvicorn server started ... Stopping...`; timeout stopped it.
- Cleanup: backend, payload, responder/heartbeat/sensors and Streamlit processes stopped; port 8011 closed; no audit process left running.

## 7. Performance (measured, CPU-only environment)

- `/ingest` batch 1000: 0.047s = **21,300 events/s** HTTP acceptance (background detection not included in that timing).
- Enrichment: **0.0513 ms/event**; IOC+rules: **0.0478 ms/event**; chains: **0.0462 ms/event**; rules+IOC+chains **0.0940 ms/event**.
- ML scoring per event (197 events): IForest **4.76 ms/event** overall (5.98 ms/scored), Seq **0.253 ms/event** overall (0.309 ms/scored).
- Training: IForest 0.97s, Seq 0.80s (2 epochs, small synthetic).
- Agent 20s psutil mode: wall 20.53s, exit 0, 13 events; RSS avg **40.9 MiB**, max 41.9 MiB; CPU avg **2.59%**, max 44%.

## 8. Security review (file:line)

Findings:
1. **Model artifacts execute code on load**: `ml/models.py:181` `joblib.load` and `ml/models.py:192` `torch.load(..., weights_only=False)`; SHA check at `:175-177` trusts the hash from the same writable `metadata.json` (`:169`). Anyone who can write a model dir gets code execution when `ml_model` is enabled.
2. **Quarantine containment uses lexical paths**: `agent/responder.py:231-237` `_is_in_tmp_dirs` uses `os.path.abspath`; `:272` checks only final `source.is_symlink()`. A symlinked parent (`/tmp/link/etc/passwd`) bypasses both, while `:296-317` only checks file content hash; `:337-352` moves/chmods. Requires enforce + crafted matching file/hash.
3. **Regex DoS on attacker-controlled cmdline**: `backend/detection/rules.py:244` `re.search(option, actual)` uses no timeout/Length cap; schema strings (cmdline/path/exe) have no max length (`agent/schema.py:37-56`); event batch capped at 1000 but strings unbounded. A complex rule + huge cmdline can burn CPU/memory.
4. **Single shared API key gives ingest + read + approve/responder authority**: `backend/api/ingest.py:28-35` (constant-time compare, good), routers require it (`backend/api/*.py:12`), but no roles/separation, rate limiting or minimum key length; `/docs` is public. A leaked key can inject false incidents and approve real enforce actions.
5. **Responder trusts backend command params for kill target**: `agent/responder.py:139-198` verifies only PID start time (±0.01s), not `/proc/<pid>/exe`, user, exe path, or configured host. Attackers with the shared API key + enforce mode could target a PID/start obtained from `/processes`.
6. **Dashboard/Plotly untrusted strings**: no `unsafe_allow_html` or `st.html` found; `st.write`/`st.dataframe`/`st.code` used, but incident reason/cmdline flow into Plotly hover/chart (`dashboard/pages/incidents.py:111-141`, `dashboard/helpers.py`). Verify Plotly escaping or sanitize; low-to-medium risk.
7. **M3 coverage script side effect**: `scripts/coverage_experiment.py` has no argparse; `--help` executes workload and fails on root-owned `data/m3_coverage/workload.json` (out of S4–S11 scope).

Strengths: YAML only `safe_load`; SQL values parameterized and f-strings restricted to fixed column lists (`backend/storage/db.py:205,287`, `detection/store.py:69,133`, `correlation/store.py:73,82`, `policy/store.py:145`); subprocess uses list argv/no shell; nft backend IP validated with `ipaddress.ip_address` (`agent/responder.py:404-407`), no conntrack exceptions, `--i-understand` gate; DRY-RUN default and enforce/approval gates (`agent/responder.py:500-523,877`, `agent/config.py:89`); secrets only env, `.env` ignored; root scripts confined to two rules files.

## 9. Deviations, decisions, open issues

- Scope: S12/S13 not built; no S4–S11 notebooks per BUILD_PLAN scope override; `docs/GUIDE.md` has sections S4–S11; HISTORY has `BUILD COMPLETE: S4-S11`.
- Decisions recorded in HISTORY: optional `Signal.rule_id`; tree-root stop-set; synthetic simulator only; ECDF calibration + lone-ML ≥0.9 incident exception; `ml_model: ""` disables ML; policy respond rule + allowlist rule_id semantics; deterministic response ids; approval default; dry-run success marks incident `contained`; isolate no conntrack + `--i-understand`; dashboard API-only; `pyarrow` moved 27.0.0→26.0.1 for Streamlit `<27` (Streamlit 1.69.0, plotly 7.3.0, networkx 3.7 pinned).
- Open issues carried from HISTORY: auditd integration test skipped pending root+rules; coverage experiment pending root run; auditd timestamp-approx process keys across sources; auditd blind spots/copytruncate edge; file/auth events lack process keys; SQLite single-writer; S9 synthetic-only metrics and ~10% benign alert rate by ECDF design; S10 enforce paths only mocked, not tested on host; hostname backend URL vs IP-only isolation; S11 full browser E2E manual and Overview events/min capped to last 1000 events.
- Audit deviations/safety: CLI `ml.train`/`ml.export_dataset` default paths write repo `models/`/`data/`, so audit used their Python APIs with `/tmp` dirs; root `install_rules.sh`/`remove_rules.sh`/`run_agent_root.sh` and real `--enforce`/nft were not executed (only read/syntax-checked or mocked), per read-only/safety rules; GPU path not exercised because torch is CPU-only.
- Additional findings from this audit: incident snapshot `evidence_event_ids` bug (section A); 17 ResourceWarnings in tests with `-W default`; `benign_activity.py` hard-coded port 8000; dry-run result marks incident contained (decision, but could mislead operators).

## 10. HISTORY “How to run everything” execution

| Command (adaptations noted) | Result |
|---|---|
| create venv / activate | NOT RUN (would mutate); `.venv` exists Python 3.13.5 |
| `pip install -e .` | NOT RUN; `pip show mini-edr` Name mini-edr Version 0.0.1 |
| `pip install -r requirements.txt` | NOT RUN; `.venv/bin/pip check` → No broken requirements found |
| `pytest` | WORKS: 266 passed, 1 skipped (default `-q` hides summary) |
| `python -m uvicorn backend.api.main:app --host 127.0.0.1 --port 8000 --reload` | WORKS adapted: port 8011, temp DB, random key, no reload; `/health` 200 |
| `python -m agent.run_sensors --send --heartbeat --duration 60` | WORKS adapted: temp config, duration 5 → `sent=14 spooled=0 rejected=0`; duration 0 bounded by timeout 3 → starts (exit 124 expected) |
| `python scripts/audit/generate_file_rules.py` | WORKS: wrote `/tmp/edr_audit/98-edr-files.rules` (15 lines) |
| `sudo scripts/audit/install_rules.sh` | NOT RUN root-only; readable + `bash -n` OK |
| `sudo -E ... -m agent.run_sensors --process-source auditd --send --heartbeat` | NOT RUN root-only; module `--help` WORKS |
| `scripts/run_agent_root.sh --duration 60` | NOT RUN root-only; readable + `bash -n` OK |
| `sudo scripts/audit/remove_rules.sh` | NOT RUN root-only; readable + `bash -n` OK |
| `python -m agent.responder --once` | WORKS temp config DRY-RUN exit 0 |
| `python -m agent.responder --loop` | WORKS temp config DRY-RUN; bounded timeout 3 exit 124 expected |
| `python -m agent.responder --loop --enforce` | NOT RUN (real destructive guard; no enforce on dev host) |
| `python -m agent.responder --loop --enforce --i-understand` | NOT RUN (real isolate safety); mocked tests pass |
| `python -m agent.heartbeat --once` | WORKS temp config `ok:true` |
| `python -m agent.heartbeat --duration 60` | WORKS adapted duration 3 temp config (4 beats exit 0) |
| `python scripts/demo_s10.py` | WORKS: dry-run statuses `['dry_run','dry_run','dry_run']` |
| `python -m backend.detection.rules_lint` | WORKS: `ok: 25 rules valid` |
| `python -m backend.detection.replay --since 2026-01-01T00:00:00Z` | WORKS temp DB: 1499 events → 0 new signals, 0 incidents (idempotent) |
| `python -m backend.detection.replay --host synthetic-host` | WORKS temp DB: 0 events → 0 signals |
| `python -m backend.enrichment.rebuild` | WORKS temp DB: rebuilt 1364 process_exec events |
| `python -m streamlit run dashboard/app.py` | WORKS adapted headless 8511, temp HOME, 10s HTTP 200 |
| `python scripts/benign_activity.py --profile developer --duration 3600` | WORKS adapted duration 3, temp paths: executed=2 failures=0 |
| `python scripts/benign_activity.py --profile office-user --dry-run --duration 5` | WORKS temp paths: planned=2 executed=0 |
| `python -m ml.export_dataset --host "$(hostname)" --since ... --id demo` | NOT RUN default (writes repo `data/`); equivalent API temp dirs WORKS (385 events, metadata+parquet+registry) |
| `python scripts/update_history_registry.py` | WORKS temp registry/HISTORY copies (repo untouched) |
| `python -m ml.train --synthetic --model iforest --id iforest-synth` | NOT RUN default (writes repo `models/`+registry); equivalent `train_model` temp dirs WORKS |
| `python -m ml.train --synthetic --model seq --id seq-synth` | NOT RUN default; equivalent `train_model` temp dirs WORKS |
| `python -m ml.train --dataset <dataset-id> --model iforest` | NOT RUN no dataset id; `tests/test_ml.py::test_train_on_exported_dataset` WORKS |
| set `ml_model` in `config.yaml` | NOT CHANGED (read-only); replay E2E used temp config override |
| `pytest tests/test_policy.py tests/test_responder.py tests/test_heartbeat.py` | WORKS: 42 passed in 1.54s |
| `pytest tests/test_dashboard.py` | WORKS: 10 passed in 0.74s |

## A. Broken

1. **Incident snapshots store `evidence_event_ids` as a list of single characters.** Every `/incidents` / `/incidents/{id}` signal returns e.g. `["[","\"","5",...]` instead of `["<event-uuid>"]` (verified in full E2E incident above). Cause: `backend/correlation/engine.py:121-134` reads raw SQLite rows (JSON text) and `_signal_from_db_row`→`backend/detection/store.py:142-155` does `list(row.get("evidence_event_ids") or [])` on the JSON string. `/signals` is correct because it uses `row_to_signal` (`store.py:95-102`). Tests only check chain signal length, not incident snapshot IDs (`tests/test_chain_pipeline.py:68`). Fix: use `row_to_signal`/`json.loads` in `_pending_signals` or accept list/JSON string in `signal_from_row`; add test asserting incident detail evidence IDs equal event IDs.
2. Non-S4–S11 hygiene: `scripts/coverage_experiment.py --help` runs the M3 workload (no argparse) and fails `Permission denied: .../data/m3_coverage/workload.json` (root-owned data dir); not part of S4–S11 contract but a CLI footgun.

## B. Weak / untested

- Model artifacts are unsafe deserialization if `models/` is writable (`joblib.load`, `torch.load(weights_only=False)`); SHA is not signed/independent.
- Quarantine containment check is lexical/final-symlink-only; parent symlink can escape tmp dirs when enforced.
- Real enforce paths (kill/quarantine/nft) never exercised on a disposable VM; only mocks/dry-run. `--enforce` + shared API key threat model not addressed.
- Regex rules applied to unbounded attacker strings; no API request body/string size cap beyond batch count.
- Dry-run result marks incident `contained` even though nothing real happened; misleading in dashboard/history.
- ML trained only on tiny synthetic data; replay false-positive ML signals on benign exceeded attack (IForest 28 vs 22; Seq 12 vs 14) under short smoke training; GPU/CUDA path not tested (`torch` CPU-only).
- Test suite warnings hidden by default; `-W default` reveals 17 ResourceWarnings (unclosed files/sqlite connections in tests). No linters configured.
- Dashboard full browser rendering against populated backend not tested; only import/MockTransport + headless shell 200.
- `scripts/benign_activity.py` hard-codes curl target `127.0.0.1:8000`; auditd integration/root scripts and coverage experiment remain unexecuted here.

## C. Top five fixes (and why)

1. **Fix incident snapshot evidence decoding** (`correlation/engine.py:_pending_signals` / `detection/store.py:signal_from_row`) and add regression test — restores traceability from incident to source events; currently `/incidents` data is corrupt for every consumer/dashboard.
2. **Harden model loading** (`ml/models.py`): use `joblib`/`torch.load(weights_only=True)` where possible, separate trusted SHA/manifest outside writable model dir, document model-dir trust — prevents code execution via tampered model artifacts.
3. **Harden responder targets**: require `/proc/<pid>/exe` (and configured host) match before kill; resolve quarantine with `Path.resolve()` + reject any symlink component inside tmp root; never mark incident `contained` on dry-run (use explicit `dry_run`/`simulated` state or don't transition) — closes local action/escape and operator-state risks.
4. **Bound untrusted input and regex work**: add max lengths for cmdline/path/exe/string fields at schema/ingest and cap/guard regex evaluation or input length per event — prevents regex/CPU/memory DoS from telemetry.
5. **Split API trust and verify real enforce paths**: separate read/ingest/approve keys (or at least document single-key risk + rate limit + key strength), and run kill/quarantine/nft end-to-end on a disposable VM with tests + fix ResourceWarnings — validates the highest-impact response path before production.
