# HISTORY: mini-edr project log

## Current status
- Last updated: 2026-12-31
- Last completed: S8x (Ollama-curated command catalogs + enriched synthetic simulator with scenarios A09–A11)
- Next: S9x (multi-model ML config + fresh v2 models trained on the enriched simulator)

E1, F1 and L1 DONE; W1, S8x DONE

## Milestone log (newest first, append only)
| Date | Milestone | What was built | Result / notes |
|---|---|---|---|
| 2026-12-31 | S8x curated command catalogs + enriched synthetic simulator | `eval/catalog_tool.py` (CatalogEntry/Catalog/CatalogSpec, normalization collapsing `/home/<user>` to `{HOME}`, benign denylist, per-scenario validators mirroring rules/chains, curated A11 supplements, Ollama `generate\|validate\|list` CLI) + 13 committed catalogs in `eval/catalogs/` (3 benign profiles × 15 entries, 10 attack scenarios × 6–19 entries) generated with `huihui_ai/qwen2.5-coder-abliterate:7b` (strings only, never executed); `eval/simulator.py` rewritten: catalogs sampled deterministically, `{HOME}`/`{WORKDIR}` expanded per session, per-profile users, public attack IPs `45.33.32.156`/`.157` (R004/C001), rotation across catalog variants, new A09 history tampering (R017), A10 slow-and-low (catalog download → SUID find → 4 recon commands spaced 22–30 s so C002 must not fire), A11 evasion (LOTL styles); built-in fallbacks when catalogs are missing; `tests/test_simulator.py` rewritten, `tests/test_catalogs.py` added (catalog validation, benign filter, normalization, real-pipeline coverage per scenario over 6 seeds, benign 60-session stream = 0 signals/incidents); `notebooks/M8_data_tooling.ipynb` (catalogs table, filter demo, determinism, coverage table + plot, parquet export/registry); `tests/test_ml.py` updated for the new simulator | Windows: 313 passed, 28 skipped (Linux-only/root/symlink), ruff clean; exported SYNTHETIC dataset `synth-stream-v2` (570 events) registered with sha256 |
| 2026-12-31 | W1 Windows demo environment + compatibility | Fresh `.venv` (Python 3.13.9, Windows) with pinned `requirements.txt` (`torch==2.14.1+cu126`, CUDA true on RTX 3070 Laptop) + `pip install -e .`; minimal cross-platform fixes without changing Linux behavior: `agent/sensors/auditd_sensor.py` guards POSIX-only `pwd` import (numeric uid fallback), `agent/sensors/process_sensor.py` `read_user` tolerates missing `proc.uids()` on Windows (uid=None), `agent/responder.py` hash open adds `O_BINARY` when present, `ml/models.py` group/world mode check only on POSIX, `scripts/coverage_experiment.py` resolves `os.chown` lazily, `scripts/audit/generate_file_rules.py` normalizes glob paths; tests get explicit Linux/root/symlink-privilege skips (`test_audit_integration`, `test_auditd_sensor`, `test_lab_tooling`, `test_ml`, `test_responder`, `test_file_telemetry`, `test_process_sensor`) and `test_config` compares audit log path via `as_posix()` | Windows: 291 passed, 28 skipped (Linux-only / root / symlink privilege), ruff clean. Linux behavior unchanged (original checks kept behind platform guards) |
| 2026-12-28 | L1.7 lab runbook | `lab/RUNBOOK.md` copy-paste flow: host prerequisites + private key file (>=32 hex), `host_setup.sh`, virt-manager victim (2 vCPU/3GB/25GB, two NICs default+edr-lab, OpenSSH), `clean-base` + `provisioned` snapshots, `build_bundle.sh` + scp over default NAT, `provision_victim.sh` (hidden key prompt), backend + `systemd-inhibit` + dashboard, healthcheck, benign profiles, bounded 24h collection loop + checkpoint table, graceful stop, copy benign log, export + dataset_report, GPU training (`--device cuda`), snapshot reset, troubleshooting table; static runbook test; GUIDE updated | tests green; lab not executed on VM/host (user runs) |
| 2026-12-28 | L1.6 baseline quality report | `heartbeat_history(host, ts)` appended on every heartbeat + `list_heartbeat_history` (latest-row API unchanged); `ml/dataset_report.py` CLI `--host --since --until --out [--db --benign-log]` reports duration, per-type-per-hour sparkline, unique count + top 30 exes, distinct `(parent_exe, exe)` pairs + discovery curve, gaps >2 min, truncated and unknown-parent rates, benign-time rule/chain/IOC hits grouped by rule id (counts + up to 3 sample cmdlines, benign_runs.jsonl windows with full-window fallback), verdict warnings (<6h, new pair in last 2h, rule >20 hits); SPEC section 17 updated; synthetic simulator tests + heartbeat history tests + CLI test | 15 tests green; ruff clean |
| 2026-12-28 | L1.5 host backend launcher + healthcheck | `lab/backend_run.sh` requires >=32 hex `EDR_API_KEY` (env or `EDR_API_KEY_FILE`), validates uvicorn import, binds only `192.168.150.1:8000` (configurable), runs under `systemd-inhibit --what=idle:sleep:handle-lid-switch`, logs to `data/logs/backend.log`; `lab/healthcheck.sh` checks `/health`, victim-01 heartbeat age, events/min over 5 min, spool size, disk free, prints OK/FAIL and exits non-zero with summary; tests stub HTTP backend pass/fail + key guards | tests green |
| 2026-12-28 | L1.4 systemd units + benign_ctl | `lab/systemd/edr-agent.service` (root, EnvironmentFile, auditd source, --send --heartbeat --duration 0, Restart=always); `edr-responder.service` (DRY-RUN default no --enforce, disabled by default); `edr-benign@.service` (template, Restart=on-failure, wrapper `lab/benign_run_as.sh` maps profile -> edruser/opsuser and sets per-profile stop file, no API key env); `lab/benign_ctl.sh start|stop|status` for all profiles (stop writes stop files, waits, then stops units); tests unit contracts + benign_ctl with fake systemctl | tests green |
| 2026-12-28 | L1.3 victim provisioning script | `lab/provision_victim.sh` (root, inside Ubuntu 22.04 VM, idempotent): verifies bundle sidecar sha256 first; installs apt packages (auditd audispd-plugins python3-venv python3-pip nginx git curl tar gzip build-essential jq); hostname `victim-01` + /etc/hosts; `edruser` normal + `opsuser` sudo/NOPASSWD admin; unpacks bundle to `/opt/mini-edr` with internal SHA256SUMS check; venv + requirements-agent; config backend_url update; data dirs group-writable for benign users; `/etc/mini-edr/agent.env` 0600 root from env or prompts with >=32 hex key validation; generates 98-edr-files.rules and installs audit rules; installs units, enables/starts edr-agent, keeps edr-responder disabled/dry-run; prints status summary; static bash -n/contract tests | tests green; script not executed on a VM (user runs it) |
| 2026-12-28 | L1.2 agent bundle | `requirements-agent.txt` (pydantic/pyyaml/httpx/psutil only, no torch/fastapi/streamlit); `lab/build_bundle.sh` produces `dist/edr-agent-bundle.tar.gz` (agent/, config template, rules/, audit rule scripts + rules, benign script, lab scripts/units, requirements-agent.txt, internal `SHA256SUMS`) + `.sha256` sidecar; `dist/` already gitignored; test builds bundle and imports agent/responder/heartbeat/auditd sensor in a clean `/tmp` venv with only requirements-agent installed and asserts backend deps absent; GUIDE updated | 4 lab tests green; clean-venv install ~6 s |
| 2026-12-28 | L1.1 isolated libvirt `edr-lab` network + host setup | `lab/libvirt/edr-lab-net.xml` (no forwarding, bridge `virbr-edr`, `192.168.150.0/24`, host `.1`, DHCP `.100-.199`); `lab/host_setup.sh` idempotent define/start/autostart + prints `virsh net-list --all`/`net-info`, installs nothing; `lab/config.victim.yaml` template; `docs/lab.md` design + Mermaid diagram; `tests/test_lab_tooling.py` XML + bash -n checks; GUIDE L1 section | tests green; script not executed on host (user runs with sudo) |
| 2026-12-28 | F1.10 minimal ruff lint config + fixes | `pyproject.toml` adds `[tool.ruff]` (py311, notebooks excluded, minimal `select = ["E4", "E7", "E9", "F"]`, no formatter/reformat pass); `ruff==0.17.8` pinned in requirements files; fixed findings: unused imports in backend/ml/tests/scripts, ambiguous `l` loop vars in `ml/train.py`, f-string placeholder in test, `# noqa: E402` for sys.path imports in coverage experiment; `.ruff_cache/` gitignored; README/GUIDE/SPEC updated; `ruff check .` and `pytest -W error::ResourceWarning` pass | 299 passed, 1 skipped; ruff clean |
| 2026-12-28 | F1.10 ruff minimal rules (`E4,E7,E9,F`, py311, notebooks excluded) instead of broad defaults; fixed findings only, no mass reformatting | Syntax/import/name errors are caught without noisy stylistic churn (AGENTS.md small readable diffs); notebooks rely on Restart & Run All |
| 2026-12-28 | F1.9 pytest summary + ResourceWarning cleanup | `pyproject.toml` pytest `addopts = "-ra"` (removed `-q`, summary printed); `AuditdProcessSensor` gains idempotent `close()`, context manager, `__del__` safety net, closes handle on fstat/seek failure and rotation; `agent.run_sensors` exposes `close_sensors` and calls it on all exit paths; `tests/test_db.py` raw sqlite3 connections closed via `contextlib.closing`; test for sensor close/context manager; GUIDE/SPEC/README updated; `pytest -W error::ResourceWarning` clean | 298 passed, 1 skipped, 0 warnings |
| 2026-12-28 | F1.8 root script ownership + coverage argparse | `scripts/run_agent_root.sh` chowns `$REPO_ROOT/data` back to `SUDO_UID:SUDO_GID` in direct-root and sudo child paths (passes repo root explicitly to root shell); `scripts/coverage_experiment.py` adds `argparse` (`--help`, `--out-dir`), returns without running on help, and `chown_to_sudo_user` recursively chowns created tree to `SUDO_UID:SUDO_GID` in a `finally`; tests chown recursion + missing/invalid env + `--help` exit; SPEC/GUIDE/README updated | tests green |
| 2026-12-28 | F1.7 benign_activity config/flags | Removed hard-coded `127.0.0.1:8000`/local URLs; `commands_for_profile` accepts `backend_url`/`web_target`; `ActivitySettings` carries both, resolved from `config.yaml` (`backend_url`, new `benign_web_target` default `http://localhost/`) or `--backend-url`/`--web-target` flags; tests assert script source has no hard-coded URL, explicit targets used, main flags override config; GUIDE/SPEC updated | tests green |
| 2026-12-28 | F1.6 model load/save hardening | Sequence artifacts now save `model.pt` as plain tensor state_dict + `config.json` and load with `torch.load(..., weights_only=True)`; load verifies sha256 against registry entry (new `registry_path` arg; metadata records `registry_path`/`config`; pipeline/MLDetector pass config `registry_path`) as well as metadata.json; refuses symlinked and group/world-writable metadata/artifact/config files (writes model files 0644); documented joblib pickle trust boundary; tests state_dict/config/weights_only spy, tampered artifact + tampered metadata caught by registry, bad perms 0664/0646/0666; GUIDE/SPEC updated | tests green |
| 2026-12-28 | F1.5 input truncation/limits + regex safety | Schema 1.3 adds optional `process.truncated`; `agent/normalizer.py` truncates cmdline/exe/parent exe/parent cmdline and file path to 8192 chars and sets `process.truncated=true` (called from `new_event`); ingest rejects any event with any string field >16384 chars with field path in error; `rules.py` evaluates `cmdline_regex` on at most 4096 chars and `backend/detection/regex_safety.py` rejects nested quantifiers/overlapping alternations via parser + branch checker (used by `parse_rule`/`rules_lint` and runtime defense-in-depth); tests normalizer/schema 1.3, API oversized reject + boundary, unsafe regex lint, 4096 cap, <50 ms pathological/direct-input timing; SPEC/GUIDE updated | tests green |
| 2026-12-28 | F1.4 responder kill/quarantine hardening | `safe_kill_process` now carries/requires expected `exe` from process row, refuses pid 1, agent pid + ancestors, kernel threads (missing `/proc/<pid>/exe`), verifies `/proc/<pid>/exe` matches expected exe in addition to start time (PID reuse); `safe_quarantine_file` refuses any symlink component in original path, uses `Path.resolve(strict=True)` and containment in resolved `tmp_dirs`, hashes with `O_NOFOLLOW`, moves via directory fds opened `O_DIRECTORY|O_NOFOLLOW` with cross-device `O_NOFOLLOW` copy fallback and rollback; tests parent-directory symlink escape, traversal, pid 1/self/ancestors/kernel-thread/exe-mismatch/PID-reuse; GUIDE updated | tests green |
| 2026-12-28 | F1.3 dry-run incident state separation | `POST /responses/{id}/result` only marks an incident `contained` when status is `completed` (real action); `dry_run` records the simulation only and leaves state unchanged; incident detail adds `would_have_contained` (count of dry-run responses) and `simulated_actions` (`response_id`, `action`, `target`, `detail`); dashboard Incidents page shows a "Would have contained" metric with caption; tests `test_dry_run_does_not_contain_but_completed_does`, updated approval/dry-run flow + dashboard helper; GUIDE/SPEC updated | tests green |
| 2026-12-28 | F1.2 ML threshold safety + leak-free split | Config keys `ml_signal_min_score` (default 0.995; legacy `ml_threshold` alias) and `ml_can_raise_incident_alone` (default false); correlation removes lone-ML >=0.9 exception unless flag true (ML still adds 0.6 risk weight with other layers); MLDetector/pipeline/dashboard defaults use 0.995; `ml.train` splits benign by process tree/session (no leakage), calibrates ECDF on validation trees, records `benign_alert_rates` at 0.9/0.99/0.995/0.999 and `recommended_threshold` (lowest <=0.5% benign alerts), synthetic CLI prints benign/attack signal rate per 1000 events at configured threshold; tests `test_default_config_benign_stream_has_no_ml_only_incidents_and_attack_corroborated`, split no-leakage, config defaults, CLI print; GUIDE/SPEC updated | tests green |
| 2026-12-28 | F1.1 signal evidence JSON decode fix | `backend/detection/store.py` `_decode_id_list` decodes JSON-text `evidence_event_ids` in both `row_to_signal` and `signal_from_row` (previously pending signals merged into incidents turned the JSON string into a char list); regression test `test_incident_detail_signal_evidence_uuid_list` checks incident detail keeps evidence UUID list; audited other JSON-text columns (`correlation/store.py`, `policy/store.py`, `heartbeat.py`) — already decoded in their `row_to_*` helpers | tests green |
| 2026-12-28 | E1 CUDA torch build + GPU training | `requirements.txt` now pins CUDA 12.6 wheel `torch==2.14.1+cu126` (extra index `cu126`); new documented CPU fallback `requirements-cpu.txt` (`torch==2.14.1+cpu`, identical other pins); `ml/seq.py` `resolve_device(auto|cpu|cuda)` (auto picks cuda when available, explicit cuda raises clear error); `ml/train.py` `--device` flag, `runtime_metadata()` records `device`/`torch_version`/`torch_cuda_version`/`cuda_available` in iforest + seq metadata; `ml/benchmark.py` + `scripts/benchmark_seq.py` (CPU vs CUDA wall time + `torch.cuda.max_memory_allocated`); `@pytest.mark.gpu` marked test skipped without CUDA; GUIDE E1 section | 271 passed, 1 skipped; host torch 2.14.1+cu126, CUDA available, RTX 3070 Laptop; `pip check` clean; benchmark CPU 0.8910 s vs CUDA 0.1838 s, peak 25.18 MiB |
| 2026-12-27 | S11 Streamlit dashboard | `dashboard/client.py` APIClient (httpx, `EDR_API_KEY` header, `EDR_BACKEND_URL`), `dashboard/helpers.py` (networkx+plotly process tree), `dashboard/app.py` and pages `overview`, `incidents` (timeline/signals/tree/ATT&CK/responses/Approve), `process_explorer` (search+lineage+tree), `coverage` (ATT&CK x layer heatmap), `ml_view` (score histogram vs threshold), `system_health` (heartbeat/spool/sensor stats); pinned `streamlit==1.69.0`, `plotly==7.3.0`, `networkx==3.7` and `pyarrow==26.0.1` (store requirement `<27`); pyproject packages dashboard + dashboard.pages; tests `test_dashboard.py` (page imports, MockTransport client coverage, helper tests); GUIDE/SPEC updated | 266 passed, 1 skipped |
| 2026-12-27 | S10 policy + responder + heartbeat | `backend/policy/` (thresholds log/alert/respond, action selection kill/quarantine/isolate, allowlist exe/users/rule_ids, approval/auto mode, deterministic `responses` store); `backend/api/responses.py` (`GET /responses`, `/responses/pending`, `/responses/{id}`, approve, result), `commands.py` (`GET /commands?host=`), `heartbeat.py` (`POST/GET /heartbeat(s)`, `heartbeats` table); pipeline applies policy to touched incidents; `agent/responder.py` (DRY-RUN default, `--enforce`, `/proc` start-time kill guard, quarantine move+chmod 000+log, nft isolate ruleset + auto-revert + `--i-understand`, command poll/result post); `agent/heartbeat.py` (sender + CLI); `run_sensors --send --heartbeat`; config keys; `rules/allowlist.yml`; `scripts/demo_s10.py`; tests `test_policy.py`, `test_responder.py`, `test_heartbeat.py`; GUIDE/SPEC updated | 256 passed, 1 skipped |
| 2026-12-27 | S9 ML layer L4 | `ml/features.py` (11 exec features + rarity stats + tree tokenization + in-memory enrichment matching backend), `ml/calibration.py` (benign-validation ECDF calibrator), `ml/seq.py` (LSTM next-token model, vocab/pad/unk, windows, mean-surprisal scoring), `ml/models.py` (save/load iforest joblib & seq torch bundles with sha256 check), `ml/train.py` (`python -m ml.train --dataset <id>|--synthetic --model iforest|seq`, 70/15/15 split, metrics incl. ROC AUC/recall/precision/benign alert rate/latency, metadata.json, registry); `backend/detection/ml.py` MLDetector (iforest per exec, seq 32-token window per host+tree, threshold 0.9, evidence); pipeline/replay config `models_dir`, `ml_model` (empty disables), `ml_threshold`; correlation lone-ML>=0.9 exception; pinned `torch==2.16.0`, `pyarrow==27.0.0`; tests `test_ml.py`; GUIDE/SPEC updated | 208 passed, 1 skipped |
| 2026-12-27 | S8 data tooling + synthetic simulator | `scripts/benign_activity.py` (safe office-user/developer/admin profiles, sandbox workdir, random sessions/idles, stop-file, `--dry-run`, start/end JSONL log); `eval/simulator.py` (`LabeledEvent`, seedable deterministic synthetic benign+attack sessions covering 8 attack scenarios and rules/chains); `ml/export_dataset.py` (parquet + metadata with counts/time range/hosts/sha256 + `data/registry.json` registration); `scripts/update_history_registry.py` + `REGISTRY:START/END` markers in HISTORY; config paths `datasets_dir`, `registry_path`, `benign_log_path`; pinned `pyarrow==27.0.0`, `joblib==1.6.0`; tests `test_simulator.py`, `test_benign_activity.py`, `test_export_registry.py`; GUIDE/SPEC updated | 200 passed, 1 skipped |
| 2026-12-27 | S7 chains + correlation + incidents | `backend/correlation/tree.py` (stop-set tree root); `backend/detection/chains.py` (YAML chains, ordered steps within window, stateful per host+tree root); 3 starter chains `C001` download->chmod->exec->connect, `C002` 4-recon burst 60s, `C003` shell from non-interactive parent -> persistence write; `backend/correlation/engine.py` (noisy-OR weights, 0.7/2-layer/ lone-ML rules, 5 min window, extend same incident, open/contained/closed + idle close), `store.py` (`incidents` table); pipeline computes tree roots, persists signals, correlates newly inserted signals; replay uses fresh chain matcher; `GET /incidents`, `GET /incidents/{id}` with lineage; tests `test_chains.py`, `test_correlation.py`, `test_chain_pipeline.py`; GUIDE/SPEC updated | 190 passed, 1 skipped |
| 2026-12-27 | S6 IOC + rules | `backend/detection/base.py` (Signal + `make_signal` deterministic uuid5, `Detector.evaluate`, `signal_process_key`); `ioc.py` (IP/domain/sha256 lists in `rules/ioc/`, score 0.95); `rules.py` (YAML validation, glob/list/not predicates, 10 supported fields) + `rules_lint.py`; `store.py` (`signals` table, idempotent insert, query filters); `pipeline.py` (enrich + detectors + persist signals); `replay.py` CLI; ingest runs pipeline via FastAPI BackgroundTasks on newly inserted events only; `GET /signals`; 25 starter rules + positive/negative fixtures; tests `test_ioc.py`, `test_rules.py`, `test_detection_pipeline.py`; GUIDE/SPEC updated | 171 passed, 1 skipped |
| 2026-12-27 | S5 file telemetry | Config `file_watch` defaults + `scripts/audit/generate_file_rules.py` (glob expansion to existing paths, writes `98-edr-files.rules` with `-w PATH -p wa -k edr_file`); install/remove scripts copy/remove both 99 + 98 rules with same root/immutable safety; audit parser `classify_file_group`/`build_file_events` (CREATE/DELETE/NORMAL, rename via DELETE+CREATE, skip PARENT/failed), sensor emits file_change from edr_file groups and keeps exec path; fixtures `file_*.log`; tests `test_file_telemetry.py`; GUIDE/SPEC updated; `notebooks/M5_file_telemetry.ipynb` | 125 passed, 1 skipped |
| 2026-12-27 | S4/M4 enrichment + inventory + schema 1.2 | Schema 1.2 (`process.preexisting`, `process.exe_sha256`); `agent/hashing.py` cached sha256 (skip >100MB/unreadable); ProcessSensor + AuditdProcessSensor hash exes; `build_startup_inventory` and `AuditdProcessSensor(emit_inventory=True)` (used by run_sensors in auditd mode) emit preexisting snapshot skipping kernel threads; backend `processes` table upserted on ingest (only newly inserted events) + `backend/enrichment/processes.py` query-time parent resolution (0.5s tolerance, psutil ppid==1 unknown, cycle guard, depth 12), `resolve_process`, `enrich_event`/`EnrichedEvent`, lineage, tree; `backend/enrichment/rebuild.py`; API `/processes`, `/processes/{key}`, `/lineage`, `/tree`, `/events?enriched=true`; tests `test_enrichment.py`, `test_hashing.py`, `test_agent_inventory.py`; `docs/GUIDE.md` created; `notebooks/M4_enrichment.ipynb` | 118 passed, 1 skipped |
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
| 2026-12-27 | Startup inventory events use `source="psutil"` even in auditd mode | They are read from /proc via psutil; source records how the event was produced. Child auditd events with ppid==1 can still attach to the inventory row |
| 2026-12-27 | `enriched.ancestors` excludes the process itself; `lineage` includes it; `depth == len(ancestors)` | Keeps the example `systemd(1) > sshd(812) > bash(2201)` intuitive for the bash event while ancestors stay strictly the parents |
| 2026-12-27 | Process table descriptive fields keep the latest event by strictly greater ts; first/last seen and exec_count aggregate | Makes incremental ingest and ordered rebuild produce identical tables even when events arrive out of order |
| 2026-12-27 | File events: one event per non-PARENT PATH; rename (DELETE+CREATE in group) becomes one `rename` on destination path | Schema FileInfo carries one path+op; destination is the useful name and matches the plan's op list |
| 2026-12-27 | `98-edr-files.rules` is generated before install; globs expand only to existing paths | auditctl -w does not accept wildcards and a missing match like /home/x/.ssh would make rule load fail |
| 2026-12-27 | Signal ids are deterministic uuid5 over layer/rule/host/ts/process_key/evidence | Replay and retries must never duplicate a stored signal |
| 2026-12-27 | Added optional `Signal.rule_id` (and `SIGNAL` store column) | Allowlist rule ids (S10) and rule traceability need the rule id; kept optional so the base contract stays compatible |
| 2026-12-27 | Detection runs in FastAPI BackgroundTasks only for newly inserted events (duplicates skipped) | Response latency stays low; retries cannot re-fire signals |
| 2026-12-27 | Rule fixtures: `tests/fixtures/rules/<id>.yml` with `positive`/`negative` lists of event specs | One test parametrized over every rule proves each rule fires on its positive and not its negative |
| 2026-12-27 | Tree root = topmost process below the configurable stop-set; chains/correlation state keyed by (host, tree_root) | Keeps unrelated SSH/login shells apart while linking parent/child attack steps |
| 2026-12-27 | Live ingest reuses a persistent chain matcher per database; replay builds a fresh one over stored events | Cross-batch chains work during live ingest; replay is deterministic and idempotent |
| 2026-12-27 | Incidents are stored with full signal snapshots + `tree_root`; detail endpoint computes `lineage` | Dashboard needs the timeline/signals without extra joins; lineage stays query-time accurate |
| 2026-12-27 | Idle close is evaluated when correlating new signals (reference = signal ts) and via `close_idle_incidents` | Deterministic in tests/replay, no background cron needed |

| 2026-12-27 | Synthetic simulator uses deterministic uuid4 event ids from the seeded RNG; fixed start timestamp default | Same seed must yield an identical stream for reproducible ML tests/training |
| 2026-12-27 | Benign activity logs a `start` record at launch and an `end` record at shutdown, sharing `run_id` | A crash still leaves the start of the benign window; pairs define windows for evaluation |
| 2026-12-27 | Dataset registry lives in `data/registry.json`; HISTORY tables live between REGISTRY markers and are regenerated, never hand-edited | Keeps artifacts tracked (id, sha256) without committing data and avoids merge conflicts in HISTORY tables |
| 2026-12-27 | `benign_activity.py` uses list argv (never shell=True), 5s timeouts, and sandbox workdir | Safe by construction on the dev host; admin sudo uses `sudo -n true` so it never prompts/hangs |
| 2026-12-27 | ML calibration uses the empirical CDF of held-out benign validation raw anomalies; raw anomaly is negated sklearn score_samples (IForest) or mean surprisal (LSTM) | Same interpretation for both models; monotonic by construction and easy to explain |
| 2026-12-27 | `ml_model: ""` disables the ML layer; non-empty loads `models_dir/<id>` in the pipeline; replay constructs a fresh detector | Opt-in keeps older configs/tests unchanged; fresh windows make replay deterministic |
| 2026-12-27 | Lone ML incident exception: any lone ML signal with score >= 0.9 raises even though 0.6 weight alone is below the 0.7 risk threshold | Matches the S7 contract wording ("below 0.9 never raises") while keeping weak ML noise suppressed |
| 2026-12-27 | ML model artifacts are saved to `models/<id>/` and registered with sha256 in `data/registry.json`; synthetic training is clearly flagged `synthetic: true` | Models/data stay out of git but are traceable for experiments and the dashboard |
| 2026-12-27 | Policy `respond` requires risk >= 0.75 AND (>= 2 distinct layers OR a chain signal); allowlist suppresses an incident by rules only when every fired rule is listed | Matches S10 thresholds; avoids letting one informational allowlisted rule mask a second malicious rule |
| 2026-12-27 | Responses have deterministic ids over `(incident_id, action, target)`; `approval` is the default mode; successful/dry-run results mark the incident `contained` | Idempotent replay/policy retries; safe default waits for human approval; keeps incident state consistent with S7 |
| 2026-12-27 | Responder rejects isolate without `--i-understand`, validates backend IP, and drops conntrack exceptions from the isolation ruleset | Isolation is the most disruptive action; no existing connection (including C2) should bypass the default-drop policy |
| 2026-12-27 | Heartbeats stored one row per host (`last_seen`, event rate, spool size, sensor stats); standalone `agent.heartbeat` CLI and responder/run_sensors integration | Gives System health a simple upsert table and works whether or not sensors and responder run separately |

| 2026-12-27 | Dashboard uses only `APIClient` HTTP calls with `EDR_API_KEY` / optional `EDR_BACKEND_URL`; no DB/file access | Keeps the dashboard a pure backend client and secrets out of source; same API works for local or remote backend |
| 2026-12-27 | Process tree drawn with networkx deterministic layout + plotly; ML view threshold from `EDR_ML_THRESHOLD` (default 0.9) | Matches S11 allowed graph stack and matches config `ml_threshold` default without exposing config over the API |
| 2026-12-27 | `pyarrow` pin changed 27.0.0 -> 26.0.1 for Streamlit 1.69 (`pyarrow!=25.0.0,<27`) | Keeps `pip check` clean while preserving dataset parquet code/tests |
| 2026-12-28 | E1 torch pin: `2.16.0+cpu` -> `2.14.1+cu126`; CPU fallback `requirements-cpu.txt` | No torch 2.16.0 cp313 linux x86_64 wheel exists on any CUDA 12.x index (cu121 max 2.5.1, cu124 max 2.6.0, cu126 max 2.14.1, cu128 max 2.11.0, cu129 max 2.13.0); 2.16.0 CUDA wheels only on cu132/cu134/cu135 (CUDA 13.x, requires newer driver). This host has driver 555.58.02 / CUDA 12.5 and cu126 works (CUDA minor compatibility), so cu126 was the newest usable CUDA 12.x index |
| 2026-12-28 | E1 device handling: `resolve_device("auto")` uses CUDA when available; explicit `--device cuda` fails clearly when unavailable; IsolationForest stays CPU | Predictable behavior across dev laptop and CPU-only target; training metadata records the resolved device and torch/CUDA versions for every model |
| 2026-12-28 | F1.10 ruff minimal rules (`E4,E7,E9,F`, py311, notebooks excluded) instead of broad defaults; fixed findings only, no mass reformatting | Syntax/import/name errors are caught without noisy stylistic churn (AGENTS.md small readable diffs); notebooks rely on Restart & Run All |
| 2026-12-28 | F1.9 pytest defaults use `-ra` (not `-q`) and all file/SQLite handles are closed | Default output should end with a useful summary; closing handles avoids leaks in long-running agent/backend processes and lets `-W error::ResourceWarning` guard against regressions |
| 2026-12-28 | F1.8 root-run scripts pass ownership back to `SUDO_UID:SUDO_GID` and coverage experiment uses argparse | sudo-created runtime files should stay editable by the developer; argparse makes `--help` safe without root/log reads |
| 2026-12-28 | F1.7 benign activity targets come from config or CLI flags (new `benign_web_target` default `http://localhost/`), never hard-coded in script | Dev host/backend address may differ from target VM; config is the single source per rule 9 |
| 2026-12-28 | F1.6 torch seq models stored as state_dict + config JSON and loaded with `weights_only=True`; load verifies sha against registry entry and checks file modes; joblib IForest stays trusted-dir only | `torch.load(weights_only=False)` can execute arbitrary code; registry sha verification blocks metadata/artifact tampering together; refusing group/world-writable files stops other local users swapping models |
| 2026-12-28 | F1.5 schema 1.3 optional `process.truncated`; agent truncates strings at 8192, backend rejects event strings >16384, regex rules see 4096-char cmdline and lint rejects nested quantifiers/overlapping alternations | Very long telemetry/regex inputs can bloat storage or stall detection with catastrophic backtracking; splitting agent truncation from backend rejection keeps producers honest while bounding backend work |
| 2026-12-28 | F1.4 kill guard requires expected exe match plus start time and refuses self/ancestors/pid 1/kernel threads; quarantine uses strict resolve + symlink-component check + O_NOFOLLOW open/rename | PID reuse and symlink/path tricks can point a queued action at a different process or file; fail-closed guards make enforcement safe on a live host |
| 2026-12-28 | F1.3 dry-run results are simulations only; incident `contained` requires a real `completed` response; incident detail reports `would_have_contained`/`simulated_actions` | Dry-run must never imply the host was actually contained; showing the count surfaces what enforcement would have done while keeping state truthful |
| 2026-12-28 | F1.1 decode JSON-text list fields in one helper per store; pending signals rebuild through `signal_from_row` must decode before building `Signal` | Stored JSON text was being iterated as characters when an incident merged pending signals; incident snapshots therefore held per-character event ids instead of event UUIDs |
| 2026-12-28 | L1 runbook assumes host repo root, VM username `edr` (configurable via `VM_USER`), two snapshots (`clean-base`, `provisioned`), benign log fetched from victim and passed via `--benign-log`, and a bounded 24h healthcheck loop (25 hourly checks) | Keeps the full lab reproducible/copy-paste without hard-coding usernames or host paths; copying the victim's benign log lets the quality report use real benign windows instead of the full-window fallback; snapshots make repeated baseline runs cheap |
| 2026-12-28 | Heartbeat history is append-only in `heartbeat_history`; dataset report groups benign-time signals by rule id (layer shown in table), treats unknown parent as missing `parent_exe` or psutil `ppid == 1`, and falls back to the full window when no benign log exists | Keeps existing `/heartbeats` contract/API intact while enabling gap detection; matches enrichment's unknown-parent rule; avoids silently reporting zero hits when the benign log is absent |
| 2026-12-28 | Host tools accept the API key from env or `EDR_API_KEY_FILE` and enforce >=32 hex chars; healthcheck fetches events/min via `/events?since=-5m&limit=1000` (capped display at >=200/min) and disk check via `df` on `data/` | Keeps secrets out of command lines/files in git while allowing a private key file; avoids adding an API endpoint just for the healthcheck, and makes all failure reasons explicit |
| 2026-12-28 | Benign profiles run through `lab/benign_run_as.sh` wrapper (`office-user`/`developer` -> `edruser`, `admin` -> `opsuser`) with per-profile stop files; benign unit has no EnvironmentFile | systemd `User=` cannot map profile instances to different users; wrapper drops privileges via `runuser` and keeps the API key out of unprivileged benign processes; per-profile stop files let profiles end independently and log end records |
| 2026-12-28 | Victim provisioning creates `opsuser` with `NOPASSWD:ALL` sudoers drop-in and a shared `edr` group for `/opt/mini-edr/data` (setgid 2775, benign log 0664); agent.env reused when env vars absent | The admin benign profile runs `sudo -n true` non-interactively; benign profiles run as unprivileged users and only share the data dir with the root agent; idempotent re-runs keep the existing key unless overridden |
| 2026-12-28 | Victim bundle ships its own `config.yaml` (`lab/config.victim.yaml`) with `backend_url: http://192.168.150.1:8000`, plus a `.sha256` sidecar and internal `SHA256SUMS` | Victim never needs host-only config; provisioning verifies transport checksum before unpacking and per-file checksums after |
| 2026-12-28 | Lab uses isolated libvirt network `edr-lab` (no forwarding, `192.168.150.0/24`) for all EDR traffic; `default` NAT only for installs/updates; backend binds only `192.168.150.1:8000`; API key >=32 hex chars from env/file | Separates EDR telemetry/attack traffic from the internet-facing NAT path; keeps the backend off loopback/public interfaces; prevents weak keys from reaching the lab |
| 2026-12-28 | F1.2 ML is advisory by default: lone ML never raises incident unless `ml_can_raise_incident_alone: true` (then old >=0.9 exception); signal emission threshold renamed to `ml_signal_min_score` default 0.995 (legacy `ml_threshold` accepted as alias); train/test split by whole process trees | Audit showed synthetic ML false positives on benign exceeded attack and benign validation split leaked same sessions; high ECDF quantile and advisory-only ML suppress ML-only noise while ML still corroborates rules/chains |
| 2026-12-31 | Windows is a supported demo/dev host: platform-specific calls are guarded (POSIX `pwd`, `/proc` uids, `os.chown`, mode bits, `O_BINARY`), Linux-only tests skip explicitly with reasons instead of failing | Keeps the Linux agent/lab unchanged while letting the full pipeline, models, dashboard and evaluation run on the available Windows laptop (rule 9: no distro assumptions) |
| 2026-12-31 | Synthetic commands come from LLM-curated catalog JSON files in `eval/catalogs/` (strings only, validated + filtered before commit, model/prompt version recorded); simulator expands `{HOME}`/`{WORKDIR}` per session and keeps built-in fallbacks when catalogs are missing | Realistic command variety without executing anything; catalog JSON is reviewable and seeded sampling stays deterministic; missing catalogs must not break tests or older streams |
| 2026-12-31 | Attack traffic uses public IPs 45.33.32.156 / 45.33.32.157 instead of TEST-NET addresses | Python `ipaddress` treats documentation ranges as private, so `dst_ip_public` rules and chain C001 could never fire on the old simulator |
| 2026-12-31 | A10 slow-and-low is modeled in the simulator (not a catalog): catalog download, SUID `find`, then four recon commands spaced 22–30 s; A11 curls `curl\|bash` into a shell (net side effect) and curated sudoers entry | Slow pacing must defeat the C002 burst chain (> 60 s span) while single recon rules still fire; the 7B model rarely produced pipe-to-shell/sudoers styles, so two reviewed entries are appended to the A11 catalog |

## Environment

- Dev host: Parrot OS (Debian-based) originally; demo/training for this delivery runs on Windows with Python 3.13.9 `.venv` (CUDA torch import/matmul verified)
- GPU: NVIDIA GeForce RTX 3070 Laptop GPU
- NVIDIA driver: 555.58.02 (reports CUDA 12.5 in nvidia-smi)
- torch installed: `2.14.1+cu126` (CUDA build 12.6), `torch.cuda.is_available() == True`
- CPU fallback: `requirements-cpu.txt` installs `torch==2.14.1+cpu` with identical other pins
- Target deployment: Ubuntu Server 22.04 (paths/commands come from `config.yaml`/env, not distro assumptions)

<!-- REGISTRY:START -->
## Data registry
| ID | Description | Host / env | Collected on | Duration | Events | Path | sha256 |
|---|---|---|---|---|---|---|---|
| synth-stream-v2 | SYNTHETIC labeled stream (seed 7: 30 benign + 22 attack sessions, 11 scenarios) from eval.simulator | synthetic-host | 2026-01-05 | 9462.0s | 570 | C:\Users\iiiss\Desktop\mini_edr\data\datasets\synth-stream-v2 | c689b4a8ce2ee710acae7be6cb177f4a931a56734cbcb846a9a1e4c692e61173 |

## Model registry
| ID | Algorithm | Features | Trained on (data ID) | Metrics | Path | sha256 | Date |
|---|---|---|---|---|---|---|---|
| iforest-synth | isolation-forest | exe_rarity,pair_rarity,lineage_depth,cmdline_length,cmdline_entropy,arg_count,base64_like_token,exe_dir_class,is_root,hour_sin,hour_cos | synthetic | {"attack_recall": 0.2857, "benign_alert_rate": 0.1765, "n_scored": 73, "precision": 0.8421, "roc_auc": 0.7437, "scoring_latency_ms_mean": 5.8762, "scoring_latency_ms_p95": 6.4018, "threshold": 0.9} | /home/issam/mini-edr/models/iforest-synth | 586c97db65a8b79120a51cbab5eddd40ad1431baa7260d3f0c76f6e874af6f24 | 2026-12-27 |
| seq-synth | lstm-next-token | exe_basename,NET:port_class,FILE:path_class | synthetic | {"attack_recall": 0.64, "benign_alert_rate": 0.1579, "n_scored": 69, "precision": 0.9143, "roc_auc": 0.6621, "scoring_latency_ms_mean": 0.2475, "scoring_latency_ms_p95": 0.2646, "threshold": 0.9} | /home/issam/mini-edr/models/seq-synth | c09658c56f5063d62e73fb2e928e51e9ac5ad2d4ec85a49b2b1f54a46203a73a | 2026-12-27 |
<!-- REGISTRY:END -->

## Experiments and results
(One entry per experiment: goal, setup, result, conclusion.)

### EXP-M3-01: psutil polling vs auditd coverage
- **Goal:** measure how many of 150 marked commands each process sensor detects and how short-lived vs long-lived commands differ.
- **Setup:** `scripts/coverage_experiment.py` (run with `sudo -E "$(command -v python)" scripts/coverage_experiment.py`): 150 commands (30 long-lived `bash -c 'sleep 3; : m_i'`, 120 short-lived `true`, `ls /nonexistent_m_i`, `uname -a m_i`, `bash -c 'sleep 0.05; : m_i'`), each with unique marker `m_<i>`; `ProcessSensor` at 2.0 s and 0.5 s poll intervals plus `AuditdProcessSensor` at the same time; outputs `data/m3_coverage/{psutil_2s,psutil_0.5s,auditd}.jsonl` and `workload.json`.
- **Result:** **pending** — to be filled after the root run (the M3 notebook computes coverage = detected markers / launched markers per sensor, split short/long, and shows the table and bar chart). Record `sha256` of the output files here when collected.
- **Conclusion:** pending.


### EXP-S8x-01: curated catalogs through the rules/chains pipeline
- **Goal:** check that LLM-curated catalogs still exercise the intended detection rules and chains, and that a benign-only stream trips nothing.
- **Setup:** `notebooks/M8_data_tooling.ipynb`: `generate_labeled_events(seed=7, n_benign_sessions=30, n_attack_sessions=22)` = 570 events (424 benign, 146 attack; 30 benign sessions, 2 attack sessions per scenario), each scenario run through `backend.detection.pipeline.run_detection` (rules + IOC + chains, ML disabled) on its own throwaway SQLite DB; `tests/test_catalogs.py` repeats this over seeds 1–6 with 3 sessions per scenario and a 60-session benign-only stream (seed 21).
- **Result:** benign-only stream → 0 signals, 0 incidents. Seed 7, 2 sessions per scenario: A04 `C001+R002+R004`; A01 `R006`; A02 `R009+C003`; A03 `R010+C003`; A06 `R015+C002`; A07 `R013`; A08 `R016`; A09 `R017`; A10 `R014+R015` (no `C002`); A11 8 rules (`R008, R012, R018, R019, R020, R021, R023, R024`); A05 no signals by design. Union over seeds 1–6 for A11 covers 11 of the 12 evasion rules (`R003, R007, R008, R012, R018–R024`; `R006` netcat `-e` is not produced by the catalog). Exported `synth-stream-v2`: 570 events, `sha256=c689b4a8ce2ee710acae7be6cb177f4a931a56734cbcb846a9a1e4c692e61173`.
- **Conclusion:** catalog-driven commands keep rule/chain coverage and benign silence; A10's slow spacing defeats `C002` as designed; A05 stays rule-less on purpose as the ML-only scenario.

### EXP-S9-01: synthetic ML baseline
- **Goal:** prove the ML training/calibration/reload pipeline end to end on the clearly synthetic simulator before real benign data exists.
- **Setup:** `python -m ml.train --synthetic --model iforest --id iforest-synth --benign-sessions 12 --attack-sessions 16` and same for `--model seq --epochs 5`; chrono 70/15/15 benign split, attacks held out in test; calibrated ECDF threshold 0.9.
- **Result:** iforest-synth `sha256=586c97db65a8b79120a51cbab5eddd40ad1431baa7260d3f0c76f6e874af6f24` — ROC AUC 0.744, attack recall 0.286, precision 0.842, benign alert rate 0.176, mean scoring latency 5.88 ms/event. seq-synth `sha256=c09658c56f5063d62e73fb2e928e51e9ac5ad2d4ec85a49b2b1f54a46203a73a` — ROC AUC 0.662, attack recall 0.640, precision 0.914, benign alert rate 0.158, mean scoring latency 0.25 ms/event. Both registered in `data/registry.json` (artifacts under gitignored `models/`).
- **Conclusion:** pipeline works and models are reproducible/reloadable; synthetic data is too simple/small for good recall and benign alert rate (~15% at the 0.9 ECDF threshold is expected by definition), so real benign + attack data is required before trusting thresholds.

### EXP-E1: sequence model CPU vs CUDA
- **Goal:** verify the CUDA torch build works end-to-end on this host and measure training+scoring speedup and GPU memory use.
- **Setup:** `scripts/benchmark_seq.py --epochs 3 --sessions 12` (same seeded synthetic token sequences, 12 sequences / 129 tokens, LSTM trained 3 epochs then scored); `ml/benchmark.py:benchmark_sequence_device`; torch `2.14.1+cu126`; GPU NVIDIA GeForce RTX 3070 Laptop GPU.
- **Result:** CPU wall 0.8910 s; CUDA wall 0.1838 s (about 4.8x faster); `torch.cuda.max_memory_allocated` 25.18 MiB; 12 training windows, 117 scored positions on both devices. `torch.cuda.is_available()` true with matmul on `cuda:0`.
- **Conclusion:** CUDA path works for training and scoring; small model so speedup will vary with workload size, but GPU memory stays tiny.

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
- S9 models are trained on the synthetic simulator only; collect real benign activity + controlled attack data before tuning thresholds or trusting precision/recall. At an ECDF threshold of 0.9 the benign alert rate is ~10% by construction.
- S10 responder uses `nft` for host isolation; enforce paths were tested only with a mocked nft runner, not on the dev host. Quarantine/kill enforce should be verified on a disposable VM first. Isolated hosts need outbound DNS/backend resolution considered if `backend_url` uses a hostname (the ruleset allows the resolved IP only).
- S11 dashboard pages were smoke-tested via imports, MockTransport client tests and bare-mode render; full browser E2E against a populated backend remains a manual check. Overview events/min uses the last 1000 stored events because `/events` is capped at 1000 per call.
- L1 lab scripts and systemd units are statically checked (`bash -n`, contract tests, fake-systemctl / stub-backend tests) but were deliberately not run on libvirt, VMs or with sudo during the build; the real run is the next user step via `lab/RUNBOOK.md`.
- L1 `provisioned` snapshot contains `/etc/mini-edr/agent.env` (API key): treat snapshots/VM disks as secrets and rotate the key if a snapshot is shared.
- L1 heartbeat-history gaps can only be reported for heartbeats recorded after L1.6; pre-existing `heartbeats` rows have no history backfill.
- L1 lab has no automated scheduler: the 24h collection loop and snapshots are manual/runbook-driven; verify on the VM that the isolated `edr-lab` DHCP does not install a conflicting default route beside the `default` NAT gateway (`ip route`).

## How to run everything

**L1 lab (host + victim VM):** follow `lab/RUNBOOK.md`; topology/diagram in
`docs/lab.md`; host scripts in `lab/` (network setup, bundle build, victim
provision, systemd units, backend launcher, healthcheck, benign profiles) and the
quality report is `python -m ml.dataset_report --host victim-01 --since A --until B --out data/reports/<id>.md`.

**Setup / tests**

```bash
python -m venv .venv && . .venv/bin/activate
pip install -e .
pip install -r requirements.txt          # pinned versions (CUDA 12.6 torch build)
# CPU-only machine: pip install -r requirements-cpu.txt
pytest                                   # full suite; Windows demo host: 313 passed, 28 skipped (Linux-only/root/symlink tests)
```

**Backend (API)**

```bash
export EDR_API_KEY=change-me             # required; sent as X-API-Key by agents/dashboard
python -m uvicorn backend.api.main:app --host 127.0.0.1 --port 8000 --reload
# optional: EDR_DB_PATH=/tmp/edr.db to use another SQLite file
```

Every API endpoint (all except `/health` require `X-API-Key: $EDR_API_KEY`):

- `GET /health` (public liveness)
- `POST /ingest` (batch of events; max 1000)
- `GET /events` (`host`, `type`, `since`, `until`, `process_key`, `enriched`, `limit`)
- `GET /stats`
- `GET /processes` (`host`, `limit`)
- `GET /processes/{process_key}`
- `GET /processes/{process_key}/lineage`
- `GET /processes/{process_key}/tree`
- `GET /signals` (`layer`, `rule_id`, `host`, `process_key`, `incident_id`, `since`, `until`, `limit`)
- `GET /incidents` (`host`, `state`, `limit`)
- `GET /incidents/{incident_id}`
- `GET /responses` (`host`, `incident_id`, `status`, `action`, `limit`)
- `GET /responses/pending` (`host`)
- `GET /responses/{response_id}`
- `POST /responses/{response_id}/approve` (`{"approver": "..."}`)
- `POST /responses/{response_id}/result` (`{"status": "...", "result": {...}, "detail": "..."}`)
- `GET /commands` (`host` required; `limit`)
- `POST /heartbeat` (`host`, `event_rate`, `spool_size`, `sensor_stats`, `agent_ts`)
- `GET /heartbeats` (`host`)
- Interactive API docs are available at `/docs` and `/openapi.json`.

**Agent telemetry (psutil, no root)**

```bash
python -m agent.run_sensors --send --heartbeat --duration 60
python -m agent.run_sensors --send --heartbeat --duration 0    # until Ctrl+C
```

**Agent telemetry (auditd exec/file sensor, root)**

```bash
python scripts/audit/generate_file_rules.py      # expand configured file_watch globs
sudo scripts/audit/install_rules.sh              # installs 99-edr.rules + 98-edr-files.rules
sudo -E "$(command -v python)" -m agent.run_sensors --process-source auditd --send --heartbeat
# or: scripts/run_agent_root.sh --duration 60
sudo scripts/audit/remove_rules.sh               # remove both rules
```

**Responder / heartbeat**

```bash
python -m agent.responder --once                 # DRY-RUN, poll once
python -m agent.responder --loop                 # DRY-RUN, poll continuously
python -m agent.responder --loop --enforce       # real kill/quarantine; isolate refused without --i-understand
python -m agent.responder --loop --enforce --i-understand   # also allow real nftables isolation
python -m agent.heartbeat --once                 # standalone heartbeat
python -m agent.heartbeat --duration 60          # heartbeat loop
python scripts/demo_s10.py                       # safe throwaway policy+responder demo
```

**Detection, enrichment and replay**

```bash
python -m backend.detection.rules_lint
python -m backend.detection.replay --since 2026-01-01T00:00:00Z
python -m backend.detection.replay --host synthetic-host
python -m backend.enrichment.rebuild
```

**Dashboard**

```bash
export EDR_API_KEY=change-me
export EDR_BACKEND_URL=http://127.0.0.1:8000     # optional
python -m streamlit run dashboard/app.py         # http://localhost:8501
```

**Data tooling and synthetic simulator (S8/S8x)**

```bash
python scripts/benign_activity.py --profile developer --duration 3600
python scripts/benign_activity.py --profile office-user --dry-run --duration 5
python -m eval.catalog_tool validate             # check committed catalogs against their specs
python -m eval.catalog_tool list                 # catalog sizes
python -m eval.catalog_tool generate --only attack:A03_authorized_keys   # optional: refresh via local Ollama
python -m ml.export_dataset --host "$(hostname)" --since 2026-01-01T00:00:00Z --id demo
python scripts/update_history_registry.py
```

**ML training / models (S9)**

```bash
python -m ml.train --synthetic --model iforest --id iforest-synth
python -m ml.train --synthetic --model seq --id seq-synth --device auto   # auto|cpu|cuda
python -m ml.train --dataset <dataset-id> --model iforest
# then set ml_model: "iforest-synth" in config.yaml to enable in the pipeline
```

**Reference**

```bash
pytest tests/test_policy.py tests/test_responder.py tests/test_heartbeat.py
pytest tests/test_dashboard.py
# full guide for every stage: docs/GUIDE.md
```
