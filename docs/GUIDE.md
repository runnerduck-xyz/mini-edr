# mini-edr guide (learning path)

Plain-words guide to every stage. Read in order; each section says what the piece does,
how to run it, and how to read its output.

## S4: Enrichment, inventory, schema 1.2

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
  `dst_port`, `dst_ip_public`, `path`, `op`.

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
