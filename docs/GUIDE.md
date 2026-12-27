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
