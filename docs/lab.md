# mini-edr lab design (L1)

The lab isolates EDR traffic from the internet-facing management network. The host
(Parrot OS) runs the backend, dashboard and ML; one Ubuntu Server 22.04 VM
(`victim-01`) runs the agent; a Kali VM (`attacker-01`) joins the isolated network
later for attack simulations.

```mermaid
flowchart LR
    Internet((Internet))

    subgraph Host["Parrot host (KVM / libvirt)"]
        Backend["backend uvicorn<br/>192.168.150.1:8000<br/>dashboard + ML"]
        NetDefault["libvirt network default<br/>NAT + internet<br/>installs/updates only"]
        NetLab["libvirt network edr-lab<br/>isolated, no forwarding<br/>bridge virbr-edr<br/>192.168.150.0/24<br/>host 192.168.150.1<br/>DHCP 192.168.150.100-199"]
    end

    subgraph Victim["victim-01 (Ubuntu Server 22.04)"]
        NICDefault["NIC 1: default"]
        NICEdr["NIC 2: edr-lab"]
        VictimAgent["edr-agent (root, auditd)<br/>edr-responder (dry-run, disabled)<br/>edr-benign@ profiles"]
    end

    subgraph Attacker["attacker-01 (Kali, later)"]
        KaliNic["NIC: edr-lab"]
    end

    Internet --- NetDefault
    NetDefault --- NICDefault
    NetLab --- NICEdr
    NetLab --- KaliNic
    VictimAgent -- "HTTP/JSON + heartbeats<br/>EDR_API_KEY" --> Backend
```

## Network rules

- `default` (NAT, internet) exists only so `victim-01` can install packages and apply
  updates. It carries no EDR telemetry.
- `edr-lab` is a libvirt network with no `<forward>` element (isolated, no NAT) on
  bridge `virbr-edr`, subnet `192.168.150.0/24`, host address `192.168.150.1`, DHCP
  pool `192.168.150.100-199`. All EDR traffic (agent -> backend, dashboard -> backend,
  later attacker -> victim attacks) uses this network.
- `lab/libvirt/edr-lab-net.xml` is the definition; `lab/host_setup.sh` (run with
  `sudo`) defines, starts and autostarts it idempotently and prints verification.
- The backend binds **only** to `192.168.150.1:8000` (`lab/backend_run.sh`; host/port
  configurable via `EDR_BACKEND_HOST` / `EDR_BACKEND_PORT`).
- Host tools, the dashboard and the victim agent use
  `EDR_BACKEND_URL=http://192.168.150.1:8000`.
- The API key is at least 32 hex characters, supplied from the environment or a
  root-only/private file (never committed to git). On the victim it lives in
  `/etc/mini-edr/agent.env` mode `0600 root:root`.

## Host and VM layout

| Component | Where | Notes |
|---|---|---|
| backend (`backend.api.main:app`) | host, `192.168.150.1:8000` | logs in `data/logs/`; wraps uvicorn in `systemd-inhibit` during collection |
| dashboard (`streamlit`) | host | `EDR_BACKEND_URL=http://192.168.150.1:8000` |
| ML training / dataset report | host | GPU on the laptop |
| `victim-01` | Ubuntu Server 22.04 VM, 2 vCPU / 3 GB RAM / 25 GB disk | NIC1 `default`, NIC2 `edr-lab`, OpenSSH installed |
| agent (`edr-agent.service`) | `victim-01`, root | `--process-source auditd --send --heartbeat`, `Restart=always` |
| responder (`edr-responder.service`) | `victim-01`, root | DRY-RUN default, unit disabled by default |
| benign generator (`edr-benign@.service`) | `victim-01` | `office-user`/`developer` -> `edruser`, `admin` -> `opsuser` |
| `attacker-01` | Kali VM on `edr-lab` (later) | joins `edr-lab` only |

## Provisioning flow (human-run)

1. Host setup: `sudo lab/host_setup.sh`, build bundle with `lab/build_bundle.sh`.
2. In virt-manager create `victim-01` (2 vCPU, 3 GB RAM, 25 GB disk) with two NICs:
   `default` and `edr-lab`, OpenSSH server installed.
3. Take snapshot `clean-base` before provisioning; after provisioning take snapshot
   `provisioned`.
4. Copy `dist/edr-agent-bundle.tar.gz`, its `.sha256`, and
   `lab/provision_victim.sh` to the VM over `default` (scp).
5. On the VM run `sudo bash provision_victim.sh --bundle /tmp/edr-agent-bundle.tar.gz`.
6. Start the backend on the host (`lab/backend_run.sh`), verify with
   `lab/healthcheck.sh`, then start benign profiles with `lab/benign_ctl.sh start`.

The exact copy-paste commands, 24 h collection plan, export/report/training commands
and troubleshooting table live in `lab/RUNBOOK.md`.

## Data and baseline quality

- The victim agent writes `/opt/mini-edr/data/benign_runs.jsonl` (start/end windows
  per profile) and spools failed batches under `/opt/mini-edr/data/agent_spool/`.
- Export on the host: `python -m ml.export_dataset --host victim-01 --since ... --until ...
  --id <name>`.
- Quality report: `python -m ml.dataset_report --host victim-01 --since ... --until ...
  --out data/reports/<id>.md` (duration, event mix sparklines, exe/pair discovery,
  heartbeat gaps, truncation/unknown-parent rates, benign-time rule hits, verdict).
- Models train on the host with `python -m ml.train --dataset <id> --model
  iforest|seq --device cuda`.
