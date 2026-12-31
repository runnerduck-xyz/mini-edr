# mini-edr L1 lab runbook

Copy-paste runbook for running the L1 lab: host backend + dashboard/ML on the
Parrot host, `victim-01` (Ubuntu Server 22.04) collecting benign baseline
telemetry over the isolated `edr-lab` network. Design and diagram: `docs/lab.md`.

Conventions:

- Run host commands **on the Parrot host**, from the repo root (`cd ~/mini-edr`).
- Run victim commands **inside `victim-01`** (SSH or virt-manager console).
- Replace `<...>` placeholders (only `VM_IP` normally) before running a block.
- All timestamps are UTC (`date -u`). Never echo the API key into git, shell
  history, or logs.

---

## 0. Host prerequisites (once)

The host needs KVM/libvirt/virt-manager, Python 3.11+, `systemd-inhibit`, `curl`
and `openssl` (Parrot dev machine already has them). Set up the repo venv and a
private API key file (>= 32 hex chars; `openssl rand -hex 32` gives 64):

```bash
cd ~/mini-edr
python3 -m venv .venv
. .venv/bin/activate
pip install -e .
pip install -r requirements.txt          # host backend + ML + dashboard

mkdir -p data/reports data/logs ~/.config/mini-edr
chmod 700 ~/.config/mini-edr
openssl rand -hex 32 > ~/.config/mini-edr/api.key
chmod 600 ~/.config/mini-edr/api.key
export EDR_API_KEY_FILE="$HOME/.config/mini-edr/api.key"

# sanity check without printing the key:
tr -d '\n' < "$EDR_API_KEY_FILE" | wc -c            # expect 64 (>= 32)
```

Keep `~/.config/mini-edr/api.key` for the whole lab. The same key is written into
the victim's `/etc/mini-edr/agent.env` during provisioning.

---

## 1. Host network setup (`edr-lab`)

```bash
cd ~/mini-edr
sudo lab/host_setup.sh
virsh net-list --all
ip -4 addr show dev virbr-edr
```

Expected: `edr-lab` has `Active: yes`, `Autostart: yes`, `Persistent: yes`, and
`virbr-edr` has `192.168.150.1/24`. The network is isolated (no `<forward>`); check
if you want:

```bash
sudo virsh net-dumpxml edr-lab | grep -i forward || echo "no forwarding (isolated)"
```

---

## 2. Create the `victim-01` VM in virt-manager

Open **virt-manager** → **Create a new virtual machine**:

1. Local install media: Ubuntu Server 22.04 ISO.
2. Memory: **3072 MiB** (3 GB); CPUs: **2 vCPU**.
3. Storage: **25 GB** (default qcow2 disk; snapshots need qcow2).
4. Name: `victim-01`.
5. Tick **Customize configuration before install** → **Add Hardware** →
   **Network** → Network source `edr-lab`, device model `virtio`.
   Keep the first NIC on `default`. Both NICs must be `virtio`.
6. Finish and install Ubuntu Server 22.04:
   - hostname `victim-01`;
   - create user `edr` (or note the username you choose and set `VM_USER`);
   - tick **Install OpenSSH server**.

After first boot, log in on the console and verify both networks:

```bash
hostnamectl --static                       # victim-01
ip -4 addr                                 # one default-NAT IP + one 192.168.150.100-199 IP
ip route                                   # default via the default-NAT gateway
                                           # 192.168.150.0/24 dev <edr-lab-NIC> ...
curl -sS --max-time 3 http://192.168.150.1:8000/health || true   # backend not started yet
```

On the **host**, find the VM's default-NAT IP and set shell variables for the
rest of this runbook:

```bash
sudo virsh domifaddr victim-01 --source lease   # pick the non-192.168.150.x lease
# or read `ip -4 addr` in the VM console and copy the default-NAT IP:
export VM_USER=edr
export VM_IP=<VM_DEFAULT_NAT_IP>
ssh "$VM_USER@$VM_IP" 'hostname; ip -4 addr'
```

If `ip route` shows a default route via `192.168.150.1`, the isolated NIC is
stealing the default route: in the VM give the `default` NIC a lower route metric
in its netplan YAML and run `sudo netplan apply` (troubleshooting table below).

---

## 3. Snapshot `clean-base`

Shut the VM down for a consistent disk snapshot:

```bash
sudo virsh shutdown victim-01
# wait until `sudo virsh domstate victim-01` says "shut off"
sudo virsh snapshot-create-as victim-01 clean-base "fresh Ubuntu 22.04 + 2 NICs"
sudo virsh snapshot-list victim-01
sudo virsh start victim-01
```

After reboot the default-NAT IP may change; refresh `VM_IP` with
`sudo virsh domifaddr victim-01 --source lease` (or the VM console) and check
`ssh "$VM_USER@$VM_IP" hostname` still works.

---

## 4. Build the bundle and copy it to the VM (over `default` NAT)

The bundle transfer uses the `default` NAT network (internet-facing); EDR traffic
uses `edr-lab` only.

```bash
cd ~/mini-edr
. .venv/bin/activate
lab/build_bundle.sh
cat dist/edr-agent-bundle.tar.gz.sha256

scp dist/edr-agent-bundle.tar.gz dist/edr-agent-bundle.tar.gz.sha256 \
    lab/provision_victim.sh "$VM_USER@$VM_IP:/tmp/"
ssh "$VM_USER@$VM_IP" 'ls -l /tmp/edr-agent-bundle.tar.gz* /tmp/provision_victim.sh'
```

---

## 5. Provision the victim and snapshot `provisioned`

```bash
ssh -t "$VM_USER@$VM_IP"
```

Inside the **victim** (it prompts for the API key without echoing it, and for the
backend URL — press Enter to accept `http://192.168.150.1:8000`):

```bash
sudo bash /tmp/provision_victim.sh --bundle /tmp/edr-agent-bundle.tar.gz
```

Paste the key from `~/.config/mini-edr/api.key` (keep it out of chat/history).
The script verifies the bundle sha256 first, installs packages, sets hostname and
users (`edruser`, `opsuser`), unpacks `/opt/mini-edr`, creates the venv, writes
`/etc/mini-edr/agent.env` (0600 root), installs audit + systemd units, and starts
`edr-agent` with `edr-responder` left disabled (DRY-RUN).

Verify inside the victim:

```bash
hostnamectl --static                              # victim-01
stat -c '%a %U:%G' /etc/mini-edr/agent.env        # 600 root:root
systemctl is-active edr-agent auditd              # active / active
systemctl is-enabled edr-agent                    # enabled
systemctl is-enabled edr-responder || true        # disabled
systemctl is-active edr-responder || true         # inactive
sudo auditctl -l | head
ip -4 addr show | grep 192.168.150                # edr-lab address
exit
```

Back on the **host**, take the `provisioned` snapshot:

```bash
sudo virsh shutdown victim-01
# wait until `sudo virsh domstate victim-01` says "shut off"
sudo virsh snapshot-create-as victim-01 provisioned "provisioned mini-edr agent (DRY-RUN)"
sudo virsh list --all
sudo virsh start victim-01
```

Refresh `VM_IP` if it changed. Note: `provisioned` contains
`/etc/mini-edr/agent.env` (the API key), so treat snapshots/VM images as secrets.

---

## 6. Start the backend (host), dashboard, and healthcheck

**Terminal A — backend** (foreground, wrapped in `systemd-inhibit` to prevent
idle/sleep/lid-switch suspend; logs append to `data/logs/backend.log`):

```bash
cd ~/mini-edr
. .venv/bin/activate
export EDR_API_KEY_FILE="$HOME/.config/mini-edr/api.key"
export EDR_BACKEND_URL="http://192.168.150.1:8000"
lab/backend_run.sh
```

Check it listens **only** on `192.168.150.1:8000` (another terminal):

```bash
ss -ltnp | grep ':8000'
curl -sS http://192.168.150.1:8000/health && echo
tail -f ~/mini-edr/data/logs/backend.log
```

**Terminal B — healthcheck** (repeat after collection starts too):

```bash
cd ~/mini-edr
. .venv/bin/activate
export EDR_API_KEY_FILE="$HOME/.config/mini-edr/api.key"
export EDR_BACKEND_URL="http://192.168.150.1:8000"
lab/healthcheck.sh
```

Expected shortly after the backend is up: backend health OK, `victim-01`
heartbeat age < 120 s, spool 0 bytes, disk free >= 1024 MB. `events/min` becomes
> 0 once benign activity is running (next step).

From the victim, confirm the EDR path works (`edr-lab` only):

```bash
ssh "$VM_USER@$VM_IP" 'curl -sS --max-time 3 http://192.168.150.1:8000/health; echo'
```

Optional dashboard (Terminal C):

```bash
cd ~/mini-edr
. .venv/bin/activate
export EDR_API_KEY="$(cat "$HOME/.config/mini-edr/api.key")"
export EDR_BACKEND_URL="http://192.168.150.1:8000"
streamlit run dashboard/app.py
```

---

## 7. Start benign activity generators on the victim

```bash
ssh -t "$VM_USER@$VM_IP"
sudo /opt/mini-edr/lab/benign_ctl.sh start
sudo /opt/mini-edr/lab/benign_ctl.sh status
```

Expected: `office-user`, `developer` (run as `edruser`) and `admin` (run as
`opsuser`) are `active=active` with `stop_file=absent`. They run in
`/tmp/edr_sandbox`, log start/end windows to
`/opt/mini-edr/data/benign_runs.jsonl`, and never receive the API key. Leave
`edr-responder` disabled/DRY-RUN for baseline collection. On the host, run
`lab/healthcheck.sh` again: events/min should now be > 0.

---

## 8. 24-hour collection plan

Use `tmux` on the host (`tmux new -s edr-collect`) so closing a terminal does not
kill the backend or the check loop. Keep the laptop plugged in; `backend_run.sh`
inhibits idle/sleep/lid-switch while it is alive.

**T+0 — record start, start hourly healthcheck loop (Terminal B):**

```bash
cd ~/mini-edr
. .venv/bin/activate
export EDR_API_KEY_FILE="$HOME/.config/mini-edr/api.key"
export EDR_BACKEND_URL="http://192.168.150.1:8000"
START="$(date -u +%Y-%m-%dT%H:%M:%S.000Z)"
echo "$START" | tee data/reports/l1-start.txt

for hour in $(seq 0 24); do
  {
    echo "=== hour $hour — $(date -u +%Y-%m-%dT%H:%M:%SZ) ==="
    lab/healthcheck.sh || echo "HEALTHCHECK FAILED — inspect data/logs/backend.log and victim journal"
  } 2>&1 | tee -a data/reports/healthcheck-24h.log
  if [ "$hour" -lt 24 ]; then sleep 3600; fi
done
```

**Checklist**

| When | Action |
|---|---|
| T+0 | Backend running (Terminal A, `systemd-inhibit`), benign profiles active on victim, `START` saved |
| T+5 min | `lab/healthcheck.sh`: all `OK`; `events/min` > 0; no new entries in `journalctl -u edr-agent` errors |
| Every hour | Check the loop output for `FAIL`; on failure fix before continuing (troubleshooting table). Healthy run should have 0 heartbeat gaps > 2 min |
| T+12 h | On host `df -h data/`; on victim `df -h /opt` and `systemctl status edr-agent auditd`; `lab/benign_ctl.sh status` |
| T+24 h | Stop collection (section 9) |

Do not enable `edr-responder` and do not run attack tools during this baseline
run. Transient `events/min` dips are fine if heartbeats stay healthy; a heartbeat
age > 120 s or spool > 5 MiB is a real problem.

---

## 9. Stop collection

1. Stop benign generators gracefully (writes their end records):

```bash
ssh -t "$VM_USER@$VM_IP" 'sudo /opt/mini-edr/lab/benign_ctl.sh stop; sudo /opt/mini-edr/lab/benign_ctl.sh status'
```

2. Wait ~60 s for the agent to flush the last batch and send a final heartbeat.
3. Record the end timestamp on the host:

```bash
cd ~/mini-edr
END="$(date -u +%Y-%m-%dT%H:%M:%S.000Z)"
echo "$END" | tee data/reports/l1-end.txt
```

4. Stop the backend in Terminal A with **Ctrl+C** (lets uvicorn exit cleanly) and
   stop the healthcheck loop in Terminal B with **Ctrl+C** if still running.
5. Leave `victim-01` running for export/fetch, or shut it down after step 10:
   `sudo virsh shutdown victim-01`.

---

## 10. Copy benign log, export dataset, build quality report (host)

Run on the **host** with the repo venv activated:

```bash
cd ~/mini-edr
. .venv/bin/activate
scp "$VM_USER@$VM_IP:/opt/mini-edr/data/benign_runs.jsonl" data/benign_victim-01.jsonl
START="$(cat data/reports/l1-start.txt)"
END="$(cat data/reports/l1-end.txt)"

python -m ml.export_dataset --host victim-01 --since "$START" --until "$END" \
    --id l1-baseline-01 --description "L1 24h benign baseline (victim-01)"

python -m ml.dataset_report --host victim-01 --since "$START" --until "$END" \
    --out data/reports/l1-baseline-01.md \
    --benign-log data/benign_victim-01.jsonl

cat data/reports/l1-baseline-01.md
```

Review the report before training:

- **Verdict: OK** — >= 6 h of data, no new `(parent_exe, exe)` pair discovered in
  the last 2 h, no rule id fired > 20 times in benign time. Safe to train.
- **Verdict: NEEDS ATTENTION** — read the warnings: extend collection if < 6 h or
  pairs are still appearing; inspect the listed benign-time rule hits and tune
  rules/allowlist if a rule fires > 20 times.

Also confirm `data/registry.json` lists dataset `l1-baseline-01` and record the
dataset/report paths + sha256 in `HISTORY.md` (AGENTS.md rule 14).

---

## 11. GPU training on the host

Use the same host repo venv (CUDA torch build in `requirements.txt`):

```bash
cd ~/mini-edr
. .venv/bin/activate
python -c "import torch; print(torch.__version__, torch.cuda.is_available())"  # expect +cu126 True

python -m ml.train --dataset l1-baseline-01 --model iforest --id iforest-l1-01
python -m ml.train --dataset l1-baseline-01 --model seq --id seq-l1-01 --device cuda --epochs 20

ls -lh models/iforest-l1-01 models/seq-l1-01
cat models/seq-l1-01/metadata.json | python -m json.tool | head -60
```

Training writes `models/<id>/` (gitignored) with `metadata.json` (dataset id,
metrics, device) and registers the model in `data/registry.json`. Check
`benign_alert_rates` and `recommended_threshold` in `metadata.json` before setting
`ml_models` (or the legacy `ml_model`) / `ml_signal_min_score`.

---

## 11b. Optional: attack simulations on the victim (S12b)

The bundle includes the safe `attacks/` package (it is standard-library only). Run the
simulations **inside `victim-01`** so the agent sees them, using a sandbox under
`/tmp/edr_sandbox` (the agent's `file_watch` already covers `/tmp/edr_sandbox`).

```bash
# inside victim-01 (e.g. via the NAT address or the VM console)
cd /opt/mini-edr
python3 -m attacks.run --list                       # 11 scenarios + expected detections
python3 -m attacks.run --scenario A04 --dry-run    # print the exact commands, run nothing
python3 -m attacks.run --scenario A06              # recon burst (fast, no network)
python3 -m attacks.run --scenario A04 --lab-ip 127.0.0.1
# keep a sandbox for inspection:
python3 -m attacks.run --scenario A06 --keep --log /opt/mini-edr/data/attack_runs.jsonl
```

Notes:
- `--lab-ip` must be loopback or RFC1918; the runner refuses anything else.
- Every run appends `start` and `end` records (`run_id`, scenario, techniques, expected
  detections, commands, exit codes, `cleaned_up`) to `data/attack_runs.jsonl` (pass
  `--log` if `/opt/mini-edr/data` is not writable by your user).
- A04/A10 start sandbox HTTP + callback listeners on `--lab-ip`; C001's last step needs
  a public destination, so on the private `edr-lab` network expect `R002`/`R004` but
  not `C001`.
- A02 temporarily adds one line to the invoking user's crontab and restores it.
- Watch the results on the host dashboard (Incidents / Detection coverage) or with
  `curl -H "X-API-Key: $EDR_API_KEY" http://192.168.150.1:8000/signals`.

---

## 12. Reset or repeat a run

```bash
sudo virsh snapshot-revert victim-01 provisioned --running   # reset agent VM for a fresh run
# or start completely from a clean OS install:
sudo virsh snapshot-revert victim-01 clean-base --running    # then repeat sections 4-5
```

After a revert, refresh `VM_IP` (`sudo virsh domifaddr victim-01 --source lease`)
and rerun `lab/healthcheck.sh`. Host data is kept across VM reverts; use
`--since/--until` per run or export a new dataset id.

---

## Troubleshooting

| Symptom | Likely cause | Fix |
|---|---|---|
| `host_setup.sh` says "must be run as root" or `virsh` permission denied | missing `sudo` / libvirt group | run `sudo lab/host_setup.sh`; on the host add yourself to `libvirt` only if you want non-sudo `virsh` (log out/in) |
| `edr-lab` network missing or inactive | not defined / host rebooted without autostart | rerun `sudo lab/host_setup.sh`; check `virsh net-list --all` and `virsh net-info edr-lab` |
| VM has no internet / `apt-get update` fails | default NIC not on `default` network | virt-manager → VM details → NIC 1 → source `default`, link up; check `ip route` and DNS (`resolvectl status`) in VM |
| VM has no `192.168.150.x` address | second NIC not on `edr-lab` | add NIC with source `edr-lab`, model `virtio`; inside VM check `ip -4 addr`, `netplan`/`systemctl restart systemd-networkd` |
| SSH/scp to VM hangs or uses wrong interface | wrong `VM_IP` or edr-lab has stolen default route | set `VM_IP` to the default-NAT lease from `virsh domifaddr`; in VM ensure default route uses NAT NIC (lower route metric in netplan, `sudo netplan apply`) |
| `scp` fails / changes after VM reboot | DHCP gave a new NAT IP | refresh `VM_IP` with `sudo virsh domifaddr victim-01 --source lease` |
| `provision_victim.sh` says "bundle sha256 mismatch" | missing/stale sidecar or transfer corrupt | rebuild with `lab/build_bundle.sh`, copy **both** `edr-agent-bundle.tar.gz` and `.sha256` to `/tmp/` |
| `provision_victim.sh` says "EDR_API_KEY must be at least 32 hex" | key too short or not hex | use `openssl rand -hex 32 > ~/.config/mini-edr/api.key`, paste that at the prompt |
| Provision fails in `apt-get` | no internet on default NIC | fix default NAT network/route, rerun `sudo bash /tmp/provision_victim.sh --bundle /tmp/edr-agent-bundle.tar.gz` (idempotent) |
| Backend log shows "Address already in use" | port 8000 taken | `ss -ltnp \| grep :8000`; stop old backend or set `EDR_BACKEND_PORT` (and update victim `EDR_BACKEND_URL`) |
| `backend_run.sh` fails "cannot import uvicorn" | venv not active / deps missing | `cd ~/mini-edr && . .venv/bin/activate && pip install -r requirements.txt` |
| Healthcheck: backend health fails | backend not running or bound wrong address | start `lab/backend_run.sh`; `ss -ltnp \| grep :8000` must show `192.168.150.1:8000`; `tail data/logs/backend.log` |
| Victim `curl http://192.168.150.1:8000/health` fails | backend not started, host firewall, or edr-lab NIC/route issue | start backend; on host check `ip -4 addr show virbr-edr`; in VM check `ip route get 192.168.150.1`; host `sudo nft list ruleset`/ufw should not block `virbr-edr` |
| Healthcheck: no heartbeat / stale heartbeat | `edr-agent` down, wrong key (401), or backend unreachable | on victim `systemctl status edr-agent`, `journalctl -u edr-agent -n 50 --no-pager`; check `/etc/mini-edr/agent.env` exists mode 600; check backend log for 401; verify both clocks with `timedatectl` |
| Healthcheck: events/min 0 or too low | benign profiles not running; auditd rules missing | `sudo /opt/mini-edr/lab/benign_ctl.sh status` and `start`; on victim `systemctl is-active auditd`, `sudo auditctl -l`; reinstall rules with `sudo /opt/mini-edr/scripts/audit/install_rules.sh` |
| Healthcheck: spool size growing | backend unreachable or API key mismatch | fix backend/key; agent spools and resends oldest first. Credentials for agent: `/etc/mini-edr/agent.env` |
| `edr-benign@*.service` inactive / restarting | wrong user, data dir permissions, or block file | `journalctl -u edr-benign@office-user.service -n 50 --no-pager`; rerun `provision_victim.sh` to restore `/opt/mini-edr/data` group `edr`/setgid and users; `lab/benign_ctl.sh start` removes stale stop files |
| Audit rule changes not loaded | auditd in immutable mode (`enabled 2`) | `sudo auditctl -s`; reboot the VM, then `sudo auditctl -l` |
| `dataset_report` says no benign runs for host | benign log not copied or hostname mismatch | `scp "$VM_USER@$VM_IP:/opt/mini-edr/data/benign_runs.jsonl" data/benign_victim-01.jsonl` and pass `--benign-log`; check `hostname` in VM is `victim-01` |
| Report verdict NEEDS ATTENTION: < 6 hours | collection window too short | collect at least 6 h (plan is 24 h) |
| Report verdict NEEDS ATTENTION: new pair in last 2 h | baseline was still changing at the end | extend collection until pairs stop appearing, or restart a fresh 24 h run from `provisioned` |
| Report verdict NEEDS ATTENTION: rule fired > 20 times in benign time | noisy rule/chain/IOC false positives | read the 3 sample cmdlines in the report, tune/allowlist the rule, re-export/report or collect more benign data |
| `ml.export_dataset` exports 0 events | wrong host/window or backend had a different DB | check `--host victim-01` matches stored host and UTC `--since/--until`; on host confirm `ls -lh data/edr.db` (or `EDR_DB_PATH`) |
| `python -m ml.train ... --device cuda` fails "CUDA unavailable" | CPU-only torch installed or no GPU | install `requirements.txt` (CUDA 12.6 build) on the GPU host; or use `--device cpu`; check `torch.cuda.is_available()` |
| VM suspends host/laptop during collection | backend not running under inhibit | keep `lab/backend_run.sh` running (it wraps `systemd-inhibit`); `systemd-inhibit --list` should list the uvicorn process |
| Snapshot creation fails | disk is raw, VM name wrong, or insufficient free space | virt-manager qcow2 disk required; check `sudo virsh snapshot-list victim-01`, `df -h` on the libvirt storage pool |

Safety reminders:

- `edr-responder.service` stays disabled and runs DRY-RUN unless `--enforce` is
  explicitly added; never enable real response on the dev host.
- The `edr-lab` network is isolated; only bundle/package transfers go over
  `default` NAT.
- Never commit `~/.config/mini-edr/api.key`, `/etc/mini-edr/agent.env`, VM
  images/snapshots, `data/`, `models/` or `dist/` (all are gitignored or outside
  the repo).
