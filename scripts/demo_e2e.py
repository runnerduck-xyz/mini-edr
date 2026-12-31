"""End-to-end demo: real backend + trained ML models + synthetic stream over HTTP.

What it does (all with real components, no mocks):
1. checks that the ML models configured in ``config.yaml`` (``ml_models``) exist;
2. starts the real FastAPI backend (uvicorn) on a free local port with a throwaway
   SQLite database (``EDR_DB_PATH``);
3. generates a clearly SYNTHETIC labeled stream with ``eval.simulator`` (benign
   sessions + one session per attack scenario A01-A11);
4. sends the events to ``POST /ingest`` in batches and waits for the background
   detection pipeline (IOC + rules + chains + both ML models) to finish;
5. prints stats, signals by layer/rule and incidents;
6. approves every pending response (approval mode), runs the real responder CLI in
   DRY-RUN mode (never ``--enforce``, so nothing is killed/quarantined/isolated) and
   prints the "would have contained" summary;
7. verifies every dashboard page renders against the live backend (Streamlit AppTest).

All data is SYNTHETIC. The backend is stopped when the script exits unless
``--serve SECONDS`` keeps it alive so you can open the dashboard, or ``--keep`` keeps
the temporary database folder.

Run:
    python scripts/demo_e2e.py
    python scripts/demo_e2e.py --keep
    python scripts/demo_e2e.py --serve 300
"""

from __future__ import annotations

import argparse
import json
import logging
import os
import secrets
import shutil
import socket
import subprocess
import sys
import tempfile
import time
from collections import Counter
from contextlib import contextmanager
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Callable, Iterator, Sequence

import httpx
import yaml

REPO_ROOT = Path(__file__).resolve().parent.parent
DASHBOARD_PAGES = (
    "Overview",
    "Incidents",
    "Process explorer",
    "Detection coverage",
    "ML view",
    "System health",
)
INGEST_BATCH = 500


def _now_iso() -> str:
    return (
        datetime.now(timezone.utc)
        .isoformat(timespec="milliseconds")
        .replace("+00:00", "Z")
    )


def _iso_epoch(ts: str) -> float:
    return datetime.fromisoformat(ts.replace("Z", "+00:00")).timestamp()


def _remove_tree(path: Path, *, attempts: int = 10, delay: float = 0.3) -> None:
    """Remove a temp folder, retrying briefly: Windows releases handles asynchronously."""
    for attempt in range(attempts):
        if not path.exists():
            return
        try:
            shutil.rmtree(path)
            return
        except OSError:
            if attempt == attempts - 1:
                return
            time.sleep(delay)


def _free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


def _wait_for_health(
    base_url: str, process: subprocess.Popen[str], log_path: Path, timeout: float = 60.0
) -> None:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if process.poll() is not None:
            detail = (
                log_path.read_text(encoding="utf-8", errors="replace")[-2000:]
                if log_path.exists()
                else ""
            )
            raise RuntimeError(
                f"backend exited early with code {process.returncode}:\n{detail}"
            )
        try:
            response = httpx.get(f"{base_url}/health", timeout=1.0)
            if response.status_code == 200:
                return
        except httpx.HTTPError:
            pass
        time.sleep(0.2)
    raise TimeoutError(f"backend did not become healthy within {timeout:g}s")


@contextmanager
def demo_backend(
    work_dir: Path, api_key: str
) -> Iterator[tuple[str, Path, Path]]:
    """Start uvicorn with a throwaway DB; yields (base_url, db_path, log_path)."""
    port = _free_port()
    base_url = f"http://127.0.0.1:{port}"
    db_path = work_dir / "edr.db"
    log_path = work_dir / "backend.log"
    env = {**os.environ, "EDR_API_KEY": api_key, "EDR_DB_PATH": str(db_path)}
    log_handle = log_path.open("w", encoding="utf-8")
    process = subprocess.Popen(
        [
            sys.executable,
            "-m",
            "uvicorn",
            "backend.api.main:app",
            "--host",
            "127.0.0.1",
            "--port",
            str(port),
            "--log-level",
            "warning",
        ],
        cwd=str(REPO_ROOT),
        env=env,
        stdout=log_handle,
        stderr=subprocess.STDOUT,
        text=True,
    )
    try:
        _wait_for_health(base_url, process, log_path)
        yield base_url, db_path, log_path
    finally:
        if process.poll() is None:
            process.terminate()
            try:
                process.wait(timeout=10)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait(timeout=10)
        log_handle.close()


def _ingest_stream(
    client: httpx.Client,
    events: list[dict[str, Any]],
    *,
    out: Callable[[str], None],
) -> dict[str, int]:
    totals = {"accepted": 0, "duplicates": 0, "rejected": 0}
    n_batches = (len(events) + INGEST_BATCH - 1) // INGEST_BATCH
    for index, start in enumerate(range(0, len(events), INGEST_BATCH), start=1):
        batch = events[start : start + INGEST_BATCH]
        response = client.post("/ingest", json=batch)
        response.raise_for_status()
        body = response.json()
        rejected = body.get("rejected") or []
        totals["accepted"] += int(body.get("accepted", 0))
        totals["duplicates"] += int(body.get("duplicates", 0))
        totals["rejected"] += len(rejected)
        out(
            f"   batch {index}/{n_batches}: accepted={body.get('accepted')} "
            f"duplicates={body.get('duplicates')} rejected={len(rejected)}"
        )
    return totals


def wait_for_detection(
    client: httpx.Client,
    expected_events: int,
    *,
    min_signals: int = 0,
    stable_seconds: float = 1.5,
    timeout: float = 90.0,
) -> tuple[dict[str, Any], list[dict[str, Any]], list[dict[str, Any]]]:
    """Poll until all events are stored, signals exist and counts stop changing.

    The first detection call loads the models and initializes CUDA, which can take
    several seconds, so the stable window starts only once at least `min_signals`
    signals are visible.
    """
    deadline = time.monotonic() + timeout
    last_snapshot: tuple[int, int, int] | None = None
    stable_since: float | None = None
    while time.monotonic() < deadline:
        stats = client.get("/stats").json()
        signals = client.get("/signals", params={"limit": 5000}).json().get("signals", [])
        incidents = client.get("/incidents", params={"limit": 1000}).json().get("incidents", [])
        snapshot = (int(stats.get("total", 0)), len(signals), len(incidents))
        ready = snapshot[0] >= expected_events and snapshot[1] >= min_signals
        if ready:
            if snapshot == last_snapshot:
                if stable_since is not None and time.monotonic() - stable_since >= stable_seconds:
                    return stats, signals, incidents
            else:
                last_snapshot = snapshot
                stable_since = time.monotonic()
        time.sleep(0.2)
    raise TimeoutError(
        f"detection did not settle within {timeout:g}s "
        f"(last snapshot: events/signals/incidents={last_snapshot})"
    )


def build_responder_config(
    base_config: dict[str, Any], *, host: str, base_url: str, work_dir: Path
) -> dict[str, Any]:
    """Temp config for the responder CLI: same safety settings, local backend/state."""
    config = dict(base_config)
    config.update(
        {
            "host": host,
            "backend_url": base_url,
            "db_path": str(work_dir / "edr.db"),
            "spool_dir": str(work_dir / "agent_spool"),
            "quarantine_dir": str(work_dir / "quarantine"),
            "state_dir": str(work_dir / "responder_state"),
            "dry_run": True,
        }
    )
    for key in ("spool_dir", "quarantine_dir", "state_dir"):
        Path(config[key]).mkdir(parents=True, exist_ok=True)
    return config


def run_responder_dry_run(
    *,
    base_url: str,
    api_key: str,
    host: str,
    work_dir: Path,
    base_config: dict[str, Any],
    out: Callable[[str], None],
) -> list[dict[str, Any]]:
    """Run the real `agent.responder` CLI once in DRY-RUN mode (no --enforce)."""
    config = build_responder_config(
        base_config, host=host, base_url=base_url, work_dir=work_dir
    )
    config_path = work_dir / "responder_config.yaml"
    config_path.write_text(yaml.safe_dump(config, sort_keys=True), encoding="utf-8")
    completed = subprocess.run(
        [
            sys.executable,
            "-m",
            "agent.responder",
            "--once",
            "--no-heartbeat",
            "--config",
            str(config_path),
        ],
        cwd=str(REPO_ROOT),
        env={**os.environ, "EDR_API_KEY": api_key},
        capture_output=True,
        text=True,
        timeout=180,
    )
    outcomes: list[dict[str, Any]] = []
    for line in completed.stdout.splitlines():
        stripped = line.strip()
        if not stripped:
            continue
        if stripped.startswith("{"):
            try:
                outcomes.append(json.loads(stripped))
                continue
            except json.JSONDecodeError:
                pass
        out(f"   responder: {stripped}")
    if completed.returncode != 0:
        raise RuntimeError(
            f"responder CLI exited with {completed.returncode}:\n{completed.stderr}"
        )
    for item in outcomes:
        outcome = item.get("outcome") or {}
        out(
            f"   {item.get('action'):<16} status={item.get('status'):<8} "
            f"success={outcome.get('success')} detail={outcome.get('detail')}"
        )
    return outcomes


def verify_dashboard(
    *, base_url: str, api_key: str, out: Callable[[str], None]
) -> list[dict[str, Any]]:
    """Render every dashboard page against the live backend with Streamlit AppTest."""
    try:
        from streamlit.testing.v1 import AppTest
    except Exception as exc:  # pragma: no cover - streamlit is a pinned dependency
        out(f"   dashboard check skipped: {type(exc).__name__}: {exc}")
        return []

    previous_key = os.environ.get("EDR_API_KEY")
    previous_url = os.environ.get("EDR_BACKEND_URL")
    os.environ["EDR_API_KEY"] = api_key
    os.environ["EDR_BACKEND_URL"] = base_url
    # AppTest runs the script in bare mode; hide Streamlit's noisy "missing
    # ScriptRunContext" warnings so the demo output stays readable. Errors still show.
    previous_disable = logging.root.manager.disable
    logging.disable(logging.WARNING)
    results: list[dict[str, Any]] = []
    try:
        app_path = str(REPO_ROOT / "dashboard" / "app.py")
        for page in DASHBOARD_PAGES:
            test = AppTest.from_file(app_path, default_timeout=90)
            test.run()
            if test.exception:
                exceptions = [str(item.value) for item in test.exception]
                results.append(
                    {"page": page, "ok": False, "exceptions": exceptions, "errors": []}
                )
                out(f"   {page:<20} FAILED: {exceptions}")
                continue
            test.sidebar.radio[0].set_value(page).run()
            exceptions = [str(item.value) for item in test.exception]
            errors = [str(item.value) for item in test.error]
            titles = [str(item.value) for item in test.title]
            ok = not exceptions and not errors
            results.append(
                {"page": page, "ok": ok, "exceptions": exceptions, "errors": errors}
            )
            out(
                f"   {page:<20} {'OK' if ok else 'FAILED'} "
                f"(title={titles[-1] if titles else '-'}; exceptions={len(exceptions)}; errors={len(errors)})"
            )
    finally:
        logging.disable(previous_disable)
        if previous_key is None:
            os.environ.pop("EDR_API_KEY", None)
        else:
            os.environ["EDR_API_KEY"] = previous_key
        if previous_url is None:
            os.environ.pop("EDR_BACKEND_URL", None)
        else:
            os.environ["EDR_BACKEND_URL"] = previous_url
    return results


def run_demo(
    *,
    seed: int = 42,
    benign_sessions: int = 20,
    attack_sessions: int = 11,
    keep: bool = False,
    check_dashboard: bool = True,
    serve_seconds: float = 0.0,
    out: Callable[[str], None] = print,
) -> dict[str, Any]:
    """Run the whole demo and return a summary dict (also usable from tests)."""
    from agent.config import load_config, resolve_ml_models
    from eval.simulator import generate_labeled_events

    config = load_config()
    model_specs = resolve_ml_models(config)

    out("=== mini-edr end-to-end demo (SYNTHETIC stream, real backend) ===")
    out("[1/8] checking configuration and trained ML models")
    out(
        f"   ml_models={model_specs} ml_signal_min_score={config.get('ml_signal_min_score')} "
        f"ml_can_raise_incident_alone={config.get('ml_can_raise_incident_alone')}"
    )
    out(
        f"   models_dir={config['models_dir']} registry={config['registry_path']}"
    )
    missing: list[str] = []
    for spec in model_specs:
        metadata_path = Path(config["models_dir"]) / spec / "metadata.json"
        if not metadata_path.exists():
            missing.append(spec)
            continue
        metadata = json.loads(metadata_path.read_text(encoding="utf-8"))
        metrics = metadata.get("metrics", {})
        out(
            f"   model {metadata.get('id', spec)} ({metadata.get('algorithm')}): "
            f"sha256={str(metadata.get('sha256', ''))[:12]} "
            f"roc_auc={metrics.get('roc_auc')} recall={metrics.get('attack_recall')} "
            f"benign_alert_rate={metrics.get('benign_alert_rate')} "
            f"threshold={metadata.get('threshold')}"
        )
    if not model_specs or missing:
        raise RuntimeError(
            "ML models missing from "
            f"{config['models_dir']}: {missing or model_specs}. Train them first:\n"
            "  python -m ml.train --synthetic --model iforest --id iforest-synth-v2 --seed 42\n"
            "  python -m ml.train --synthetic --model seq --id seq-synth-v2 --seed 42 --device auto"
        )

    work_dir = Path(tempfile.mkdtemp(prefix="mini_edr_demo_"))
    api_key = secrets.token_hex(16)
    cleanup = not (keep or serve_seconds > 0)
    summary: dict[str, Any] = {
        "work_dir": str(work_dir),
        "synthetic": True,
        "ml_models": model_specs,
    }
    try:
        with demo_backend(work_dir, api_key) as (base_url, db_path, _log_path):
            out(f"[2/8] backend started on {base_url} (db: {db_path})")
            headers = {"X-API-Key": api_key}
            with httpx.Client(base_url=base_url, headers=headers, timeout=60.0) as client:
                # Shift the stream so it ends a few minutes ago (nicer dashboard
                # timeline); the offset does not change event ids or commands.
                preview = generate_labeled_events(
                    seed=seed,
                    n_benign_sessions=benign_sessions,
                    n_attack_sessions=attack_sessions,
                )
                span = _iso_epoch(preview[-1].event.ts) - _iso_epoch(preview[0].event.ts)
                start = (
                    datetime.now(timezone.utc)
                    - timedelta(seconds=span)
                    - timedelta(minutes=5)
                )
                items = generate_labeled_events(
                    seed=seed,
                    n_benign_sessions=benign_sessions,
                    n_attack_sessions=attack_sessions,
                    start_ts=start.strftime("%Y-%m-%dT%H:%M:%S.000Z"),
                )
                benign_count = sum(1 for item in items if item.label == "benign")
                attack_count = sum(1 for item in items if item.label == "attack")
                out(
                    f"[3/8] generated SYNTHETIC stream: {benign_sessions} benign + "
                    f"{attack_sessions} attack sessions -> {len(items)} events "
                    f"({benign_count} benign, {attack_count} attack)"
                )
                events = [item.event.model_dump(mode="json") for item in items]
                out(f"[4/8] sending events to POST /ingest in batches of {INGEST_BATCH}")
                totals = _ingest_stream(client, events, out=out)
                out(f"   total: {totals}")
                summary["events_ingested"] = totals["accepted"]
                summary["events_benign"] = benign_count
                summary["events_attack"] = attack_count

                out("[5/8] waiting for background detection")
                stats, signals, incidents = wait_for_detection(
                    client,
                    expected_events=len(events),
                    min_signals=1 if attack_sessions > 0 else 0,
                )
                by_layer = Counter(signal["layer"] for signal in signals)
                by_rule = Counter(
                    f"{signal['layer']}:{signal['rule_id']}" for signal in signals
                )
                by_state = Counter(incident["state"] for incident in incidents)
                out(
                    f"   stats: total={stats.get('total')} by_type={stats.get('by_type')} "
                    f"by_host={stats.get('by_host')}"
                )
                out(f"   signals: {len(signals)} by_layer={dict(sorted(by_layer.items()))}")
                out(
                    "   signals by rule: "
                    + ", ".join(f"{rule}={count}" for rule, count in sorted(by_rule.items()))
                )
                out(f"   incidents: {len(incidents)} by_state={dict(sorted(by_state.items()))}")
                top_incidents = sorted(
                    incidents, key=lambda inc: float(inc.get("risk_score", 0.0)), reverse=True
                )
                for incident in top_incidents[:12]:
                    layers = sorted(
                        {signal["layer"] for signal in incident.get("signals", [])}
                    )
                    out(
                        f"   - {incident['incident_id'][:8]} risk={incident.get('risk_score', 0):.2f} "
                        f"state={incident.get('state')} signals={len(incident.get('signals', []))} "
                        f"layers={','.join(layers)} techniques={','.join(incident.get('techniques') or [])}"
                    )
                    out(f"     {incident.get('summary')}")
                summary.update(
                    {
                        "signals_total": len(signals),
                        "signals_by_layer": dict(sorted(by_layer.items())),
                        "signals_by_rule": dict(sorted(by_rule.items())),
                        "incidents_total": len(incidents),
                        "incidents_by_state": dict(sorted(by_state.items())),
                    }
                )

                out("[6/8] approving pending responses (response_mode=approval)")
                pending = client.get("/responses/pending").json().get("responses", [])
                pending_by_action = Counter(row["action"] for row in pending)
                out(
                    f"   pending: {len(pending)} {dict(sorted(pending_by_action.items()))}"
                )
                approved = 0
                for row in pending:
                    response = client.post(
                        f"/responses/{row['response_id']}/approve",
                        json={"approver": "demo-e2e"},
                    )
                    response.raise_for_status()
                    approved += 1
                out(f"   approved {approved} response(s) via POST /responses/<id>/approve")
                summary["pending_approved"] = approved

                out("[7/8] running responder CLI in DRY-RUN mode (no --enforce)")
                out(
                    "   note: kill_process checks /proc/<pid>; synthetic pids are not running "
                    "processes, so the guard refuses them (expected). isolate_host prints the "
                    "planned nftables rules and succeeds as a dry-run."
                )
                outcomes = run_responder_dry_run(
                    base_url=base_url,
                    api_key=api_key,
                    host="synthetic-host",
                    work_dir=work_dir,
                    base_config=config,
                    out=out,
                )
                statuses = Counter(item.get("status", "unknown") for item in outcomes)
                summary["responder_results"] = dict(sorted(statuses.items()))
                out(f"   responder statuses: {dict(sorted(statuses.items()))}")

                out('[8/8] "would have contained" summary (dry-run only)')
                simulated_total = 0
                simulated_incidents: list[dict[str, Any]] = []
                for incident in sorted(
                    incidents,
                    key=lambda inc: float(inc.get("risk_score", 0.0)),
                    reverse=True,
                ):
                    detail = client.get(f"/incidents/{incident['incident_id']}").json()
                    would = int(detail.get("would_have_contained", 0))
                    if would <= 0:
                        continue
                    simulated_total += would
                    simulated_incidents.append(
                        {
                            "incident_id": detail["incident_id"],
                            "risk_score": detail.get("risk_score"),
                            "would_have_contained": would,
                            "simulated_actions": [
                                {
                                    "action": action.get("action"),
                                    "target": action.get("target"),
                                    "detail": action.get("detail"),
                                }
                                for action in detail.get("simulated_actions", [])
                            ],
                        }
                    )
                    out(
                        f"   - {detail['incident_id'][:8]} risk={detail.get('risk_score', 0):.2f}: "
                        f"{would} dry-run action(s)"
                    )
                    for action in detail.get("simulated_actions", []):
                        out(
                            f"       {action.get('action')} -> {action.get('target')}: "
                            f"{action.get('detail')}"
                        )
                if simulated_total == 0:
                    out("   no dry-run actions were recorded")
                summary["would_have_contained"] = simulated_total
                summary["simulated_incidents"] = simulated_incidents
                out(
                    "   NOTE: dry-run only - no process was killed, no file quarantined, "
                    "no host isolated."
                )

                if check_dashboard:
                    out("[dashboard] rendering every page with Streamlit AppTest")
                    dashboard_results = verify_dashboard(
                        base_url=base_url, api_key=api_key, out=out
                    )
                    summary["dashboard"] = dashboard_results
                    summary["dashboard_pages_ok"] = sum(
                        1 for item in dashboard_results if item["ok"]
                    )
                    summary["dashboard_pages_total"] = len(dashboard_results)

                if serve_seconds > 0:
                    out("")
                    out(
                        f"[serve] backend stays up at {base_url} for {serve_seconds:g}s "
                        "(Ctrl+C to stop)"
                    )
                    out(
                        "  PowerShell: $env:EDR_API_KEY='"
                        f"{api_key}'; $env:EDR_BACKEND_URL='{base_url}'; "
                        "python -m streamlit run dashboard/app.py"
                    )
                    out(
                        "  bash:       EDR_API_KEY="
                        f"{api_key} EDR_BACKEND_URL={base_url} "
                        "python -m streamlit run dashboard/app.py"
                    )
                    deadline = time.monotonic() + serve_seconds
                    try:
                        while time.monotonic() < deadline:
                            time.sleep(0.5)
                    except KeyboardInterrupt:
                        out("[serve] interrupted")
    finally:
        if cleanup:
            _remove_tree(work_dir)
        else:
            out(f"kept demo folder: {work_dir}")

    out("")
    out("=== DEMO SUMMARY ===")
    out(
        f"events ingested      : {summary.get('events_ingested')} "
        f"(benign {summary.get('events_benign')}, attack {summary.get('events_attack')}) - SYNTHETIC"
    )
    out(
        f"signals               : {summary.get('signals_total')} "
        f"by_layer={summary.get('signals_by_layer')}"
    )
    out(
        f"incidents             : {summary.get('incidents_total')} "
        f"by_state={summary.get('incidents_by_state')}"
    )
    out(f"pending responses     : {summary.get('pending_approved')} approved")
    out(
        f"responder dry-run     : {summary.get('responder_results')} "
        "(no --enforce: nothing real was done)"
    )
    out(
        f"would have contained  : {summary.get('would_have_contained')} dry-run action(s) "
        f"across {len(summary.get('simulated_incidents', []))} incident(s)"
    )
    if check_dashboard:
        out(
            f"dashboard pages OK    : {summary.get('dashboard_pages_ok')}/"
            f"{summary.get('dashboard_pages_total')} (Streamlit AppTest against the live backend)"
        )
    out("all data is synthetic; the responder ran in DRY-RUN mode.")
    return summary


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="mini-edr end-to-end demo (real backend, trained models, synthetic stream)"
    )
    parser.add_argument("--seed", type=int, default=42)
    parser.add_argument("--benign-sessions", type=int, default=20)
    parser.add_argument("--attack-sessions", type=int, default=11)
    parser.add_argument(
        "--keep", action="store_true", help="keep the temporary database folder"
    )
    parser.add_argument(
        "--serve",
        type=float,
        default=0.0,
        metavar="SECONDS",
        help="keep the backend running this many seconds so the dashboard can connect",
    )
    parser.add_argument(
        "--skip-dashboard-check",
        action="store_true",
        help="do not render dashboard pages with Streamlit AppTest",
    )
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    args = build_parser().parse_args(list(argv) if argv is not None else None)
    try:
        run_demo(
            seed=args.seed,
            benign_sessions=args.benign_sessions,
            attack_sessions=args.attack_sessions,
            keep=args.keep,
            check_dashboard=not args.skip_dashboard_check,
            serve_seconds=args.serve,
        )
    except Exception as exc:
        print(f"demo failed: {type(exc).__name__}: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
