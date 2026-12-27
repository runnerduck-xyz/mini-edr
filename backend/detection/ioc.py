"""L1 IOC detector: known-bad IPs, domains and executable sha256 hashes."""

from __future__ import annotations

import re
from pathlib import Path

from backend.detection.base import Detector, Signal, make_signal, signal_process_key
from backend.enrichment.processes import EnrichedEvent

IOC_SCORE = 0.95


def _read_lines(path: Path) -> list[str]:
    if not path.exists():
        return []
    values: list[str] = []
    for raw in path.read_text(encoding="utf-8").splitlines():
        line = raw.split("#", 1)[0].strip()
        if line:
            values.append(line)
    return values


def _domain_in_text(domain: str, text: str) -> bool:
    """Domain match with boundaries so evil.com does not match notevil.com."""
    pattern = rf"(?<![A-Za-z0-9.-]){re.escape(domain)}(?![A-Za-z0-9.-])"
    return re.search(pattern, text, flags=re.IGNORECASE) is not None


class IOCDetector(Detector):
    """Matches network destinations, command lines and exe hashes against IOC lists."""

    layer = "ioc"

    def __init__(
        self,
        ioc_dir: str | Path,
        *,
        ips: set[str] | None = None,
        domains: set[str] | None = None,
        sha256: set[str] | None = None,
    ) -> None:
        directory = Path(ioc_dir)
        self.ioc_dir = directory
        self.ips = {ip.lower() for ip in ips} if ips is not None else {
            value.lower() for value in _read_lines(directory / "ips.txt")
        }
        self.domains = {d.lower() for d in domains} if domains is not None else {
            value.lower() for value in _read_lines(directory / "domains.txt")
        }
        self.sha256 = {h.lower() for h in sha256} if sha256 is not None else {
            value.lower() for value in _read_lines(directory / "sha256.txt")
        }

    def evaluate(self, enriched: EnrichedEvent) -> list[Signal]:
        event = enriched.event
        process_key = signal_process_key(enriched)
        signals: list[Signal] = []

        # IP destination on net_connect.
        if event.net is not None and event.net.dst_ip.lower() in self.ips:
            ip = event.net.dst_ip
            signals.append(
                make_signal(
                    layer="ioc",
                    rule_id="IOC-IP",
                    host=event.host,
                    ts=event.ts,
                    process_key=process_key,
                    score=IOC_SCORE,
                    technique_id="T1071",
                    reason=f"Connection to known-bad IP {ip}",
                    evidence_event_ids=[event.event_id],
                )
            )

        # Known-bad domain mentioned in a command line.
        cmdline = None
        if event.process is not None:
            cmdline = event.process.cmdline
        if cmdline:
            for domain in sorted(self.domains):
                if _domain_in_text(domain, cmdline):
                    signals.append(
                        make_signal(
                            layer="ioc",
                            rule_id="IOC-DOMAIN",
                            host=event.host,
                            ts=event.ts,
                            process_key=process_key,
                            score=IOC_SCORE,
                            technique_id="T1071",
                            reason=f"Command line references known-bad domain {domain}",
                            evidence_event_ids=[event.event_id],
                        )
                    )
                    break

        # Known-bad executable hash (direct on process_exec or via enrichment).
        exe_hash = None
        if event.process is not None:
            exe_hash = event.process.exe_sha256
        if not exe_hash and enriched.process is not None:
            exe_hash = enriched.process.get("exe_sha256")
        if exe_hash and exe_hash.lower() in self.sha256:
            signals.append(
                make_signal(
                    layer="ioc",
                    rule_id="IOC-SHA256",
                    host=event.host,
                    ts=event.ts,
                    process_key=process_key,
                    score=IOC_SCORE,
                    technique_id="T1204.002",
                    reason=f"Executable sha256 {exe_hash[:12]}... matches known-bad hash",
                    evidence_event_ids=[event.event_id],
                )
            )
        return signals
