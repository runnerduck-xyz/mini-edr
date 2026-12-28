"""L2 rule detector: Sigma-style YAML rules evaluated against enriched events."""

from __future__ import annotations

import fnmatch
import ipaddress
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import yaml

from backend.detection.base import Detector, Signal, make_signal, signal_process_key
from backend.detection.regex_safety import unsafe_regex_reason
from backend.enrichment.processes import EnrichedEvent

EVENT_TYPES = {"process_exec", "net_connect", "file_change", "auth"}
FILE_OPS = {"create", "modify", "delete", "rename"}
SUPPORTED_FIELDS = {
    "type",
    "exe",
    "parent_exe",
    "cmdline_regex",
    "user",
    "lineage_contains",
    "dst_port",
    "dst_ip_public",
    "path",
    "op",
}
TECHNIQUE_RE = re.compile(r"^T\d{4}(?:\.\d{3})?$")
# Regex rules only see a bounded cmdline prefix so huge inputs cannot stall ingest.
CMDLINE_REGEX_MAX_CHARS = 4096


class RuleError(ValueError):
    """Invalid rule file or predicate."""


@dataclass(frozen=True)
class Rule:
    id: str
    title: str
    technique: str
    score: float
    match: dict[str, Any]
    not_match: dict[str, Any]

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "title": self.title,
            "technique": self.technique,
            "score": self.score,
            "match": self.match,
            "not": self.not_match,
        }


def validate_predicate_map(raw: Any, where: str, errors: list[str]) -> dict[str, Any]:
    if not isinstance(raw, dict) or not raw:
        errors.append(f"{where} must be a non-empty mapping")
        return {}
    cleaned: dict[str, Any] = {}
    for field, value in raw.items():
        if field not in SUPPORTED_FIELDS:
            errors.append(f"{where}.{field}: unsupported field (allowed: {sorted(SUPPORTED_FIELDS)})")
            continue
        if field == "dst_ip_public":
            if not isinstance(value, bool):
                errors.append(f"{where}.dst_ip_public must be a boolean")
            else:
                cleaned[field] = value
        elif field == "dst_port":
            values = value if isinstance(value, list) else [value]
            if not values or not all(isinstance(v, int) and 0 <= v <= 65535 for v in values):
                errors.append(f"{where}.dst_port must be a port or list of ports (0-65535)")
            else:
                cleaned[field] = values if isinstance(value, list) else value
        elif field == "cmdline_regex":
            patterns = value if isinstance(value, list) else [value]
            if not patterns or not all(isinstance(p, str) for p in patterns):
                errors.append(f"{where}.cmdline_regex must be a string or list of strings")
            else:
                for pattern in patterns:
                    try:
                        re.compile(pattern)
                    except re.error as exc:
                        errors.append(f"{where}.cmdline_regex invalid regex {pattern!r}: {exc}")
                        continue
                    unsafe = unsafe_regex_reason(pattern)
                    if unsafe is not None:
                        errors.append(
                            f"{where}.cmdline_regex unsafe regex {pattern!r}: {unsafe}"
                        )
                cleaned[field] = value
        elif field == "lineage_contains":
            values = value if isinstance(value, list) else [value]
            if not values or not all(isinstance(v, str) and v for v in values):
                errors.append(f"{where}.lineage_contains must be a string or list of strings")
            else:
                cleaned[field] = value
        elif field == "type":
            values = value if isinstance(value, list) else [value]
            if not values or not all(v in EVENT_TYPES for v in values):
                errors.append(f"{where}.type must be one of {sorted(EVENT_TYPES)}")
            else:
                cleaned[field] = value
        elif field == "op":
            values = value if isinstance(value, list) else [value]
            if not values or not all(v in FILE_OPS for v in values):
                errors.append(f"{where}.op must be one of {sorted(FILE_OPS)}")
            else:
                cleaned[field] = value
        else:
            values = value if isinstance(value, list) else [value]
            if not values or not all(isinstance(v, str) and v for v in values):
                errors.append(f"{where}.{field} must be a string or list of strings")
            else:
                cleaned[field] = value
    return cleaned


def parse_rule(data: Any, source: str = "<rule>") -> Rule:
    """Validate one rule mapping and return a Rule; raises RuleError with all issues."""
    errors: list[str] = []
    if not isinstance(data, dict):
        raise RuleError(f"{source}: rule must be a mapping")
    unknown = set(data) - {"id", "title", "technique", "score", "match", "not"}
    if unknown:
        errors.append(f"{source}: unknown top-level keys: {sorted(unknown)}")
    for key in ("id", "title", "technique", "score", "match"):
        if key not in data:
            errors.append(f"{source}: missing required key {key!r}")

    rule_id = str(data.get("id", "")).strip()
    if not rule_id:
        errors.append(f"{source}: id must not be empty")
    title = str(data.get("title", "")).strip()
    if not title:
        errors.append(f"{source}: title must not be empty")
    technique = str(data.get("technique", "")).strip()
    if not TECHNIQUE_RE.match(technique):
        errors.append(f"{source}: technique {technique!r} must look like T1234 or T1234.567")

    raw_score = data.get("score")
    score = 0.0
    if isinstance(raw_score, bool) or not isinstance(raw_score, (int, float)):
        errors.append(f"{source}: score must be a number between 0 and 1")
    elif not 0.0 <= float(raw_score) <= 1.0:
        errors.append(f"{source}: score must be between 0 and 1")
    else:
        score = float(raw_score)

    match = validate_predicate_map(data.get("match"), f"{source}.match", errors)
    not_match: dict[str, Any] = {}
    if "not" in data:
        not_match = validate_predicate_map(data.get("not"), f"{source}.not", errors)

    if errors:
        raise RuleError("; ".join(errors))
    return Rule(id=rule_id, title=title, technique=technique, score=score, match=match, not_match=not_match)


def load_rule_file(path: str | Path) -> Rule:
    file_path = Path(path)
    try:
        raw = yaml.safe_load(file_path.read_text(encoding="utf-8"))
    except (OSError, yaml.YAMLError) as exc:
        raise RuleError(f"{file_path}: {exc}") from exc
    return parse_rule(raw, source=str(file_path))


def load_rules(rules_dir: str | Path) -> list[Rule]:
    """Load every *.yml rule in a directory, rejecting duplicate ids."""
    directory = Path(rules_dir)
    if not directory.exists():
        return []
    rules: list[Rule] = []
    seen: set[str] = set()
    errors: list[str] = []
    for path in sorted(directory.glob("*.yml")) + sorted(directory.glob("*.yaml")):
        try:
            rule = load_rule_file(path)
        except RuleError as exc:
            errors.append(str(exc))
            continue
        if rule.id in seen:
            errors.append(f"{path}: duplicate rule id {rule.id!r}")
            continue
        seen.add(rule.id)
        rules.append(rule)
    if errors:
        raise RuleError("\n".join(errors))
    return rules


def _is_public_ip(value: str) -> bool:
    try:
        addr = ipaddress.ip_address(value)
    except ValueError:
        return False
    return not (
        addr.is_private
        or addr.is_loopback
        or addr.is_link_local
        or addr.is_multicast
        or addr.is_reserved
        or addr.is_unspecified
    )


def event_fields(enriched: EnrichedEvent) -> dict[str, Any]:
    event = enriched.event
    proc = enriched.process or {}
    proc_event = event.process
    ancestors = enriched.ancestors
    parent_exe = None
    if proc_event is not None:
        parent_exe = proc_event.parent_exe
        exe = proc_event.exe if proc_event.exe is not None else proc.get("exe")
        cmdline = proc_event.cmdline if proc_event.cmdline is not None else proc.get("cmdline")
        user = proc_event.user if proc_event.user is not None else proc.get("user")
    else:
        exe = proc.get("exe")
        cmdline = proc.get("cmdline")
        user = proc.get("user")
    if parent_exe is None and ancestors:
        parent_exe = ancestors[-1].get("exe")
    if user is None and event.auth is not None:
        user = event.auth.user
    return {
        "type": event.type,
        "exe": exe,
        "parent_exe": parent_exe,
        "cmdline": cmdline,
        "user": user,
        "lineage": enriched.lineage,
        "dst_port": event.net.dst_port if event.net is not None else None,
        "dst_ip": event.net.dst_ip if event.net is not None else None,
        "path": event.file.path if event.file is not None else None,
        "op": event.file.op if event.file is not None else None,
    }


def _string_predicate(expected: Any, actual: str | None, *, use_regex: bool = False) -> bool:
    if actual is None:
        return False
    options = expected if isinstance(expected, list) else [expected]
    for option in options:
        if use_regex:
            # Defense in depth: rules_lint rejects these, but a Rule built directly
            # must never hang the detection pipeline on catastrophic backtracking.
            if unsafe_regex_reason(option) is not None:
                continue
            if re.search(option, actual[:CMDLINE_REGEX_MAX_CHARS]):
                return True
        elif fnmatch.fnmatchcase(actual, option):
            return True
    return False


def predicate_matches(predicate: dict[str, Any], fields: dict[str, Any]) -> bool:
    """AND across predicate fields; a list inside one field is OR."""
    for name, expected in predicate.items():
        if name == "type":
            if not _string_predicate(expected, fields["type"]):
                return False
        elif name in ("exe", "parent_exe", "user", "path"):
            if not _string_predicate(expected, fields[name]):
                return False
        elif name == "cmdline_regex":
            if not _string_predicate(expected, fields["cmdline"], use_regex=True):
                return False
        elif name == "lineage_contains":
            lineage = fields["lineage"] or ""
            options = expected if isinstance(expected, list) else [expected]
            if not any(option in lineage for option in options):
                return False
        elif name == "op":
            if not _string_predicate(expected, fields["op"]):
                return False
        elif name == "dst_port":
            if fields["dst_port"] is None:
                return False
            options = expected if isinstance(expected, list) else [expected]
            if fields["dst_port"] not in options:
                return False
        elif name == "dst_ip_public":
            if fields["dst_ip"] is None:
                return False
            if _is_public_ip(fields["dst_ip"]) is not bool(expected):
                return False
        else:  # pragma: no cover - guarded by parse_rule
            return False
    return True


def rule_matches(rule: Rule, enriched: EnrichedEvent) -> bool:
    fields = event_fields(enriched)
    if not predicate_matches(rule.match, fields):
        return False
    if rule.not_match and predicate_matches(rule.not_match, fields):
        return False
    return True


class RuleDetector(Detector):
    """Evaluates YAML rules in order; one signal per matching rule."""

    layer = "rule"

    def __init__(self, rules: list[Rule]) -> None:
        self.rules = list(rules)

    @classmethod
    def from_dir(cls, rules_dir: str | Path) -> "RuleDetector":
        return cls(load_rules(rules_dir))

    def evaluate(self, enriched: EnrichedEvent) -> list[Signal]:
        event = enriched.event
        process_key = signal_process_key(enriched)
        signals: list[Signal] = []
        for rule in self.rules:
            if not rule_matches(rule, enriched):
                continue
            signals.append(
                make_signal(
                    layer="rule",
                    rule_id=rule.id,
                    host=event.host,
                    ts=event.ts,
                    process_key=process_key,
                    score=rule.score,
                    technique_id=rule.technique,
                    reason=f"{rule.id}: {rule.title}",
                    evidence_event_ids=[event.event_id],
                )
            )
        return signals
