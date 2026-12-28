"""L2 rule tests: fixture coverage for every rule, schema validation, lint CLI."""

from __future__ import annotations

import time
import uuid
from pathlib import Path
from typing import Any

import pytest
import yaml

from agent.schema import Event, make_process_key
from backend.detection.rules import (
    CMDLINE_REGEX_MAX_CHARS,
    RuleError,
    RuleDetector,
    load_rules,
    parse_rule,
    predicate_matches,
    rule_matches,
)
from backend.detection.rules_lint import main as lint_main
from backend.enrichment.processes import EnrichedEvent

RULES_DIR = Path(__file__).parent.parent / "rules" / "rules"
FIXTURES_DIR = Path(__file__).parent / "fixtures" / "rules"


def make_enriched(spec: dict[str, Any]) -> EnrichedEvent:
    """Build an Event + minimal EnrichedEvent from a fixture item."""
    raw = dict(spec)
    lineage = raw.pop("lineage", None)
    raw.pop("ancestors", None)
    raw.setdefault("schema_version", "1.2")
    raw.setdefault("host", "host-a")
    raw.setdefault("ts", "2026-12-14T15:00:00.000Z")
    raw.setdefault("event_id", str(uuid.uuid4()))
    event = Event.model_validate(raw)
    process_row = None
    if event.process is not None:
        p = event.process
        process_row = {
            "process_key": make_process_key(event.host, p.pid, p.start_time),
            "host": event.host,
            "pid": p.pid,
            "ppid": p.ppid,
            "start_time": p.start_time,
            "exe": p.exe,
            "cmdline": p.cmdline,
            "user": p.user,
            "exe_sha256": p.exe_sha256,
        }
        default_lineage = f"{Path(p.exe).name if p.exe else '?'}({p.pid})"
    else:
        default_lineage = ""
    return EnrichedEvent(
        event=event,
        process=process_row,
        ancestors=[],
        lineage=lineage if lineage is not None else default_lineage,
        parent_known=event.process is not None and event.process.parent_exe is not None,
        depth=0,
    )


def test_starter_pack_has_at_least_20_rules_with_techniques() -> None:
    rules = load_rules(RULES_DIR)
    assert len(rules) >= 20
    assert all(rule.technique.startswith("T") for rule in rules)
    assert len({rule.id for rule in rules}) == len(rules)


@pytest.mark.parametrize(
    "rule", load_rules(RULES_DIR), ids=lambda r: r.id
)
def test_every_rule_has_positive_and_negative_fixture(rule) -> None:
    fixture_path = FIXTURES_DIR / f"{rule.id}.yml"
    assert fixture_path.exists(), f"missing fixture {fixture_path}"
    fixture = yaml.safe_load(fixture_path.read_text(encoding="utf-8"))
    assert fixture["rule"] == rule.id
    positive = [make_enriched(item) for item in fixture["positive"]]
    negative = [make_enriched(item) for item in fixture["negative"]]
    assert positive and negative

    detector = RuleDetector([rule])
    for enriched in positive:
        assert rule_matches(rule, enriched), f"{rule.id} did not match positive fixture"
        signals = detector.evaluate(enriched)
        assert len(signals) == 1
        signal = signals[0]
        assert (signal.layer, signal.rule_id, signal.score) == ("rule", rule.id, rule.score)
        assert signal.technique_id == rule.technique
        assert signal.reason.startswith(rule.id)
    for enriched in negative:
        assert not rule_matches(rule, enriched), f"{rule.id} matched negative fixture"
        assert detector.evaluate(enriched) == []


def test_match_is_and_across_fields_and_or_inside_lists() -> None:
    rule = parse_rule(
        {
            "id": "R900",
            "title": "list OR and AND",
            "technique": "T1059",
            "score": 0.5,
            "match": {
                "type": "process_exec",
                "exe": ["/bin/bash", "/bin/sh"],
                "user": ["root", "admin"],
            },
        }
    )
    base = {
        "type": "process_exec",
        "host": "h",
        "ts": "2026-12-14T15:00:00.000Z",
        "process": {"pid": 1, "ppid": 1, "start_time": 1.0, "exe": "/bin/sh", "user": "root"},
    }
    assert rule_matches(rule, make_enriched(base))
    wrong_user = {**base, "process": {**base["process"], "user": "alice"}}
    assert not rule_matches(rule, make_enriched(wrong_user))
    wrong_exe = {**base, "process": {**base["process"], "exe": "/usr/bin/ls"}}
    assert not rule_matches(rule, make_enriched(wrong_exe))


def test_not_block_excludes_matches() -> None:
    rule = parse_rule(
        {
            "id": "R901",
            "title": "not block",
            "technique": "T1059",
            "score": 0.5,
            "match": {"type": "process_exec", "exe": ["/bin/bash"]},
            "not": {"user": "alice"},
        }
    )
    root = {
        "type": "process_exec",
        "process": {"pid": 1, "ppid": 1, "start_time": 1.0, "exe": "/bin/bash", "user": "root"},
    }
    alice = {
        "type": "process_exec",
        "process": {"pid": 2, "ppid": 1, "start_time": 1.0, "exe": "/bin/bash", "user": "alice"},
    }
    assert rule_matches(rule, make_enriched(root))
    assert not rule_matches(rule, make_enriched(alice))


@pytest.mark.parametrize(
    "bad",
    [
        {"id": "X", "title": "t", "technique": "T1059", "score": 0.5, "match": {"nope": "x"}},
        {"id": "X", "title": "t", "technique": "BAD", "score": 0.5, "match": {"type": "process_exec"}},
        {"id": "X", "title": "t", "technique": "T1059", "score": 2, "match": {"type": "process_exec"}},
        {"id": "X", "title": "t", "technique": "T1059", "score": 0.5, "match": {"cmdline_regex": "("}},
        {"title": "t", "technique": "T1059", "score": 0.5, "match": {"type": "process_exec"}},
        {"id": "X", "title": "t", "technique": "T1059", "score": 0.5, "match": {"type": "process_exec"}, "extra": 1},
    ],
)
def test_invalid_rules_are_rejected(bad: dict[str, Any]) -> None:
    with pytest.raises(RuleError):
        parse_rule(bad)


def test_duplicate_rule_ids_rejected(tmp_path: Path) -> None:
    rule = {"id": "R999", "title": "dup", "technique": "T1059", "score": 0.5, "match": {"type": "process_exec"}}
    (tmp_path / "a.yml").write_text(yaml.safe_dump(rule), encoding="utf-8")
    (tmp_path / "b.yml").write_text(yaml.safe_dump(rule), encoding="utf-8")
    with pytest.raises(RuleError, match="duplicate rule id"):
        load_rules(tmp_path)


def test_rules_lint_cli(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    valid_dir = RULES_DIR
    assert lint_main(["--rules-dir", str(valid_dir)]) == 0
    assert "rules valid" in capsys.readouterr().out

    bad_dir = tmp_path / "bad"
    bad_dir.mkdir()
    (bad_dir / "bad.yml").write_text("id: X\n", encoding="utf-8")
    assert lint_main(["--rules-dir", str(bad_dir)]) == 1
    assert "rule lint failed" in capsys.readouterr().err


@pytest.mark.parametrize(
    "pattern",
    [
        r"(a+)+$",
        r"(a*)*b",
        r"(?:x+)+y",
        r"(a|a)+",
        r"(a|aa)+",
        r"(\d|\w)+",
        r"(?:foo|foo)+",
    ],
)
def test_unsafe_regexes_are_rejected_by_lint(pattern: str) -> None:
    rule = {
        "id": "R998",
        "title": "evil regex",
        "technique": "T1059",
        "score": 0.5,
        "match": {"cmdline_regex": pattern},
    }
    with pytest.raises(RuleError, match="unsafe regex"):
        parse_rule(rule)


def test_rules_lint_rejects_unsafe_regex(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    bad_dir = tmp_path / "bad_regex"
    bad_dir.mkdir()
    (bad_dir / "bad.yml").write_text(
        yaml.safe_dump(
            {
                "id": "R997",
                "title": "nested",
                "technique": "T1059",
                "score": 0.5,
                "match": {"cmdline_regex": r"(a+)+$"},
            }
        ),
        encoding="utf-8",
    )
    assert lint_main(["--rules-dir", str(bad_dir)]) == 1
    assert "unsafe regex" in capsys.readouterr().err


def test_cmdline_regex_only_sees_first_4096_chars_and_is_fast() -> None:
    rule = parse_rule(
        {
            "id": "R996",
            "title": "needle",
            "technique": "T1059",
            "score": 0.5,
            "match": {"cmdline_regex": "NEEDLE"},
        }
    )
    early = make_enriched(
        {
            "type": "process_exec",
            "process": {
                "pid": 1,
                "ppid": 1,
                "start_time": 1.0,
                "exe": "/bin/sh",
                "cmdline": "NEEDLE" + "x" * 5000,
            },
        }
    )
    late = make_enriched(
        {
            "type": "process_exec",
            "process": {
                "pid": 2,
                "ppid": 1,
                "start_time": 1.0,
                "exe": "/bin/sh",
                "cmdline": "x" * (CMDLINE_REGEX_MAX_CHARS + 10) + "NEEDLE",
            },
        }
    )
    assert rule_matches(rule, early)
    assert not rule_matches(rule, late)

    start = time.perf_counter()
    # Direct call (bypassing parse_rule) must still refuse evil patterns and cap input.
    assert not predicate_matches({"cmdline_regex": r"(a+)+b"}, {"cmdline": "a" * 200_000})
    assert not predicate_matches({"cmdline_regex": r"^a.*z$"}, {"cmdline": "a" * 200_000})
    elapsed_ms = (time.perf_counter() - start) * 1000
    assert elapsed_ms < 50
