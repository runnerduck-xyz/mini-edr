"""Validate all rules/rules/*.yml files.

Usage: python -m backend.detection.rules_lint [--rules-dir PATH]
Exit code 1 when any rule is invalid.
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

from agent.config import load_config
from backend.detection.regex_safety import unsafe_regex_reason
from backend.detection.rules import RuleError, load_rules


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Lint mini-edr YAML detection rules")
    parser.add_argument("--rules-dir", type=Path, default=None)
    args = parser.parse_args(argv)

    rules_dir = args.rules_dir if args.rules_dir is not None else Path(load_config()["rules_dir"])
    try:
        rules = load_rules(rules_dir)
    except RuleError as exc:
        print(f"rule lint failed:\n{exc}", file=sys.stderr)
        return 1
    print(f"ok: {len(rules)} rules valid in {rules_dir}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
