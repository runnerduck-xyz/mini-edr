"""Response allowlist: exe globs, users and rule ids that suppress actions.

The YAML file is optional and may contain any subset of `exe_globs`, `users` and
`rule_ids`. Matching is case-sensitive because Linux paths and user names are.
"""

from __future__ import annotations

import fnmatch
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Iterable

import yaml


@dataclass(frozen=True)
class Allowlist:
    exe_globs: tuple[str, ...] = ()
    users: tuple[str, ...] = ()
    rule_ids: tuple[str, ...] = ()

    def exe_matches(self, exe: str | None) -> bool:
        if not exe or not self.exe_globs:
            return False
        name = Path(exe).name
        return any(
            fnmatch.fnmatchcase(exe, pattern) or fnmatch.fnmatchcase(name, pattern)
            for pattern in self.exe_globs
        )

    def user_matches(self, user: str | None) -> bool:
        return bool(user) and user in self.users

    def rule_ids_match(self, rule_ids: Iterable[str | None]) -> bool:
        cleaned = {str(rule_id) for rule_id in rule_ids if rule_id}
        if not cleaned or not self.rule_ids:
            return False
        # Suppress only when every rule that contributed to the incident is listed.
        return cleaned.issubset(set(self.rule_ids))

    def target_matches(self, exe: str | None, user: str | None) -> bool:
        return self.exe_matches(exe) or self.user_matches(user)

    def to_dict(self) -> dict[str, list[str]]:
        return {
            "exe_globs": list(self.exe_globs),
            "users": list(self.users),
            "rule_ids": list(self.rule_ids),
        }


def _string_list(data: dict[str, Any], key: str, errors: list[str], source: str) -> tuple[str, ...]:
    raw = data.get(key, [])
    if raw is None:
        return ()
    if not isinstance(raw, list):
        errors.append(f"{source}: {key} must be a list of strings")
        return ()
    items: list[str] = []
    for value in raw:
        if not isinstance(value, str) or not value.strip():
            errors.append(f"{source}: {key} entries must be non-empty strings")
            continue
        items.append(value.strip())
    return tuple(items)


def parse_allowlist(data: Any, source: str = "<allowlist>") -> Allowlist:
    if data is None:
        return Allowlist()
    if not isinstance(data, dict):
        raise ValueError(f"{source}: allowlist must be a mapping")
    unknown = set(data) - {"exe_globs", "users", "rule_ids"}
    if unknown:
        raise ValueError(f"{source}: unknown keys: {sorted(unknown)}")
    errors: list[str] = []
    exe_globs = _string_list(data, "exe_globs", errors, source)
    users = _string_list(data, "users", errors, source)
    rule_ids = _string_list(data, "rule_ids", errors, source)
    if errors:
        raise ValueError("; ".join(errors))
    return Allowlist(exe_globs=exe_globs, users=users, rule_ids=rule_ids)


def load_allowlist(path: str | Path | None) -> Allowlist:
    """Load an allowlist file; a missing file means nothing is allowlisted."""
    if path is None:
        return Allowlist()
    target = Path(path)
    if not target.exists():
        return Allowlist()
    try:
        raw = yaml.safe_load(target.read_text(encoding="utf-8"))
    except (OSError, yaml.YAMLError) as exc:
        raise ValueError(f"cannot read allowlist {target}: {exc}") from exc
    return parse_allowlist(raw, source=str(target))
