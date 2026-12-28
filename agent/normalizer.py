"""Agent-side normalization: cap free-form strings before events leave the host.

The backend rejects any string field over 16384 chars; the agent truncates the noisy
process/file strings to 8192 chars first and flags `process.truncated` (schema 1.3).
"""

from __future__ import annotations

from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from agent.schema import Event

MAX_EVENT_STRING_CHARS = 8192


def _truncate(value: str | None) -> tuple[str | None, bool]:
    if value is not None and len(value) > MAX_EVENT_STRING_CHARS:
        return value[:MAX_EVENT_STRING_CHARS], True
    return value, False


def normalize_event(event: Event) -> Event:
    """Truncate cmdline/exe/path fields in place and return the event."""
    proc = event.process
    if proc is not None:
        truncated = False
        for field in ("exe", "cmdline", "parent_exe", "parent_cmdline"):
            value, changed = _truncate(getattr(proc, field))
            if changed:
                setattr(proc, field, value)
                truncated = True
        if truncated:
            proc.truncated = True
    file_info = event.file
    if file_info is not None:
        path, changed = _truncate(file_info.path)
        if changed and path is not None:
            file_info.path = path
    return event
