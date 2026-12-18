"""fstab parsing and mount hardening checks."""

from __future__ import annotations

import re
from dataclasses import dataclass
from pathlib import Path

ESCAPE_RE = re.compile(r"\\([0-7]{3})")
EMPTY_TAG_RE = re.compile(r"(?:UUID|LABEL|PARTUUID|PARTLABEL)=", re.IGNORECASE)
SEVERITY_RANK: dict[str, int] = {"high": 0, "medium": 1, "low": 2}
REQUIRED: dict[str, tuple[str, ...]] = {
    "/tmp": ("nodev", "nosuid", "noexec"),
    "/var/tmp": ("nodev", "nosuid", "noexec"),
    "/dev/shm": ("nodev", "nosuid", "noexec"),
    "/home": ("nodev", "nosuid"),
    "/boot": ("nodev", "nosuid"),
    "/boot/efi": ("nodev", "nosuid"),
}
SCRATCH = {"/tmp", "/var/tmp", "/dev/shm"}
SENSITIVE = {"/", "/boot", "/boot/efi", "/etc", "/root", "/usr", "/var"}
USER_MOUNT_OPTIONS = {"user", "users", "owner", "group"}
NETWORK_FILESYSTEMS = {"nfs", "nfs4", "cifs", "smbfs", "sshfs", "fuse.sshfs", "9p"}
MASK_OPTIONS = {"umask", "fmask", "dmask"}


class FstabAuditError(ValueError):
    """Raised when an audit target cannot be read."""


@dataclass(frozen=True)
class Entry:
    line: int
    spec: str
    mountpoint: str
    fstype: str
    options: tuple[str, ...]
    dump: int | None
    passno: int | None


@dataclass(frozen=True)
class Finding:
    line: int
    severity: str
    code: str
    message: str


@dataclass(frozen=True)
class AuditResult:
    target: str
    entries: tuple[Entry, ...]
    findings: tuple[Finding, ...]


def _unescape(value: str) -> str:
    return ESCAPE_RE.sub(lambda match: chr(int(match.group(1), 8)), value)


def _option_bases(options: tuple[str, ...]) -> list[str]:
    return [option.split("=", 1)[0].lower() for option in options if option]


def _security_state(bases: list[str]) -> dict[str, bool]:
    state = {"nodev": False, "nosuid": False, "noexec": False}
    for base in bases:
        if base == "dev":
            state["nodev"] = False
        elif base == "nodev":
            state["nodev"] = True
        elif base == "suid":
            state["nosuid"] = False
        elif base == "nosuid":
            state["nosuid"] = True
        elif base == "exec":
            state["noexec"] = False
        elif base == "noexec":
            state["noexec"] = True
    return state


def _parse_entry(line: str, lineno: int) -> tuple[Entry | None, Finding | None]:
    fields = line.split()
    if len(fields) < 4:
        return None, Finding(
            lineno,
            "medium",
            "malformed-line",
            f"expected at least 4 fields, got {len(fields)}",
        )
    if len(fields) > 6:
        return None, Finding(
            lineno,
            "medium",
            "malformed-line",
            f"expected at most 6 fields, got {len(fields)}",
        )
    dump: int | None = None
    passno: int | None = None
    try:
        if len(fields) >= 5 and fields[4] != "":
            dump = int(fields[4])
        if len(fields) >= 6 and fields[5] != "":
            passno = int(fields[5])
    except ValueError:
        return None, Finding(
            lineno,
            "medium",
            "malformed-line",
            "dump and pass fields must be integers",
        )
    if (dump is not None and dump < 0) or (passno is not None and passno < 0):
        return None, Finding(
            lineno,
            "medium",
            "malformed-line",
            "dump and pass fields must not be negative",
        )
    options = tuple(option for option in fields[3].split(",") if option)
    return (
        Entry(
            line=lineno,
            spec=fields[0],
            mountpoint=_unescape(fields[1]),
            fstype=fields[2].lower(),
            options=options,
            dump=dump,
            passno=passno,
        ),
        None,
    )


def _check_entry(entry: Entry, duplicate: bool) -> list[Finding]:
    fstype = entry.fstype
    if fstype == "swap":
        return []
    findings: list[Finding] = []

    def add(severity: str, code: str, message: str) -> None:
        findings.append(Finding(entry.line, severity, code, message))

    normalized = entry.mountpoint.rstrip("/") or "/"
    bases = _option_bases(entry.options)
    base_set = set(bases)
    state = _security_state(bases)
    if not entry.mountpoint.startswith("/"):
        add("medium", "invalid-mountpoint", f"mount point {entry.mountpoint!r} is not absolute")
    if EMPTY_TAG_RE.fullmatch(entry.spec):
        add("low", "invalid-spec", f"device spec {entry.spec!r} has no value")
    if duplicate:
        add("medium", "duplicate-mountpoint", f"duplicate mount point {entry.mountpoint}")
    duplicates = sorted({name for name in bases if bases.count(name) > 1})
    for name in duplicates:
        add("low", "duplicate-option", f"mount {entry.mountpoint} repeats option {name}")
    if normalized in SENSITIVE and base_set & USER_MOUNT_OPTIONS:
        add(
            "high",
            "user-mountable",
            f"sensitive mount {entry.mountpoint} allows unprivileged user mounts",
        )
    if normalized in REQUIRED:
        missing = [option for option in REQUIRED[normalized] if not state[option]]
        if missing:
            severity = "high" if normalized in SCRATCH else "medium"
            add(
                severity,
                "missing-hardening",
                f"mount {entry.mountpoint} is missing hardening options: {', '.join(missing)}",
            )
    if fstype in NETWORK_FILESYSTEMS:
        missing = [option for option in ("nodev", "nosuid") if not state[option]]
        if missing:
            message = (
                f"network filesystem {fstype} at {entry.mountpoint} is missing: "
                f"{', '.join(missing)}"
            )
            add("medium", "network-filesystem", message)
        if "_netdev" not in base_set:
            add(
                "low",
                "missing-netdev",
                f"network filesystem {fstype} at {entry.mountpoint} is missing _netdev",
            )
    for option in entry.options:
        name, _, value = option.partition("=")
        base = name.lower()
        if base in {"uid", "gid"} and value == "0" and normalized not in SCRATCH:
            add(
                "low",
                "root-owner-option",
                f"option {option} on {entry.mountpoint} maps files to root",
            )
        if base not in MASK_OPTIONS:
            continue
        if not value:
            add("low", "invalid-option", f"option {option} on {entry.mountpoint} has no value")
            continue
        try:
            mask = int(value, 8)
        except ValueError:
            add("low", "invalid-option", f"option {option} on {entry.mountpoint} is not octal")
            continue
        if (mask & 0o022) != 0o022:
            add(
                "medium",
                "weak-umask",
                f"option {option} on {entry.mountpoint} allows group or other write access",
            )
    return findings


def audit_text(text: str, target: str) -> AuditResult:
    """Parse fstab text and return entries and findings."""
    entries: list[Entry] = []
    findings: list[Finding] = []
    seen: set[str] = set()
    for lineno, raw in enumerate(text.splitlines(), start=1):
        stripped = raw.strip()
        if not stripped or stripped.startswith("#"):
            continue
        entry, error = _parse_entry(stripped, lineno)
        if error is not None:
            findings.append(error)
            continue
        if entry is None:
            continue
        is_swap = entry.fstype == "swap"
        key = entry.mountpoint.rstrip("/") or "/"
        duplicate = (not is_swap) and key in seen
        if not is_swap:
            seen.add(key)
        entries.append(entry)
        findings.extend(_check_entry(entry, duplicate))
    findings.sort(
        key=lambda item: (SEVERITY_RANK[item.severity], item.line, item.code, item.message)
    )
    return AuditResult(target=target, entries=tuple(entries), findings=tuple(findings))


def audit_target(target: str) -> AuditResult:
    """Read and audit one fstab file."""
    path = Path(target)
    try:
        data = path.read_bytes()
    except OSError as exc:
        raise FstabAuditError(f"cannot read {path}: {exc.strerror or exc}") from exc
    try:
        text = data.decode("utf-8-sig")
    except UnicodeDecodeError as exc:
        raise FstabAuditError(f"cannot read {path}: not valid UTF-8 text") from exc
    return audit_text(text, target)
