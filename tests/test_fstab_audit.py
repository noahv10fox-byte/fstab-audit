"""Tests for fstab-audit."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from fstab_audit import __version__
from fstab_audit.cli import main
from fstab_audit.core import FstabAuditError, audit_target, audit_text

WEAK_FSTAB = """\
# weak sample
UUID=1111 / ext4 defaults,noatime 0 1
tmpfs /tmp tmpfs defaults 0 0
tmpfs /var/tmp tmpfs defaults,nosuid,nodev 0 0
tmpfs /dev/shm tmpfs rw,nosuid,nodev,noexec 0 0
UUID=2222 /home ext4 defaults,nosuid,nodev 0 2
server:/export /mnt/share nfs defaults 0 0
/dev/sda2 none swap sw 0 0
"""


def test_weak_fstab_findings() -> None:
    result = audit_text(WEAK_FSTAB, "demo.fstab")
    assert len(result.entries) == 7
    pairs = [(finding.line, finding.code, finding.severity) for finding in result.findings]
    assert pairs == [
        (3, "missing-hardening", "high"),
        (4, "missing-hardening", "high"),
        (7, "network-filesystem", "medium"),
    ]
    assert result.findings[0].message == (
        "mount /tmp is missing hardening options: nodev, nosuid, noexec"
    )
    assert result.findings[1].message == "mount /var/tmp is missing hardening options: noexec"
    assert result.findings[2].message == (
        "network filesystem nfs at /mnt/share is missing: nodev, nosuid"
    )
    assert result.entries[1].options == ("defaults",)
    assert result.entries[6].dump == 0
    assert result.entries[6].passno == 0


def test_clean_fstab_has_no_findings() -> None:
    text = """\
UUID=1111 / ext4 defaults 0 1
tmpfs /tmp tmpfs defaults,nodev,nosuid,noexec 0 0
tmpfs /var/tmp tmpfs defaults,nodev,nosuid,noexec 0 0
tmpfs /dev/shm tmpfs defaults,nodev,nosuid,noexec 0 0
UUID=2222 /home ext4 defaults,nodev,nosuid 0 2
UUID=3333 /boot ext4 defaults,nodev,nosuid 0 2
UUID=4444 /boot/efi vfat umask=0077,nodev,nosuid 0 2
server:/export /mnt/share nfs defaults,nodev,nosuid 0 0
/dev/sda2 none swap sw 0 0
tmpfs /run tmpfs defaults 0 0
"""
    result = audit_text(text, "clean.fstab")
    assert result.findings == ()
    assert len(result.entries) == 10


def test_malformed_lines_and_optional_fields() -> None:
    text = """\
/dev/sda1 /data ext4 defaults
/dev/sdb1 /short ext4
/dev/sdc1 /long ext4 defaults 0 0 extra fields
/dev/sdd1 /badint ext4 defaults x 2
/dev/sde1 /ok ext4 defaults 1 2
"""
    result = audit_text(text, "bad.fstab")
    lines = [finding.line for finding in result.findings]
    assert lines == [2, 3, 4]
    assert all(finding.code == "malformed-line" for finding in result.findings)
    assert len(result.entries) == 2
    assert result.entries[0].dump is None and result.entries[0].passno is None
    assert result.entries[1].dump == 1 and result.entries[1].passno == 2


def test_duplicate_mountpoint_and_swap_duplicates() -> None:
    text = """\
UUID=a /data ext4 defaults 0 2
UUID=b /data ext4 defaults,nodev,nosuid 0 2
/dev/sda2 none swap sw 0 0
/dev/sdb2 none swap sw 0 0
"""
    result = audit_text(text, "dup.fstab")
    assert [(finding.line, finding.code) for finding in result.findings] == [
        (2, "duplicate-mountpoint")
    ]
    assert "duplicate mount point /data" in result.findings[0].message


def test_user_mountable_sensitive_mount() -> None:
    text = """\
/dev/sdb1 /etc ext4 defaults,user 0 2
/dev/sdc1 /srv ext4 defaults,users 0 2
"""

    result = audit_text(text, "users.fstab")
    assert [(finding.line, finding.code, finding.severity) for finding in result.findings] == [
        (1, "user-mountable", "high")
    ]
    assert "sensitive mount /etc" in result.findings[0].message


def test_option_order_and_escaped_mountpoint() -> None:
    text = """\
tmpfs /tmp tmpfs nosuid,suid,nodev,noexec 0 0
UUID=1 /mnt/my\\040data ext4 defaults 0 2
UUID=2 /mnt/my\\011tab ext4 defaults,nodev,nosuid 0 2
"""
    result = audit_text(text, "names.fstab")
    assert result.findings[0].message == "mount /tmp is missing hardening options: nosuid"
    assert result.entries[1].mountpoint == "/mnt/my data"
    assert result.entries[2].mountpoint == "/mnt/my\ttab"


def test_network_filesystems_and_case() -> None:
    text = """\
//srv/share /mnt/cifs CIFS defaults,nodev,nosuid 0 0
user@host:/ /mnt/ssh fuse.sshfs defaults 0 0
somehost:/x /mnt/nfs NFS4 nodev 0 0
"""
    result = audit_text(text, "net.fstab")
    networks = [finding for finding in result.findings if finding.code == "network-filesystem"]
    assert len(networks) == 2
    assert networks[0].line == 2
    assert "fuse.sshfs at /mnt/ssh is missing: nodev, nosuid" in networks[0].message
    assert networks[1].line == 3
    assert "nfs4 at /mnt/nfs is missing: nosuid" in networks[1].message


def test_empty_file_and_comments() -> None:
    result = audit_text("\n# comment\n   \n", "empty.fstab")
    assert result.entries == ()
    assert result.findings == ()


def test_cli_text_json_strict_and_version(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    target = tmp_path / "demo.fstab"
    target.write_text(WEAK_FSTAB)
    assert main([str(target)]) == 0
    out = capsys.readouterr().out
    assert "entries: 7" in out
    assert "findings: 3" in out
    assert "[high] " in out and "missing-hardening: mount /tmp" in out
    assert main([str(target), "--strict"]) == 2
    capsys.readouterr()
    assert main([str(target), "--json"]) == 0
    data = json.loads(capsys.readouterr().out)
    assert data["summary"] == {"entries": 7, "findings": 3, "high": 2, "medium": 1, "low": 0}
    assert data["entries"][1]["mountpoint"] == "/tmp"
    assert data["entries"][1]["options"] == ["defaults"]
    assert data["findings"][0]["code"] == "missing-hardening"
    with pytest.raises(SystemExit) as exc:
        main(["--version"])
    assert str(exc.value.code) == "0"
    assert capsys.readouterr().out.strip() == f"fstab-audit {__version__}"


def test_clean_cli_strict_returns_zero(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    target = tmp_path / "clean.fstab"
    target.write_text("tmpfs /tmp tmpfs defaults,nodev,nosuid,noexec 0 0\n")
    assert main([str(target), "--strict"]) == 0
    assert "findings: 0" in capsys.readouterr().out


def test_missing_and_directory_target_errors(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    missing = tmp_path / "missing.fstab"
    with pytest.raises(FstabAuditError, match="cannot read"):
        audit_target(str(missing))
    assert main([str(missing)]) == 1
    assert "error: cannot read" in capsys.readouterr().err
    assert main([str(tmp_path)]) == 1
    assert "error: cannot read" in capsys.readouterr().err
