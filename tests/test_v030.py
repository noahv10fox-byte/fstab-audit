"""Tests for 0.3.0 features."""

from __future__ import annotations

from fstab_audit.core import audit_text


def test_v030_root_owner_option_and_scratch_exception() -> None:
    result = audit_text("UUID=1 /home ext4 defaults,uid=0,gid=0 0 2\n", "t")
    codes = [f.code for f in result.findings]
    assert codes.count("root-owner-option") == 2
    scratch = audit_text("tmpfs /tmp tmpfs defaults,uid=0 0 0\n", "t")
    assert all(f.code != "root-owner-option" for f in scratch.findings)
