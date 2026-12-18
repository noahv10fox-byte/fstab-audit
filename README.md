# fstab-audit

[![CI](https://github.com/noahv10fox-byte/fstab-audit/actions/workflows/ci.yml/badge.svg)](https://github.com/noahv10fox-byte/fstab-audit/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)
[![Python 3.10+](https://img.shields.io/badge/python-3.10+-blue.svg)](https://www.python.org/downloads/)

_Version: 0.3.0_

`fstab-audit` reads fstab files offline and reports risky mount entries:
missing `nodev`/`nosuid`/`noexec` hardening on scratch, home and boot mounts,
network filesystems without safe options, weak `umask`/`fmask`/`dmask` masks,
user-mountable sensitive mounts, duplicate mount points, malformed lines and
invalid specs. It reads one file, many files, a directory of collected fstabs
or stdin.

## Installation

```sh
python -m pip install -e .
fstab-audit --version
```

## Showcase

Input (`demo.fstab`):

```text
# weak sample
UUID=1111 / ext4 defaults,noatime 0 1
tmpfs /tmp tmpfs defaults 0 0
UUID=2222 /home ext4 defaults,nosuid,nodev 0 2
server:/export /mnt/share nfs defaults 0 0
/dev/sdb1 /mnt/usb vfat umask=0002 0 0
/dev/sda2 none swap sw 0 0
```

Run:

```console
$ fstab-audit demo.fstab
target: demo.fstab
entries: 6
findings: 4
  [high] demo.fstab:3 missing-hardening: mount /tmp is missing hardening options: nodev, nosuid, noexec
  [medium] demo.fstab:5 network-filesystem: network filesystem nfs at /mnt/share is missing: nodev, nosuid
  [medium] demo.fstab:6 weak-umask: option umask=0002 on /mnt/usb allows group or other write access
  [low] demo.fstab:5 missing-netdev: network filesystem nfs at /mnt/share is missing _netdev
```

Fleet checks:

```sh
fstab-audit /etc/fstab
fstab-audit /srv/collected-fstabs --json
fstab-audit host1.fstab host2.fstab --strict
ssh host 'cat /etc/fstab' | fstab-audit - --strict
```

- With no path, `/etc/fstab` is audited. A directory is scanned recursively for
  regular files; hidden paths and symlinks are skipped.
- `--strict` exits with status 2 when there are findings, `1` on read or
  encoding errors and `0` when clean.
- A single input keeps the per-file JSON shape (`target`, `entries`,
  `summary`, `findings`). Multiple inputs or a directory return `file_count`,
  a combined `summary` and a `files` list where each entry has `file` plus the
  per-file fields.
- Files must be valid UTF-8; binary input is rejected with a clear error and
  does not stop the audit of the remaining inputs.

## Checks

- **Hardening**: `/tmp`, `/var/tmp` and `/dev/shm` require `nodev`, `nosuid`
  and `noexec` (`high`); `/home`, `/boot` and `/boot/efi` require `nodev` and
  `nosuid` (`medium`). `missing-hardening`.
- **Network filesystems** (`nfs`, `nfs4`, `cifs`, `smbfs`, `sshfs`,
  `fuse.sshfs`, `9p`) need `nodev` and `nosuid` (`medium`,
  `network-filesystem`) and `_netdev` (`low`, `missing-netdev`).
- **User mounts**: `user`, `users`, `owner` or `group` on `/`, `/boot`,
  `/boot/efi`, `/etc`, `/root`, `/usr` or `/var` is `high`
  (`user-mountable`).
- **Masks**: `umask`, `fmask` or `dmask` values that leave group or other
  write permission unmasked are `medium` (`weak-umask`); empty or non-octal
  values are `low` (`invalid-option`).
- **Structure**: duplicate mount points (`medium`), non-absolute mount points
  (`medium`, `invalid-mountpoint`), duplicate options (`low`), empty
  `UUID=`/`LABEL=`/`PARTUUID=`/`PARTLABEL=` specs (`low`, `invalid-spec`),
  malformed field counts, non-integer or negative dump/pass fields (`medium`,
  `malformed-line`). Swap entries are not checked for mount options or
  duplicates.
- **Escapes**: octal escapes such as `\040` are decoded in mount points.
  Option order is honored, so a later `suid` overrides an earlier `nosuid`.

## CI integration (0.3.0)

The audit can run as a CI gate:

```sh
# SARIF 2.1.0 for code scanning dashboards
fstab-audit /etc/fstab --format sarif > fstab-audit.sarif

# Gate only on high findings, hide low findings from reports
fstab-audit /etc/fstab --fail-on high --min-severity medium

# Accept current findings, then fail only on new ones
fstab-audit /etc/fstab --write-baseline baseline.json
fstab-audit /etc/fstab --baseline baseline.json --fail-on medium

# Suppress accepted findings with a code and an optional path glob
printf 'weak-setting sysctl.d/*\n' > .auditignore
fstab-audit /etc/fstab --ignore .auditignore --fail-on high
```

`--fail-on` accepts `none`, `low`, `medium` or `high`; `--strict` still means
"fail on any finding". `--format` accepts `text`, `json` or `sarif`, and
`--json` remains an alias for JSON. Baseline files store stable fingerprints
built from the rule code and message, not line numbers. `.auditignore` lines
use `<code> [path-glob]` and `#` comments.

## Limits

- This is a static review of mount options, not a validation of the running
  system. It does not check whether devices exist, whether mounts succeeded or
  what `/proc/mounts` or systemd mount units actually use.
- The hardening baseline is fixed and generic. Some distributions use `noexec`
  on `/home` or different options; findings are suggestions, not mandates.
- `fstab` has no inline comment syntax. A trailing `# comment` on an entry
  line is reported as a malformed line.
- Only the option names and mask values listed above are evaluated. Unknown
  filesystems, `defaults` expansion, systemd-specific options other than
  `_netdev`, subvolume syntax and `/etc/fstab.d` snippets are not interpreted.
- `umask`/`fmask`/`dmask` checks assume a typical Linux vfat/exfat/ntfs
  meaning of the octal mask; they are not meaningful for every filesystem.
- Directory scans read every regular file with no size limit, and input must
  be UTF-8.

- - `uid=0`/`gid=0` is only reported when the option is written explicitly; a
  missing `uid`/`gid` is not flagged.

## Development

```sh
python -m ruff check .
python -m ruff format --check .
python -m mypy src
python -m pytest --cov --cov-fail-under=85
```

## License

MIT. See [LICENSE](LICENSE).
