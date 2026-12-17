# fstab-audit

[![CI](https://github.com/noahv10fox-byte/fstab-audit/actions/workflows/ci.yml/badge.svg)](https://github.com/noahv10fox-byte/fstab-audit/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)
[![Python 3.10+](https://img.shields.io/badge/python-3.10+-blue.svg)](https://www.python.org/downloads/)

_Version: 0.1.0_

`fstab-audit` reads an fstab file offline and reports missing mount hardening,
risky mount options, duplicate mount points and malformed lines. It audits
`/etc/fstab` by default or a path given as an argument. It emits text or JSON
and uses only the Python standard library.

## Installation

```sh
python -m pip install -e .
fstab-audit --version
```

Development dependencies:

```sh
python -m pip install -e ".[dev]"
```

## Example

With a sample file named `demo.fstab`:

```text
# demo fstab
UUID=1111 / ext4 defaults 0 1
tmpfs /tmp tmpfs defaults 0 0
tmpfs /var/tmp tmpfs defaults,nosuid,nodev 0 0
server:/export /mnt/share nfs defaults 0 0
```

running the tool prints:

```text
$ fstab-audit demo.fstab
target: demo.fstab
entries: 4
findings: 3
  [high] demo.fstab:3 missing-hardening: mount /tmp is missing hardening options: nodev, nosuid, noexec
  [high] demo.fstab:4 missing-hardening: mount /var/tmp is missing hardening options: noexec
  [medium] demo.fstab:5 network-filesystem: network filesystem nfs at /mnt/share is missing: nodev, nosuid
```

Emit JSON:

```sh
fstab-audit /etc/fstab --json
```

The JSON object contains `target`, `entries` (with line, source, mount point,
filesystem type, options and dump/pass fields), a `summary` and a flat
`findings` list.

Use `--strict` to return exit status 2 when the audit has findings:

```sh
fstab-audit /etc/fstab --strict
```

## What is checked

- **Parsing**: each non-comment line has 4 to 6 whitespace-separated fields:
  source, mount point, filesystem type, options and optional dump and pass
  numbers. Octal escapes in the mount point (for example `\040` for a space)
  are decoded. Lines with too few or too many fields, or non-integer dump or
  pass values, are reported as `malformed-line` (medium).
- **Hardening requirements**:
  - `/tmp`, `/var/tmp` and `/dev/shm`: `nodev`, `nosuid`, `noexec`. A missing
    option is high severity.
  - `/home`, `/boot` and `/boot/efi`: `nodev`, `nosuid`. A missing option is
    medium severity.
- **Effective option order**: the last option wins for `dev`/`nodev`,
  `suid`/`nosuid` and `exec`/`noexec`. For example, `nosuid,suid` still allows
  setuid binaries.
- **Network filesystems** (medium): `nfs`, `nfs4`, `cifs`, `smbfs`, `sshfs`,
  `fuse.sshfs` and `9p` must set `nodev` and `nosuid`.
- **User-mountable sensitive mounts** (high): `/`, `/boot`, `/boot/efi`,
  `/etc`, `/root`, `/usr` and `/var` must not use `user`, `users`, `owner` or
  `group`.
- **Duplicate mount points** (medium): the second and later entries for the
  same mount point are reported. Swap entries are exempt.
- **Swap entries**: filesystem type `swap` is parsed but skipped by option
  checks.

Findings are ordered by severity (high, medium, low), then line and code.

## Limits

- This is a static audit of one fstab file. It does not read the current mount
  table, `/proc/self/mountinfo`, `findmnt`, systemd `.mount` units, autofs
  maps or `/etc/fstab.d`.
- The required-option table covers common paths only. Custom mount points are
  not judged for `nodev`, `nosuid` or `noexec`, and an absent entry for `/tmp`,
  `/var/tmp` or `/dev/shm` is not flagged because it can be mounted elsewhere
  (for example by a systemd unit).
- `defaults` is treated as allowing setuid binaries, device files and program
  execution, which matches the usual fstab default. Filesystem-specific
  options are not interpreted beyond the pairs listed above.
- Comments must start on their own line. A trailing `#` is not a comment and
  becomes an extra field. Inline quoting is not supported; mount points with
  spaces must use octal escapes.
- Source devices, UUIDs and labels are not resolved or checked, and dump/pass
  semantics are not validated beyond being integers.
- Network filesystem types are matched by name. FUSE subtypes other than
  `fuse.sshfs`, CIFS aliases and custom helpers can be missed.
- The whole file is read as UTF-8 with replacement characters and processed in
  memory. It does not verify file ownership or permissions.
- `--strict` returns status 2 for any finding, including low-severity ones.
  It returns 0 when the audit has no findings and 1 for input errors.

## Development

```sh
python -m ruff check .
python -m ruff format --check .
python -m mypy src
python -m pytest --cov --cov-fail-under=85
```

## License

MIT. See [LICENSE](LICENSE).
