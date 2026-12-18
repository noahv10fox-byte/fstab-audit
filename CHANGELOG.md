# Changelog

All notable changes to this project are documented in this file.

## [0.3.0] - 2026-12-17

### Added

- Added the `root-owner-option` check for `uid=0`/`gid=0` on non-scratch
  mounts.
- Added SARIF 2.1.0 output, severity thresholds (`--fail-on`, `--min-severity`),
  JSON baselines (`--write-baseline`, `--baseline`) and `.auditignore`
  suppression (`--ignore`).
- Tests for the new checks and for the CI gate: SARIF structure, baselines,
  ignore rules, severity thresholds and error handling.

## [0.2.0] - 2026-12-17

### Added

- `weak-umask` checks for `umask`, `fmask` and `dmask` values that leave group
  or other write access, plus `invalid-option` for empty or non-octal masks.
- `missing-netdev` for network filesystems without `_netdev`.
- `invalid-mountpoint`, `invalid-spec`, `duplicate-option` and negative
  dump/pass field validation.
- Multi-file and directory audits, stdin (`-`) input, combined text and JSON
  reports.
- `fstab_audit.__main__` so `python -m fstab_audit` works.

### Changed

- Input is decoded as strict UTF-8; binary files and stdin give a clear error.
- Large dump/pass fields are parsed as integers without a crash (Python int).

### Fixed

- `umask=0077`-style restrictive masks are no longer treated as weak.

### Tests

- Added tests for masks, malformed specs/mount points, duplicate options,
  negative and huge numbers, multi-file/directory/stdin runs, binary input
  and a 300-case random fuzz loop.

## [0.1.0] - 2026-12-16

### Added

- Offline audit of fstab entries for missing hardening options, user-mountable
  sensitive mounts, network filesystems without `nodev`/`nosuid`, duplicate
  mount points and malformed lines.
- Text and JSON reports, `--strict` exit code, octal escape decoding.
- Tests, CI, tag-driven release workflow and MIT license.
