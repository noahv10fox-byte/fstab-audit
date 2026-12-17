# Changelog

All notable changes to this project are documented in this file.

## [0.1.0] - 2026-12-17

### Added

- fstab parser with 4 to 6 fields, octal mount-point escapes, optional dump
  and pass numbers, and malformed-line findings.
- Hardening checks for `/tmp`, `/var/tmp`, `/dev/shm`, `/home`, `/boot` and
  `/boot/efi`, with last-option-wins handling.
- Findings for network filesystems without `nodev` or `nosuid`, unprivileged
  user mounts on sensitive paths and duplicate mount points.
- Text and `--json` output, `--strict` mode, tests, CI, tag-driven release
  workflow and MIT license.
