# Changelog

All notable changes to this project.

## [0.0.1] - 2026-12-10

### Fixed
- `--dry-run` now suppresses traffic on every code path, enforced at the
  single send chokepoint. Previously `--check` ignored it and sent live
  exploit requests.

### Added
- Package split into `carriers` (corpus + ordering), `engine` (request/payload),
  `cli`.
- Carrier corpus moved to `data/carriers.txt` as data, with per-name provenance.
- Byte-equivalence test suite asserting identical request bytes against the
  reference implementation across a parameter matrix.
- `--coverage` reports which OS generations the corpus can and cannot reach.

