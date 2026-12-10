# Changelog

All notable changes to this project.

## [0.0.3] - 2026-12-10

### Added
- `--proxy HOST:PORT` — route through an HTTP proxy (`CONNECT` for https,
  absolute-URI for http) for interception lanes like Burp, or to keep traffic off
  your own egress. Enforced through the same dry-run chokepoint, which now names the
  proxy when one is set.
- `--selftest` — offline verification of the installation: data file plus 241 frozen
  request digests. No target, no traffic.
- `--winsxs-file PATH` — read carriers from an operator-supplied file, completing the
  `--contrib-carriers` loop without editing the package. Refuses an empty file rather
  than silently turning every scan into a vacuous negative.
- `detection/patterns.json` + `detection/fixtures/` + `tests/test_detection.py` —
  machine-readable patterns checked against benign IIS logs and attack samples, so a
  rule cannot be widened into false positives, and neither breakout encoding form can
  go missing again (that gap was found only by reading another project's rules).

## [0.0.2] - 2026-12-10

### Added
- self-verifying golden-file test suite (254 tests without external deps)
- `detection/` pack: Sigma rule, IIS log signatures, carrier regex, and empirical
  corrections to the published detection content
- `--contrib-carriers`: one-command corpus contribution from a host you can read

## [0.0.1] - 2026-12-10

### Fixed
- `--dry-run` now suppresses traffic on every code path, enforced at the
  single send chokepoint. Previously `--check` ignored it and sent live
  exploit requests.

### Added
- `--contrib-carriers`: enumerate carrier components on a host you already have read
  access to, and print a ready-to-paste `carriers.txt` fragment. Turns the corpus-gap
  contribution from a manual chore into one command.
- `detection/` pack: Sigma rule, IIS log signatures, carrier regex. Includes two
  empirical corrections to the published detection content (the carrier pattern misses
  the whole `netfx-` family; the audit rule needs a SACL or it fails silently).
- Golden-file request digests (241 cases, all 61 carriers), so the published package
  verifies itself without an external reference implementation.
- Package split into `carriers` (corpus + ordering), `engine` (request/payload),
  `cli`.
- Carrier corpus moved to `data/carriers.txt` as data, with per-name provenance.
- Byte-equivalence test suite asserting identical request bytes against the
  reference implementation across a parameter matrix.
- `--coverage` reports which OS generations the corpus can and cannot reach.

