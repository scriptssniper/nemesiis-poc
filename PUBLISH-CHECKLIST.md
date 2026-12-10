# Pre-push checklist

Status of the repository as prepared. Nothing has been pushed and no remote is
configured.

## Verified

| Check | Result |
|---|---|
| Test suite | **135 passed** (`python -m pytest tests/ -q`) |
| Byte-equivalence vs reference | **130 assertions, 0 mismatches** — path (42), encoding cross-product (72), split, body, request, corpus identity |
| Carrier corpus | 61 names, identical tuple and ordering to the reference |
| `pip install .` | succeeds (build backend validates `pyproject.toml`) |
| Runs from outside the repo | yes — `package-data` ships `data/carriers.txt` |
| Console script + `python -m nemesiis` | both work |
| Scrub audit | **clean — no host or client identifiers** |
| Provenance labels | generic only (`live-validated`, `host-harvested`, `public-corpus`, `derived`, `unknown`) |

## Scrub audit detail

The tool was extracted from an internal working copy that contained client
hostnames, IP addresses and a vhost value. The extraction removed the carrier
block wholesale (which carried per-carrier client-host annotations), and five
remaining sites were then genericised:

1. three comment references to internal report filenames — replaced with the
   underlying public facts (the published writeup and the MSRC advisory)
2. two comment examples naming a client machine — replaced with a generic
   description
3. an absolute path into the internal working tree, in the test harness —
   the reference path is now environment-supplied only, with no default
4. this checklist itself, which had quoted the audit pattern — and therefore
   enumerated every client identifier it was looking for. The audit is now
   described, not transcribed.

Final audit — content scan over every tracked file, for IPv4/IPv6 literals,
domain-shaped tokens, machine-name-shaped tokens, absolute filesystem paths,
email addresses, engagement-document filenames and operator identity:

```
→ no matches (the only IP literal is 192.0.2.10, RFC 5737 documentation range)
```

Git metadata was checked too: the commit author and committer are a generic
build identity, not a person.

## Placeholders to fill before publishing

- [ ] `pyproject.toml` — `authors[0].name` is `TODO: operator`
- [ ] `LICENSE` — copyright line is `TODO: operator`
- [ ] **Add `[project.urls]` with a real repository URL.** It is deliberately
      absent: setuptools validates the field and a placeholder string fails the
      build (this was caught during testing).

## Decisions that are the operator's, not this repository's

1. **`--harvest` (post-exploitation) is currently INCLUDED.** It reads
   configuration and secret-class strings from an already-exploited host. It is
   documented in the README with a warning. Strip it, and its CLI flags, if the
   intent is a vulnerability-only tool.
2. **`--fleet` is currently INCLUDED.** It probes a host list at a paced rate. It
   is easy to point at infrastructure you do not own. Same decision.
3. **The marker prefix `NEMESIIS-RCE` is baked into the payload.** It is part of
   the bytes that the equivalence gate pins, so changing it would invalidate the
   recorded test evidence. Operators can override per-run with `--tag`. Keeping it
   means markers written by this tool are indistinguishable from other users of
   it.
4. **`netfx- 6.2.9200` (Server 2012) is not in the corpus** — nor in any published
   community listing. The coverage feature reports this rather than hiding it.

## Fixed during live testing (2026-12-10)

**`--dry-run` sent live traffic.** Found by running `--check --dry-run` against a
live target and receiving a real `200` with a marker — the flag was honoured by
some modes but **not by `--check`**, which had no dry-run handling at all.

The fix guards the **single send chokepoint** (`engine.send`) rather than each
mode: `--dry-run` sets a module flag, `send` raises `DryRunBlocked` instead of
opening a socket, and the entry point (`cli.run`, plus the `__main__` blocks)
reports what would have been sent. Guarding per-mode was rejected because the
next mode added would silently reintroduce the bug — which is exactly how this
one arose.

Verified against a **local listener**, which removes all ambiguity:

| run | connections observed |
|---|---|
| `--check --dry-run` | **0** |
| `--check` (positive control) | **1** |

Reported to the user rather than quietly patched, because it caused one
unintended live marker request during testing.

## Added before publish (2026-12-10)

- **`--version`** — `__version__` existed in the package but was not reachable
  from the CLI, so an installed tool could not report its own version.
- **`SECURITY.md`** — it was listed as promised and was missing. It names the
  failure mode we most care about: any path where `--dry-run` opens a socket.
- **CI: lint + syntax floor.** `ruff` now runs in CI, and every file is parsed
  with a 3.8 grammar to enforce the declared `requires-python`. No linter was
  installed locally during development, which is how a wrong-variable bug in my
  own audit check survived a manual review — CI catches that class mechanically.
- **README: "The techniques".** Three approaches (`universal`, `simple`/`--page`,
  `--proc`/`--native`) and the command-delivery options were only discoverable in
  `--help`. The README now names them, plus the handful of flags whose purpose is
  not obvious from the name. Plumbing flags (`--timeout`, `--out`, `--insecure`)
  remain `--help`-only by choice.

Verified after these changes: 135 tests pass, `py_compile` clean, flag parity is
**71 vs 70** — `--version` is the single deliberate divergence from the
reference, and the request path is untouched (same 5 differing functions: 2
dry-run, 3 docstring scrubs).

## Not done

- No remote configured, nothing pushed.
- No CI run yet (the workflow is committed and will run on first push).
- Windows-specific behaviour is untested on Windows; development was on Linux
  against live and lab targets.
