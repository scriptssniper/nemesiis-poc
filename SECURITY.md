# Security policy

## Reporting a vulnerability

Open a **private** security advisory on the repository (GitHub → Security →
Advisories → Report a vulnerability) rather than a public issue, or contact the
maintainer by the address listed in `pyproject.toml`.

Please include: affected version, the exact command, and what you expected
versus what happened. A reproducer against a host you control is ideal.

## Scope

This is offensive tooling published for **authorised testing, detection
engineering and research**. Reports we care about most:

- the tool **sending traffic when it should not** — in particular any path where
  `--dry-run` opens a socket, since that flag is relied on as a safety preview
- request construction that silently differs from what is documented
- crash / traceback on a documented flag combination

## Out of scope

- "this tool can exploit a vulnerable host" — that is its purpose
- findings that require the operator to have already pointed the tool at a
  system they are not authorised to test
- detection-evasion ideas

## Supported versions

Pre-1.0: only the latest commit is supported.
