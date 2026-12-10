"""Command-line entry point.

The argument surface lives in :mod:`nemesiis.engine` because request
construction and the CLI share module state (encoding selection mutates the
payload builders). This module is the stable import path for packaging and
tools, so the entry point does not move if the internals are reorganised.

``run()`` also enforces the ``--dry-run`` contract: the guard lives in
``engine.send`` and raises :class:`~nemesiis.engine.DryRunBlocked` rather than
opening a socket. Catching it here means one guard covers every mode, including
any future mode that forgets to check the flag.
"""
from .engine import DryRunBlocked, main  # noqa: F401

__all__ = ["main", "run"]


def run(argv=None):
    """Entry point. Returns a process exit status."""
    try:
        return main()
    except DryRunBlocked as blocked:
        print("DRY-RUN: connection to %s:%s suppressed -- no socket was opened"
              % (blocked.host, blocked.port))
        print("DRY-RUN: would have sent %d bytes" % len(blocked.request))
        print("DRY-RUN: nothing was transmitted; re-run without --dry-run to send")
        return 0
