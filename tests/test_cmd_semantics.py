"""Executable proof of the cmd quirks that produced a false "clean" result.

Two traps cost real time on 2026-12-10, both of which silently *removed* output
from a hunts result -- the failure mode reads as a clean host:

  1. The harness built the cmd.exe argument without parentheses. cmd binds a
     redirect to the LAST command in an `a & b & c` chain, so everything earlier
     wrote nowhere.
  2. `if cond cmd1 & cmd2` places cmd2 *inside* the if body, so one false
     condition silently kills every later check -- including any sentinel, which
     is what made the truncated result look trustworthy.

Both are asserted here against real cmd semantics, under wine. Skipped when wine
is unavailable (CI runners do not have it), so this is a local guard.

This is the place to test command construction. Doing it against a live target is
what produced both the bad result and the unnecessary traffic.
"""
import os
import shutil
import subprocess

import pytest

WINE = shutil.which("wine")
# No default path: this box-specific value was previously hard-coded here, in a file
# that is published. Resolved before pytestmark so the guard can reference it.
WINEPREFIX = os.environ.get("WINEPREFIX", "")
pytestmark = pytest.mark.skipif(
    WINE is None or not WINEPREFIX,
    reason="needs wine and a WINEPREFIX in the environment (local-only guard)")


def _run(cmd_string, tmpdir):
    """Run a command through wine's cmd.exe, with the redirect INSIDE the argument
    exactly as the harness builds it."""
    env = dict(os.environ, WINEDEBUG="-all", WINEPREFIX=WINEPREFIX)
    subprocess.run([WINE, "cmd", "/c", cmd_string], env=env, cwd=tmpdir,
                   capture_output=True, text=True, timeout=240)


def _read(tmpdir, name):
    path = os.path.join(tmpdir, name)
    return open(path, encoding="latin-1", errors="replace").read().strip() if os.path.exists(path) else ""


def test_unparenthesised_redirect_loses_earlier_commands(tmp_path):
    """The bug. Documents why the fix was necessary."""
    _run('echo ONE & echo TWO & echo THREE > a.txt', str(tmp_path))
    body = _read(str(tmp_path), "a.txt")
    assert "ONE" not in body, "if this passes, the trap no longer exists -- re-read the harness"
    assert "THREE" in body


def test_parenthesised_redirect_keeps_every_command(tmp_path):
    """The fix: what the harness must build."""
    _run('(echo ONE & echo TWO & echo THREE) > b.txt', str(tmp_path))
    body = _read(str(tmp_path), "b.txt")
    for token in ("ONE", "TWO", "THREE"):
        assert token in body, f"{token} missing -- the redirect wrapper regressed"


def test_a_false_if_swallows_later_commands_without_per_if_parentheses(tmp_path):
    """Trap 2: this is what silently removed everything including the sentinel."""
    _run('if exist C:\\nope echo NOPE & echo SENTINEL > c.txt', str(tmp_path))
    assert "SENTINEL" not in _read(str(tmp_path), "c.txt")


def test_per_if_parentheses_keep_the_sentinel(tmp_path):
    """The shape every hunt command must use."""
    _run('(if exist C:\\nope echo NOPE) & (echo SENTINEL) > d.txt', str(tmp_path))
    assert "SENTINEL" in _read(str(tmp_path), "d.txt")
