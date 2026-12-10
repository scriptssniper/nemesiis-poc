"""--max-names bounds per-host cost, and must never masquerade as coverage.

Measured 2026-12-10: a host answering 400/404 costs every carrier x every depth
because the inner `break` only exits the depth loop, not the carrier loop. That is
~186 requests / ~240 s per host -- which is where an entire fleet sweep's runtime went.

The cap trades recall for time. That trade is fine; pretending a capped run is a clean
one is not.
"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from nemesiis import engine


class _Args:
    simple = False
    target_rel = None
    winsxs = None
    no_cache = True
    arch = "auto"
    triage = False
    all_arch = False
    max_names = 0


def test_uncapped_returns_full_corpus():
    a = _Args()
    assert len(engine.target_names(a, "https://example.invalid")) > 8


def test_cap_limits_carriers():
    a = _Args()
    a.max_names = 8
    assert len(engine.target_names(a, "https://example.invalid")) == 8


def test_zero_means_no_cap():
    a = _Args()
    a.max_names = 0
    assert len(engine.target_names(a, "https://example.invalid")) > 8
