"""arm64 carriers are opt-in, in every mode.

arm64 Windows begins with Windows 10/11 on ARM, so a host advertising IIS/8.5
(Server 2012 R2) cannot be arm64 at all -- there was never an arm64 SKU.

Observed 2026-12-10: a plain --check against an IIS/8.5 host tried an arm64_
carrier, got 400, and printed that name in the verdict line -- one wasted request,
and a result that reads as though arm64 had been selected for a machine that cannot
run it.

The recall trade-off is unchanged and deliberate: any sweep without --all-arch is
blind to arm64-only hosts, and its misses carry no arm64 evidence.
"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from nemesiis.carriers import WINSXS_DIRS, order_by_arch_stage


def _arm(out):
    return [n for n in out if n.startswith("arm64_")]


def test_arm64_not_tried_by_default():
    assert _arm(order_by_arch_stage(list(WINSXS_DIRS))) == []


def test_arm64_not_tried_in_triage():
    assert _arm(order_by_arch_stage(list(WINSXS_DIRS), triage=True)) == []


def test_arm64_on_request_via_all_arch():
    assert len(_arm(order_by_arch_stage(list(WINSXS_DIRS), all_arch=True))) == 3


def test_x86_and_amd64_are_never_dropped():
    """Dropping amd64 would manufacture false negatives -- it stays, always."""
    out = order_by_arch_stage(list(WINSXS_DIRS))
    assert any(n.startswith("x86_") for n in out)
    assert any(n.startswith("amd64_") for n in out)


def test_cached_winner_survives_the_arm64_drop():
    """A known-good carrier is never skipped, whatever the staging rule."""
    arm = [n for n in WINSXS_DIRS if n.startswith("arm64_")]
    out = order_by_arch_stage(list(WINSXS_DIRS), keep=arm[0])
    assert arm[0] in out
