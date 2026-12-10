"""Fleet resume must skip settled negatives, not just positives.

Observed 2026-12-10 on a 40-host sweep: three successive relaunches each began at
host 1 again, and the TSV grew a new header every time. The resume loop counted a
host as finished only when its result started with ``MARKER`` -- so a fleet where
almost everything is negative was rescanned in full on every run, and because the
done-set was always empty the header was rewritten each time.

That is the difference between "resumable" as a claim and as a behaviour, and on a
paced sweep of someone else's estate the cost is re-sent exploit requests.
"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from nemesiis.engine import _fleet_settled


def test_negative_http_answers_are_settled():
    for r in ("NOT:404", "NOT:500", "NOT:400", "NOT:403", "NOT:301", "NOT:200"):
        assert _fleet_settled(r), r


def test_hits_and_in_scope_are_settled():
    for r in ("MARKER:LAB-HOST-01", "IN_SCOPE"):
        assert _fleet_settled(r), r


def test_transients_are_retried():
    """A timeout or an unreachable host may differ next run, so it must be retried."""
    for r in ("NOT:NR", "NOT:unreachable", "NOT:badurl", ""):
        assert not _fleet_settled(r), r


def test_header_row_is_not_a_result():
    assert not _fleet_settled("result")
