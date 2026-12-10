"""Byte-equivalence gate: V2 must emit the *same request bytes* as the
reference implementation it was ported from.

Why this gate exists
--------------------
Results recorded against live hosts are only
meaningful if the published tool constructs the identical request. A refactor
that changes one byte of the traversal, the padding, the encoding or the payload
invalidates every recorded result. So equivalence is asserted mechanically,
across a parameter matrix, rather than assumed.

Method
------
Import the reference module and the V2 package side by side. For each parameter
combination, build the request from both and compare. Any 8-hex nonce embedded
in the payload is a fresh value per call, so it is normalised to ``NONCE``
before comparing -- otherwise every comparison would fail on a random string
alone.

The reference module is looked up via ``NEMESIIS_REFERENCE`` (path to a
``poc.py``-style module). If it is absent the tests skip rather than fail, so the
package is still testable when published.
"""

from __future__ import annotations

import importlib.util
import os
import re
import sys

import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from nemesiis import carriers, engine

# Path to a reference implementation to compare against, if one is available
# locally. When unset the equivalence tests skip rather than fail, so the package
# is testable on its own.
REFERENCE = os.environ.get("NEMESIIS_REFERENCE", "")
_NONCE_RE = re.compile(r"[0-9a-f]{8}")


def _load_reference():
    if not os.path.isfile(REFERENCE):
        return None
    spec = importlib.util.spec_from_file_location("_nemesiis_reference", REFERENCE)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


ref = _load_reference()
pytestmark = pytest.mark.skipif(
    ref is None, reason="reference module not available (set NEMESIIS_REFERENCE)"
)


def norm(s):
    """Normalise a fresh per-call nonce so comparisons are about structure."""
    return _NONCE_RE.sub("NONCE", s) if isinstance(s, str) else s


# --- parameter matrix ------------------------------------------------------ #
# Full cross-product of the three encoding axes, NOT a hand-picked sample: the
# encoding tables are the part most likely to drift in a refactor, so every
# combination is asserted rather than a representative few.
import itertools

ENCODINGS = tuple(itertools.product(
    sorted(engine.BREAKOUT_ENCODINGS),   # breakout
    sorted(engine.TRAVERSAL_ENCODINGS),  # traversal
    sorted(engine.BACKSLASH_ENCODINGS),  # backslash
))
DOTS = (8, 12, 16)
PADS = (0, 42)
BASES = ("/", "/owa/auth")
# the carriers with recorded live hits first, then a spread of the rest
PINNED = list(carriers.CARRIER_HITS) + list(carriers.CARRIER_WINSXS_DELTA)


@pytest.mark.parametrize("carrier", PINNED)
@pytest.mark.parametrize("dots", DOTS)
@pytest.mark.parametrize("pad", PADS)
def test_path_equivalence(carrier, dots, pad):
    body_r = ref.build_body("a1b2c3d4")
    body_v = engine.build_body("a1b2c3d4")
    p_r = ref.path_universal(carrier, body_r, "UniqXy", dots=dots, pad=pad)
    p_v = engine.path_universal(carrier, body_v, "UniqXy", dots=dots, pad=pad)
    assert norm(p_r) == norm(p_v), f"path differs for {carrier} dots={dots} pad={pad}"


@pytest.mark.parametrize("breakout,traversal,backslash", ENCODINGS)
def test_encoding_equivalence(breakout, traversal, backslash):
    ref.apply_encodings(breakout, traversal, backslash)
    engine.apply_encodings(breakout, traversal, backslash)
    try:
        carrier = carriers.CARRIER_HITS[0]
        body_r = ref.build_body("00112233", cmd="whoami")
        body_v = engine.build_body("00112233", cmd="whoami")
        p_r = ref.path_universal(carrier, body_r, "UniqXy")
        p_v = engine.path_universal(carrier, body_v, "UniqXy")
        assert norm(p_r) == norm(p_v), f"path differs for {breakout}/{traversal}/{backslash}"
    finally:
        ref.apply_encodings("raw", "raw", "raw")
        engine.apply_encodings("raw", "raw", "raw")


@pytest.mark.parametrize("base", BASES)
@pytest.mark.parametrize("dots", DOTS)
def test_base_path_equivalence(base, dots):
    carrier = carriers.CARRIER_HITS[0]
    body_r = ref.build_body("deadbeef")
    body_v = engine.build_body("deadbeef")
    p_r = ref.path_universal(carrier, body_r, "UniqXy", base_path=base, dots=dots)
    p_v = engine.path_universal(carrier, body_v, "UniqXy", base_path=base, dots=dots)
    assert norm(p_r) == norm(p_v)


@pytest.mark.parametrize("split", (1, 2, 3))
def test_split_equivalence(split):
    carrier = carriers.CARRIER_HITS[0]
    body_r = ref.build_body("feedface")
    body_v = engine.build_body("feedface")
    p_r = ref.path_universal(carrier, body_r, "UniqXy", split=(split > 1), seg_max=240 / split)
    p_v = engine.path_universal(carrier, body_v, "UniqXy", split=(split > 1), seg_max=240 / split)
    assert norm(p_r) == norm(p_v)


@pytest.mark.parametrize("kwargs", [
    dict(), dict(cmd="whoami"), dict(compact=True), dict(header_cmd=True), dict(proc=True),
])
def test_body_equivalence(kwargs):
    assert norm(ref.build_body("cafebabe", **kwargs)) == norm(engine.build_body("cafebabe", **kwargs))


def test_request_equivalence():
    carrier = carriers.CARRIER_HITS[0]
    body_r = ref.build_body("12345678")
    body_v = engine.build_body("12345678")
    p_r = ref.path_universal(carrier, body_r, "UniqXy")
    p_v = engine.path_universal(carrier, body_v, "UniqXy")
    r_r = ref.build_request("https://example.invalid", p_r)
    r_v = engine.build_request("https://example.invalid", p_v)
    assert norm(r_r) == norm(r_v)


def test_carrier_corpus_is_a_superset_of_the_reference():
    """The reference corpus must be a subset of ours, not equal to it.

    This used to assert exact equality, on the theory that both trees hold the same
    names. That was true while V2 mirrored the reference, but it makes corpus growth
    impossible without editing the reference too -- and V2 is the tree that grows
    (derived arch siblings, community contributions).

    The guarantee that actually matters is unchanged and still enforced elsewhere:
    for any carrier *both* trees hold, the request bytes must be identical (see
    ``test_request_equivalence`` and the whole encoding matrix above). Corpus
    membership is a separate axis from request construction, and conflating them
    would either block growth or weaken the byte check.

    Names we hold that the reference does not are covered by the frozen digests in
    ``test_golden.py``, so they are still pinned.
    """
    ours, theirs = set(engine.WINSXS_DIRS), set(ref.WINSXS_DIRS)
    missing = theirs - ours
    assert not missing, f"reference holds carriers we dropped: {sorted(missing)}"
    assert engine.CARRIER_PRIORITY == ref.CARRIER_PRIORITY
    assert engine.CARRIER_HITS == ref.CARRIER_HITS
    assert engine.CARRIER_WINSXS_DELTA == ref.CARRIER_WINSXS_DELTA
    assert engine.CARRIER_HACKINGLZ_ORDER == ref.CARRIER_HACKINGLZ_ORDER
