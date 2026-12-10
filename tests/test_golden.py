"""Golden-file tests: the request bytes this tool produces are pinned.

Why this exists separately from ``test_equivalence.py``: that file compares against
an external reference implementation supplied via ``NEMESIIS_REFERENCE``, which a
consumer of this package does not have. Without it those tests *skip*, so a
one-byte regression in request construction would pass CI unnoticed.

This file has no such dependency. It carries its own frozen digests, so the
published package verifies itself.

Regenerating the fixture
------------------------
Only when a change to request construction is **intentional**. An unexplained diff
here means the exploit changed, which invalidates every recorded result — that is
the entire point of pinning it. Regenerate with the script described in the commit
that needs it, and say why.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import sys

import pytest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))

from nemesiis import carriers, engine

FIXTURE = os.path.join(os.path.dirname(HERE), "nemesiis", "data", "golden_requests.json")
NONCE = "a1b2c3d4"          # fixed so digests are deterministic
_NONCE_RE = re.compile(r"[0-9a-f]{8}")


def _digest(request_bytes):
    return hashlib.sha256(
        _NONCE_RE.sub("NONCE", request_bytes.decode("latin1")).encode()
    ).hexdigest()


def _request(carrier, body, **kw):
    path = engine.path_universal(carrier, body, "UniqXy", **kw)
    return engine.build_request("https://example.invalid", path)[3]


with open(FIXTURE, encoding="utf-8") as fh:
    DATA = json.load(fh)

ENCODING_CASES = [c for c in DATA["cases"] if c[0] == "enc"]
DEPTH_CASES = [c for c in DATA["cases"] if c[0] == "depth"]
BODY_CASES = [c for c in DATA["cases"] if c[0] == "body"]


def test_fixture_is_present_and_sane():
    assert DATA["case_count"] == len(DATA["cases"])
    assert DATA["case_count"] > 100, "fixture looks truncated"
    assert DATA["nonce_normalised"] is True


@pytest.mark.parametrize("case", ENCODING_CASES,
                         ids=lambda c: f"{c[2]}-{c[3]}-{c[4]}")
def test_encoding_matrix_digest(case):
    _, carrier, breakout, traversal, backslash, expected = case
    engine.apply_encodings(breakout, traversal, backslash)
    try:
        got = _digest(_request(carrier, engine.build_body(NONCE), dots=8, pad=42))
    finally:
        engine.apply_encodings("raw", "raw", "raw")
    assert got == expected, (
        f"request bytes changed for breakout={breakout} traversal={traversal} "
        f"backslash={backslash}: this alters the exploit, not just formatting"
    )


@pytest.mark.parametrize("case", DEPTH_CASES,
                         ids=lambda c: f"{carriers.arch_of(c[1])}-{c[1][-16:]}-d{c[2]}-p{c[3]}")
def test_carrier_depth_pad_digest(case):
    _, carrier, dots, pad, expected = case
    got = _digest(_request(carrier, engine.build_body(NONCE), dots=dots, pad=pad))
    assert got == expected, f"request bytes changed for {carrier} dots={dots} pad={pad}"


@pytest.mark.parametrize("case", BODY_CASES, ids=lambda c: f"{c[2]}")
def test_payload_variant_digest(case):
    _, carrier, body_name, expected = case
    kwargs = {"marker": {}, "cmd": {"cmd": "whoami"}, "compact": {"compact": True},
              "header-cmd": {"header_cmd": True}, "proc": {"proc": True}}[body_name]
    got = _digest(_request(carrier, engine.build_body(NONCE, **kwargs)))
    assert got == expected, f"payload variant '{body_name}' changed"


def test_every_shipped_carrier_is_covered():
    """A carrier added without a golden case would go unverified."""
    covered = {c[1] for c in DATA["cases"] if len(c) > 1 and c[1].startswith(("x86_", "amd64_", "arm64_"))}
    missing = set(carriers.WINSXS_DIRS) - covered
    assert not missing, f"carriers with no golden case: {sorted(missing)}"
