"""Detection-content tests: the patterns must fire on attacks and stay quiet on
normal traffic.

This exists because we shipped a detection pack with a `falsepositives:` list
written from intuition and no evidence. Two purpose-built kits in the ecosystem
test their rules against known-benign logs; ours did not, and the gap was real --
comparing against their content later showed our log signatures were missing the
IIS `%u` escape forms entirely.

A rule that fires on nothing and a rule that fires on everything are both useless,
and only a fixture pair can tell them apart.

The `benign/` file contains lines deliberately adversarial to a naive rule: a
request naming the vulnerable component, one carrying a cookieless session token,
one containing `...` inside a version string. If a rule is widened carelessly, this
test fails -- which is the point.
"""

from __future__ import annotations

import json
import os
import re
import sys

import pytest

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, ROOT)

from nemesiis import carriers

P = json.load(open(os.path.join(ROOT, "detection", "patterns.json"), encoding="utf-8"))
FIXTURES = os.path.join(ROOT, "detection", "fixtures")


def _lines(kind):
    out = []
    for name in sorted(os.listdir(os.path.join(FIXTURES, kind))):
        path = os.path.join(FIXTURES, kind, name)
        with open(path, encoding="utf-8", errors="replace") as fh:
            for n, line in enumerate(fh, 1):
                line = line.rstrip("\n")
                if line.strip() and not line.lstrip().startswith("#"):
                    out.append((f"{kind}/{name}:{n}", line))
    return out


BENIGN = _lines("benign")
MALICIOUS = _lines("malicious")


def _has_breakout(line):
    return any(e in line for e in P["url_breakout_encodings"])


def _has_traversal(line):
    return any(t in line for t in P["url_traversal"])


def flagged(line):
    """The URL-shape rule, as the detection docs describe it.

    Deliberately NOT triggered by the component name alone, nor by a cookieless
    token alone -- the benign fixtures contain both, legitimately.
    """
    return _has_breakout(line) or _has_traversal(line)


# --------------------------------------------------------------------------- #
def test_fixtures_are_present():
    assert len(BENIGN) >= 8, "benign fixtures look truncated"
    assert len(MALICIOUS) >= 4, "malicious fixtures look truncated"


@pytest.mark.parametrize("label,line", MALICIOUS, ids=[l for l, _ in MALICIOUS])
def test_attacks_are_detected(label, line):
    assert flagged(line), f"missed a known attack: {label}\n  {line[:140]}"


@pytest.mark.parametrize("label,line", BENIGN, ids=[l for l, _ in BENIGN])
def test_benign_traffic_is_not_flagged(label, line):
    assert not flagged(line), (
        f"false positive on normal traffic: {label}\n  {line[:140]}\n"
        "If the rule was widened intentionally, say so and move this line to a "
        "documented-known-FP list -- do not silently delete it."
    )


def test_component_name_alone_is_not_a_trigger():
    """A legitimate admin console request names the component. Not an alert."""
    line = "GET /aspnet_webadmin/default.aspx - 443 - 203.0.113.9 Mozilla/5.0 403"
    assert P["carrier_component"] in line
    assert not flagged(line)


def test_cookieless_token_alone_is_not_a_trigger():
    """A legitimate session URL carries a cookieless token. Not an alert."""
    line = "GET /(S(lg4j))/default.aspx - 443 - 203.0.113.9 Mozilla/5.0 302"
    assert any(c in line for c in P["url_cookieless"])
    assert not flagged(line)


def test_both_breakout_encodings_are_covered():
    """The regression that prompted this file: we listed only the percent-encoded
    forms and missed the IIS %u forms."""
    enc = P["url_breakout_encodings"]
    for ch, pct, uform in (("U+201C", "%E2%80%9C", "%u201c"),
                           ("U+201D", "%E2%80%9D", "%u201d"),
                           ("U+2028", "%E2%80%A8", "%u2028")):
        assert pct in enc, f"missing percent form for {ch}"
        assert uform in enc, f"missing %u form for {ch} -- this is the exact gap that was missed"
    assert len(enc) >= 6


@pytest.mark.parametrize("name", carriers.WINSXS_DIRS)
def test_carrier_path_regex_covers_the_whole_corpus(name):
    """The '?' is load-bearing: without it the pattern misses the netfx- family."""
    assert re.search(P["carrier_path_regex"], name), f"carrier pattern misses {name}"


def test_carrier_pattern_without_the_question_mark_would_miss_carriers():
    """Guard the fix itself: prove the un-`?`-ed form is genuinely worse, so nobody
    'simplifies' the pattern back."""
    narrow = re.compile(r"netfx4-aspnet_webadmin_b03f5f7f11d50a3a_4\.0\.\d+\.\d+_none_[0-9a-f]{16}")
    missed = [n for n in carriers.WINSXS_DIRS if not narrow.search(n)]
    assert missed, "the un-?-ed pattern not missing anything would make the correction moot"
    assert all("_netfx-" in m for m in missed), "unexpected family among the misses"


def test_correlation_rule_documents_its_prerequisite():
    """A 4663 rule with no SACL deployed is silent, and silence reads as safety."""
    assert "SACL" in P["correlation"]["prerequisite"]
