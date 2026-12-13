"""The verdict layer: the part that turns a response into a word, previously untested.

No test referenced run_check, check_verdict, the fleet worker, --simple or --sidestep.
Six defects survived in that gap, every one of them a wrong verdict. These pin the
fixed behaviours and the invariants that keep them fixed.
"""
import os
import re
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from nemesiis import engine

STRICT = re.compile(rb"NEMESIIS-RCE:[A-Za-z0-9][A-Za-z0-9._-]{2,63}")


def _src():
    return open(os.path.join(os.path.dirname(os.path.dirname(
        os.path.abspath(__file__))), "nemesiis", "engine.py")).read()


# --- the --simple marker -----------------------------------------------------------------

def test_simple_payload_text_cannot_match_the_detector():
    """Echo safety: the injected TEXT must not look like executed output.

    The payload writes marker + MachineName by CONCATENATION, so a host that reflects the
    payload shows `NEMESIIS-RCE:"` -- never `NEMESIIS-RCE:<token>`. If this ever fails, the
    reflection false positive (v0.0.14) comes straight back through --simple.
    """
    body = "".join(engine.build_body_simple("deadbeef"))
    assert "NEMESIIS-RCE" in body, "fixture must contain the literal"
    assert not STRICT.search(body.encode()), "payload text must not match the detector"


def test_simple_marker_matches_at_runtime():
    """...but what the SERVER writes must match, or --simple can never report a hit."""
    assert STRICT.search(b"NEMESIIS-RCE:LAB-HOST-01"), "genuine output must match"


# --- one marker regex, everywhere --------------------------------------------------------

def test_no_loose_marker_regex_remains():
    """`NEMESIIS-RCE:?` matches a bare literal -- the v0.0.14 false positive.

    It survived in the fleet worker after the fix because only `attempt` was patched.
    """
    assert "NEMESIIS-RCE:?" not in _src(), (
        "a loose marker regex is back; it matches reflected payload text")


# --- sidestep must not call a bare 2xx a compromise --------------------------------------

def test_sidestep_requires_a_marker():
    """A 2xx with a body proves something answered, not that anything executed."""
    src = _src()
    i = src.find("def run_exec_sidestep")
    seg = src[i:i + 4000]
    assert "marker_hit" in seg, "sidestep verdict must consult the marker"
    assert 'result=INCONCLUSIVE' in seg, "sidestep must be able to say it does not know"


# --- shape control must exit the CARRIER loop and must not poison the cache --------------

def test_shape_rejected_blocks_caching():
    """A refused shape is a property of the host, not of the carrier name."""
    src = _src()
    assert "hard_depths and not shape_rejected" in src, (
        "a shape-rejected host would cache 400@N per carrier, guaranteeing later false "
        "negatives even after the delivery shape is fixed")


def test_shape_control_breaks_the_carrier_loop():
    """The break must be at carrier-loop indent; inside the depth loop it exited only that."""
    src = _src()
    assert re.search(r"(?m)^        if shape_rejected:\n            break", src), (
        "shape_rejected break is not at carrier-loop level")
