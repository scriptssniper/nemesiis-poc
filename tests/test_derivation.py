"""Structural properties of the carrier hash, and a corpus sanity check.

See CARRIER-DERIVATION.md. Three verified properties:

  1. h(v1) - h(v2) depends only on the VERSION GAP, not the absolute version
  2. the gap -> delta map is ARCHITECTURE-independent
  3. the arch delta is FAMILY-independent

The practical use of (1) is that the corpus can be extended by arithmetic. The practical
use of asserting it here is different and blunter: **a contributed name whose hash is
wrong will break additivity, and this test will say so.** A corpus is only as good as its
names, and a plausible-looking wrong name is worse than a missing one -- it burns a
request and reports a false negative.
"""
import itertools
import os
import sys
from collections import defaultdict

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from nemesiis import carriers  # noqa: E402

M = 1 << 64
ARCH_DELTA = 0x47AD36D7147C2906


def _rows():
    out = []
    for n in carriers.WINSXS_DIRS:
        p = n.split("_")
        out.append((p[0], p[1], p[4], int(p[6], 16)))
    return out


ROWS = _rows()
VKEY = lambda v: tuple(int(x) for x in v.split(".")[:4])
GAP = lambda a, b: tuple(VKEY(b)[i] - VKEY(a)[i] for i in range(4))


def _per(arch, fam):
    return sorted({(v, h) for a, f, v, h in ROWS if a == arch and f == fam})


def test_hash_is_additive_in_the_version():
    """Property 1. Any counterexample means a bad name in the corpus."""
    for fam in sorted({f for _, f, _, _ in ROWS}):
        for arch in ("x86", "amd64"):
            seq = _per(arch, fam)
            if len(seq) < 3:
                continue
            seen = defaultdict(set)
            for (v1, h1), (v2, h2) in itertools.combinations(seq, 2):
                seen[GAP(v1, v2)].add((h1 - h2) % M)
            bad = {g: s for g, s in seen.items() if len(s) > 1}
            assert not bad, (
                "%s/%.14s: the same version gap produced different deltas, which means at "
                "least one hash in the corpus is wrong: %s" % (arch, fam, list(bad)[:2]))


def test_gap_map_is_architecture_independent():
    """Property 2."""
    maps = {}
    for arch in ("x86", "amd64"):
        m = {}
        for (v1, h1), (v2, h2) in itertools.combinations(
                [x for x in _per(arch, "netfx4-aspnet") if len(x)], 2):
            m[GAP(v1, v2)] = (h1 - h2) % M
        maps[arch] = m
    common = set(maps["x86"]) & set(maps["amd64"])
    assert common, "no gaps shared between architectures -- corpus too small to check"
    disagree = [g for g in common if maps["x86"][g] != maps["amd64"][g]]
    assert not disagree, "gap->delta differs between architectures for %s" % disagree[:3]


def test_arch_delta_is_family_independent():
    """Property 3."""
    for fam in sorted({f for _, f, _, _ in ROWS}):
        deltas = set()
        for v in {v for a, f, v, _ in ROWS if f == fam}:
            m = {a: h for a, f2, vv, h in ROWS if f2 == fam and vv == v}
            if "x86" in m and "amd64" in m:
                deltas.add((m["x86"] - m["amd64"]) % M)
        if deltas:
            assert deltas == {ARCH_DELTA}, (
                "%.14s arch delta is %s, expected 0x%x"
                % (fam, [hex(d) for d in deltas], ARCH_DELTA))


def test_the_documented_example_still_reproduces():
    """The +400 extrapolation quoted in CARRIER-DERIVATION.md."""
    x86 = dict(_per("x86", "netfx4-aspnet"))
    d400 = (x86["4.0.9296.16561"] - x86["4.0.9696.16561"]) % M
    # apply it to a *different* version with the same gap and check the real pair
    # d400 is h(v) - h(v+400), so stepping DOWN 400 builds is + d400
    predicted = (x86["4.0.9664.16426"] + d400) % M
    assert predicted == x86["4.0.9264.16426"], "the documented +400 example no longer holds"
