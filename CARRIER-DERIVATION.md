# Deriving carrier names

The WinSxS carrier folder name ends in a 64-bit hash:

```
x86_netfx4-aspnet_webadmin_b03f5f7f11d50a3a_4.0.9664.16426_none_1d363a66af05244f
                                                                  └── 64-bit ───┘
```

The community's published analysis concluded the hash is **not derivable** — a grid over
71 known pairs found nothing, and no public reimplementation of Microsoft's
`SxsComputeHash` exists. **That conclusion is correct for the base hash. It is false for
the *deltas*, and the deltas are what you need.**

This document describes three verified structural properties of the hash, and the
derivation primitive they give.

## 1. The hash is additive in the version

`h(v1) − h(v2)` depends **only on the difference between the versions**, not on their
absolute values.

```
4.0.9232.17020 − 4.0.9632.17020   gap=(0, 0, 400, 0)  →  0xdf44caed84d29b7c
4.0.9248.17035 − 4.0.9648.17035   gap=(0, 0, 400, 0)  →  0xdf44caed84d29b7c
4.0.9264.16426 − 4.0.9664.16426   gap=(0, 0, 400, 0)  →  0xdf44caed84d29b7c
4.0.9280.16462 − 4.0.9680.16462   gap=(0, 0, 400, 0)  →  0xdf44caed84d29b7c
4.0.9296.16561 − 4.0.9696.16561   gap=(0, 0, 400, 0)  →  0xdf44caed84d29b7c
```

Verified with **zero counterexamples** across every arch × family combination in the
corpus:

| arch | family | version gaps observed | consistent | inconsistent |
|---|---|---|---|---|
| x86 | `netfx4-` | 286 | 286 | **0** |
| amd64 | `netfx4-` | 217 | 217 | **0** |
| x86 | `netfx-` | 15 | 15 | **0** |
| amd64 | `netfx-` | 10 | 10 | **0** |

Reproduce over your own corpus:

```python
import itertools
from collections import defaultdict
M = 1 << 64
rows = []
for line in open("nemesiis/data/carriers.txt"):
    if line.strip() and not line.startswith("#"):
        p = line.split("#")[0].strip().split("_")
        rows.append((p[0], p[1], p[4], int(p[6], 16)))
vkey = lambda v: tuple(int(x) for x in v.split(".")[:4])
for fam in {f for _, f, _, _ in rows}:
    for arch in ("x86", "amd64"):
        seq = sorted({(v, h) for a, f, v, h in rows if a == arch and f == fam})
        seen = defaultdict(set)
        for (v1, h1), (v2, h2) in itertools.combinations(seq, 2):
            seen[tuple(vkey(v2)[i] - vkey(v1)[i] for i in range(4))].add((h1 - h2) % M)
        bad = {g: s for g, s in seen.items() if len(s) > 1}
        print(arch, fam, "gaps", len(seen), "inconsistent", len(bad))
```

## 2. The gap → delta map is architecture-independent

The same version gap yields the **same delta on x86 and amd64**. Measured: 217 gaps
occur on both architectures, and **all 217 deltas agree**.

That matters because it means the map is a property of the *version pair*, not of the
component — so gaps learned on one architecture apply to the other.

## 3. The arch delta is family-independent

```
h(x86) − h(amd64) = 0x47ad36d7147c2906        (mod 2^64)
```

Identical for `netfx-` and for `netfx4-`. The component families differ, so their base
hashes differ, but the *architecture* offset between them does not.

## The derivation primitive

From **one** carrier name whose hash you know, you can produce:

1. **the other architecture's sibling**, by the constant `0x47ad36d7147c2906`; and
2. **any version reachable by a gap already observed in that family**, because
   `h(v + Δ) = h(v) − delta(Δ)`.

Verified end to end: `4.0.9296.16561 + 400 builds → 4.0.9696.16561` predicts the real
hash exactly, and every testable `+400` extrapolation in the corpus does.

**This is how the corpus can be extended without a host of the matching generation** —
which is the practical problem. A name you lack may be reachable from one you hold.

## 4. arm64 fits the same structure — but we are not betting the corpus on it

The same additive relationship appears to extend to arm64. Measured over the three
arm64 names we hold:

```
x86   − arm64 = 0x47ad3779147c27c2      (identical for all three versions)
amd64 − arm64 = 0x000000a1fffffebc      (identical for all three versions)
```

and the two are internally consistent, which is the part that suggests this is real
rather than coincidence:

```
0x47ad3779147c27c2 − 0x47ad36d7147c2906 = 0x000000a1fffffebc
        (x86 − arm64)      (x86 − amd64)          (amd64 − arm64)
```

So arm64 sits at a fixed offset from both other architectures, and the three offsets
agree exactly across versions 4.0.15840.3, 4.0.15912.0 and 4.0.15920.100.

**We do not use this to populate the corpus, and that is a deliberate choice.** Three
samples is not the same evidence base as the 23 verified x86/amd64 pairs. If the
offset were wrong for some version, the derived name would simply never resolve — and
`--coverage` would then believe arm64 was covered while the host was never actually
tested. **A tool that wrongly claims coverage is worse than one that admits none**,
because the negative it reports looks identical to a real one.

What is used, and safe:

- **four amd64 names** derived from known x86 siblings via the verified delta
  (`10.0.17134.1`, `4.0.15671.0`, `4.0.15744.551`, `4.0.15788.0`), each marked
  `[derived]` with its provenance in `carriers.txt`
- the arm64 relationship documented here, so that whoever obtains a fourth arm64
  sample can check it against the predicted offset

If you have an arm64 Windows host, one captured carrier name settles it: compare
against `x86 − 0x47ad3779147c27c2` and tell us whether it matches.

## What it does not do

- **The base hash is still not derivable.** Additivity gives you *offsets*, not the
  function itself. You cannot compute `h` for an arbitrary version from nothing.
- **The map does not transfer across families, and that is untested rather than
  refuted.** The `netfx4-` and `netfx-` version sets share **zero** gaps — but with 286
  against 15 gaps, zero overlap is what you'd expect by chance. We lack the sample to
  distinguish "no transfer" from "nothing to transfer yet".
- **Derivation is only as good as your gap coverage.** Reach scales as *n(n−1)/2* for
  *n* known versions in a family. Six versions give 15 possible steps; twenty give 190.

## Practical consequence — including for the known gap

We hold **no `netfx-` carrier for Server 2012 (`6.2.9200`)**. No gap connects any of our
six `netfx-` versions to that target, so it is **not derivable today**:

```
held       10.0.14393.0  10.0.17134.1  10.0.19041.1  10.0.22621.1
           6.1.7600.16385  6.3.9600.16384
target     6.2.9200.16384                      → no connecting gap
```

**But the constraint is sample size, not mathematics.** Going from 6 `netfx-` names to 20
gives 190 gaps instead of 15, and any one of them that connects to `6.2.9200.16384`
closes the gap. So the requirement is not "a Server 2012 machine" — it is **any host
carrying `netfx-` names we lack**, which is a far wider set of systems.

That is worth saying plainly, because the earlier framing ("we need a 2012 box, and the
hash isn't derivable") was half wrong: the hash still isn't derivable from nothing, but
it *is* now reachable by arithmetic from names we can get more easily.

## Credits and provenance

The additivity and arch-delta properties were observed here, from a 61-name corpus
assembled by harvesting real machines and taking public listings. The community analysis
that concluded "not derivable" is not wrong — it tested the base hash, not the deltas.
Both statements are true and they are about different things.
