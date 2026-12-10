"""Carrier corpus for the NemesIIS (CVE-2026-142748) universal path technique.

The corpus lives in ``data/carriers.txt`` as data, not code, so it can be
extended or diffed without touching logic. This module is the only place that
knows how to read it.

Background: the technique lands on a VB.NET page inside the WinSxS component
store. The component folder name embeds the assembly identity, so it differs per
architecture, per carrier family, and per installed servicing level. Two families
matter and they are versioned differently:

``netfx4-``  ASP.NET 4.x. Installable on any Windows generation; the folder token
             is the .NET build (``4.0.*``). Present on nearly every host.
``netfx-``   ASP.NET 2.0/3.5. In-box, shipped with the OS; the folder token is
             the **Windows build** (``6.1.7600.16385`` = 2008R2 RTM,
             ``6.3.9600.16384`` = 2012 R2, ``10.0.14393.0`` = Server 2016, ...).

``.NET 2.0/3.5`` has no ``Switch.System.IO.UseLegacyPathHandling`` -- legacy path
handling is always on -- which makes it the most exploitable generation and the
one whose carrier depends on the target's exact Windows build. A host whose
generation has no held ``netfx-`` carrier can never yield a legacy-runtime marker
with this corpus; see :mod:`nemesiis.coverage`.
"""

from __future__ import annotations

import os

_HERE = os.path.dirname(os.path.abspath(__file__))
DATA_FILE = os.path.join(_HERE, "data", "carriers.txt")

_ARCH_PREFIXES = ("x86_", "amd64_", "arm64_")
ARCHES = ("x86", "amd64", "arm64")


def _parse(path=DATA_FILE):
    """Parse carriers.txt -> (names_tuple, provenance_dict, meta_dict)."""
    names, provenance, meta = [], {}, {}
    with open(path, encoding="utf-8") as fh:
        for raw in fh:
            line = raw.strip()
            if not line or line.startswith("#"):
                continue
            name, _, comment = line.partition("#")
            name = name.strip()
            if not name:
                continue
            names.append(name)
            meta[name] = [f.strip() for f in comment.split()] if comment else []
            # provenance is the bracketed token, e.g. "[live-validated]"
            prov = "unknown"
            for field in meta[name]:
                if field.startswith("[") and field.endswith("]"):
                    prov = field.strip("[]")
            provenance[name] = prov
    return tuple(names), provenance, meta


WINSXS_DIRS, PROVENANCE, _META = _parse()


def load(path):
    """Load a carrier file supplied by the operator (``--winsxs-file``).

    Same format as ``data/carriers.txt``: one name per line, optional
    ``# arch family version [provenance]`` annotation. Returns
    ``(names, provenance, meta)``. Raises OSError on an unreadable path and
    ValueError if the file yields no names at all -- an empty corpus would
    silently turn every scan into a vacuous negative, which is the one failure
    this project exists to avoid.
    """
    names, provenance, meta = _parse(path)
    if not names:
        raise ValueError("no carrier names found in %s" % path)
    return names, provenance, meta

# Ordering metadata. These are *sequence* definitions, not corpus data, so they
# stay in code: CARRIER_PRIORITY decides which carriers are tried first, and the
# sequence inside CARRIER_HACKINGLZ_ORDER is intentional and not derivable.
CARRIER_HITS = (
    "x86_netfx4-aspnet_webadmin_b03f5f7f11d50a3a_4.0.9664.16426_none_1d363a66af05244f",
    "x86_netfx4-aspnet_webadmin_b03f5f7f11d50a3a_4.0.9696.16561_none_22a60268a7161780",
    "x86_netfx4-aspnet_webadmin_b03f5f7f11d50a3a_4.0.15744.161_none_e43af07bbe6f8f08",
    "x86_netfx4-aspnet_webadmin_b03f5f7f11d50a3a_4.0.15713.0_none_ed855a5f1b45acc8",
)
CARRIER_WINSXS_DELTA = (
    "amd64_netfx-aspnet_webadmin_b03f5f7f11d50a3a_6.3.9600.16384_none_b33ab571f4144d23",
    "amd64_netfx4-aspnet_webadmin_b03f5f7f11d50a3a_4.0.9600.16384_none_cab888d3aa59446e",
    "x86_netfx4-aspnet_webadmin_b03f5f7f11d50a3a_4.0.9600.16384_none_1265bfaabed56d74",
)
CARRIER_HACKINGLZ_ORDER = (
    "x86_netfx4-aspnet_webadmin_b03f5f7f11d50a3a_4.0.15920.100_none_e62aa92153a1f37b",
    "x86_netfx4-aspnet_webadmin_b03f5f7f11d50a3a_4.0.15912.0_none_f151494915932ca3",
    "amd64_netfx4-aspnet_webadmin_b03f5f7f11d50a3a_4.0.15920.100_none_9e7d724a3f25ca75",
    "amd64_netfx4-aspnet_webadmin_b03f5f7f11d50a3a_4.0.15912.0_none_a9a412720117039d",
    "arm64_netfx4-aspnet_webadmin_b03f5f7f11d50a3a_4.0.15912.0_none_a9a411d0011704e1",
    "x86_netfx4-aspnet_webadmin_b03f5f7f11d50a3a_4.0.15840.3_none_ef68d661186ea5c4",
    "x86_netfx4-aspnet_webadmin_b03f5f7f11d50a3a_4.0.15806.0_none_ef6ed2fb18694515",
    "x86_netfx4-aspnet_webadmin_b03f5f7f11d50a3a_4.0.15744.161_none_e43af07bbe6f8f08",
    "x86_netfx4-aspnet_webadmin_b03f5f7f11d50a3a_4.0.15744.551_none_e43af837be6f8353",
    "x86_netfx4-aspnet_webadmin_b03f5f7f11d50a3a_4.0.15552.17062_none_5c076eac410995cb",
    "x86_netfx4-aspnet_webadmin_b03f5f7f11d50a3a_4.0.14928.17072_none_54c0ce049c17eb90",
    "x86_netfx4-aspnet_webadmin_b03f5f7f11d50a3a_4.0.14320.17035_none_b49003d23d027f4f",
    "x86_netfx4-aspnet_webadmin_b03f5f7f11d50a3a_4.0.10608.17020_none_6659cc18553657c6",
    "x86_netfx4-aspnet_webadmin_b03f5f7f11d50a3a_4.0.9696.16561_none_22a60268a7161780",
    "x86_netfx4-aspnet_webadmin_b03f5f7f11d50a3a_4.0.9680.16462_none_2197a952a8096c9d",
    "x86_netfx4-aspnet_webadmin_b03f5f7f11d50a3a_4.0.9664.16426_none_1d363a66af05244f",
    "x86_netfx4-aspnet_webadmin_b03f5f7f11d50a3a_4.0.9648.17035_none_18da414ab5fbd672",
    "x86_netfx4-aspnet_webadmin_b03f5f7f11d50a3a_4.0.9632.17020_none_17cb7076b6ef78c3",
    "x86_netfx4-aspnet_webadmin_b03f5f7f11d50a3a_4.0.9296.16561_none_01eacd562be8b2fc",
    "x86_netfx4-aspnet_webadmin_b03f5f7f11d50a3a_4.0.9280.16462_none_00dc74402cdc0819",
    "x86_netfx4-aspnet_webadmin_b03f5f7f11d50a3a_4.0.9264.16426_none_fc7b055433d7bfcb",
    "x86_netfx4-aspnet_webadmin_b03f5f7f11d50a3a_4.0.9248.17035_none_f81f0c383ace71ee",
    "x86_netfx4-aspnet_webadmin_b03f5f7f11d50a3a_4.0.9232.17020_none_f7103b643bc2143f",
    "x86_netfx4-aspnet_webadmin_b03f5f7f11d50a3a_4.0.14305.0_none_fcbb17e70d035e22",
    "x86_netfx4-aspnet_webadmin_b03f5f7f11d50a3a_4.0.15713.0_none_ed855a5f1b45acc8",
    "amd64_netfx4-aspnet_webadmin_b03f5f7f11d50a3a_4.0.15713.0_none_a5d8238806c983c2",
    "amd64_netfx4-aspnet_webadmin_b03f5f7f11d50a3a_4.0.14305.0_none_b50de10ff887351c",
    "amd64_netfx4-aspnet_webadmin_b03f5f7f11d50a3a_4.0.15806.0_none_a7c19c2403ed1c0f",
    "amd64_netfx4-aspnet_webadmin_b03f5f7f11d50a3a_4.0.15840.3_none_a7bb9f8a03f27cbe",
    "amd64_netfx4-aspnet_webadmin_b03f5f7f11d50a3a_4.0.15744.161_none_9c8db9a4a9f36602",
    "amd64_netfx4-aspnet_webadmin_b03f5f7f11d50a3a_4.0.15552.17062_none_145a37d52c8d6cc5",
    "amd64_netfx4-aspnet_webadmin_b03f5f7f11d50a3a_4.0.14928.17072_none_0d13972d879bc28a",
    "amd64_netfx4-aspnet_webadmin_b03f5f7f11d50a3a_4.0.14320.17035_none_6ce2ccfb28865649",
    "amd64_netfx4-aspnet_webadmin_b03f5f7f11d50a3a_4.0.10608.17020_none_1eac954140ba2ec0",
    "amd64_netfx4-aspnet_webadmin_b03f5f7f11d50a3a_4.0.9696.16561_none_daf8cb919299ee7a",
    "amd64_netfx4-aspnet_webadmin_b03f5f7f11d50a3a_4.0.9680.16462_none_d9ea727b938d4397",
    "amd64_netfx4-aspnet_webadmin_b03f5f7f11d50a3a_4.0.9664.16426_none_d589038f9a88fb49",
    "amd64_netfx4-aspnet_webadmin_b03f5f7f11d50a3a_4.0.9648.17035_none_d12d0a73a17fad6c",
    "amd64_netfx4-aspnet_webadmin_b03f5f7f11d50a3a_4.0.9632.17020_none_d01e399fa2734fbd",
    "amd64_netfx4-aspnet_webadmin_b03f5f7f11d50a3a_4.0.9296.16561_none_ba3d967f176c89f6",
    "amd64_netfx4-aspnet_webadmin_b03f5f7f11d50a3a_4.0.9280.16462_none_b92f3d69185fdf13",
    "amd64_netfx4-aspnet_webadmin_b03f5f7f11d50a3a_4.0.9264.16426_none_b4cdce7d1f5b96c5",
    "amd64_netfx4-aspnet_webadmin_b03f5f7f11d50a3a_4.0.9248.17035_none_b071d561265248e8",
    "amd64_netfx4-aspnet_webadmin_b03f5f7f11d50a3a_4.0.9232.17020_none_af63048d2745eb39",
    "arm64_netfx4-aspnet_webadmin_b03f5f7f11d50a3a_4.0.15920.100_none_9e7d71a83f25cbb9",
    "arm64_netfx4-aspnet_webadmin_b03f5f7f11d50a3a_4.0.15840.3_none_a7bb9ee803f27e02",
)
CARRIER_PRIORITY = CARRIER_HITS + CARRIER_WINSXS_DELTA + CARRIER_HACKINGLZ_ORDER


# --------------------------------------------------------------------------- #
# queries                                                                      #
# --------------------------------------------------------------------------- #
def arch_of(name):
    """'x86' | 'amd64' | 'arm64' | None."""
    for a in ARCHES:
        if name.startswith(a + "_"):
            return a
    return None


def family_of(name):
    """'netfx' | 'netfx4' | None -- the ``netfx-`` / ``netfx4-`` corpus family."""
    parts = name.split("_")
    if len(parts) < 2:
        return None
    tok = parts[1]
    if tok.startswith("netfx4-"):
        return "netfx4"
    if tok.startswith("netfx-"):
        return "netfx"
    return None


def version_of(name):
    parts = name.split("_")
    return parts[4] if len(parts) > 4 else None


def by_arch(arch):
    return tuple(n for n in WINSXS_DIRS if arch_of(n) == arch)


def by_family(family):
    return tuple(n for n in WINSXS_DIRS if family_of(n) == family)


def by_provenance(label):
    return tuple(n for n in WINSXS_DIRS if PROVENANCE.get(n) == label)


def held_versions(family="netfx"):
    """Set of version tokens held for a family (netfx / netfx4)."""
    return {version_of(n) for n in WINSXS_DIRS if family_of(n) == family}


def corpus_stats():
    """Counts by arch / family / provenance -- for --coverage and --stats."""
    out = {}
    out["total"] = len(WINSXS_DIRS)
    out["arch"] = {a: len(by_arch(a)) for a in ARCHES}
    out["family"] = {f: len(by_family(f)) for f in ("netfx", "netfx4")}
    prov = {}
    for label in sorted(set(PROVENANCE.values())):
        prov[label] = len(by_provenance(label))
    out["provenance"] = prov
    return out


# --------------------------------------------------------------------------- #
# ordering (verbatim from the reference implementation -- this is behaviour)   #
# --------------------------------------------------------------------------- #
def order_by_priority(names):
    """Stable re-order: CARRIER_PRIORITY names move to the front (in priority
    order, first occurrence wins), everything else keeps its existing relative
    order after them. None entries (--simple/--target_rel path) pass through."""
    if not names or any(n is None for n in names):
        return list(names)
    have = set(names)
    seen, front = set(), []
    for n in CARRIER_PRIORITY:
        if n in have and n not in seen:
            seen.add(n)
            front.append(n)
    return front + [n for n in names if n not in seen]


def order_by_arch_stage(names, triage=False, arch="auto", keep=None, all_arch=False):
    """Arch staging: x86 carriers first, amd64 second, arm64 last.

    amd64 is NEVER removed from the list: mass scanning under-reports precisely
    because published PoCs ship x86-only names, so dropping amd64 would
    manufacture false negatives on amd64-carrier hosts.

    **arm64 is opt-in**, in every mode and not only in ``triage``. It is included
    only when the operator asks for it via ``arch="arm64"`` or ``all_arch=True``.

    Why it is no longer tried by default: arm64 Windows begins with Windows 10/11
    on ARM, so an ``IIS/8.5`` host (Server 2012 R2) cannot be arm64 at all -- there
    was never an arm64 SKU. Observed 2026-12-10: a plain ``--check`` against an
    IIS/8.5 host tried an ``arm64_`` carrier, returned 400, and printed that name
    in the verdict line, which reads as though arm64 had been selected for a
    machine that cannot run it. That is a wasted request and a misleading result.

    RECALL IMPLICATION, unchanged and still real: any sweep without ``--all-arch``
    is blind to arm64-only hosts, and its misses carry no arm64 evidence. Pass
    ``all_arch=True`` (or ``arch="arm64"``) on request. Stable within each group;
    an explicit ``arch`` bypasses staging. ``keep`` (the cached winner) survives
    an arm64 drop -- a known-good carrier is never skipped.
    """
    if arch != "auto" or not names or any(n is None for n in names):
        return list(names)
    x86 = [n for n in names if n.startswith("x86_")]
    amd = [n for n in names if n.startswith("amd64_")]
    arm = [n for n in names if n.startswith("arm64_")]
    rest = [n for n in names if not n.startswith(_ARCH_PREFIXES)]
    # arm64 is opt-in in EVERY mode, not just triage: arm64 Windows starts at
    # Windows 10/11-on-ARM, so an IIS/8.5 (Server 2012 R2) host cannot be arm64 at
    # all. A known-good cached winner still survives.
    if not all_arch and arch != "arm64":
        arm = [n for n in arm if n == keep] if keep else []
    return x86 + amd + rest + arm



# IIS banner token -> the OS build its carriers would live under. `10.0` is a
# prefix because IIS/10.0 spans 2016/2019/2022 and the banner cannot pin which.
BANNER_BUILD = {
    "7.0": "6.0.6002",     # Vista / Server 2008
    "7.5": "6.1.7600",     # Win7 / Server 2008 R2
    "8.0": "6.2.9200",     # Win8 / Server 2012
    "8.5": "6.3.9600",     # Win8.1 / Server 2012 R2
    "10.0": "10.0.",       # Win10+ / Server 2016+  (prefix, cannot pin)
}


def order_for_banner(names, token):
    """Order carriers so the ones a host's banner makes possible come first.

    This is an ORDERING, never a filter. Recall must not depend on a header: the
    banner can be stripped, rewritten by a proxy, or simply absent, and a host that
    advertises nothing is still worth the full corpus. So nothing is dropped — the
    generation-matching names are just moved to the front, where a `--max-names` cap
    will spend its budget on them first.

    `netfx4-` carriers are always promoted alongside the match: their version is the
    installed .NET 4.x build, which the IIS banner says nothing about. The `netfx-`
    carriers follow the OS build, and those are what the banner does pin.
    """
    build = BANNER_BUILD.get(token or "", "")
    if not build:
        return list(names)
    match, netfx4, rest = [], [], []
    for n in names:
        parts = n.split("_")
        if len(parts) < 5:
            continue
        family, ver = parts[1], parts[4]
        if family.startswith("netfx4"):
            netfx4.append(n)
        elif family.startswith("netfx-"):
            (match if ver.startswith(build) else rest).append(n)
    # everything not already placed (explicit --winsxs lists, odd prefixes)
    placed = set(match) | set(netfx4) | set(rest)
    tail = [n for n in names if n not in placed]
    return match + netfx4 + rest + tail

def order_by_arch(names, arch):
    """Explicit --arch filter: that arch first, the others after (nothing dropped)."""
    want = arch + "_"
    return [n for n in names if n.startswith(want)] + [
        n for n in names if not n.startswith(want)
    ]
