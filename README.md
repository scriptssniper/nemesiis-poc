# NemesIIS — CVE-2026-142748

Detection and reference tooling for **CVE-2026-142748**, an unauthenticated remote
code execution vulnerability in **IIS + ASP.NET Framework**.

> ⚠️ **Authorised testing only.** Run this against systems you own or have explicit
> written permission to test. Unauthorised use may be a criminal offence. The
> authors accept no liability for misuse. See `LICENSE`.

**New here?** [**How it works**](HOW-IT-WORKS.md) walks the exploit mechanism
end to end — the annotated request, the four quirks that compose it, why the
padding is load-bearing, and why C# pages fail at the path layer rather than in
the compiler.

---

## What the vulnerability is

Three independent logic flaws chain into code execution. None is sufficient alone.

1. **Legacy `...` path normalisation + a weak suspicious-path check.**
   `LegacyNormalizePath` collapses `...` (and `....`) into `..`, while HTTP.sys and
   IIS treat them as ordinary file names. Paths **over 259 characters** bypass
   `IsSuspiciousPhysicalPath`'s `GetFullPath` check and fall through to a
   hand-rolled detector that only looks for `\..\`. This is why the traversal needs
   a padding segment: the pad exists to push the concatenation past that length.

2. **Cookieless-session path/query confusion.** `aspnet_filter.dll` strips
   cookieless tokens (`/(X(A))/`). When `?` immediately follows a traversal,
   `savedQuery` is not rewound with `ACTION_BACKUP`, so the query text becomes part
   of the path.

3. **Unescaped file name in generated code.** ASP.NET writes the source file's
   physical path into the generated unit without escaping. `VBCodeGenerator`
   accepts `U+201C`/`U+201D` as string delimiters and `U+2028` as a line break —
   and all three are legal in Windows file names, unlike ASCII `"`. Injected VB
   inside `Shared Sub New` (`.cctor`) therefore executes **before** ASP.NET raises
   the "leading `..`" error.

The landing point is a VB.NET page in the WinSxS component store
(`aspnet_webadmin\default.aspx`) — a DCS-compressed page with no language
directive, so ASP.NET compiles it as VB. Because the gadget is a `.cctor`, it runs
**once per compilation unit**, so each request needs a distinct virtual path
(handled here with random padding).

**The C# case is blocked, by design, at the path layer.** Breaking out of C#
`#line "…"` needs a real ASCII `"` in the physical path, which Windows file names
cannot contain; for C# the set of characters that closes a string and the set that
may appear in a path do not intersect. VB works only because `U+201D` is in both
sets. Only the `page` variants are affected — the `universal` technique targets the
in-box VB page and is **application-language independent**.

## Affected configuration

All of the following must hold:

- IIS with **ASP.NET Framework 4.x**
- `httpRuntime targetFramework < 4.6.2` (legacy path handling on)
- **Unpatched** — fixed in the 2026-12-08 Microsoft update
- Webroot on the `C:` drive (the `universal` technique's requirement)
- The request must reach the page-compilation stage (no auth/IP-allow-list in front)

> **Server 2012 / 2012 R2 have no fix for this CVE.** Removal from the internet is
> the only remediation for those generations.

## Install and use

No runtime dependencies, Python 3.8+.

```bash
pip install .
# or run from a checkout
python -m nemesiis --help
```

Typical use — **start with a marker probe**, lowest impact:

```bash
# harmless marker: writes NEMESIIS-RCE:<hostname> into the response
nemesiis --target https://example.invalid --check

# pin a known carrier, staged depths
nemesiis --target https://example.invalid --check \
  --winsxs x86_netfx4-aspnet_webadmin_..._none_... --dots 8 --delay 1.0

# what can this corpus even reach?
nemesiis --coverage
```

Interception and opsec: `--proxy HOST:PORT` routes through an HTTP proxy — `CONNECT`
for https, absolute-URI for http — so you can watch traffic in Burp/ZAP or keep it off
your own egress. `--winsxs-file PATH` reads carrier names from a file instead of the
bundled corpus, which is the loop `--contrib-carriers` feeds into.

Useful flags: `--triage` / `--exhaustive` (staged vs full carrier×depth),
`--arch x86|amd64|arm64|auto`, `--all-arch`, `--dots`, `--pad` / `--pad-auto`
/ `--webroot-len` / `--webroot-preset`, `--split`, `--base-path`,
`--traversal-enc` / `--backslash-enc` / `--breakout-enc`, `--host-header`,
`--delay`, `--dry-run`, `--json`, `--stats`.

The default `User-Agent` is a **generic browser string**, not the tool's name.
Earlier versions sent a tool-identifying string, which named the tool in every
target's logs; override with `--user-agent` if you want something else.

**`--dry-run` opens no socket on any code path** — use it to see exactly what would
be sent before sending it. It is enforced at a single send chokepoint precisely
because per-mode checks get forgotten, and it names the proxy when one is configured.

**`--selftest` verifies the installation** without contacting anything: the data file
parses and 245 frozen request digests still match. Useful after `pip install`, and it
catches a corpus edited in a way that changed the exploit bytes.

> ⚠️ Post-exploitation flags (`--harvest`) read configuration and secret-class
> strings from a host you have already exploited. They are included for
> completeness and are **not** needed for detection or verification.

## The techniques

`--help` lists every flag; these are the distinct *approaches*, which matter
because they fail for different reasons.

| approach | how | notes |
|---|---|---|
| **universal** (default) | inject into the in-box VB page in the WinSxS store | **application-language independent** — works on C# apps. Requires the webroot on `C:` |
| **simple** (`--simple`, `--page`) | inject into a real VB `.aspx` page under the app, reached by a `..%20/` traversal | no WinSxS directory name needed. `--page-lang vb\|none\|c#` declares the target page's directive — only `vb` and `none` are attackable, and `c#` is refused rather than attempted |
| **`--proc` / `--native`** | execute without `WScript.Shell` COM | for hosts where COM is blocked; `--native` takes a shellcode-free in-process path. Both are **blind** — confirm out-of-band |

Getting the command *in* is the other constraint:

- `--header-cmd` carries it in a request header — no URL length or slash limit
- `--query-cmd` carries it in `?q=` (rides the cookieless path/query confusion)
- `--compact` fits a minimal payload inside the http.sys per-segment ceiling
- `--split` / `--split-chars` spread a long payload across segments under that
  ceiling (<=240 decoded chars each by default)
- `--dots {8,12,16}` sets traversal depth (must be >= the depth from the app root
  back to `C:\`); `--pad` / `--pad-auto` / `--webroot-len` / `--webroot-preset`
  size the padding segment

Post-exploitation modes, in increasing impact — all read-only unless stated:

`--check` (marker) · `--patch-check` (read `System.Web.dll` build) ·
`--read` / `--download` (file read) · `--exec` / `--exec-split` (spawn) ·
`--harvest keys|secrets|all` (config posture, secrets — see the warning above).

A few flags whose purpose is not obvious from the name:

- `--no-cache` — ignore the per-host negative cache and re-probe carriers that
  previously missed. The cache is what makes repeat runs cheap; this is the
  escape hatch when you think a miss was environmental.
- `--iis-version` — assert the target's IIS version when the `Server:` banner is
  absent, so the corpus-gap annotation can still fire. It never guesses from
  `System.Web.dll` alone.
- `--sidestep` (alias `--maxlen-bypass`) — the `maxUrlLength` sidestep form, for
  hosts where the padded path exceeds the configured limit.
- `--disclose` — read-only error-message disclosure rather than code execution.
- `--workers` / `--out` — concurrency and output path for `--fleet`.

## The carrier corpus

The WinSxS folder name embeds the assembly identity, so it differs per
architecture, per carrier family and per installed servicing level. The corpus
lives in **[`nemesiis/data/carriers.txt`](nemesiis/data/carriers.txt)** as data,
not code:

```
<name>    # <arch> <family> <version> [provenance]
```

Two families, versioned differently:

| family | meaning | folder token is | count held |
|---|---|---|---|
| `netfx4-` | ASP.NET 4.x — installable on any generation | the **.NET** build (`4.0.*`) | 50 |
| `netfx-` | ASP.NET 2.0/3.5 — **in-box**, ships with the OS | the **Windows** build (`6.3.9600.16384`) | 11 |

Provenance labels are deliberately generic:

- `live-validated` — confirmed to compile and execute on a live host
- `host-harvested` — enumerated from a host's WinSxS store
- `public-corpus` — from published community carrier listings
- `derived` — computed from a sibling (the architecture delta is constant:
  `hash(x86) − hash(amd64) = 0x47AD36D7147C2906`, so one real name yields its arch sibling)
- `unknown` — origin not recorded; treat as unverified

**To extend:** harvest from a host of the target generation with
`dir /b C:\Windows\WinSxS\*aspnet_webadmin*` and append the names.

**But the hash is partly derivable**, which the community's analysis missed — see
[`CARRIER-DERIVATION.md`](CARRIER-DERIVATION.md). Three verified properties:

- the hash is **additive in the version**: `h(v1) − h(v2)` depends only on the gap, with
  **zero counterexamples** across every arch × family (286/286, 217/217, 15/15, 10/10)
- the gap → delta map is **architecture-independent** (217 shared gaps, all agreeing)
- the arch delta `0x47ad36d7147c2906` is **family-independent**

So one known name yields its other-arch sibling, and any version at a gap you have already
observed. The **base** hash is still not derivable — that part of the community conclusion
holds. What matters practically is that reach scales as *n(n−1)/2* for *n* names in a
family, so **six names give 15 possible steps and twenty give 190**.

Adding a name is also now checked: `tests/test_derivation.py` fails if a contributed hash
breaks additivity, which is how a wrong-but-plausible name gets caught.

## Coverage, and why a negative can be vacuous

`--coverage` reports which OS generations the corpus can and cannot reach. It
**exits 1 while any generation is unheld** (for this corpus: always, because the
Server 2012 token is not held), so a wrapper script should read its output rather
than test its status. Separately, `--check` annotates the verdict when the
target's own `Server:` banner identifies a
generation with **no held carrier**:

```
note=... CORPUS-GAP: target is IIS/8.0 (Windows Server 2012, netfx- 6.2.9200) and no
matching carrier is held -- a legacy-runtime (2.0/3.5) result here would be VACUOUS
```

We hold **no `netfx-` carrier for 2003, 2008, 2008R2 SP1 or 2012**. So on those
generations a no-marker result cannot distinguish "the technique fails" from "this
corpus cannot reach it" — and those are exactly the generations where
`.NET 2.0/3.5`'s always-on legacy path handling makes the technique *most* likely to
work. **Never report such a result as "not vulnerable".**

## Detection

A detection pack lives in [`detection/`](detection/) — Sigma rule, IIS log
signatures, and the carrier pattern. Two findings worth knowing before you deploy it:

- **The published carrier pattern misses 12 of our 65 carriers**, and every miss is in
  the `netfx-` (ASP.NET 2.0/3.5) family — the highest-risk lineage. One character
  (`netfx4?` rather than `netfx4-`) fixes it. Measured, not asserted.
- **The audit-based rule needs a SACL**, or it never fires and fails *silently* —
  which is worse than no rule, because it manufactures confidence. The log signatures
  need nothing and work retroactively; start there.

Brief form:

- A single URL segment containing `/(X(` or `/(S(` (cookieless token), `...`, and
  Unicode `U+201C`/`U+201D`/`U+2028` — the combination is the signature.
- A request whose **path** contains a `?` (path/query confusion).
- Requests resolving into `\Windows\WinSxS\*aspnet_webadmin*`.
- Repeated requests to the **same** virtual directory with different content shortly
  after one that failed (compilation-cache probing); different paths of the same
  shape in volume (`.cctor` collision avoidance).
- Process/child-process telemetry: `w3wp.exe` spawning `csc.exe`/`vbc.exe`, and
  `vbc.exe` running **twice per compilation**.
- File-read correlation: reads of `aspnet_webadmin\default.aspx` followed by code
  generation in `Temporary ASP.NET Files`. **This needs object-access auditing
  (SACL) enabled on those paths or the rule will never fire.**

## Remediation

1. Apply the 2026-12-08 update where a fix exists.
2. **Server 2012 / 2012 R2 — remove from the internet.** There is no patch.
3. Ensure `targetFramework >= 4.6.2` where the application allows it.
4. **Regenerate `machineKey`**, including auto-generated keys. Automatically
   generated keys persist and are harvestable; a patch alone does not evict an
   attacker who has already read them.
5. Review `UrlSegmentMaxLength` / `maxUrlLength`. Unusually wide values are worth
   investigating, and reducing them narrows the technique.
6. WAF: request-path rules for the signatures above.

## Open questions — help wanted

These are the gaps we could not close ourselves. Each is specific enough to be
answered with a single command or a short write-up.

### 1. The Server 2012 carrier name (highest value)

We hold **no `netfx-` carrier for Windows Server 2012** (`6.2.9200`), and neither
does any public carrier listing we could find. That generation is the most
exploitable one — `.NET 2.0/3.5` has no legacy-path-handling switch, so the
behaviour this tool relies on is *always* on there — and it is the one our corpus
cannot reach. On such a host a negative result is **vacuous**, not reassuring.

**If you have any Server 2012 machine, this closes it in one command:**

```bash
nemesiis --target https://your-2012-host --contrib-carriers
```

That enumerates the carrier components through the tool's own read path and prints a
ready-to-paste `carriers.txt` fragment with provenance filled in, marking which names
are new. It reuses access you already have; it does not grant any. (Raw equivalent, if
you would rather not run the tool: `dir /b C:\Windows\WinSxS\*aspnet_webadmin*`.)

We need one (or more) `x86_netfx-aspnet_webadmin_b03f5f7f11d50a3a_6.2.9200.*_none_<hash>`
name. **The amd64 sibling is derivable from it** — the architecture delta is
constant (`hash(x86) - hash(amd64) = 0x47AD36D7147C2906`, verified out-of-sample
over 20+ pairs), so a single x86 name yields both.

Same applies, lower priority, to **2008** (`6.0.6002`), **2008 R2 SP1**
(`6.1.7601`) and **2003** (`6.0.3790`).

The `<hash>` is **not** derivable from the component identity — we tried
(a grid over 71 known pairs, ~10 string constructions x 16 multipliers x 4 seeds x
2 encodings, zero matches), and there is no public reimplementation of
`SxsComputeHash` we could find. It has to come from a real machine's component
store or the OS installation media. PRs adding verified names to
[`nemesiis/data/carriers.txt`](nemesiis/data/carriers.txt) are very welcome —
please include where each name came from.

### 2. arm64 coverage

We hold 3 arm64 carriers, versus 31 amd64 and 31 x86, and **have never validated
any of them** — no arm64 host was available. Triage mode also skips arm64 by
design, so arm64-only hosts are invisible to a `--triage` sweep. Reports either
way are useful.

### 3. A C# counterexample

[`HOW-IT-WORKS §7`](HOW-IT-WORKS.md) argues C# pages cannot be hit because the only
character that closes a C# string literal cannot exist in a Windows file name. We
would genuinely like to be wrong about this. If you have a path that puts a
string-closing ASCII `"` in front of the compiler — any encoding, any
reconciliation, any IIS version — that is a finding.

### 4. A primary source for the "OWA to SYSTEM" claim

See [`OWA-NOTES.md`](OWA-NOTES.md). Our testing says OWA is not reachable this way
(6 Exchange hosts across 2013/2016/2019, 6,501 requests, zero markers, and a
measured mechanism for why). The public claim that it *is* has no primary source we
can find. If you have one, we want to see it.

### 5. Other in-box language-less pages

The technique lands on `aspnet_webadmin\default.aspx` because it ships by default
and carries no `@ Language` directive. **Are there others?** Any in-box, default
present, VB-compiled (or language-less) page reachable over HTTP would be an
additional landing site — and would widen the affected population without needing
a new vulnerability.

### 6. Flags that are implemented but unproven

Three capabilities exist in the code and are listed in `--help`, but **have never
demonstrated their effect on a real host**. They are kept because the code paths are
useful and may work in configurations we could not reach — but treat them as
experimental, and **do not read a negative result from them as evidence**:

| flag | what it should do | what we actually observed |
|---|---|---|
| `--split` / `--split-chars` | spread a long payload across path segments so it survives URI length limits | **`400` at every budget tried.** No marker was ever produced by this path. The failure is a request-shape rejection, not a length limit we could characterise |
| `pctspace` (encoding) | encode spaces as `%20` variants to slip a segment past normalisation | **never produced a marker on any host.** We could not construct a case where it changed the outcome |
| arm64 carriers (3 of 61) | scan ARM64 Windows hosts | **never validated** — no arm64 host was available. `--triage` skips arm64 by design (see §2) |

The reason this is called out rather than quietly shipped: a tool that reports
"not vulnerable" is only as trustworthy as the request it actually managed to send.
If a flag silently degrades the request into one the server rejects, the resulting
negative looks identical to a real one. **`--split` and `pctspace` do not carry that
guarantee today**, so a negative obtained with them should be treated as "not tested"
rather than "not vulnerable".

If you have a host where either works, that is a useful report — please include the
exact invocation and the response status, because a working shape would let us
document the precondition instead of leaving these caveated.

---

## Credits

The vulnerability and its analysis are not our work:

- **Searchlight Cyber** (Adam Kues) — disclosure and writeup
- **VulnCheck** — root-cause analysis
- **`dinosn/CVE-2026-142748`**, **`cssxn/CVE-2026-142748`** — reference implementations
- **`AabyssZG/NemesIIS-CVE-2026-142748`**, **`stevenyu113228/nemesiis-cve-2026-142748`**
  — community reimplementations

This project's own contributions are the extended carrier corpus (with provenance),
the encoding matrix, and the coverage/gap reporting.


## Which hosts this cannot help

The fix is a .NET Framework patch. **Some generations have no patch at all**, and they
are the ones where this technique works *best*, because `.NET 2.0/3.5` has no
legacy-path-handling switch — the precondition is permanently satisfied:

| generation | status |
|---|---|
| Windows Server 2012 / 2012 R2 | **no fix exists** (ESU ended October 2024; the reporter confirms 2012 is affected) |
| Windows 7 / Server 2008 R2 | long past EOL — no fix |
| Windows Server 2008 / 2003 | no fix |

For those, **removal from the internet is the only remediation**, and a scan result
will always be negative in the sense that matters least: not "safe", just "not fixed
and not fixable".

That is also the honest context for this tool's own carrier corpus. Of the names it
holds that the most-starred public corpus does not, several are for the generations
in the table above. Improving coverage *there* improves coverage of hosts that cannot
be patched — which is worth knowing before treating a wider corpus as purely
defensive.

## Detection

A detection pack lives in [`detection/`](detection/) and covers **both** CVEs on this
surface: NemesIIS (the compilation-pipeline injection) and
[**IIS2Bleed**](detection/CVE-2026-145705-iis2bleed.md) — an `http.sys` over-read whose
RCE chain needs an **explicit** `machineKey`, which is the opposite precondition from
NemesIIS. One page each, plus Sigma, log signatures and false-positive fixtures.

Two findings worth knowing before deploying any of it:

- **The published carrier pattern misses 12 of our 65 carriers**, and every miss is in
  the `netfx-` (ASP.NET 2.0/3.5) family — the highest-risk lineage. One character
  (`netfx4?` rather than `netfx4-`) fixes it. Measured, not asserted.
- **The audit-based 4663 rule needs a SACL**, or it never fires and fails *silently* —
  worse than no rule, because it manufactures confidence. The log signatures need
  nothing and work retroactively; start there.

## Testing

```bash
python -m pytest tests/ -q          # 412 tests, no external dependencies
nemesiis --selftest                 # the same guarantee, at runtime
```

**Releasing?** Run [`RELEASE-CHECKLIST.md`](RELEASE-CHECKLIST.md) first. It exists because
a regression in v0.0.5 broke `--patch-check` completely and **every unit test passed
through it** — the fault was in how `cmd` parsed the delivered command, which no offline
test can see. The checklist is that missing layer.

The suite covers three things: the request digests (below), corpus integrity, and —
new — **detection content against benign fixtures**, so a detection rule cannot be
widened into false positives without a test failing.

`tests/fixtures/golden_requests.json` pins the exact request bytes across every
carrier, every encoding combination and every payload variant. An unexplained diff in
that file means the exploit changed — which would invalidate any result recorded
against an earlier build. There is a second, stronger suite (`test_equivalence.py`)
that compares against an independent implementation when one is supplied via
`NEMESIIS_REFERENCE`; it skips otherwise, which is why the golden file exists.

## Notes

- The marker prefix `NEMESIIS-RCE` is part of the payload bytes. Override it with
  `--tag` if you need a distinct marker.
- `--fleet` operates on a host list and sends marker probes at a paced rate; it is
  built for wide internal sweeps and is easy to point at infrastructure you do not
  own. Read the flag help before using it.

---

## Marker collision — read this before scanning a client host

The default marker is:

```
NEMESIIS-RCE:<hostname>
```

**An active campaign writes the same thing.** Not similar — the same:

- **SOCRadar**, reading the operator's own logs: *"The injected code printed a NEMESIIS-RCE
  marker with the server's hostname."*
- **eSentire**: the same shape, `cmd /c echo NEMESIIS-RCE:<token>-<HOST>$&whoami`.
- A named victim (`MINTSRV-33`) carries `NEMESIIS-RCE:MINTSRV-33` in its own artifacts.

So a defender hunting `NEMESIIS-RCE:` will match **your test traffic as a compromise**, and
if the host was genuinely hit, your probe is indistinguishable from the real thing in their
logs. This tool prints a warning on every live run that uses the default.

### What to do

```bash
# on client infrastructure, always disambiguate:
python3 -m nemesiis --target https://host --check --tag <unique-token>
```

`--tag` replaces the hostname half of the marker, so your artifact no longer matches the
campaign's `<hostname>` form. It does not change the `NEMESIIS-RCE:` prefix, which is fixed in
the payload and pinned by the frozen request digests — changing the prefix would invalidate
every recorded result in this repository.

### Why the prefix is not configurable (yet)

The prefix appears at ~8 sites in `engine.py`, is embedded in the injected VB, and is matched
by every verdict regex. Freezing it keeps the golden digests meaningful. Making it a flag is
a deliberate future change with a stated migration, not a switch to flip quietly.

### `--harvest autogen` is EXPERIMENTAL and currently recovers nothing

`--harvest keys` greps config files, so it can only ever see an **explicit** `<machineKey>`.
Every host in our engagement uses `AutoGenerate`, whose keys live only in memory — which is
why the config harvest returns nothing on them, and why this mode exists.

The runtime reflection **works**, but the result is not key material:

```
System.Web.HttpRuntime.s_autogenKeys        len=1024   hex=0000…0000   <- an allocated cache
System.Web.Configuration.MachineKeySection  no s_autogenKeys field
```

Measured 2026-12-13 on a live AutoGenerate host. So the technique reported by SOCRadar
("reads `s_autogenKeys` and derives validation/decryption keys") **did not reproduce** here.
The mode reports `RECOVERED | ENUMERATED | EMPTY | NO-OUTPUT` and never reports "no key" when
it simply failed to run — that distinction is the whole point.

If you can make it work, the field names and their types are the missing piece; open an issue
with the enumeration output.
