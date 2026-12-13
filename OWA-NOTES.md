# OWA / Exchange — our result, and a correction to the public record

Summary: **we could not exploit CVE-2026-142748 against Exchange OWA, and we think
it is not exploitable there.** Below is what was tested, the mechanism, and why —
followed by a correction to a claim that is circulating without a primary source.

If you have evidence against any of this, please open an issue. We would rather be
corrected than quoted.

---

## 1. What was tested

Six Exchange front-end hosts across three product generations, all
internet-reachable, all externally scanned only:

| generation | IIS | hosts |
|---|---|---|
| Exchange 2013 | 8.0 | 2 |
| Exchange 2016 CU14 | 10.0 | 1 |
| Exchange 2019 CU14 | 10.0 | 1 |
| Exchange front-end (version not disclosed by banner) | 10.0 | 2 |

Base paths probed on each: `/owa/auth`, `/owa`, `/ecp`, `/ews`, `/mapi`,
`/autodiscover`.

Method: marker probes only — the corpus × depth matrix, then an exhaustive
escalation, then a 30-combination encoding matrix (traversal × backslash ×
breakout) against `/owa/auth`. **6,501 wire requests in total. Zero markers.**
Every run terminated `IN_SCOPE`.

## 2. Why: two independent blockers

Both must be absent for the technique to work, and both are present on Exchange.

### Blocker 1 — no legal injection target in the OWA application

The `universal` technique lands on the in-box VB page and is application-language
independent, so the *application* being C# is not itself fatal. But the `simple`
variant — injecting into a page of the application — needs a page that is VB or
carries no `@ Language` directive, because the breakout relies on `U+201D` being
both a legal file-name character and a `vbc` string delimiter (see
[HOW-IT-WORKS §5–7](HOW-IT-WORKS.md)).

OWA's pages are **C#-declared**. For C#, the character that closes the string
cannot exist in a Windows file name at all, so the injection has no landing site in
that application.

### Blocker 2 — legacy path handling is OFF inside the OWA application

This one we measured rather than inferred, with a two-probe oracle on the same
base path:

```
control  /<bp>/<A×240>/logon.aspx        -> 302   (redirect, as expected)
dot2     /<bp>/<A×240>/../logon.aspx     -> 200   (the '..' pops the shim)
dot3     /<bp>/<A×240>/.../logon.aspx    -> 302   (NEVER 200)
```

`dot2` returning `200` proves the oracle works — the traversal *does* resolve when
written as `..`. `dot3` returning `302` on **every host and every base path**
(never `200`) means `...` is **not** being collapsed to `..`. The `...`→`..`
normalisation that the whole technique depends on is **off**.

That is expected: Exchange cumulative updates target .NET Framework **>= 4.6.2**,
which is the switch that turns legacy path handling off in the first place.

Critically, the `302` is **not** a rejection. It is the same
`errorFE.aspx?httpCode=500` (IIS 8.0) / `httpCode=404` (IIS 10) redirect the
harmless control produced — i.e. **the OWA handler processes our path and then
declines to find a page there.** The request reaches the application; it simply
never resolves into a compilation unit.

## 3. The encoding matrix — also a clean negative

30 combinations of traversal × backslash × breakout encoding against
`/owa/auth`, on both Exchange 2013 hosts:

```
21 × 302  +  9 × 400   per host      zero 404, zero 200, zero 500, zero markers
```

No encoding variant got the traversal past path resolution. The `400`s cluster on
the encodings you would expect to be rejected outright (`%u`-escaped traversal,
overlong UTF-8 under a raw breakout.

## 4. What we are *not* claiming

- **This is our negative on one estate.** Six hosts, three Exchange generations.
  The *mechanism* argument (§2) is general, but we cannot claim we have tested
  every Exchange configuration in existence.
- **`IN_SCOPE` is not `patched`.** Our verdict throughout was "no marker
  produced", which is a statement about our attempt, not about the target's patch
  level.
- **This does not mean Exchange is safe.** It means *this* technique has no route
  into the OWA application in these configurations. Other vulnerabilities are
  other questions.

## 5. A correction to the public record

A claim circulates in social and secondary reporting that the vulnerability was
demonstrated reaching `SYSTEM` through OWA. **We could not find a primary source
for it, and we looked.**

- **VulnCheck's root-cause analysis states, verbatim, that the technique was never
  tested against OWA.**
- **Searchlight Cyber's writeup contains no OWA demonstration.**
- Our own sweep of the reference implementations and mirrored writeups found no OWA
  case either.

So the widely-repeated "OWA → SYSTEM" story appears to be **second-hand at best**.
Two consequences:

1. **If you have a primary source, please say so** — a reproducible OWA case would
   contradict §2, and we would want to know why.
2. **In the meantime, don't treat that claim as established.** In particular, it is
   not a reason to assume OWA is compromised by this CVE, nor a reason to
   prioritise OWA over the IIS applications that *are* demonstrably affected.

What we can say with evidence is narrower and more useful: **on every Exchange
deployment we tested, the `...` normalisation this technique requires is switched
off, and OWA's pages have no VB injection target.** That is a real, if negative,
result — and it is more than the public record currently offers in either
direction.

---

## 2026-12-13 — traversal-variant test (why OWA cannot work, not "we failed")

The discoverer's writeup now explains the precondition in their own words: *"If the
configuration targets a framework version less than `4.6.2`, the legacy handling will be
used … a majority of applications either don't specify the `targetFramework` or keep it less
than 4.6.2."* Exchange sets 4.8.

We tested the traversal primitive itself, with a control, at the same depth (8) and carrier
family:

| traversal | known-vulnerable IIS 8.5 (legacy ON) | Exchange IIS 10.0 (legacy OFF) |
|---|---|---|
| `...` (triple dot) | **200 + marker** | `404` |
| `..` (double dot) | `400` | `400` |
| `%2e%2e` (encoded) | `400` | `400` |
| `\..` (backslash) | — | `400` |

Read it as two code paths:

- **Legacy ON:** the `...` → `..` collapse happens, the traversal reaches WinSxS, and the
  page compiles — the marker is produced. A plain `..` is rejected (400) because
  canonicalisation catches the escape.
- **Legacy OFF (Exchange):** `...` is treated **literally**, so the file is not found → `404`.
  There is no collapse to abuse. `..` and its encodings are still rejected (400).

So the failure on OWA is **structural, not implementation**: the exploit requires a legacy
path-handling behaviour that this application class turns off. No encoding of the traversal
and no length bypass changes that, because the bypass we now know about (`/?\..\..`) solves
the *length* gate — not the *collapse* gate.

The 400 on `..` is itself a useful signal: a host that rejects canonicalisation escapes is
running modern path handling, which is a cheap way to predict that `...` will not collapse.

## 2026-12-13 — ecosystem survey: does any public PoC have working OWA?

Six implementations reviewed (AabyssZG, cleverg0d, Cobrastrike62, DesireSec, Rex50527,
dr34mhacks, plus our own). **None demonstrates an OWA result.** What they have is
*targeting*, not a bypass:

| project | what it actually offers |
|---|---|
| **AabyssZG** | `--base-path PATH` — *"application virtual directory, default `/`. Required for sub-applications (e.g. OWA's `/owa/auth`)"*; example uses `192.0.2.10` (a documentation address) |
| **cleverg0d** | accepts an app path (`/owa/`, `/Citrix/StoreWeb/`, `/RDWeb/`); traversal starts from it |
| **Cobrastrike62** | same `--base-path` wording |
| **a gist (portbuster1337)** | "OWA auth-folder bypass": compile under `/owa`, request under `/owa/auth` — an **authorization** bypass (the auth folder is normally anonymous), not a legacy-path bypass |
| **ours** | `--webroot-preset owa` — same idea, webroot-length adjustment |

Crucially, **AabyssZG documents our precondition in their own README**: target conditions
are *"IIS + ASP.NET Framework 4.x; **`targetFramework < 4.6.2`**; unpatched; webroot on
C:; request reaches the compile stage."* Modern Exchange sets 4.8, so reaching `/owa/auth`
does not help — the collapse switch is off whatever the path prefix is.

### Two data points that stop us over-claiming

1. **Unit42 (12 Dec update):** *"We observed CVE-2026-142748 exploited by an attacker to
   deploy ransomware to a vulnerable Exchange server. The `.sorry` file extension and the
   ransom note match the Sorry ransomware family."* — A real Exchange server was
   compromised in the wild. The vector (which vdir, what `targetFramework`) is not stated.
2. **BleepingComputer** repeats that the discoverer demonstrated code execution against five
   IIS-hosted environments **including OWA**. We found no primary artifact for this in the
   published writeup (which mentions Exchange only as framing).

**Therefore the claim must stay scoped:** *on the six Exchange front-ends we tested, across
the vdirs we tested, legacy path handling measured OFF.* It is **not** "Exchange is immune".
A host running a vulnerable `.NET` app anywhere on the server — including a non-Exchange vdir
or an older Exchange build — is a different question, and Unit42 shows one was hit.
