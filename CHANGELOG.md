# Changelog

All notable changes to this project.

## [0.0.24] - 2026-12-13

### Added
- **`--harvest autogen` (EXPERIMENTAL)** — reads the runtime's machineKey fields by
  reflection, because the config-file harvest is structurally blind to `AutoGenerate` keys
  and **6 of 6 hosts in our engagement use AutoGenerate**. Mechanism taken from campaign
  telemetry (SOCRadar, from the operator's own server).

  **It does not currently recover keys, and says so.** Measured live on an AutoGenerate
  host: `HttpRuntime.s_autogenKeys` is reachable but is a **1024-byte zero buffer** (a cache,
  not key material), and `MachineKeySection` has no field of that name. The mode reports
  `RECOVERED | ENUMERATED | EMPTY | NO-OUTPUT` and explicitly refuses to report "no key"
  when it merely failed to run — the ambiguity we have paid for repeatedly.

  Two implementation traps recorded in the code: the command must go through `-enc` (not
  `-c`) because `--exec-split` wraps it as `(cmd)` and inner double quotes break cmd's parse;
  and types must be referenced directly (`[System.Web.HttpRuntime]`) because
  `[Type]::GetType('System.Web.HttpRuntime')` returns `$null` without an assembly-qualified
  name — a failure that `SilentlyContinue` hid completely on the first attempt.
- **`detection/campaign-iocs-20261213.md`** — IOCs from the social and multilingual sweeps:
  the actor marker family (`NEMESIIS-END`, `__NEMESIIS_DONE__`, `NMS-<12hex>`, …), `.q7x`
  extension shells, the `FmMod` IIS HttpModule, `svc_iis<6hex>`/`Sv!c2026<hex>` accounts,
  TDGate/FinalNimAgent, and the campaign's own network infrastructure.

### Noted from intel (not code)
- A **process-less exploit variant** is in the wild (F6, two Russian victims): the payload
  only echoes the app-pool identity, so there is no `vbc.exe`/`w3wp` child to detect — the
  processes-based guidance everyone is publishing is blind to it.

## [0.0.23] - 2026-12-13

### Fixed — four wrong verdicts, found by an external-style review of the verdict layer

No test referenced `run_check`, `check_verdict`, the fleet worker, `--simple` or
`--sidestep`. Six defects lived in that gap; these are the ones that produced a **wrong
answer** rather than a missing feature.

- **`--simple` could never report a hit.** It emitted `NEMESIIS-RCE` with no colon, while the
  detector requires `NEMESIIS-RCE:<token>` — so a genuinely exploited `--simple` target was
  reported clean. Introduced by v0.0.14, which tightened the detector but not this builder.
  It now writes marker + hostname by **concatenation**, so the injected *text* still carries
  `NEMESIIS-RCE:"` and cannot re-open the reflection false positive.
- **`--fleet` still used the loose `NEMESIIS-RCE:?` regex.** The v0.0.14 fix reached
  `attempt()` but not the fleet worker, where any echoed literal became a `MARKER:` hit and
  wrote a cached profile entry. Both paths now share the strict form.
- **`--sidestep` reported VULNERABLE on any non-empty 2xx.** Its payload deliberately emits no
  marker, so nothing distinguished execution from a served page — every patched host, every
  `debug="true"` host and any resolving page was a "hit". It now requires a marker and
  otherwise says `INCONCLUSIVE`.
- **A shape-rejected host had its 400s cached per carrier.** The control block sat inside the
  depth loop, so its `break` exited only that loop and all ~62 carriers were recorded as
  `400@N` — guaranteeing false negatives later, even after delivery is fixed. The block now
  breaks the **carrier** loop, and `record_miss` is skipped when the shape was refused.

### Fixed — documentation that disagreed with the code
`README`/`CARRIER-DERIVATION` claimed 61 carriers (now 65), 241 digests (now 245), 340 tests
(now 412), 27 amd64 / 50 netfx4 / 11 netfx- (now 31 / 53 / 12), and "misses 11 of our 61"
(now 12 of 65). `test_carriers.py` already pinned the correct numbers, so the docs were the
outlier.

### Added
- `tests/test_verdict_integrity.py` — six assertions on the verdict layer, including that the
  `--simple` payload text cannot match the detector and that the shape break is at
  carrier-loop indent.

### Known, not yet fixed (from the same review)
- The negative cache is keyed on `(scheme, vhost)` + depth only — **not** on pad/encodings/
  base-path — so a miss recorded under one delivery shape suppresses a different one.
- `--patch-check` never passes the OS build into `patch_verdict`, so the per-OS 3.5 thresholds
  are dead at runtime and a correctly-patched 2016/2019 host can read UNPATCHED.
- `versions_in` collapses four DLLs to the max, so a patched 4.8 masks an unpatched 3.5.
- A 500 (page compiled, code threw) maps to `NOT VULNERABLE`; a header-stripped host gets no
  CORPUS-GAP caveat; `--max-names` labels PARTIAL in `--fleet` only; `--uniq-len` is inert;
  `HARVEST_RE` lacks arm64.

## [0.0.22] - 2026-12-13

### Added
- **Warning on live runs that use the default marker.** Two vendors and a named victim confirm
  the campaign writes `NEMESIIS-RCE:<hostname>` — the exact shape this tool writes by default.
  A defender hunting that string will match our test traffic as a compromise, and where a host
  was genuinely hit our probe is indistinguishable from the intrusion in their logs.

  Every live (non-`--dry-run`) run now prints, once, the collision and the remedy
  (`--tag <unique>`). `--dry-run` stays silent.
- **README: "Marker collision"** — the evidence, the remedy, and why the prefix is not
  configurable: it appears at ~8 sites, is embedded in the injected VB, and is matched by
  every verdict regex, so changing it would invalidate all frozen request digests. `--tag`
  already changes the hostname half, which is the part that collides.

### Intel context
See `INTEL-SOCIAL-DELTA-20261213.md`: Unit 42 named the ransomware family (**Sorry**), the
ITW tooling hashes include **the exact PrintSpoofer binary we attempted** (`8524fbc0…`), and
Microsoft formally describes ARTEX as an *agentic offensive framework* — upgrading our earlier
correction from GreyNoise-only to a Microsoft primary.

## [0.0.21] - 2026-12-13

### Correction to v0.0.19 — an overclaim we published
v0.0.19 said the technique **"cannot be delivered to a host with the stock 260-char URL
limit"** and pinned that in `tests/test_path_budget.py`. **That is wrong.**

Searchlight's technical writeup (public) documents the 260 check running against the
**normalised `Request.Path`**, and that a path-info tail — `/?\..\..\..` — collapses
`Request.Path` to `/`, so an arbitrarily long request passes: *"allows us to request and
execute any `aspx` file on disk, **regardless of length limitations**."*

What we actually established was narrower, and remains true: **our** delivery shape
(597 chars, no path-info tail) does not fit, and the host we measured does refuse it.

- The claim is narrowed in the test and its docstring: it now asserts only the measured
  length fact, and explicitly warns that this is not evidence a host is untestable.
- The `PATH-REJECTED` / `NOT TESTED` verdict text was already accurate ("host refuses the
  request shape") and is unchanged. It never said "impossible".

**Implementing that bypass is now the highest-value capability gap**: it is the concrete
route to testing hosts that currently return `PATH-REJECTED`.

### Intel context (2026-12-13)
- KEV now marks CVE-2026-142748 `knownRansomwareCampaignUse: **Known**` (was `Unknown`);
  both KEV due dates have passed.
- **New: CVE-2026-105519**, IIS path-equivalence RCE (CWE-41, 8.1), out-of-band 2026-12-10,
  KEV due **2026-12-13**. MSRC lists fixes for 2016/2019/2022/2025 — **none for 2012 R2**.
- Huntress reports ransomware **specifically on Server 2012 R2** hosts after exploitation,
  `.sorry` extension, and that hosts had been isolated, returned to service, then hit.
- Exploitation: 3,395 servers / 3,066 orgs, rate down from ~145/h to ~3/h.

## [0.0.20] - 2026-12-10

### Fixed
- **The `PATH-REJECTED` control probe now runs in `--fleet` too**, closing the gap
  v0.0.19 shipped with. It was wired into the single-target path only — which is the
  wrong way round: the fleet is where the cost lives, and where 62 carriers x 40 hosts
  produced the measured ~270 s per host.

  `--smart` fleet output is now explicit per verdict rather than generic:

  ```
  host A  Exchange/OWA detected -- a 302 to the OWA error page is the documented NEGATIVE
  host B  no ASP.NET pipeline visible in the banner (nginx/openresty/HTTPAPI)
  host C  PATH-REJECTED / NOT TESTED -- host refuses the request shape, measured
          with a same-length benign request
  ```

  All three spend **zero carriers** (`winsxs=-`). Verified live on a 3-host smart run.

### Process note
The v0.0.19 gap existed because I had broken anchor-based patching four times and
stopped rather than change method. This one was applied by **AST-locating the
function, then editing by line offset**, with a parse check after each step — which
worked first time. The tooling lesson is recorded here rather than in my head.

## [0.0.19] - 2026-12-10

### Added
- **`--smart`** (fleet): one benign `GET /` per host first. Hosts with no ASP.NET
  pipeline are skipped with **zero carriers spent**; the rest get their carriers
  **ordered** by what the banner makes possible (IIS/8.5 -> `6.3.9600` first, then
  `netfx4-`). Ordered, never filtered: a header cannot be allowed to reduce recall.
- **`PATH-REJECTED` / `NOT TESTED` verdict.** A `400` is ambiguous — wrong name, or a
  host that refuses the request *shape*. One benign request of the **same length**
  settles it by measurement. If the control is also `400`, the shape is refused and
  the remaining ~59 carriers cannot help; the host is reported **NOT TESTED** rather
  than "not vulnerable". Verified live: `PATH-REJECTED` after ~2 requests instead of
  62, while a healthy host still returns `VULNERABLE` with a full
  `NEMESIIS-RCE:<hostname>` marker.

### Documented limit (new)
- **The technique cannot be delivered to a host with the stock 260-char URL limit.**
  Measured: 250-char path -> `404`, 260 -> `400`. Our shortest request is ~597 chars,
  and the most aggressive minimisation we could build is **418** — still 158 over.
  The cost is percent-encoding: a ~100-char VB program becomes ~312 chars in the URL
  (spaces, quotes and the U+2028 separator all expand). `tests/test_path_budget.py`
  pins this so the claim cannot quietly go stale.

### Known gap
- The control probe is wired into the **single-target** path only. The fleet worker
  still spends carriers on 400 hosts; `--max-names` bounds it meanwhile.

## [0.0.18] - 2026-12-10

### Added
- **`--max-names N`** — cap the carriers tried per host, and **label the result
  PARTIAL** when the cap was hit.

  Measured, not estimated: a host answering `400`/`404` costs *every* carrier × *every*
  depth, because the loop's `break` exits only the depth loop and the carrier loop
  continues. That is ~**186 requests and ~240 s per host** (observed 270 s/host on a
  real fleet). It is where the entire sweep's runtime went — not the network, which was
  measured at 102 ms median RTT with every port reachable.

  ```python
  if vulnerable or not is_soft_fail(status):
      break        # <- depth loop only; the next carrier is still tried
  ```

  A capped run reports `PARTIAL: stopped after N carriers (--max-names); this is not
  evidence of absence`, so a time-bounded sweep cannot be mistaken for a clean one.

### What this does NOT fix
- The underlying behaviour is deliberate: different carriers matter, and a `404` is
  name-specific, so trying the next name is correct. The cap bounds the cost; it does
  not make the search smarter.
- **The real fix is to let the fingerprint choose the carriers.** `--fingerprint`
  already pins the generation (`IIS/8.5` → 2012 R2), but `--check` still tries all 62
  names against it. Wiring the two together is the next change, and it would take a
  40-host sweep from hours to about a minute.
- `tests/test_max_names.py` pins the cap and the no-cap default.

## [0.0.17] - 2026-12-10

### Changed
- **arm64 carriers are now opt-in in every mode, not only `--triage`.** They are
  included only with `--all-arch` or an explicit `--arch arm64`.

  Reason, from a live run: a plain `--check` against a host advertising **IIS/8.5**
  (Server 2012 R2) tried an `arm64_` carrier, got `400`, and printed that name in the
  verdict line — one wasted request, and a result that reads as though arm64 had been
  selected for a machine that **cannot be arm64**: ARM64 Windows begins with Windows
  10/11 on ARM, so no arm64 SKU of 2012 R2 ever existed.

  `x86` and `amd64` are still never dropped — mass scanning under-reports precisely
  because published PoCs ship x86-only names, so removing amd64 would manufacture
  false negatives. A cached known-good carrier still survives the arm64 drop.

  **Recall trade-off, unchanged and still stated:** any sweep without `--all-arch` is
  blind to arm64-only hosts, and its misses carry no arm64 evidence.

- `tests/test_arch_staging.py` pins all five properties (default, triage, on-request,
  amd64 never dropped, cached winner survives).

## [0.0.16] - 2026-12-10

### Added
- **`--fingerprint`** — one benign `GET /` per host (single target or `--fleet`) that
  reports liveness, the `Server`/`X-AspNet-Version` banner, and **which carriers are
  worth trying**. No payload, nothing written, nothing executed.

  On a 20-host segmentation of a national fleet, **19 were nginx/openresty/Apache and
  one was IIS** — so a sweep spends carriers on the one host that can resolve them
  instead of trying names against all 20.

  Verdicts, each of which changes what happens next rather than just describing:

  | verdict | meaning |
  |---|---|
  | `SKIP-HTTPAPI` | `Microsoft-HTTPAPI` answering: http.sys with **no IIS site bound** — no ASP.NET pipeline to reach |
  | `OWA` | Exchange headers (`X-FEServer`, `X-OWA-Version`, …) — see `OWA-NOTES.md` for the documented negative |
  | `BEHIND-EDGE` | CDN/proxy markers (`CF-RAY`, `X-Cache`, `Via`, Akamai/Fastly/CloudFront) — **a negative here is not a patch signal**, because we reached an edge, not the origin |
  | `IIS` | `Server` pins the generation; `X-AspNet-Version` picks `netfx-` vs `netfx4-`; corpus `HELD`/`MISSING` reported |
  | `ASPNET-OTHER` | ASP.NET without an IIS banner |
  | `OTHER` | not IIS/ASP.NET — nothing to try |

- **A cookie is a fingerprint too.** `Set-Cookie: ASP.NET_SessionId` / `.ASPXAUTH`
  proves ASP.NET is running even when `X-AspNet-Version` is suppressed, which is common
  on hardened hosts. Without it those hosts were binned as "not ASP.NET".

### Notes
- **A fingerprint routes work; it never overrides a marker.** A positive stays positive
  whatever the banner claims (a proxied origin can advertise `nginx`). Pinned by
  `tests/test_fingerprint.py`.
- `_classify()` is a pure function over response headers, so every verdict is unit
  tested without any traffic.
- Fingerprint requests are **single-shot** (retries disabled). With the sweep default
  of 3 retries and backoff, this mode cost ~10 s/host against a 102 ms RTT; one shot
  took it to ~2.8 s.

## [0.0.15] - 2026-12-10

### Fixed
- **`--fleet` resume only remembered positive results.** The done-set was built with
  `result.startswith("MARKER")`, so every negative — `NOT:404`, `NOT:500`, `NOT:301`,
  `NOT:NR` — was rescanned on each run, and because the done-set was therefore empty
  the TSV header was appended again every time. On a fleet where almost everything is
  negative, "resumable" was effectively false: three successive relaunches of a 40-host
  sweep each restarted at host 1, re-sending exploit requests to hosts that had already
  answered.

  Resume now distinguishes **settled** from **transient**: a hit (`MARKER`/`IN_SCOPE`)
  or an actual HTTP status (`NOT:404`, `NOT:500`, …) is final; a timeout, an unreachable
  host or a malformed target is retried next run. The header is written only when the
  file is empty.

  This matters beyond efficiency: on a paced sweep of someone else's estate, redoing
  settled negatives means re-sending unauthenticated exploit requests for no new
  information.
- `tests/test_fleet_resume.py` pins the settled/transient split.

## [0.0.14] - 2026-12-10

### Fixed
- **False positive: a host echoing our payload was reported VULNERABLE.** The marker
  detector searched for `NEMESIIS-RCE:?` anywhere in the response body — but that
  literal is *part of the injected payload*, and percent-encoding leaves letters and
  hyphens intact. Any host that reflects the request path (an OWA-style
  `302 -> errorFE.aspx?aspxerrorpath=<our payload>`, an error page quoting the URL)
  therefore put the marker text into the body **without executing anything**.

  Found live against an Exchange front-end in a separate assessment: it returned a 302 to
  OWA's error page with our payload url-encoded into `aspxerrorpath`, and the tool printed
  `marker=NEMESIIS-RCE` with `result=VULNERABLE` — **with no `whoami` output at all**.
  That is the documented *negative* behaviour on Exchange front-ends, so the verdict
  was wrong.

  The detector now requires the token a real hit produces — `NEMESIIS-RCE:<hostname>` —
  i.e. `NEMESIIS-RCE:[A-Za-z0-9][A-Za-z0-9._-]{2,63}`. A reflection carries only the
  bare literal followed by `")` or percent-encoded punctuation, so it no longer matches.
  Applied to the verdict path and to the two reporting sites that display the marker.
- `tests/test_marker_reflection.py` — pins the discriminator with a reconstructed
  OWA-style reflective redirect, and inspects `engine.attempt`'s source so the loose
  regex cannot be reintroduced.

### Why this mattered
On a fleet sweep this would have **invented RCE findings on hosts that merely echoed a
string** — the opposite of this tool's stated purpose, and it would have been reported
to clients as confirmed. The same fix is applied to the internal engagement copy.

## [0.0.13] - 2026-12-10

### Added
- **Four derived amd64 carriers**, filling the arch gaps in the corpus — `10.0.17134.1`,
  `4.0.15671.0`, `4.0.15744.551`, `4.0.15788.0`. Each is marked `[derived]` with its
  provenance in `carriers.txt`. Derived from the known x86 sibling via the arch delta
  verified over 23 pairs (`CARRIER-DERIVATION §3`), which is why they are trustworthy
  without a host to confirm them. Corpus: **61 → 65** (x86 31 / amd64 **31** / arm64 3).
- **`CARRIER-DERIVATION §4`** — the arm64 family fits the same additive structure:
  `x86 − arm64 = 0x47ad3779147c27c2` and `amd64 − arm64 = 0x000000a1fffffebc`, identical
  across all three arm64 versions held, and internally consistent with the x86/amd64
  delta. **Documented, deliberately not used to populate the corpus**: three samples is
  not the evidence base that 23 verified pairs is, and a wrongly-derived arm64 name
  would make `--coverage` *claim* arm64 coverage while the host was never tested — a
  false negative that looks exactly like a real result.

### Changed
- **`test_equivalence.py`: corpus equality → superset.** The gate asserted our carrier
  list was *identical* to the reference implementation's, which made legitimate corpus
  growth impossible without editing the reference too. It now asserts the reference
  corpus is a **subset** of ours. The guarantee that matters is unchanged and still
  enforced: for any carrier both trees hold, request bytes must be identical. Corpus
  membership and request construction are separate axes, and conflating them either
  blocks growth or weakens the byte check.
- `test_carriers.py` counts updated (65 / amd64 31 / netfx4 53 / netfx 12);
  `golden_requests.json` extended to **245** cases so the four new names are pinned.

## [0.0.12] - 2026-12-10

### Added
- **`tests/test_corpus_corroboration.py`** — pins the **51 community carrier names**
  (AabyssZG's `winsxs.txt`, the largest public collection) and asserts our corpus
  still holds every one. This turns a claim we make about a published artefact —
  *"we are a strict superset of every list that has names"* — into a regression
  guard. Verified with teeth: deleting two entries from `carriers.txt` fails the
  test. Losing a carrier silently narrows the population the tool can resolve, which
  converts a real negative into a vacuous one — the exact failure mode the tool
  exists to avoid.

### Changed
- **README §6, "Flags that are implemented but unproven"** — `--split` /
  `--split-chars` and `pctspace` are now documented as experimental rather than
  presented as working features. `--split` returned `400` at every budget tried and
  never produced a marker; `pctspace` never changed an outcome on any host. Both are
  kept because the code paths may work in configurations we could not reach, but a
  negative obtained with them must be read as **"not tested"**, not "not vulnerable".
  Grouped with the existing arm64 disclosure, on the same principle: a scanner is only
  as honest as the request it actually sent.

## [0.0.11] - 2026-12-10

### Added
- **[`CARRIER-DERIVATION.md`](CARRIER-DERIVATION.md)** — three verified structural
  properties of the WinSxS carrier hash, and the derivation primitive they give.
  The community's published conclusion is that the hash is not derivable; **that is
  correct for the base hash and wrong for the deltas**, and the deltas are what you need:

  | property | verification |
  |---|---|
  | **additive in the version** — `h(v1) − h(v2)` depends only on the gap | **0 counterexamples** across all arch × family (286/286, 217/217, 15/15, 10/10) |
  | gap → delta map is **architecture-independent** | 217 shared gaps, **all agreeing** |
  | arch delta is **family-independent** | `0x47ad36d7147c2906` for both families |

  From one known name: its other-arch sibling, and any version at a gap already observed.
  Reach scales as *n(n−1)/2*, so the binding constraint on closing the Server 2012 gap is
  **how many `netfx-` names we hold** (6 → 15 gaps; 20 → 190), not mathematics.
- `tests/test_derivation.py` — asserts all three properties over the shipped corpus.
  **A contributed name with a wrong hash breaks additivity and fails the suite**, which is
  the point: a plausible-looking wrong name is worse than a missing one.

### Notes
- Cross-family transfer of the gap map is **untested, not refuted**: the two families
  share zero gaps, and zero overlap between 286 and 15 gaps is expected by chance.
- An attempt to derive the Server 2012 name in two steps was **invalid** — it applied the
  `netfx4-` map to `netfx-` versions, which the cross-family result does not license. It
  is not used and is recorded as a dead end.

## [0.0.10] - 2026-12-10

### Added
- **[`detection/CVE-2026-145705-iis2bleed.md`](detection/CVE-2026-145705-iis2bleed.md)** —
  the second CVE on this surface. An `http.sys` over-read (7.5) chained to RCE (9.8) via a
  leaked `machineKey` -> forged `ViewState` -> `BinaryFormatter` deserialization. The
  decisive detail: the chain needs an **explicit** `<machineKey>` in `web.config`, which is
  the *opposite* precondition from NemesIIS. `AutoGenerate` hosts are NemesIIS-vulnerable
  and IIS2Bleed-chain-inapplicable — the auto-generated key that makes one work is what
  makes the other not apply. Also notes that a *failed* attempt can bugcheck the host
  (`0x3B`), and that it is invisible to a network IDS because HTTP/2 to `http.sys` is
  encrypted.
- **[`RELEASE-CHECKLIST.md`](RELEASE-CHECKLIST.md)** — the delivery-layer smoke test.
  Written because v0.0.5 **broke `--patch-check` completely and every unit test passed**:
  `cmd` parsed the command's own parentheses as its own grouping, and nothing offline
  exercised how the delivered command is parsed. Six steps, with the note that steps 3 and
  4 cover *opposite* failure modes of the same wrapper — which is why one test cannot
  cover both.

## [0.0.9] - 2026-12-10

### Fixed
- **A regression I introduced in v0.0.5 broke `--patch-check` and `--exec`.** Wrapping the
  spawn command in parentheses unconditionally was right for an `a & b & c` chain, but a
  command carrying its own parentheses -- e.g. `(Get-Item X).VersionInfo.FileVersion` --
  gets parsed by `cmd` as *its own grouping*, and the read-back returned `500` with no
  output at all. `--patch-check` had worked before the wrap.

  Now wraps **only when the command contains `&`**, which is the case the wrap exists for.
  Caught by running `--patch-check` against a live host; **every unit test passed while it
  was broken**, because the fault is in cmd's parsing of the delivered command, which no
  offline test exercised.

  Live-verified after the fix: `version=4.8.4667.0 verdict=UNPATCHED` — matching the value
  recorded for that host in the engagement, an independent cross-check.

### Note
- `--patch-check` and `--exec` are now **live-verified** for the first time since the
  rev-8 work; the marker path was re-confirmed on the same host after the User-Agent change.

## [0.0.8] - 2026-12-10

### Documentation
- README now states plainly **which hosts this cannot help**: Server 2012 / 2012 R2,
  Windows 7 / Server 2008 R2, Server 2008 and 2003 have **no fix at all**, and they are
  where the technique works best (`.NET 2.0/3.5` has no legacy-path-handling switch, so
  the precondition is permanently met). For those, removal from the internet is the only
  remediation.
- It also records that several of this corpus's names beyond the most-starred public
  one are for exactly those generations — so widening coverage there widens coverage of
  hosts that cannot be patched. Stated because it is true, not to argue a position.

## [0.0.7] - 2026-12-10

### Added
- **`--shell`** — an interactive REPL over the exec primitive: type a command, get its
  output, instead of a full CLI invocation per command. It is explicitly **not a
  persistent session**: the payload injects into a compilation unit (`Shared Sub New`
  -> `.cctor`), which runs once and never again for that path, so there is no process
  to hold a socket and the target cannot call back. Each line therefore costs one
  request, and the banner says so. `!` runs a local command on the operator's machine
  (disable with `--shell-no-local`).
- `--dry-run` inside the shell previews every line rather than aborting on the first,
  so a command sequence can be reviewed before any of it is sent. Verified to open
  zero sockets with a local listener.

## [0.0.6] - 2026-12-10

### Security / opsec
- **The default `User-Agent` no longer names the tool.** It was the literal
  a tool-identifying string — sent on every request, logged by default in every
  target's IIS, trivially greppable, and identical to the published default, so
  anyone using this tool produced indistinguishable traffic. It is now a generic
  browser string, overridable with `--user-agent`. **Existing logs still contain the
  old value**; this changes future traffic only.

### Fixed
- **The no-marker verdict implied only two causes.** A `200` without a marker read as
  "patched / not VB-ASP.NET", but compilation `debug="true"` is a third: the generated
  source then begins with `#ExternalChecksum` instead of `#ExternalSource` and the
  payload cannot compile at all. That verdict would be vacuous for a reason the output
  did not mention. The text now names it.

### Added
- `tests/test_cmd_semantics.py` — asserts the two cmd traps behind a false "clean"
  result, against real cmd semantics under `wine`: (1) an unparenthesised redirect in an
  `a & b & c` chain drops every command but the last; (2) `if cond cmd1 & cmd2` puts
  `cmd2` inside the `if` body, so one false condition silently removes every later
  check *including any sentinel*. Skipped where wine is absent. This is the guard that
  would have prevented both.

### Changed
- Golden digests regenerated (241 cases) — an intentional request-construction change,
  since the `User-Agent` is part of the request bytes.

## [0.0.5] - 2026-12-10

### Fixed
- **`--exec-split` (and `--exec`, `--patch-check`) discarded all but the last
  command's output.** The cmd.exe argument was built without parentheses, so in
  `a & b & c` the redirect bound to `c` only and `a`/`b` wrote nowhere. A hunt
  therefore returned only its sentinel line — the structure looked correct, the
  sentinel proved the chain ran, and every indicator was silently absent, which
  reads as a clean host. Reproduced with real cmd semantics under `wine`:

      cmd /c echo ONE & echo TWO & echo THREE > a.txt    ->  a.txt = [THREE]
      cmd /c (echo ONE & echo TWO & echo THREE) > b.txt  ->  b.txt = [ONE|TWO|THREE]

  Three of the four spawn sites had this; `_harvest_exec` had always wrapped
  correctly, which is why it went unnoticed.

### Added
- `tests/test_exec_spawn.py` — source-level regression test that fails if any
  spawn site stops parenthesising. Verified to have teeth against the old form.

## [0.0.4] - 2026-12-10

### Fixed
- **`--patch-check` under-reported on the .NET 3.5 branch.** The 3.5 fixed revision
  is *per Windows version* (`.8990` on Server 2016/1607, `.9077` on Server 2019/1809,
  `.9192` on Server 2022/2025 and Windows 11), but every host was scored against the
  lowest value. So `2.0.50727.9077` on Server 2022 was reported **PATCHED** when it is
  not — under-reporting vulnerability, the dangerous direction. The verdict now reads
  the OS build and applies that OS's threshold, falling back to the strictest
  (`.9192`) when the OS is unknown, and the note states which threshold was used.
  Found by reading the per-KB fixed-build table in the MSRC advisory after an intel pass.
- **`--patch-check` read the wrong file for 3.5.** It only read
  `v4.0.30319\System.Web.dll`; the 3.5 fix ships in `v2.0.50727\System.Web.dll`. It
  now reads both branches and reports the OS build.

### Added
- `tests/test_patch_verdict.py` — 21 tests pinning the per-OS thresholds and the two
  bugs above. Test count: 361.

## [0.0.3] - 2026-12-10

### Added
- `--proxy HOST:PORT` — route through an HTTP proxy (`CONNECT` for https,
  absolute-URI for http) for interception lanes like Burp, or to keep traffic off
  your own egress. Enforced through the same dry-run chokepoint, which now names the
  proxy when one is set.
- `--selftest` — offline verification of the installation: data file plus 241 frozen
  request digests. No target, no traffic.
- `--winsxs-file PATH` — read carriers from an operator-supplied file, completing the
  `--contrib-carriers` loop without editing the package. Refuses an empty file rather
  than silently turning every scan into a vacuous negative.
- `detection/patterns.json` + `detection/fixtures/` + `tests/test_detection.py` —
  machine-readable patterns checked against benign IIS logs and attack samples, so a
  rule cannot be widened into false positives, and neither breakout encoding form can
  go missing again (that gap was found only by reading another project's rules).

## [0.0.2] - 2026-12-10

### Added
- self-verifying golden-file test suite (254 tests without external deps)
- `detection/` pack: Sigma rule, IIS log signatures, carrier regex, and empirical
  corrections to the published detection content
- `--contrib-carriers`: one-command corpus contribution from a host you can read

## [0.0.1] - 2026-12-10

### Fixed
- `--dry-run` now suppresses traffic on every code path, enforced at the
  single send chokepoint. Previously `--check` ignored it and sent live
  exploit requests.

### Added
- `--contrib-carriers`: enumerate carrier components on a host you already have read
  access to, and print a ready-to-paste `carriers.txt` fragment. Turns the corpus-gap
  contribution from a manual chore into one command.
- `detection/` pack: Sigma rule, IIS log signatures, carrier regex. Includes two
  empirical corrections to the published detection content (the carrier pattern misses
  the whole `netfx-` family; the audit rule needs a SACL or it fails silently).
- Golden-file request digests (241 cases, all 61 carriers), so the published package
  verifies itself without an external reference implementation.
- Package split into `carriers` (corpus + ordering), `engine` (request/payload),
  `cli`.
- Carrier corpus moved to `data/carriers.txt` as data, with per-name provenance.
- Byte-equivalence test suite asserting identical request bytes against the
  reference implementation across a parameter matrix.
- `--coverage` reports which OS generations the corpus can and cannot reach.

