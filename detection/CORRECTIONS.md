# What we changed, relative to the published detection content

The correlation idea (carrier read → code generation) is Huntress's, from their
published 4663 rules. We are not claiming it. Two things in that content do not
work as written, both found by testing against live hosts and against this tool's
own 61-name corpus.

**Scope of these corrections.** They apply to detection content that keys on the
**carrier path** — the 4663 correlation approach. Content that keys on **URL shape**
instead (see the kits credited at the bottom) does not use a carrier pattern and is
unaffected by correction 1. Say which kind you are deploying, because the two have
different failure modes.

## 1. The carrier pattern misses the higher-risk family

The published pattern is effectively:

```
netfx4-aspnet_webadmin_b03f5f7f11d50a3a_4\.0\.\d+\.\d+_none_[0-9a-f]{16}
```

`netfx4-` with **no `?`**. Measured against the 61 carriers shipped here:

| pattern | matches | misses |
|---|---|---|
| `netfx4-...` (as published) | **50 / 61** | **11** |
| `netfx4?-...` | 61 / 61 | 0 |

**Every one of the 11 misses is in the `netfx-` family** — ASP.NET 2.0/3.5, the
in-box lineage. That is the worst possible blind spot: `.NET 2.0/3.5` has no
`Switch.System.IO.UseLegacyPathHandling`, so the behaviour this exploit depends on
is *always* enabled there. A deployment running the published pattern is blind to
its highest-risk hosts.

Fix: add the `?`. One character.

## 2. The rule never fires without auditing, and the failure is silent

These are 4663 (object access) events. **Without a SACL on the carrier path and the
`Temporary ASP.NET Files` directory, and without the File System audit subcategory
enabled, no 4663 is generated at all.** The rule deploys cleanly, loads without
error, and stays silent through a successful exploitation.

That failure mode is indistinguishable from "not attacked", which makes it more
dangerous than having no rule — it produces false assurance. `detection/README.md`
gives the two commands.

## 3. Request-shape signatures need neither

## Credit where detection is ahead of us

Two dedicated kits do detection better than this directory does, and both are worth
deploying alongside it:

- **`BLuef0x27/nemesiis-detection-kit`** — URL-shape Sigma rules that need no auditing
  (so they work on day one, unlike our 4663 rule), a process-creation rule for
  `w3wp.exe → shell`, Sentinel KQL, Splunk SPL, dashboards, IOC documents, and CI that
  validates the content. It covers the `%u` escape forms, which our log-signature page
  did **not** until this comparison prompted us to add them.
- **`offseq/nemesiis-check`** — an IIS log hunter with false-positive regression
  fixtures (benign logs, ANSI codepage variants, BOM restarts) and a separate exposure
  scanner. Testing a detection rule against known-benign logs is the discipline that
  matters, and they do it.

What this directory adds on top of those: the `netfx4?` correction for carrier-path
rules, and the SACL prerequisite without which the 4663 correlation silently never
fires.

The IIS log signatures in `iis-log-signatures.md` need no SACL, no auditing and no
agent — just logs you already retain. They are weaker (a determined encoder can
vary the shape) but they work on day one, on any host, retroactively. Start there.
