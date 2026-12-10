# What we changed, relative to the published detection content

The correlation idea (carrier read → code generation) is Huntress's, from their
published 4663 rules. We are not claiming it. Two things in that content do not
work as written, both found by testing against live hosts and against this tool's
own 61-name corpus.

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

The IIS log signatures in `iis-log-signatures.md` need no SACL, no auditing and no
agent — just logs you already retain. They are weaker (a determined encoder can
vary the shape) but they work on day one, on any host, retroactively. Start there.
