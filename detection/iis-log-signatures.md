# IIS log signatures — no auditing required

These need only the logs IIS already writes, and they work **retroactively**, which
matters because the audit-based rules cannot tell you about an attack that already
happened before you deployed them.

## The one rule worth having

A single request whose **URL** contains all three, in combination:

| fragment | why it is there |
|---|---|
| `/(X(` or `/(S(` | cookieless session token |
| `...` | the `...`→`..` normalisation the exploit needs |
| `%E2%80%9C` / `%E2%80%9D` / `%E2%80%A8` | U+201C / U+201D / U+2028 percent-encoded — the quote and line separator used to break out of the generated code |
| `%u201c` / `%u201d` / `%u2028` | the same three characters in IIS `%u` escape form. **Match both forms** — a rule covering only one of them is half-blind, and the `%u` form is not obvious to think of (we missed it until comparing notes with the detection kits below) |

Individually each is unremarkable. **In one URL segment, together, nothing
legitimate produces that.**

In IIS logs (`cs-uri-stem` + `cs-uri-query`) — match on the **encoded** forms, since
that is what lands in the log:

```
/(X(   or   /(S(
/.../        or   ..?\        or   \..\
%E2%80%9C  %E2%80%9D  %E2%80%A8      (percent-encoded)
%u201c     %u201d     %u2028         (IIS %u escape form -- match both)
aspnet_webadmin                      (the component name, if it survives into the URL)
```

The raw UTF-8 bytes (`E2 80 9C`, `E2 80 9D`, `E2 80 A8`) may also appear if the log
stores undecoded bytes.

## Secondary signals

| signal | reading |
|---|---|
| **`?` inside the path portion of `cs-uri-stem`** | the cookieless `savedQuery` confusion — the query was parsed as path |
| any URL resolving into `\Windows\WinSxS\*aspnet_webadmin*` | nothing legitimate requests this over HTTP, ever |
| **many distinct paths of the same shape, in volume** | `.cctor` runs once per compilation unit, so the attacker must vary the path on every request. A burst of near-identical URLs differing only by a random 6-character segment is diagnostic |
| `400` responses clustered on `%u`-escaped or overlong-UTF-8 traversal | the attacker probing encodings after a rejection |
| a `200` where the same URL shape previously returned `400`/`404` | a *working* payload after previously failed attempts |
| `422`/`500` on requests whose path contains `Temporary ASP.NET Files`-era recompiles | compilation triggered outside a deploy window |

## Correlating with process activity

If you have process telemetry (Sysmon 1/4688), the compile is driven by the app
pool:

```
w3wp.exe  ->  csc.exe  (or vbc.exe)
```

**`vbc.exe` runs twice per compilation** for this technique. A single `vbc.exe` is
ordinary application compilation; two, back to back, from a `w3wp.exe` that is
serving an unusual request, is not.

## Tuning note

Expect noise from legitimate `.NET` compilation on any host that deploys code.
Tune on *both* the URL shape and the process parent, not either alone — the URL
shape alone will match security scanners, and process activity alone matches every
deployment.
