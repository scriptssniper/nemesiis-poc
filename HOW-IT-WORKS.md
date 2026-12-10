# How it works

CVE-2026-142748 is not a memory-safety bug. It is **four independent quirks of
IIS and ASP.NET Framework composing into remote code execution**, and this page
walks the request that results, field by field, in the order the server processes
it.

Nothing here is new research — it is the mechanism as published by Searchlight
Cyber and VulnCheck, cross-read against live behaviour. Where a claim is ours
(observed empirically) it says so.

---

## 0. Preconditions

All of these must hold. Each is a separate reason the technique fails elsewhere.

| requirement | why |
|---|---|
| IIS with **ASP.NET Framework 4.x** | the vulnerable compiler and the `aspnet_webadmin` page both belong to it |
| `httpRuntime targetFramework < 4.6.2` | this is the switch that turns on legacy path handling |
| **Unpatched** (fixed 2026-12-08) | dup |
| **webroot on `C:`** | the traversal climbs from the app root to `C:\`; a webroot on `D:` breaks the arithmetic |
| the request must reach the **page-compilation stage** | an auth challenge or IP allow-list in front ends it before the bug is reachable |

**Server 2012 and 2012 R2 will never be fixed** — there is no patch for those
generations. Removal from the internet is the only remediation.

---

## 1. The request, annotated

With defaults (`--dots 8`, `--pad 42`), `path_universal` produces this:

```
/(X(A))/<injected VB>/.../.../.../.../.../.../.../.../Windows/WinSxS/<winSxS-dir>/default.aspx/ssss…(42)/..?\..\..…(14)\..?x
 └─ A ─┘└──── B ────┘└────────────── C ──────────────┘└────────────── D ─────────────┘└─ E ─┘└──── F ────┘└─ G ─┘
```

| field | what it is | what it does |
|---|---|---|
| **A** | cookieless session marker `/(X(A))/` | forces the cookieless-session code path — see §2 |
| **B** | the injected VB, statements joined by `U+2028` | the payload — see §5 |
| **C** | `/...` repeated `dots` times | parent-directory traversal that IIS does **not** recognise | 
| **D** | `/Windows/WinSxS/<dir>/default.aspx` | the landing page — a VB.NET file the app never references |
| **E** | `/ssss…` (42 × `s`) | padding that pushes the path **past the length where validation is skipped** — see §4 |
| **F** | `/..?` then `\..` × 14 | backslash traversal, carried through in the query position |
| **G** | `?x` | terminates the path so the query text is parsed as part of it |

Two constants come out of this: the traversal depth is `dots + 6`, so the default
`dots=8` gives **14**. The pad is **42** for an 18-character webroot
(`C:\inetpub\wwwroot`), scaling 1:1 with webroot length — a *longer* webroot
reaches the 260-character boundary sooner, so it needs a *shorter* pad.

---

## 2. `/(X(A))/` — making IIS treat the path as a session token

ASP.NET's cookieless mode encodes the session id into the URL as
`/(X(<id>))/`. `X` means "session id in the URL".

When the request path begins with that shape, `aspnet_filter.dll` strips the
token before routing. **The strip is where the confusion starts:** if a `?`
immediately follows a traversal, `savedQuery` is not rewound with `ACTION_BACKUP`,
so the query text is not restored to its original position — it stays
concatenated onto the path.

That is why the request ends `…/..?\..\..?x`: text that should be a query string
is instead consumed as path components, and those components contain backslashes.

---

## 3. `...` — a traversal IIS does not recognise

`LegacyNormalizePath` collapses `...` (and `....`) into `..`, while **HTTP.sys and
IIS treat `...` as an ordinary file name.** The two layers therefore disagree
about what the same path means: HTTP.sys sees a legal segment, the .NET path layer
sees a parent-directory hop.

That disagreement is what lets a traversal survive to the point where ASP.NET,
not IIS, resolves it.

---

## 4. Why the padding exists: the 259-character bypass

This is the part most easily mistaken for cosmetic. `IsSuspiciousPhysicalPath`
validates a path by calling `GetFullPath`. **Above 259 characters that call is
skipped**, and the check falls through to a hand-rolled detector that only looks
for the literal substring `\..\`.

So the padding segment (field **E**) is load-bearing: it pushes
`webroot + request path` past 260 characters, which is precisely what demotes the
strong check to the weak one.

We measured this before we could explain it. Bisecting the pad against a host
returning real `404`s flipped the response at **exactly 42** for an 18-character
webroot — every value below 42 returned `400`, every value at or above returned
`404`, with nothing in between. The formula `pad = max(0, 42 - (webroot_len - 18))`
reproduces that boundary, and the mechanism above is why the boundary is where it
is.

---

## 5. The payload: breaking out of a file name

ASP.NET writes the source file's **physical path** into the generated code
without escaping it. Given a file at
`C:\inetpub\wwwroot\<injected>\default.aspx`, the compiler sees:

```vb
#ExternalSource("C:\inetpub\wwwroot\<injected>\default.aspx", 1)
```

The injected text is our field **B**. It begins by closing that string:

```
:” ,1)
```

`”` here is **U+201D**, the right double quotation mark — not ASCII `"`. That
choice is the whole trick:

- **U+201D is a legal character in a Windows file name**, so it survives URL
  decoding and reaches the compiler inside the path.
- **`vbc` accepts it as a string delimiter**, so it closes the string literal.

ASCII `"` would close the string too, but it cannot appear in a Windows file name
at all — the request would 404 at path resolution, before any compiler saw it. The
set of characters that can close the string and the set that can exist in a path
do not intersect for ASCII quotes. They do at U+201D.

Then **U+2028** (LINE SEPARATOR) ends the directive line — and it is likewise a
legal file-name character, so it travels in the path exactly as a newline would:

```
:” ,1)               ← string closed, #ExternalSource(...) terminated
#If P=0              ← P is undefined, so this block is not compiled
End Sub              ← dangles, but is skipped, so the generated code still parses
Shared Sub New       ← the real code lives here
 ...statements...
End Sub
#End If
```

`Shared Sub New` compiles to `.cctor` — a type constructor — which the runtime
**runs when the assembly is loaded**, i.e. *during* the compilation attempt. So
the injected code executes **before** ASP.NET gets around to raising its
"leading `..`" error about the traversal that got us here. The error arrives after
the payload has already run.

Two consequences worth stating plainly:

- **The marker is written from this constructor**, which is why a `200` carrying
  `NEMESIIS-RCE:<hostname>` proves *execution*, not merely that the path resolved.
- **`.cctor` runs once per compilation unit.** Reusing the same virtual path
  returns the already-compiled unit and does **not** re-execute. Every request
  therefore needs a distinct path — that is what the random `uniq` segment
  (`--uniq-len`, default 6 characters over 52 letters) is for.

---

## 6. Why the landing page is in WinSxS

The payload must land on a page that

1. exists by default, so nothing has to be uploaded, and
2. is **compiled as VB.NET**.

`aspnet_webadmin\default.aspx` in the component store satisfies both: it ships
with the framework and carries **no `@ Language` directive**, so ASP.NET compiles
it as VB. The directory name embeds the assembly identity, which is why the corpus
must be matched per architecture and per servicing level — see
[the carrier corpus](../README.md#the-carrier-corpus).

**This is also why C# applications are still exploitable.** The landing page's
language is what matters, not the application's. The `universal` technique is
application-language independent.

---

## 7. Where C# *pages* fail — and why it isn't syntax

The `simple` variant injects into a page of the application itself, so the
application's language matters. C# fails there, and the reason is not the
compiler:

C#'s `#line "…"` directive is a normal string literal, so it processes escapes and
**can only be closed by ASCII `"`**. That is a compiler fact and it is breakable —
with a trailing path separator to absorb the escape (`\` + `"` becomes `\"`) and a
`U+2028` to end the directive, `csc` accepts a syntactic breakout.

What kills it is the layer below: **the ASCII `"` has to exist in the physical
path, and Windows file names cannot contain it.** Observed directly — the same
path shape with only the quote substituted:

| quote in the payload | result |
|---|---|
| `U+201D` (VB) | `200` — the injection lands |
| ASCII `"` (C#) | `404` — rejected during path resolution, never compiled |

So for C# the two required properties are mutually exclusive, and no encoding
reconciliation fixes it. That is why this tool refuses `--page-lang c#` rather
than pretending.

---

## 8. The variants

| variant | injection point | needs |
|---|---|---|
| **universal** (default) | the in-box VB page in WinSxS | a `C:` webroot; **not** the app's language |
| **simple** (`--simple --page`) | a real VB `.aspx` page in the app | that page to be VB or language-less; no WinSxS name |
| **`--proc`** | a non-COM spawn (`Diagnostics.Process.Start` with the exe/args in headers) | works where `WScript.Shell` COM is blocked; **blind** — confirm out of band |
| **`--header-cmd`** | command in a request header | bypasses the URL-segment length and slash limits |

The payload's *effect* is chosen by `--cmd` / `--exec`; the shape of the payload by
whether COM is available (`--proc`), whether output must be reflected (`--compact`),
and how long the command is (`--split`).

---

## 9. Detection — reading the same facts backwards

| signal | why it is distinctive |
|---|---|
| one URL segment containing `/(X(` or `/(S(` **and** `...` **and** `U+201C`/`U+201D`/`U+2028` | the combination is not a shape legitimate clients produce |
| a request whose **path** contains `?` | the `savedQuery` confusion from §2 |
| any path resolving into `\Windows\WinSxS\*aspnet_webadmin*` | nothing legitimate requests it over HTTP |
| many requests to **different** paths of the **same shape**, in volume | `.cctor`-collision avoidance (§5) |
| `w3wp.exe` spawning `csc.exe`/`vbc.exe`, and `vbc.exe` running **twice** per compilation | the compilation attempt is the payload trigger |
| reads of `aspnet_webadmin\default.aspx` followed by codegen in `Temporary ASP.NET Files` | read→codegen correlation; **requires object-access auditing (SACL) on those paths or it will never fire** |

---

## 10. Remediation

1. Patch where a patch exists (2026-12-08).
2. **Server 2012 / 2012 R2: remove from the internet.** No fix exists.
3. `targetFramework >= 4.6.2` where the application allows it.
4. **Regenerate `machineKey`, including auto-generated keys.** A patch does not
   evict an attacker who already read them, and auto-generated keys are exactly
   what in-the-wild tooling harvests for post-patch re-entry via ViewState forgery.
5. Review `UrlSegmentMaxLength` / `maxUrlLength`. An unusually wide value is a
   configuration smell.
6. WAF rules for the §9 signatures.
