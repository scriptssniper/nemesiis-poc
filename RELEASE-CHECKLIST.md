# Release checklist

Run this before tagging a release. It exists because of a specific failure, and the
failure is worth stating so the checklist is not treated as ceremony.

## Why this exists

v0.0.5 wrapped the spawn command in parentheses to fix `--exec-split` dropping output.
That broke `--patch-check` completely — `cmd` parsed the command's own `(...)` as *its own*
grouping and the read-back returned `500` with no output at all.

**Every unit test passed while it was broken.** The 21 patch-verdict tests check the
*arithmetic*; the source-level guard checked a *string*. Nothing exercised how `cmd`
parses the **delivered** command. Four releases went out broken, and it was found only
on a live host.

The lesson: **some faults live in the delivery layer, and no offline test can see them.**
This checklist is the delivery-layer test.

## What to run

Against a host you are **authorised** to test. **Never a client host** — use a lab, or a
host you own. Doing this on a live engagement target is how a debugging session becomes
unnecessary traffic against a bank.

| # | step | catches |
|---|---|---|
| 1 | `--check --dry-run` against a local listener | any path that opens a socket under dry-run. Expect **0 connections**. |
| 2 | `--check` against a known-vulnerable host | the exploit path itself, and the `User-Agent` change altering request bytes |
| 3 | `--patch-check` against that host | the spawn + read path for a **complex** command — parentheses, `;`, long strings |
| 4 | `--exec-split 'echo ONE & echo TWO & echo THREE'` | the redirect covering the **whole** chain. Expect all three lines |
| 5 | `--shell`, one command | the REPL dispatch end to end |
| 5b | repeat step 2 with `--proxy 127.0.0.1:8080` | the proxy path: `CONNECT` for https, absolute-URI for http. Verified live against Burp on 0.0.10 |
| 6 | `python -m pytest tests/ -q` | the arithmetic and the corpus, i.e. everything offline |

Step 4 is the one with a history: without the parenthesisation it returns **`THREE` only**,
and a hunt built on it returns a plausible, incomplete result that reads as clean.

Steps 3 and 4 must both be run. They cover opposite failure modes of the same wrapper:
step 3 fails when wrapped *unconditionally*, step 4 fails when *not* wrapped. That is why
the code wraps conditionally on `&` — and why one test cannot cover both.

## Record the result

**Record the results, not the host.** Keep client hostnames, addresses and machine names
out of this file — it is published. If you need to distinguish runs, use a local label
(`lab-a`, `target-1`) and keep the mapping in the engagement workspace, never here.

A version of this table previously named a client host. It was caught by a scrub, not by
the check that was supposed to catch it, and that is worth knowing: **a scrub is only as
good as the file list it is given**, and an untracked file is easy to omit.


| version | 1: dry-run | 2: marker | 3: patch-check | 4: chain | 5: shell | 6: tests | host |
|---|---|---|---|---|---|---|---|
| 0.0.9 | 0 conn ✅ | VULNERABLE ✅ | `4.8.4667.0` UNPATCHED ✅ | ✅ | ✅ | 367/497 ✅ | *an authorised test host* |
| 0.0.10 | 0 conn ✅ **direct + via proxy** | VULNERABLE ✅ **direct + via Burp** | `4.8.4667.0` UNPATCHED ✅ | `ONE/TWO/THREE` ✅ | ✅ | 367/497 ✅ | *an authorised test host* |

## If a step fails

1. **Do not tag.** A broken step 1 is a safety regression; a broken 3 or 4 means results
   may be silently incomplete.
2. Reproduce the *command shape* locally under wine first — `tests/test_cmd_semantics.py`
   shows how. That is where command construction belongs.
3. Add the failing shape as a test **before** fixing it, so it cannot come back silently.

## Also check before tagging

- [ ] `nemesiis --selftest` passes (data file + 241 request digests)
- [ ] `sync-check.py` in the engagement tree reports no drift, if `poc.py` was touched
- [ ] the scrub audit is clean: no hostnames, IPs, operator paths, or the old
      self-identifying `User-Agent` string
- [ ] `CHANGELOG.md` has an entry that says what changed **and why**
