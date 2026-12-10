# Detection pack

Detection content for CVE-2026-142748, derived from testing this tool against live
targets *and* from using its own corpus as a coverage test.

**Attribution.** The correlation approach here — carrier-file read followed by code
generation — comes from Huntress's published 4663 Sigma rules. This pack is not a
copy of them; it is a correction plus the deployment prerequisite they need, both
found empirically. See [`CORRECTIONS.md`](CORRECTIONS.md).

## The prerequisite nobody mentions

The read→codegen correlation **requires object-access auditing to be enabled on the
carrier paths**, or the 4663 events are never generated and the rule can never fire:

```cmd
auditpol /set /subcategory:"File System" /success:enable /failure:enable
```

Then set a SACL on the relevant directories (adapt the drive and framework paths):

```cmd
icacls "C:\Windows\WinSxS" /audit:everyone:(RX)
icacls "C:\Windows\Microsoft.NET\Framework64\v4.0.30319\Temporary ASP.NET Files" /audit:everyone:(WD,AD)
```

Without this, a rule pack that looks correct will stay silent through a successful
exploitation. That is worth stating plainly, because the failure mode is
indistinguishable from "not attacked".

## Contents

| path | what |
|---|---|
| [`sigma/nemesiis_carrier_read_then_codegen.yml`](sigma/) | the read→codegen correlation, with the corrected carrier pattern |
| [`regex/carriers.txt`](regex/carriers.txt) | the carrier pattern, and the empirical coverage numbers for each variant |
| [`iis-log-signatures.md`](iis-log-signatures.md) | request-shape signatures that need no auditing at all |
| [`CORRECTIONS.md`](CORRECTIONS.md) | what we changed relative to the published rules, and why |

## Start with the IIS log signatures

They need no SACL, no agent, no auditing — just the logs you already have. The
audit-based rules are stronger but need the prerequisites above.
