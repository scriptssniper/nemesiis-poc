# Campaign IOCs — 2026-12-13 (from the multilingual and social sweeps)

Values our tool and other implementations should hunt for. Everything here was **not**
in our corpus before this date. Sources are named per row; see
`INTEL-SOCIAL-DELTA-20261213.md` and the multilingual sweep for provenance.

## Markers that real actors write (distinct from PoC markers)

PoCs write `X-Marker: hackedhacked` or `NEMESIIS-RCE:<host>`. Campaign operators write:

```
NEMESIIS-END        NEMESIIS-CMD-BEGIN / -END     NEMESIISvbs
__NEMESIIS_DONE__   NEMESISEND9F3A                ENDNMSS
NEMESIIS-DL:        NEMESIIS-RUN:                 NMS-<12hex>
```

Temp-file families: `o`, `nmx_`, `nem_`, `o_<6chars>.txt` (read-backs).

> **This is why our own marker collision matters.** A defender cannot separate our
> `NEMESIIS-RCE:<host>` from the campaign's. Use `--tag` on client hosts.

## Files and paths

| IOC | note |
|---|---|
| `_vti_<6hex>.aspx` in `aspnet_client`, `system_web`, `Config`, `App_Start` | keyed webshells; survive an IIS recycle |
| `.q7x` | custom extension registered in `web.config` as an ASP.NET page, so shells avoid `.aspx` |
| `FmMod` | malicious **IIS HttpModule** on disk — the persistent counterpart to `m15.dll` |
| `C:\inetpub\wwwroot\z213807ede9.aspx` | hidden shell name |
| `C:\ProgramData\MsEdge4435\UD8.dll`, `pnp4409x.b64` | spooler-escalation staging |
| `C:\ProgramData\svcd\svcd.exe` (6,438,400 B) | custom agent |
| `C:\ProgramData\svcnet.exe` (9,763,328 B) | **modified chisel** |
| `C:\Windows\SystemTemp\nemesis_url\main_<PID>.txt` | loader staging |
| `C:\Windows\Temp\H_<6hex>\*.txt` | loader staging |
| `\Microsoft\Windows\DeviceHealth\D<ID>` | scheduled task, deleted by the encryptor |
| `\Microsoft\Network\svcn` | relaunch task, every 15 min |

## Accounts and scheduled tasks

- Local accounts **`svc_iis<6hex>`** with password **`Sv!c2026<same hex>`** — trivially
  correlated, so a sign-in from one is conclusive.
- `svc32` where the app pool is already privileged.
- `ZV7HqjIjz5` (logon, highest) and `ZV7HqjIjz5Svc` (SYSTEM) — WinWatchdog cluster.

## Strings and headers

`VK=`, `DK=` (machineKey dump), `NEMESIIS-PROBE-OK`, `WOK`, `NOAUTO`, `nms-6f2a91c4`,
env var `NEM_C2`, header **`X-ATOUXL`** (carries a payload URL), `X-NemesIIS`, `X-Marker`.
Randomised per run: `X-Ejqtgq X-Uvkuwv X-Eqteck X-Ilhlbc X-Eixfyy X-Iftlma X-Mzlvcq
X-Yrlnbq X-Cjpqda X-Dgyfrw X-Aedoyf X-Fakkpz X-Bjgzpx`; fake `Accept: <3 random alnum>/*`.

## Network

`168.144.137.247` · `198.211.104.54` (+`/data.js`) · `143.198.171.155` (+`/hello.png`) ·
`64.225.113.131` · `154.201.91.13` · `85.155.14.17` · `43.240.222.129` (:8181, :1999) ·
`198.200.58.21` · `2.57.122.129:9099` · `45.248.9.172` · `45.86.68.64` ·
`888317.xyz` · `d.yuetu.xin` · `filebin.net/nemesiis2026/<name>.ps1`

## Modules

`single_any`, `FileEncryptor20` (Sorry loader/encryptor) · TDGate (`td-agent`) ·
FinalNimAgent · `nmsXXXXXX.txt` output files (Chinese `nemesiis.py` tool).

## Process behaviour worth alerting on

- `w3wp.exe` → **`MSBuild.exe`**, or `w3wp.exe` → `csc.exe`/`vbc.exe` → `cvtres.exe`.
- **A variant that spawns nothing at all**: the payload only echoes the app-pool identity,
  so the sole trace is a page-compilation event and one IIS log line. Process-based
  detection is blind to it (F6, two Russian victims, 2026-12-09).
- `taskkill /f /im pr.exe`, `certutil -decode`, `ren pr.dat pr.exe` (the block B lane).
- `fltmc unload WdFilter`, three BYOVD drivers to temp, UACMe method 41.

## Ransomware

`.sorry` extension, `README.md` ransom note (SHA256
`c172cb49d6d903249d222772f912abe5b8f0334d402eb0a7f8011ad4c949a7fe`), qTox
`7584478F2ACF7AA64AFFAA5A6D486B83706F1602B2C2617A60287B1FB12E9A284B369A2AD0F4`,
`.tmpab`/`.tmpac` intermediates, encryptor stops MSSQLSERVER and MySQL.
