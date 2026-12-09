# NemesIIS (CVE-2026-142748) hunting queries

KQL hunts for CVE-2026-142748 ("NemesIIS"), the unauthenticated remote code execution flaw in ASP.NET on .NET Framework under
IIS. Microsoft fixed it in the December 8, 2026 .NET Framework updates.

| File | Where to run it |
|---|---|
| `kql/nemesiis_hunts_sentinel.kql` | Microsoft Sentinel / Log Analytics |
| `kql/nemesiis_hunts_defender.kql` | Microsoft Defender XDR Advanced Hunting |

Each query in a file runs on its own.

## What the queries hunt

### Sentinel
- **IIS logs (`W3CIISLog`):** the exploit request shape. Every public variant puts a Unicode curly quote (U+201C/U+201D or
  fullwidth U+FF02) and a Unicode line separator (U+2028/U+2029) in the URL path. IIS logs these as `"` and `?`. The queries
  also look for the WinSxS `aspnet_webadmin` page and non-canonical `/.../` or `/..+/` path segments.
- **Firewall and WAF logs (`CommonSecurityLog`):** the same URL patterns, plus vendor threat names.
- **Hosts:**
  - `w3wp.exe` starting shells or recon tools (Defender `DeviceProcessEvents` or Windows event 4688);
  - `vbc.exe`/`csc.exe` compiling the WinSxS page;
  - ASP.NET event 1309 ("leading .."), from the Application log;
  - files written to `Temporary ASP.NET Files` or web roots.

### Defender XDR
- **Processes:** `w3wp.exe` child processes, PowerShell download cradles, and the VB compiler building the WinSxS page.
- **Files and network:** writes to web roots and `Temporary ASP.NET Files`, and outbound connections from IIS.
- **Alerts and patching:** related alerts, and the vulnerability-management view of hosts missing the update.

## Notes

- **Time range:** start hunting at 2026-12-08. Exploitation was reported from the evening of December 8 (UTC).
- **Coverage:** these are hunting queries, not tuned analytics rules. Expect to adjust process and path lists for your estate.
- **Restart after patching:** a patched server stays exploitable until IIS or the application pool restarts.
- **Fix:** install the December 2026 .NET Framework update and restart. Windows Server 2012, 2012 R2 and 2008 R2 have no fix:
  take them off the internet and migrate them.
- **What they're built from:** the public advisories and the published research and proof-of-concept write-ups. They contain
  no exploit code.

## License

MIT. See `LICENSE`.
