# NemesIIS (CVE-2026-142748) hunting queries

KQL hunts for CVE-2026-142748 ("NemesIIS"), the unauthenticated remote code execution flaw in ASP.NET on .NET Framework under
IIS. Microsoft fixed it in the December 8, 2026 .NET Framework updates.

| File | Where to run it |
|---|---|
| `kql/nemesiis_hunts_sentinel.kql` | Microsoft Sentinel / Log Analytics |
| `kql/nemesiis_hunts_defender.kql` | Microsoft Defender XDR Advanced Hunting |

Each query in a file runs on its own.

**How these were built:** we reverse-engineered the public proofs of concept by reading their request-building code. We ran
none of them. The URL patterns match the request shape every variant shares. As of 2026-12-09 there are **no known attacker IP
clusters** for this activity, so these hunts look at request and host behaviour, not IP indicators.

**Found an error or a false positive?** Please report it to notifications@cccsecuritycenter.org.

## About the vulnerability

CVE-2026-142748 ("NemesIIS") is a critical (CVSS 9.8) remote code execution flaw in classic ASP.NET on .NET Framework under IIS.
- **The attack:** a single crafted web request, with no login, makes ASP.NET compile and run attacker code on the server. It works
  through Unicode quote and line-separator characters in the URL path. A default IIS install with ASP.NET enabled is vulnerable.
- **Affected:** Windows Server 2012 through 2025. ASP.NET Core and .NET 5+ are not affected.
- **Status:** exploited in the wild since December 8–9, 2026, and public proof-of-concept code exists.
- **Fix:** the December 8, 2026 .NET Framework update, plus a restart. Windows Server 2012, 2012 R2 and 2008 R2 get no fix: take
  them off the internet and migrate them.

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
- **What they're built from:** the public advisories, the researchers' write-ups and the public proof-of-concept code, read but
  not run. They contain no exploit code.
- **IP indicators:** there are no known attacker IP clusters yet. Check the links below for updates.

## More information

| Source | Link |
|---|---|
| Microsoft Security Update Guide | https://msrc.microsoft.com/update-guide/vulnerability/CVE-2026-142748 |
| Huntress: exploitation of NemesIIS | https://www.huntress.com/blog/nemesiis-exploitation-iis-aspnet |
| watchTowr: exploited RCE in IIS | https://watchtowr.com/intelligence/nemesiis-microsoft-iis-remote-code-execution-cve-2026-142748/ |
| watchTowr: FAQ | https://watchtowr.com/intelligence/nemesiis-microsoft-iis-cve-2026-142748-faq/ |
| Searchlight Cyber: original advisory | https://www.slcyber.io/research/nemesiis |
| Searchlight Cyber: technical write-up | https://www.slcyber.io/research/nemesiis-writeup |
| Field Effect: mass exploitation | https://fieldeffect.com/blog/mass-exploitation-nemesiis-cve-2026-142748 |
| VulnCheck: analysis and Snort/Suricata rules | https://www.vulncheck.com/blog/cve-2026-142748-nemesiis |
| Microsoft: Azure WAF mitigation | https://techcommunity.microsoft.com/blog/azurenetworksecurityblog/addressing-cve-2026-142748-upgrade-guidance-and-azure-waf-mitigations/4580359 |
| CISA Known Exploited Vulnerabilities | https://www.cisa.gov/known-exploited-vulnerabilities-catalog |

## License

MIT. See `LICENSE`.
