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

| | |
|---|---|
| CVE | CVE-2026-142748, "NemesIIS": .NET Framework remote code execution |
| Severity | Critical, CVSS 9.8 (network, no authentication, no user interaction) |
| Found by | Adam Kues (Searchlight Cyber / Assetnote); reported to Microsoft jointly with OpenAI on 2026-12-02 |
| Fixed | December 8, 2026 .NET Framework security updates (Patch Tuesday); a restart is needed |
| Affected | Classic ASP.NET on .NET Framework 3.5 and 4.6.2–4.8.1 under IIS, Windows Server 2012 through 2025. ASP.NET Core and .NET 5+ are not affected |
| No fix | Windows Server 2012, 2012 R2 and 2008 R2 are out of support and get no update |

**How it works.** ASP.NET compiles pages on the fly. When it does, it writes the page's file path into the generated source code
as a line directive, and it does not escape that path.
- **The injection.** Windows file names can't contain an ordinary double quote or a line break. They can contain Unicode
  "curly" quotes and the Unicode line separator. The Visual Basic compiler treats both as a real quote and a real line end.
- **The result.** A request path containing those characters closes the directive early, and the rest of the path is compiled
  and run as code inside the IIS worker process.
- **Reaching the compiler.** Two older path-handling quirks let the path get that far: the "legacy" path normalisation, and the
  cookieless-session URL rewriting. A stock page that ships with .NET Framework gives the attacker a target, so a default IIS
  install with ASP.NET enabled is exploitable even with no custom site.

**Impact.**
- **Privileges:** code runs with the web application's permissions, usually the IIS application pool identity. Researchers reported
  SYSTEM on Exchange Server and Network Service on WSUS.
- **Products built on ASP.NET:** these inherit the flaw, including Exchange, SharePoint (needs an account with edit rights), WSUS,
  Remote Desktop Web Access and Citrix StoreFront.

**Exploitation status (2026-12-09).**
- **Seen in the wild:** exploitation was reported within hours of disclosure. Huntress has seen 400+ servers hit across about 200
  organisations, with post-exploitation so far mostly recon commands. watchTowr, Field Effect and Blackpoint report it too.
- **Public code:** a public proof of concept exists, plus many copies on GitHub. Some fake "PoC" repositories are reported to carry
  malware. Don't run them.
- **Official status:** not yet in CISA KEV, and Microsoft's advisory still says "Exploited: No".

**What to do.**
- **Patch:** install the December .NET Framework update, then restart. A patched server stays exploitable until IIS or the
  application pool restarts.
- **Old servers with no fix (2012, 2012 R2, 2008 R2):** take them off the internet and migrate them.
- **If you can't patch yet:** put a blocking WAF/IPS rule in front, or limit access to internal/VPN.
- **After patching:** hunt for compromise from 2026-12-08 with these queries.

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
