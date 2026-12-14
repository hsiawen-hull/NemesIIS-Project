# NemesIIS (CVE-2026-142748) hunting queries and checks

Hunting queries (Sentinel, Defender XDR, CrowdStrike Falcon, SentinelOne, FortiSIEM), on-server scripts, YARA rules, IP indicators
and an external patch check for CVE-2026-142748 ("NemesIIS"), the unauthenticated remote code execution flaw in ASP.NET on .NET Framework under
IIS. Microsoft fixed it in the December 8, 2026 .NET Framework updates.

| File | Where to run it |
|---|---|
| `microsoft/sentinel/nemesiis_hunts_sentinel.kql` | Microsoft Sentinel / Log Analytics. **One-click deploy as Hunting queries:** `microsoft/sentinel/deploy/README.md`. Which data each hunt needs, and what a hit means: `microsoft/README.md` |
| `microsoft/defender/nemesiis_hunts_defender.kql` | Microsoft Defender XDR Advanced Hunting |
| `crowdstrike-falcon/nemesiis_hunts_falcon.logscale` | CrowdStrike Falcon (LogScale / Next-Gen SIEM event search). How to run, and what a hit means: `crowdstrike-falcon/README.md` |
| `sentinelone/nemesiis_hunts_sentinelone.s1ql` | SentinelOne Singularity (Event Search, S1QL 2.0). Ported from the Falcon hunts, same numbering; not yet run in a live console. How to run, and what a hit means: `sentinelone/README.md` |
| `fortinet-fortisiem/nemesiis_hunts_fortisiem.txt` | FortiSIEM (Analytics search or rule filter; needs Sysmon or 4688 command lines for host hunts). Log sources, syntax notes and what a hit means: `fortinet-fortisiem/README.md` |
| `microsoft/defender/nemesiis_public_hashes_defender.kql` | Defender XDR: publicly reported hashes, file names and hosts, with sources |
| `windows-powershell/` | **PowerShell scripts you run on the IIS server itself**, not in a security tool. For servers without EDR, or to double-check it. Read-only. `find_app_web_compiles.ps1`: did the exploit make ASP.NET compile attacker code? `find_followon_pages.ps1`: did the attacker leave a key-dump page or web shell behind? How to run them and what to do with the results: `windows-powershell/README.md`. **Not yet tested on a live Windows host: try one server first** |
| `yara/nemesiis_followon_pages.yar` | YARA: the machine-key dump page and Behinder-style web shell found on exploited servers, plus that shell's key. Scan web roots and app folders. How to run YARA on the server: `yara/README.md` |
| `patch-check/nemesiis_patch_check.py` | Any machine with Python 3: checks from outside whether a server you own is patched (it rejects the NemesIIS request, or its error page shows a fixed build). It can confirm a patch, not prove its absence. See `patch-check/README.md` |
| `iocs/` | IP indicators with a suggested action (block or monitor). See `iocs/README.md` |

Each query in a file runs on its own.

Every folder has its own README: what's in it, what you need to run it, and what a hit means.

## Where to start

| Your situation | Start with |
|---|---|
| Is my server patched? | Check `System.Web.dll` on the host, **and** the Windows build for the related IIS fix (CVE-2026-105519, see "About the vulnerability"). From outside: `patch-check/` (it sees only the .NET fix) |
| Was my server attacked? | IIS logs in Sentinel: `microsoft/sentinel/` hunts 1 and 13. Otherwise the request hunts in `fortinet-fortisiem/` |
| Did the attack succeed? | The process and compile hunts in `microsoft/defender/`, `crowdstrike-falcon/` (Falcon), `sentinelone/` or `fortinet-fortisiem/` |
| No EDR or SIEM on the server | `windows-powershell/` scripts, then `yara/` on the web folders |
| Did the attacker leave something behind or steal keys? | `yara/`, `windows-powershell/find_followon_pages.ps1`, Sentinel hunt 15 |
| Block known attacker infrastructure | `iocs/` |

**Updated 2026-12-10 from two more exploited hosts:** attackers stole the machine key and planted web shells without starting
a single process, so the EDR process hunts stayed empty. See "Lessons from two more incidents (2026-12-10)" and the new hunts listed under each tool.

**Updated 2026-12-09 from a real exploited host.** On that host, exploitation looked like this:
1. `w3wp.exe` compiled the attacker's page: `vbc.exe` wrote `App_Web_*.vb` and an `App_Web_default.aspx.*.dll` under
   `Temporary ASP.NET Files`.
2. About two seconds later, `w3wp.exe` started `cmd /c whoami&echo RCE:&set /a <n>-1`, a scanner's proof-of-execution check.

Payloads that only set a header compile a DLL but start no process.

IIS logged the curly quote literally and the line separators as spaces, which splits the payload across W3C columns. A WAF/IPS
syslog line (Kemp LoadMaster) carried the full payload and the real source IP.

**How these were built:** we reverse-engineered the public proofs of concept by reading their request-building code. We ran
none of them. The URL patterns match the request shape every variant shares. The hunts look at request and host behaviour, not IP indicators: the attacker infrastructure seen so far rotates through
cloud VPS and proxy hosts.

**Found an error or a false positive?** Please report it to notifications@cccsecuritycenter.org.

## About the vulnerability

CVE-2026-142748 ("NemesIIS") is a critical (CVSS 9.8) remote code execution flaw in classic ASP.NET on .NET Framework under IIS.
- **The attack:** a single crafted web request, with no login, makes ASP.NET compile and run attacker code on the server. It works
  through Unicode quote and line-separator characters in the URL path. A default IIS install with ASP.NET enabled is vulnerable.
- **Affected:** Windows Server 2012 through 2025. ASP.NET Core and .NET 5+ are not affected.
- **Status:** exploited in the wild since December 8–9, 2026, and public proof-of-concept code exists.
- **Fix:** the December 8, 2026 .NET Framework update, plus a restart. Windows Server 2012, 2012 R2 and 2008 R2 get no fix: take
  them off the internet and migrate them.
- **When a site is exposed (per XBOW):** the exploit needs ASP.NET's legacy path handling. XBOW reports that this is on when
  `web.config` has no `<httpRuntime targetFramework=...>` or targets 4.6.1 or lower, even on .NET 4.8. Check that attribute on
  each site as an exposure indicator; the update is still required either way. XBOW also notes that an existing VB-compilable
  page under WinSxS supplies the page the exploit compiles, so a site with only static content can still be exposed.
- **Related: CVE-2026-105519 (per XBOW).** Microsoft released this IIS remote code execution fix out of band on December 10,
  2026, as a Windows cumulative update that needs a restart. Microsoft reports it exploited. XBOW's analysis says it repairs
  the native IIS part of the NemesIIS chain (where IIS records the query boundary after a cookieless-session rewrite) and
  calls it a patch bypass: the .NET and Windows fixes "are not interchangeable". Microsoft's advisory does not link the two
  CVEs. Install both. Microsoft lists the condition for 105519 as Forms authentication plus configuration-based access
  rules on a protected endpoint.
- **Out-of-support versions (per XBOW):** Windows and .NET versions missing from Microsoft's affected list are unconfirmed,
  not safe.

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

### Added 2026-12-10: what the attacker did inside the web server
- **Sentinel 15 / FortiSIEM 9 (IIS logs):** exploit requests whose payload reads the machine key, connection strings or app
  settings, or writes, reads or deletes files. None of this starts a process; the IIS log line is the only record.
- **Sentinel 16 (IIS logs):** a file-writing payload followed by requests for a page the site never served before (a dropped
  key-dump page or web shell).
- **Sentinel 17 / FortiSIEM 10:** the exploit tools' user agents.
- **Defender 13 / Falcon 10 / SentinelOne 10 / FortiSIEM 11:** web pages written by `w3wp.exe` in any folder, not just under `inetpub`.
- **Defender 14:** .NET code loaded into `w3wp.exe` from memory (how the web shell runs commands). Not yet confirmed on a real hit.
- **Hashes:** the two dropped pages and a download host, in the public hashes file (`[IR]`), FortiSIEM 8, Falcon 11 and SentinelOne 11.
- **Host and YARA:** `windows-powershell/find_followon_pages.ps1` and `yara/nemesiis_followon_pages.yar` find the dropped pages on disk.
- Hunts 11 (Sentinel), 10 (Defender), 8 (Falcon and SentinelOne) and 4 (FortiSIEM) find key theft only when the attacker starts a process.

### Defender XDR and Sentinel (added 2026-12-09)
- **Compile-then-shell:** a page compiled in `Temporary ASP.NET Files`, then `w3wp.exe` starting a process within 30 seconds.
- **Proof-of-execution:** the scanner's command, plus other post-exploitation markers.
- **Sentinel only:** WAF/IPS syslog lines carrying the payload, summarised by source IP.

### CrowdStrike Falcon
- **Processes:** `w3wp.exe` child processes, and proof-of-execution or post-exploitation command lines.
- **Compiles:** bursts of page compiles under `Temporary ASP.NET Files`.
- **Detections:** the Falcon detections that fired (IISLaunchCmd, Webshell, Script Written Under IIS Tree).
- **Files and network:** web shell or staging file writes, and outbound internet connections from the IIS worker.

### SentinelOne
- **Processes, compiles, files and network:** the same hunts as Falcon, in S1QL 2.0, with a Storyline ID on every row
  to pivot on.
- **Indicators:** SentinelOne behavioural indicators in the `w3wp.exe` process tree; threats and their mitigation status
  are checked on the console's Threats / Alerts pages (hunt 7).
- Not yet run in a live console: confirm the fields marked `[CHECK]` on one event first.

### FortiSIEM
- **IIS requests:** exploit request shapes in `IIS-Web-*` events (a 404 is not proof of safety; 400 = rejected by the fix).
- **Processes:** `w3wp.exe` starting shells or recon tools, proof-of-execution and marker command lines, machineKey theft,
  and the VB compiler building the attacker's page (Sysmon event 1 or Security 4688).
- **Files:** compiled payload pages in `Temporary ASP.NET Files` (Sysmon event 11).
- **FortiGate IPS and public IOCs:** IPS detections by CVE, and the publicly reported hashes and hosts.
- Event types and attribute names come from the FortiSIEM 7.5.1 Event Data Model. Check the syntax notes at the top of the
  file against your version. Every pattern was tested against real exploitation data before publishing.

### Defender XDR
- **Processes:** `w3wp.exe` child processes, PowerShell download cradles, and the VB compiler building the WinSxS page.
- **Files and network:** writes to web roots and `Temporary ASP.NET Files`, and outbound connections from IIS.
- **Alerts and patching:** related alerts, and the vulnerability-management view of hosts missing the update.

## Notes

- **Time range:** start hunting at 2026-12-08. Exploitation was reported from the evening of December 8 (UTC).
- **Coverage:** these are hunting queries, not tuned analytics rules. Expect to adjust process and path lists for your estate.
- **Restart after patching:** a patched server stays exploitable until IIS or the application pool restarts.
- **Fix:** install the December 2026 .NET Framework update **and** the December 10 Windows update for CVE-2026-105519, then
  restart (XBOW: the two fixes are not interchangeable). Windows Server 2012, 2012 R2 and 2008 R2 have no fix:
  take them off the internet and migrate them.
- **Also search the HTTP.sys error logs (per XBOW):** requests that HTTP.sys rejects before IIS sees them land in
  `%SystemRoot%\System32\LogFiles\HTTPERR\httperr*.log`, not in the W3C logs or most SIEM tables. Search them for the same
  markers the hunts use: a cookieless segment such as `/(X(`, `/.../`, `%E2%80%9C`/`%E2%80%9D` (curly quotes) and
  `%E2%80%A8` (line separator), for example
  `Select-String -Path C:\Windows\System32\LogFiles\HTTPERR\httperr*.log -Pattern '\(X\(','/\.\.\./','%E2%80%9[CD]','%E2%80%A8'`.
  How these characters appear in HTTPERR has not been confirmed on a live host: also try the decoded characters.
- **Status codes are not proof (per XBOW):** a status code or banner shows neither that the exploit ran nor that the server
  is patched, and in-process code execution may start no process. Confirm with the compile and follow-on hunts.
- **What they're built from:** the public advisories, the researchers' write-ups and the public proof-of-concept code, read but
  not run. They contain no exploit code.
- **IP indicators:** `iocs/` lists IPs seen in NemesIIS attacks and related AI-tooling infrastructure, each with a suggested
  action (block or monitor) and its basis. The infrastructure rotates, so treat the list as a supplement: the queries look
  for behaviour, which outlasts it.

## Lessons from a real incident (2026-12-09)

- **Telemetry often shows a scanner, not an intruder.** On the host these hunts were built from, the only commands were an
  automated proof-of-execution check (`whoami` plus an arithmetic echo). Even so, a scanner that can run `whoami` can run
  anything: treat the host as compromised until it's patched and checked.
- **IIS logs may not hold the attacker IP.** Behind a load balancer or WAF, every request comes from one front-end address.
  Pull the front-end's own access log. Its IPS may also log only the requests it flagged, which aren't necessarily the ones that
  worked.
- **Check that EDR blocks.** The exploitation was detected but not blocked, because the IIS detections were detect-only. Use a
  prevention policy that stops `w3wp.exe` from starting shells.
- **Rule out your own tools.** Antivirus scanning (for example Defender opening web-root files), IT-automation scripts and
  inventory agents produced most of the "suspicious" telemetry around the exploit time.
- **A 404 doesn't mean safe.** On one host every exploit probe was logged as HTTP 404, yet IIS compiled the attacker's page a
  second later: the server was vulnerable and only the payload failed. After the fix the same probes got HTTP 400. Correlate
  exploit requests with page compiles (Sentinel hunt 13, Defender hunt 11) instead of trusting the status code.
- **"No shell" doesn't mean "not hit".** Header-only payloads compile but start no process, so compile-then-shell hunts come back
  empty. Compiler processes (vbc/csc) are excluded from hunt 8 now; a real run returned nothing but compiler rows before that.
- **Rotate machine keys if the attacker went looking.** One follow-up stage searched config files for `machineKey` and read the
  ASP.NET `AutoGenKeys` registry key. A stolen key keeps working after the patch (forged ViewState), so patching is not enough
  there (Sentinel hunt 11, Defender hunt 10, Falcon and SentinelOne hunt 8).
- **Check the time zone of portal exports.** Query results exported from the Defender/Sentinel portal use the portal's display
  time zone, not UTC. Confirm it before lining them up with IIS logs, which are always UTC.
- **Clean up after patching.** Find the compiled exploit pages first: the compile hunts, or `windows-powershell/find_app_web_compiles.ps1` on
  servers without EDR. They can have any page name (`App_Web_default.aspx.*`, `App_Web_v.aspx.*` and others), not just
  `default.aspx`. Delete them from `Temporary ASP.NET Files` and recycle the application pool.
  While you're in the web roots, remove stray `.bak` copies of scripts.

## Lessons from two more incidents (2026-12-10)

- **Key theft can leave no process behind.** On one host the payload called `MachineKey.Encode` and read the connection
  strings. On another it wrote a page that reads ASP.NET's auto-generated keys straight from memory
  (`HttpRuntime.s_autogenKeys`) and prints them. Neither started a process, so the process-based key-theft hunts stayed
  empty. Use the IIS hunts (Sentinel 15, FortiSIEM 9).
- **Rotate keys in the right place.** If the site uses auto-generated keys, the stolen keys are stored per application-pool
  identity in the registry (`AutoGenKeyV4` under that identity's profile, or `HKLM\SOFTWARE\Microsoft\ASP.NET\4.0.30319.0\AutoGenKeys\<SID>`).
  Editing web.config alone does not change them. Simplest: set new explicit `validationKey`/`decryptionKey` values in
  web.config, recycle the pool, and expect existing logins to end. If web.config already had explicit keys, rotate those:
  the attacker may have read web.config too.
- **Rotate database passwords if connection strings were read.** A 200 on a payload that reads `ConnectionStrings` means the
  attacker has the password.
- **Patching does not remove a web shell.** One server got a Behinder-style shell: a blank page on GET that runs any
  AES-encrypted .NET program POSTed to it, in memory. Delete the page, then **recycle the application pool**: code already
  loaded stays in memory until then. Captured POST bodies can be decrypted with the key in the YARA file.
- **Dropped pages land in the application's own folder,** wherever that is, not only under `inetpub`. Search every site
  folder (`windows-powershell/find_followon_pages.ps1` reads them from IIS's configuration).
- **IIS does not log what was uploaded.** The attacker put the file path and content in request headers, which default IIS
  logging leaves out. The upload showed only as a large request size (`cs-bytes`), and that field is off by default too. Turn
  on `cs-bytes` and `sc-bytes` in IIS logging: they show uploads and how much each request returned.

## More information

| Source | Link |
|---|---|
| Microsoft Security Update Guide | https://msrc.microsoft.com/update-guide/vulnerability/CVE-2026-142748 |
| Huntress: exploitation of NemesIIS | https://www.huntress.com/blog/nemesiis-exploitation-iis-aspnet |
| watchTowr: exploited RCE in IIS | https://watchtowr.com/intelligence/nemesiis-microsoft-iis-remote-code-execution-cve-2026-142748/ |
| watchTowr: FAQ | https://watchtowr.com/intelligence/nemesiis-microsoft-iis-cve-2026-142748-faq/ |
| Searchlight Cyber: original advisory | https://www.slcyber.io/research/nemesiis |
| Searchlight Cyber: technical write-up | https://www.slcyber.io/research/nemesiis-writeup |
| XBOW: NemesIIS & the Vengeance of Unicode (chain analysis, CVE-2026-105519 link, `targetFramework` precondition) | https://xbow.com/labs/field-notes/nemesiis-the-vengeance-of-unicode |
| Microsoft Security Update Guide: CVE-2026-105519 | https://msrc.microsoft.com/update-guide/vulnerability/CVE-2026-105519 |
| Field Effect: mass exploitation | https://fieldeffect.com/blog/mass-exploitation-nemesiis-cve-2026-142748 |
| VulnCheck: analysis and Snort/Suricata rules | https://www.vulncheck.com/blog/cve-2026-142748-nemesiis |
| Microsoft: Azure WAF mitigation | https://techcommunity.microsoft.com/blog/azurenetworksecurityblog/addressing-cve-2026-142748-upgrade-guidance-and-azure-waf-mitigations/4580359 |
| CISA Known Exploited Vulnerabilities | https://www.cisa.gov/known-exploited-vulnerabilities-catalog |

## License

MIT. See `LICENSE`.
