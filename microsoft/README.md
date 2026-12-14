# Microsoft Sentinel and Defender XDR hunts (KQL)

**Runs in:** Microsoft Sentinel (`sentinel/`) and Microsoft Defender XDR (`defender/`) · **Language:** KQL

Three query files for NemesIIS (CVE-2026-142748). Each file holds several queries, and each query runs on its own.

| File | Run it in | Use it to |
|---|---|---|
| [`sentinel/nemesiis_hunts_sentinel.kql`](sentinel/nemesiis_hunts_sentinel.kql) | Microsoft Sentinel / Log Analytics (**Logs**) | Find exploit **requests** in IIS, firewall and WAF logs, then what happened on the host. The only file that sees requests |
| [`defender/nemesiis_hunts_defender.kql`](defender/nemesiis_hunts_defender.kql) | Defender XDR **Hunting > Advanced hunting** | Find what happened **on the host** after exploitation: processes, compiles, dropped files, connections, alerts, patch status |
| [`defender/nemesiis_public_hashes_defender.kql`](defender/nemesiis_public_hashes_defender.kql) | Defender XDR Advanced hunting (for Sentinel, change `Timestamp` to `TimeGenerated`) | Check for publicly reported attacker files, file names and download hosts, each with its source |

**Which first?** If you collect IIS logs in Sentinel, start with Sentinel hunts 1 and 13: they tell you whether anyone
sent the exploit and whether it reached the compiler. With only Defender, start with Defender hunts 8, 11 and 13.

## How to run them

1. Copy **one** query: the lines from one `// ---- N. ... ----` header to the next. Pasting the whole file won't run.
2. Paste it into the query window and run it. The start time (2026-12-08) is already in each query, so set the time picker
   to cover it (Defender keeps 30 days of Advanced hunting data).
3. Queries 12 (Defender) and 14 (Sentinel) have placeholders: fill in the `App_Web_*.dll` hashes and names that your
   compile hunts found before you run them.

## What data each query needs

An empty result only means something if the data source is connected.

| Data | Table | Sentinel hunts | Defender hunts |
|---|---|---|---|
| IIS W3C logs (Azure Monitor agent or a data collection rule) | `W3CIISLog` | 1, 13, 15, 16, 17 | — |
| Firewall / WAF / proxy logs over CEF (Palo Alto, Fortinet, FortiADC…) | `CommonSecurityLog` | 3, 17 | — |
| WAF/IPS syslog that carries the request (e.g. Kemp LoadMaster) | `Syslog` | 10 | — |
| Defender for Endpoint on the IIS servers (in Sentinel: the Defender XDR connector) | `Device*` | 4, 5, 7, 8, 9, 11, 12, 13, 14 | all |
| Windows Security event 4688 with command lines (no Defender for Endpoint) | `SecurityEvent` | 4b | — |
| Windows Application log (ASP.NET event 1309) | `Event` | 6 | — |
| Defender Vulnerability Management | `DeviceTvmSoftwareVulnerabilities` | — | 7 |

Sentinel hunt 2 is commented out. Hunt 1's `RanCode` column and hunt 13 cover the same question more reliably. Remove the
`// ` prefixes if you still want to run it.

## What a hit means

| Sentinel | Defender | Finds | A hit means | Then |
|---|---|---|---|---|
| 1, 3, 10 | — | The exploit request shape in IIS, firewall or WAF logs | Someone sent the exploit. `Rejected` (400) = the patch blocked it. `RanCode` (200) = the payload ran. **A 404 doesn't mean safe** | Run hunt 13 for that server |
| 12, 13 | 11 | An exploit request followed by a compile (13), or a compile with no shell after it (12, 11) | The request reached the vulnerable code, whatever the status code. The server was vulnerable at that time | Patch and restart if not done. Then run the hunts below for that server |
| 4, 4b, 8, 9 | 1, 2, 8, 9 | `w3wp.exe` starting shells, download cradles, or the scanner's proof command | Commands ran through the website | Treat the server as compromised |
| 5, 6 | 3 | The compiler building the exploit page; ASP.NET's "leading .." error | Exploit attempts reaching ASP.NET | Match the times against the request hunts |
| 15 | — | Payloads that read the machine key, connection strings or settings, or write files | What the attacker did inside the web server. No process starts, so EDR hunts miss it | With a 200: rotate the machine key and database passwords |
| 16 | 13 | A file-writing payload, then requests for a page never served before; pages written by `w3wp.exe` | A dropped key-dump page or web shell | Scan the folder with `../yara/`, or run `../windows-powershell/find_followon_pages.ps1` |
| 7 | 4 | Files written to web roots or `Temporary ASP.NET Files` | Payloads, web shells, or normal deploys | Check names and times against your change records |
| 11 | 10 | Command lines that read the machine key | Key theft. A stolen key keeps working after the patch | Rotate the machine key on that server and any server that shares it |
| — | 14 | .NET code loaded into `w3wp.exe` from memory | Possibly a web shell running commands. Some apps do this normally. **Not yet confirmed on a real hit** | Compare with that server's normal activity |
| — | 5 | Internet connections from `w3wp.exe` or its shells | A payload download or reverse shell | Block the address. Check `../iocs/` |
| — | 6 | Defender alerts on IIS servers since 12-08 | Defender saw something | Open the alert |
| — | 7 | IIS servers missing the December .NET update | Unpatched, by Defender's inventory | Patch and restart. Confirm with `../patch-check/` |
| 14 | 12 | Your own payload hashes (fill in) | Where else the payload appears, and whether cleanup removed it | Delete leftovers, recycle the app pool |
| 17 | — | Exploit tools' user agents | A known tool. Agents are easy to change, so no hit proves nothing | Look at everything else that client sent |

**Timestamps:** IIS logs are in UTC. Results you export from the Defender or Sentinel portal use the portal's display time
zone. Check it before you line the two up.

**Status:** hunting queries, not tuned analytics rules. Expect to adjust process and path lists for your servers. Report
errors or false positives to notifications@cccsecuritycenter.org.
