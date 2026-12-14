# FortiSIEM hunts

**Runs in:** Fortinet FortiSIEM, Analytics search or rule filter · **Language:** FortiSIEM filter syntax

`nemesiis_hunts_fortisiem.txt` holds 11 search filters for NemesIIS (CVE-2026-142748) activity in FortiSIEM. Event types
and attribute names come from the FortiSIEM 7.5.1 Event Data Model. Every pattern was tested against real exploitation data
before publishing.

## What you need

Each hunt needs a different log source. If FortiSIEM doesn't collect that source, the hunt returns nothing, and that
doesn't mean you're safe.

| Log source | FortiSIEM event types | Hunts |
|---|---|---|
| IIS web logs from the IIS servers | `IIS-Web-*` | 1, 9, 10 |
| Sysmon event 1 (process creation), or Security 4688 **with command-line auditing on** | `Win-Sysmon-1-Create-Process`, `Win-Security-4688` | 2, 3, 4, 5 |
| Sysmon event 11 (file create) | `Win-Sysmon-11-FileCreate` | 6, 11 |
| FortiGate IPS logs | `FortiGate-ips-signature-*` | 7 |
| Any of the above that carry hashes or destination IPs | — | 8 |

## How to run them

1. Go to **Analytics > Search** and open the filter editor (or paste into a rule's SubPattern filter).
2. Copy **one** filter: the lines between two `// ---- N. ... ----` headers, without the `//` comment lines.
3. Set the time range to start at **2026-12-08 00:00 UTC**.
4. Where a hunt has a `// Group by:` line, group by those attributes. It turns thousands of rows into one line per source
   or host.

**Hunt 8 is two filters:** the hash filter, and the `destIpAddr IN (...)` line below it. Run them separately.

**If a filter won't run:**
- `(?i)` inside `REGEXP` makes matching case-insensitive. If your version rejects it, delete it.
- If your filter box needs escaped backslashes, double every `\` inside the `REGEXP` values.

## The hunts and what a hit means

| # | Looks for | A hit means | Then |
|---|---|---|---|
| 1 | Exploit request shapes in IIS logs (Unicode quote and line separator, WinSxS page, VB code in the URL) | Someone sent the exploit. **400** = rejected by the patch. **200** = the payload ran. **404 doesn't mean safe**: the code can run and still return 404 | Check hunts 5 and 6 for that host at the same time |
| 2 | `w3wp.exe` starting a shell or recon tool | Commands ran through the website | Treat the server as compromised |
| 3 | The scanner's proof command and other known exploit command lines | The exploit worked | Same as hunt 2 |
| 4 | Command lines that read the machine key | The attacker went after the key, which keeps working after the patch | Rotate the machine key on that server and any server that shares it |
| 5 | `vbc.exe` started by `w3wp.exe` (the exploit page being compiled) | Possibly an exploit. Sites written in VB also do this after a deploy | Match the times against hunt 1 |
| 6 | Compiled pages in `Temporary ASP.NET Files` | Same as hunt 5. Catches payloads that start no process | Same as hunt 5 |
| 7 | FortiGate IPS detections for this CVE | The IPS saw an attempt | Check whether it was blocked, and look for hunt 1 hits that got through |
| 8 | Publicly reported hashes and payload hosts, plus two pages and a download host from an incident we worked | A known attacker file or connection | Isolate the host. Scan its web folders with `../yara/` |
| 9 | Exploit requests whose payload reads keys, connection strings or settings, or writes files | What the attacker did inside the web server. This starts no process, so the IIS line is the only record | With a 200: rotate the machine key and the database passwords |
| 10 | Exploit tools' user agents | A known tool. Agents are easy to change, so no hit proves nothing | Same as hunt 1 |
| 11 | Web pages written by `w3wp.exe` anywhere on disk | A dropped key-dump page or web shell. Content-management apps that save pages also show here | Check the names. Scan suspect files with `../yara/` |

**Status:** hunting filters, not tuned rules. Check the syntax on your version before trusting an empty result. Report
errors or false positives to notifications@cccsecuritycenter.org.
