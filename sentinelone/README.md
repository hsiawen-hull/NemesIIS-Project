# SentinelOne hunts (Event Search, S1QL 2.0)

**Runs in:** SentinelOne Singularity, Event Search · **Language:** S1QL 2.0 / PowerQuery

`nemesiis_hunts_sentinelone.s1ql` holds 12 separate Event Search queries for NemesIIS (CVE-2026-142748) activity in
SentinelOne Singularity telemetry, plus one console check (hunt 7). They are ported from the Falcon hunts in
`../crowdstrike-falcon/`, which were built from a real exploited IIS server. Hunt numbers match the Falcon file.

**Not yet run in a SentinelOne console.** Lines marked `[CHECK]` use a field or event type to confirm on one event first.
SentinelOne does not error on a mistyped field; it silently matches nothing. Before trusting an empty result, run hunt 1
without the `tgt.process.name` line on one IIS server and check that `w3wp.exe` process events come back.

## What you need

- The SentinelOne agent on your IIS servers, with Deep Visibility (Singularity Data Lake) data. Event Search covers the
  data you retain: make sure it reaches back to 2026-12-08.
- Access to **Event Search** in the console, set to the **S1QL 2.0** query language.

## How to run them

1. Open the file and copy **one** query: everything from one `// ---- ... ----` header to the next. Every header starts a
   new query (hunt 3 and hunt 3b are two separate queries); hunt 7 is a console check with no query. Pasting the whole
   file will not run. Queries that list rows stop at 1,000: if you hit that, narrow the time range or the servers.
2. Paste it into Event Search (S1QL 2.0).
3. Set the time range to start at **2026-12-08** (exploitation began that evening, UTC) and end now.
4. Run it. Hunt 3 returns counts per server and minute; hunt 3b lists every compile.

Hunt 4b takes the Storyline IDs from hunts 1, 2, 4 and 10. Hunt 9 has placeholders: replace `<sha256-1>`, `<sha256-2>` with the SHA-256s of the `App_Web_*.dll` files hunt 3b found
(if SentinelOne left the hash empty, hash the file on disk).

Event-level hunts show `src.process.storyline.id` (hunt 3 is a count, and some events may have no Storyline). To see
everything that process tree did, search for that Storyline ID.

Every hit is a **lead**, not proof: legitimate admin tools, deploys and content-management apps can match. Corroborate with
IIS or WAF logs, the Storyline and your change records before you contain a server, block an address or rotate keys.

## The hunts and what a hit means

| # | Looks for | A hit means | Then |
|---|---|---|---|
| 1 | `w3wp.exe` starting cmd, PowerShell, whoami or another admin tool | Likely someone ran commands through the website, unless a known app or admin task starts these | Open the Storyline. If nothing legitimate explains it, treat the server as compromised. Check hunts 2, 5, 6 and 8 for the same host |
| 2 | The scanner's proof command (`whoami&echo RCE:&set /a`) and other known exploit command lines | The proof-command and NemesIIS marker patterns strongly suggest the exploit ran a command. The generic `ConPtyShell` and `tohelp.aspx` patterns are leads that can appear elsewhere | Check the parent (`w3wp.exe`?), the Storyline and the IIS logs, then handle as hunt 1 |
| 3 | Bursts of compile file events under `Temporary ASP.NET Files` (2+ per server per minute; one compile can log more than one event); 3b lists them | Possibly exploit requests (each one compiles a page). Also normal after a deploy or app-pool restart | Compare the times with exploit requests in IIS or WAF logs, and with your change records |
| 4 | SentinelOne behavioural indicators raised by `w3wp.exe` or its direct children (not the same as Falcon's named detections; deeper descendants are missed) | SentinelOne saw suspicious behaviour from the website's process | Open the Storyline. Check hunt 7 to see whether it was blocked |
| 4b | Every indicator in the Storylines you found (fill in the IDs) | What the whole process tree did, including deeper descendants | Same as hunt 4 |
| 5 | Web pages, configs or DLLs written under `inetpub`/`wwwroot`, and the exploit's temp files | A possible web shell or staged payload | Inspect the file. Scan it with `../yara/` |
| 6 | Internet connections (IPv4 and IPv6) from `w3wp.exe` or shells | Possibly a payload download or reverse shell; some web apps call internet services legitimately | Check the address against `../iocs/` and the Storyline; block it if it is not a known service |
| 7 | (Console check) Threats or alerts on your IIS servers since 2026-12-08, and their mitigation status | If the IIS servers' policy is in Detect mode, threats were reported but nothing was stopped | Decide with your team whether the IIS servers move to Protect mode; test it on one server first |
| 8 | Command lines that mention the machine key | If the command came from the `w3wp.exe` tree, the attacker likely went after the key. A stolen key keeps working after the patch. Admin scripts can also match | Check the parent and the Storyline. If it came through the website, rotate the machine key on that server and any server that shares it |
| 9 | Your own payload DLL hashes (fill in), as file writes and DLL loads | Where else the compiled payload was seen. It does not show whether the file is still on disk | Check the disk (`../windows-powershell/find_app_web_compiles.ps1`), delete leftovers, then recycle the app pool |
| 10 | Web pages written by `w3wp.exe` anywhere on disk | A dropped key-dump page or web shell. Content-management apps that save pages also show here | Check the names. Scan suspect files with `../yara/` |
| 11 | Hashes of two attacker pages and a download host from an incident we worked | A hash match is a known attacker file. A connection to the address alone is a lead (addresses change hands) | For a hash match, handle it as hunt 10 and rotate keys and passwords. For an address-only match, check the Storyline for a download first |

## What these hunts can't see

- **Exploits that start no process.** Some payloads only set a header, or read the machine key inside `w3wp.exe`. Those
  leave no process for hunts 1, 2 and 8 to find. Hunt 3 (compiles) and your IIS logs are the only record: use Sentinel
  hunt 15 or FortiSIEM hunt 9 on the IIS logs.
- **What the attacker sent.** SentinelOne doesn't record HTTP requests. Line the results up with IIS or WAF logs, which are
  in UTC.
- **File hashes.** SentinelOne may not hash every file write, so hunts 9 and 11 can miss a file it saw. Also paste the hash
  into the console's global search.

**Status:** hunting queries, not tuned detections, and not yet run in a live console. Expect to adjust the process and
path lists for your servers. Report errors or false positives to notifications@cccsecuritycenter.org.
