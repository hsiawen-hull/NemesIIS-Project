# CrowdStrike Falcon hunts (LogScale / Next-Gen SIEM)

**Runs in:** CrowdStrike Falcon, Next-Gen SIEM / LogScale event search · **Language:** LogScale (CQL)

`nemesiis_hunts_falcon.logscale` holds 11 separate event-search queries for NemesIIS (CVE-2026-142748) activity in
Falcon telemetry. They were built from what a real exploited IIS server looked like in Falcon, then widened after two more
incidents.

## What you need

- Falcon Insight (EDR) on your IIS servers, and access to **Next-Gen SIEM > Log management > Advanced event search** (or
  **Investigate > Event search** on older consoles).
- Your role must be able to search the `ProcessRollup2`, file-write, `NetworkConnectIP4` and detection events. If a query
  errors on an event name (for example `WebScriptFileWritten`), your tenant doesn't collect it: drop that name from the
  regex and run the rest.

## How to run them

1. Open the file and copy **one** query: everything between two `// ---- N. ... ----` headers. Pasting the whole file
   will not run.
2. Paste it into event search.
3. Set the time range to start at **2026-12-08** (exploitation began that evening, UTC) and end now.
4. Run it. Results are shown as a table, or as counts for hunts 3 and 7.

Hunt 9 has placeholders: replace `<sha256-1>|<sha256-2>` with the SHA-256s of the `App_Web_*.dll` files hunt 3 found
before you run it.

## The hunts and what a hit means

| # | Looks for | A hit means | Then |
|---|---|---|---|
| 1 | `w3wp.exe` starting cmd, PowerShell, whoami or another admin tool | Someone ran commands through the website | Treat the server as compromised. Check hunts 2, 5, 6 and 8 for the same host |
| 2 | The scanner's proof command (`whoami&echo RCE:&set /a`) and other known exploit command lines | The exploit worked and ran a command | Same as hunt 1 |
| 3 | Bursts of pages compiled under `Temporary ASP.NET Files` | Possibly exploit requests (each one compiles a page). Also normal after a deploy or app-pool restart | Compare the times with exploit requests in IIS or WAF logs, and with your change records |
| 4 | Falcon detections that fire on IIS exploitation | Falcon saw it | Open the detection. Check hunt 7 to see whether it was blocked |
| 5 | Web pages, configs or DLLs written under `inetpub`/`wwwroot`, and the exploit's temp files | A possible web shell or staged payload | Inspect the file. Scan it with `../yara/` |
| 6 | Internet connections from `w3wp.exe` or shells it started | A payload download or reverse shell | Block the address. Check `../iocs/` |
| 7 | Exploitation detections that were **not blocked** (detect-only) | Your prevention policy let the exploit run | Switch the IIS servers to a prevention policy |
| 8 | Command lines that read the machine key | The attacker went after the key. A stolen key keeps working after the patch | Rotate the machine key on that server and any server that shares it |
| 9 | Your own payload DLL hashes (fill in) | Where else the compiled payload appears, and whether cleanup removed it | Delete leftovers, then recycle the app pool |
| 10 | Web pages written by `w3wp.exe` anywhere on disk | A dropped key-dump page or web shell. Content-management apps that save pages also show here | Check the names. Scan suspect files with `../yara/` |
| 11 | Hashes of two attacker pages and a download host from an incident we worked | A known attacker file or download | Same as hunt 10, plus rotate keys and passwords |

## What these hunts can't see

- **Exploits that start no process.** Some payloads only set a header, or read the machine key inside `w3wp.exe`. Those
  leave no process for hunts 1, 2 and 8 to find. Hunt 3 (compiles) and your IIS logs are the only record: use Sentinel
  hunt 15 or FortiSIEM hunt 9 on the IIS logs.
- **What the attacker sent.** Falcon doesn't record HTTP requests. Line the results up with IIS or WAF logs, which are in UTC.

**Status:** hunting queries, not tuned detections. Expect to adjust the process and path lists for your servers. Report
errors or false positives to notifications@cccsecuritycenter.org.
