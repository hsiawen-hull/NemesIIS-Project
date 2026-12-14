# Checking a server's NemesIIS patch status from outside

**Runs on:** any machine with Python 3, against servers you own · **Language:** Python

Version banners can't tell you whether the December 2026 .NET Framework fix is active. IIS 10.0 with ASP.NET looks the
same before and after. On sites that use the legacy path handling the exploit needs, the fix changes one visible thing:
**the server rejects the NemesIIS request shape with HTTP 400.** Where ASP.NET shows its detailed error page, the page's
footer also names the running `System.Web` build, which can be compared with the fixed builds.

`nemesiis_patch_check.py` uses those two signals. **It can confirm that a server is patched. It cannot prove that a
server is unpatched:** a patched server answers ASP.NET's ordinary 404 too when the site doesn't use that path handling.
For everything else, check on the host. **Only run it against servers you own or are authorized to test.**

**PATCHED means the .NET fix only.** [XBOW's analysis](https://xbow.com/labs/field-notes/nemesiis-the-vengeance-of-unicode) reports that CVE-2026-105519 (Microsoft's December 10, 2026
out-of-band Windows update) repairs the IIS part of the same chain, and that the two fixes are not interchangeable. This
check can't see the Windows fix. Confirm the Windows build and restart time on the host as well.

## What it sends (three GETs per server)

| Request | Path | Purpose |
|---|---|---|
| Baseline | `/` | Is the server answering? |
| Control | `/docs/%E2%80%9Cquoted%E2%80%9D-title.aspx` | Curly quotes but no line separator. This is harmless, so a 400 here means a WAF or proxy rejects the characters themselves, and the result is inconclusive |
| Probe | `/AAAA%E2%80%9C,1)%E2%80%A8'patchcheck%E2%80%A8'/..%20/v.aspx` | The NemesIIS request shape with a VB **comment** as the injected line. No payload: nothing runs |

## Reading the result

| Verdict | What you see | Meaning |
|---|---|---|
| **PATCHED** | Probe: `400` with IIS's own short `Bad Request` body (11–50 bytes seen; the `Server` header may be customised). Control: not 400 | The fix is installed **and** active |
| **PATCHED** (from the build) | An ASP.NET error page whose footer shows `ASP.NET Version:` at or above the fixed build for its line | The running worker has loaded the fixed `System.Web` |
| **NOT PATCHED** | An ASP.NET error page whose footer shows a build **below** the fixed one: 4.7.x below 4.7.4152, 4.8 below 4.8.4813, 4.8.1 below 4.8.9366 (4.8.10011 on Windows 11 26H2) | The running worker has the old code: update missing, or installed but not restarted |
| **INDETERMINATE** | Anything else that reached the server, **including ASP.NET's own 404** (`Server Error in '/' Application`) with no version in it | Not proof either way. Check `System.Web.dll` on the host |
| **INCONCLUSIVE** | Control also 400, a 400 that isn't IIS's short one, a 502/503/504, or no answer | A WAF, proxy or load balancer is in the way. Check from inside or on the host |

**Why a 404 proves nothing.** On 2026-12-10 a server answered our probe with ASP.NET's 404, and the same page's footer
showed `ASP.NET Version:4.8.4813.0`, the fixed build for .NET 4.8. A first version of this tool called that NOT
PATCHED. The fixed-build table comes from public write-ups of Microsoft's file lists; .NET 3.5 (`2.0.50727.x`) fixed
builds differ by OS, so the script doesn't judge them. Check MSRC for your OS.

Some INCONCLUSIVE patterns are worth telling apart:

| What you see | Likely cause |
|---|---|
| A 400 with a WAF or load-balancer block page (vendor branding, a support ID, a large body) | A front end blocked the request. The patch state is unknown, so this is **not** PATCHED |
| Baseline and control answer, but the probe gets **no reply** | A WAF/IPS signature dropped that one request. Trying from another source address usually gives the same result |
| A redirect (e.g. 302 to https) on all three requests | The request never reached ASP.NET. Test the URL it redirects to |
| No answer to anything | Your source is filtered, an IPS shunned it after an earlier request, or the server is offline. Retry from a second network before calling it offline, and check whether other servers in the same range still answer |

Results can change while you test: a server that is being patched may return 404, then 400 a few minutes later.
Record the time of each check.

We validated the 400 on 2026-12-09 against a server known to be patched (200 / 404 / **400**). A public PoC's lab
reports the same 11-byte `Bad Request` from build 4.8.4813.0. We have no lab confirmation that unpatched servers always
answer 404, and one patched server did, so the 404 is reported as INDETERMINATE. XBOW reaches the same view: status
codes and banners alone prove neither execution nor patch state.

## Before you run it

- **Tell your SOC.** The probe matches the NemesIIS WAF/IPS signatures and the compile hunts in this repository. It will alert.
- **Expect a small change on unpatched servers.** ASP.NET may compile a harmless page from the probe. Delete the `App_Web_*`
  files created at the probe time under `%WINDIR%\Microsoft.NET\Framework64\v4.0.30319\Temporary ASP.NET Files\`, then recycle
  the app pool. `windows-powershell/find_app_web_compiles.ps1` lists them.
- **Test each name that matters.** A verdict covers the one URL (name, port and address) you tested. Behind a load balancer,
  pin each back end with `--ip`.
- **The owner-side check is the proof.** Confirm every `System.Web.dll` is at or above the fixed build (Framework and
  Framework64, v2.0.50727 and v4.0.30319 folders) and that every `w3wp.exe` started after the update. A patched server
  that hasn't restarted is still vulnerable.

## Usage

```
python3 nemesiis_patch_check.py https://app.example.edu/
python3 nemesiis_patch_check.py https://app.example.edu/ --ip 203.0.113.10      # test one back end behind a VIP
python3 nemesiis_patch_check.py --file targets.txt --out results.csv            # one URL per line, optional ",ip"
```

Python 3.8+, standard library only. It runs on Windows too. The default gap between requests is 5 s (`--delay`). TLS
certificates are not verified, because the check is about the HTTP answer, not the certificate.

## If a server comes back NOT PATCHED or INDETERMINATE

1. On the host, compare `System.Web.dll` with the fixed build. If it's older, install the December 8, 2026 .NET
   Framework update for that OS and .NET version. Also install the December 10 Windows update for CVE-2026-105519 (see
   above). Then restart.
2. Rerun the check. A server that answered 400 or showed its build should now say PATCHED. One that answers an ordinary
   404 will stay INDETERMINATE: rely on the host check.
3. Hunt for earlier exploitation, starting 2026-12-08. Run the request→compile and compile-then-shell hunts in `microsoft/`,
   `crowdstrike-falcon/`, `sentinelone/` and `fortinet-fortisiem/`, or `windows-powershell/find_app_web_compiles.ps1` on the server itself.

## If the owner says it's patched but the check disagrees

An INDETERMINATE result doesn't disagree: a patched server can give it. For a NOT PATCHED result (an old build in the
error page), these questions settle it:

1. **Did the probe compile a page?** Look for an `App_Web_*` file created at the probe's time (to the second) on that
   server (`windows-powershell/find_app_web_compiles.ps1 -Since <probe date>`). A compile at that moment means the request reached
   ASP.NET's compiler, so the server was still vulnerable then.
2. **When was the December KB installed, and when did each `w3wp.exe` start?** A worker process older than the
   install is still running the old code. Recycle the app pool or restart, then rerun the check.
3. **Is it the same server?** Behind a load balancer, the probe may have landed on a different back end from the one
   that was patched. Pin each back end with `--ip`.

If none of those explains it (fixed build on disk, workers restarted, no compile at the probe time), please open an
issue.
