# Checking a server's NemesIIS patch status from outside

Version banners can't tell you whether the December 2026 .NET Framework fix is active. IIS 10.0 with ASP.NET looks the
same before and after. The fix does change one visible thing: **it rejects the NemesIIS request shape with HTTP 400**
before ASP.NET sees it. An unpatched server lets the request through, and ASP.NET answers with its own error page.

`nemesiis_patch_check.py` uses that difference. **Only run it against servers you own or are authorized to test.**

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
| **NOT PATCHED or not restarted** | Probe: ASP.NET's `Server Error in '/' Application` 404, echoing the curly quote | The update is missing, or it's installed but IIS / the app pool hasn't restarted since. Both are exploitable |
| **INCONCLUSIVE** | Control also 400, a 400 that isn't IIS's short one, a 502/503/504, any other answer without the ASP.NET error page, or no answer | A WAF, proxy or load balancer is in the way. Check from inside or on the host |

Some INCONCLUSIVE patterns are worth telling apart:

| What you see | Likely cause |
|---|---|
| A 400 with a WAF or load-balancer block page (vendor branding, a support ID, a large body) | A front end blocked the request. The patch state is unknown, so this is **not** PATCHED |
| Baseline and control answer, but the probe gets **no reply** | A WAF/IPS signature dropped that one request. Trying from another source address usually gives the same result |
| A redirect (e.g. 302 to https) on all three requests | The request never reached ASP.NET. Test the URL it redirects to |
| No answer to anything | Your source is filtered, an IPS shunned it after an earlier request, or the server is offline. Retry from a second network before calling it offline, and check whether other servers in the same range still answer |

Results can change while you test: a server that is being patched may return 404, then 400 a few minutes later.
Record the time of each check.

We validated it on 2026-12-09 against a server known to be patched (200 / 404 / **400**) and against unpatched servers
(200 / 404 / **404**, ASP.NET error page).

## Before you run it

- **Tell your SOC.** The probe matches the NemesIIS WAF/IPS signatures and the compile hunts in this repository. It will alert.
- **Expect a small change on unpatched servers.** ASP.NET may compile a harmless page from the probe. Delete the `App_Web_*`
  files created at the probe time under `%WINDIR%\Microsoft.NET\Framework64\v4.0.30319\Temporary ASP.NET Files\`, then recycle
  the app pool. `host/find_app_web_compiles.ps1` lists them.
- **Test each name that matters.** A verdict covers the one URL (name, port and address) you tested. Behind a load balancer,
  pin each back end with `--ip`.
- **The owner-side check is still the proof.** Confirm the December KB is installed and that every `w3wp.exe` started after it.
  A patched server that hasn't restarted is still vulnerable.

## Usage

```
python3 nemesiis_patch_check.py https://app.example.edu/
python3 nemesiis_patch_check.py https://app.example.edu/ --ip 203.0.113.10      # test one back end behind a VIP
python3 nemesiis_patch_check.py --file targets.txt --out results.csv            # one URL per line, optional ",ip"
```

Python 3.8+, standard library only. It runs on Windows too. The default gap between requests is 5 s (`--delay`). TLS
certificates are not verified, because the check is about the HTTP answer, not the certificate.

## If a server comes back NOT PATCHED

1. Install the December 8, 2026 .NET Framework update for that OS and .NET version, then restart.
2. Rerun the check. It should now say PATCHED.
3. Hunt for earlier exploitation, starting 2026-12-08. Run the request→compile and compile-then-shell hunts in `kql/`,
   `logscale/` and `fortisiem/`, or `host/find_app_web_compiles.ps1` on the server itself.

## If the owner says it's patched but the check says NOT PATCHED

Don't assume either side is wrong. These questions settle it:

1. **Did the probe compile a page?** Look for an `App_Web_*` file created at the probe's time (to the second) on that
   server (`host/find_app_web_compiles.ps1 -Since <probe date>`). A compile at that moment means the request reached
   ASP.NET's compiler, so the server was still vulnerable then.
2. **When was the December KB installed, and when did each `w3wp.exe` start?** A worker process older than the
   install is still running the old code. Recycle the app pool or restart, then rerun the check.
3. **Is it the same server?** Behind a load balancer, the probe may have landed on a different back end from the one
   that was patched. Pin each back end with `--ip`.

If none of those explains it (KB installed, workers restarted, no compile at the probe time), please open an issue:
it would mean the 404 isn't a reliable signal on that configuration.
