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
| **PATCHED** | Probe: `400 Bad Request` (a few bytes). Control: not 400 | The fix is installed **and** active |
| **NOT PATCHED or not restarted** | Probe: ASP.NET's `Server Error in '/' Application` 404, echoing the curly quote | The update is missing, or it's installed but IIS / the app pool hasn't restarted since. Both are exploitable |
| **INCONCLUSIVE** | Control also 400, a 502/503/504, or no answer | A WAF, proxy or load balancer is in the way. Check from inside or on the host |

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
