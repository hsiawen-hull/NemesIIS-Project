#!/usr/bin/env python3
"""NemesIIS (CVE-2026-142748) remote patch check for servers YOU own or are authorized to test.

Sends three GETs per target:
  1. baseline   GET /
  2. control    GET /docs/<curly quotes>-title.aspx   (benign: curly quotes, no line separator)
  3. probe      GET /AAAA<curly quote>,1)<U+2028>'patchcheck<U+2028>'/..%20/v.aspx
                the NemesIIS request shape with a VB *comment* as the injected line: no payload, nothing runs.

Reading the result (this check can CONFIRM a patch; it cannot prove a server is unpatched):
  PATCHED        probe -> IIS's short 400 "Bad Request" and control is not 400, or an ASP.NET error page whose
                 footer shows a fixed System.Web build (running process has the fix)
  NOT PATCHED    an ASP.NET error page whose footer shows a build BELOW the fixed one for its line
  INDETERMINATE  anything else, including ASP.NET's own 404 "Server Error in '/' Application" with no version
                 footer: a patched server gives that too when the site doesn't use the legacy path handling the
                 exploit needs. Check on the host: System.Web.dll version and w3wp start time.
  INCONCLUSIVE   control also 400 (a WAF/proxy rejects the characters), a WAF page, 5xx, or no answer

Side effects on an unpatched server: ASP.NET may compile a harmless page from the probe. Delete App_Web_* files created
at the probe time under "Temporary ASP.NET Files" and recycle the app pool. Your own WAF/IPS NemesIIS rules and EDR
compile hunts will likely alert on the probe: tell your SOC first.

Usage:
  python3 nemesiis_patch_check.py https://app.example.edu/ [https://host2/ ...] [--ip 203.0.113.10] [--out results.csv]
  python3 nemesiis_patch_check.py --file targets.txt         (one base URL per line; optional ",ip" to pin an address)
"""
import argparse, csv, datetime, http.client, re, socket, ssl, sys, time
from urllib.parse import urlsplit

REQUESTS = [
    ("baseline", "/"),
    ("control", "/docs/%E2%80%9Cquoted%E2%80%9D-title.aspx"),
    ("probe", "/AAAA%E2%80%9C,1)%E2%80%A8'patchcheck%E2%80%A8'/..%20/v.aspx"),
]
UA = "nemesiis-patch-check/1.0"


def fetch(url, ip, path, timeout):
    u = urlsplit(url)
    port = u.port or (443 if u.scheme == "https" else 80)
    addr = ip or u.hostname
    if u.scheme == "https":
        ctx = ssl.create_default_context(); ctx.check_hostname = False; ctx.verify_mode = ssl.CERT_NONE

        class Pinned(http.client.HTTPSConnection):
            def connect(self):  # TCP to the pinned address, TLS SNI = the URL's name
                self.sock = ctx.wrap_socket(socket.create_connection((addr, port), timeout),
                                            server_hostname=u.hostname)
        conn = Pinned(u.hostname, port, timeout=timeout, context=ctx)
    else:
        conn = http.client.HTTPConnection(addr, port, timeout=timeout)
    try:
        conn.putrequest("GET", path, skip_host=True, skip_accept_encoding=True)  # path is sent exactly as written
        conn.putheader("Host", u.hostname if port in (80, 443) else f"{u.hostname}:{port}")
        conn.putheader("User-Agent", UA)
        conn.endheaders()
        r = conn.getresponse()
        body = r.read(20000)
        return r.status, r.getheader("Server", ""), body
    except Exception as e:
        return None, "", str(e).encode()
    finally:
        conn.close()


# Fixed System.Web.dll builds from the 2026-12-08 .NET Framework updates (Microsoft file lists, as collected by
# public write-ups; check MSRC for your OS). 2.0.50727 (.NET 3.5) fixed builds differ by OS, so they aren't judged here.
FIXED_4X = [  # (lowest build of the line, highest build of the line, fixed build)
    ((4, 7, 0), (4, 7, 99999), (4, 7, 4152)),       # .NET 4.6.2-4.7.2
    ((4, 8, 0), (4, 8, 8999), (4, 8, 4813)),        # .NET 4.8
    ((4, 8, 9000), (4, 8, 9999), (4, 8, 9366)),     # .NET 4.8.1
    ((4, 8, 10000), (4, 8, 99999), (4, 8, 10011)),  # .NET 4.8.1, Windows 11 26H2
]


def footer_build(body):
    """ASP.NET's detailed error page ends with 'ASP.NET Version:4.8.4813.0' (the loaded System.Web build)."""
    m = re.search(rb"ASP\.NET Version:\s*(\d+)\.(\d+)\.(\d+)", body)
    return tuple(int(x) for x in m.groups()) if m else None


def build_verdict(b):
    for lo, hi, fixed in FIXED_4X:
        if lo <= b <= hi:
            shown, fx = ".".join(map(str, b)), ".".join(map(str, fixed))
            if b >= fixed:
                return f"PATCHED (error page shows System.Web {shown}, fixed build {fx} or later)"
            return f"NOT PATCHED (error page shows System.Web {shown}, below the fixed build {fx})"
    return None


def verdict(res):
    c, p = res["control"][0], res["probe"][0]
    if p is None:
        return "INCONCLUSIVE (no response to probe)"
    if c == 400:
        return "INCONCLUSIVE (control also 400: a WAF/proxy rejects the characters)"
    body = res["probe"][2]
    if p == 400:
        # IIS's own rejection is a short "Bad Request" (11-50 bytes seen). A larger page is a WAF/load-balancer block.
        if len(body) <= 512 and b"Bad Request" in body:
            return "PATCHED"
        return f"INCONCLUSIVE (probe 400 but not IIS's short 'Bad Request': likely a WAF/load-balancer block page)"
    if p in (502, 503, 504):
        return f"INCONCLUSIVE (probe {p}: gateway/back end not reached)"
    for name in ("probe", "control", "baseline"):  # any ASP.NET error page from this site may show the build
        b = footer_build(res[name][2] or b"")
        if b and build_verdict(b):
            return build_verdict(b)
    if b"Server Error in" in body:
        return (f"INDETERMINATE (probe {p}, ASP.NET error page with no version it can judge: patched servers answer this way "
                "too; check System.Web.dll on the host)")
    return f"INDETERMINATE (probe {p}, no ASP.NET error page: the request may not have reached ASP.NET)"


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("urls", nargs="*")
    ap.add_argument("--file")
    ap.add_argument("--ip", help="pin all URLs to this address (Host header/SNI still use the name)")
    ap.add_argument("--delay", type=float, default=5.0, help="seconds between requests (default 5)")
    ap.add_argument("--timeout", type=float, default=15.0)
    ap.add_argument("--out", default="nemesiis_patch_check_results.csv")
    a = ap.parse_args()
    targets = [(u, a.ip) for u in a.urls]
    if a.file:
        for line in open(a.file):
            line = line.strip()
            if line and not line.startswith("#"):
                url, _, ip = line.partition(",")
                targets.append((url.strip(), ip.strip() or a.ip))
    if not targets:
        ap.error("give at least one URL")
    rows = []
    for url, ip in targets:
        res = {}
        for name, path in REQUESTS:
            t = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
            st, srv, body = fetch(url, ip, path, a.timeout)
            res[name] = (st, srv, body, t)
            time.sleep(a.delay)
        v = verdict(res)
        print(f"{url}{' @' + ip if ip else ''}: " + " / ".join(str(res[n][0]) for n, _ in REQUESTS) + f" -> {v}")
        fb = next((footer_build(res[n][2] or b"") for n in ("probe", "control", "baseline")
                   if footer_build(res[n][2] or b"")), None)
        rows.append({"url": url, "ip": ip or "", "verdict": v, "server": res["baseline"][1],
                     "aspnet_build": ".".join(map(str, fb)) if fb else "",
                     **{f"{n}_status": res[n][0] for n, _ in REQUESTS}, "probe_time_utc": res["probe"][3]})
    with open(a.out, "w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=list(rows[0])); w.writeheader(); w.writerows(rows)
    print(f"wrote {a.out}")


if __name__ == "__main__":
    sys.exit(main())
