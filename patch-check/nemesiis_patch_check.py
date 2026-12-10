#!/usr/bin/env python3
"""NemesIIS (CVE-2026-142748) remote patch check for servers YOU own or are authorized to test.

Sends three GETs per target:
  1. baseline   GET /
  2. control    GET /docs/<curly quotes>-title.aspx   (benign: curly quotes, no line separator)
  3. probe      GET /AAAA<curly quote>,1)<U+2028>'patchcheck<U+2028>'/..%20/v.aspx
                the NemesIIS request shape with a VB *comment* as the injected line: no payload, nothing runs.

Reading the result:
  PATCHED        probe -> 400 "Bad Request" and control is not 400 (the fix rejects the characters up front)
  NOT PATCHED    probe -> anything else, typically ASP.NET's own 404 "Server Error in '/' Application"
                 (= update missing, or installed but IIS / the app pool not restarted)
  INCONCLUSIVE   control also 400 (a WAF/proxy rejects the characters), or no usable answer

Side effects on an UNPATCHED server: ASP.NET may compile a harmless page from the probe. Delete App_Web_* files created
at the probe time under "Temporary ASP.NET Files" and recycle the app pool. Your own WAF/IPS NemesIIS rules and EDR
compile hunts will likely alert on the probe: tell your SOC first.

Usage:
  python3 nemesiis_patch_check.py https://app.example.edu/ [https://host2/ ...] [--ip 203.0.113.10] [--out results.csv]
  python3 nemesiis_patch_check.py --file targets.txt         (one base URL per line; optional ",ip" to pin an address)
"""
import argparse, csv, datetime, http.client, socket, ssl, sys, time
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
    if b"Server Error in" in body:
        return f"NOT PATCHED or not restarted (probe {p}, ASP.NET error page)"
    return f"INCONCLUSIVE (probe {p}, no ASP.NET error page: the request may not have reached ASP.NET)"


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
        rows.append({"url": url, "ip": ip or "", "verdict": v, "server": res["baseline"][1],
                     **{f"{n}_status": res[n][0] for n, _ in REQUESTS}, "probe_time_utc": res["probe"][3]})
    with open(a.out, "w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=list(rows[0])); w.writeheader(); w.writerows(rows)
    print(f"wrote {a.out}")


if __name__ == "__main__":
    sys.exit(main())
