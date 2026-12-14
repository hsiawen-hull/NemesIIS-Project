# IP indicators (2026-12-09, updated 2026-12-10)

**Use in:** any firewall, proxy or SIEM · **Format:** plain IP lists and a CSV with sources

These IPs are linked to NemesIIS exploitation and to the AI-driven offensive tooling seen alongside it. They come from
observed attack traffic plus passive internet-scan data (Censys). Nothing was sent to any of these hosts to build the list.

| File | What it holds |
|---|---|
| `nemesiis_related_ip_iocs.csv` | Every indicator, with category, suggested action, confidence, ASN, country and the basis for listing it |
| `blocklist_ip.txt` | 44 IPs marked `block`: NemesIIS C2 and download hosts, NemesIIS attack sources, ARTEX-family consoles |
| `monitor_ip.txt` | 158 IPs marked `monitor`: an AI-agent VM farm and one AI security console with no malicious activity observed |

## Categories

| Category | Count | Action | Meaning |
|---|---|---|---|
| `nemesiis_c2` | 2 | block | Reverse-shell callback and second-stage download hosts seen after NemesIIS exploitation |
| `nemesiis_attack_source` | 35 | block | Sent NemesIIS exploit requests to IIS. 9 are DigitalOcean GOST tunnel relays (default `gost.run` cert on 443). 18 added 2026-12-10 from a second incident, with how many of their requests ran |
| `artex_family_console` | 7 | block | ARTEX autonomous-pentest consoles or forks (AntiFox). One (186.240.199.69) has since moved behind a login |
| `ai_agent_farm` | 157 | monitor | Cloned VMs sharing one SSH host key, running Hermes Agent plus a login-gated service named "Cairn". Purpose unknown |
| `ai_security_console` | 1 | monitor | A single self-hosted "ARGUS" AppSec console behind a login |

## How to use them

- **Block:** load `blocklist_ip.txt` (one IP per line) into your firewall as an external list. Palo Alto: an External
  Dynamic List of type IP. FortiGate: an External Connector threat feed of type IP address. Then reference it in a deny
  rule, inbound and outbound.
- **Monitor:** load `monitor_ip.txt` the same way, but use it in an allow-and-log rule or a SIEM alert, not a deny rule.
- **Look back:** search your firewall, proxy and IIS logs from 2026-12-08 for any of these IPs. In Sentinel, upload
  `nemesiis_related_ip_iocs.csv` as a watchlist and join it to `CommonSecurityLog` or `W3CIISLog`. Inbound hits from an
  attack source tell you which servers were targeted. Outbound hits to a `nemesiis_c2` host mean a server is already
  compromised.
- **Check one IP:** open the CSV and read the `basis` column for why it's listed.

## Read before you use them

- **Infrastructure rotates.** The attack sources are cloud VPS and proxy hosts. Block them, but rely on the hunts in this
  repository, which look for behaviour. Treat any match older than a few weeks as stale.
- **Some hosts may be victims.** Attack sources marked `medium` run ordinary services (web hosting, chat, streaming) and may
  be compromised or rented third-party machines. Block them, but don't assume the owner is the attacker.
- **`monitor` is not `block`.** The farm and the ARGUS console are listed because they run the same kind of AI tooling and sit
  next to known ARTEX consoles. No malicious activity from them has been observed. Alert on contact with them; don't treat
  contact as compromise.
- **A tool fingerprint is not attribution.** ARTEX-family entries identify the software a host runs, not who runs it.
- **Review by 2027-01-09.** Cloud IPs get reassigned.

Found an error or a false positive? Please report it to notifications@cccsecuritycenter.org.
